// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package offline lets Kestiro check dependencies without a connection
// (ENT-013, TI-010). On a connected computer it stores the complete public
// advisory list of whole ecosystems (npm, PyPI, Go, ...) next to the advisories
// that pkg/ti keeps. The signed bundle of pkg/ti carries them to the other
// computer, together with a record of which ecosystems are complete and how old
// the lists are. That record is what makes "no known flaw" an honest answer:
// without it, a package that is missing from the store was simply not checked.
package offline

import (
	"archive/zip"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/store"
	"github.com/codefreex/kestiro/pkg/ti"
)

func init() {
	store.Register("offline", 1, `
CREATE TABLE offline_ecosystems(
	name TEXT PRIMARY KEY,
	as_of TEXT NOT NULL,
	records INTEGER NOT NULL
);
`)
}

const (
	// DefaultURL is where OSV.dev publishes one archive per ecosystem.
	DefaultURL = "https://osv-vulnerabilities.storage.googleapis.com"
	// CoverageFile is the signed list of complete ecosystems in a bundle.
	CoverageFile = "ecosystems.json"

	maxArchive = 2 << 30
	maxRecord  = 32 << 20
	// Records are saved in steps of this many bytes of source text. That keeps
	// memory use modest, and lets Guard on the same computer write between them.
	batchBytes = 16 << 20
	// Long descriptions are cut: the full text is at the reference links.
	maxDetails    = 1500
	maxReferences = 8
)

// ecosystems that Kestiro reads lockfiles for.
var ecosystems = []string{ti.EcoNPM, ti.EcoPyPI, ti.EcoGo, ti.EcoMaven, ti.EcoNuGet, ti.EcoPackagist, ti.EcoRubyGems, ti.EcoCrates}

// Ecosystems lists the names Download accepts.
func Ecosystems() []string { return append([]string(nil), ecosystems...) }

// ParseEcosystems turns what a person typed into known names. "all" means
// every one of them.
func ParseEcosystems(names []string) ([]string, error) {
	known := map[string]bool{}
	for _, e := range ecosystems {
		known[e] = true
	}
	seen := map[string]bool{}
	var out []string
	for _, n := range names {
		if strings.EqualFold(strings.TrimSpace(n), "all") {
			return Ecosystems(), nil
		}
		e := ti.NormalizeEcosystem(n)
		if !known[e] {
			return nil, core.Usage("unknown ecosystem %q: use all, or %s", n, strings.Join(ecosystems, ", "))
		}
		if !seen[e] {
			seen[e] = true
			out = append(out, e)
		}
	}
	return out, nil
}

// Coverage is one ecosystem whose complete list is stored.
type Coverage struct {
	Name    string    `json:"name"`
	AsOf    time.Time `json:"as_of"`
	Records int       `json:"records"`
}

// DB joins the advisory store with the record of complete ecosystems.
type DB struct {
	db  *store.DB
	TI  *ti.DB
	Now func() time.Time
}

// Open returns the offline data of the local database.
func Open(db *store.DB) *DB { return &DB{db: db, TI: ti.Open(db), Now: time.Now} }

// Coverage lists the complete ecosystems by name.
func (d *DB) Coverage(ctx context.Context) ([]Coverage, error) {
	rows, err := d.db.QueryContext(ctx, `SELECT name, as_of, records FROM offline_ecosystems ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("read offline advisory lists: %w", err)
	}
	defer rows.Close()
	var out []Coverage
	for rows.Next() {
		var c Coverage
		var at string
		if err := rows.Scan(&c.Name, &at, &c.Records); err != nil {
			return nil, err
		}
		if c.AsOf, err = time.Parse(time.RFC3339, at); err != nil {
			continue // an unreadable date is no proof that the list is complete
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// setCoverage records a complete list. An older one never replaces a newer one.
func (d *DB) setCoverage(ctx context.Context, c Coverage) error {
	have, err := d.Coverage(ctx)
	if err != nil {
		return err
	}
	for _, h := range have {
		if h.Name == c.Name && h.AsOf.After(c.AsOf) {
			return nil
		}
	}
	if _, err := d.db.ExecContext(ctx, `INSERT INTO offline_ecosystems(name,as_of,records) VALUES(?,?,?)
		ON CONFLICT(name) DO UPDATE SET as_of=excluded.as_of, records=excluded.records`,
		c.Name, c.AsOf.UTC().Format(time.RFC3339), c.Records); err != nil {
		return fmt.Errorf("record offline advisory list: %w", err)
	}
	return nil
}

// Downloader fetches complete advisory lists. Nothing about the computer or
// its projects is sent: only the ecosystem names are in the addresses.
type Downloader struct {
	BaseURL  string
	HTTP     *http.Client
	Progress func(string)
}

func (f *Downloader) say(format string, args ...any) {
	if f.Progress != nil {
		f.Progress(fmt.Sprintf(format, args...))
	}
}

// Download stores the complete lists of the named ecosystems. An ecosystem
// counts as complete only when every record of its archive was read and stored.
func (d *DB) Download(ctx context.Context, f *Downloader, names []string) ([]Coverage, error) {
	var out []Coverage
	for _, name := range names {
		c, err := d.download(ctx, f, name)
		if err != nil {
			return out, fmt.Errorf("%s: %w", name, err)
		}
		out = append(out, *c)
	}
	return out, nil
}

func (d *DB) download(ctx context.Context, f *Downloader, name string) (*Coverage, error) {
	base := f.BaseURL
	if base == "" {
		base = DefaultURL
	}
	hc := f.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Minute}
	}
	f.say("Downloading the advisory list of %s", name)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(base, "/")+"/"+url.PathEscape(name)+"/all.zip", nil)
	if err != nil {
		return nil, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("download: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download: the server answered HTTP %d", resp.StatusCode)
	}
	tmp, err := os.CreateTemp("", "kestiro-advisories-*.zip")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	n, err := io.Copy(tmp, io.LimitReader(resp.Body, maxArchive+1))
	if err != nil {
		return nil, fmt.Errorf("download: %w", err)
	}
	if n > maxArchive {
		return nil, errors.New("the archive is larger than expected; nothing was stored")
	}
	zr, err := zip.NewReader(tmp, n)
	if err != nil {
		return nil, fmt.Errorf("the archive is damaged: %w", err)
	}
	asOf := d.Now().UTC()
	if t, err := http.ParseTime(resp.Header.Get("Last-Modified")); err == nil && t.Before(asOf) {
		asOf = t.UTC()
	}
	c := &Coverage{Name: name, AsOf: asOf}
	if err := d.TI.Bulk(ctx, func(db *ti.DB) error { return storeArchive(ctx, db, f, zr, c) }); err != nil {
		return nil, err
	}
	if c.Records == 0 {
		return nil, errors.New("the archive holds no advisories")
	}
	if err := d.setCoverage(ctx, *c); err != nil {
		return nil, err
	}
	f.say("%s is complete: %d advisories as of %s", name, c.Records, c.AsOf.Format("2 January 2006"))
	return c, nil
}

// storeArchive reads every record of the archive and stores it.
func storeArchive(ctx context.Context, db *ti.DB, f *Downloader, zr *zip.Reader, c *Coverage) error {
	f.say("Storing %d advisories of %s", len(zr.File), c.Name)
	var batch []ti.Advisory
	size := 0
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		_, err := db.Ingest(ctx, &ti.Feed{Source: ti.SourceOSV, Advisories: batch})
		batch, size = batch[:0], 0
		return err
	}
	for _, zf := range zr.File {
		if zf.FileInfo().IsDir() || !strings.HasSuffix(zf.Name, ".json") {
			continue
		}
		b, err := readEntry(zf)
		if err != nil {
			return fmt.Errorf("%s: %w", zf.Name, err)
		}
		feed, err := ti.ParseFeed(ti.SourceOSV, b)
		if err != nil {
			return fmt.Errorf("%s: %w", zf.Name, err)
		}
		for _, a := range feed.Advisories {
			batch = append(batch, slim(a))
			c.Records++
		}
		if size += len(b); size >= batchBytes {
			if err := flush(); err != nil {
				return err
			}
			f.say("Stored %d of %d", c.Records, len(zr.File))
		}
	}
	return flush()
}

func readEntry(zf *zip.File) ([]byte, error) {
	if zf.UncompressedSize64 > maxRecord {
		return nil, errors.New("the record is larger than expected")
	}
	r, err := zf.Open()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	b, err := io.ReadAll(io.LimitReader(r, maxRecord+1))
	if err == nil && len(b) > maxRecord {
		err = errors.New("the record is larger than expected")
	}
	return b, err
}

// slim cuts what is only read by people, never what decides a match.
func slim(a ti.Advisory) ti.Advisory {
	if r := []rune(a.Details); len(r) > maxDetails {
		a.Details = strings.TrimSpace(string(r[:maxDetails])) + " ..."
	}
	if len(a.References) > maxReferences {
		a.References = a.References[:maxReferences]
	}
	return a
}

// Export writes the signed bundle of pkg/ti and adds the list of complete
// ecosystems under the same signature.
func (d *DB) Export(ctx context.Context, dir string, s *evidence.Signer) (*ti.BundleManifest, []Coverage, error) {
	cov, err := d.Coverage(ctx)
	if err != nil {
		return nil, nil, err
	}
	m, err := d.TI.ExportBundle(ctx, dir, s)
	if err != nil || len(cov) == 0 {
		return m, nil, err
	}
	b, err := json.MarshalIndent(cov, "", " ")
	if err != nil {
		return nil, nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, CoverageFile), b, 0o600); err != nil {
		return nil, nil, fmt.Errorf("write %s: %w", CoverageFile, err)
	}
	if _, err := evidence.Bundle(dir, evidence.Predicate{Tool: "kestiro", ToolVersion: core.Version, Kind: ti.BundleKind,
		Counts: map[string]int{"advisories": m.Advisories, "known_exploited": m.KEV, "scores": m.EPSS, "complete_ecosystems": len(cov)}}, s); err != nil {
		return nil, nil, fmt.Errorf("sign bundle: %w", err)
	}
	return m, cov, nil
}

// Import stores a signed bundle. The list of complete ecosystems counts only
// when the signature covers it.
func (d *DB) Import(ctx context.Context, dir string, trusted []ed25519.PublicKey) (*ti.BundleManifest, []*ti.IngestStats, []Coverage, error) {
	m, stats, err := d.TI.ImportBundle(ctx, dir, trusted)
	if err != nil {
		return nil, nil, nil, err
	}
	rep := evidence.Verify(dir, trusted)
	if rep.Result != evidence.Valid || rep.Statement == nil {
		return nil, nil, nil, core.Refused("the advisory bundle in %s changed while it was read", dir)
	}
	signed := false
	for _, s := range rep.Statement.Subject {
		signed = signed || s.Name == CoverageFile
	}
	if !signed {
		return m, stats, nil, nil
	}
	// Advisories of a source that is switched off were not stored, so the
	// lists are not complete here.
	if on, err := d.TI.SourceEnabled(ctx, ti.SourceOSV); err != nil || !on {
		return m, stats, nil, err
	}
	b, err := os.ReadFile(filepath.Join(dir, CoverageFile))
	if err != nil {
		return nil, nil, nil, fmt.Errorf("read %s: %w", CoverageFile, err)
	}
	var cov []Coverage
	if err := json.Unmarshal(b, &cov); err != nil {
		return nil, nil, nil, fmt.Errorf("%s is damaged: %w", CoverageFile, err)
	}
	sort.Slice(cov, func(i, j int) bool { return cov[i].Name < cov[j].Name })
	for _, c := range cov {
		if _, err := ParseEcosystems([]string{c.Name}); err != nil || c.AsOf.IsZero() {
			return nil, nil, nil, core.Refused("%s names an unknown ecosystem or has no date", CoverageFile)
		}
		if err := d.setCoverage(ctx, c); err != nil {
			return nil, nil, nil, err
		}
	}
	return m, stats, cov, nil
}
