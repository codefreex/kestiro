// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package ti

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
)

// Offline bundle files (TI-010).
const (
	bundleManifest   = "manifest.json"
	bundleAdvisories = "advisories.json"
	bundleKEV        = "known-exploited.json"
	bundleEPSS       = "exploit-scores.json"
	BundleKind       = "advisory-bundle"
)

// BundleManifest describes an offline advisory bundle.
type BundleManifest struct {
	Format     string    `json:"format"`
	CreatedAt  time.Time `json:"created_at"`
	Advisories int       `json:"advisories"`
	KEV        int       `json:"known_exploited"`
	EPSS       int       `json:"scores"`
	Sources    []string  `json:"sources"`
}

const bundleFormat = "https://kestiro.io/advisory-bundle/v1"

// ExportBundle writes every stored advisory, KEV entry and EPSS score to dir
// (which must be empty or missing) and signs the folder.
func (d *DB) ExportBundle(ctx context.Context, dir string, s *evidence.Signer) (*BundleManifest, error) {
	if ents, err := os.ReadDir(dir); err == nil && len(ents) > 0 {
		return nil, core.Usage("%s is not empty; choose a new folder for the bundle", dir)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create bundle folder: %w", err)
	}
	srcs := map[string]bool{}
	n, err := d.exportAdvisories(ctx, filepath.Join(dir, bundleAdvisories), srcs)
	if err != nil {
		return nil, err
	}
	kev, err := d.KEVs(ctx)
	if err != nil {
		return nil, err
	}
	epss, err := d.EPSSScores(ctx)
	if err != nil {
		return nil, err
	}
	if len(epss) > 0 {
		srcs[SourceEPSS] = true
	}
	m := &BundleManifest{Format: bundleFormat, CreatedAt: d.now(), Advisories: n, KEV: len(kev), EPSS: len(epss)}
	for s := range srcs {
		m.Sources = append(m.Sources, s)
	}
	sort.Strings(m.Sources)
	for name, v := range map[string]any{bundleManifest: m, bundleKEV: kev, bundleEPSS: epss} {
		b, err := json.MarshalIndent(v, "", " ")
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			return nil, fmt.Errorf("write %s: %w", name, err)
		}
	}
	if _, err := evidence.Bundle(dir, evidence.Predicate{Tool: "kestiro", ToolVersion: core.Version, Kind: BundleKind,
		Counts: map[string]int{"advisories": m.Advisories, "known_exploited": m.KEV, "scores": m.EPSS}}, s); err != nil {
		return nil, fmt.Errorf("sign bundle: %w", err)
	}
	return m, nil
}

// exportAdvisories writes the list one advisory at a time, because the list
// of whole ecosystems does not fit in the memory of a small computer. It
// returns how many there are and adds their sources to srcs.
func (d *DB) exportAdvisories(ctx context.Context, path string, srcs map[string]bool) (int, error) {
	rows, err := d.db.QueryContext(ctx, `SELECT data FROM ti_advisories ORDER BY key`)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	name := filepath.Base(path)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return 0, fmt.Errorf("write %s: %w", name, err)
	}
	defer f.Close()
	w := bufio.NewWriterSize(f, 1<<20)
	n := 0
	w.WriteString("[")
	for rows.Next() {
		var data string
		if err := rows.Scan(&data); err != nil {
			return 0, err
		}
		var a Advisory
		if err := json.Unmarshal([]byte(data), &a); err != nil {
			return 0, fmt.Errorf("an advisory is damaged: %w", err)
		}
		b, err := json.Marshal(a)
		if err != nil {
			return 0, err
		}
		if n > 0 {
			w.WriteString(",")
		}
		w.WriteString("\n ")
		w.Write(b)
		for _, s := range a.Sources {
			srcs[s] = true
		}
		n++
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	w.WriteString("\n]\n")
	if err := w.Flush(); err != nil { // keeps the first write that failed
		return 0, fmt.Errorf("write %s: %w", name, err)
	}
	if err := f.Close(); err != nil {
		return 0, fmt.Errorf("write %s: %w", name, err)
	}
	return n, nil
}

// ImportBundle checks the bundle's signature against trusted keys and
// stores its contents. An unsigned, altered or untrusted bundle is refused.
func (d *DB) ImportBundle(ctx context.Context, dir string, trusted []ed25519.PublicKey) (*BundleManifest, []*IngestStats, error) {
	rep := evidence.Verify(dir, trusted)
	if rep.Result != evidence.Valid {
		return nil, nil, core.Refused("the advisory bundle in %s was not imported: %s", dir, strings.Join(rep.Reasons, "; "))
	}
	if rep.Statement == nil || rep.Statement.Predicate.Kind != BundleKind {
		return nil, nil, core.Refused("%s holds a signed file of another kind, not an advisory bundle", dir)
	}
	var m BundleManifest
	if err := readJSON(filepath.Join(dir, bundleManifest), &m); err != nil {
		return nil, nil, err
	}
	if m.Format != bundleFormat {
		return nil, nil, core.Usage("unsupported advisory bundle format %q", m.Format)
	}
	var kev []KEV
	var epss []EPSS
	if err := readJSON(filepath.Join(dir, bundleKEV), &kev); err != nil {
		return nil, nil, err
	}
	if err := readJSON(filepath.Join(dir, bundleEPSS), &epss); err != nil {
		return nil, nil, err
	}
	total := map[string]*IngestStats{}
	save := func(db *DB, f *Feed) error {
		if on, _ := db.SourceEnabled(ctx, f.Source); !on || len(f.Advisories)+len(f.KEV)+len(f.EPSS) == 0 {
			return nil
		}
		st, err := db.Ingest(ctx, f)
		if err != nil {
			return err
		}
		if t := total[f.Source]; t != nil {
			st.New, st.Updated, st.Merged = st.New+t.New, st.Updated+t.Updated, st.Merged+t.Merged
			st.KEV, st.EPSS, st.NewKEV = st.KEV+t.KEV, st.EPSS+t.EPSS, append(t.NewKEV, st.NewKEV...)
		}
		total[f.Source] = st
		return nil
	}
	// Advisories are kept by their first source so source switches still apply.
	read := map[string]int{}
	err := d.Bulk(ctx, func(db *DB) error {
		err := streamAdvisories(filepath.Join(dir, bundleAdvisories), func(advs []Advisory) error {
			bySource := map[string][]Advisory{}
			for _, a := range advs {
				src := SourceOSV
				if len(a.Sources) > 0 {
					src = a.Sources[0]
				}
				if _, ok := SourceByName(src); !ok {
					src = SourceOSV
				}
				bySource[src] = append(bySource[src], a)
				read[src]++
			}
			for _, src := range sourceNames() {
				if err := save(db, &Feed{Source: src, Advisories: bySource[src]}); err != nil {
					return err
				}
			}
			return nil
		})
		if err == nil {
			err = save(db, &Feed{Source: SourceKEV, KEV: kev})
		}
		if err == nil {
			err = save(db, &Feed{Source: SourceEPSS, EPSS: epss})
		}
		return err
	})
	count, _ := d.Count(ctx)
	read[SourceKEV] += len(kev)
	read[SourceEPSS] += len(epss)
	var stats []*IngestStats
	for _, src := range sourceNames() {
		if st := total[src]; st != nil {
			st.Records = count
			stats = append(stats, st)
			if err == nil {
				_, err = d.db.ExecContext(ctx, `UPDATE ti_sources SET records=? WHERE name=?`, read[src], src)
			}
		}
	}
	if err != nil {
		return nil, stats, err
	}
	d.rescore(ctx)
	return &m, stats, nil
}

// streamAdvisories reads the list in parts: a bundle with whole ecosystems is
// hundreds of megabytes, far more than a small computer can hold at once.
func streamAdvisories(path string, f func([]Advisory) error) error {
	const part = 16 << 20
	file, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("read %s: %w", filepath.Base(path), err)
	}
	defer file.Close()
	damaged := func(err error) error { return fmt.Errorf("%s is damaged: %w", filepath.Base(path), err) }
	dec := json.NewDecoder(bufio.NewReaderSize(file, 1<<20))
	switch t, err := dec.Token(); {
	case err != nil:
		return damaged(err)
	case t == nil: // an empty list may be written as null
		return nil
	case t != json.Delim('['):
		return damaged(errors.New("it is not a list"))
	}
	var batch []Advisory
	from := dec.InputOffset()
	for dec.More() {
		var a Advisory
		if err := dec.Decode(&a); err != nil {
			return damaged(err)
		}
		batch = append(batch, a)
		if dec.InputOffset()-from >= part {
			if err := f(batch); err != nil {
				return err
			}
			batch, from = nil, dec.InputOffset()
		}
	}
	if _, err := dec.Token(); err != nil {
		return damaged(err)
	}
	return f(batch)
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read %s: %w", filepath.Base(path), err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("%s is damaged: %w", filepath.Base(path), err)
	}
	return nil
}
