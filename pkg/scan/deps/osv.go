// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package deps

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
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
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

// Advisory is a vulnerability or malicious-package record for a package.
type Advisory struct {
	ID         string        `json:"id"`
	Aliases    []string      `json:"aliases,omitempty"`
	Summary    string        `json:"summary"`
	Details    string        `json:"details,omitempty"`
	Severity   core.Severity `json:"severity"`
	CVSS       string        `json:"cvss,omitempty"`
	Score      float64       `json:"score,omitempty"`
	Fixed      []string      `json:"fixed,omitempty"`
	References []string      `json:"references,omitempty"`
	CWEs       []string      `json:"cwes,omitempty"`
	Malicious  bool          `json:"malicious,omitempty"`
	// Symbols are the vulnerable functions when the database lists them.
	Symbols []string `json:"symbols,omitempty"`
	// Imports are the affected packages of a Go module with their functions.
	Imports []Import `json:"imports,omitempty"`
	// NoDanger is true when the distribution says that the flaw has no
	// effect on security in its packages.
	// LastAffected is the last version with the flaw, when no list names the
	// first one without it.
	LastAffected string    `json:"last_affected,omitempty"`
	NoDanger     bool      `json:"no_danger,omitempty"`
	Modified     time.Time `json:"modified,omitempty"`
	// Affects says whether another version of the package has the flaw, and
	// the first fixed version after it. Nil when the list does not tell.
	Affects func(version string) (hit bool, fix string) `json:"-"`
}

// Import is one affected package of a module.
type Import struct {
	Path    string   `json:"path"`
	Symbols []string `json:"symbols,omitempty"`
}

// BestID prefers a GHSA or CVE identifier, as pkg/findings expects for
// dependency findings.
func (a Advisory) BestID() string {
	for _, pref := range []string{"GHSA-", "CVE-"} {
		if strings.HasPrefix(a.ID, pref) {
			return a.ID
		}
		for _, al := range a.Aliases {
			if strings.HasPrefix(al, pref) {
				return al
			}
		}
	}
	return a.ID
}

// Stats describe an advisory lookup.
type Stats struct {
	Checked   int      `json:"checked"`
	Unchecked int      `json:"unchecked"`
	Later     int      `json:"later,omitempty"` // of Unchecked, those that a limit of ours left for the next scan
	FromCache int      `json:"from_cache"`
	Notes     []string `json:"notes,omitempty"`
}

// Source looks up advisories. The result is keyed by Package.Key().
type Source interface {
	Lookup(ctx context.Context, pkgs []Package) (map[string][]Advisory, Stats, error)
}

// OSV queries https://api.osv.dev with a file cache.
type OSV struct {
	BaseURL  string
	HTTP     *http.Client
	CacheDir string
	// Offline answers only from the cache, whatever its age.
	Offline bool
	// QueryTTL is how long a package's advisory list stays fresh (24 h).
	QueryTTL time.Duration
	// VulnTTL is how long an advisory's details stay fresh (7 days).
	VulnTTL time.Duration
	Now     func() time.Time
}

const defaultOSV = "https://api.osv.dev"

func (o *OSV) base() string {
	if o.BaseURL != "" {
		return strings.TrimRight(o.BaseURL, "/")
	}
	return defaultOSV
}

func (o *OSV) client() *http.Client {
	if o.HTTP != nil {
		return o.HTTP
	}
	return &http.Client{Timeout: 30 * time.Second}
}

func (o *OSV) now() time.Time {
	if o.Now != nil {
		return o.Now()
	}
	return time.Now()
}

type cachedQuery struct {
	IDs       []string  `json:"ids"`
	FetchedAt time.Time `json:"fetched_at"`
}

type cachedVuln struct {
	Vuln      json.RawMessage `json:"vuln"`
	FetchedAt time.Time       `json:"fetched_at"`
}

func hashKey(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:16])
}

func (o *OSV) readCache(sub, key string, v any) (time.Time, bool) {
	if o.CacheDir == "" {
		return time.Time{}, false
	}
	b, err := os.ReadFile(filepath.Join(o.CacheDir, sub, hashKey(key)+".json"))
	if err != nil {
		return time.Time{}, false
	}
	if json.Unmarshal(b, v) != nil {
		return time.Time{}, false
	}
	switch c := v.(type) {
	case *cachedQuery:
		return c.FetchedAt, true
	case *cachedVuln:
		return c.FetchedAt, true
	}
	return time.Time{}, true
}

func (o *OSV) writeCache(sub, key string, v any) {
	if o.CacheDir == "" {
		return
	}
	dir := filepath.Join(o.CacheDir, sub)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	tmp := filepath.Join(dir, hashKey(key)+".tmp")
	if os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Rename(tmp, filepath.Join(dir, hashKey(key)+".json"))
	}
}

// Lookup implements Source.
func (o *OSV) Lookup(ctx context.Context, pkgs []Package) (map[string][]Advisory, Stats, error) {
	qttl, vttl := o.QueryTTL, o.VulnTTL
	if qttl == 0 {
		qttl = 24 * time.Hour
	}
	if vttl == 0 {
		vttl = 7 * 24 * time.Hour
	}
	var st Stats
	ids := map[string][]string{}   // package key -> advisory ids
	stale := map[string][]string{} // expired cache entries, used if the network fails
	var todo []Package
	seen := map[string]bool{}
	for _, p := range pkgs {
		if p.Version == "" || seen[p.Key()] {
			continue
		}
		seen[p.Key()] = true
		var c cachedQuery
		at, ok := o.readCache("query", p.Key(), &c)
		if ok && (o.Offline || o.now().Sub(at) < qttl) {
			ids[p.Key()] = c.IDs
			st.Checked++
			st.FromCache++
			continue
		}
		if ok {
			stale[p.Key()] = c.IDs
		}
		if o.Offline {
			st.Unchecked++
			continue
		}
		todo = append(todo, p)
	}
	var netErr error
	for start := 0; start < len(todo) && netErr == nil; start += 500 {
		end := min(start+500, len(todo))
		got, err := o.queryBatch(ctx, todo[start:end])
		if err != nil {
			netErr = err
			// Fall back to older cached answers rather than checking nothing.
			for _, p := range todo[start:] {
				if old, ok := stale[p.Key()]; ok {
					ids[p.Key()] = old
					st.Checked++
					st.FromCache++
				} else {
					st.Unchecked++
				}
			}
			break
		}
		for i, p := range todo[start:end] {
			ids[p.Key()] = got[i]
			o.writeCache("query", p.Key(), cachedQuery{IDs: got[i], FetchedAt: o.now()})
			st.Checked++
		}
	}
	if netErr != nil {
		st.Notes = append(st.Notes, fmt.Sprintf("Could not reach the advisory database (%v); %d packages were not checked. Results from the local cache were used where available.", netErr, st.Unchecked))
	}
	if o.Offline && st.Unchecked > 0 {
		st.Notes = append(st.Notes, fmt.Sprintf("Offline: %d packages have no cached advisory data and were not checked. Run once without --offline to fill the cache.", st.Unchecked))
	}

	// Fetch advisory details once per id.
	unique := map[string]bool{}
	for _, list := range ids {
		for _, id := range list {
			unique[id] = true
		}
	}
	details := map[string]*osvVuln{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	var detailErrs int
	for id := range unique {
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			v, err := o.vuln(ctx, id, vttl)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				detailErrs++
				details[id] = &osvVuln{ID: id, Summary: "Known advisory " + id + " (details could not be loaded)"}
				return
			}
			details[id] = v
		}(id)
	}
	wg.Wait()
	if detailErrs > 0 {
		st.Notes = append(st.Notes, fmt.Sprintf("Details of %d advisories could not be loaded; they are reported with their ID only.", detailErrs))
	}
	out := map[string][]Advisory{}
	byKey := map[string]Package{}
	for _, p := range pkgs {
		byKey[p.Key()] = p
	}
	for k, list := range ids {
		p := byKey[k]
		for _, id := range list {
			if v := details[id]; v != nil {
				out[k] = append(out[k], v.advisory(p))
			}
		}
		sort.Slice(out[k], func(i, j int) bool { return out[k][i].ID < out[k][j].ID })
	}
	return out, st, nil
}

type osvQuery struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Version   string `json:"version"`
	PageToken string `json:"page_token,omitempty"`
}

func (o *OSV) queryBatch(ctx context.Context, pkgs []Package) ([][]string, error) {
	qs := make([]osvQuery, len(pkgs))
	for i, p := range pkgs {
		qs[i].Package.Name = p.Name
		qs[i].Package.Ecosystem = string(p.Ecosystem)
		qs[i].Version = p.Version
	}
	out := make([][]string, len(pkgs))
	pending := make([]int, len(pkgs))
	for i := range pending {
		pending[i] = i
	}
	for round := 0; len(pending) > 0 && round < 10; round++ {
		batch := make([]osvQuery, len(pending))
		for i, idx := range pending {
			batch[i] = qs[idx]
		}
		body, _ := json.Marshal(map[string]any{"queries": batch})
		var resp struct {
			Results []struct {
				Vulns []struct {
					ID string `json:"id"`
				} `json:"vulns"`
				NextPageToken string `json:"next_page_token"`
			} `json:"results"`
		}
		if err := o.postJSON(ctx, "/v1/querybatch", body, &resp); err != nil {
			return nil, err
		}
		if len(resp.Results) != len(batch) {
			return nil, fmt.Errorf("the advisory database returned %d results for %d packages", len(resp.Results), len(batch))
		}
		var next []int
		for i, r := range resp.Results {
			idx := pending[i]
			for _, v := range r.Vulns {
				out[idx] = append(out[idx], v.ID)
			}
			if r.NextPageToken != "" {
				qs[idx].PageToken = r.NextPageToken
				next = append(next, idx)
			}
		}
		pending = next
	}
	return out, nil
}

func (o *OSV) postJSON(ctx context.Context, p string, body []byte, v any) error {
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, o.base()+p, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "kestiro/"+core.Version)
		resp, err := o.client().Do(req)
		if err != nil {
			lastErr = err
		} else {
			b, rerr := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
			resp.Body.Close()
			switch {
			case rerr != nil:
				lastErr = rerr
			case resp.StatusCode == http.StatusOK:
				return json.Unmarshal(b, v)
			case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
				lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
			default:
				return fmt.Errorf("HTTP %d", resp.StatusCode)
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(attempt+1) * 500 * time.Millisecond):
		}
	}
	return lastErr
}

var errNotCached = errors.New("not in the offline cache")

func (o *OSV) vuln(ctx context.Context, id string, ttl time.Duration) (*osvVuln, error) {
	var c cachedVuln
	at, ok := o.readCache("vuln", id, &c)
	var cached *osvVuln
	if ok {
		var v osvVuln
		if err := json.Unmarshal(c.Vuln, &v); err == nil {
			cached = &v
		}
	}
	if cached != nil && (o.Offline || o.now().Sub(at) < ttl) {
		return cached, nil
	}
	if o.Offline {
		return nil, errNotCached
	}
	v, err := o.fetchVuln(ctx, id)
	if err != nil && cached != nil {
		return cached, nil // older details beat none
	}
	return v, err
}

func (o *OSV) fetchVuln(ctx context.Context, id string) (*osvVuln, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, o.base()+"/v1/vulns/"+url.PathEscape(id), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "kestiro/"+core.Version)
	resp, err := o.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, err
	}
	var v osvVuln
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	o.writeCache("vuln", id, cachedVuln{Vuln: b, FetchedAt: o.now()})
	return &v, nil
}

// osvVuln is the subset of the OSV schema Kestiro reads.
type osvVuln struct {
	ID       string    `json:"id"`
	Summary  string    `json:"summary"`
	Details  string    `json:"details"`
	Aliases  []string  `json:"aliases"`
	Upstream []string  `json:"upstream"`
	Modified time.Time `json:"modified"`
	Severity []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	Affected []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Ranges []struct {
			Type   string     `json:"type"`
			Events []osvEvent `json:"events"`
		} `json:"ranges"`
		EcosystemSpecific struct {
			Imports []struct {
				Path    string   `json:"path"`
				Symbols []string `json:"symbols"`
			} `json:"imports"`
			// GitHub and RustSec list vulnerable functions here.
			AffectedFunctions []string `json:"affected_functions"`
			Affects           struct {
				Functions []string `json:"functions"`
			} `json:"affects"`
			Urgency string `json:"urgency"`
		} `json:"ecosystem_specific"`
		DatabaseSpecific struct {
			Severity string `json:"severity"`
		} `json:"database_specific"`
	} `json:"affected"`
	References []struct {
		Type string `json:"type"`
		URL  string `json:"url"`
	} `json:"references"`
	DatabaseSpecific struct {
		Severity string   `json:"severity"`
		CWEIDs   []string `json:"cwe_ids"`
	} `json:"database_specific"`
}

func (v *osvVuln) advisory(p Package) Advisory {
	a := Advisory{ID: v.ID, Aliases: v.Aliases, Summary: strings.TrimSpace(v.Summary), Details: strings.TrimSpace(v.Details), Modified: v.Modified, CWEs: v.DatabaseSpecific.CWEIDs}
	a.Malicious = strings.HasPrefix(v.ID, "MAL-")
	for _, al := range v.Aliases {
		if strings.HasPrefix(al, "MAL-") {
			a.Malicious = true
		}
	}
	if malwareSummary(v.Summary) {
		a.Malicious = true
	}
	// No summary is left empty: the details often open with what the package
	// is ("Flask is a lightweight WSGI web application framework."), which is
	// not what the advisory is about.
	sevWord := v.DatabaseSpecific.Severity
	system := strings.Contains(string(p.Ecosystem), ":") // one release of a distribution
	if system || p.Ecosystem == "Wolfi" || p.Ecosystem == "Chainguard" {
		for _, id := range v.Upstream {
			a.Aliases = appendUnique(a.Aliases, id)
		}
		word, _, _ := strings.Cut(v.Summary, ":") // "Important: openssl security update"
		sevWord = string(severityWord(word))
		for _, s := range v.Severity {
			if s.Type == "Ubuntu" {
				sevWord = string(severityWord(s.Score))
			}
		}
	}
	var ranges [][]osvEvent
	for _, af := range v.Affected {
		if !strings.EqualFold(af.Package.Name, p.Name) || system && af.Package.Ecosystem != string(p.Ecosystem) {
			continue
		}
		a.NoDanger = a.NoDanger || system && af.EcosystemSpecific.Urgency == "unimportant"
		if sevWord == "" {
			sevWord = af.DatabaseSpecific.Severity
		}
		for _, r := range af.Ranges {
			if r.Type == "GIT" {
				continue // commit hashes, not versions a user can upgrade to
			}
			ranges = append(ranges, r.Events)
			for _, e := range r.Events {
				if e.Fixed != "" {
					a.Fixed = appendUnique(a.Fixed, e.Fixed)
				}
			}
		}
		for _, imp := range af.EcosystemSpecific.Imports {
			if imp.Path != "" {
				a.Imports = append(a.Imports, Import{Path: imp.Path, Symbols: imp.Symbols})
			}
			for _, s := range imp.Symbols {
				a.Symbols = appendUnique(a.Symbols, s)
			}
		}
		for _, s := range append(append([]string{}, af.EcosystemSpecific.AffectedFunctions...), af.EcosystemSpecific.Affects.Functions...) {
			if s = strings.TrimSuffix(strings.TrimSpace(s), "()"); s != "" {
				a.Symbols = appendUnique(a.Symbols, s)
			}
		}
	}
	if len(ranges) > 0 {
		a.Affects = func(version string) (bool, string) { return affects(ranges, version) }
	}
	for _, s := range v.Severity {
		switch s.Type {
		case "CVSS_V4":
			a.CVSS = s.Score
		case "CVSS_V3":
			if a.CVSS == "" {
				a.CVSS = s.Score
			}
			if sc, ok := CVSS3Score(s.Score); ok {
				a.Score = sc
			}
		}
	}
	switch strings.ToUpper(sevWord) {
	case "CRITICAL":
		a.Severity = core.SevCritical
	case "HIGH":
		a.Severity = core.SevHigh
	case "MODERATE", "MEDIUM":
		a.Severity = core.SevMedium
	case "LOW":
		a.Severity = core.SevLow
	}
	if a.Severity == "" && a.Score > 0 {
		a.Severity = severityFromScore(a.Score)
	}
	if a.Malicious {
		a.Severity = core.SevCritical
	}
	if a.Severity == "" {
		a.Severity = core.SevMedium
	}
	for _, r := range v.References {
		if len(a.References) < 6 && (r.Type == "ADVISORY" || r.Type == "WEB" || r.Type == "FIX" || r.Type == "REPORT") {
			a.References = append(a.References, r.URL)
		}
	}
	if len(a.References) == 0 {
		a.References = []string{"https://osv.dev/vulnerability/" + v.ID}
	}
	return a
}

// malwareSummary recognises the summaries GitHub and OSV give malware
// records ("Malicious code in x", "Malware in x"). Ordinary advisories often
// say an attacker can run "malicious code", so the words alone are not
// enough.
func malwareSummary(summary string) bool {
	low := strings.ToLower(strings.TrimSpace(summary))
	for _, p := range []string{"malicious code in ", "malware in ", "malicious package "} {
		if strings.HasPrefix(low, p) {
			return true
		}
	}
	return strings.Contains(low, "contains malware") || strings.Contains(low, "embedded malware") || strings.Contains(low, "is a malicious package")
}

// FixFor picks the fixed version to recommend for an installed version: the
// lowest fixed version above it, else the highest listed. Advisories with
// several ranges (1.x fixed in 1.2.3, 2.x fixed in 2.1.1) list several.
func (a Advisory) FixFor(version string) string {
	return sameLine(version, a.fixFor(version))
}

func (a Advisory) fixFor(version string) string {
	best := ""
	for _, f := range a.Fixed {
		if compareVersions(f, version) <= 0 {
			continue
		}
		if best == "" || compareVersions(f, best) < 0 {
			best = f
		}
	}
	if best != "" {
		return best
	}
	for _, f := range a.Fixed {
		if best == "" || compareVersions(f, best) > 0 {
			best = f
		}
	}
	return best
}

// Newer reports whether version a comes after b.
func Newer(a, b string) bool { return compareVersions(a, b) > 0 }

// compareVersions orders dotted versions loosely (numbers numerically,
// other parts as text; a pre-release sorts before its release). It is
// enough to choose between the fixed versions of one advisory.
func compareVersions(a, b string) int {
	split := func(v string) (nums []string, pre string) {
		v = strings.TrimPrefix(strings.TrimSpace(v), "v")
		if i := strings.IndexAny(v, "-+"); i >= 0 {
			v, pre = v[:i], v[i+1:]
		}
		return strings.Split(v, "."), pre
	}
	an, ap := split(a)
	bn, bp := split(b)
	for i := 0; i < max(len(an), len(bn)); i++ {
		x, y := "0", "0"
		if i < len(an) {
			x = an[i]
		}
		if i < len(bn) {
			y = bn[i]
		}
		if c := compareSegment(x, y); c != 0 {
			return c
		}
	}
	switch {
	case ap == bp:
		return 0
	case ap == "":
		return 1
	case bp == "":
		return -1
	case ap < bp:
		return -1
	}
	return 1
}

func compareSegment(x, y string) int {
	xn, xok := atoiAll(x)
	yn, yok := atoiAll(y)
	if xok && yok {
		switch {
		case xn < yn:
			return -1
		case xn > yn:
			return 1
		}
		return 0
	}
	return strings.Compare(x, y)
}

func atoiAll(s string) (int, bool) {
	if s == "" || len(s) > 18 {
		return 0, false
	}
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
		n = n*10 + int(s[i]-'0')
	}
	return n, true
}

func severityFromScore(s float64) core.Severity {
	switch {
	case s >= 9:
		return core.SevCritical
	case s >= 7:
		return core.SevHigh
	case s >= 4:
		return core.SevMedium
	case s > 0:
		return core.SevLow
	}
	return core.SevInfo
}

// SummaryFromDetails reports whether summary is only the first sentence of
// the details (advisories cached before the summary was left empty when the
// database gave none).
func SummaryFromDetails(summary, details string) bool {
	return summary != "" && details != "" && summary == firstSentence(details)
}

func firstSentence(s string) string {
	s = strings.TrimSpace(strings.SplitN(s, "\n", 2)[0])
	if i := strings.Index(s, ". "); i > 0 && i < 200 {
		return s[:i+1]
	}
	if len(s) > 200 {
		return s[:200] + "…"
	}
	return s
}

func appendUnique(list []string, s string) []string {
	for _, x := range list {
		if x == s {
			return list
		}
	}
	return append(list, s)
}

// Static is an in-memory Source for tests and pre-fetched data.
type Static map[string][]Advisory

// Lookup implements Source.
func (s Static) Lookup(_ context.Context, pkgs []Package) (map[string][]Advisory, Stats, error) {
	out := map[string][]Advisory{}
	var st Stats
	for _, p := range pkgs {
		if p.Version == "" {
			continue
		}
		st.Checked++
		if a, ok := s[p.Key()]; ok {
			out[p.Key()] = a
		}
	}
	return out, st, nil
}
