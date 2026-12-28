// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package deps

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

// GitHub asks the GitHub Advisory Database (https://github.com/advisories)
// through its public API. It knows some advisories earlier than OSV and
// gives CVSS 4.0 vectors and vulnerable functions where they are recorded.
type GitHub struct {
	BaseURL string
	HTTP    *http.Client
	// Token raises GitHub's limit of 60 requests an hour. It is sent to
	// GitHub only.
	Token string
	// CacheDir keeps answers for TTL (24 h).
	CacheDir string
	Offline  bool
	TTL      time.Duration
	Now      func() time.Time
	// MaxRequests bounds the requests of one lookup (default 20, or 200
	// with a token).
	MaxRequests int
}

const defaultGitHub = "https://api.github.com"

var githubEcosystems = map[Ecosystem]string{NPM: "npm", PyPI: "pip", Go: "go", Packagist: "composer", RubyGems: "rubygems", Crates: "rust", Maven: "maven", NuGet: "nuget"}

type ghAdvisory struct {
	ID          string `json:"ghsa_id"`
	CVE         string `json:"cve_id"`
	Summary     string `json:"summary"`
	Description string `json:"description"`
	Type        string `json:"type"`
	Severity    string `json:"severity"`
	Withdrawn   string `json:"withdrawn_at"`
	HTML        string `json:"html_url"`
	Identifiers []struct {
		Value string `json:"value"`
	} `json:"identifiers"`
	References []string  `json:"references"`
	Updated    time.Time `json:"updated_at"`
	CWEs       []struct {
		ID string `json:"cwe_id"`
	} `json:"cwes"`
	CVSS struct {
		V3 ghCVSS `json:"cvss_v3"`
		V4 ghCVSS `json:"cvss_v4"`
	} `json:"cvss_severities"`
	Vulnerabilities []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Range     string   `json:"vulnerable_version_range"`
		Fixed     string   `json:"first_patched_version"`
		Functions []string `json:"vulnerable_functions"`
	} `json:"vulnerabilities"`
}

type ghCVSS struct {
	Vector string  `json:"vector_string"`
	Score  float64 `json:"score"`
}

type ghCached struct {
	Advisories []ghAdvisory `json:"advisories"`
	FetchedAt  time.Time    `json:"fetched_at"`
}

var errGitHubLimit = errors.New("GitHub's limit of requests an hour is reached")

func (g *GitHub) now() time.Time {
	if g.Now != nil {
		return g.Now()
	}
	return time.Now()
}

// Lookup implements Source. It asks for direct dependencies first, because
// the number of requests is limited.
func (g *GitHub) Lookup(ctx context.Context, pkgs []Package) (map[string][]Advisory, Stats, error) {
	out := map[string][]Advisory{}
	var st Stats
	cache := &OSV{CacheDir: g.CacheDir}
	ttl := g.TTL
	if ttl == 0 {
		ttl = 24 * time.Hour
	}
	budget := g.MaxRequests
	if budget == 0 {
		if budget = 20; g.Token != "" {
			budget = 200
		}
	}
	byEco := map[Ecosystem][]Package{}
	seen := map[string]bool{}
	for _, p := range pkgs {
		if p.Version == "" || p.Private || githubEcosystems[p.Ecosystem] == "" || p.Name == "stdlib" || strings.ContainsAny(p.Name+p.Version, ", \t&") || seen[p.Key()] {
			continue
		}
		seen[p.Key()] = true
		byEco[p.Ecosystem] = append(byEco[p.Ecosystem], p)
	}
	ecos := make([]string, 0, len(byEco))
	for e := range byEco {
		ecos = append(ecos, string(e))
	}
	sort.Strings(ecos)
	var stop error
	for _, e := range ecos {
		list := byEco[Ecosystem(e)]
		sort.SliceStable(list, func(i, j int) bool {
			if list[i].Direct != list[j].Direct {
				return list[i].Direct
			}
			return list[i].Name < list[j].Name
		})
		for len(list) > 0 {
			var specs []string
			n, size := 0, 0
			for n < len(list) && n < 100 && size < 5000 {
				s := list[n].Name + "@" + list[n].Version
				specs = append(specs, s)
				size += len(url.QueryEscape(s)) + 3
				n++
			}
			batch := list[:n]
			list = list[n:]
			key := e + "|" + strings.Join(specs, ",")
			var c ghCached
			at, ok := cache.ghRead(key, &c)
			fresh := ok && (g.Offline || g.now().Sub(at) < ttl)
			if !fresh && !g.Offline && stop == nil {
				adv, used, err := g.fetch(ctx, githubEcosystems[Ecosystem(e)], specs, budget)
				budget -= used
				if err != nil {
					stop = err
				} else {
					c = ghCached{Advisories: adv, FetchedAt: g.now()}
					cache.writeCache("github", key, c)
					fresh = true
				}
			}
			if !fresh && !ok {
				st.Unchecked += len(batch)
				continue
			}
			st.Checked += len(batch)
			for _, p := range batch {
				for i := range c.Advisories {
					if a, hit := c.Advisories[i].advisory(p); hit {
						out[p.Key()] = append(out[p.Key()], a)
					}
				}
			}
		}
	}
	if stop != nil {
		if ctx.Err() != nil {
			return nil, st, ctx.Err()
		}
		st.Notes = append(st.Notes, fmt.Sprintf("%d packages were not checked against GitHub's advisory list (%v). They were checked against OSV, which carries GitHub's reviewed advisories. Set GITHUB_TOKEN for a higher limit.", st.Unchecked, stop))
	}
	return out, st, nil
}

// ghRead reads a cached answer.
func (o *OSV) ghRead(key string, c *ghCached) (time.Time, bool) {
	_, ok := o.readCache("github", key, c)
	return c.FetchedAt, ok
}

func (g *GitHub) fetch(ctx context.Context, eco string, specs []string, budget int) (out []ghAdvisory, used int, err error) {
	base := strings.TrimRight(g.BaseURL, "/")
	if base == "" {
		base = defaultGitHub
	}
	next := base + "/advisories?per_page=100&ecosystem=" + eco + "&affects=" + url.QueryEscape(strings.Join(specs, ","))
	hc := g.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	for next != "" {
		if used >= budget {
			return nil, used, errGitHubLimit
		}
		used++
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, next, nil)
		if err != nil {
			return nil, used, err
		}
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
		req.Header.Set("User-Agent", "kestiro/"+core.Version)
		if g.Token != "" {
			req.Header.Set("Authorization", "Bearer "+g.Token)
		}
		resp, err := hc.Do(req)
		if err != nil {
			var ue *url.Error
			if errors.As(err, &ue) {
				err = ue.Err // the address holds all package names
			}
			return nil, used, err
		}
		b, rerr := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
		resp.Body.Close()
		switch {
		case resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests:
			return nil, used, errGitHubLimit
		case resp.StatusCode != http.StatusOK:
			return nil, used, fmt.Errorf("HTTP %d", resp.StatusCode)
		case rerr != nil:
			return nil, used, rerr
		}
		var page []ghAdvisory
		if err := json.Unmarshal(b, &page); err != nil {
			return nil, used, fmt.Errorf("read GitHub's answer: %w", err)
		}
		out = append(out, page...)
		next = nextLink(resp.Header.Get("Link"), base)
	}
	return out, used, nil
}

// nextLink reads the address of the next page; it has to be on the same host.
func nextLink(h, base string) string {
	for _, part := range strings.Split(h, ",") {
		u, rel, ok := strings.Cut(part, ";")
		u = strings.Trim(strings.TrimSpace(u), "<>")
		if ok && strings.Contains(rel, `rel="next"`) && strings.HasPrefix(u, base+"/") {
			return u
		}
	}
	return ""
}

func (v *ghAdvisory) advisory(p Package) (Advisory, bool) {
	a := Advisory{ID: v.ID, Summary: strings.TrimSpace(v.Summary), Details: strings.TrimSpace(v.Description), Modified: v.Updated, Malicious: v.Type == "malware"}
	if v.Withdrawn != "" {
		return a, false
	}
	hit := false
	for _, x := range v.Vulnerabilities {
		if x.Package.Ecosystem != githubEcosystems[p.Ecosystem] || graphKey(p.Ecosystem, x.Package.Name) != graphKey(p.Ecosystem, p.Name) || !inRange(p.Version, x.Range) {
			continue
		}
		hit = true
		if x.Fixed != "" {
			a.Fixed = appendUnique(a.Fixed, x.Fixed)
		}
		for _, f := range x.Functions {
			a.Symbols = appendUnique(a.Symbols, strings.TrimSuffix(f, "()"))
		}
	}
	if !hit {
		return a, false
	}
	a.Affects = func(version string) (hit bool, fix string) {
		for _, x := range v.Vulnerabilities {
			if x.Package.Ecosystem != githubEcosystems[p.Ecosystem] || graphKey(p.Ecosystem, x.Package.Name) != graphKey(p.Ecosystem, p.Name) || !inRange(version, x.Range) {
				continue
			}
			hit = true
			if x.Fixed != "" && (fix == "" || compareVersions(x.Fixed, fix) < 0) {
				fix = x.Fixed
			}
		}
		return hit, fix
	}
	for _, id := range v.Identifiers {
		if id.Value != v.ID {
			a.Aliases = appendUnique(a.Aliases, id.Value)
		}
	}
	for _, c := range v.CWEs {
		a.CWEs = append(a.CWEs, c.ID)
	}
	a.CVSS, a.Score = v.CVSS.V4.Vector, v.CVSS.V3.Score
	if a.CVSS == "" {
		a.CVSS = v.CVSS.V3.Vector
	}
	switch strings.ToLower(v.Severity) {
	case "critical":
		a.Severity = core.SevCritical
	case "high":
		a.Severity = core.SevHigh
	case "low":
		a.Severity = core.SevLow
	default:
		a.Severity = core.SevMedium
	}
	if a.Malicious {
		a.Severity = core.SevCritical
	}
	for _, r := range append([]string{v.HTML}, v.References...) {
		if r != "" && len(a.References) < 6 {
			a.References = appendUnique(a.References, r)
		}
	}
	return a, true
}

// inRange reads GitHub's ranges: ">= 2.0.0, < 2.1.1", "= 1.0", "<= 3".
func inRange(version, r string) bool {
	for _, part := range strings.Split(r, ",") {
		f := strings.Fields(part)
		if len(f) != 2 {
			if strings.TrimSpace(part) == "" {
				continue
			}
			return false
		}
		c := compareVersions(version, f[1])
		ok := false
		switch f[0] {
		case "<":
			ok = c < 0
		case "<=":
			ok = c <= 0
		case ">":
			ok = c > 0
		case ">=":
			ok = c >= 0
		case "=":
			ok = c == 0
		}
		if !ok {
			return false
		}
	}
	return true
}

// Sources asks several databases and joins their answers: one flaw is
// reported once, with the facts of all of them. The first one decides what
// counts as checked.
type Sources []Source

// Lookup implements Source.
func (ss Sources) Lookup(ctx context.Context, pkgs []Package) (map[string][]Advisory, Stats, error) {
	out := map[string][]Advisory{}
	var st Stats
	for i, s := range ss {
		got, one, err := s.Lookup(ctx, pkgs)
		if err != nil {
			if i > 0 && ctx.Err() == nil {
				st.Notes = append(st.Notes, fmt.Sprintf("One advisory list could not be read: %v", err))
				continue
			}
			return out, st, err
		}
		if i == 0 {
			st = one
		} else {
			st.Notes = append(st.Notes, one.Notes...)
		}
		for k, l := range got {
			out[k] = append(out[k], l...)
		}
	}
	for k, l := range out {
		out[k] = JoinAdvisories(l)
	}
	return out, st, nil
}

// JoinAdvisories joins records of the same flaw, such as a GHSA and a PYSEC
// or RUSTSEC record that name each other or the same CVE.
func JoinAdvisories(list []Advisory) []Advisory {
	owner := map[string]int{}
	var out []Advisory
	for _, a := range list {
		ids := append([]string{a.ID}, a.Aliases...)
		at := -1
		for _, id := range ids {
			if i, ok := owner[id]; ok {
				at = i
				break
			}
		}
		if at < 0 {
			at = len(out)
			out = append(out, a)
		} else {
			out[at] = joinTwo(out[at], a)
		}
		for _, id := range ids {
			if _, ok := owner[id]; !ok {
				owner[id] = at
			}
		}
	}
	return out
}

func joinTwo(a, b Advisory) Advisory {
	// Keep the record with the identifier people know, then fill its gaps.
	if !strings.HasPrefix(a.ID, "GHSA-") && strings.HasPrefix(b.ID, "GHSA-") {
		a, b = b, a
	}
	for _, id := range append([]string{b.ID}, b.Aliases...) {
		if id != a.ID {
			a.Aliases = appendUnique(append([]string{}, a.Aliases...), id)
		}
	}
	if a.Summary == "" {
		a.Summary = b.Summary
	}
	if a.Details == "" {
		a.Details = b.Details
	}
	if a.CVSS == "" || !strings.HasPrefix(a.CVSS, "CVSS:4.0/") && strings.HasPrefix(b.CVSS, "CVSS:4.0/") {
		a.CVSS = b.CVSS
	}
	if a.Score == 0 {
		a.Score = b.Score
	}
	if a.Severity == "" {
		a.Severity = b.Severity
	}
	if len(a.CWEs) == 0 {
		a.CWEs = b.CWEs
	}
	if len(a.Fixed) == 0 {
		a.Fixed = b.Fixed
	}
	if a.Affects == nil {
		a.Affects = b.Affects
	}
	for _, s := range b.Symbols {
		a.Symbols = appendUnique(append([]string{}, a.Symbols...), s)
	}
	if len(a.References) == 0 {
		a.References = b.References
	}
	if b.Malicious && !a.Malicious {
		a.Malicious, a.Severity = true, core.SevCritical
	}
	return a
}
