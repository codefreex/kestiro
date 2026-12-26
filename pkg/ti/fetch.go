// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package ti

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

// Fetcher downloads live data from the public sources. Base URLs can be
// replaced (tests, mirrors).
type Fetcher struct {
	HTTP        *http.Client
	OSVURL      string
	GitHubURL   string
	KEVURL      string
	EPSSURL     string
	NVDURL      string
	GitHubToken string // sent only to GitHubURL
	NVDAPIKey   string // sent only to NVDURL
	UserAgent   string
	// Offline refuses every request (the --offline flag).
	Offline bool
}

// NewFetcher returns a fetcher for the public endpoints.
func NewFetcher() *Fetcher {
	return &Fetcher{
		HTTP:      &http.Client{Timeout: 60 * time.Second},
		OSVURL:    "https://api.osv.dev",
		GitHubURL: "https://api.github.com",
		KEVURL:    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
		EPSSURL:   "https://api.first.org/data/v1/epss",
		NVDURL:    "https://services.nvd.nist.gov/rest/json/cves/2.0",
		UserAgent: "kestiro/" + core.Version,
	}
}

// ErrOffline is returned when a fetch is attempted in offline mode.
var ErrOffline = core.Refused("offline mode is on, so no advisory source was contacted; import an offline bundle with kestiro coverage intel import")

func (f *Fetcher) do(ctx context.Context, method, u string, body []byte, hdr map[string]string) ([]byte, http.Header, error) {
	if f.Offline {
		return nil, nil, ErrOffline
	}
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("User-Agent", f.UserAgent)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	var resp *http.Response
	for attempt := 0; ; attempt++ {
		resp, err = f.HTTP.Do(req)
		if err == nil && (resp.StatusCode == 429 || resp.StatusCode >= 500) && attempt < 2 {
			resp.Body.Close()
			select {
			case <-ctx.Done():
				return nil, nil, ctx.Err()
			case <-time.After(time.Duration(attempt+1) * 2 * time.Second):
			}
			if body != nil {
				req.Body = io.NopCloser(bytes.NewReader(body))
			}
			continue
		}
		break
	}
	if err != nil {
		return nil, nil, fmt.Errorf("contact %s: %w", hostOf(u), err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxFeedBytes))
	if err != nil {
		return nil, nil, fmt.Errorf("read answer from %s: %w", hostOf(u), err)
	}
	if resp.StatusCode == 404 {
		return nil, resp.Header, errNotFoundHTTP
	}
	if resp.StatusCode/100 != 2 {
		return nil, resp.Header, fmt.Errorf("%s answered %s", hostOf(u), resp.Status)
	}
	return data, resp.Header, nil
}

var errNotFoundHTTP = errors.New("not found")

func hostOf(u string) string {
	if p, err := url.Parse(u); err == nil {
		return p.Host
	}
	return "the source"
}

// OSV queries OSV.dev for every component and downloads each advisory.
func (f *Fetcher) OSV(ctx context.Context, comps []Component) (*Feed, error) {
	type q struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Version   string `json:"version"`
		PageToken string `json:"page_token,omitempty"`
	}
	var queries []q
	seen := map[string]bool{}
	for _, c := range comps {
		k := c.Ecosystem + "|" + c.Name + "|" + c.Version
		if seen[k] {
			continue
		}
		seen[k] = true
		var x q
		x.Package.Name, x.Package.Ecosystem, x.Version = c.Name, c.Ecosystem, c.Version
		queries = append(queries, x)
	}
	ids := map[string]bool{}
	for len(queries) > 0 {
		n := min(len(queries), 1000)
		batch := queries[:n]
		queries = queries[n:]
		body, _ := json.Marshal(map[string]any{"queries": batch})
		data, _, err := f.do(ctx, http.MethodPost, strings.TrimRight(f.OSVURL, "/")+"/v1/querybatch", body, nil)
		if err != nil {
			return nil, err
		}
		var res struct {
			Results []struct {
				Vulns []struct {
					ID string `json:"id"`
				} `json:"vulns"`
				NextPageToken string `json:"next_page_token"`
			} `json:"results"`
		}
		if err := json.Unmarshal(data, &res); err != nil {
			return nil, fmt.Errorf("read OSV answer: %w", err)
		}
		for i, r := range res.Results {
			for _, v := range r.Vulns {
				ids[v.ID] = true
			}
			if r.NextPageToken != "" && i < len(batch) {
				next := batch[i]
				next.PageToken = r.NextPageToken
				queries = append(queries, next)
			}
		}
	}
	list := make([]string, 0, len(ids))
	for id := range ids {
		list = append(list, id)
	}
	sort.Strings(list)
	feed := &Feed{Source: SourceOSV}
	var mu sync.Mutex
	var firstErr error
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for _, id := range list {
		wg.Add(1)
		sem <- struct{}{}
		go func(id string) {
			defer wg.Done()
			defer func() { <-sem }()
			data, _, err := f.do(ctx, http.MethodGet, strings.TrimRight(f.OSVURL, "/")+"/v1/vulns/"+url.PathEscape(id), nil, nil)
			if err != nil {
				mu.Lock()
				if firstErr == nil && !errors.Is(err, errNotFoundHTTP) {
					firstErr = err
				}
				mu.Unlock()
				return
			}
			advs, err := parseOSV(data)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				return
			}
			feed.Advisories = append(feed.Advisories, advs...)
		}(id)
	}
	wg.Wait()
	if firstErr != nil {
		return nil, firstErr
	}
	sort.Slice(feed.Advisories, func(i, j int) bool { return feed.Advisories[i].ID < feed.Advisories[j].ID })
	return feed, nil
}

// githubEcosystem maps OSV ecosystem names to the GitHub API's.
func githubEcosystem(eco string) string {
	switch eco {
	case EcoNPM:
		return "npm"
	case EcoPyPI:
		return "pip"
	case EcoGo:
		return "go"
	case EcoCrates:
		return "rust"
	case EcoPackagist:
		return "composer"
	case EcoRubyGems:
		return "rubygems"
	case EcoMaven:
		return "maven"
	case EcoNuGet:
		return "nuget"
	}
	return ""
}

var linkNext = regexp.MustCompile(`<([^>]+)>;\s*rel="next"`)

// GitHub asks the GitHub Advisory Database about every component.
func (f *Fetcher) GitHub(ctx context.Context, comps []Component) (*Feed, error) {
	byEco := map[string][]string{}
	seen := map[string]bool{}
	for _, c := range comps {
		ge := githubEcosystem(c.Ecosystem)
		k := ge + "|" + c.Name + "@" + c.Version
		if ge == "" || seen[k] {
			continue
		}
		seen[k] = true
		byEco[ge] = append(byEco[ge], c.Name+"@"+c.Version)
	}
	base, err := url.Parse(strings.TrimRight(f.GitHubURL, "/"))
	if err != nil {
		return nil, err
	}
	hdr := map[string]string{"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
	if f.GitHubToken != "" {
		hdr["Authorization"] = "Bearer " + f.GitHubToken
	}
	feed := &Feed{Source: SourceGHSA}
	ecos := make([]string, 0, len(byEco))
	for e := range byEco {
		ecos = append(ecos, e)
	}
	sort.Strings(ecos)
	for _, eco := range ecos {
		pkgs := byEco[eco]
		for len(pkgs) > 0 {
			n := min(len(pkgs), 40)
			chunk := pkgs[:n]
			pkgs = pkgs[n:]
			v := url.Values{}
			v.Set("ecosystem", eco)
			v.Set("affects", strings.Join(chunk, ","))
			v.Set("per_page", "100")
			next := base.String() + "/advisories?" + v.Encode()
			for pages := 0; next != "" && pages < 50; pages++ {
				data, h, err := f.do(ctx, http.MethodGet, next, nil, hdr)
				if err != nil {
					return nil, err
				}
				advs, err := parseGHSA(data)
				if err != nil {
					return nil, err
				}
				feed.Advisories = append(feed.Advisories, advs...)
				next = ""
				if m := linkNext.FindStringSubmatch(h.Get("Link")); m != nil {
					// Follow only links on the same host, so the token never leaves GitHub.
					if nu, err := url.Parse(m[1]); err == nil && nu.Host == base.Host && nu.Scheme == base.Scheme {
						next = nu.String()
					}
				}
			}
		}
	}
	return feed, nil
}

// KEV downloads the CISA Known Exploited Vulnerabilities catalogue.
func (f *Fetcher) KEV(ctx context.Context) (*Feed, error) {
	data, _, err := f.do(ctx, http.MethodGet, f.KEVURL, nil, nil)
	if err != nil {
		return nil, err
	}
	k, err := parseKEV(data)
	if err != nil {
		return nil, err
	}
	return &Feed{Source: SourceKEV, KEV: k}, nil
}

// EPSS downloads scores for the given CVEs (100 per request).
func (f *Fetcher) EPSS(ctx context.Context, cves []string) (*Feed, error) {
	feed := &Feed{Source: SourceEPSS}
	cves = uniqStrings(cves)
	for len(cves) > 0 {
		n := min(len(cves), 100)
		chunk := cves[:n]
		cves = cves[n:]
		v := url.Values{}
		v.Set("cve", strings.Join(chunk, ","))
		data, _, err := f.do(ctx, http.MethodGet, f.EPSSURL+"?"+v.Encode(), nil, nil)
		if err != nil {
			return nil, err
		}
		es, err := parseEPSS(data)
		if err != nil {
			return nil, err
		}
		feed.EPSS = append(feed.EPSS, es...)
	}
	return feed, nil
}

// NVD downloads CVE records one by one, pacing requests to stay inside the
// public rate limit (5 requests per 30 seconds without an API key).
func (f *Fetcher) NVD(ctx context.Context, cves []string) (*Feed, error) {
	feed := &Feed{Source: SourceNVD}
	gap := 6 * time.Second
	hdr := map[string]string{}
	if f.NVDAPIKey != "" {
		hdr["apiKey"] = f.NVDAPIKey
		gap = 700 * time.Millisecond
	}
	if strings.HasPrefix(f.NVDURL, "http://127.0.0.1") || strings.HasPrefix(f.NVDURL, "http://localhost") {
		gap = 0 // test server
	}
	for i, cve := range uniqStrings(cves) {
		if i > 0 && gap > 0 {
			select {
			case <-ctx.Done():
				return feed, ctx.Err()
			case <-time.After(gap):
			}
		}
		data, _, err := f.do(ctx, http.MethodGet, f.NVDURL+"?cveId="+url.QueryEscape(cve), nil, hdr)
		if err != nil {
			if errors.Is(err, errNotFoundHTTP) {
				continue
			}
			return feed, err
		}
		advs, err := parseNVD(data)
		if err != nil {
			return feed, err
		}
		feed.Advisories = append(feed.Advisories, advs...)
	}
	return feed, nil
}

// SyncResult is the outcome of one source during a sync.
type SyncResult struct {
	Source  string       `json:"source"`
	Skipped string       `json:"skipped,omitempty"`
	Error   string       `json:"error,omitempty"`
	Stats   *IngestStats `json:"stats,omitempty"`
}

// SyncOptions choose what a sync fetches.
type SyncOptions struct {
	// NVDLimit caps how many CVEs are fetched from NVD per sync (it is slow
	// without an API key). 0 skips NVD.
	NVDLimit int
}

// Sync fetches every enabled source for the components and stores the
// results. A failing source is recorded and the others still run.
func (d *DB) Sync(ctx context.Context, f *Fetcher, comps []Component, o SyncOptions) []SyncResult {
	var out []SyncResult
	run := func(name string, get func() (*Feed, error)) {
		on, err := d.SourceEnabled(ctx, name)
		if err != nil {
			out = append(out, SyncResult{Source: name, Error: err.Error()})
			return
		}
		if !on {
			out = append(out, SyncResult{Source: name, Skipped: "turned off"})
			return
		}
		feed, err := get()
		if err != nil {
			d.MarkSyncError(ctx, name, err.Error())
			out = append(out, SyncResult{Source: name, Error: err.Error()})
			return
		}
		st, err := d.Ingest(ctx, feed)
		if err != nil {
			out = append(out, SyncResult{Source: name, Error: err.Error()})
			return
		}
		out = append(out, SyncResult{Source: name, Stats: st})
	}
	if len(comps) == 0 {
		out = append(out, SyncResult{Source: SourceOSV, Skipped: "no dependencies found"}, SyncResult{Source: SourceGHSA, Skipped: "no dependencies found"})
	} else {
		run(SourceOSV, func() (*Feed, error) { return f.OSV(ctx, comps) })
		run(SourceGHSA, func() (*Feed, error) { return f.GitHub(ctx, comps) })
	}
	run(SourceKEV, func() (*Feed, error) { return f.KEV(ctx) })
	// Scores and NVD details only for CVEs that touch these components.
	var cves, needDetail []string
	for _, c := range comps {
		advs, err := d.ForPackage(ctx, c.Ecosystem, c.Name)
		if err != nil {
			continue
		}
		for _, a := range advs {
			if hit, _ := a.Affects(c.Ecosystem, c.Name, c.Version); hit {
				cves = append(cves, a.CVEs()...)
				if a.CVSSScore == 0 {
					needDetail = append(needDetail, a.CVEs()...)
				}
			}
		}
	}
	cves = uniqStrings(cves)
	if len(cves) > 0 {
		run(SourceEPSS, func() (*Feed, error) { return f.EPSS(ctx, cves) })
	} else {
		out = append(out, SyncResult{Source: SourceEPSS, Skipped: "no matching CVEs to score"})
	}
	needDetail = uniqStrings(needDetail)
	if o.NVDLimit > 0 && len(needDetail) > 0 {
		if len(needDetail) > o.NVDLimit {
			needDetail = needDetail[:o.NVDLimit]
		}
		run(SourceNVD, func() (*Feed, error) { return f.NVD(ctx, needDetail) })
	} else {
		out = append(out, SyncResult{Source: SourceNVD, Skipped: "not needed for this sync"})
	}
	d.rescore(ctx)
	return out
}
