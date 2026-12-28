// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package deps

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

// CMSAnswer is what the lists say about one installed part.
type CMSAnswer struct {
	Advisories []Advisory
	// Closed is the reason why the part was taken out of the official
	// directory, and ClosedForSecurity whether that was a security problem.
	Closed            string
	ClosedForSecurity bool
	// Fix is a version without the known flaws, when a list names one.
	Fix string
}

// CMSSource looks up parts of content management systems, keyed by
// CMSItem.Key().
type CMSSource interface {
	Check(ctx context.Context, items []CMSItem) (map[string]CMSAnswer, Stats)
}

// StaticCMS answers from a table.
type StaticCMS map[string]CMSAnswer

// Check implements CMSSource.
func (s StaticCMS) Check(_ context.Context, items []CMSItem) (map[string]CMSAnswer, Stats) {
	out := map[string]CMSAnswer{}
	for _, c := range items {
		if a, ok := s[c.Key()]; ok {
			out[c.Key()] = a
		}
	}
	return out, Stats{Checked: len(items)}
}

// CMSLists asks the public lists. No account is needed: the directory of
// WordPress.org, the American vulnerability database (NVD), the list of the
// Joomla project, and drupal.org through OSV. With a free Wordfence key the
// complete Wordfence list is used for WordPress instead of NVD.
type CMSLists struct {
	HTTP         *http.Client
	CacheDir     string
	Offline      bool
	OSV          Source
	WordfenceKey string
	NVDKey       string
	Progress     func(string)

	// Addresses, for tests.
	NVD, WordPress, Wordfence, Joomla, Drupal string
	// Window is the time in which NVD allows five questions, or 50 with a
	// key. The default is a little more than its 30 seconds.
	Window time.Duration
	Now    func() time.Time
}

const (
	cmsTTL = 48 * time.Hour
	// NVD allows a few questions in a window of time, more with a key. One
	// scan uses this many windows, about four minutes; the cache keeps the
	// answers for the next one.
	nvdWindows         = 8
	nvdBurst, nvdKeyed = 5, 45
)

func (l *CMSLists) burst() int {
	if l.NVDKey != "" {
		return nvdKeyed
	}
	return nvdBurst
}

// stored gives the file of the cache for an address, and the age of the
// answer in it when there is one.
func (l *CMSLists) stored(u string) (file string, age time.Duration, ok bool) {
	if l.CacheDir == "" {
		return "", 0, false
	}
	now := time.Now()
	if l.Now != nil {
		now = l.Now()
	}
	file = filepath.Join(l.CacheDir, "cms", hashKey(u))
	fi, err := os.Stat(file)
	if err != nil {
		return file, 0, false
	}
	return file, now.Sub(fi.ModTime()), true
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return strings.TrimRight(s, "/")
}

// fetch reads one address through the cache.
func (l *CMSLists) fetch(ctx context.Context, u string, header map[string]string, limit int64, wait func()) ([]byte, error) {
	file, age, ok := l.stored(u)
	if ok && (l.Offline || age < cmsTTL) {
		return os.ReadFile(file)
	}
	if l.Offline {
		return nil, errNotCached
	}
	if wait != nil {
		wait()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "kestiro/"+core.Version)
	for k, v := range header {
		req.Header.Set(k, v)
	}
	c := l.HTTP
	if c == nil {
		c = &http.Client{Timeout: 90 * time.Second}
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, plainNetError(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	if err != nil {
		return nil, plainNetError(err)
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNotFound {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if file != "" && os.MkdirAll(filepath.Dir(file), 0o700) == nil {
		if os.WriteFile(file+".tmp", b, 0o600) == nil {
			_ = os.Rename(file+".tmp", file)
		}
	}
	return b, nil
}

// plainNetError drops the address from a network error: it can hold a key.
func plainNetError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

type cmsRun struct {
	*CMSLists
	ctx     context.Context
	out     map[string]CMSAnswer
	st      Stats
	missed  map[string]string // list -> why it could not be read
	unclear int
	failed  map[string]bool // parts that such a list was asked about
	asked   []time.Time
	left    []CMSItem     // parts that the limit of questions left out
	old     int           // parts whose stored answer was due, but not renewed
	oldest  time.Duration // the age of the oldest of those answers
	broad   int
	newest  map[string]string // plugin -> version in the directory
}

// Check implements CMSSource.
func (l *CMSLists) Check(ctx context.Context, items []CMSItem) (map[string]CMSAnswer, Stats) {
	r := &cmsRun{CMSLists: l, ctx: ctx, out: map[string]CMSAnswer{}, missed: map[string]string{}, failed: map[string]bool{}, newest: map[string]string{}}
	by := map[string][]CMSItem{}
	for _, c := range items {
		by[c.System] = append(by[c.System], c)
	}
	if wp := by["WordPress"]; len(wp) > 0 {
		r.directory(wp)
		// The slow list is asked about outdated plugins first.
		sort.SliceStable(wp, func(i, j int) bool { return r.outdated(wp[i]) && !r.outdated(wp[j]) })
		if l.WordfenceKey == "" || !r.wordfence(wp) {
			r.nvd(wp)
		}
	}
	if d := by["Drupal"]; len(d) > 0 {
		r.drupal(d)
	}
	if j := by["Joomla"]; len(j) > 0 {
		r.joomla(j)
	}
	for _, c := range items {
		a := r.out[c.Key()]
		sort.SliceStable(a.Advisories, func(i, j int) bool { return a.Advisories[i].ID < a.Advisories[j].ID })
		r.out[c.Key()] = a
	}
	for list, why := range r.missed {
		r.st.Notes = append(r.st.Notes, fmt.Sprintf("%s could not be read (%s), so some plugins or modules were not checked completely.", list, why))
	}
	sort.Strings(r.st.Notes)
	left := len(r.left)
	if len(r.missed) > 0 {
		// Our own limit is not a list that did not answer. But with that list
		// more could have been checked, so these parts count as missed too.
		for _, c := range r.left {
			r.failed[c.Key()] = true
		}
	} else {
		r.st.Unchecked, r.st.Later = r.st.Unchecked+left, left
	}
	r.st.Unchecked += len(r.failed)
	limit := fmt.Sprintf("Kestiro asks the NVD list at most %d questions in one scan", nvdWindows*r.burst())
	if left > 0 {
		n := fmt.Sprintf("%s not looked up, because %s. The next scan on this computer asks about what is missing first and keeps the answers.", countParts(left, "was", "were"), limit)
		if r.NVDKey == "" {
			n += fmt.Sprintf(" With a free NVD key in NVD_API_KEY one scan can ask %d questions; a build machine that starts empty every time needs that, or Kestiro's cache folder kept between builds.", nvdWindows*nvdKeyed)
		} else {
			n += " A build machine that starts empty every time needs Kestiro's cache folder kept between builds, or a free Wordfence key in WORDFENCE_API_KEY."
		}
		r.st.Notes = append(r.st.Notes, n)
	}
	if r.old > 0 {
		r.st.Notes = append(r.st.Notes, fmt.Sprintf("%s checked with stored answers that are up to %d days old, because %s. The next scans renew them.", countParts(r.old, "was", "were"), int(r.oldest.Hours()/24), limit))
	}
	if r.unclear > 0 {
		r.st.Notes = append(r.st.Notes, fmt.Sprintf("%d advisories name an installed plugin or module without saying clearly which versions they mean; they were left out.", r.unclear))
	}
	if r.broad > 0 {
		r.st.Notes = append(r.st.Notes, fmt.Sprintf("%d plugins or modules have such a common name that the NVD list has more answers than one page; only the first page was read.", r.broad))
	}
	r.st.Checked = len(items) - r.st.Unchecked
	return r.out, r.st
}

func countParts(n int, one, many string) string {
	if n == 1 {
		return "1 plugin or module " + one
	}
	return fmt.Sprintf("%d plugins or modules %s", n, many)
}

// miss notes that a list could not be read, and the parts that were not
// checked completely without it.
func (r *cmsRun) miss(list string, err error, parts ...CMSItem) {
	r.missed[list] = err.Error()
	for _, c := range parts {
		r.failed[c.Key()] = true
	}
}

func (r *cmsRun) outdated(c CMSItem) bool {
	v := r.newest[c.Slug]
	return c.Type == "core" || v != "" && v != c.Version
}

func (r *cmsRun) add(c CMSItem, a Advisory) {
	ans := r.out[c.Key()]
	ids := map[string]bool{a.ID: true}
	for _, al := range a.Aliases {
		ids[al] = true
	}
	for _, have := range ans.Advisories { // lists name the same flaw differently
		if ids[have.ID] {
			return
		}
		for _, al := range have.Aliases {
			if ids[al] {
				return
			}
		}
	}
	ans.Advisories = append(ans.Advisories, a)
	r.out[c.Key()] = ans
}

// directory asks WordPress.org about closed plugins and about the version
// of WordPress itself.
func (r *cmsRun) directory(items []CMSItem) {
	base := orDefault(r.WordPress, "https://api.wordpress.org")
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)
	for _, c := range items {
		wg.Add(1)
		go func(c CMSItem) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			var ans CMSAnswer
			switch c.Type {
			case "core":
				b, err := r.fetch(r.ctx, base+"/core/stable-check/1.0/", nil, 4<<20, nil)
				if err != nil {
					mu.Lock()
					r.miss("The WordPress.org directory", err, c)
					mu.Unlock()
					return
				}
				var all map[string]string
				if json.Unmarshal(b, &all) != nil || all[c.Version] != "insecure" {
					return
				}
				ans.Fix = safeCore(all, c.Version)
				ans.Advisories = []Advisory{{ID: "WP-INSECURE-" + c.Version, Summary: "WordPress.org lists version " + c.Version + " as insecure", Severity: core.SevHigh,
					Fixed: []string{ans.Fix}, References: []string{"https://wordpress.org/download/releases/"}}}
			case "plugin":
				if !regexp.MustCompile(`^[\w\-]+$`).MatchString(c.Slug) {
					return
				}
				b, err := r.fetch(r.ctx, base+"/plugins/info/1.0/"+url.PathEscape(c.Slug)+".json", nil, 16<<20, nil)
				if err != nil {
					mu.Lock()
					r.miss("The WordPress.org directory", err, c)
					mu.Unlock()
					return
				}
				var p struct {
					Version    string `json:"version"`
					Closed     bool   `json:"closed"`
					Reason     string `json:"reason"`
					ReasonText string `json:"reason_text"`
				}
				if json.Unmarshal(b, &p) != nil {
					return
				}
				if !p.Closed {
					mu.Lock()
					r.newest[c.Slug] = p.Version
					mu.Unlock()
					return
				}
				if ans.Closed = p.ReasonText; ans.Closed == "" {
					ans.Closed = "no reason is given"
				}
				ans.ClosedForSecurity = p.Reason == "security-issue"
			default:
				return
			}
			mu.Lock()
			r.out[c.Key()] = ans
			mu.Unlock()
		}(c)
	}
	wg.Wait()
}

// safeCore picks the version to move to: the newest of the same line, or
// the newest of all.
func safeCore(all map[string]string, version string) string {
	line := strings.Join(strings.SplitN(version+".", ".", 3)[:2], ".")
	best, latest := "", ""
	for v, state := range all {
		if state == "latest" {
			latest = v
		}
		if state != "insecure" && (v == line || strings.HasPrefix(v, line+".")) && (best == "" || compareVersions(v, best) > 0) {
			best = v
		}
	}
	if best != "" {
		return best
	}
	return latest
}

type wordfenceEntry struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Software []struct {
		Type     string `json:"type"`
		Slug     string `json:"slug"`
		Affected map[string]struct {
			From          string `json:"from_version"`
			FromInclusive bool   `json:"from_inclusive"`
			To            string `json:"to_version"`
			ToInclusive   bool   `json:"to_inclusive"`
		} `json:"affected_versions"`
		Patched []string `json:"patched_versions"`
	} `json:"software"`
	Informational bool     `json:"informational"`
	References    []string `json:"references"`
	CWE           struct {
		ID int `json:"id"`
	} `json:"cwe"`
	CVSS struct {
		Vector string  `json:"vector"`
		Score  float64 `json:"score"`
		Rating string  `json:"rating"`
	} `json:"cvss"`
	CVE string `json:"cve"`
}

func (r *cmsRun) wordfence(items []CMSItem) bool {
	b, err := r.fetch(r.ctx, orDefault(r.Wordfence, "https://www.wordfence.com")+"/api/intelligence/v3/vulnerabilities/production",
		map[string]string{"Authorization": "Bearer " + r.WordfenceKey}, 512<<20, nil)
	var all map[string]wordfenceEntry
	if err == nil {
		err = json.Unmarshal(b, &all)
	}
	if err != nil {
		r.miss("The Wordfence list", err, items...)
		return false
	}
	want := map[string][]CMSItem{}
	for _, c := range items {
		want[c.Type+"|"+strings.ToLower(c.Slug)] = append(want[c.Type+"|"+strings.ToLower(c.Slug)], c)
	}
	for _, e := range all {
		if e.Informational {
			continue
		}
		for _, s := range e.Software {
			for _, c := range want[s.Type+"|"+strings.ToLower(s.Slug)] {
				hit := false
				for _, v := range s.Affected {
					low, high := compareVersions(c.Version, v.From), compareVersions(c.Version, v.To)
					hit = hit || (v.From == "*" || low > 0 || low == 0 && v.FromInclusive) && (v.To == "*" || high < 0 || high == 0 && v.ToInclusive)
				}
				if !hit {
					continue
				}
				a := Advisory{ID: e.CVE, Summary: e.Title, CVSS: e.CVSS.Vector, Score: e.CVSS.Score, Severity: severityWord(e.CVSS.Rating), Fixed: s.Patched, References: e.References}
				if a.ID == "" {
					a.ID = "WORDFENCE-" + e.ID
				}
				if e.CWE.ID > 0 {
					a.CWEs = []string{fmt.Sprintf("CWE-%d", e.CWE.ID)}
				}
				if len(a.References) > 6 {
					a.References = a.References[:6]
				}
				r.add(c, a)
			}
		}
	}
	return true
}

type nvdAnswer struct {
	Total           int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE nvdCVE `json:"cve"`
	} `json:"vulnerabilities"`
}

type nvdMetric struct {
	Data struct {
		Vector   string  `json:"vectorString"`
		Score    float64 `json:"baseScore"`
		Severity string  `json:"baseSeverity"`
	} `json:"cvssData"`
}

type nvdCVE struct {
	ID           string `json:"id"`
	Status       string `json:"vulnStatus"`
	Descriptions []struct {
		Lang  string `json:"lang"`
		Value string `json:"value"`
	} `json:"descriptions"`
	Metrics struct {
		V40 []nvdMetric `json:"cvssMetricV40"`
		V31 []nvdMetric `json:"cvssMetricV31"`
		V30 []nvdMetric `json:"cvssMetricV30"`
	} `json:"metrics"`
	Weaknesses []struct {
		Description []struct {
			Value string `json:"value"`
		} `json:"description"`
	} `json:"weaknesses"`
	Configurations []struct {
		Nodes []struct {
			Match []nvdMatch `json:"cpeMatch"`
		} `json:"nodes"`
	} `json:"configurations"`
	References []struct {
		URL string `json:"url"`
	} `json:"references"`
}

type nvdMatch struct {
	Vulnerable bool   `json:"vulnerable"`
	Criteria   string `json:"criteria"`
	StartIncl  string `json:"versionStartIncluding"`
	StartExcl  string `json:"versionStartExcluding"`
	EndExcl    string `json:"versionEndExcluding"`
	EndIncl    string `json:"versionEndIncluding"`
}

func (r *cmsRun) wait() {
	window, burst := r.Window, r.burst()
	if window == 0 {
		window = 31 * time.Second
	}
	if n := len(r.asked); n >= burst {
		if d := window - time.Since(r.asked[n-burst]); d > 0 {
			if r.Progress != nil && d > 5*time.Second {
				r.Progress(fmt.Sprintf("Waiting %.0f seconds, because the NVD list answers %d questions at a time", d.Seconds(), burst))
			}
			select {
			case <-time.After(d):
			case <-r.ctx.Done():
			}
		}
	}
	r.asked = append(r.asked, time.Now())
}

// plainName drops the advertising after a dash, colon or bracket.
func plainName(s string) string {
	return strings.Join(strings.Fields(nameNoise.ReplaceAllString(html.UnescapeString(s), "")), " ")
}

var nameNoise = regexp.MustCompile(`\s+(?:[–—|-]|&#8211;|&ndash;)\s.*$|\s*[:(].*$|[^\w\s.&'+-]`)

// nvdAddress is the question to the American database about one part, or ""
// when the part has no name to ask for.
func (r *cmsRun) nvdAddress(c CMSItem) string {
	q := url.Values{}
	coreCPE := map[string]string{"WordPress": "wordpress:wordpress", "Drupal": "drupal:drupal", "Joomla": `joomla:joomla\!`}[c.System]
	if c.Type == "core" {
		q.Set("cpeName", "cpe:2.3:a:"+coreCPE+":"+strings.ReplaceAll(c.Version, ":", "")+":*:*:*:*:*:*:*")
	} else {
		name := plainName(c.Name)
		if name == "" {
			return ""
		}
		q.Set("keywordSearch", name)
		q.Set("keywordExactMatch", "")
	}
	// The flag has no value.
	return orDefault(r.NVD, "https://services.nvd.nist.gov") + "/rest/json/cves/2.0?noRejected&" + strings.Replace(q.Encode(), "keywordExactMatch=&", "keywordExactMatch&", 1)
}

// nvd asks the American database about parts. Only some questions fit into
// one scan, so those without a stored answer come first, in the given order,
// and then the oldest answers are renewed. That way every part has its turn.
func (r *cmsRun) nvd(items []CMSItem) {
	type question struct {
		part CMSItem
		u    string
		age  time.Duration
		have bool
	}
	var list []question
	for _, c := range items {
		if u := r.nvdAddress(c); u != "" {
			_, age, ok := r.stored(u)
			list = append(list, question{c, u, age, ok})
		}
	}
	sort.SliceStable(list, func(i, j int) bool {
		if list[i].have != list[j].have {
			return !list[i].have
		}
		return list[i].age > list[j].age
	})
	for _, q := range list {
		r.nvdPart(q.part, q.u)
	}
}

// nvdPart asks about one part. The answers are sorted out here: the slug, the
// product name and the version must fit.
func (r *cmsRun) nvdPart(c CMSItem, u string) {
	var b []byte
	var err error
	file, age, have := r.stored(u)
	switch full := len(r.asked) >= nvdWindows*r.burst() && !r.Offline && r.ctx.Err() == nil; {
	case full && have && age >= cmsTTL:
		if b, err = os.ReadFile(file); err == nil {
			r.old++
			r.oldest = max(r.oldest, age)
		}
	case full && !have:
		r.left = append(r.left, c)
		return
	default:
		header := map[string]string{}
		if r.NVDKey != "" {
			header["apiKey"] = r.NVDKey
		}
		b, err = r.fetch(r.ctx, u, header, 128<<20, r.wait)
	}
	var ans nvdAnswer
	if err == nil && len(b) > 0 {
		err = json.Unmarshal(b, &ans)
	}
	if err != nil {
		r.miss("The NVD list", err, c)
		return
	}
	if ans.Total > len(ans.Vulnerabilities) {
		r.broad++
	}
	for _, v := range ans.Vulnerabilities {
		fits, fix, last, clear := v.CVE.affects(c)
		if !clear {
			r.unclear++
		}
		if !fits {
			continue
		}
		r.add(c, v.CVE.advisory(fix, last))
	}
}

var (
	slugInURL = regexp.MustCompile(`(?i)(?:wordpress\.org/(?:plugins|themes|support/plugin)/|plugins\.trac\.wordpress\.org/(?:browser|log)/|themes\.trac\.wordpress\.org/browser/|plugins\.svn\.wordpress\.org/|/wordpress-plugins/|/wordpress-themes/|/wordpress/(?:plugin|theme)/|/vulnerability/|new=\d+(?:%40|@)|old=\d+(?:%40|@)|changeset/\d+/)([a-z0-9][a-z0-9\-_]+)`)
	wpSubject = regexp.MustCompile(`(?i)^\s*The\s+(.+?)\s+(?:WordPress\s+(?:plugin|theme)|(?:plugin|theme)\s+for\s+WordPress)\b`)
	upToRe    = regexp.MustCompile(`(?i)\b(?:(?:versions?\s+)?up to,?\s+(?:and including,?\s+)?|(?:from\s+(?:n/a|\S+)\s+)?through\s+|<=\s*)(?:version\s+)?v?(\d[\w.\-]*\w|\d)`)
	fromRe    = regexp.MustCompile(`(?i)\bfrom\s+(?:version\s+)?v?(\d[\w.]*)\s+(?:through|before|to|up to)\b`)
	beforeRe  = regexp.MustCompile(`(?i)\b(?:before|prior to|<)\s*(?:version\s+)?v?(\d[\w.\-]*\w|\d)`)
	andLessRe = regexp.MustCompile(`(?i)\bv?(\d[\w.\-]*)\s+and\s+(?:below|earlier|prior|lower|previous|older)`)
)

// affects says whether the entry is about the part and its version. fix is
// the first version without the flaw, last the last one with it. clear is
// false when the entry is about the part, but gives no versions.
func (v *nvdCVE) affects(c CMSItem) (fits bool, fix, last string, clear bool) {
	names := map[string]bool{squash(c.Slug): true, squash(c.Name): true}
	if c.Alias != "" {
		names[squash(strings.TrimPrefix(strings.TrimPrefix(c.Alias, "com_"), "mod_"))] = true
	}
	about, ranged := c.Type == "core", false
	for _, conf := range v.Configurations {
		for _, n := range conf.Nodes {
			for _, m := range n.Match {
				p := splitCPE(m.Criteria)
				if !m.Vulnerable || len(p) < 11 {
					continue
				}
				if c.Type == "core" {
					if !strings.EqualFold(strings.Trim(p[4], `!\`), c.System) {
						continue
					}
				} else if !names[squash(p[4])] || !strings.EqualFold(strings.Trim(p[10], `!\`), c.System) {
					continue
				}
				about, ranged = true, true
				if m.StartIncl == "" && m.StartExcl == "" && m.EndExcl == "" && m.EndIncl == "" {
					// Old entries about a plugin name the whole system, all versions.
					if p[5] == "*" && c.Type != "core" || strings.EqualFold(p[5], c.Version) {
						fits, last = true, c.Version
					}
					continue
				}
				if (m.StartIncl == "" || compareVersions(c.Version, m.StartIncl) >= 0) && (m.StartExcl == "" || compareVersions(c.Version, m.StartExcl) > 0) &&
					(m.EndExcl == "" || compareVersions(c.Version, m.EndExcl) < 0) && (m.EndIncl == "" || compareVersions(c.Version, m.EndIncl) <= 0) {
					fits, fix, last = true, m.EndExcl, m.EndIncl
				}
			}
		}
	}
	if ranged || c.Type == "core" {
		return fits, fix, last, true
	}
	text := v.text()
	if !about && c.System == "WordPress" {
		for _, ref := range v.References {
			for _, m := range slugInURL.FindAllStringSubmatch(ref.URL, -1) {
				about = about || strings.EqualFold(m[1], c.Slug)
			}
		}
	}
	if m := wpSubject.FindStringSubmatch(text); m != nil && !about && c.System == "WordPress" {
		name := squash(html.UnescapeString(m[1]))
		about = name == squash(html.UnescapeString(c.Name)) || name == squash(plainName(c.Name))
	}
	if !about && c.System != "WordPress" { // the name stands in the text as the subject
		about = strings.Contains(strings.ToLower(text), strings.ToLower(c.System)) && regexp.MustCompile(`(?i)\b`+regexp.QuoteMeta(c.Name)+`\s+(?:extension|component|module|plugin|package|for\s+(?:joomla|drupal))`).MatchString(text)
	}
	if !about {
		return false, "", "", true
	}
	from := ""
	if m := fromRe.FindStringSubmatch(text); m != nil {
		from = m[1]
	}
	if from != "" && compareVersions(c.Version, from) < 0 {
		return false, "", "", true
	}
	for _, re := range []*regexp.Regexp{upToRe, andLessRe} {
		if m := re.FindStringSubmatch(text); m != nil {
			return compareVersions(c.Version, m[1]) <= 0, "", m[1], true
		}
	}
	if m := beforeRe.FindStringSubmatch(text); m != nil {
		return compareVersions(c.Version, m[1]) < 0, m[1], "", true
	}
	return false, "", "", false
}

func (v *nvdCVE) text() string {
	for _, d := range v.Descriptions {
		if d.Lang == "en" {
			return d.Value
		}
	}
	return ""
}

func splitCPE(s string) []string {
	var out []string
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '\\' && i+1 < len(s):
			i++
			b.WriteByte(s[i])
		case s[i] == ':':
			out = append(out, b.String())
			b.Reset()
		default:
			b.WriteByte(s[i])
		}
	}
	return append(out, b.String())
}

func (v *nvdCVE) advisory(fix, last string) Advisory {
	a := Advisory{ID: v.ID, Summary: strings.Join(strings.Fields(v.text()), " ")}
	if i := strings.Index(a.Summary, ". "); i > 40 {
		a.Summary = a.Summary[:i]
	}
	if fix != "" {
		a.Fixed = []string{fix}
	} else if last != "" {
		a.LastAffected = last
	}
	for _, list := range [][]nvdMetric{v.Metrics.V40, v.Metrics.V31, v.Metrics.V30} {
		if len(list) > 0 && a.CVSS == "" {
			a.CVSS, a.Score, a.Severity = list[0].Data.Vector, list[0].Data.Score, severityWord(list[0].Data.Severity)
		}
	}
	if a.Severity == "" {
		a.Severity = core.SevMedium
	}
	for _, w := range v.Weaknesses {
		for _, d := range w.Description {
			if strings.HasPrefix(d.Value, "CWE-") {
				a.CWEs = appendUnique(a.CWEs, d.Value)
			}
		}
	}
	a.References = []string{"https://nvd.nist.gov/vuln/detail/" + v.ID}
	return a
}

// drupal asks OSV for current modules, and drupal.org for those of Drupal 7.
func (r *cmsRun) drupal(items []CMSItem) {
	var ask []Package
	from := map[string]CMSItem{}
	for _, c := range items {
		if c.Type == "core" {
			if n := major(c.Version); n == "6" || n == "7" {
				r.drupalReleases(c, n+".x")
				continue
			}
			p := Package{Ecosystem: Packagist, Name: "drupal/core", Version: c.Version}
			ask, from[p.Key()] = append(ask, p), c
			continue
		}
		v, ok := drupalComposerVersion(c.Version)
		if !ok {
			r.drupalReleases(c, c.Version[:3])
			continue
		}
		p := Package{Ecosystem: Packagist, Name: "drupal/" + c.Slug, Version: v}
		ask, from[p.Key()] = append(ask, p), c
	}
	if len(ask) == 0 || r.OSV == nil {
		return
	}
	got, st, err := r.OSV.Lookup(r.ctx, ask)
	if err != nil {
		for _, p := range ask {
			r.miss("The Drupal list", err, from[p.Key()])
		}
	} else {
		r.st.Unchecked += st.Unchecked
	}
	r.st.Notes = append(r.st.Notes, st.Notes...)
	for _, p := range ask {
		for _, a := range got[p.Key()] {
			r.add(from[p.Key()], a)
		}
	}
}

// drupalReleases reads the release history that Drupal itself uses to warn
// about insecure versions.
func (r *cmsRun) drupalReleases(c CMSItem, line string) {
	b, err := r.fetch(r.ctx, orDefault(r.Drupal, "https://updates.drupal.org")+"/release-history/"+url.PathEscape(c.Slug)+"/"+line, nil, 32<<20, nil)
	var doc struct {
		Releases []struct {
			Version string `xml:"version"`
			Link    string `xml:"release_link"`
			Terms   []struct {
				Name  string `xml:"name"`
				Value string `xml:"value"`
			} `xml:"terms>term"`
		} `xml:"releases>release"`
	}
	if err == nil {
		err = xml.Unmarshal(b, &doc)
	}
	if err != nil {
		r.miss("The release history of drupal.org", err, c)
		return
	}
	insecure, fix := false, ""
	for _, rel := range doc.Releases { // newest first
		bad, security := false, false
		for _, t := range rel.Terms {
			bad = bad || t.Value == "Insecure"
			security = security || t.Value == "Security update"
		}
		if rel.Version == c.Version {
			insecure = bad
			break
		}
		if security && !bad {
			fix = rel.Version
		}
	}
	if !insecure {
		return
	}
	a := Advisory{ID: "DRUPAL-INSECURE-" + c.Slug, Summary: "drupal.org marks version " + c.Version + " as insecure", Severity: core.SevHigh,
		References: []string{"https://www.drupal.org/project/" + c.Slug + "/releases"}}
	if fix != "" {
		a.Fixed = []string{fix}
	}
	r.add(c, a)
}

type joomlaEntry struct {
	ID         string `json:"id"`
	Title      string `json:"title"`
	Status     string `json:"statusText"`
	Start      string `json:"start_version"`
	Vulnerable string `json:"vulnerable_version"`
	Patch      string `json:"patch_version"`
	Notice     string `json:"update_notice"`
	CVE        string `json:"cve_id"`
	Install    any    `json:"install_data"`
}

var (
	elementRe  = regexp.MustCompile(`\b((?:com|mod|plg|tpl|pkg)_\w+)`)
	versionRe  = regexp.MustCompile(`\d+(?:\.\d+)+`)
	titleEndRe = regexp.MustCompile(`(?i)\s*(?:,|\[|\(|\bversions?\b|\bpre\b|\bolder than\b|\bbefore\b|\bv?\d+(?:\.\d+)+).*$`)
)

// joomla reads the Vulnerable Extensions List of the Joomla project, and
// asks NVD for Joomla itself.
func (r *cmsRun) joomla(items []CMSItem) {
	b, err := r.fetch(r.ctx, orDefault(r.Joomla, "https://extensions.joomla.org")+"/index.php?option=com_vel&format=json", nil, 64<<20, nil)
	var doc struct {
		Data struct {
			Items []joomlaEntry `json:"items"`
		} `json:"data"`
	}
	if err == nil {
		err = json.Unmarshal(b, &doc)
	}
	if err != nil {
		for _, c := range items {
			if c.Type != "core" { // the list is about extensions
				r.miss("The list of the Joomla project", err, c)
			}
		}
	}
	r.nvd(items)
	for _, c := range items {
		if c.Type == "core" {
			continue
		}
		for _, e := range doc.Data.Items {
			if a, ok := e.affects(c); ok {
				r.add(c, a)
			}
		}
	}
}

func (e joomlaEntry) affects(c CMSItem) (Advisory, bool) {
	names := map[string]bool{squash(titleEndRe.ReplaceAllString(strings.Trim(strings.TrimSpace(e.Title), `"'`), "")): true}
	if m, ok := e.Install.(map[string]any); ok {
		if n, _ := m["name"].(string); n != "" {
			names[squash(n)] = true
		}
	}
	for _, m := range elementRe.FindAllString(e.Title, -1) {
		names[squash(m)] = true
	}
	delete(names, "")
	if !names[squash(c.Name)] && !names[squash(c.Slug)] {
		return Advisory{}, false
	}
	last := versionRe.FindString(e.Vulnerable)
	if last == "" {
		last = versionRe.FindString(e.Title)
	}
	fix := versionRe.FindString(e.Patch)
	switch {
	case fix != "" && compareVersions(c.Version, fix) >= 0:
		return Advisory{}, false
	case fix == "" && last == "" && e.Status != "Live":
		return Advisory{}, false
	case fix == "" && last != "" && compareVersions(c.Version, last) > 0:
		return Advisory{}, false
	}
	a := Advisory{ID: "JOOMLA-VEL-" + e.ID, Summary: strings.Join(strings.Fields(html.UnescapeString(e.Title)), " "), Severity: core.SevHigh, References: []string{"https://extensions.joomla.org/vulnerable-extensions/"}}
	if strings.HasPrefix(e.CVE, "CVE-") {
		a.Aliases = []string{e.CVE}
	}
	if fix != "" {
		a.Fixed = []string{fix}
	}
	return a, true
}
