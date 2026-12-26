// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package deps

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

// Amazon reads the security notices of Amazon Linux from the package
// repository itself, the place that dnf and yum read them from. OSV does not
// carry them.
type Amazon struct {
	BaseURL  string // https://cdn.amazonlinux.com when empty
	HTTP     *http.Client
	CacheDir string
	Offline  bool
	Now      func() time.Time
}

type amazonNotice struct {
	ID       string   `json:"id"`
	Title    string   `json:"title"`
	Severity string   `json:"severity"`
	CVEs     []string `json:"cves,omitempty"`
	// Fixed maps a package name to the version with the fix.
	Fixed map[string]string `json:"fixed"`
}

type amazonCache struct {
	FetchedAt time.Time      `json:"fetched_at"`
	Notices   []amazonNotice `json:"notices"`
}

const amazonMaxList = 256 << 20

// Lookup finds the notices for installed packages. Their ecosystem is
// "Amazon Linux:2" or "Amazon Linux:2023".
func (a *Amazon) Lookup(ctx context.Context, pkgs []Package) (map[string][]Advisory, Stats, error) {
	var st Stats
	if len(pkgs) == 0 {
		return nil, st, nil
	}
	release := strings.TrimPrefix(string(pkgs[0].Ecosystem), "Amazon Linux:")
	notices, cached, err := a.notices(ctx, release)
	if err != nil {
		st.Unchecked = len(pkgs)
		st.Notes = append(st.Notes, fmt.Sprintf("The security notices of Amazon Linux %s could not be read (%v), so its %d packages were not checked.", release, err, len(pkgs)))
		return nil, st, nil
	}
	st.Checked = len(pkgs)
	if cached {
		st.FromCache = len(pkgs)
	}
	byName := map[string][]amazonNotice{}
	for _, n := range notices {
		for name := range n.Fixed {
			byName[name] = append(byName[name], n)
		}
	}
	out := map[string][]Advisory{}
	for _, p := range pkgs {
		for _, n := range byName[p.Name] {
			fix := n.Fixed[p.Name]
			if compareRPM(p.Version, fix) >= 0 {
				continue
			}
			adv := Advisory{ID: n.ID, Aliases: n.CVEs, Summary: n.Title, Severity: severityWord(n.Severity), Fixed: []string{fix}}
			if adv.Severity == "" {
				adv.Severity = core.SevMedium
			}
			page := "https://alas.aws.amazon.com/" + strings.Replace(n.ID, "ALAS2-", "AL2/ALAS2-", 1) + ".html"
			if release == "2023" {
				page = "https://alas.aws.amazon.com/AL2023/" + strings.Replace(n.ID, "ALAS2023-", "ALAS2023-", 1) + ".html"
			}
			adv.References = []string{page}
			out[p.Key()] = append(out[p.Key()], adv)
		}
	}
	return out, st, nil
}

func (a *Amazon) notices(ctx context.Context, release string) ([]amazonNotice, bool, error) {
	now := time.Now()
	if a.Now != nil {
		now = a.Now()
	}
	file := ""
	var old *amazonCache
	if a.CacheDir != "" {
		file = filepath.Join(a.CacheDir, "amazon", hashKey(release)+".json")
		if b, err := os.ReadFile(file); err == nil {
			var c amazonCache
			if json.Unmarshal(b, &c) == nil && len(c.Notices) > 0 {
				if a.Offline || now.Sub(c.FetchedAt) < 24*time.Hour {
					return c.Notices, true, nil
				}
				old = &c
			}
		}
	}
	if a.Offline {
		return nil, false, errNotCached
	}
	list, err := a.fetch(ctx, release)
	if err != nil {
		if old != nil {
			return old.Notices, true, nil
		}
		return nil, false, err
	}
	if file != "" {
		if b, err := json.Marshal(amazonCache{FetchedAt: now, Notices: list}); err == nil && os.MkdirAll(filepath.Dir(file), 0o700) == nil {
			if os.WriteFile(file+".tmp", b, 0o600) == nil {
				_ = os.Rename(file+".tmp", file)
			}
		}
	}
	return list, false, nil
}

func (a *Amazon) get(ctx context.Context, u string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "kestiro/"+core.Version)
	c := a.HTTP
	if c == nil {
		c = &http.Client{Timeout: 2 * time.Minute}
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, limit))
}

// fetch follows the same three files as the package manager: the list of
// mirrors, the index of the repository and the notices.
func (a *Amazon) fetch(ctx context.Context, release string) ([]amazonNotice, error) {
	base := strings.TrimRight(a.BaseURL, "/")
	if base == "" {
		base = "https://cdn.amazonlinux.com"
	}
	list := base + "/2/core/latest/x86_64/mirror.list"
	if release == "2023" {
		list = base + "/al2023/core/mirrors/latest/x86_64/mirror.list"
	}
	b, err := a.get(ctx, list, 1<<20)
	if err != nil {
		return nil, err
	}
	mirror := strings.TrimRight(strings.TrimSpace(strings.SplitN(string(b), "\n", 2)[0]), "/")
	from, err1 := url.Parse(base)
	to, err2 := url.Parse(mirror)
	if err1 != nil || err2 != nil || to.Scheme != from.Scheme || to.Host != from.Host {
		return nil, fmt.Errorf("the list of mirrors names another server")
	}
	if b, err = a.get(ctx, mirror+"/repodata/repomd.xml", 4<<20); err != nil {
		return nil, err
	}
	var md struct {
		Data []struct {
			Type     string `xml:"type,attr"`
			Location struct {
				Href string `xml:"href,attr"`
			} `xml:"location"`
		} `xml:"data"`
	}
	if err := xml.Unmarshal(b, &md); err != nil {
		return nil, err
	}
	for _, d := range md.Data {
		if d.Type != "updateinfo" || strings.Contains(d.Location.Href, ":") || strings.Contains(d.Location.Href, "..") {
			continue
		}
		if b, err = a.get(ctx, mirror+"/"+strings.TrimLeft(d.Location.Href, "/"), 64<<20); err != nil {
			return nil, err
		}
		return parseNotices(b)
	}
	return nil, fmt.Errorf("the repository has no list of notices")
}

func parseNotices(b []byte) ([]amazonNotice, error) {
	var r io.Reader = bytes.NewReader(b)
	if bytes.HasPrefix(b, []byte{0x1f, 0x8b}) {
		gz, err := gzip.NewReader(r)
		if err != nil {
			return nil, err
		}
		defer gz.Close()
		r = gz
	}
	dec := xml.NewDecoder(bufio.NewReader(io.LimitReader(r, amazonMaxList)))
	var out []amazonNotice
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		el, ok := tok.(xml.StartElement)
		if !ok || el.Name.Local != "update" {
			continue
		}
		var u struct {
			ID         string `xml:"id"`
			Title      string `xml:"title"`
			Severity   string `xml:"severity"`
			References []struct {
				ID   string `xml:"id,attr"`
				Type string `xml:"type,attr"`
			} `xml:"references>reference"`
			Packages []struct {
				Name    string `xml:"name,attr"`
				Epoch   string `xml:"epoch,attr"`
				Version string `xml:"version,attr"`
				Release string `xml:"release,attr"`
			} `xml:"pkglist>collection>package"`
		}
		if err := dec.DecodeElement(&u, &el); err != nil {
			return nil, err
		}
		n := amazonNotice{ID: u.ID, Title: strings.Join(strings.Fields(u.Title), " "), Severity: u.Severity, Fixed: map[string]string{}}
		for _, r := range u.References {
			if strings.HasPrefix(r.ID, "CVE-") {
				n.CVEs = appendUnique(n.CVEs, r.ID)
			}
		}
		for _, p := range u.Packages {
			v := p.Version + "-" + p.Release
			if p.Epoch != "" && p.Epoch != "0" {
				v = p.Epoch + ":" + v
			}
			if have := n.Fixed[p.Name]; p.Name != "" && (have == "" || compareRPM(v, have) > 0) {
				n.Fixed[p.Name] = v
			}
		}
		if n.ID != "" && len(n.Fixed) > 0 {
			out = append(out, n)
		}
	}
}

// severityWord reads the words that distributions use.
func severityWord(w string) core.Severity {
	switch strings.ToLower(strings.TrimSpace(w)) {
	case "critical":
		return core.SevCritical
	case "important", "high":
		return core.SevHigh
	case "moderate", "medium":
		return core.SevMedium
	case "low", "negligible", "untriaged":
		return core.SevLow
	}
	return ""
}
