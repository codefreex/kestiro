// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package deps

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

// Info is what a public registry knows about a package name.
type Info struct {
	Exists bool `json:"exists"`
	// First is when the name was first published; zero when the registry
	// does not say.
	First    time.Time `json:"first,omitempty"`
	Versions int       `json:"versions,omitempty"`
	// Blocked is true for a name the registry took down as malicious.
	Blocked bool `json:"blocked,omitempty"`
}

// Registry answers whether a package name is known.
type Registry interface {
	Info(ctx context.Context, eco Ecosystem, name string) (Info, error)
}

// StaticRegistry is an in-memory Registry for tests; a name that is not in
// it does not exist.
type StaticRegistry map[string]Info

// Info implements Registry.
func (s StaticRegistry) Info(_ context.Context, eco Ecosystem, name string) (Info, error) {
	return s[string(eco)+"|"+name], nil
}

// PublicRegistries asks the public package registries, with a file cache.
type PublicRegistries struct {
	HTTP     *http.Client
	CacheDir string
	Offline  bool
	Now      func() time.Time
	// Hosts replaces the address of a registry (tests).
	Hosts map[Ecosystem]string
}

var registryHosts = map[Ecosystem]string{
	NPM: "https://registry.npmjs.org", PyPI: "https://pypi.org", Crates: "https://crates.io", RubyGems: "https://rubygems.org",
	Packagist: "https://repo.packagist.org", NuGet: "https://api.nuget.org", Maven: "https://repo1.maven.org", Go: "https://proxy.golang.org",
}

// ErrNotAsked is returned offline for a name that is not in the cache.
var ErrNotAsked = errors.New("not asked, because Kestiro is offline")

type infoCache struct {
	Info Info      `json:"info"`
	At   time.Time `json:"at"`
}

func (r *PublicRegistries) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// Info implements Registry. Old names stay in the cache for 30 days, young
// or missing ones for an hour.
func (r *PublicRegistries) Info(ctx context.Context, eco Ecosystem, name string) (Info, error) {
	cache := &OSV{CacheDir: r.CacheDir}
	key := string(eco) + "|" + name
	var c infoCache
	_, ok := cache.readCache("registry", key, &c)
	age := r.now().Sub(c.At)
	if ok && (r.Offline || age < time.Hour || c.Info.Exists && !c.Info.First.IsZero() && r.now().Sub(c.Info.First) > 180*24*time.Hour && age < 30*24*time.Hour) {
		return c.Info, nil
	}
	if r.Offline {
		return Info{}, ErrNotAsked
	}
	in, err := r.ask(ctx, eco, name)
	if err != nil {
		if ok {
			return c.Info, nil
		}
		return Info{}, err
	}
	cache.writeCache("registry", key, infoCache{Info: in, At: r.now()})
	return in, nil
}

func (r *PublicRegistries) get(ctx context.Context, u string, v any) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("User-Agent", "kestiro/"+core.Version)
	hc := r.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone:
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		return false, nil
	case resp.StatusCode != http.StatusOK:
		return false, fmt.Errorf("the registry answered HTTP %d", resp.StatusCode)
	}
	body := io.LimitReader(resp.Body, 128<<20)
	if x, ok := v.(*mavenMeta); ok {
		return true, xml.NewDecoder(body).Decode(x)
	}
	return true, json.NewDecoder(body).Decode(v)
}

type mavenMeta struct {
	Versions []string `xml:"versioning>versions>version"`
	Updated  string   `xml:"versioning>lastUpdated"`
}

func earlier(a, b time.Time) time.Time {
	if a.IsZero() || !b.IsZero() && b.Before(a) {
		return b
	}
	return a
}

func (r *PublicRegistries) ask(ctx context.Context, eco Ecosystem, name string) (Info, error) {
	host := r.Hosts[eco]
	if host == "" {
		host = registryHosts[eco]
	}
	var in Info
	var err error
	switch eco {
	case NPM:
		p := url.PathEscape(name)
		if strings.HasPrefix(name, "@") {
			p = strings.Replace(name, "/", "%2f", 1)
		}
		var d struct {
			Time     map[string]any             `json:"time"`
			Versions map[string]json.RawMessage `json:"versions"`
			Tags     map[string]string          `json:"dist-tags"`
		}
		if in.Exists, err = r.get(ctx, host+"/"+p, &d); err != nil {
			return in, err
		}
		if s, ok := d.Time["created"].(string); ok {
			in.First, _ = time.Parse(time.RFC3339Nano, s)
		}
		in.Versions = len(d.Versions)
		// npm replaces a package it takes down with a holding package.
		for v := range d.Versions {
			if strings.HasSuffix(v, "-security") && len(d.Versions) == 1 {
				in.Blocked = true
			}
		}
		if in.Versions == 0 && d.Time["unpublished"] != nil {
			in.Exists = false
		}
	case PyPI:
		var d struct {
			Releases map[string][]struct {
				At time.Time `json:"upload_time_iso_8601"`
			} `json:"releases"`
		}
		if in.Exists, err = r.get(ctx, host+"/pypi/"+url.PathEscape(normalizePyPI(name))+"/json", &d); err != nil {
			return in, err
		}
		in.Versions = len(d.Releases)
		for _, l := range d.Releases {
			for _, f := range l {
				in.First = earlier(in.First, f.At)
			}
		}
	case Crates:
		var d struct {
			Crate struct {
				At time.Time `json:"created_at"`
			} `json:"crate"`
			Versions []struct{} `json:"versions"`
		}
		if in.Exists, err = r.get(ctx, host+"/api/v1/crates/"+url.PathEscape(name), &d); err != nil {
			return in, err
		}
		in.First, in.Versions = d.Crate.At, len(d.Versions)
	case RubyGems:
		var d []struct {
			At time.Time `json:"created_at"`
		}
		if in.Exists, err = r.get(ctx, host+"/api/v1/versions/"+url.PathEscape(name)+".json", &d); err != nil {
			return in, err
		}
		in.Versions = len(d)
		for _, v := range d {
			in.First = earlier(in.First, v.At)
		}
	case Packagist:
		var d struct {
			Packages map[string][]struct {
				At string `json:"time"`
			} `json:"packages"`
		}
		if in.Exists, err = r.get(ctx, host+"/p2/"+strings.ToLower(name)+".json", &d); err != nil {
			return in, err
		}
		for _, l := range d.Packages {
			in.Versions = len(l)
			for _, v := range l {
				if at, err := time.Parse(time.RFC3339, v.At); err == nil {
					in.First = earlier(in.First, at)
				}
			}
		}
		if in.Exists && in.Versions == 0 { // only branches, or marked as removed
			in.Exists, err = r.get(ctx, host+"/p2/"+strings.ToLower(name)+"~dev.json", &d)
		}
	case NuGet:
		var d struct {
			Count int `json:"count"`
			Items []struct {
				Count int `json:"count"`
				Items []struct {
					Entry struct {
						At time.Time `json:"published"`
					} `json:"catalogEntry"`
				} `json:"items"`
			} `json:"items"`
		}
		if in.Exists, err = r.get(ctx, host+"/v3/registration5-gz-semver2/"+url.PathEscape(strings.ToLower(name))+"/index.json", &d); err != nil {
			return in, err
		}
		for _, pg := range d.Items {
			in.Versions += pg.Count
			for _, v := range pg.Items {
				if v.Entry.At.Year() > 1900 { // 1900 marks a hidden version
					in.First = earlier(in.First, v.Entry.At)
				}
			}
		}
	case Maven:
		g, a, _ := strings.Cut(name, ":")
		p := "/" + strings.ReplaceAll(g, ".", "/") + "/" + a + "/maven-metadata.xml"
		var d mavenMeta
		if in.Exists, err = r.get(ctx, host+"/maven2"+p, &d); err == nil && !in.Exists && r.Hosts[Maven] == "" {
			in.Exists, err = r.get(ctx, "https://dl.google.com/dl/android/maven2"+p, &d) // Android's own packages
		}
		if err != nil {
			return in, err
		}
		if in.Versions = len(d.Versions); in.Versions == 1 && len(d.Updated) >= 8 {
			in.First, _ = time.Parse("20060102", d.Updated[:8])
		}
	case Go:
		var d struct{ Time time.Time }
		var esc strings.Builder
		for _, c := range name { // capital letters are written as !c
			if c >= 'A' && c <= 'Z' {
				esc.WriteByte('!')
				c += 'a' - 'A'
			}
			esc.WriteRune(c)
		}
		in.Exists, err = r.get(ctx, host+"/"+esc.String()+"/@latest", &d)
		// The proxy gives only the newest version, so the age is not known.
		in.Versions = 1
	default:
		return in, fmt.Errorf("no registry for %s", eco)
	}
	return in, err
}

// Name is one direct dependency with what its registry says.
type Name struct {
	Declared
	Info Info
	// Known is false when the registry could not be asked.
	Known bool
}

// maxNames bounds how many names one scan asks about.
const maxNames = 400

// CheckNames asks the registries about direct dependencies. Widely used
// names are not asked about. It returns how many could not be checked.
func CheckNames(ctx context.Context, reg Registry, list []Declared) (out []Name, unchecked int, last error) {
	var todo []Declared
	seen := map[string]int{}
	for _, d := range list {
		n := strings.ToLower(d.Name)
		if d.Private || popularSet[d.Ecosystem][n] {
			continue
		}
		todo = append(todo, d)
	}
	if len(todo) > maxNames {
		unchecked = len(todo) - maxNames
		todo = todo[:maxNames]
	}
	type answer struct {
		in  Info
		err error
	}
	var keys []Declared
	for _, d := range todo {
		k := string(d.Ecosystem) + "|" + d.Name
		if _, ok := seen[k]; !ok {
			seen[k] = len(keys)
			keys = append(keys, d)
		}
	}
	got := make([]answer, len(keys))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for i, d := range keys {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			got[i].in, got[i].err = reg.Info(ctx, d.Ecosystem, d.Name)
		}()
	}
	wg.Wait()
	for _, d := range todo {
		a := got[seen[string(d.Ecosystem)+"|"+d.Name]]
		if a.err != nil {
			unchecked++
			last = a.err
		}
		out = append(out, Name{Declared: d, Info: a.in, Known: a.err == nil})
	}
	return out, unchecked, last
}
