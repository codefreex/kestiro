// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package pkgfw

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
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

// Default upstream registries.
const (
	DefaultNPM       = "https://registry.npmjs.org"
	DefaultPyPI      = "https://pypi.org"
	DefaultPyPIFiles = "https://files.pythonhosted.org"
	DefaultGo        = "https://proxy.golang.org"
	DefaultMaven     = "https://repo.maven.apache.org/maven2"
	DefaultCrates    = "https://crates.io"
	DefaultPackagist = "https://repo.packagist.org"
)

const (
	maxMetadata = 128 << 20
	cacheTTL    = 5 * time.Minute
	maxCached   = 512
	simpleJSON  = "application/vnd.pypi.simple.v1+json"
)

// ErrMissing is returned when the registry has no such package.
var ErrMissing = errors.New("package not found on the registry")

// Registry fetches package metadata from upstream registries and caches
// it for a few minutes.
type Registry struct {
	NPM       string
	PyPI      string
	PyPIFiles string
	Go        string
	Maven     string
	Crates    string
	Packagist string
	Client    *http.Client

	mu    sync.Mutex
	cache map[string]cached
}

type cached struct {
	at  time.Time
	val any
}

// NewRegistry uses the public registries unless overridden.
func NewRegistry(npm, pypi, files string) *Registry {
	if npm == "" {
		npm = DefaultNPM
	}
	if pypi == "" {
		pypi = DefaultPyPI
	}
	if files == "" {
		files = DefaultPyPIFiles
	}
	return &Registry{NPM: strings.TrimRight(npm, "/"), PyPI: strings.TrimRight(pypi, "/"),
		PyPIFiles: strings.TrimRight(files, "/"), Go: DefaultGo, Maven: DefaultMaven,
		Crates: DefaultCrates, Packagist: DefaultPackagist,
		Client: &http.Client{Timeout: 60 * time.Second},
		cache:  map[string]cached{}}
}

func (r *Registry) get(key string) (any, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	c, ok := r.cache[key]
	if !ok || time.Since(c.at) > cacheTTL {
		return nil, false
	}
	return c.val, true
}

func (r *Registry) put(key string, v any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.cache) >= maxCached {
		for k, c := range r.cache {
			if time.Since(c.at) > cacheTTL || len(r.cache) >= maxCached {
				delete(r.cache, k)
			}
		}
	}
	r.cache[key] = cached{at: time.Now(), val: v}
}

func (r *Registry) fetch(ctx context.Context, u, accept string, auth string) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", "kestiro-pkgfw/"+core.Version)
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	resp, err := r.Client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("reach the registry: %w", scrub(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, resp.StatusCode, ErrMissing
	}
	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode, fmt.Errorf("the registry answered %s", resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxMetadata+1))
	if err != nil {
		return nil, resp.StatusCode, fmt.Errorf("read registry answer: %w", err)
	}
	if len(b) > maxMetadata {
		return nil, resp.StatusCode, errors.New("the registry answer is too large")
	}
	return b, resp.StatusCode, nil
}

// authKey keeps cached answers for different credentials apart.
func authKey(auth string) string {
	if auth == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(auth))
	return "|" + hex.EncodeToString(sum[:8])
}

func scrub(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

// ---------------------------------------------------------------------------
// npm

// Packument is an npm package document, kept as generic JSON so fields
// Kestiro does not know about pass through unchanged.
type Packument struct {
	Raw map[string]any
}

// NPMPath is the registry path of a package name (scoped names keep the
// encoded slash: /@scope%2fname).
func NPMPath(name string) string {
	if strings.HasPrefix(name, "@") {
		return "/" + strings.Replace(name, "/", "%2f", 1)
	}
	return "/" + url.PathEscape(name)
}

// NPMPackument fetches the full document for a package.
func (r *Registry) NPMPackument(ctx context.Context, name, auth string) (*Packument, error) {
	key := "npm|" + name + authKey(auth)
	if v, ok := r.get(key); ok {
		return v.(*Packument), nil
	}
	b, _, err := r.fetch(ctx, r.NPM+NPMPath(name), "application/json", auth)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var raw map[string]any
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("read the package document for %s: %w", name, err)
	}
	p := &Packument{Raw: raw}
	r.put(key, p)
	return p, nil
}

// Versions returns the version documents keyed by version.
func (p *Packument) Versions() map[string]map[string]any {
	out := map[string]map[string]any{}
	vs, _ := p.Raw["versions"].(map[string]any)
	for k, v := range vs {
		if m, ok := v.(map[string]any); ok {
			out[k] = m
		}
	}
	return out
}

// Published returns when a version was published.
func (p *Packument) Published(v string) *time.Time {
	tm, _ := p.Raw["time"].(map[string]any)
	s, _ := tm[v].(string)
	if s == "" {
		return nil
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return nil
	}
	return &t
}

// DistTags returns the dist-tags map.
func (p *Packument) DistTags() map[string]string {
	out := map[string]string{}
	dt, _ := p.Raw["dist-tags"].(map[string]any)
	for k, v := range dt {
		if s, ok := v.(string); ok {
			out[k] = s
		}
	}
	return out
}

// HasInstallScript reports whether a version runs code when installed.
func HasInstallScript(doc map[string]any) bool {
	if b, ok := doc["hasInstallScript"].(bool); ok && b {
		return true
	}
	scripts, _ := doc["scripts"].(map[string]any)
	for _, k := range []string{"preinstall", "install", "postinstall"} {
		if s, ok := scripts[k].(string); ok && strings.TrimSpace(s) != "" {
			return true
		}
	}
	return false
}

// NPMPackage builds the Package for one version from its document.
func (p *Packument) NPMPackage(name, version string) Package {
	pkg := Package{Ecosystem: NPM, Name: name, Version: version, PublishedAt: p.Published(version)}
	if doc, ok := p.Versions()[version]; ok {
		pkg.HasInstallScript = HasInstallScript(doc)
	}
	return pkg
}

// Resolve turns a tag or empty string into a version (latest by default).
func (p *Packument) Resolve(v string) string {
	if v == "" {
		v = "latest"
	}
	if _, ok := p.Versions()[v]; ok {
		return v
	}
	if t, ok := p.DistTags()[v]; ok {
		return t
	}
	return ""
}

// sortVersions sorts versions oldest first (unreadable ones at the start).
func sortVersions(eco string, vs []string) {
	sort.SliceStable(vs, func(i, j int) bool {
		c, ok := Compare(eco, vs[i], vs[j])
		if !ok {
			return vs[i] < vs[j]
		}
		return c < 0
	})
}

// ---------------------------------------------------------------------------
// PyPI

// SimpleProject is a PyPI project page from the JSON simple API (PEP 691,
// with upload times from PEP 700), kept as generic JSON.
type SimpleProject struct {
	Raw map[string]any
}

// SimpleFiles returns the file entries.
func (s *SimpleProject) SimpleFiles() []map[string]any {
	var out []map[string]any
	fs, _ := s.Raw["files"].([]any)
	for _, f := range fs {
		if m, ok := f.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

// PyPIProject fetches a project page.
func (r *Registry) PyPIProject(ctx context.Context, name, auth string) (*SimpleProject, error) {
	n := NormalizeName(PyPI, name)
	key := "pypi|" + n + authKey(auth)
	if v, ok := r.get(key); ok {
		return v.(*SimpleProject), nil
	}
	b, _, err := r.fetch(ctx, r.PyPI+"/simple/"+url.PathEscape(n)+"/", simpleJSON, auth)
	if err != nil {
		return nil, err
	}
	var raw map[string]any
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, fmt.Errorf("the index did not answer in the JSON simple format for %s: %w", name, err)
	}
	s := &SimpleProject{Raw: raw}
	r.put(key, s)
	return s, nil
}

var (
	reWheel = regexp.MustCompile(`^([A-Za-z0-9](?:[A-Za-z0-9._]*[A-Za-z0-9])?)-([^-]+)(?:-\d[^-]*)?-[^-]+-[^-]+-[^-]+\.whl$`)
	reSdist = regexp.MustCompile(`^(.+)-([0-9][^-]*?)(?:\.tar\.gz|\.tar\.bz2|\.tgz|\.zip|\.tar\.xz|\.tar)$`)
	reEgg   = regexp.MustCompile(`^([A-Za-z0-9_.]+)-([0-9][^-]*?)(?:-py[0-9.]+)?(?:-[^.]+)?\.egg$`)
)

// FileVersion reads the project and version from a distribution file name.
func FileVersion(filename string) (project, version string, ok bool) {
	for _, re := range []*regexp.Regexp{reWheel, reSdist, reEgg} {
		if m := re.FindStringSubmatch(filename); m != nil {
			return m[1], m[2], true
		}
	}
	return "", "", false
}

// VersionInfo summarises a project's versions: earliest upload time and
// whether every file is yanked.
type VersionInfo struct {
	Uploaded *time.Time
	Yanked   bool
}

// Versions groups the project's files by version.
func (s *SimpleProject) Versions() map[string]*VersionInfo {
	out := map[string]*VersionInfo{}
	for _, f := range s.SimpleFiles() {
		fn, _ := f["filename"].(string)
		_, v, ok := FileVersion(fn)
		if !ok {
			continue
		}
		vi := out[v]
		if vi == nil {
			vi = &VersionInfo{Yanked: true}
			out[v] = vi
		}
		if ut, _ := f["upload-time"].(string); ut != "" {
			if t, err := time.Parse(time.RFC3339Nano, ut); err == nil && (vi.Uploaded == nil || t.Before(*vi.Uploaded)) {
				vi.Uploaded = &t
			}
		}
		if y, ok := f["yanked"]; !ok || y == false || y == nil {
			vi.Yanked = false
		}
	}
	return out
}

// PyPIPackage builds the Package for one version.
func (s *SimpleProject) PyPIPackage(name, version string) Package {
	pkg := Package{Ecosystem: PyPI, Name: name, Version: version}
	for v, vi := range s.Versions() {
		if SameVersion(PyPI, v, version) {
			pkg.PublishedAt = vi.Uploaded
		}
	}
	return pkg
}

// Latest is the highest version that is not yanked or a pre-release.
func (s *SimpleProject) Latest() string {
	var vs []string
	for v, vi := range s.Versions() {
		if !vi.Yanked && !IsPrerelease(PyPI, v) {
			vs = append(vs, v)
		}
	}
	if len(vs) == 0 {
		return ""
	}
	sortVersions(PyPI, vs)
	return vs[len(vs)-1]
}
