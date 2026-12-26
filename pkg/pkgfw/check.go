// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package pkgfw

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/codefreex/kestiro/pkg/scan/deps"
)

// ParseSpec reads a package reference: npm:lodash@4.17.21, lodash@4.17.21,
// @scope/pkg@1.0.0, pypi:requests==2.31.0 or requests==2.31.0. defaultEco
// is used when the text does not say (npm when empty, PyPI for ==).
func ParseSpec(s, defaultEco string) (Package, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return Package{}, errors.New("give a package, for example npm:lodash@4.17.21 or pypi:requests==2.31.0")
	}
	eco := defaultEco
	if e, rest, ok := strings.Cut(s, ":"); ok && !strings.Contains(e, "@") && !strings.Contains(e, "/") {
		ce, err := ParseEcosystem(e)
		if err != nil {
			return Package{}, err
		}
		eco, s = ce, rest
	}
	if eco == "" {
		eco = NPM
		if strings.Contains(s, "==") {
			eco = PyPI
		}
	}
	name, version := splitNameVersion(eco, s)
	name = strings.TrimSpace(name)
	if eco == PyPI {
		if i := strings.IndexByte(name, '['); i > 0 { // extras: name[security]
			name = name[:i]
		}
	}
	if name == "" || strings.ContainsAny(name, " \t\"'<>;|") {
		return Package{}, fmt.Errorf("%q is not a package name", name)
	}
	return Package{Ecosystem: eco, Name: name, Version: strings.TrimSpace(version)}, nil
}

// CheckOnline looks the release up on the registry (existence, release
// time, install scripts) and judges it. An empty version means the latest.
func (c *Checker) CheckOnline(ctx context.Context, reg *Registry, p Package) (Decision, error) {
	switch p.Ecosystem {
	case NPM:
		pk, err := reg.NPMPackument(ctx, p.Name, "")
		if errors.Is(err, ErrMissing) {
			p.Missing = true
			return c.Decide(p), nil
		}
		if err != nil {
			return Decision{}, err
		}
		v := pk.Resolve(p.Version)
		if v == "" {
			// Registries take known-malicious releases down, so a pinned
			// version that is gone may still be on the local lists.
			if d, ok := c.blockedOffline(p); ok {
				return d, nil
			}
			return Decision{}, fmt.Errorf("%s has no version or tag %q", p.Name, p.Version)
		}
		return c.Decide(pk.NPMPackage(p.Name, v)), nil
	case PyPI:
		sp, err := reg.PyPIProject(ctx, p.Name, "")
		if errors.Is(err, ErrMissing) {
			p.Missing = true
			return c.Decide(p), nil
		}
		if err != nil {
			return Decision{}, err
		}
		v := p.Version
		if v == "" {
			v = sp.Latest()
		}
		if v == "" {
			return Decision{}, fmt.Errorf("%s has no releases", p.Name)
		}
		found := false
		for x := range sp.Versions() {
			if SameVersion(PyPI, x, v) {
				found = true
			}
		}
		if !found {
			p.Version = v
			if d, ok := c.blockedOffline(p); ok {
				return d, nil
			}
			return Decision{}, fmt.Errorf("%s has no release %s", p.Name, v)
		}
		return c.Decide(sp.PyPIPackage(p.Name, v)), nil
	case Go:
		vers, err := reg.GoVersions(ctx, p.Name)
		if errors.Is(err, ErrMissing) {
			p.Missing = true
			return c.Decide(p), nil
		}
		if err != nil {
			return Decision{}, err
		}
		v := p.Version
		if v == "" && len(vers) > 0 {
			v = vers[len(vers)-1]
		}
		if v == "" {
			return Decision{}, fmt.Errorf("%s has no releases", p.Name)
		}
		p.Version = v
		if info, err := reg.GoInfo(ctx, p.Name, v); err == nil && !info.Time.IsZero() {
			t := info.Time
			p.PublishedAt = &t
		}
		return c.Decide(p), nil
	case Maven:
		vers, latest, err := reg.MavenVersions(ctx, p.Name)
		if errors.Is(err, ErrMissing) {
			p.Missing = true
			return c.Decide(p), nil
		}
		if err != nil {
			return Decision{}, err
		}
		v := p.Version
		if v == "" {
			v = latest
		}
		if v == "" && len(vers) > 0 {
			v = vers[len(vers)-1]
		}
		if v == "" {
			return Decision{}, fmt.Errorf("%s has no releases", p.Name)
		}
		p.Version = v
		return c.Decide(p), nil
	case Crates:
		doc, err := reg.CratesProject(ctx, p.Name)
		if errors.Is(err, ErrMissing) {
			p.Missing = true
			return c.Decide(p), nil
		}
		if err != nil {
			return Decision{}, err
		}
		v := p.Version
		if v == "" {
			v = doc.Crate.MaxVersion
		}
		if v == "" {
			return Decision{}, fmt.Errorf("%s has no releases", p.Name)
		}
		p.Version = v
		for _, ver := range doc.Versions {
			if SameVersion(Crates, ver.Num, v) && !ver.CreatedAt.IsZero() {
				t := ver.CreatedAt
				p.PublishedAt = &t
			}
		}
		return c.Decide(p), nil
	case Packagist:
		doc, err := reg.PackagistProject(ctx, p.Name)
		if errors.Is(err, ErrMissing) {
			p.Missing = true
			return c.Decide(p), nil
		}
		if err != nil {
			return Decision{}, err
		}
		vers := doc.Packages[p.Name]
		v := p.Version
		if v == "" && len(vers) > 0 {
			v = strings.TrimPrefix(vers[0].Version, "v")
		}
		if v == "" {
			return Decision{}, fmt.Errorf("%s has no releases", p.Name)
		}
		p.Version = v
		return c.Decide(p), nil
	}
	return Decision{}, fmt.Errorf("unknown ecosystem %q", p.Ecosystem)
}

// blockedOffline reports the local-list decision for a pinned release the
// registry no longer serves, but only when that decision is a block.
func (c *Checker) blockedOffline(p Package) (Decision, bool) {
	if p.Version == "" {
		return Decision{}, false
	}
	d := c.CheckOffline(p)
	return d, d.Verdict == Block
}

// CheckOffline judges a release from the local lists only (malicious
// releases and look-alike names; age and scripts need the registry).
func (c *Checker) CheckOffline(p Package) Decision {
	cc := *c
	cc.Policy, cc.Live = c.policy(), nil
	cc.Policy.MinAge = 0
	cc.Policy.BlockInstallScripts = cc.Policy.BlockInstallScripts && p.HasInstallScript
	return cc.Decide(p)
}

// ---------------------------------------------------------------------------
// Lockfiles

// Dependency is one pinned package in a lockfile.
type Dependency struct {
	Ecosystem        string `json:"ecosystem"`
	Name             string `json:"name"`
	Version          string `json:"version"`
	File             string `json:"file"`
	Line             int    `json:"line,omitempty"`
	HasInstallScript bool   `json:"has_install_script,omitempty"`
}

// Package converts a dependency.
func (d Dependency) Package() Package {
	return Package{Ecosystem: d.Ecosystem, Name: d.Name, Version: d.Version, HasInstallScript: d.HasInstallScript}
}

func isLockfile(name string) bool { return deps.IsManifest(name) }

// FindLockfiles lists lockfiles under root (a few levels deep), skipping
// installed dependency folders.
func FindLockfiles(root string, depth int) ([]string, error) {
	var out []string
	root = filepath.Clean(root)
	err := filepath.WalkDir(root, func(p string, de fs.DirEntry, err error) error {
		if err != nil {
			if p == root {
				return err
			}
			return nil
		}
		if de.IsDir() {
			switch de.Name() {
			case "node_modules", ".git", ".venv", "venv", "env", "__pypackages__", "dist", "build", ".tox", "site-packages":
				return filepath.SkipDir
			}
			rel, _ := filepath.Rel(root, p)
			if rel != "." && strings.Count(rel, string(filepath.Separator))+1 > depth {
				return filepath.SkipDir
			}
			return nil
		}
		if isLockfile(de.Name()) {
			out = append(out, p)
		}
		return nil
	})
	sort.Strings(out)
	return out, err
}

// ParseLockfile reads the npm and PyPI dependencies pinned in a lockfile
// (package-lock.json, npm-shrinkwrap.json, pnpm-lock.yaml, yarn.lock,
// requirements*.txt, poetry.lock, uv.lock, Pipfile.lock), using the
// dependency scanner's parsers.
func ParseLockfile(path string) ([]Dependency, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	dir, base := filepath.Split(abs)
	if !isLockfile(base) {
		return nil, fmt.Errorf("%s is not a lockfile Kestiro can read", path)
	}
	if _, err := os.Stat(abs); err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	pkgs, notes := deps.Discover(os.DirFS(dir), []string{base})
	if len(pkgs) == 0 && len(notes) > 0 {
		return nil, errors.New(notes[0])
	}
	var out []Dependency
	for _, p := range pkgs {
		eco := string(p.Ecosystem)
		if (eco != NPM && eco != PyPI) || p.Version == "" {
			continue
		}
		out = append(out, Dependency{Ecosystem: eco, Name: p.Name, Version: p.Version, File: path, Line: p.Line,
			HasInstallScript: p.InstallScript})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Line != out[j].Line {
			return out[i].Line < out[j].Line
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

// CheckLockfile judges every dependency in a lockfile from the local lists.
func (c *Checker) CheckLockfile(path string) ([]Decision, error) {
	deps, err := ParseLockfile(path)
	if err != nil {
		return nil, err
	}
	out := make([]Decision, 0, len(deps))
	for _, d := range deps {
		out = append(out, c.CheckOffline(d.Package()))
	}
	return out, nil
}
