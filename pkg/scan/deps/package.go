// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package deps reads lockfiles and manifests (npm, pnpm, yarn, Go, pip,
// Poetry, uv, Pipenv, Composer, Bundler, Cargo, Maven, Gradle, NuGet), looks
// packages up in OSV with an offline cache, flags look-alike names and
// install scripts, and estimates whether vulnerable packages are imported
// (DET-005, DET-007).
package deps

import (
	"net/url"
	"strings"
)

// Ecosystem uses OSV's ecosystem names.
type Ecosystem string

const (
	NPM       Ecosystem = "npm"
	PyPI      Ecosystem = "PyPI"
	Go        Ecosystem = "Go"
	Packagist Ecosystem = "Packagist"
	RubyGems  Ecosystem = "RubyGems"
	Crates    Ecosystem = "crates.io"
	Maven     Ecosystem = "Maven"
	NuGet     Ecosystem = "NuGet"
)

// Package is one resolved dependency.
type Package struct {
	Ecosystem Ecosystem `json:"ecosystem"`
	Name      string    `json:"name"`
	Version   string    `json:"version,omitempty"`
	// File is the lockfile or manifest (forward-slash, relative) and Line
	// the line that names the package (best effort).
	File string `json:"file"`
	Line int    `json:"line,omitempty"`
	// Direct is true when the project depends on it by name.
	Direct bool `json:"direct,omitempty"`
	// Dev is true for development-only dependencies.
	Dev bool `json:"dev,omitempty"`
	// License is the declared licence when the lockfile records it.
	License string `json:"license,omitempty"`
	// InstallScript is true for npm packages that run code on install.
	InstallScript bool `json:"install_script,omitempty"`
	// Requires names the packages this one depends on, when the lockfile
	// records it.
	Requires []string `json:"-"`
	// Namespaces are the PHP namespaces that Composer loads from it.
	Namespaces []string `json:"-"`
	// Private is true when the lockfile takes it from somewhere else than
	// the public registry.
	Private bool `json:"-"`
	// Import is the module that the code imports when go.mod replaces it with
	// this one.
	Import string `json:"-"`
	// System packages: Installed names the installed packages that come from
	// this source package, Sources the source package of a binary one.
	Installed []string `json:"installed,omitempty"`
	Sources   []string `json:"-"`
	Arch      string   `json:"arch,omitempty"`
}

// Key identifies a package version across files.
func (p Package) Key() string {
	return string(p.Ecosystem) + "|" + p.Name + "|" + p.Version
}

// PURL is the package URL (https://github.com/package-url/purl-spec).
func (p Package) PURL() string {
	esc := func(s string) string { return strings.ReplaceAll(url.PathEscape(s), "%2F", "/") }
	v := ""
	if p.Version != "" {
		v = "@" + url.PathEscape(p.Version)
	}
	switch p.Ecosystem {
	case NPM:
		if strings.HasPrefix(p.Name, "@") {
			scope, name, _ := strings.Cut(p.Name, "/")
			return "pkg:npm/%40" + url.PathEscape(scope[1:]) + "/" + url.PathEscape(name) + v
		}
		return "pkg:npm/" + url.PathEscape(p.Name) + v
	case PyPI:
		return "pkg:pypi/" + url.PathEscape(normalizePyPI(p.Name)) + v
	case Go:
		if p.Name == "stdlib" {
			return "pkg:golang/stdlib" + v
		}
		return "pkg:golang/" + esc(p.Name) + v
	case Packagist:
		return "pkg:composer/" + esc(strings.ToLower(p.Name)) + v
	case RubyGems:
		return "pkg:gem/" + url.PathEscape(p.Name) + v
	case Crates:
		return "pkg:cargo/" + url.PathEscape(p.Name) + v
	case Maven:
		g, a, _ := strings.Cut(p.Name, ":")
		return "pkg:maven/" + url.PathEscape(g) + "/" + url.PathEscape(a) + v
	case NuGet:
		return "pkg:nuget/" + url.PathEscape(p.Name) + v
	}
	if os, rel, ok := strings.Cut(string(p.Ecosystem), ":"); ok || os == "Wolfi" || os == "Chainguard" {
		return systemPURL(os, rel, p.Name, p.Version)
	}
	switch p.Ecosystem {
	case "WordPress", "Drupal", "Joomla":
		return "pkg:generic/" + strings.ToLower(string(p.Ecosystem)) + "/" + esc(p.Name) + v
	}
	return "pkg:generic/" + url.PathEscape(p.Name) + v
}

// normalizePyPI applies PEP 503 name normalisation.
func normalizePyPI(n string) string {
	n = strings.ToLower(n)
	return strings.NewReplacer("_", "-", ".", "-").Replace(n)
}

// ParsePURL reads a package URL back into ecosystem, name and version.
func ParsePURL(s string) (Package, bool) {
	rest, ok := strings.CutPrefix(s, "pkg:")
	if !ok {
		return Package{}, false
	}
	if i := strings.IndexAny(rest, "?#"); i >= 0 {
		rest = rest[:i]
	}
	typ, path, ok := strings.Cut(rest, "/")
	if !ok {
		return Package{}, false
	}
	ver := ""
	if i := strings.LastIndex(path, "@"); i > 0 {
		ver, path = path[i+1:], path[:i]
	}
	un := func(x string) string {
		if y, err := url.PathUnescape(x); err == nil {
			return y
		}
		return x
	}
	path, ver = un(path), un(ver)
	var eco Ecosystem
	name := path
	switch strings.ToLower(typ) {
	case "npm":
		eco = NPM
	case "pypi":
		eco = PyPI
	case "golang":
		eco = Go
	case "composer":
		eco = Packagist
	case "gem":
		eco = RubyGems
	case "cargo":
		eco = Crates
	case "maven":
		eco = Maven
		name = strings.Replace(path, "/", ":", 1)
	case "nuget":
		eco = NuGet
	default:
		return Package{}, false
	}
	return Package{Ecosystem: eco, Name: name, Version: ver}, true
}
