// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package deps

import (
	"encoding/json"
	"encoding/xml"
	"io/fs"
	"path"
	"regexp"
	"strings"
)

// Declared is a dependency that a person (or a coding assistant) wrote into
// a manifest by name.
type Declared struct {
	Ecosystem Ecosystem
	Name      string
	File      string
	Line      int
	// Private is true when the project takes the package from another place
	// than the public registry, or may do so.
	Private bool
}

var (
	reqNameRe   = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?:$|[=<>!~;,@( ])`)
	gemNameRe   = regexp.MustCompile(`^\s*gem\s+["']([\w.\-]+)["']([^#]*)`)
	tomlKeyRe   = regexp.MustCompile(`^\s*"?([A-Za-z0-9][\w.\-]*)"?\s*=\s*(.+)$`)
	tomlStrRe   = regexp.MustCompile(`["']([A-Za-z0-9][\w.\-]*)[^"']*["']`)
	pkgRefRe    = regexp.MustCompile(`(?i)<Package(?:Reference|Version)\s[^>]*Include\s*=\s*"([^"]+)"`)
	gradleDepRe = regexp.MustCompile(`^\s*(?:implementation|api|compileOnly|runtimeOnly|kapt|ksp|annotationProcessor)\s*\(?\s*["']([\w.\-]+:[\w.\-]+):?([\w.\-]*)["']`)
	npmrcRegRe  = regexp.MustCompile(`(?m)^\s*(?:(@[\w.\-]+):)?registry\s*=\s*(\S+)`)
)

// IsDeclaration reports whether a file names direct dependencies.
func IsDeclaration(name string) bool {
	base := path.Base(name)
	switch base {
	case "package.json", "pyproject.toml", "Pipfile", "Cargo.toml", "Gemfile", "composer.json", "go.mod", "pom.xml", "build.gradle", "build.gradle.kts", "Directory.Packages.props":
		return true
	}
	return isRequirementsName(base) || strings.HasSuffix(base, ".csproj") || strings.HasSuffix(base, ".fsproj") || strings.HasSuffix(base, ".vbproj")
}

// DiscoverDeclared reads the names of direct dependencies from manifests.
func DiscoverDeclared(fsys fs.FS, files []string) []Declared {
	have := map[string]bool{}
	for _, f := range files {
		have[f] = true
	}
	// text of the nearest configuration file, from the folder up.
	near := func(dir, name string) string {
		for {
			f := path.Join(dir, name)
			if b, err := fs.ReadFile(fsys, f); err == nil {
				return string(b)
			}
			if dir == "." || dir == "/" || dir == "" {
				return ""
			}
			dir = path.Dir(dir)
		}
	}
	var out []Declared
	seen := map[string]bool{}
	for _, f := range files {
		if !IsDeclaration(f) {
			continue
		}
		b, err := readCapped(fsys, f)
		if err != nil {
			continue
		}
		text, dir := string(b), path.Dir(f)
		lf := newLineFinder(text)
		add := func(eco Ecosystem, name string, line int, private bool) {
			k := f + "|" + string(eco) + "|" + name
			if name == "" || seen[k] {
				return
			}
			seen[k] = true
			out = append(out, Declared{Ecosystem: eco, Name: name, File: f, Line: line, Private: private})
		}
		base := path.Base(f)
		switch {
		case base == "package.json":
			var m struct {
				Dependencies map[string]string `json:"dependencies"`
				Dev          map[string]string `json:"devDependencies"`
				Optional     map[string]string `json:"optionalDependencies"`
			}
			if json.Unmarshal(b, &m) != nil {
				continue
			}
			scopes, all := map[string]bool{}, false
			for _, g := range npmrcRegRe.FindAllStringSubmatch(near(dir, ".npmrc"), -1) {
				if elsewhere(g[2], "registry.npmjs.org", "registry.yarnpkg.com") {
					scopes[g[1]] = true
					all = all || g[1] == ""
				}
			}
			if y := near(dir, ".yarnrc.yml"); strings.Contains(y, "npmRegistryServer") || strings.Contains(y, "npmScopes") {
				all = true
			}
			for _, sec := range []map[string]string{m.Dependencies, m.Dev, m.Optional} {
				for _, n := range keysOf(sec) {
					spec := sec[n]
					name := n
					if alias, ok := strings.CutPrefix(spec, "npm:"); ok { // "x": "npm:real@1"
						if i := strings.LastIndex(alias, "@"); i > 0 {
							alias = alias[:i]
						}
						name = alias
					} else if strings.ContainsAny(spec, ":/") {
						continue // file:, workspace:, git and http addresses, owner/repo
					}
					scope, _, _ := strings.Cut(name, "/")
					add(NPM, name, lf.find(`"`+n+`"`, ":"), all || scopes[scope])
				}
			}
		case isRequirementsName(base):
			private := false
			for i, raw := range strings.Split(text, "\n") {
				l := strings.TrimSpace(raw)
				if strings.HasPrefix(l, "--index-url") || strings.HasPrefix(l, "-i ") {
					private = !strings.Contains(l, "pypi.org")
				}
				if l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, "-") || strings.Contains(l, "://") {
					continue
				}
				if m := reqNameRe.FindStringSubmatch(l); m != nil {
					add(PyPI, m[1], i+1, private)
				}
			}
		case base == "pyproject.toml" || base == "Pipfile":
			private := regexp.MustCompile(`(?m)^\s*(?:index-url|url)\s*=\s*"https?://`).MatchString(text) && !strings.Contains(text, "pypi.org/simple")
			section, inList := "", false
			for i, raw := range strings.Split(text, "\n") {
				l := strings.TrimSpace(raw)
				if strings.HasPrefix(l, "[") && !inList {
					section = strings.Trim(l, "[] ")
					continue
				}
				if strings.HasPrefix(l, "#") {
					continue
				}
				pep := section == "project" || section == "project.optional-dependencies" || section == "dependency-groups"
				if pep {
					if !inList {
						k, v, ok := strings.Cut(l, "=")
						if !ok || section == "project" && strings.TrimSpace(k) != "dependencies" {
							continue
						}
						if l = strings.TrimSpace(v); !strings.HasPrefix(l, "[") {
							continue
						}
						inList = true
						l = l[1:]
					}
					for _, m := range tomlStrRe.FindAllStringSubmatch(l, -1) {
						if !strings.Contains(m[0], "://") && !strings.Contains(l, "include-group") {
							add(PyPI, m[1], i+1, private)
						}
					}
					if strings.HasSuffix(strings.TrimRight(l, ", "), "]") {
						inList = false
					}
					continue
				}
				if section == "packages" || section == "dev-packages" || strings.HasPrefix(section, "tool.poetry") && strings.HasSuffix(section, "dependencies") {
					if m := tomlKeyRe.FindStringSubmatch(l); m != nil && m[1] != "python" && !local(m[2]) {
						add(PyPI, m[1], i+1, private || strings.Contains(m[2], "source") || strings.Contains(m[2], "index"))
					}
				}
			}
		case base == "Cargo.toml":
			section := ""
			for i, raw := range strings.Split(text, "\n") {
				l := strings.TrimSpace(raw)
				if strings.HasPrefix(l, "[") {
					section = strings.Trim(l, "[] ")
					if name, ok := cutAny(section, "dependencies.", "dev-dependencies.", "build-dependencies."); ok {
						block := l
						for _, x := range strings.Split(text, "\n")[i+1:] {
							if strings.HasPrefix(strings.TrimSpace(x), "[") {
								break
							}
							block += "\n" + x
						}
						if !local(block) {
							add(Crates, name, i+1, strings.Contains(block, "registry"))
						}
					}
					continue
				}
				if !strings.HasSuffix(section, "dependencies") {
					continue
				}
				if m := tomlKeyRe.FindStringSubmatch(l); m != nil && !local(m[2]) && !strings.Contains(m[1], ".") {
					name := m[1]
					if r := regexp.MustCompile(`\bpackage\s*=\s*"([\w\-]+)"`).FindStringSubmatch(m[2]); r != nil {
						name = r[1]
					}
					add(Crates, name, i+1, strings.Contains(m[2], "registry"))
				}
			}
		case base == "Gemfile":
			private := false
			for _, m := range regexp.MustCompile(`(?m)^\s*source\s+["']([^"']+)`).FindAllStringSubmatch(text, -1) {
				private = private || !strings.Contains(m[1], "rubygems.org")
			}
			for i, l := range strings.Split(text, "\n") {
				if m := gemNameRe.FindStringSubmatch(l); m != nil && !regexp.MustCompile(`\b(?:path|git|github|gitlab|bitbucket)\b\s*(?::|=>)`).MatchString(m[2]) {
					add(RubyGems, m[1], i+1, private || strings.Contains(m[2], "source"))
				}
			}
		case base == "composer.json":
			var m struct {
				Require json.RawMessage `json:"require"`
				Dev     json.RawMessage `json:"require-dev"`
				Repos   json.RawMessage `json:"repositories"`
			}
			if json.Unmarshal(b, &m) != nil {
				continue
			}
			private := len(m.Repos) > 4
			for _, n := range append(anyKeys(m.Require), anyKeys(m.Dev)...) {
				if strings.Contains(n, "/") {
					add(Packagist, strings.ToLower(n), lf.find(`"`+n+`"`), private)
				}
			}
		case base == "go.mod":
			pkgs, _ := parseGoMod(text, f)
			own := regexp.MustCompile(`(?m)^module\s+"?(\S+?)"?\s*$`).FindStringSubmatch(text)
			for _, p := range pkgs {
				if p.Direct && p.Name != "stdlib" {
					add(Go, p.Name, p.Line, own != nil && sameOwner(own[1], p.Name))
				}
			}
		case base == "pom.xml":
			pkgs, _ := parsePom(text, f)
			var own struct {
				Group  string `xml:"groupId"`
				Parent struct {
					Group string `xml:"groupId"`
				} `xml:"parent"`
				Repos struct {
					R []struct{} `xml:"repository"`
				} `xml:"repositories"`
			}
			_ = xml.Unmarshal(b, &own)
			for _, p := range pkgs {
				g, _, _ := strings.Cut(p.Name, ":")
				add(Maven, p.Name, p.Line, len(own.Repos.R) > 0 || g == own.Group || g == own.Parent.Group)
			}
		case strings.HasPrefix(base, "build.gradle"):
			private := strings.Contains(text, "maven {") || strings.Contains(text, "maven(")
			for i, l := range strings.Split(text, "\n") {
				if m := gradleDepRe.FindStringSubmatch(l); m != nil {
					add(Maven, m[1], i+1, private)
				}
			}
		default: // .NET
			private := false
			for _, n := range []string{"nuget.config", "NuGet.config", "NuGet.Config"} {
				c := near(dir, n)
				private = private || strings.Count(c, "<add ") > 1 || c != "" && !strings.Contains(c, "api.nuget.org")
			}
			for i, l := range strings.Split(text, "\n") {
				if m := pkgRefRe.FindStringSubmatch(l); m != nil && !strings.Contains(m[1], "$(") {
					add(NuGet, m[1], i+1, private)
				}
			}
		}
	}
	return out
}

func local(spec string) bool {
	return regexp.MustCompile(`\b(?:path|git|url|file|workspace)\s*=`).MatchString(spec)
}

func cutAny(s string, prefixes ...string) (string, bool) {
	for _, p := range prefixes {
		if r, ok := strings.CutPrefix(s, p); ok && r != "" {
			return strings.Trim(r, `"'`), true
		}
	}
	return "", false
}

// sameOwner reports whether two Go modules are on the same host under the
// same owner, where one may be private like the other.
func sameOwner(a, b string) bool {
	x, y := strings.Split(a, "/"), strings.Split(b, "/")
	if strings.Contains(x[0], "github.com") || strings.Contains(x[0], "gitlab.com") || strings.Contains(x[0], "bitbucket.org") {
		return len(x) > 1 && len(y) > 1 && x[0] == y[0] && x[1] == y[1]
	}
	return x[0] == y[0]
}
