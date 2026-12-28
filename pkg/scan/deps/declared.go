// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package deps

import (
	"context"
	"encoding/json"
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
	// Version is set when the manifest names exactly one, never for a range.
	Version string
	Dev     bool
	// Central is true when Directory.Packages.props has the version.
	Central bool
}

var (
	reqNameRe   = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?:$|[=<>!~;,@( ])`)
	pinnedRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*\s*(?:\[[^\]]*\])?\s*\(?\s*===?\s*([A-Za-z0-9.+!_\-]+)\s*\)?\s*(?:;.*)?$`)
	gemNameRe   = regexp.MustCompile(`^\s*gem[\s(]+["']([\w.\-]+)["']([^#]*)`)
	gemSpecsRe  = regexp.MustCompile(`^\s*,\s*["']([^"']*)["']`)
	gemPathRe   = regexp.MustCompile(`\bpath\b\s*(?::|=>)`)
	gemGitRe    = regexp.MustCompile(`\b(?:git|github|gitlab|bitbucket)\b\s*(?::|=>)`)
	gemGroupRe  = regexp.MustCompile(`^\s*group\s+(.+?)\s+do\b`)
	gemInRe     = regexp.MustCompile(`\bgroups?\b\s*(?::|=>)\s*(\[[^\]]*\]|:\w+|["']\w+["'])`)
	gemMainRe   = regexp.MustCompile(`\b(?:default|production|assets|staging)\b`)
	tomlKeyRe   = regexp.MustCompile(`^\s*["']?([A-Za-z0-9][\w.\-]*)["']?\s*=\s*(.+)$`)
	tomlTextRe  = regexp.MustCompile(`"([^"]*)"|'([^']*)'`)
	tomlVerRe   = regexp.MustCompile(`\bversion\s*=\s*["']([^"']*)["']`)
	npmrcRegRe  = regexp.MustCompile(`(?m)^\s*(?:(@[\w.\-]+):)?registry\s*=\s*(\S+)`)
	crateRe     = regexp.MustCompile(`\bpackage\s*=\s*"([\w\-]+)"`)
	cargoSubRe  = regexp.MustCompile(`(?:^|\.)(dev-|build-)?dependencies\.([^.]+)$`)
	npmFolderRe = regexp.MustCompile(`^(?:(?:file|link|portal|workspace):|\.{0,2}/|~/)`)
	pyOtherRe   = regexp.MustCompile(`(?m)^\s*(?:index-url|url)\s*=\s*"https?://`)

	// What a manifest of each kind has to say for exactly one version.
	npmExactRe      = regexp.MustCompile(`^[=v\s]*(\d+\.\d+\.\d+(?:-[0-9A-Za-z.\-]+)?(?:\+[0-9A-Za-z.\-]+)?)$`)
	composerExactRe = regexp.MustCompile(`(?i)^[=v\s]*(\d+(?:\.\d+){1,3}(?:-?(?:alpha|beta|rc|patch|pl|p|a|b)[.\-]?\d*)?)(?:@\w+)?$`)
	gemExactRe      = regexp.MustCompile(`^(?:=\s*)?(\d+(?:\.[0-9A-Za-z]+)*)$`)
	cargoExactRe    = regexp.MustCompile(`^=\s*(\d+\.\d+\.\d+(?:-[0-9A-Za-z.\-]+)?(?:\+[0-9A-Za-z.\-]+)?)$`)
	poetryExactRe   = regexp.MustCompile(`^(?:===?\s*)?(\d[0-9A-Za-z.+!_\-]*)$`)
	pipfileExactRe  = regexp.MustCompile(`^===?\s*(\d[0-9A-Za-z.+!_\-]*)$`)
)

func exactly(re *regexp.Regexp, spec string) string {
	if m := re.FindStringSubmatch(strings.TrimSpace(spec)); m != nil {
		return m[1]
	}
	return ""
}

// IsDeclaration reports whether a file names direct dependencies.
func IsDeclaration(name string) bool {
	base := path.Base(name)
	switch base {
	case "package.json", "pyproject.toml", "Pipfile", "Cargo.toml", "Gemfile", "composer.json", "go.mod", "pom.xml", "gems.rb", "setup.py", "setup.cfg":
		return true
	}
	return isRequirementsName(name) || isDotnetProject(base) || isProps(base) || isPackagesConfig(base) || isGradle(base) || isCatalog(base)
}

func isDotnetProject(base string) bool {
	return strings.HasSuffix(base, ".csproj") || strings.HasSuffix(base, ".fsproj") || strings.HasSuffix(base, ".vbproj")
}

// isProps matches the files that .NET projects share, such as
// Directory.Build.props and Directory.Packages.props.
func isProps(base string) bool {
	return strings.HasSuffix(base, ".props") || strings.HasSuffix(base, ".targets")
}

// isPackagesConfig matches the package list of older .NET projects.
func isPackagesConfig(base string) bool { return strings.EqualFold(base, "packages.config") }

func isGradle(base string) bool {
	return (strings.HasSuffix(base, ".gradle") || strings.HasSuffix(base, ".gradle.kts")) && !strings.HasPrefix(base, "settings.gradle")
}

// isCatalog matches Gradle's version catalogues, gradle/libs.versions.toml.
func isCatalog(base string) bool { return strings.HasSuffix(base, ".versions.toml") }

// DiscoverDeclared reads the names of direct dependencies from manifests.
func DiscoverDeclared(fsys fs.FS, files []string) []Declared {
	return DiscoverDeclaredContext(context.Background(), fsys, files)
}

// DiscoverDeclaredContext stops when the context ends.
func DiscoverDeclaredContext(ctx context.Context, fsys fs.FS, files []string) []Declared {
	r := newReader(ctx, fsys)
	files, _ = r.follow(files)
	out, _ := r.declared(files)
	return out
}

// maxManifest bounds a file that people write by hand.
const maxManifest = 8 << 20

// declared also returns the files that could not be used, with the reason.
func (r *reader) declared(files []string) ([]Declared, map[string]string) {
	bad := map[string]string{}
	var out []Declared
	at := map[string]int{}
	for _, f := range files {
		if !IsDeclaration(f) && !r.isReq(f) {
			continue
		}
		text, err := r.read(f, maxManifest)
		if err != nil {
			bad[f] = "Could not read " + f + ": " + err.Error()
			continue
		}
		base, dir := path.Base(f), path.Dir(f)
		lf := newLineFinder(text)
		put := func(d Declared) {
			if d.Name == "" {
				return
			}
			k := f + "|" + string(d.Ecosystem) + "|" + d.Name + "|" + d.Version
			if i, ok := at[k]; ok {
				out[i].Dev = out[i].Dev && d.Dev
				return
			}
			at[k], d.File = len(out), f
			out = append(out, d)
		}
		switch {
		case base == "package.json":
			var m struct {
				Dependencies map[string]string `json:"dependencies"`
				Dev          map[string]string `json:"devDependencies"`
				Optional     map[string]string `json:"optionalDependencies"`
			}
			if err := json.Unmarshal([]byte(text), &m); err != nil {
				bad[f] = "Could not parse " + f + ": " + err.Error()
				continue
			}
			scopes, all := map[string]bool{}, false
			for _, g := range npmrcRegRe.FindAllStringSubmatch(r.near(dir, ".npmrc"), -1) {
				if elsewhere(g[2], "registry.npmjs.org", "registry.yarnpkg.com") {
					scopes[g[1]] = true
					all = all || g[1] == ""
				}
			}
			if y := r.near(dir, ".yarnrc.yml"); strings.Contains(y, "npmRegistryServer") || strings.Contains(y, "npmScopes") {
				all = true
			}
			for i, sec := range []map[string]string{m.Dependencies, m.Dev, m.Optional} {
				for _, n := range keysOf(sec) {
					name, spec := n, sec[n]
					if alias, ok := strings.CutPrefix(spec, "npm:"); ok { // "x": "npm:real@1"
						name, spec = alias, ""
						if i := strings.LastIndex(alias, "@"); i > 0 {
							name, spec = alias[:i], alias[i+1:]
						}
					} else if strings.HasPrefix(spec, "catalog:") {
						spec = ""
					} else if npmFolderRe.MatchString(spec) {
						continue
					} else if strings.ContainsAny(spec, ":/") { // git and http addresses, owner/repo
						put(Declared{Ecosystem: NPM, Name: n, Line: lf.find(`"`+n+`"`, ":"), Private: true, Dev: i == 1})
						continue
					}
					scope, _, _ := strings.Cut(name, "/")
					put(Declared{Ecosystem: NPM, Name: name, Line: lf.find(`"`+n+`"`, ":"), Private: all || scopes[scope], Version: exactly(npmExactRe, spec), Dev: i == 1})
				}
			}
		case r.isReq(f):
			// The words of a text for people are not names, and a constraint
			// asks for no package.
			l := r.lock(f)
			if l.others || r.limits[f] {
				continue
			}
			private := false
			reqLines(text, func(_ int, l string) {
				if strings.HasPrefix(l, "--index-url") || strings.HasPrefix(l, "-i ") {
					private = !strings.Contains(l, "pypi.org")
				}
			})
			for _, k := range l.pkgs {
				if !k.Private { // not from an address
					put(Declared{Ecosystem: PyPI, Name: k.Name, Line: k.Line, Private: private})
				}
			}
		case base == "setup.py" || base == "setup.cfg":
			if why := pythonSetup(f, text); why != "" {
				bad[f] = why
			}
		case base == "pyproject.toml" || base == "Pipfile":
			if why := r.pythonDynamic(f, text); why != "" && base == "pyproject.toml" {
				bad[f] = why
			}
			for _, d := range pythonDeclared(text, base == "Pipfile") {
				put(d)
			}
		case base == "Cargo.toml":
			section, dev := "", false
			for i, raw := range lf.lines {
				l := strings.TrimSpace(tomlCode(raw))
				if strings.HasPrefix(l, "[") {
					section = strings.Trim(l, "[] ")
					if m := cargoSubRe.FindStringSubmatch(section); m != nil {
						if block := tomlBlock(lf.lines, i); !local(block) {
							name := strings.Trim(m[2], `"'`)
							if r := crateRe.FindStringSubmatch(block); r != nil {
								name = r[1]
							}
							put(Declared{Ecosystem: Crates, Name: name, Line: i + 1, Private: strings.Contains(block, "registry") || fromAddress(block), Version: tomlVersion(block, cargoExactRe), Dev: m[1] == "dev-"})
						}
					}
					dev = strings.HasSuffix(section, "dev-dependencies")
					continue
				}
				if !strings.HasSuffix(section, "dependencies") {
					continue
				}
				m := tomlKeyRe.FindStringSubmatch(l)
				if m == nil || local(m[2]) {
					continue
				}
				name, spec := m[1], m[2]
				if n, ok := strings.CutSuffix(name, ".version"); ok {
					name = n
				}
				if strings.Contains(name, ".") {
					continue
				}
				if r := crateRe.FindStringSubmatch(spec); r != nil {
					name = r[1]
				}
				put(Declared{Ecosystem: Crates, Name: name, Line: i + 1, Private: strings.Contains(spec, "registry") || fromAddress(spec), Version: tomlVersion(spec, cargoExactRe), Dev: dev})
			}
		case base == "Gemfile" || base == "gems.rb":
			private := false
			for _, m := range regexp.MustCompile(`(?m)^\s*source\s+["']([^"']+)`).FindAllStringSubmatch(text, -1) {
				private = private || !strings.Contains(m[1], "rubygems.org")
			}
			dev := false
			for i, l := range lf.lines {
				if g := gemGroupRe.FindStringSubmatch(l); g != nil {
					dev = !gemMainRe.MatchString(g[1])
				} else if strings.HasPrefix(l, "end") {
					dev = false
				}
				m := gemNameRe.FindStringSubmatch(l)
				if m == nil || gemPathRe.MatchString(m[2]) {
					continue
				}
				var specs []string
				for rest := m[2]; ; {
					s := gemSpecsRe.FindStringSubmatchIndex(rest)
					if s == nil {
						break
					}
					specs, rest = append(specs, rest[s[2]:s[3]]), rest[s[1]:]
				}
				d := Declared{Ecosystem: RubyGems, Name: m[1], Line: i + 1, Private: private || strings.Contains(m[2], "source"), Dev: dev}
				if g := gemInRe.FindStringSubmatch(m[2]); g != nil {
					d.Dev = !gemMainRe.MatchString(g[1])
				}
				if gemGitRe.MatchString(m[2]) {
					d.Private = true
				} else if len(specs) == 1 {
					d.Version = exactly(gemExactRe, specs[0])
				}
				put(d)
			}
		case base == "composer.json":
			var m struct {
				Require json.RawMessage `json:"require"`
				Dev     json.RawMessage `json:"require-dev"`
				Repos   json.RawMessage `json:"repositories"`
			}
			if err := json.Unmarshal([]byte(text), &m); err != nil {
				bad[f] = "Could not parse " + f + ": " + err.Error()
				continue
			}
			private := len(m.Repos) > 4
			for i, sec := range []json.RawMessage{m.Require, m.Dev} {
				var specs map[string]string
				_ = json.Unmarshal(sec, &specs)
				for _, n := range anyKeys(sec) {
					if strings.Contains(n, "/") {
						put(Declared{Ecosystem: Packagist, Name: strings.ToLower(n), Line: lf.find(`"` + n + `"`), Private: private, Version: exactly(composerExactRe, specs[n]), Dev: i == 1})
					}
				}
			}
		case base == "go.mod":
			pkgs, _ := parseGoMod(text, f)
			own := regexp.MustCompile(`(?m)^module\s+"?(\S+?)"?\s*$`).FindStringSubmatch(text)
			for _, p := range pkgs {
				if p.Direct && p.Name != "stdlib" {
					put(Declared{Ecosystem: Go, Name: p.Name, Line: p.Line, Private: own != nil && sameOwner(own[1], p.Name)})
				}
			}
		case base == "pom.xml":
			pkgs, _, _ := r.pom(f, text)
			var own struct {
				Group  string `xml:"groupId"`
				Parent struct {
					Group string `xml:"groupId"`
				} `xml:"parent"`
				Repos struct {
					R []struct{} `xml:"repository"`
				} `xml:"repositories"`
			}
			_ = xmlDecoder(text).Decode(&own)
			for _, p := range pkgs {
				g, _, _ := strings.Cut(p.Name, ":")
				put(Declared{Ecosystem: Maven, Name: p.Name, Line: p.Line, Private: len(own.Repos.R) > 0 || g == own.Group || g == own.Parent.Group})
			}
		case isCatalog(base):
			for _, d := range catalogDeclared(text, r.gradlePrivate(path.Dir(dir), "")) {
				put(d)
			}
		case isGradle(base) && len(text) > maxGradle:
			bad[f] = "Could not read " + f + ": larger than 1 MB"
		case isGradle(base):
			for _, d := range r.gradleDeclared(f, text) {
				put(d)
			}
			if r.ctx.Err() != nil {
				bad[f] = "Could not read " + f + ": " + errStopped.Error()
			} else if r.cut[f] {
				bad[f] = f + " uses lists with too many packages, so not all of them were checked."
			}
		default: // .NET
			if strings.Contains(text, "ackage") {
				if err := wellFormed(text); err != nil {
					bad[f] = "Could not parse " + f + ": " + err.Error()
				}
			}
			private := false
			for _, n := range []string{"nuget.config", "NuGet.config", "NuGet.Config"} {
				c := r.near(dir, n)
				private = private || strings.Count(c, "<add ") > 1 || c != "" && !strings.Contains(c, "api.nuget.org")
			}
			list := packagesConfig(text)
			if !isPackagesConfig(base) {
				list = r.dotnetDeclared(dir, text)
			}
			for _, d := range list {
				d.Private = private
				put(d)
			}
		}
	}
	return out, bad
}

// tomlCode is a line without its comment.
func tomlCode(l string) string {
	quote := byte(0)
	for i := 0; i < len(l); i++ {
		switch c := l[i]; {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '#':
			return l[:i]
		}
	}
	return l
}

// tomlBlock is the table whose header is at line i.
func tomlBlock(lines []string, i int) string {
	end := i + 1
	for end < len(lines) && !strings.HasPrefix(strings.TrimSpace(lines[end]), "[") {
		end++
	}
	return strings.Join(lines[i:end], "\n")
}

// tomlVersion reads "1.2" or version = "1.2" when re says that it is exact.
func tomlVersion(spec string, re *regexp.Regexp) string {
	if fromAddress(spec) {
		return ""
	}
	spec = strings.TrimSpace(spec)
	if m := tomlTextRe.FindStringSubmatch(spec); m != nil && m[0] == spec {
		return exactly(re, m[1]+m[2])
	}
	if m := tomlVerRe.FindAllStringSubmatch(spec, 2); len(m) == 1 {
		return exactly(re, m[0][1])
	}
	return ""
}

func pythonDeclared(text string, pipfile bool) []Declared {
	private := pyOtherRe.MatchString(text) && !strings.Contains(text, "pypi.org/simple")
	lines := strings.Split(text, "\n")
	exact := poetryExactRe
	if pipfile {
		exact = pipfileExactRe
	}
	var out []Declared
	source := map[string]string{} // [tool.uv.sources]
	section, inList, dev := "", false, false
	for i, raw := range lines {
		l := strings.TrimSpace(tomlCode(raw))
		if strings.HasPrefix(l, "[") && !inList {
			section = strings.Trim(l, "[] ")
			dev = section == "dependency-groups" || section == "dev-packages" || strings.HasPrefix(section, "tool.pdm.dev") || strings.Contains(section, "dev-dependencies") || strings.HasPrefix(section, "tool.poetry.group.") && !strings.HasPrefix(section, "tool.poetry.group.main.")
			// [tool.poetry.dependencies.name], [packages.name]
			if name, ok := cutAny(section, "packages.", "dev-packages."); ok || strings.HasPrefix(section, "tool.poetry.") && strings.Contains(section, "dependencies.") {
				if !ok {
					name = strings.Trim(section[strings.LastIndex(section, "dependencies.")+len("dependencies."):], `"'`)
				}
				if block := tomlBlock(lines, i); !local(block) {
					out = append(out, Declared{Ecosystem: PyPI, Name: name, Line: i + 1, Private: private || strings.Contains(block, "source") || strings.Contains(block, "index") || fromAddress(block), Version: tomlVersion(block, exact), Dev: dev || strings.HasPrefix(section, "dev-packages.")})
				}
			}
			continue
		}
		if l == "" {
			continue
		}
		if section == "tool.uv.sources" {
			if k, v, ok := strings.Cut(l, "="); ok {
				source[normalizePyPI(strings.Trim(k, `"' `))] = v
			}
			continue
		}
		if section == "project" || section == "project.optional-dependencies" || section == "dependency-groups" || section == "tool.uv" || section == "tool.pdm.dev-dependencies" {
			if !inList {
				k, v, ok := strings.Cut(l, "=")
				if k = strings.TrimSpace(k); !ok || section == "project" && k != "dependencies" || section == "tool.uv" && k != "dev-dependencies" {
					continue
				}
				if l = strings.TrimSpace(v); !strings.HasPrefix(l, "[") {
					continue
				}
				dev = dev || section == "tool.uv"
				inList = true
				l = l[1:]
			}
			if !strings.Contains(l, "include-group") {
				for _, m := range tomlTextRe.FindAllStringSubmatch(l, -1) {
					spec := strings.TrimSpace(m[1] + m[2])
					if strings.Contains(spec, "://") {
						if n := reqAddress(spec); n != "" {
							out = append(out, Declared{Ecosystem: PyPI, Name: n, Line: i + 1, Private: true, Dev: dev})
						}
					} else if n := reqNameRe.FindStringSubmatch(spec); n != nil {
						out = append(out, Declared{Ecosystem: PyPI, Name: n[1], Line: i + 1, Private: private, Version: exactly(pinnedRe, spec), Dev: dev})
					}
				}
			}
			if strings.HasSuffix(strings.TrimRight(l, ", "), "]") {
				inList = false
			}
			continue
		}
		if section == "packages" || section == "dev-packages" || strings.HasPrefix(section, "tool.poetry") && strings.HasSuffix(section, "dependencies") {
			if m := tomlKeyRe.FindStringSubmatch(l); m != nil && m[1] != "python" && !local(m[2]) {
				out = append(out, Declared{Ecosystem: PyPI, Name: m[1], Line: i + 1, Private: private || strings.Contains(m[2], "source") || strings.Contains(m[2], "index") || fromAddress(m[2]), Version: tomlVersion(m[2], exact), Dev: dev})
			}
		}
	}
	keep := out[:0]
	for _, d := range out {
		src := source[normalizePyPI(d.Name)]
		if src != "" && local(src) {
			continue
		}
		d.Private = d.Private || src != ""
		if fromAddress(src) {
			d.Version = ""
		}
		keep = append(keep, d)
	}
	return keep
}

var (
	localRe   = regexp.MustCompile(`\b(?:path|file|workspace)\s*=`)
	addressRe = regexp.MustCompile(`\b(?:git|url)\s*=`)
)

// local reports whether a dependency is a folder of the project.
func local(spec string) bool { return localRe.MatchString(spec) }

// fromAddress reports whether it comes from an address or a git repository,
// so that the version says nothing about the public package.
func fromAddress(spec string) bool { return addressRe.MatchString(spec) }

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
