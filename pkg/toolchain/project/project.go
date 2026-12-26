// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package project works out how to install and test a software project: its
// language, package manager, tool versions, the package registries it needs
// and the commands to run.
//
// It only reads files. Everything in a project is untrusted, so nothing it
// says becomes a command or an allowed host on its own: versions are reduced
// to numbers, and a host is used only when it is on Kestiro's own list of
// public registries for that language.
package project

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Host is one place packages come from.
type Host struct {
	// Name is "host" or "host:port".
	Name string `json:"name"`
	// Paths limits the host to addresses that start with one of these
	// (empty = the whole host).
	Paths []string `json:"paths,omitempty"`
	// Git allows reading Git repositories from it.
	Git bool `json:"git,omitempty"`
}

// Plan says how to install and test one project.
type Plan struct {
	// Name is the language: javascript, python, java, kotlin, dotnet, go,
	// php, ruby, rust, c or unknown.
	Name string `json:"name"`
	// Manager is the package manager or build tool.
	Manager string `json:"manager,omitempty"`
	// Root is the folder packages are installed in, relative to the project
	// ("" is the project folder itself). In a monorepo it holds the lock file.
	Root string `json:"root,omitempty"`
	// Dir is the package the file belongs to. Tests run there.
	Dir string `json:"dir,omitempty"`
	// Image has the language tools.
	Image string `json:"image"`
	// Version is the tool version the project asks for, and VersionFrom the
	// file that says so.
	Version     string `json:"version,omitempty"`
	VersionFrom string `json:"version_from,omitempty"`
	Hosts       []Host `json:"hosts,omitempty"`
	// SystemPackages are needed from the operating system.
	SystemPackages []string `json:"system_packages,omitempty"`
	// Fetch installs packages. Build runs afterwards with the network off.
	Fetch string `json:"fetch,omitempty"`
	Build string `json:"build,omitempty"`
	// Env is set in every step. OfflineEnv is added while there is no network.
	Env        map[string]string `json:"env,omitempty"`
	OfflineEnv map[string]string `json:"offline_env,omitempty"`
	Path       []string          `json:"path,omitempty"`
	// Test runs the project's own tests (empty when none was found).
	Test []string `json:"test,omitempty"`
	// Files decide what gets installed: manifests, lock and version files.
	Files []string `json:"files,omitempty"`
	// Locked is true when a lock file fixes the versions.
	Locked bool `json:"locked"`
	// NeedsPackages is true when something has to be installed first.
	NeedsPackages bool `json:"needs_packages"`
	// MemoryMB is what the build usually needs.
	MemoryMB int `json:"memory_mb,omitempty"`
	// Notes are facts worth telling the user.
	Notes []string `json:"notes,omitempty"`
}

// Paths inside the container that belong to the user the project runs as.
const (
	home  = "/kestiro/home"
	cache = "/kestiro/cache"
)

// family is the group of languages that share package managers.
type family struct {
	name string
	exts []string
	// manifests mark a package folder. A leading * matches a suffix.
	manifests []string
	plan      func(p *reader, dir string) Plan
}

var families = []family{
	{"javascript", []string{".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts", ".vue", ".svelte", ".astro"}, []string{"package.json"}, planJS},
	{"python", []string{".py", ".pyi", ".ipynb"}, []string{"pyproject.toml", "requirements.txt", "setup.py", "setup.cfg", "Pipfile"}, planPython},
	{"jvm", []string{".java", ".kt", ".kts", ".groovy"}, []string{"pom.xml", "build.gradle", "build.gradle.kts"}, planJVM},
	{"dotnet", []string{".cs", ".fs", ".vb", ".cshtml", ".razor"}, []string{"*.csproj", "*.fsproj", "*.vbproj", "*.sln", "*.slnx"}, planDotnet},
	{"go", []string{".go"}, []string{"go.mod"}, planGo},
	{"php", []string{".php", ".phtml"}, []string{"composer.json"}, planPHP},
	{"ruby", []string{".rb", ".rake", ".erb"}, []string{"Gemfile", "*.gemspec"}, planRuby},
	{"rust", []string{".rs"}, []string{"Cargo.toml"}, planRust},
	{"c", []string{".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx"}, []string{"CMakeLists.txt", "Makefile", "makefile", "GNUmakefile", "configure"}, planC},
}

// Detect works out the plan for the package that file belongs to. file is
// relative to root; empty means the project as a whole.
func Detect(root, file string) Plan {
	r := &reader{}
	if dir, err := os.OpenRoot(root); err == nil {
		r.dir = dir
		defer dir.Close()
	}
	file = strings.TrimPrefix(path.Clean("/"+filepath.ToSlash(file)), "/")
	ext := strings.ToLower(path.Ext(file))
	start := path.Dir(file)
	if file == "" || start == "." {
		start = ""
	}

	// The language of the file decides, when it has one.
	for i := range families {
		f := &families[i]
		if file == "" || !has(f.exts, ext) {
			continue
		}
		if dir, ok := r.up(start, f.manifests); ok {
			return finish(r, f.plan(r, dir))
		}
		p := finish(r, f.plan(r, start))
		if len(p.Files) == 0 {
			// Loose files: the tools are enough, there is nothing to install.
			// Python still gets a test runner.
			p.Root, p.Dir = "", ""
			if p.Name != "python" {
				p.Fetch, p.Build, p.Hosts, p.Test, p.SystemPackages, p.NeedsPackages = "", "", nil, nil, nil, false
			}
		}
		return p
	}
	// Otherwise (a manifest, a setting, no file) the nearest manifest decides.
	base := path.Base(file)
	for dir := start; ; dir = parent(dir) {
		for i := range families {
			f := &families[i]
			if file != "" && dir == start && matchAny(base, f.manifests) || r.any(dir, f.manifests) != "" {
				return finish(r, f.plan(r, dir))
			}
		}
		if dir == "" {
			break
		}
	}
	// A repository whose only package sits in a subfolder.
	if file == "" {
		if i, dir, ok := r.onlyBelow(); ok {
			return finish(r, families[i].plan(r, dir))
		}
	}
	return Plan{Name: "unknown", Image: "debian:stable-slim"}
}

func finish(r *reader, p Plan) Plan {
	seen := map[string]bool{}
	var files []string
	for _, f := range p.Files {
		if !seen[f] && r.exists(f) {
			seen[f] = true
			files = append(files, f)
		}
	}
	sort.Strings(files)
	p.Files = files
	if p.MemoryMB == 0 {
		p.MemoryMB = 2048
	}
	return p
}

// Key names what the installed packages depend on: the plan and the content
// of its files. Two projects with the same lock file get the same key; the
// caller adds something that tells projects apart.
func (p Plan) Key(root string) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s|%s|%s|%s|%s|%s\n", p.Name, p.Manager, p.Root, p.Image, p.Fetch, p.Build)
	dir, err := os.OpenRoot(root)
	if err != nil {
		return hex.EncodeToString(h.Sum(nil))
	}
	defer dir.Close()
	for _, f := range p.Files {
		fmt.Fprintf(h, "%s\n", f)
		if fh, err := dir.Open(inRoot(f)); err == nil {
			_, _ = io.Copy(h, io.LimitReader(fh, 64<<20))
			fh.Close()
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Describe is one line for people, such as "Python 3.12 with Poetry in api".
func (p Plan) Describe() string {
	if p.Name == "unknown" {
		return "an unknown project type"
	}
	names := map[string]string{"javascript": "JavaScript", "python": "Python", "java": "Java", "kotlin": "Kotlin", "dotnet": ".NET", "go": "Go",
		"php": "PHP", "ruby": "Ruby", "rust": "Rust", "c": "C/C++"}
	managers := map[string]string{"npm": "npm", "pnpm": "pnpm", "yarn": "Yarn", "bun": "Bun", "pip": "pip", "poetry": "Poetry", "uv": "uv", "pipenv": "Pipenv",
		"maven": "Maven", "gradle": "Gradle", "dotnet": "NuGet", "go": "Go modules", "composer": "Composer", "bundler": "Bundler", "cargo": "Cargo",
		"cmake": "CMake", "make": "Make"}
	s := names[p.Name]
	if p.Name == "kotlin" && p.Version != "" {
		s += " on Java " + p.Version // the version is the Java's
	} else if p.Version != "" {
		s += " " + p.Version
	}
	if m := managers[p.Manager]; m != "" {
		s += " with " + m
	}
	if p.Dir != "" {
		s += " in " + p.Dir
	}
	return s
}

// ---------------------------------------------------------------------------
// Reading files

// reader reads inside the project folder only. A link that points out of it
// is treated as missing.
type reader struct{ dir *os.Root }

func inRoot(rel string) string {
	if rel = path.Clean(rel); rel == "/" || rel == "" {
		return "."
	}
	return filepath.FromSlash(rel)
}

func (r *reader) stat(rel string) os.FileInfo {
	if r.dir == nil {
		return nil
	}
	st, err := r.dir.Lstat(inRoot(rel))
	if err != nil {
		return nil
	}
	return st
}

func (r *reader) exists(rel string) bool {
	st := r.stat(rel)
	return st != nil && st.Mode().IsRegular()
}

func (r *reader) isDir(rel string) bool {
	st := r.stat(rel)
	return st != nil && st.IsDir()
}

// text reads a regular file, at most 1 MiB of it. Links are not followed.
func (r *reader) text(rel string) string {
	if !r.exists(rel) {
		return ""
	}
	f, err := r.dir.Open(inRoot(rel))
	if err != nil {
		return ""
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil {
		return ""
	}
	return strings.TrimPrefix(string(b), "\ufeff")
}

func (r *reader) list(dir string) []os.DirEntry {
	if r.dir == nil {
		return nil
	}
	f, err := r.dir.Open(inRoot(dir))
	if err != nil {
		return nil
	}
	defer f.Close()
	ents, _ := f.ReadDir(-1)
	sort.Slice(ents, func(i, j int) bool { return ents[i].Name() < ents[j].Name() })
	return ents
}

// any returns the first file in dir that matches one of the names.
func (r *reader) any(dir string, names []string) string {
	for _, n := range names {
		if !strings.HasPrefix(n, "*") {
			if r.exists(path.Join(dir, n)) {
				return path.Join(dir, n)
			}
			continue
		}
		for _, e := range r.list(dir) {
			if e.Type().IsRegular() && strings.HasSuffix(e.Name(), n[1:]) {
				return path.Join(dir, e.Name())
			}
		}
	}
	return ""
}

// up finds the nearest folder at or above dir that holds one of the names.
func (r *reader) up(dir string, names []string) (string, bool) {
	for {
		if r.any(dir, names) != "" {
			return dir, true
		}
		if dir == "" {
			return "", false
		}
		dir = parent(dir)
	}
}

// top finds the highest folder at or above dir that holds one of the names.
func (r *reader) top(dir string, names []string) (string, bool) {
	best, ok := "", false
	for {
		if r.any(dir, names) != "" {
			best, ok = dir, true
		}
		if dir == "" {
			return best, ok
		}
		dir = parent(dir)
	}
}

// upText looks for a file in dir and the folders above it.
func (r *reader) upText(dir, name string) (string, string) {
	for {
		p := path.Join(dir, name)
		if s := r.text(p); strings.TrimSpace(s) != "" {
			return s, p
		}
		if dir == "" {
			return "", ""
		}
		dir = parent(dir)
	}
}

func (r *reader) onlyBelow() (int, string, bool) {
	type hit struct {
		fam int
		dir string
	}
	var hits []hit
	var scan func(dir string, depth int)
	scan = func(dir string, depth int) {
		for _, e := range r.list(dir) {
			if !e.IsDir() || strings.HasPrefix(e.Name(), ".") || skipDirs[e.Name()] || len(hits) > 50 {
				continue
			}
			d := path.Join(dir, e.Name())
			for i := range families {
				if r.any(d, families[i].manifests) != "" {
					hits = append(hits, hit{i, d})
					break
				}
			}
			if depth > 1 {
				scan(d, depth-1)
			}
		}
	}
	scan("", 2)
	if len(hits) == 0 {
		return 0, "", false
	}
	// The shallowest package wins; families are in order of how common they
	// are, so the choice is the same every time.
	sort.SliceStable(hits, func(i, j int) bool {
		a, b := strings.Count(hits[i].dir, "/"), strings.Count(hits[j].dir, "/")
		if a != b {
			return a < b
		}
		if hits[i].fam != hits[j].fam {
			return hits[i].fam < hits[j].fam
		}
		return hits[i].dir < hits[j].dir
	})
	return hits[0].fam, hits[0].dir, true
}

var skipDirs = map[string]bool{"node_modules": true, "vendor": true, "dist": true, "build": true, "target": true, "venv": true, "third_party": true,
	"testdata": true, "fixtures": true, "examples": true, "docs": true, "bin": true, "obj": true}

func parent(dir string) string {
	d := path.Dir(dir)
	if d == "." || d == "/" {
		return ""
	}
	return d
}

func has(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func matchAny(name string, patterns []string) bool {
	for _, p := range patterns {
		if p == name || strings.HasPrefix(p, "*") && strings.HasSuffix(name, p[1:]) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// Versions

var numberRe = regexp.MustCompile(`\d+(?:\.\d+){0,2}`)

// toolVersion reads .tool-versions (asdf, mise).
func (r *reader) toolVersion(dir string, tools ...string) (string, string) {
	s, from := r.upText(dir, ".tool-versions")
	for _, l := range strings.Split(s, "\n") {
		f := strings.Fields(l)
		if len(f) >= 2 && has(tools, f[0]) {
			return f[1], from
		}
	}
	return "", ""
}

// parts splits a version into numbers; missing parts are -1.
func parts(v string) [3]int {
	out := [3]int{-1, -1, -1}
	m := numberRe.FindString(v)
	if m == "" {
		return out
	}
	for i, p := range strings.Split(m, ".") {
		n := 0
		for _, c := range p {
			n = n*10 + int(c-'0')
			if n > 100000 {
				return [3]int{-1, -1, -1}
			}
		}
		out[i] = n
	}
	return out
}

func majorMinor(v string) string {
	p := parts(v)
	switch {
	case p[0] < 0:
		return ""
	case p[1] < 0:
		return fmt.Sprint(p[0])
	}
	return fmt.Sprintf("%d.%d", p[0], p[1])
}

// allows reports whether a version range (npm, Composer, Python or Ruby
// style) accepts major.minor. It reads the common operators and is generous
// with anything else.
func allows(constraint string, major, minor int) bool {
	constraint = strings.TrimSpace(constraint)
	if constraint == "" || constraint == "*" {
		return true
	}
	for _, alt := range regexp.MustCompile(`\s*\|\|?\s*`).Split(constraint, -1) {
		if allowsAll(alt, major, minor) {
			return true
		}
	}
	return false
}

var termRe = regexp.MustCompile(`(\^|~>|~=|~|>=|<=|!=|===?|>|<|=)?\s*v?(\d+)(?:\.(\d+|x|\*))?(?:\.(\d+|x|\*))?`)

func allowsAll(alt string, major, minor int) bool {
	cmp := func(a, b int) int {
		// Compare major.minor with a version whose minor may be missing.
		if major != a {
			return major - a
		}
		if b < 0 {
			return 0
		}
		return minor - b
	}
	terms := termRe.FindAllStringSubmatch(alt, -1)
	if hy := regexp.MustCompile(`^\s*v?(\d+)(?:\.(\d+))?\S*\s+-\s+v?(\d+)(?:\.(\d+))?`).FindStringSubmatch(alt); hy != nil {
		return cmp(atoi(hy[1]), atoiOr(hy[2])) >= 0 && cmp(atoi(hy[3]), atoiOr(hy[4])) <= 0
	}
	for _, t := range terms {
		a, b := atoi(t[2]), atoiOr(t[3])
		hasPatch := t[4] != ""
		ok := true
		switch t[1] {
		case "^":
			ok = major == a && (b < 0 || minor >= b) && (a > 0 || b < 0 || minor == b)
		case "~", "~>", "~=":
			switch {
			case b < 0:
				ok = major == a
			case hasPatch:
				ok = major == a && minor == b
			default: // ~8.1 is 8.1 or later in Composer, only 8.1 in npm
				ok = major == a && minor >= b
			}
		case ">=":
			ok = cmp(a, b) >= 0
		case ">":
			if hasPatch {
				ok = cmp(a, b) >= 0
			} else {
				ok = cmp(a, b) > 0
			}
		case "<=":
			ok = cmp(a, b) <= 0
		case "<":
			if hasPatch && t[4] != "0" {
				ok = cmp(a, b) <= 0
			} else {
				ok = cmp(a, max(b, 0)) < 0
				if b < 0 {
					ok = major < a
				}
			}
		case "!=":
			ok = !(b >= 0 && !hasPatch && cmp(a, b) == 0)
		default: // exact or x-range
			ok = major == a && (b < 0 || minor == b)
		}
		if !ok {
			return false
		}
	}
	return true
}

func atoi(s string) int {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return -1
		}
		n = n*10 + int(c-'0')
		if n > 100000 {
			return -1
		}
	}
	return n
}

func atoiOr(s string) int {
	if s == "" {
		return -1
	}
	return atoi(s)
}

func merge(maps ...map[string]string) map[string]string {
	out := map[string]string{}
	for _, m := range maps {
		for k, v := range m {
			out[k] = v
		}
	}
	return out
}
