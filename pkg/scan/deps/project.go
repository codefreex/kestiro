// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package deps

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode/utf16"

	"github.com/codefreex/kestiro/pkg/safeyaml"
)

// Open is a file with packages that could not be checked.
type Open struct {
	File string `json:"file"`
	// Packages counts the packages that the file names without an exact
	// version, and Names lists the first of them.
	Packages int      `json:"packages"`
	Names    []string `json:"names,omitempty"`
	// Indirect is true when the packages that the named ones bring in are not
	// known either, because no lock file lists them.
	Indirect bool `json:"indirect_packages_unknown,omitempty"`
	// Problem says why the file could not be read at all.
	Problem string `json:"problem,omitempty"`
	Do      string `json:"what_to_do,omitempty"`
}

// String is the sentence for a person.
func (o Open) String() string {
	if o.Problem != "" {
		return o.Problem
	}
	s := ""
	switch {
	case o.Packages == 1:
		s = o.File + " names 1 package without an exact version, so it was not checked."
	case o.Packages > 1:
		s = fmt.Sprintf("%s names %d packages without an exact version, so they were not checked.", o.File, o.Packages)
	default:
		s = o.File + ": its own packages were checked, but not the packages that they bring in."
	}
	if o.Packages > 0 && o.Indirect {
		s += " Packages that other packages bring in were not checked either."
	}
	return s + " " + o.Do
}

// Project is what the lock files and manifests of a project say.
type Project struct {
	Packages []Package
	Open     []Open
}

// maxOpenNotes bounds the sentences for one project; Open has every file.
const maxOpenNotes = 10

// Notes says in sentences what was not checked.
func (p Project) Notes() []string {
	var out []string
	for i, o := range p.Open {
		if i == maxOpenNotes && len(p.Open) > maxOpenNotes+1 {
			n := 0
			for _, o := range p.Open[i:] {
				n += o.Packages
			}
			out = append(out, fmt.Sprintf("%d more files have packages that were not checked, %d of them named without an exact version. Commit their lock files.", len(p.Open)-i, n))
			break
		}
		out = append(out, o.String())
	}
	return out
}

// Unchecked counts the named packages without a version.
func (p Project) Unchecked() int {
	n := 0
	for _, o := range p.Open {
		n += o.Packages
	}
	return n
}

// IsPackageFile reports whether ReadProject reads packages from a file: a
// lock file, or a manifest that people write.
func IsPackageFile(name string) bool { return IsManifest(name) || IsDeclaration(name) }

// ReadProject reads the packages of a project: from the lock files, and from
// each manifest that no lock file covers. Lock files that are not among
// files, because only changed files are looked at, still count.
func ReadProject(fsys fs.FS, files []string) Project {
	return ReadProjectContext(context.Background(), fsys, files)
}

// ReadProjectContext stops when the context ends. The files that were not read
// by then are in Open.
func ReadProjectContext(ctx context.Context, fsys fs.FS, files []string) Project {
	r := newReader(ctx, fsys)
	var p Project
	files, p.Open = r.follow(files)
	r.names(files)
	var manual []string
	gradleLocks, nugetLocks := []string{}, []string{}
	for _, f := range files {
		switch base := path.Base(f); {
		case !IsManifest(f) && !r.isReq(f):
			if IsDeclaration(f) {
				manual = append(manual, f)
			}
			continue
		case base == "go.sum" && slices.Contains(files, path.Join(path.Dir(f), "go.mod")):
			continue // go.mod lists every module the build needs
		case base == "gradle.lockfile":
			gradleLocks = append(gradleLocks, f)
		case base == "packages.lock.json":
			nugetLocks = append(nugetLocks, f)
		}
		l := r.lock(f)
		if l.err != nil {
			p.Open = append(p.Open, Open{File: f, Problem: l.err.Error()})
			continue
		}
		pkgs := l.pkgs
		o := Open{File: f, Names: l.open}
		if l.note != "" {
			p.Open = append(p.Open, Open{File: f, Problem: l.note})
		}
		if r.isReq(f) {
			unasked := 0
			if pkgs, o.Names, unasked = r.requirements(f, pkgs, files); unasked > 0 {
				p.Open = append(p.Open, Open{File: f, Problem: unaskedNote(f, unasked)})
			}
		} else if path.Base(f) == "pom.xml" {
			o.Indirect = len(l.pkgs)+len(l.open) > 0
		} else if path.Base(f) == "go.mod" {
			o.Indirect = len(l.pkgs) > 0 && !goListsAll(r.lockText(f))
		}
		p.Packages = append(p.Packages, pkgs...)
		r.add(&p, o)
	}
	manual = slices.DeleteFunc(manual, r.covered)
	list, bad := r.declared(manual)
	for _, f := range sortedKeys(bad) {
		p.Open = append(p.Open, Open{File: f, Problem: bad[f]})
	}
	byFile := map[string][]Declared{}
	central := map[string][]string{} // folders of the projects that take a version from the central .NET file
	catalogs := map[string]bool{}    // whether a part without a lock file uses the catalogue
	for _, d := range list {
		if d.Central {
			central[strings.ToLower(d.Name)] = append(central[strings.ToLower(d.Name)], path.Dir(d.File))
		}
	}
	for _, d := range list {
		base, dir := path.Base(d.File), path.Dir(d.File)
		skip := d.Central
		switch {
		case d.Ecosystem == Maven:
			if isCatalog(base) {
				top := path.Dir(dir)
				used, ok := catalogs[top]
				if !ok {
					used = r.usesCatalog(top, manual)
					catalogs[top] = used
				}
				skip = !used && len(r.lock(path.Join(top, "gradle.lockfile")).pkgs) > 0 || r.lockedGradle(top, d.Name, d.Version, used, gradleLocks)
			} else {
				skip = r.lockedGradle(dir, d.Name, d.Version, d.Version != "", gradleLocks)
			}
		case isProps(base):
			// The lock file of one project says nothing about another project
			// that has none.
			loose := slices.ContainsFunc(central[strings.ToLower(d.Name)], func(at string) bool { return under(dir, at+"/") })
			if base != "Directory.Packages.props" {
				loose = slices.ContainsFunc(manual, func(f string) bool { return isDotnetProject(f) && under(dir, f) })
			}
			skip = skip || slices.ContainsFunc(nugetLocks, func(f string) bool {
				return under(dir, f) && r.lock(f).has(d.Name) && (!loose || r.lock(f).hasExactly(d.Name, d.Version))
			})
		case base == "pyproject.toml" || base == "Pipfile":
			skip = r.lockedPython(dir, d.Name) || r.pinnedPython(dir, d.Name, "", files)
		}
		if !skip {
			byFile[d.File] = append(byFile[d.File], d)
		}
	}
	for _, f := range sortedKeys(byFile) {
		o := Open{File: f, Indirect: !isPackagesConfig(path.Base(f))} // it lists every package
		known := map[string]bool{}
		for _, d := range byFile[f] {
			if d.Version != "" {
				known[d.Name] = true
				p.Packages = append(p.Packages, d.pkg())
			}
		}
		for _, d := range byFile[f] {
			if !known[d.Name] {
				o.Names = append(o.Names, d.Name)
			}
		}
		r.add(&p, o)
	}
	sortPackages(p.Packages)
	sort.SliceStable(p.Open, func(i, j int) bool { return p.Open[i].File < p.Open[j].File })
	return p
}

func (r *reader) add(p *Project, o Open) {
	sort.Strings(o.Names)
	o.Names = slices.Compact(o.Names)
	o.Packages, o.Do = len(o.Names), r.what(o.File, len(o.Names) > 0)
	o.Names = o.Names[:min(len(o.Names), 50)]
	if o.Packages > 0 || o.Indirect {
		p.Open = append(p.Open, o)
	}
}

func (d Declared) pkg() Package {
	return Package{Ecosystem: d.Ecosystem, Name: d.Name, Version: d.Version, File: d.File, Line: d.Line, Direct: true, Dev: d.Dev, Private: d.Private}
}

func sortPackages(pkgs []Package) {
	sort.SliceStable(pkgs, func(i, j int) bool {
		if pkgs[i].File != pkgs[j].File {
			return pkgs[i].File < pkgs[j].File
		}
		return pkgs[i].Name < pkgs[j].Name
	})
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// under reports whether a file is in a folder or below it.
func under(dir, file string) bool { return dir == "." || strings.HasPrefix(file, dir+"/") }

// reader reads each file of a project once.
type reader struct {
	ctx       context.Context //nolint:containedctx // one reader is one read of a project
	fsys      fs.FS
	texts     map[string]string
	lockTexts map[string]string
	locks     map[string]*lockFile
	vars      map[string]map[string]string // names in Gradle files, see gradleLookup
	members   map[string]map[string]bool   // folders in a lock file, see lockFolders
	lists     map[string]map[string]gradleList
	catalogs  map[string]bool // build files that use the version catalogue
	poms      map[string]*pomFile
	msbuild   map[string]*msbuildFile

	// See follow.
	reqs   map[string]bool
	limits map[string]bool // constraints
	pins   map[string]bool // files that a -c line names, also when they are lists of their own
	sets   map[string]string
	// See names.
	asked, limited map[string]map[string]bool

	listed int             // packages from lists in Gradle files, see maxListed
	cut    map[string]bool // Gradle files whose lists were not read to the end
}

func newReader(ctx context.Context, fsys fs.FS) *reader {
	return &reader{ctx: ctx, fsys: newInside(fsys), texts: map[string]string{}, lockTexts: map[string]string{}, locks: map[string]*lockFile{}, vars: map[string]map[string]string{},
		members: map[string]map[string]bool{}, lists: map[string]map[string]gradleList{}, catalogs: map[string]bool{}, poms: map[string]*pomFile{}, msbuild: map[string]*msbuildFile{}, reqs: map[string]bool{}, limits: map[string]bool{}, pins: map[string]bool{}, sets: map[string]string{}, cut: map[string]bool{}}
}

var errStopped = errors.New("the scan was stopped")

func (r *reader) read(name string, most int64) (string, error) {
	if r.ctx.Err() != nil {
		return "", errStopped
	}
	b, err := readUpTo(r.fsys, name, most)
	if err != nil {
		return "", err
	}
	return plainText(b)
}

// plainText decodes UTF-8, and the UTF-16 that Windows tools write.
func plainText(b []byte) (string, error) {
	if len(b) > 1 && (b[0] == 0xff && b[1] == 0xfe || b[0] == 0xfe && b[1] == 0xff) {
		low, high := 0, 1
		if b[0] == 0xfe {
			low, high = 1, 0
		}
		u := make([]uint16, 0, len(b)/2)
		for i := 2; i+1 < len(b); i += 2 {
			u = append(u, uint16(b[i+low])|uint16(b[i+high])<<8)
		}
		b = []byte(string(utf16.Decode(u)))
	}
	if bytes.IndexByte(b, 0) >= 0 {
		return "", errors.New("it is not a plain text file")
	}
	return strings.TrimPrefix(string(b), "\ufeff"), nil
}

// file is the text of a small file, or "" when it cannot be read.
func (r *reader) file(name string) string {
	t, ok := r.texts[name]
	if !ok {
		t, _ = r.read(name, maxManifest)
		r.texts[name] = t
	}
	return t
}

// near is the text of the nearest file with this name, from a folder up.
func (r *reader) near(dir, name string) string { return r.file(r.nearest(dir, name)) }

func (r *reader) nearest(dir, name string) string {
	for {
		f := path.Join(dir, name)
		if r.file(f) != "" || dir == "." || dir == "/" || dir == "" {
			return f
		}
		dir = path.Dir(dir)
	}
}

type lockFile struct {
	pkgs   []Package
	open   []string // named without a version (pom.xml)
	others bool     // a list of requirements has lines that are no packages
	note   string   // what could not be read of a list of requirements
	err    error
	names  map[string][]string // the versions of each package
}

func (l *lockFile) has(name string) bool { return len(l.versions(name)) > 0 }

func (l *lockFile) hasExactly(name, version string) bool {
	return slices.Contains(l.versions(name), version)
}

func (l *lockFile) versions(name string) []string {
	if l.names == nil {
		l.names = map[string][]string{}
		for _, p := range l.pkgs {
			if p.Version != "" {
				n := normalizeName(p.Ecosystem, p.Name)
				l.names[n] = append(l.names[n], p.Version)
			}
		}
	}
	if len(l.pkgs) == 0 {
		return nil
	}
	return l.names[normalizeName(l.pkgs[0].Ecosystem, name)]
}

func normalizeName(eco Ecosystem, name string) string {
	if eco == PyPI {
		return normalizePyPI(name)
	}
	return strings.ToLower(name)
}

// lock parses a file that IsManifest knows.
func (r *reader) lock(name string) *lockFile {
	if l := r.locks[name]; l != nil {
		return l
	}
	l := &lockFile{}
	r.locks[name] = l
	text, err := r.read(name, MaxLockSize)
	switch {
	case err != nil:
		l.err = fmt.Errorf("Could not read %s: %w", name, err) //nolint:staticcheck // a sentence for a person
	case path.Base(name) == "pom.xml":
		l.pkgs, l.open, err = r.pom(name, text)
	case r.isReq(name):
		other := 0
		l.pkgs, other = requirementLines(text, name)
		if len(l.pkgs) > 0 || r.reqs[name] || strings.HasPrefix(path.Base(name), "requirements") {
			l.note = requirementsNote(name, l.pkgs, other)
		} // else a text such as system-requirements.txt, which nobody takes for a list
		l.others = other > 0
	default:
		l.pkgs, err = parsers[path.Base(name)](text, name)
	}
	if err != nil && l.err == nil {
		l.err = fmt.Errorf("Could not parse %s: %w", name, err) //nolint:staticcheck // a sentence for a person
	}
	return l
}

var npmLocks = []string{"package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock"}
var pyLocks = []string{"poetry.lock", "uv.lock", "pdm.lock", "Pipfile.lock"}

// covered reports whether a lock file lists the packages of a manifest: one
// in the same folder, or the one of a workspace that the folder belongs to.
func (r *reader) covered(file string) bool {
	dir, base := path.Dir(file), path.Base(file)
	// Only a lock file with packages in it says something.
	good := func(d, name string) bool {
		l := r.lock(path.Join(d, name))
		return l.err == nil && len(l.pkgs) > 0
	}
	var names []string
	var member func(top, rel, lock string) bool
	switch {
	case base == "package.json":
		names, member = npmLocks, r.npmMember
	case base == "composer.json":
		names, member = []string{"composer.lock"}, func(top, _, lock string) bool {
			var own struct {
				Name string `json:"name"`
			}
			var root struct {
				Replace map[string]string `json:"replace"`
			}
			_ = json.Unmarshal([]byte(r.file(file)), &own)
			_ = json.Unmarshal([]byte(r.file(path.Join(top, "composer.json"))), &root)
			_, replaced := root.Replace[own.Name]
			return own.Name != "" && (replaced || strings.Contains(r.lockText(lock), `"`+own.Name+`"`))
		}
	case base == "Cargo.toml":
		names, member = []string{"Cargo.lock"}, func(top, rel, lock string) bool {
			if globMember(tomlMembers(r.file(path.Join(top, "Cargo.toml"))), rel) {
				return true
			}
			// Folders that a member depends on belong to the workspace too.
			name := crateName(r.file(file))
			return name != "" && slices.ContainsFunc(tomlPackages(r.lockText(lock)), func(t map[string]string) bool { return t["source"] == "" && t["name"] == name })
		}
	case base == "pyproject.toml":
		names, member = pyLocks, func(top, rel, lock string) bool {
			// A package can have the name of a folder, so only an address counts.
			return regexp.MustCompile(`\b(?:editable|virtual|directory|path|url)\s*=\s*"(?:\./)?`+regexp.QuoteMeta(rel)+`"`).MatchString(r.lockText(lock)) || globMember(tomlMembers(r.file(path.Join(top, "pyproject.toml"))), rel)
		}
	case base == "Pipfile":
		names = []string{"Pipfile.lock"}
	case base == "setup.py" || base == "setup.cfg":
		names = pyLocks
	case base == "gems.rb":
		names = []string{"gems.locked"}
	case base == "Gemfile":
		names, member = []string{"Gemfile.lock"}, func(_, rel, lock string) bool {
			return regexp.MustCompile(`(?m)^  remote: (?:\./)?` + regexp.QuoteMeta(rel) + `\r?$`).MatchString(r.lockText(lock))
		}
	case isGradle(base):
		names = []string{"gradle.lockfile"}
	case isDotnetProject(base):
		names = []string{"packages.lock.json"}
	}
	for _, n := range names {
		if good(dir, n) {
			return true
		}
	}
	for top := dir; member != nil && top != "." && top != "/" && top != ""; {
		top = path.Dir(top)
		rel := dir
		if top != "." {
			rel = strings.TrimPrefix(dir, top+"/")
		}
		for _, n := range names {
			if good(top, n) && member(top, rel, path.Join(top, n)) {
				return true
			}
		}
	}
	return false
}

func (r *reader) lockText(name string) string {
	t, ok := r.lockTexts[name]
	if !ok {
		t, _ = r.read(name, MaxLockSize)
		r.lockTexts[name] = t
	}
	return t
}

// npmMember reports whether a folder is one of the workspaces below top.
func (r *reader) npmMember(top, rel, lock string) bool {
	var globs []string
	if path.Base(lock) == "pnpm-lock.yaml" {
		var w struct {
			Packages []string `yaml:"packages"`
		}
		_ = safeyaml.Unmarshal([]byte(r.file(path.Join(top, "pnpm-workspace.yaml"))), &w)
		globs = w.Packages
	} else {
		var root struct {
			Workspaces json.RawMessage `json:"workspaces"`
		}
		_ = json.Unmarshal([]byte(r.file(path.Join(top, "package.json"))), &root)
		if json.Unmarshal(root.Workspaces, &globs) != nil {
			var o struct {
				Packages []string `json:"packages"`
			}
			_ = json.Unmarshal(root.Workspaces, &o)
			globs = o.Packages
		}
	}
	if globMember(globs, rel) {
		return true
	}
	// A folder that the project depends on is a part of the lock file too.
	if path.Base(lock) == "yarn.lock" { // "a@workspace:packages/a"
		return strings.Contains(r.lockText(lock), "@workspace:"+rel+`"`)
	}
	return r.lockFolders(lock)[rel]
}

// lockFolders lists the folders of the project that a lock file knows.
func (r *reader) lockFolders(lock string) map[string]bool {
	out, ok := r.members[lock]
	if ok {
		return out
	}
	out = map[string]bool{}
	r.members[lock] = out
	text := r.lockText(lock)
	switch path.Base(lock) {
	case "pnpm-lock.yaml":
		docs, _ := pnpmDocs(text)
		for _, doc := range docs {
			for _, sec := range []string{"importers", "projects"} {
				m, _ := doc[sec].(map[string]any)
				for k := range m {
					out[k] = true
				}
			}
		}
	case "bun.lock":
		var doc struct {
			Workspaces map[string]json.RawMessage `json:"workspaces"`
		}
		_ = json.Unmarshal([]byte(lastCommaRe.ReplaceAllString(text, "$1$2")), &doc)
		for k := range doc.Workspaces {
			out[k] = true
		}
	default:
		var doc struct {
			Packages     map[string]json.RawMessage `json:"packages"`
			Dependencies map[string]struct {
				Version string `json:"version"`
			} `json:"dependencies"`
		}
		_ = json.Unmarshal([]byte(text), &doc)
		for k := range doc.Packages {
			out[k] = true
		}
		for _, d := range doc.Dependencies { // version 1
			if f, ok := strings.CutPrefix(d.Version, "file:"); ok {
				out[path.Clean(f)] = true
			}
		}
	}
	return out
}

// globMember matches a folder with a list such as packages/*, !packages/old.
func globMember(globs []string, rel string) bool {
	in := false
	for _, g := range globs {
		no := strings.HasPrefix(g, "!")
		g = strings.Trim(strings.TrimPrefix(strings.TrimPrefix(g, "!"), "./"), "/")
		if globPath(strings.Split(g, "/"), strings.Split(rel, "/")) {
			in = !no
		}
	}
	return in
}

// globPath goes back to the last ** only, so the time grows with the length of
// the pattern and of the folder, not with their combinations.
func globPath(glob, parts []string) bool {
	g, p, star, from := 0, 0, -1, 0
	for p < len(parts) {
		ok := false
		if g < len(glob) && glob[g] != "**" {
			ok, _ = path.Match(glob[g], parts[p])
		}
		switch {
		case ok:
			g, p = g+1, p+1
		case g < len(glob) && glob[g] == "**":
			star, from, g = g, p, g+1
		case star >= 0:
			from++
			g, p = star+1, from
		default:
			return false
		}
	}
	for g < len(glob) && glob[g] == "**" {
		g++
	}
	return g == len(glob)
}

var (
	tomlMembersRe = regexp.MustCompile(`(?ms)^\s*members\s*=\s*\[([^\]]*)\]`)
	crateNameRe   = regexp.MustCompile(`(?ms)^\[package\]\s*$.*?^\s*name\s*=\s*"([^"]+)"`)
)

func crateName(text string) string {
	if m := crateNameRe.FindStringSubmatch(text); m != nil {
		return m[1]
	}
	return ""
}

// tomlMembers lists the workspace members in a Cargo.toml or pyproject.toml.
func tomlMembers(text string) []string {
	var out []string
	if m := tomlMembersRe.FindStringSubmatch(text); m != nil {
		for _, s := range tomlTextRe.FindAllStringSubmatch(m[1], -1) {
			out = append(out, s[1]+s[2])
		}
	}
	return out
}

// lockedGradle reports whether the lock files of the same build say which
// version of a package a file without one gets. Gradle writes one lock file
// for each part of a build, and it only counts for that part: with exact, a
// lock file has to have the same version.
func (r *reader) lockedGradle(dir, name, version string, exact bool, locks []string) bool {
	for _, f := range locks {
		if under(dir, f) && r.lock(f).has(name) && (!exact || r.lock(f).hasExactly(name, version)) {
			return true
		}
	}
	for d := dir; version != "" && d != "." && d != "/" && d != ""; {
		d = path.Dir(d)
		if r.lock(path.Join(d, "gradle.lockfile")).hasExactly(name, version) && r.file(path.Join(d, "settings.gradle"))+r.file(path.Join(d, "settings.gradle.kts")) != "" {
			return true
		}
	}
	return false
}

var catalogUseRe = regexp.MustCompile(`(?i)\b\w*libs\.(\w+)`)

// usesCatalog reports whether a build file that no lock file covers takes
// packages from the version catalogue of a build.
func (r *reader) usesCatalog(top string, manual []string) bool {
	return slices.ContainsFunc(manual, func(f string) bool {
		if !isGradle(path.Base(f)) || !under(top, f) {
			return false
		}
		uses, ok := r.catalogs[f]
		if !ok {
			uses = slices.ContainsFunc(catalogUseRe.FindAllStringSubmatch(r.gradleText(f), -1), func(m []string) bool { return m[1] != "plugins" && m[1] != "versions" })
			r.catalogs[f] = uses
		}
		return uses
	})
}

func (r *reader) lockedPython(dir, name string) bool {
	return slices.ContainsFunc(pyLocks, func(n string) bool { return r.lock(path.Join(dir, n)).has(name) })
}

// pinnedPython reports whether a requirements file next to a manifest has the
// exact version, or this one: pip-compile and uv write such files.
func (r *reader) pinnedPython(dir, name, version string, files []string) bool {
	return slices.ContainsFunc(files, func(f string) bool {
		return path.Dir(f) == dir && r.isReq(f) && !strings.HasSuffix(f, ".in") && r.lock(f).has(name) && (version == "" || r.lock(f).hasExactly(name, version))
	})
}

// what says how to get a lock file, in the tool of the project.
func (r *reader) what(file string, missing bool) string {
	dir, base := path.Dir(file), path.Base(file)
	cmd := ""
	switch {
	case base == "package.json":
		cmd = "npm install --package-lock-only"
		has := func(n string) bool { _, err := fs.Stat(r.fsys, path.Join(dir, n)); return err == nil }
		var m struct {
			Manager string `json:"packageManager"`
		}
		_ = json.Unmarshal([]byte(r.file(file)), &m)
		tool, _, _ := strings.Cut(m.Manager, "@")
		switch {
		case tool == "pnpm" || has("pnpm-workspace.yaml") || has("pnpm-lock.yaml"):
			cmd = "pnpm install --lockfile-only"
		case tool == "yarn" || has("yarn.lock") || has(".yarnrc.yml"):
			cmd = "yarn install"
		case tool == "bun" || has("bun.lockb") || has("bun.lock"):
			cmd = "bun install --save-text-lockfile --lockfile-only"
		}
	case base == "composer.json":
		cmd = "composer update --no-install"
	case base == "Gemfile" || base == "gems.rb":
		cmd = "bundle lock"
	case base == "go.mod":
		return "To check them all, set its go line to 1.17 or later, run go mod tidy" + inFolder(dir) + " and scan again."
	case base == "Cargo.toml":
		cmd = "cargo generate-lockfile"
	case base == "Pipfile":
		cmd = "pipenv lock"
	case base == "pyproject.toml":
		cmd = "uv lock"
		if t := r.file(file); strings.Contains(t, "[tool.poetry") {
			cmd = "poetry lock"
		} else if strings.Contains(t, "[tool.pdm") {
			cmd = "pdm lock"
		}
	case isPackagesConfig(base):
		return "Write the exact versions into it, then scan again."
	case isProps(base) || isDotnetProject(base):
		cmd = "dotnet restore --use-lock-file"
	case r.isReq(file):
		return "Write exact versions with == (pip freeze lists them), or commit a lock file, then scan again."
	case base == "pom.xml":
		s := "Maven has no lock file. "
		if missing {
			s += "Write the missing versions into it, or list "
		} else {
			s += "List "
		}
		return s + "every package with mvn org.cyclonedx:cyclonedx-maven-plugin:makeAggregateBom" + inFolder(dir) + " and check the list with kestiro sbom check --sbom " + path.Join(dir, "target/bom.json") + "."
	default: // Gradle
		if isCatalog(base) {
			dir = path.Dir(dir)
		}
		return "To check them all, turn on dependencyLocking { lockAllConfigurations() } in the build, run gradle dependencies --write-locks" + inFolder(dir) + " and scan again."
	}
	return "To check them all, create the lock file with " + cmd + inFolder(dir) + " and scan again."
}

func inFolder(dir string) string {
	if dir == "." {
		return ""
	}
	return " in " + dir
}
