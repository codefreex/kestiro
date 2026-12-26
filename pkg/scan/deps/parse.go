// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package deps

import (
	"bufio"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

// MaxLockSize bounds how much of one lockfile is read.
const MaxLockSize = 64 << 20

type parser func(text string, file string) ([]Package, error)

var parsers = map[string]parser{
	"package-lock.json":   parseNPMLock,
	"npm-shrinkwrap.json": parseNPMLock,
	"pnpm-lock.yaml":      parsePNPMLock,
	"yarn.lock":           parseYarnLock,
	"bun.lock":            parseBunLock,
	"go.mod":              parseGoMod,
	"go.sum":              parseGoSum,
	"requirements.txt":    parseRequirements,
	"poetry.lock":         parsePoetryLock,
	"uv.lock":             parseUVLock,
	"pdm.lock":            parsePoetryLock,
	"Pipfile.lock":        parsePipfileLock,
	"composer.lock":       parseComposerLock,
	"Gemfile.lock":        parseGemfileLock,
	"Cargo.lock":          parseCargoLock,
	"pom.xml":             parsePom,
	"gradle.lockfile":     parseGradleLock,
	"packages.lock.json":  parseNuGetLock,
}

// IsManifest reports whether a file name is a supported lockfile.
func IsManifest(name string) bool {
	base := path.Base(name)
	if _, ok := parsers[base]; ok {
		return true
	}
	return isRequirementsName(base)
}

func isRequirementsName(base string) bool {
	return strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt")
}

func parserFor(name string) parser {
	base := path.Base(name)
	if p, ok := parsers[base]; ok {
		return p
	}
	if isRequirementsName(base) {
		return parseRequirements
	}
	return nil
}

// Discover parses every supported manifest among files.
func Discover(fsys fs.FS, files []string) ([]Package, []string) {
	var pkgs []Package
	var notes []string
	hasGoMod := map[string]bool{}
	for _, f := range files {
		if path.Base(f) == "go.mod" {
			hasGoMod[path.Dir(f)] = true
		}
	}
	for _, f := range files {
		p := parserFor(f)
		if p == nil {
			continue
		}
		if path.Base(f) == "go.sum" && hasGoMod[path.Dir(f)] {
			continue // go.mod lists every module the build needs
		}
		b, err := readCapped(fsys, f)
		if err != nil {
			notes = append(notes, fmt.Sprintf("Could not read %s: %v", f, err))
			continue
		}
		got, err := p(string(b), f)
		if err != nil {
			notes = append(notes, fmt.Sprintf("Could not parse %s: %v", f, err))
			continue
		}
		pkgs = append(pkgs, got...)
	}
	sort.SliceStable(pkgs, func(i, j int) bool {
		if pkgs[i].File != pkgs[j].File {
			return pkgs[i].File < pkgs[j].File
		}
		return pkgs[i].Name < pkgs[j].Name
	})
	return pkgs, notes
}

func readCapped(fsys fs.FS, name string) ([]byte, error) {
	f, err := fsys.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, MaxLockSize+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxLockSize {
		return nil, fmt.Errorf("larger than %d MB", MaxLockSize>>20)
	}
	return b, nil
}

// lineFinder finds the first line holding all needles.
type lineFinder struct {
	lines []string
}

func newLineFinder(text string) *lineFinder { return &lineFinder{lines: strings.Split(text, "\n")} }

func (lf *lineFinder) find(needles ...string) int {
outer:
	for i, l := range lf.lines {
		for _, n := range needles {
			if !strings.Contains(l, n) {
				continue outer
			}
		}
		return i + 1
	}
	return 0
}

// ---- npm ----

type npmLock struct {
	LockfileVersion int                   `json:"lockfileVersion"`
	Packages        map[string]npmLockPkg `json:"packages"`
	Dependencies    map[string]npmV1Dep   `json:"dependencies"`
}

type npmLockPkg struct {
	Name             string            `json:"name"`
	Version          string            `json:"version"`
	Dev              bool              `json:"dev"`
	DevOptional      bool              `json:"devOptional"`
	License          json.RawMessage   `json:"license"`
	HasInstallScript bool              `json:"hasInstallScript"`
	Link             bool              `json:"link"`
	Resolved         string            `json:"resolved"`
	Peer             map[string]string `json:"peerDependencies"`
	Dependencies     map[string]string `json:"dependencies"`
	DevDependencies  map[string]string `json:"devDependencies"`
	OptionalDeps     map[string]string `json:"optionalDependencies"`
}

type npmV1Dep struct {
	Version      string              `json:"version"`
	Resolved     string              `json:"resolved"`
	Requires     json.RawMessage     `json:"requires"`
	Dev          bool                `json:"dev"`
	Dependencies map[string]npmV1Dep `json:"dependencies"`
}

// keysOf lists the names in dependency maps.
func keysOf(ms ...map[string]string) []string {
	var out []string
	for _, m := range ms {
		for n := range m {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

// rawKeys reads {"name": "range"}; a lockfile may also have true there.
func rawKeys(raw json.RawMessage) []string {
	var m map[string]string
	if json.Unmarshal(raw, &m) != nil {
		return nil
	}
	return keysOf(m)
}

// elsewhere reports whether a package was taken from a host other than the
// public registry. An empty address says nothing.
func elsewhere(address string, public ...string) bool {
	if address == "" {
		return false
	}
	u, err := url.Parse(address)
	if err != nil || u.Host == "" {
		return true // git+ssh, file: and the like
	}
	for _, h := range public {
		if strings.EqualFold(u.Hostname(), h) {
			return false
		}
	}
	return true
}

func npmLicense(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var o struct {
		Type string `json:"type"`
	}
	if json.Unmarshal(raw, &o) == nil {
		return o.Type
	}
	return ""
}

func parseNPMLock(text, file string) ([]Package, error) {
	var l npmLock
	if err := json.Unmarshal([]byte(text), &l); err != nil {
		return nil, err
	}
	lf := newLineFinder(text)
	var out []Package
	if len(l.Packages) > 0 {
		root := l.Packages[""]
		direct := map[string]bool{}
		for _, m := range []map[string]string{root.Dependencies, root.DevDependencies, root.OptionalDeps} {
			for n := range m {
				direct[n] = true
			}
		}
		keys := make([]string, 0, len(l.Packages))
		for k := range l.Packages {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if k == "" {
				continue
			}
			p := l.Packages[k]
			i := strings.LastIndex(k, "node_modules/")
			if i < 0 || p.Link || p.Version == "" {
				continue // workspace folders and links
			}
			name := k[i+len("node_modules/"):]
			if p.Name != "" {
				name = p.Name
			}
			if strings.HasPrefix(p.Version, "file:") || strings.HasPrefix(p.Version, "link:") {
				continue
			}
			out = append(out, Package{
				Ecosystem: NPM, Name: name, Version: p.Version, File: file, Line: lf.find(`"` + k + `"`),
				Direct: k == "node_modules/"+name && direct[name], Dev: p.Dev || p.DevOptional,
				License: npmLicense(p.License), InstallScript: p.HasInstallScript,
				Requires: keysOf(p.Dependencies, p.OptionalDeps, p.Peer), Private: elsewhere(p.Resolved, "registry.npmjs.org", "registry.yarnpkg.com"),
			})
		}
		return out, nil
	}
	var walk func(m map[string]npmV1Dep, top bool)
	walk = func(m map[string]npmV1Dep, top bool) {
		for n, d := range m {
			if d.Version != "" && !strings.Contains(d.Version, ":") {
				out = append(out, Package{Ecosystem: NPM, Name: n, Version: d.Version, File: file, Line: lf.find(`"`+n+`"`, "{"), Direct: top, Dev: d.Dev,
					Requires: rawKeys(d.Requires), Private: elsewhere(d.Resolved, "registry.npmjs.org", "registry.yarnpkg.com")})
			}
			walk(d.Dependencies, false)
		}
	}
	walk(l.Dependencies, true)
	return dedupe(out), nil
}

// ---- pnpm ----

// parsePNPMLock reads every document of the file: newer versions of pnpm put
// what the package manager itself needs into one of its own, before the
// project's.
func parsePNPMLock(text, file string) ([]Package, error) {
	lf := newLineFinder(text)
	var out []Package
	for _, part := range yamlDocRe.Split(text, -1) {
		if strings.TrimSpace(part) == "" {
			continue
		}
		var doc map[string]any
		var err error
		if t := strings.TrimSpace(part); t[0] == '{' { // since version 13: JSON with commas after the last entry
			err = json.Unmarshal([]byte(lastCommaRe.ReplaceAllString(t, "$1$2")), &doc)
		} else {
			err = yaml.Unmarshal([]byte(part), &doc)
		}
		if err != nil {
			return nil, err
		}
		out = append(out, pnpmPackages(doc, lf, file)...)
	}
	return dedupe(out), nil
}

var (
	yamlDocRe = regexp.MustCompile(`(?m)^---\s*$`)
	// lastCommaRe matches a string, which stays, or a comma before a closing
	// bracket.
	lastCommaRe = regexp.MustCompile(`("(?:[^"\\]|\\.)*")|,(\s*[}\]])`)
)

func pnpmPackages(doc map[string]any, lf *lineFinder, file string) []Package {
	self := false
	direct := map[string]bool{}
	collect := func(m any) {
		mm, _ := m.(map[string]any)
		for _, sec := range []string{"dependencies", "devDependencies", "optionalDependencies"} {
			if deps, ok := mm[sec].(map[string]any); ok {
				for n := range deps {
					direct[n] = true
				}
			}
		}
	}
	collect(doc)
	for _, sec := range []string{"importers", "projects"} {
		imp, _ := doc[sec].(map[string]any)
		for _, v := range imp {
			collect(v)
			if m, _ := v.(map[string]any); m["packageManagerDependencies"] != nil {
				self = true // the packages of pnpm, not of the project
			}
		}
	}
	pkgs, _ := doc["packages"].(map[string]any)
	needs := map[string][]string{}
	for _, sec := range []string{"packages", "snapshots"} {
		m, _ := doc[sec].(map[string]any)
		for key, v := range m {
			name, _ := splitPNPMKey(key)
			d, _ := v.(map[string]any)
			for _, part := range []string{"dependencies", "optionalDependencies"} {
				dm, _ := d[part].(map[string]any)
				for n := range dm {
					needs[name] = appendUnique(needs[name], n)
				}
			}
		}
	}
	var out []Package
	for key, v := range pkgs {
		name, ver := splitPNPMKey(key)
		if name == "" || ver == "" {
			continue
		}
		dev := self
		if m, ok := v.(map[string]any); ok {
			if d, ok := m["dev"].(bool); ok {
				dev = d
			}
			if s, ok := m["version"].(string); ok && s != "" && !strings.Contains(s, ":") {
				ver = s
			}
		}
		out = append(out, Package{Ecosystem: NPM, Name: name, Version: ver, File: file, Line: lf.find(key), Direct: direct[name], Dev: dev, Requires: needs[name]})
	}
	return out
}

// splitPNPMKey handles the v5 (/name/1.0.0_peer), v6 (/name@1.0.0(peer))
// and v9 (name@1.0.0) key forms.
func splitPNPMKey(key string) (string, string) {
	k := strings.Trim(key, `"'`)
	k = strings.TrimPrefix(k, "/")
	if i := strings.Index(k, "("); i > 0 {
		k = k[:i]
	}
	at := strings.LastIndex(k, "@")
	if at > 0 {
		name, ver := k[:at], k[at+1:]
		if strings.Contains(ver, ":") || strings.Contains(ver, "/") {
			return "", ""
		}
		return name, ver
	}
	// v5: name/version_peer
	if i := strings.Index(k, "_"); i > 0 {
		k = k[:i]
	}
	slash := strings.LastIndex(k, "/")
	if slash <= 0 {
		return "", ""
	}
	return k[:slash], k[slash+1:]
}

// ---- bun ----

// parseBunLock reads bun.lock, JSON with commas after the last entry. The
// binary bun.lockb is not read.
func parseBunLock(text, file string) ([]Package, error) {
	type needs struct {
		Dependencies map[string]string `json:"dependencies"`
		Dev          map[string]string `json:"devDependencies"`
		Optional     map[string]string `json:"optionalDependencies"`
	}
	var doc struct {
		Workspaces map[string]needs             `json:"workspaces"`
		Packages   map[string][]json.RawMessage `json:"packages"`
	}
	if err := json.Unmarshal([]byte(lastCommaRe.ReplaceAllString(text, "$1$2")), &doc); err != nil {
		return nil, err
	}
	direct, dev := map[string]bool{}, map[string]bool{}
	for _, w := range doc.Workspaces {
		for _, m := range []map[string]string{w.Dependencies, w.Optional} {
			for n := range m {
				direct[n] = true
			}
		}
		for n := range w.Dev {
			dev[n] = true
		}
	}
	lf := newLineFinder(text)
	var out []Package
	for key, v := range doc.Packages {
		var id string
		if len(v) == 0 || json.Unmarshal(v[0], &id) != nil {
			continue
		}
		at := strings.LastIndex(id, "@")
		if at <= 0 || strings.ContainsAny(id[at+1:], ":/") { // from a folder, an address or the workspace
			continue
		}
		p := Package{Ecosystem: NPM, Name: id[:at], Version: id[at+1:], File: file, Line: lf.find(`"` + key + `": [`), Direct: direct[key] || dev[key], Dev: dev[key] && !direct[key]}
		for _, r := range v[1:] {
			var n needs
			if json.Unmarshal(r, &n) == nil {
				p.Requires = append(p.Requires, keysOf(n.Dependencies, n.Optional)...)
			}
		}
		out = append(out, p)
	}
	return dedupe(out), nil
}

// ---- yarn ----

func parseYarnLock(text, file string) ([]Package, error) {
	var out []Package
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(make([]byte, 1024*1024), 16*1024*1024)
	var names []string
	last, inDeps := -1, false // the entry being read, and whether its dependencies are
	header := 0
	n := 0
	for sc.Scan() {
		n++
		line := sc.Text()
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !strings.HasPrefix(line, " ") && strings.HasSuffix(line, ":") {
			names = nil
			last, inDeps = -1, false
			header = n
			specs := strings.TrimSuffix(line, ":")
			if strings.HasPrefix(specs, "__metadata") {
				continue
			}
			for _, sp := range strings.Split(specs, ",") {
				sp = strings.Trim(strings.TrimSpace(sp), `"`)
				at := strings.Index(sp[min(len(sp), 1):], "@") + 1
				if at <= 0 {
					continue
				}
				rangePart := sp[at+1:]
				if strings.HasPrefix(rangePart, "workspace:") || strings.HasPrefix(rangePart, "link:") || strings.HasPrefix(rangePart, "file:") || strings.HasPrefix(rangePart, "portal:") || strings.HasPrefix(rangePart, "patch:") {
					continue
				}
				name := sp[:at]
				// "name@npm:^1.0.0" is that package from the npm registry,
				// "name@npm:other@^1.0.0" is another one under this name.
				if r, ok := strings.CutPrefix(rangePart, "npm:"); ok {
					if i := strings.LastIndex(r, "@"); i > 0 {
						name = r[:i]
					}
				}
				names = append(names, name)
			}
			continue
		}
		t := strings.TrimSpace(line)
		if last >= 0 {
			if !strings.HasPrefix(line, "    ") {
				inDeps = t == "dependencies:" || t == "optionalDependencies:"
			} else if f := strings.Fields(t); inDeps && len(f) > 0 {
				out[last].Requires = append(out[last].Requires, strings.Trim(strings.TrimSuffix(f[0], ":"), `"`))
			}
		}
		if len(names) > 0 && (strings.HasPrefix(t, "version ") || strings.HasPrefix(t, "version:")) {
			v := strings.Trim(strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(t, "version:"), "version")), `"`)
			if v != "" && !strings.Contains(v, "use.local") {
				out = append(out, Package{Ecosystem: NPM, Name: names[0], Version: v, File: file, Line: header})
				last = len(out) - 1
			}
			names = nil
		}
	}
	return dedupe(out), sc.Err()
}

// ---- Go ----

var goReqRe = regexp.MustCompile(`^\s*(?:require\s+)?([^\s()]+)\s+(v[^\s]+)(\s*//\s*indirect)?`)
var goDirectiveRe = regexp.MustCompile(`^\s*(go|toolchain)\s+(?:go)?(\d+\.\d+(?:\.\d+)?)`)

func parseGoMod(text, file string) ([]Package, error) {
	var out []Package
	replace := map[string]string{}
	inReq, inRep := false, false
	goVer, toolchain := "", ""
	lines := strings.Split(text, "\n")
	for _, raw := range lines {
		l := strings.TrimSpace(raw)
		switch {
		case strings.HasPrefix(l, "replace ("):
			inRep = true
			continue
		case strings.HasPrefix(l, "require ("):
			inReq = true
			continue
		case l == ")":
			inReq, inRep = false, false
			continue
		}
		if inRep || strings.HasPrefix(l, "replace ") {
			body := strings.TrimPrefix(l, "replace ")
			if from, to, ok := strings.Cut(body, "=>"); ok {
				fp := strings.Fields(from)
				tp := strings.Fields(to)
				if len(fp) >= 1 && len(tp) == 2 {
					replace[fp[0]] = tp[1]
				} else if len(fp) >= 1 && len(tp) == 1 {
					replace[fp[0]] = "local"
				}
			}
		}
		if m := goDirectiveRe.FindStringSubmatch(raw); m != nil && !inReq {
			if m[1] == "go" {
				goVer = m[2]
			} else {
				toolchain = m[2]
			}
		}
	}
	for i, raw := range lines {
		l := strings.TrimSpace(raw)
		switch {
		case strings.HasPrefix(l, "require ("):
			inReq = true
			continue
		case l == ")":
			inReq = false
			continue
		}
		if !inReq && !strings.HasPrefix(l, "require ") {
			continue
		}
		m := goReqRe.FindStringSubmatch(raw)
		if m == nil {
			continue
		}
		mod, ver := m[1], m[2]
		if r, ok := replace[mod]; ok {
			if r == "local" {
				continue
			}
			ver = r
		}
		out = append(out, Package{Ecosystem: Go, Name: mod, Version: goVersion(ver), File: file, Line: i + 1, Direct: m[3] == ""})
	}
	if v := toolchain; v != "" || strings.Count(goVer, ".") == 2 {
		if v == "" {
			v = goVer
		}
		out = append(out, Package{Ecosystem: Go, Name: "stdlib", Version: v, File: file, Line: newLineFinder(text).find("go " + goVer)})
	}
	return out, nil
}

func goVersion(v string) string {
	return strings.TrimPrefix(v, "v")
}

func parseGoSum(text, file string) ([]Package, error) {
	var out []Package
	for i, l := range strings.Split(text, "\n") {
		f := strings.Fields(l)
		if len(f) < 3 || strings.HasSuffix(f[1], "/go.mod") {
			continue
		}
		out = append(out, Package{Ecosystem: Go, Name: f[0], Version: goVersion(f[1]), File: file, Line: i + 1})
	}
	return dedupe(out), nil
}

// ---- Python ----

var reqLineRe = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._\-]*)(?:\[[^\]]*\])?\s*(===?|~=|>=|<=|!=|>|<)?\s*([A-Za-z0-9.*+!_\-]+)?`)

func parseRequirements(text, file string) ([]Package, error) {
	var out []Package
	for i, raw := range strings.Split(text, "\n") {
		l := strings.TrimSpace(raw)
		if j := strings.Index(l, " #"); j >= 0 {
			l = strings.TrimSpace(l[:j])
		}
		if l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, "-") || strings.Contains(l, "://") {
			continue
		}
		if j := strings.Index(l, ";"); j >= 0 {
			l = strings.TrimSpace(l[:j])
		}
		m := reqLineRe.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		p := Package{Ecosystem: PyPI, Name: m[1], File: file, Line: i + 1, Direct: true}
		if m[2] == "==" || m[2] == "===" {
			if !strings.Contains(m[3], "*") {
				p.Version = m[3]
			}
		}
		out = append(out, p)
	}
	return out, nil
}

var tomlDepRe = regexp.MustCompile(`^(?:\{\s*name\s*=\s*"([^"]+)"|"([^" ]+))`)

// tomlPackages reads [[package]] tables from simple TOML lockfiles.
//
// The names in a package's dependencies (an array in Cargo.lock and uv.lock,
// the table [package.dependencies] in poetry.lock) are joined with spaces
// under the key " requires".
func tomlPackages(text string) []map[string]string {
	var out []map[string]string
	var cur, last map[string]string
	table, array := false, false
	need := func(n string) {
		if n = strings.Trim(n, `"' `); n != "" && last != nil {
			last[" requires"] = strings.TrimSpace(last[" requires"] + " " + n)
		}
	}
	for _, raw := range strings.Split(text, "\n") {
		l := strings.TrimSpace(raw)
		if array {
			if strings.HasPrefix(l, "]") {
				array = false
			} else if m := tomlDepRe.FindStringSubmatch(l); m != nil {
				need(m[1] + m[2])
			}
			continue
		}
		if l == "[[package]]" {
			cur = map[string]string{}
			last, table = cur, false
			out = append(out, cur)
			continue
		}
		if strings.HasPrefix(l, "[") {
			cur = nil // a sub-table such as [package.dependencies]
			table = l == "[package.dependencies]"
			continue
		}
		if table {
			if n, _, ok := strings.Cut(l, "="); ok {
				need(n)
			}
			continue
		}
		if cur == nil {
			continue
		}
		if l == "dependencies = [" {
			array = true
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if _, seen := cur[k]; seen {
			continue
		}
		if strings.HasPrefix(v, `"`) {
			if end := strings.Index(v[1:], `"`); end >= 0 {
				v = v[1 : end+1]
			}
		}
		cur[k] = v
	}
	return out
}

func parsePoetryLock(text, file string) ([]Package, error) {
	lf := newLineFinder(text)
	var out []Package
	for _, t := range tomlPackages(text) {
		if t["name"] == "" || t["version"] == "" {
			continue
		}
		out = append(out, Package{Ecosystem: PyPI, Name: t["name"], Version: t["version"], File: file, Line: lf.find(`name = "` + t["name"] + `"`), Dev: t["category"] == "dev", Requires: strings.Fields(t[" requires"])})
	}
	return out, nil
}

func parseUVLock(text, file string) ([]Package, error) {
	lf := newLineFinder(text)
	var out []Package
	for _, t := range tomlPackages(text) {
		src := t["source"]
		if strings.Contains(src, "registry") && !strings.Contains(src, "pypi.org") || strings.Contains(src, "git") {
			t["private"] = "true"
		}
		if t["name"] == "" || t["version"] == "" || strings.Contains(src, "editable") || strings.Contains(src, "virtual") {
			continue
		}
		out = append(out, Package{Ecosystem: PyPI, Name: t["name"], Version: t["version"], File: file, Line: lf.find(`name = "` + t["name"] + `"`), Requires: strings.Fields(t[" requires"]), Private: t["private"] != ""})
	}
	return out, nil
}

func parsePipfileLock(text, file string) ([]Package, error) {
	var doc map[string]json.RawMessage // "_meta" has another shape
	if err := json.Unmarshal([]byte(text), &doc); err != nil {
		return nil, err
	}
	lf := newLineFinder(text)
	var out []Package
	for sec, raw := range doc { // default, develop and the project's own groups
		if strings.HasPrefix(sec, "_") {
			continue
		}
		var pkgs map[string]struct {
			Version string `json:"version"`
		}
		if err := json.Unmarshal(raw, &pkgs); err != nil {
			return nil, err
		}
		for name, v := range pkgs {
			ver := strings.TrimPrefix(v.Version, "==")
			if ver == "" || strings.ContainsAny(ver, "<>*~") {
				continue
			}
			out = append(out, Package{Ecosystem: PyPI, Name: name, Version: ver, File: file, Line: lf.find(`"` + name + `"`), Dev: sec == "develop"})
		}
	}
	return out, nil
}

// ---- PHP ----

func parseComposerLock(text, file string) ([]Package, error) {
	type cpkg struct {
		Name    string          `json:"name"`
		Version string          `json:"version"`
		License []string        `json:"license"`
		Require json.RawMessage `json:"require"`
		Dist    struct {
			URL string `json:"url"`
		} `json:"dist"`
		NotificationURL string `json:"notification-url"`
		Autoload        struct {
			PSR4 json.RawMessage `json:"psr-4"`
			PSR0 json.RawMessage `json:"psr-0"`
		} `json:"autoload"`
	}
	var doc struct {
		Packages    []cpkg `json:"packages"`
		PackagesDev []cpkg `json:"packages-dev"`
	}
	if err := json.Unmarshal([]byte(text), &doc); err != nil {
		return nil, err
	}
	lf := newLineFinder(text)
	var out []Package
	add := func(ps []cpkg, dev bool) {
		for _, p := range ps {
			v := strings.TrimPrefix(p.Version, "v")
			if p.Name == "" || v == "" || strings.HasPrefix(v, "dev-") {
				continue
			}
			out = append(out, Package{Ecosystem: Packagist, Name: p.Name, Version: v, File: file, Line: lf.find(`"` + p.Name + `"`), Dev: dev, License: strings.Join(p.License, " OR "),
				Requires: anyKeys(p.Require), Namespaces: append(anyKeys(p.Autoload.PSR4), anyKeys(p.Autoload.PSR0)...),
				Private: p.NotificationURL != "" && !strings.Contains(p.NotificationURL, "packagist.org")})
		}
	}
	add(doc.Packages, false)
	add(doc.PackagesDev, true)
	return out, nil
}

// anyKeys lists the keys of a JSON object ([] stands for an empty one).
func anyKeys(raw json.RawMessage) []string {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ---- Ruby ----

var gemSpecRe = regexp.MustCompile(`^    ([A-Za-z0-9_.\-]+) \(([^)]+)\)$`)

func parseGemfileLock(text, file string) ([]Package, error) {
	var out []Package
	direct := map[string]bool{}
	section := ""
	lines := strings.Split(text, "\n")
	for _, raw := range lines {
		l := strings.TrimRight(raw, "\r")
		if l != "" && !strings.HasPrefix(l, " ") {
			section = l
			continue
		}
		if section == "DEPENDENCIES" {
			if f := strings.Fields(l); len(f) > 0 {
				direct[strings.TrimSuffix(f[0], "!")] = true
			}
		}
	}
	section = ""
	private := false
	for i, raw := range lines {
		l := strings.TrimRight(raw, "\r")
		if l != "" && !strings.HasPrefix(l, " ") {
			section = l
			continue
		}
		if section != "GEM" {
			continue
		}
		if r, ok := strings.CutPrefix(l, "  remote: "); ok {
			private = !strings.Contains(r, "rubygems.org")
		}
		m := gemSpecRe.FindStringSubmatch(l)
		if m == nil {
			if f := strings.Fields(l); len(out) > 0 && len(f) > 0 && strings.HasPrefix(l, "      ") {
				out[len(out)-1].Requires = append(out[len(out)-1].Requires, strings.TrimSuffix(f[0], "!"))
			}
			continue
		}
		ver := m[2]
		if j := strings.Index(ver, "-"); j > 0 {
			ver = ver[:j] // platform suffix such as -x86_64-linux
		}
		out = append(out, Package{Ecosystem: RubyGems, Name: m[1], Version: ver, File: file, Line: i + 1, Direct: direct[m[1]], Private: private})
	}
	return out, nil
}

// ---- Rust ----

func parseCargoLock(text, file string) ([]Package, error) {
	lf := newLineFinder(text)
	var out []Package
	for _, t := range tomlPackages(text) {
		if t["name"] == "" || t["version"] == "" || t["source"] == "" {
			continue // crates in this workspace have no source
		}
		out = append(out, Package{Ecosystem: Crates, Name: t["name"], Version: t["version"], File: file, Line: lf.find(`name = "` + t["name"] + `"`), Requires: strings.Fields(t[" requires"]), Private: !strings.Contains(t["source"], "crates.io-index")})
	}
	return out, nil
}

// ---- Java and .NET ----

func parsePom(text, file string) ([]Package, error) {
	var doc struct {
		Properties struct {
			Entries []struct {
				XMLName xml.Name
				Value   string `xml:",chardata"`
			} `xml:",any"`
		} `xml:"properties"`
		Version      string `xml:"version"`
		Dependencies struct {
			Dependency []struct {
				GroupID    string `xml:"groupId"`
				ArtifactID string `xml:"artifactId"`
				Version    string `xml:"version"`
				Scope      string `xml:"scope"`
			} `xml:"dependency"`
		} `xml:"dependencies"`
	}
	if err := xml.Unmarshal([]byte(text), &doc); err != nil {
		return nil, err
	}
	props := map[string]string{"project.version": doc.Version}
	for _, e := range doc.Properties.Entries {
		props[e.XMLName.Local] = strings.TrimSpace(e.Value)
	}
	lf := newLineFinder(text)
	var out []Package
	for _, d := range doc.Dependencies.Dependency {
		v := strings.TrimSpace(d.Version)
		if strings.HasPrefix(v, "${") && strings.HasSuffix(v, "}") {
			v = props[v[2:len(v)-1]]
		}
		if d.GroupID == "" || d.ArtifactID == "" || v == "" || strings.ContainsAny(v, "$[(,") {
			continue
		}
		out = append(out, Package{Ecosystem: Maven, Name: d.GroupID + ":" + d.ArtifactID, Version: v, File: file, Line: lf.find("<artifactId>" + d.ArtifactID + "</artifactId>"), Direct: true, Dev: d.Scope == "test"})
	}
	return out, nil
}

func parseGradleLock(text, file string) ([]Package, error) {
	var out []Package
	for i, l := range strings.Split(text, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, "empty=") {
			continue
		}
		coord, cfgs, _ := strings.Cut(l, "=")
		parts := strings.Split(coord, ":")
		if len(parts) != 3 {
			continue
		}
		dev := strings.Contains(cfgs, "test") && !strings.Contains(cfgs, "runtimeClasspath") && !strings.Contains(cfgs, "compileClasspath")
		out = append(out, Package{Ecosystem: Maven, Name: parts[0] + ":" + parts[1], Version: parts[2], File: file, Line: i + 1, Dev: dev})
	}
	return out, nil
}

func parseNuGetLock(text, file string) ([]Package, error) {
	var doc struct {
		Dependencies map[string]map[string]struct {
			Type     string            `json:"type"`
			Resolved string            `json:"resolved"`
			Needs    map[string]string `json:"dependencies"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal([]byte(text), &doc); err != nil {
		return nil, err
	}
	lf := newLineFinder(text)
	var out []Package
	for _, fw := range doc.Dependencies {
		for name, d := range fw {
			if d.Resolved == "" || d.Type == "Project" {
				continue
			}
			out = append(out, Package{Ecosystem: NuGet, Name: name, Version: d.Resolved, File: file, Line: lf.find(`"` + name + `"`), Direct: d.Type == "Direct", Requires: keysOf(d.Needs)})
		}
	}
	return dedupe(out), nil
}

func dedupe(ps []Package) []Package {
	seen := map[string]int{}
	var out []Package
	for _, p := range ps {
		k := p.Key() + "|" + p.File
		if i, ok := seen[k]; ok {
			if p.Direct {
				out[i].Direct = true
			}
			if !p.Dev {
				out[i].Dev = false
			}
			for _, n := range p.Requires {
				out[i].Requires = appendUnique(out[i].Requires, n)
			}
			continue
		}
		seen[k] = len(out)
		out = append(out, p)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
