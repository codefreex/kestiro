// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package deps

import (
	"bufio"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/codefreex/kestiro/pkg/safeyaml"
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
	"requirements.txt":    nil, // see requirementLines
	"poetry.lock":         parsePoetryLock,
	"uv.lock":             parseUVLock,
	"pdm.lock":            parsePoetryLock,
	"Pipfile.lock":        parsePipfileLock,
	"composer.lock":       parseComposerLock,
	"Gemfile.lock":        parseGemfileLock,
	"gems.locked":         parseGemfileLock,
	"Cargo.lock":          parseCargoLock,
	"pom.xml":             nil, // needs its parents, see reader.pom
	"gradle.lockfile":     parseGradleLock,
	"packages.lock.json":  parseNuGetLock,
}

// IsManifest reports whether a file name is a supported lockfile.
func IsManifest(name string) bool {
	base := path.Base(name)
	if _, ok := parsers[base]; ok {
		return true
	}
	return isRequirementsName(name)
}

// isRequirementsName knows requirements.txt, dev-requirements.txt,
// requirements.in and requirements/base.txt.
func isRequirementsName(name string) bool {
	base := path.Base(name)
	return (strings.HasSuffix(base, ".txt") || strings.HasSuffix(base, ".in")) && (strings.Contains(base, "requirements") || path.Base(path.Dir(name)) == "requirements")
}

// IsRequirements reports whether a file is a list of requirements by its name.
func IsRequirements(name string) bool { return isRequirementsName(name) }

// Discover reads the packages of the given files, whatever else the project
// has: lock files, and the exact versions in manifests, with a note for each
// file in which nobody can tell. See ReadProject for a whole project.
func Discover(fsys fs.FS, files []string) ([]Package, []string) {
	pkgs, _, notes := DiscoverAll(fsys, files)
	return pkgs, notes
}

// DiscoverAll also gives the packages that a manifest names without an exact
// version. A file that a scan does not know by its name was named by another
// file, so it is read as a list of requirements.
func DiscoverAll(fsys fs.FS, files []string) (pkgs, open []Package, notes []string) {
	r := newReader(context.Background(), fsys)
	var manual []string
	for _, f := range files {
		if !IsPackageFile(f) || isRequirementsName(f) {
			r.reqs[f] = true
		}
		if !IsManifest(f) && !r.reqs[f] {
			manual = append(manual, f)
			continue
		}
		if path.Base(f) == "go.sum" && slices.Contains(files, path.Join(path.Dir(f), "go.mod")) {
			continue // go.mod lists every module the build needs
		}
		l := r.lock(f)
		if l.err != nil {
			notes = append(notes, l.err.Error())
			continue
		}
		if l.note != "" {
			notes = append(notes, l.note)
		}
		pkgs = append(pkgs, l.pkgs...)
		for _, n := range l.open {
			open = append(open, Package{Ecosystem: Maven, Name: n, File: f, Line: 1, Direct: true})
		}
	}
	list, bad := r.declared(manual)
	for _, f := range sortedKeys(bad) {
		notes = append(notes, bad[f])
	}
	for _, d := range list {
		if d.Version != "" {
			pkgs = append(pkgs, d.pkg())
		} else {
			open = append(open, d.pkg())
		}
	}
	sortPackages(pkgs)
	return pkgs, open, notes
}

func readUpTo(fsys fs.FS, name string, most int64) ([]byte, error) {
	f, err := fsys.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, most+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > most {
		return nil, fmt.Errorf("larger than %d MB", most>>20)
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
		for key, d := range m {
			n := key
			if alias, ok := strings.CutPrefix(d.Version, "npm:"); ok { // "x": {"version": "npm:real@1.0.0"}
				if i := strings.LastIndex(alias, "@"); i > 0 {
					n, d.Version = alias[:i], alias[i+1:]
				}
			}
			if d.Version != "" && !strings.Contains(d.Version, ":") {
				out = append(out, Package{Ecosystem: NPM, Name: n, Version: d.Version, File: file, Line: lf.find(`"`+key+`"`, "{"), Direct: top, Dev: d.Dev,
					Requires: rawKeys(d.Requires), Private: elsewhere(d.Resolved, "registry.npmjs.org", "registry.yarnpkg.com")})
			}
			walk(d.Dependencies, false)
		}
	}
	walk(l.Dependencies, true)
	return dedupe(out), nil
}

// ---- pnpm ----

func parsePNPMLock(text, file string) ([]Package, error) {
	lf := newLineFinder(text)
	docs, err := pnpmDocs(text)
	if err != nil {
		return nil, err
	}
	var out []Package
	for _, doc := range docs {
		out = append(out, pnpmPackages(doc, lf, file)...)
	}
	return dedupe(out), nil
}

// pnpmDocs reads every document of the file: newer versions of pnpm put what
// the package manager itself needs into one of its own, before the project's.
func pnpmDocs(text string) ([]map[string]any, error) {
	var out []map[string]any
	for _, part := range yamlDocRe.Split(text, -1) {
		if strings.TrimSpace(part) == "" {
			continue
		}
		var doc map[string]any
		var err error
		if t := strings.TrimSpace(part); t[0] == '{' { // since version 13: JSON with commas after the last entry
			err = json.Unmarshal([]byte(lastCommaRe.ReplaceAllString(t, "$1$2")), &doc)
		} else {
			err = safeyaml.Unmarshal([]byte(part), &doc)
		}
		if err != nil {
			return nil, err
		}
		out = append(out, doc)
	}
	return out, nil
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
		m, _ := v.(map[string]any)
		if name == "" { // from an address: the entry has the name
			name, _ = m["name"].(string)
			ver, _ = m["version"].(string)
		}
		if name == "" || ver == "" {
			continue
		}
		dev := self
		if m != nil {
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
// and v9 (name@1.0.0) key forms. A v5 key of another registry starts with its
// host.
func splitPNPMKey(key string) (string, string) {
	k := strings.Trim(key, `"'`)
	if i := strings.Index(k, "("); i > 0 {
		k = k[:i]
	}
	k, slash := strings.CutPrefix(k, "/")
	if host, rest, ok := strings.Cut(k, "/"); ok && !slash && strings.Contains(host, ".") && !strings.ContainsAny(host, "@:") {
		k = rest
	}
	from := 0
	if strings.HasPrefix(k, "@") {
		from = strings.Index(k, "/") + 1
		if from == 0 {
			return "", ""
		}
	}
	i := strings.IndexAny(k[from:], "/@")
	if i <= 0 {
		return "", ""
	}
	name, ver := k[:from+i], k[from+i+1:]
	ver, _, _ = strings.Cut(ver, "_")
	if ver == "" || strings.ContainsAny(ver, ":/") || strings.Contains(name, ":") {
		return "", ""
	}
	return name, ver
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

var goReqRe = regexp.MustCompile(`^([^\s()]+)\s+(v[^\s]+)(\s*//\s*indirect)?`)
var goDirectiveRe = regexp.MustCompile(`^\s*(go|toolchain)\s+(?:go)?(\d+\.\d+(?:\.\d+)?)`)

var goBlockRe = regexp.MustCompile(`^(require|replace|exclude|retract|tool|ignore|godebug)\s*\(`)

// goListsAll reports whether a go.mod also names the packages that others
// bring in, as it does from Go 1.17 on.
func goListsAll(text string) bool {
	for _, l := range strings.Split(text, "\n") {
		if m := goDirectiveRe.FindStringSubmatch(l); m != nil && m[1] == "go" {
			major, minor, _ := strings.Cut(m[2], ".")
			minor, _, _ = strings.Cut(minor, ".")
			n, _ := strconv.Atoi(minor)
			return major != "1" || n >= 17
		}
	}
	return false
}

func parseGoMod(text, file string) ([]Package, error) {
	var out []Package
	type module struct{ name, version string }
	replace := map[module]module{} // without a version on the left: every version
	goVer, toolchain, named := "", "", false
	lines := strings.Split(text, "\n")
	// each gives the lines of one kind, from a block or with the word before.
	each := func(kind string, do func(line int, l string)) {
		block := ""
		for i, raw := range lines {
			l := strings.TrimSpace(raw)
			if m := goBlockRe.FindStringSubmatch(l); m != nil {
				block = m[1]
			} else if strings.HasPrefix(l, ")") {
				block = ""
			} else if block == kind {
				do(i+1, l)
			} else if rest, ok := strings.CutPrefix(l, kind); ok && block == "" && strings.TrimLeft(rest, " \t") != rest {
				do(i+1, strings.TrimSpace(rest))
			}
		}
	}
	each("replace", func(_ int, l string) {
		l, _, _ = strings.Cut(l, "//")
		from, to, _ := strings.Cut(l, "=>")
		f, t := append(strings.Fields(from), ""), append(strings.Fields(to), "")
		if len(f) > 1 && len(t) > 1 {
			replace[module{f[0], f[1]}] = module{t[0], t[1]} // without a version on the right: a folder
		}
	})
	each("module", func(int, string) { named = true })
	for _, raw := range lines {
		if m := goDirectiveRe.FindStringSubmatch(raw); m != nil {
			if m[1] == "go" {
				goVer = m[2]
			} else {
				toolchain = m[2]
			}
		}
	}
	each("require", func(line int, l string) {
		m := goReqRe.FindStringSubmatch(l)
		if m == nil {
			return
		}
		p := Package{Ecosystem: Go, Name: strings.Trim(m[1], `"`), Version: goVersion(m[2]), File: file, Line: line, Direct: m[3] == ""}
		to, ok := replace[module{m[1], m[2]}]
		if !ok {
			to, ok = replace[module{m[1], ""}]
		}
		if ok {
			if to.version == "" {
				return
			}
			if to.name != p.Name {
				p.Import = p.Name
			}
			p.Name, p.Version = to.name, goVersion(to.version)
		}
		out = append(out, p)
	})
	if !named && len(out) == 0 && goVer == "" && strings.TrimSpace(text) != "" {
		return nil, errors.New("it has no module line")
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

const reqSpec = `(?:===?|~=|!=|<=|>=|<|>)\s*[A-Za-z0-9.*+!_\-]+`

var (
	// reqLineRe is a whole line that pip takes for a package: name[extra],
	// versions, a condition and options.
	reqLineRe = regexp.MustCompile(`^([A-Za-z0-9](?:[A-Za-z0-9._\-]*[A-Za-z0-9])?)\s*(\[[^\]]*\])?\s*((?:` + reqSpec + `|\(\s*` + reqSpec + `)(?:\s*,\s*` + reqSpec + `)*\s*,?\s*\)?)?` + reqEnd + `$`)
	reqPinRe  = regexp.MustCompile(`(?:^|[^=<>!~])===?\s*([A-Za-z0-9.+!_\-]+)\s*(?:[,)]|$)`)
	// reqURLRe is an address, alone or after the name of its package.
	reqURLRe    = regexp.MustCompile(`^(?:[A-Za-z0-9][A-Za-z0-9._\-]*\s*(?:\[[^\]]*\])?\s*@\s*)?[A-Za-z][A-Za-z0-9+.\-]*://\S+` + reqEnd + `$`)
	reqFolderRe = regexp.MustCompile(`^(?:[A-Za-z0-9][A-Za-z0-9._\-]*\s*(?:\[[^\]]*\])?\s*@\s*)?(?:\.{1,2}(?:\[[^\]]*\])?|\S*[/\\]\S*|\S+\.(?:whl|zip|tar\.gz|tar\.bz2|tgz))` + reqEnd + `$`)
	reqOptionRe = regexp.MustCompile(`^(?:-[rcefi]|--[a-z])`)
	reqNoteRe   = regexp.MustCompile(`(?:^|\s)#`)
)

// reqEnd is what can come after a package: when it is needed, and options.
const reqEnd = `(\s*;\s*[(\s]*(?:python_|os_name|sys_platform|platform_|implementation_|extra\b|["']).*)?(\s+--[a-z]\S*.*)?`

var (
	reqAtRe  = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._\-]*)\s*(?:\[[^\]]*\])?\s*@`)
	reqEggRe = regexp.MustCompile(`[#&]egg=([A-Za-z0-9][A-Za-z0-9._\-]*)`)
)

// reqAddress names a package that comes from an address or a git repository.
// The address itself is not repeated: it may hold a password.
func reqAddress(l string) string {
	if strings.Contains(l, "file://") {
		return ""
	}
	if m := reqAtRe.FindStringSubmatch(l); m != nil {
		return m[1]
	}
	if m := reqEggRe.FindStringSubmatch(l); m != nil {
		return m[1]
	}
	u, err := url.Parse(strings.Fields(l)[0])
	if err != nil {
		return "a package from an address"
	}
	name, _, _ := strings.Cut(path.Base(u.Path), "@")
	if name = strings.TrimSuffix(name, ".git"); name == "" || name == "." || name == "/" {
		return "a package from an address"
	}
	return name
}

// reqLines gives the lines of a list, with the ones that end in a backslash
// put together, without comments.
func reqLines(text string, each func(line int, l string)) {
	lines := strings.Split(text, "\n")
	var parts []string
	from := 0
	for i, l := range lines {
		l = strings.TrimSpace(l)
		if len(parts) == 0 {
			from = i + 1
		}
		if strings.HasPrefix(l, "#") {
			l = ""
		}
		open := strings.HasSuffix(l, `\`)
		if parts = append(parts, strings.TrimSuffix(l, `\`)); open && i+1 < len(lines) {
			continue
		}
		l = strings.Join(parts, " ")
		parts = parts[:0]
		if at := reqNoteRe.FindStringIndex(l); at != nil {
			l = l[:at[0]]
		}
		if l = strings.TrimSpace(l); l != "" {
			each(from, l)
		}
	}
}

// requirementLines reads a list of requirements. A text for people can have
// the name of a list, or be named by one, and each of its words would look
// like a package. So a line only counts when all of it is one, and next to
// lines that are none, without more lines that can only be packages, only the
// exact versions count. other is the number of lines that are none.
func requirementLines(text, file string) (pkgs []Package, other int) {
	sure := 0
	reqLines(text, func(line int, l string) {
		if rest, ok := cutAny(l, "-e ", "--editable ", "--editable="); ok && strings.Contains(rest, "://") {
			l = strings.TrimSpace(rest)
		}
		p := Package{Ecosystem: PyPI, File: file, Line: line, Direct: true}
		if m := reqLineRe.FindStringSubmatch(l); m != nil {
			if p.Name = m[1]; m[2]+m[3]+m[4]+m[5] != "" {
				sure++
			}
			if v := reqPinRe.FindStringSubmatch(m[3]); v != nil {
				p.Version = v[1]
			}
			pkgs = append(pkgs, p)
			return
		}
		switch {
		case reqURLRe.MatchString(l):
			if reqAtRe.MatchString(l) || strings.HasPrefix(l, "git+") {
				sure++
			}
			if p.Name, p.Private = reqAddress(l), true; p.Name != "" {
				pkgs = append(pkgs, p)
			}
		case reqOptionRe.MatchString(l) || reqFolderRe.MatchString(l):
		default:
			other++
		}
	})
	if other > 0 && sure <= other {
		pkgs = slices.DeleteFunc(pkgs, func(p Package) bool { return p.Version == "" })
	}
	return pkgs, other
}

// requirementsNote says that a file has lines that are no packages.
func requirementsNote(file string, pkgs []Package, other int) string {
	switch {
	case other == 0:
		return ""
	case len(pkgs) == 0:
		return file + " could not be read as a list of packages, so nothing in it was checked."
	case other == 1:
		return file + " has 1 line that is no package, so only its exact versions were checked."
	}
	return fmt.Sprintf("%s has %d lines that are no packages, so only its exact versions were checked.", file, other)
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
	var needs []string
	need := func(n string) {
		if n = strings.Trim(n, `"' `); n != "" && last != nil {
			needs = append(needs, n)
		}
	}
	done := func() {
		if len(needs) > 0 {
			last[" requires"], needs = strings.Join(needs, " "), nil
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
			done()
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
		if v != "" && (v[0] == '"' || v[0] == '\'') {
			if end := strings.IndexByte(v[1:], v[0]); end >= 0 {
				v = v[1 : end+1]
			}
		}
		cur[k] = v
	}
	done()
	return out
}

// tomlLock is tomlPackages for a lock file, which has at least one setting.
func tomlLock(text string) ([]map[string]string, error) {
	if strings.TrimSpace(text) != "" && !strings.Contains(text, "=") {
		return nil, errors.New("it is not a lock file")
	}
	return tomlPackages(text), nil
}

func tomlLine(lf *lineFinder, name string) int {
	if n := lf.find(`name = "` + name + `"`); n > 0 {
		return n
	}
	return lf.find(`name = '` + name + `'`)
}

func parsePoetryLock(text, file string) ([]Package, error) {
	lf := newLineFinder(text)
	list, err := tomlLock(text)
	var out []Package
	for _, t := range list {
		if t["name"] == "" || t["version"] == "" {
			continue
		}
		out = append(out, Package{Ecosystem: PyPI, Name: t["name"], Version: t["version"], File: file, Line: tomlLine(lf, t["name"]), Dev: t["category"] == "dev", Requires: strings.Fields(t[" requires"])})
	}
	return out, err
}

func parseUVLock(text, file string) ([]Package, error) {
	lf := newLineFinder(text)
	list, err := tomlLock(text)
	var out []Package
	for _, t := range list {
		src := t["source"]
		if strings.Contains(src, "registry") && !strings.Contains(src, "pypi.org") || strings.Contains(src, "git") {
			t["private"] = "true"
		}
		if t["name"] == "" || t["version"] == "" || strings.Contains(src, "editable") || strings.Contains(src, "virtual") {
			continue
		}
		out = append(out, Package{Ecosystem: PyPI, Name: t["name"], Version: t["version"], File: file, Line: tomlLine(lf, t["name"]), Requires: strings.Fields(t[" requires"]), Private: t["private"] != ""})
	}
	return out, err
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
	list, err := tomlLock(text)
	var out []Package
	for _, t := range list {
		if t["name"] == "" || t["version"] == "" || t["source"] == "" {
			continue // crates in this workspace have no source
		}
		out = append(out, Package{Ecosystem: Crates, Name: t["name"], Version: t["version"], File: file, Line: tomlLine(lf, t["name"]), Requires: strings.Fields(t[" requires"]), Private: !strings.Contains(t["source"], "crates.io-index")})
	}
	return out, err
}

// ---- Java and .NET ----

type pomDependency struct {
	Group    string `xml:"groupId"`
	Artifact string `xml:"artifactId"`
	Version  string `xml:"version"`
	Scope    string `xml:"scope"`
}

type pomDoc struct {
	Group      string `xml:"groupId"`
	Artifact   string `xml:"artifactId"`
	Version    string `xml:"version"`
	Properties struct {
		Entries []struct {
			XMLName xml.Name
			Value   string `xml:",chardata"`
		} `xml:",any"`
	} `xml:"properties"`
	Parent struct {
		Group    string  `xml:"groupId"`
		Artifact string  `xml:"artifactId"`
		Version  string  `xml:"version"`
		Path     *string `xml:"relativePath"`
	} `xml:"parent"`
	Dependencies struct {
		Dependency []pomDependency `xml:"dependency"`
	} `xml:"dependencies"`
	Management struct {
		Dependency []pomDependency `xml:"dependencies>dependency"`
	} `xml:"dependencyManagement"`
	Profiles struct {
		Dependency []pomDependency `xml:"profile>dependencies>dependency"`
		Managed    []pomDependency `xml:"profile>dependencyManagement>dependencies>dependency"`
	} `xml:"profiles"`
}

// xmlDecoder also reads the older encodings of XML files. UTF-16 is decoded
// before, see plainText.
func xmlDecoder(text string) *xml.Decoder {
	d := xml.NewDecoder(strings.NewReader(text))
	d.CharsetReader = func(name string, in io.Reader) (io.Reader, error) {
		switch strings.ToLower(name) {
		case "utf-16", "utf-16le", "utf-16be", "us-ascii", "ascii":
			return in, nil
		case "iso-8859-1", "iso-8859-15", "windows-1252", "latin1": // they only differ in signs that no name has
			b, err := io.ReadAll(in)
			r := make([]rune, len(b))
			for i, c := range b {
				r[i] = rune(c)
			}
			return strings.NewReader(string(r)), err
		}
		return nil, fmt.Errorf("the encoding %s is not known", name)
	}
	return d
}

func readPom(text string) (pomDoc, error) {
	var doc pomDoc
	err := xmlDecoder(text).Decode(&doc)
	return doc, err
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
