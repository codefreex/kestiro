// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fix

import (
	"encoding/json"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/codefreex/kestiro/pkg/scan/deps"
	"github.com/codefreex/kestiro/pkg/verify"
)

var (
	// plainVersion is what a version may look like in a command.
	plainVersion = regexp.MustCompile(`^[0-9][0-9A-Za-z.+_-]*$`)
	// plainName is what a package name may look like in a command.
	plainName = regexp.MustCompile(`^@?[A-Za-z0-9_][A-Za-z0-9._~/:+-]*$`)
)

// planner works out how one package manager moves one package.
type planner struct {
	root, file, dir string
	u               *Upgrade
	copies          []string // the versions with the flaw in the lock file
	lang            verify.Lang
	changed         map[string]string // the new text of a file
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (p *planner) at(name string) string { return path.Join(p.dir, name) }

// read gives the text of a project file as it is.
func (p *planner) read(rel string) string {
	full, err := verify.SafeJoin(p.root, rel)
	if err != nil {
		return ""
	}
	if st, err := os.Stat(full); err != nil || st.Size() > maxFileBytes {
		return ""
	}
	b, err := os.ReadFile(full)
	if err != nil {
		return ""
	}
	return string(b)
}

// text gives the text of a project file as planned so far.
func (p *planner) text(rel string) string {
	if s, ok := p.changed[rel]; ok {
		return s
	}
	return p.read(rel)
}

func (p *planner) has(rel string) bool {
	full, err := verify.SafeJoin(p.root, rel)
	if err != nil {
		return false
	}
	st, err := os.Stat(full)
	return err == nil && !st.IsDir()
}

// find lists the files with this name in the finding's folder and below it.
func (p *planner) find(name string) []string {
	var out []string
	top := filepath.Join(p.root, filepath.FromSlash(p.dir))
	_ = filepath.WalkDir(top, func(full string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil //nolint:nilerr // a folder that cannot be read has no manifest to change
		}
		n := d.Name()
		if d.IsDir() {
			if full != top && (strings.HasPrefix(n, ".") || slices.Contains([]string{"node_modules", "vendor", "target", "bin", "obj", "build", "dist", "venv"}, n)) {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type().IsRegular() && n == name && len(out) < maxFiles-2 {
			if rel, err := filepath.Rel(p.root, full); err == nil {
				out = append(out, filepath.ToSlash(rel))
			}
		}
		return nil
	})
	return out
}

// catalog reports whether the finding is in Gradle's version catalogue.
func (p *planner) catalog() bool {
	return strings.HasSuffix(p.file, ".versions.toml") && path.Base(path.Dir(p.file)) == "gradle"
}

func (p *planner) plan() bool {
	if !plainName.MatchString(p.u.Name) || strings.Contains(p.u.Name, "..") {
		return false
	}
	base := strings.ToLower(path.Base(p.file))
	switch p.u.Ecosystem {
	case deps.Go:
		return p.goModule()
	case deps.NPM:
		return p.javascript(base)
	case deps.PyPI:
		switch base {
		case "poetry.lock":
			return p.poetry()
		case "uv.lock":
			return p.uv()
		case "pipfile.lock":
			return p.pipenv()
		}
		if base == "pyproject.toml" {
			_, _, ok := p.pyproject()
			return ok && p.u.Direct
		}
		return p.requirements()
	case deps.Maven:
		if base == "pom.xml" {
			return p.maven()
		}
		return p.gradle()
	case deps.NuGet:
		return p.nuget()
	case deps.Crates:
		return p.cargo()
	case deps.Packagist:
		return p.composer()
	case deps.RubyGems:
		return p.bundler()
	}
	return false
}

// span is a version in a manifest.
type span struct {
	start, end int
	spec       string
}

func replaceSpans(text string, at []span, with func(spec string) string) string {
	at = slices.Clone(at)
	slices.SortFunc(at, func(a, b span) int { return b.start - a.start })
	for _, s := range at {
		text = text[:s.start] + with(s.spec) + text[s.end:]
	}
	return text
}

// raiseIn moves every version in a manifest to the new one, and remembers the
// same manifest with the exact version. It reports false when one of them is
// not a range that can be moved.
func (p *planner) raiseIn(file, text string, at []span, st rangeStyle) bool {
	for _, s := range at {
		if _, ok := raised(s.spec, p.u.To, st); !ok {
			return false
		}
	}
	p.changed[file] = replaceSpans(text, at, func(spec string) string { v, _ := raised(spec, p.u.To, st); return v })
	p.u.Pins[file] = replaceSpans(text, at, func(string) string { return exactly(p.u.To, st) })
	p.u.Direct = true
	return true
}

func quote(args ...string) string { return verify.ShellJoin(args) }

// prelude points the package manager at folders that it may write to.
func (p *planner) prelude() string {
	var b strings.Builder
	b.WriteString(`export HOME="$top/.kestiro-home" && mkdir -p "$HOME/bin" "$HOME/cache"`)
	here := func(s string) string {
		s = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "`", "\\`", "$", `\$`).Replace(s)
		return strings.NewReplacer("/kestiro/home", "$HOME", "/kestiro/cache", "$HOME/cache").Replace(s)
	}
	for _, k := range sortedKeys(p.lang.Plan.Env) {
		if k != "VIRTUAL_ENV" {
			b.WriteString(" && export " + k + `="` + here(p.lang.Plan.Env[k]) + `"`)
		}
	}
	b.WriteString(` && export PATH="$HOME/bin:$HOME/npm/bin:$HOME/tools/bin:$PATH"`)
	return b.String()
}

// pinFile is where the i-th pinned manifest waits in the copy of the project.
func pinFile(i int) string { return ".kestiro-pin-" + strconv.Itoa(i) }

// pinned writes the lock file with the exact version in the manifests first,
// and then with the range that the project keeps. between runs in the middle.
func (p *planner) pinned(first, between, then string) string {
	files := sortedKeys(p.u.Pins)
	if len(files) == 0 {
		return " && " + first
	}
	var b strings.Builder
	for i, f := range files {
		n := `"$top/` + pinFile(i) + `"`
		b.WriteString(` && cp "$top"/` + quote(f) + " " + n + ".own && cp " + n + ` "$top"/` + quote(f))
	}
	b.WriteString(" && " + first)
	for i, f := range files {
		b.WriteString(` && cp "$top/` + pinFile(i) + `.own" "$top"/` + quote(f))
	}
	return b.String() + between + " && " + then
}

// ---------------------------------------------------------------------------
// Go

func (p *planner) goModule() bool {
	mod := p.at("go.mod")
	text := p.text(mod)
	if text == "" {
		return false
	}
	u := p.u
	re := regexp.MustCompile(`(?m)^(\s*(?:require\s+)?` + regexp.QuoteMeta(u.Name) + `\s+)v?` + regexp.QuoteMeta(strings.TrimPrefix(u.From, "v")) + `(\s*(?://.*)?)$`)
	if m := re.FindStringSubmatch(text); m != nil {
		p.changed[mod] = re.ReplaceAllString(text, "${1}v"+u.To+"${2}")
		u.Direct = !strings.Contains(m[2], "indirect")
	} else if path.Base(p.file) != "go.sum" {
		return false
	}
	u.Manager, u.Pins = "go", nil
	// Go keeps downloads and its checksum list in GOPATH, which is read-only
	// in the image. A folder in the copy of the project is writable, and Go
	// skips folders that start with a dot.
	u.Refresh = `export GOPATH="$PWD/.kestiro-go" GOFLAGS="$GOFLAGS -modcacherw" && go get ` + quote(u.Name+"@v"+u.To) + " && go mod tidy"
	u.Files = []string{mod, p.at("go.sum")}
	return true
}

// ---------------------------------------------------------------------------
// JavaScript and TypeScript

type jsonText struct {
	path []string
	span
}

// jsonTexts lists the strings of a JSON document with their place in it.
func jsonTexts(text string) []jsonText {
	dec := json.NewDecoder(strings.NewReader(text))
	var out []jsonText
	var walk func(at []string) error
	walk = func(at []string) error {
		before := int(dec.InputOffset())
		t, err := dec.Token()
		if err != nil {
			return err
		}
		switch v := t.(type) {
		case json.Delim:
			for dec.More() {
				key := "[]"
				if v == '{' {
					k, err := dec.Token()
					if err != nil {
						return err
					}
					key, _ = k.(string)
				}
				if err := walk(append(at[:len(at):len(at)], key)); err != nil {
					return err
				}
			}
			_, err = dec.Token()
			return err
		case string:
			end := int(dec.InputOffset())
			start := before + strings.IndexByte(text[before:end], '"')
			out = append(out, jsonText{at, span{start + 1, end - 1, v}})
		}
		return nil
	}
	if walk(nil) != nil {
		return nil
	}
	return out
}

var npmSections = []string{"dependencies", "devDependencies", "optionalDependencies"}

func (p *planner) javascript(lock string) bool {
	u := p.u
	top := p.at("package.json")
	if p.text(top) == "" {
		return false
	}
	files := []string{top}
	if strings.Contains(p.text(top), `"workspaces"`) || p.has(p.at("pnpm-workspace.yaml")) {
		files = p.find("package.json")
	}
	var ranges []string // the ranges that ask for the package afterwards
	atTop, catalog := false, false
	note := func(at []span) {
		for _, s := range at {
			if r, _ := raised(s.spec, u.To, npmRange); !slices.Contains(ranges, r) {
				ranges = append(ranges, r)
			}
		}
	}
	for _, f := range files {
		var at []span
		for _, s := range jsonTexts(p.text(f)) {
			if len(s.path) != 2 || s.path[1] != u.Name || !slices.Contains(npmSections, s.path[0]) {
				continue
			}
			if strings.HasPrefix(s.spec, "catalog:") {
				catalog = true
				continue
			}
			at = append(at, s.span)
		}
		if len(at) == 0 {
			continue
		}
		if !p.raiseIn(f, p.text(f), at, npmRange) {
			return false
		}
		atTop = atTop || f == top
		note(at)
	}
	workspace := p.at("pnpm-workspace.yaml")
	if catalog {
		text := p.text(workspace)
		re := regexp.MustCompile(`(?m)^[ \t]+["']?` + regexp.QuoteMeta(u.Name) + `["']?[ \t]*:[ \t]*["']?([^"'\s#][^"'\n#]*?)["']?[ \t]*(?:#.*)?$`)
		var at []span
		for _, m := range re.FindAllStringSubmatchIndex(text, -1) {
			at = append(at, span{m[2], m[3], text[m[2]:m[3]]})
		}
		if len(at) == 0 || !p.raiseIn(workspace, text, at, npmRange) {
			return false
		}
		note(at)
	}
	// Copies that other packages bring along stay unless they are overridden.
	nested := !u.Direct || len(p.copies) > 1
	put := func(at []string, key, value string) bool {
		next, ok := insertJSON(p.text(top), at, key, value)
		if !ok {
			return false
		}
		if pin, there := u.Pins[top]; there {
			u.Pins[top], _ = insertJSON(pin, at, key, value)
		}
		p.changed[top] = next
		return true
	}
	// ruled is true when the project has a rule of its own for this package.
	ruled := func(at ...string) bool {
		for _, s := range jsonTexts(p.text(top)) {
			if len(s.path) > len(at) && slices.Equal(s.path[:len(at)], at) && (s.path[len(at)] == u.Name || strings.HasPrefix(s.path[len(at)], u.Name+"@")) {
				return true
			}
		}
		return false
	}
	tool := func(re, fallback string) string {
		if m := regexp.MustCompile(re).FindStringSubmatch(p.lang.Plan.Fetch); m != nil {
			return m[1]
		}
		return fallback
	}
	const install = ` && npm install --global --no-audit --no-fund --prefix "$HOME/npm" `
	switch lock {
	case "package-lock.json", "npm-shrinkwrap.json":
		u.Manager = "npm"
		cmd := "npm install --package-lock-only --ignore-scripts --no-audit --no-fund"
		drop := ""
		if nested {
			value := u.To
			if atTop {
				value = "$" + u.Name
			}
			if ruled("overrides") || !put([]string{"overrides"}, u.Name, value) {
				return false
			}
			// npm keeps a locked version although a new override rules it
			// out, so the locked copies are taken out of the lock file first.
			drop = " && " + nodeScript(dropLocked, path.Base(p.file), u.Name, strings.Join(p.copies, ","))
		}
		u.Refresh = p.prelude() + drop + p.pinned(cmd, "", cmd)
	case "pnpm-lock.yaml":
		u.Manager = "pnpm"
		version := tool(`pnpm@(\S+)`, "10")
		for _, s := range jsonTexts(p.text(top)) {
			// The project's own choice, also when it has no packages to install.
			if m := pnpmVersion.FindStringSubmatch(s.spec); m != nil && len(s.path) == 1 && s.path[0] == "packageManager" {
				version = m[1]
			}
		}
		if nested {
			from, _ := majorMinor(u.From)
			key := u.Name + "@>=" + strconv.Itoa(from) + ".0.0 <" + u.To
			line := "  \"" + key + "\": \"" + u.To + "\"\n"
			text := p.text(workspace)
			list := regexp.MustCompile(`(?m)^overrides:[ \t]*\r?\n`).FindString(text)
			major, _ := majorMinor(version)
			switch {
			case list != "":
				p.changed[workspace] = strings.Replace(text, list, list+line, 1)
				if pin, ok := u.Pins[workspace]; ok {
					u.Pins[workspace] = strings.Replace(pin, list, list+line, 1)
				}
			case major >= 11:
				// pnpm 11 reads its settings from this file only.
				add := "overrides:\n" + line
				if text != "" && !strings.HasSuffix(text, "\n") {
					add = "\n" + add
				}
				p.changed[workspace] = text + add
				if pin, ok := u.Pins[workspace]; ok {
					u.Pins[workspace] = pin + add
				}
			case ruled("pnpm", "overrides") || !put([]string{"pnpm", "overrides"}, key, u.To):
				return false
			}
		}
		cmd := "pnpm install --lockfile-only --no-frozen-lockfile --ignore-scripts"
		u.Refresh = p.prelude() + install + quote("pnpm@"+version) + p.pinned(cmd, "", cmd)
	case "yarn.lock":
		u.Manager = "yarn"
		old := p.text(p.at("yarn.lock"))
		if !strings.Contains(old, "__metadata:") {
			// Yarn 1 has one rule for all copies, whatever their version.
			if nested && (len(p.otherMajors()) > 0 || ruled("resolutions") || !put([]string{"resolutions"}, u.Name, u.To)) {
				return false
			}
			cmd := "yarn install --ignore-scripts --non-interactive --no-progress --ignore-engines"
			between := ""
			for _, r := range ranges {
				if r != u.To && !nested {
					between += " && " + nodeScript(swapText, "yarn.lock", u.Name+"@"+u.To, u.Name+"@"+r)
				}
			}
			u.Refresh = p.prelude() + p.pinned(cmd, between, cmd)
			break
		}
		if nested {
			for _, d := range berryRanges(old, u.Name, p.copies) {
				if !strings.HasPrefix(d, "npm:") || !put([]string{"resolutions"}, u.Name+"@"+d, u.To) {
					return false
				}
			}
		}
		u.Pins = nil // this Yarn can be told what a range has to end up at
		cmd := "yarn install --mode=update-lockfile"
		set := ""
		for _, r := range ranges {
			if r != u.To {
				set += " && yarn set resolution " + quote(u.Name+"@npm:"+r, "npm:"+u.To)
			}
		}
		if set != "" {
			set += " && " + cmd
		}
		u.Refresh = p.prelude() + ` && export YARN_HTTP_PROXY="$HTTP_PROXY" YARN_HTTPS_PROXY="$HTTPS_PROXY" YARN_ENABLE_IMMUTABLE_INSTALLS=false` +
			install + quote("@yarnpkg/cli-dist@"+tool(`@yarnpkg/cli-dist@(\S+)`, "4")) + " && " + cmd + set
	default:
		return !nested // a package.json without a lock file: nothing to regenerate
	}
	u.Files = append(sortedKeys(p.changed), p.file)
	return true
}

// otherMajors lists copies of the package on another major version than the
// new one.
func (p *planner) otherMajors() []string {
	pkgs, _ := deps.Discover(os.DirFS(p.root), []string{p.file})
	to, _ := majorMinor(p.u.To)
	var out []string
	for _, k := range pkgs {
		if m, _ := majorMinor(k.Version); k.Name == p.u.Name && m != to {
			out = append(out, k.Version)
		}
	}
	return out
}

func nodeScript(script string, args ...string) string {
	return "node -e " + quote(append([]string{script}, args...)...)
}

const swapText = `const fs=require("fs"),[,f,a,b]=process.argv;fs.writeFileSync(f,fs.readFileSync(f,"utf8").split(a).join(b))`

const dropLocked = `const fs=require("fs"),[,f,n,v]=process.argv,l=JSON.parse(fs.readFileSync(f,"utf8")),bad=v.split(",");` +
	`for(const k of Object.keys(l.packages||{}))if((k==="node_modules/"+n||k.endsWith("/node_modules/"+n))&&bad.includes(l.packages[k].version))delete l.packages[k];` +
	`const w=d=>{for(const k of Object.keys(d||{}))if(k===n&&bad.includes(d[k].version))delete d[k];else w(d[k].dependencies)};w(l.dependencies);fs.writeFileSync(f,JSON.stringify(l,null,2)+"\n")`

var pnpmVersion = regexp.MustCompile(`^pnpm@(\d+\.\d+\.\d+)`)

var berryVersion = regexp.MustCompile(`(?m)^  version: "?([^"\s]+)`)

// berryRanges lists the ranges in a Yarn 2+ lock file that end up at one of
// these versions.
func berryRanges(lock, name string, versions []string) []string {
	var out []string
	for _, block := range strings.Split(strings.ReplaceAll(lock, "\r\n", "\n"), "\n\n") {
		head, rest, ok := strings.Cut(strings.TrimLeft(block, "\n"), ":\n")
		m := berryVersion.FindStringSubmatch(rest)
		if !ok || m == nil || !slices.Contains(versions, m[1]) {
			continue
		}
		for _, d := range strings.Split(strings.Trim(head, `"`), ", ") {
			if r, ok := strings.CutPrefix(d, name+"@"); ok && !slices.Contains(out, r) {
				out = append(out, r)
			}
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// Python

// pyName matches a Python package name in any of its spellings.
func pyName(name string) string {
	parts := strings.FieldsFunc(name, func(r rune) bool { return strings.ContainsRune("-_.", r) })
	for i := range parts {
		parts[i] = regexp.QuoteMeta(parts[i])
	}
	return `(?i:` + strings.Join(parts, `[-_.]+`) + `)`
}

func (p *planner) requirements() bool {
	req := p.file
	if low := strings.ToLower(req); !strings.HasSuffix(low, ".txt") && !strings.HasSuffix(low, ".in") {
		req = p.at("requirements.txt")
	}
	text := p.text(req)
	re := regexp.MustCompile(`(?m)^[ \t]*` + pyName(p.u.Name) + `[ \t]*(?:\[[^\]\n]*\])?[ \t]*\(?([=<>!~][^;#\\\r\n)]*?)\)?[ \t]*(?:[;#\\].*)?\r?$`)
	var at []span
	for _, m := range re.FindAllStringSubmatchIndex(text, -1) {
		at = append(at, span{m[2], m[3], text[m[2]:m[3]]})
	}
	if len(at) != 1 || !p.raiseIn(req, text, at, pythonRange) {
		return false
	}
	p.u.Manager, p.u.Pins = "pip", nil
	if hashBlock(p.changed[req], p.u.Name) != nil {
		p.u.needsHashes = req
	}
	return true
}

// hashBlock finds the --hash options of a requirement.
func hashBlock(text, name string) []int {
	m := regexp.MustCompile(`(?m)^[ \t]*` + pyName(name) + `[ \t]*(?:\[[^\]\n]*\])?[ \t]*[=<>!~][^\\\r\n]*?([ \t]*(?:\\\r?\n[ \t]*--hash=\S+[ \t]*)+)`).FindStringSubmatchIndex(text)
	if m == nil {
		return nil
	}
	return m[2:4]
}

// withHashes puts new checksums at a requirement.
func withHashes(text, name string, sums []string) (string, bool) {
	at := hashBlock(text, name)
	if at == nil || len(sums) == 0 {
		return text, false
	}
	nl := "\n"
	if strings.Contains(text[at[0]:at[1]], "\r\n") {
		nl = "\r\n"
	}
	var b strings.Builder
	for _, s := range sums {
		b.WriteString(" \\" + nl + "    --hash=sha256:" + s)
	}
	return text[:at[0]] + b.String() + text[at[1]:], true
}

var tomlHead = regexp.MustCompile(`^\s*\[\[?\s*([^\]]+?)\s*\]?\]\s*(?:#.*)?$`)

// tomlVersions finds the versions of a package in the tables that ok accepts:
// name = "1", name = { version = "1" } and a [table.name] with a version line.
// alias is the key that names a package under another name.
func tomlVersions(text, name, alias string, ok func(table string) bool) []span {
	var (
		key    = regexp.MustCompile(`^\s*["']?` + name + `["']?\s*=\s*`)
		other  = regexp.MustCompile(`^\s*["']?[\w.-]+["']?\s*=\s*\{.*\b` + alias + `\s*=\s*["']` + name + `["']`)
		last   = regexp.MustCompile(`^(.*)\.["']?` + name + `["']?$`)
		plain  = regexp.MustCompile(`^["']([^"']*)["']`)
		inside = regexp.MustCompile(`\bversion\s*=\s*["']([^"']*)["']`)
		line   = regexp.MustCompile(`^\s*version\s*=\s*["']([^"']*)["']`)
	)
	var out []span
	table, own, at := "", false, 0
	for _, l := range strings.SplitAfter(text, "\n") {
		add := func(re *regexp.Regexp, off int) bool {
			m := re.FindStringSubmatchIndex(l[off:])
			if m != nil {
				out = append(out, span{at + off + m[2], at + off + m[3], l[off+m[2] : off+m[3]]})
			}
			return m != nil
		}
		if h := tomlHead.FindStringSubmatch(strings.TrimRight(l, "\r\n")); h != nil {
			table = h[1]
			m := last.FindStringSubmatch(table)
			own = m != nil && ok(m[1])
		} else if own {
			add(line, 0)
		} else if ok(table) {
			if m := key.FindStringIndex(l); m != nil {
				_ = add(plain, m[1]) || add(inside, 0)
			} else if alias != "" && other.MatchString(l) {
				add(inside, 0)
			}
		}
		at += len(l)
	}
	return out
}

// pep508 finds the versions of a package in the lists of a pyproject.toml.
func pep508(text, name string) []span {
	re := regexp.MustCompile(`["']\s*` + name + `\s*(?:\[[^\]"']*\])?\s*\(?([=<>!~][^;"')]*?)\)?\s*(?:;[^"\n]*|;[^'\n]*)?["']`)
	var out []span
	table, at := "", 0
	for _, l := range strings.SplitAfter(text, "\n") {
		if h := tomlHead.FindStringSubmatch(strings.TrimRight(l, "\r\n")); h != nil {
			table = h[1]
		} else if slices.Contains([]string{"project", "project.optional-dependencies", "dependency-groups", "tool.uv"}, table) {
			for _, m := range re.FindAllStringSubmatchIndex(l, -1) {
				out = append(out, span{at + m[2], at + m[3], l[m[2]:m[3]]})
			}
		}
		at += len(l)
	}
	return out
}

func poetryTable(t string) bool {
	return t == "tool.poetry.dependencies" || t == "tool.poetry.dev-dependencies" || strings.HasPrefix(t, "tool.poetry.group.") && strings.HasSuffix(t, ".dependencies")
}

// pyproject raises the package in pyproject.toml when the project names it.
func (p *planner) pyproject() (file, text string, ok bool) {
	file = p.at("pyproject.toml")
	text = p.text(file)
	if text == "" {
		return file, text, false
	}
	name := pyName(p.u.Name)
	type one struct {
		span
		raised, exact string
	}
	var all []one
	add := func(at []span, st rangeStyle) bool {
		for _, s := range at {
			r, ok := raised(s.spec, p.u.To, st)
			if !ok {
				return false
			}
			all = append(all, one{s, r, "==" + p.u.To})
		}
		return true
	}
	if !add(tomlVersions(text, name, "", poetryTable), poetryRange) || !add(pep508(text, name), pythonRange) {
		return file, text, false
	}
	if len(all) == 0 {
		return file, text, true
	}
	slices.SortFunc(all, func(a, b one) int { return b.start - a.start })
	next, pin := text, text
	for _, s := range all {
		next = next[:s.start] + s.raised + next[s.end:]
		pin = pin[:s.start] + s.exact + pin[s.end:]
	}
	p.changed[file], p.u.Pins[file], p.u.Direct = next, pin, true
	return file, text, true
}

const pyTools = ` && python -m venv "$HOME/tools" && "$HOME/tools/bin/pip" install -q `

var projectList = regexp.MustCompile(`(?m)^dependencies\s*=\s*\[`)

func (p *planner) poetry() bool {
	file, text, ok := p.pyproject()
	if !ok {
		return false
	}
	u := p.u
	u.Manager = "poetry"
	if !u.Direct {
		// Naming the package for a moment moves the locked version; Poetry
		// keeps it when the name is gone again.
		const table = "[tool.poetry.dependencies]"
		if i := strings.Index(text, table); i >= 0 {
			i += len(table)
			u.Pins[file] = text[:i] + "\n\"" + u.Name + "\" = \"==" + u.To + "\"" + text[i:]
		} else if m := projectList.FindStringIndex(text); m != nil {
			u.Pins[file] = text[:m[1]] + "\n  \"" + u.Name + "==" + u.To + "\"," + text[m[1]:]
		} else {
			return false
		}
	}
	u.Refresh = p.prelude() + pyTools + "poetry" + p.pinned("poetry lock --no-ansi", "", "poetry lock --no-ansi")
	u.Files = append(sortedKeys(p.changed), p.file)
	return true
}

func (p *planner) uv() bool {
	if _, _, ok := p.pyproject(); !ok {
		return false
	}
	u := p.u
	u.Manager, u.Pins = "uv", nil
	u.Refresh = p.prelude() + pyTools + "uv && uv lock --upgrade-package " + quote(u.Name+"=="+u.To)
	u.Files = append(sortedKeys(p.changed), p.file)
	return true
}

func (p *planner) pipenv() bool {
	u := p.u
	text := p.text(p.at("Pipfile"))
	if text == "" {
		return false
	}
	u.Manager, u.Pins = "pipenv", nil
	u.Direct = regexp.MustCompile(`(?m)^\s*["']?` + pyName(u.Name) + `["']?\s*=`).MatchString(text)
	var lock struct {
		Default map[string]json.RawMessage `json:"default"`
	}
	dev := ""
	if json.Unmarshal([]byte(p.text(p.file)), &lock) == nil {
		if _, ok := lock.Default[u.Name]; !ok {
			dev = "--dev "
		}
	}
	// Pipenv writes the new version into the Pipfile itself.
	u.Refresh = p.prelude() + ` && export PIPENV_IGNORE_VIRTUALENVS=1` + pyTools + "pipenv && pipenv upgrade " + dev + quote(u.Name+"=="+u.To)
	u.Files = []string{p.at("Pipfile"), p.file}
	return true
}

// ---------------------------------------------------------------------------
// Java and Kotlin

func (p *planner) maven() bool {
	group, artifact, ok := strings.Cut(p.u.Name, ":")
	if !ok {
		return false
	}
	text := p.text(p.file)
	at := pomVersions(text, group, artifact)
	props := map[string]bool{}
	var plain []span
	for _, s := range at {
		if n := strings.TrimSuffix(strings.TrimPrefix(s.spec, "${"), "}"); n != s.spec {
			props[n] = true
		} else if plainVersion.MatchString(s.spec) && verify.CompareVersions(s.spec, p.u.To) < 0 {
			plain = append(plain, s)
		}
	}
	if len(plain)+len(props) == 0 {
		return false
	}
	text = replaceSpans(text, plain, func(string) string { return p.u.To })
	for n := range props {
		q := regexp.QuoteMeta(n)
		m := regexp.MustCompile(`<` + q + `>\s*([^<\s]+)\s*</` + q + `>`).FindStringSubmatchIndex(text)
		if m == nil || !plainVersion.MatchString(text[m[2]:m[3]]) {
			return false
		}
		text = text[:m[2]] + p.u.To + text[m[3]:]
	}
	p.changed[p.file] = text
	p.u.Manager, p.u.Direct, p.u.Pins = "maven", true, nil
	return true
}

var (
	pomBlock      = regexp.MustCompile(`(?s)<dependency>.*?</dependency>`)
	pomExclusions = regexp.MustCompile(`(?s)<exclusions>.*?</exclusions>`)
)

func pomVersions(text, group, artifact string) []span {
	tag := func(name, value string) *regexp.Regexp {
		return regexp.MustCompile(`<` + name + `>\s*` + value + `\s*</` + name + `>`)
	}
	var out []span
	for _, b := range pomBlock.FindAllStringIndex(text, -1) {
		block := pomExclusions.ReplaceAllStringFunc(text[b[0]:b[1]], func(s string) string { return strings.Repeat(" ", len(s)) })
		if !tag("groupId", regexp.QuoteMeta(group)).MatchString(block) || !tag("artifactId", regexp.QuoteMeta(artifact)).MatchString(block) {
			continue
		}
		if m := tag("version", `([^<\s]+)`).FindStringSubmatchIndex(block); m != nil {
			out = append(out, span{b[0] + m[2], b[0] + m[3], block[m[2]:m[3]]})
		}
	}
	return out
}

var (
	catalogRef     = regexp.MustCompile(`version\.ref\s*=\s*["']([^"']+)["']`)
	catalogVersion = regexp.MustCompile(`\bversion\s*=\s*["']([^"']+)["']`)
	jvmPlugin      = regexp.MustCompile("[\"'(\\s`](?:java|java-library|application|war|org\\.jetbrains\\.kotlin\\.jvm|org\\.springframework\\.boot|jvm)[\"')\\s`]")
)

func (p *planner) gradle() bool {
	u := p.u
	group, artifact, ok := strings.Cut(u.Name, ":")
	if !ok {
		return false
	}
	u.Manager, u.Pins = "gradle", nil
	g, a := regexp.QuoteMeta(group), regexp.QuoteMeta(artifact)
	root := p.lang.Plan.Root
	build := p.at("build.gradle")
	if !p.has(build) {
		build += ".kts"
	}
	files := []string{build}
	if p.catalog() {
		files = []string{p.file}
	} else if !p.has(build) {
		return false
	}
	for _, d := range []string{root, p.dir} {
		for _, n := range []string{"build.gradle", "build.gradle.kts", "gradle.properties", "gradle/libs.versions.toml"} {
			if f := path.Join(d, n); p.has(f) && !slices.Contains(files, f) {
				files = append(files, f)
			}
		}
	}
	inline := []*regexp.Regexp{
		regexp.MustCompile(`["']` + g + `:` + a + `:([^"':@]+)["':@]`),
		regexp.MustCompile(`group\s*[:=]\s*["']` + g + `["']\s*,\s*name\s*[:=]\s*["']` + a + `["']\s*,\s*version\s*[:=]\s*["']([^"']+)["']`),
	}
	entry := regexp.MustCompile(`(?m)^.*(?:module\s*=\s*["']` + g + `:` + a + `["']|group\s*=\s*["']` + g + `["']\s*,\s*name\s*=\s*["']` + a + `["']).*$`)
	variables := map[string]bool{}
	for _, f := range files {
		text := p.text(f)
		var at []span
		if strings.HasSuffix(f, ".toml") {
			for _, m := range entry.FindAllStringIndex(text, -1) {
				l := text[m[0]:m[1]]
				if r := catalogRef.FindStringSubmatch(l); r != nil {
					for _, s := range tomlVersions(text, regexp.QuoteMeta(r[1]), "", func(t string) bool { return t == "versions" }) {
						if !slices.Contains(at, s) {
							at = append(at, s)
						}
					}
				} else if v := catalogVersion.FindStringSubmatchIndex(l); v != nil {
					at = append(at, span{m[0] + v[2], m[0] + v[3], l[v[2]:v[3]]})
				}
			}
		}
		for _, re := range inline {
			for _, m := range re.FindAllStringSubmatchIndex(text, -1) {
				v := text[m[2]:m[3]]
				if strings.HasPrefix(v, "$") {
					v = strings.Trim(v, "${}")
					variables[v[strings.LastIndexByte(v, '.')+1:]] = true
					continue
				}
				at = append(at, span{m[2], m[3], v})
			}
		}
		at = slices.DeleteFunc(at, func(s span) bool {
			return !plainVersion.MatchString(s.spec) || verify.CompareVersions(s.spec, u.To) >= 0
		})
		if len(at) > 0 {
			p.changed[f], u.Direct = replaceSpans(text, at, func(string) string { return u.To }), true
		}
	}
	for v := range variables {
		re := regexp.MustCompile(`\b` + regexp.QuoteMeta(v) + `["']?\]?\s*(?:=|by\s+extra\()\s*["']?([0-9][0-9A-Za-z.+-]*)`)
		found := false
		for _, f := range files {
			text := p.text(f)
			if m := re.FindStringSubmatchIndex(text); m != nil && verify.CompareVersions(text[m[2]:m[3]], u.To) < 0 {
				p.changed[f], found, u.Direct = text[:m[2]]+u.To+text[m[3]:], true, true
			}
		}
		if !found {
			return false
		}
	}
	if !u.Direct {
		// Another package brings it along. A constraint raises the version
		// without making it a dependency of its own.
		text := p.text(build)
		if !jvmPlugin.MatchString(text) {
			return false
		}
		if !strings.HasSuffix(text, "\n") {
			text += "\n"
		}
		p.changed[build] = text + "\ndependencies {\n    constraints {\n        implementation(\"" + u.Name + ":" + u.To + "\")\n    }\n}\n"
	}
	cmd := "gradle"
	if runtime.GOOS == "windows" && p.has(path.Join(root, "gradlew.bat")) {
		cmd = "gradlew.bat"
	} else if p.has(path.Join(root, "gradlew")) {
		cmd = "sh ./gradlew"
	}
	task := "dependencies"
	if sub := strings.Trim(strings.TrimPrefix(p.dir, root), "/"); sub != "" {
		task = "-p " + quote(sub) + " dependencies"
	}
	u.Dir = root
	// Java takes its proxy from its own settings, not from the environment.
	u.Refresh = p.prelude() + ` && if [ -n "$HTTP_PROXY" ]; then x="${HTTP_PROXY#http://}"; x="${x%/}"; ` +
		`export JAVA_TOOL_OPTIONS="$JAVA_TOOL_OPTIONS -Dhttp.proxyHost=${x%:*} -Dhttp.proxyPort=${x##*:} -Dhttps.proxyHost=${x%:*} -Dhttps.proxyPort=${x##*:}"; fi && ` +
		cmd + " --no-daemon --console=plain -q " + task + " --update-locks " + quote(u.Name)
	u.Files = []string{p.file}
	return true
}

// ---------------------------------------------------------------------------
// .NET

func (p *planner) nuget() bool {
	u := p.u
	if strings.EqualFold(path.Base(p.file), "packages.config") {
		return false // its packages also have paths in the project file
	}
	u.Manager, u.Pins = "nuget", nil
	var projects []string
	entries, _ := os.ReadDir(filepath.Join(p.root, filepath.FromSlash(p.dir)))
	for _, e := range entries {
		if x := path.Ext(e.Name()); x == ".csproj" || x == ".fsproj" || x == ".vbproj" {
			projects = append(projects, p.at(e.Name()))
		}
	}
	if len(projects) != 1 {
		return false
	}
	files := []string{projects[0]}
	central := ""
	for d := p.dir; ; {
		for _, n := range []string{"Directory.Packages.props", "Directory.Build.props"} {
			f := path.Join(d, n)
			if !p.has(f) {
				continue
			}
			files = append(files, f)
			if n == "Directory.Packages.props" && central == "" {
				central = f
			}
		}
		if d == "" {
			break
		}
		if d = path.Dir(d); d == "." {
			d = ""
		}
	}
	name := `(?i:` + regexp.QuoteMeta(u.Name) + `)`
	for _, tag := range []string{"PackageReference", "PackageVersion"} {
		re := regexp.MustCompile(`(?s)<` + tag + `\b[^>]*?\b(?:Include|Update)\s*=\s*"` + name + `"[^>]*?(?:\bVersion\s*=\s*"([^"]*)"|/>|>\s*<Version>\s*([^<\s]*)\s*</Version>)`)
		for _, f := range files {
			var at []span
			text := p.text(f)
			for _, m := range re.FindAllStringSubmatchIndex(text, -1) {
				u.Direct = u.Direct || tag == "PackageReference"
				i := 2
				if m[i] < 0 {
					i = 4
				}
				if m[i] < 0 {
					continue // the version is in the central file
				}
				s := span{m[i], m[i+1], text[m[i]:m[i+1]]}
				if v := strings.Trim(s.spec, "$()"); strings.HasPrefix(s.spec, "$(") {
					if !p.property(files, v) {
						return false
					}
					continue
				}
				if !plainVersion.MatchString(strings.Trim(s.spec, "[]")) {
					return false
				}
				at = append(at, s)
			}
			if len(at) > 0 {
				p.changed[f] = replaceSpans(text, at, func(spec string) string {
					if strings.HasPrefix(spec, "[") {
						return "[" + u.To + "]"
					}
					return u.To
				})
			}
		}
	}
	if !u.Direct && len(p.changed) == 0 {
		// NuGet takes the version that the project names, so naming it is how
		// a package that another one brings along is moved.
		version := ` Version="` + u.To + `"`
		if central != "" {
			if !p.addItem(central, `<PackageVersion Include="`+u.Name+`"`+version+` />`) {
				return false
			}
			version = ""
		}
		if !p.addItem(projects[0], `<PackageReference Include="`+u.Name+`"`+version+` />`) {
			return false
		}
	}
	if len(p.changed) == 0 {
		return false
	}
	// On its first start .NET moves old NuGet settings. For a user without an
	// account on the system that step fails, and there is nothing to move.
	u.Refresh = p.prelude() + ` && mkdir -p "$HOME/.local/share/NuGet/Migrations" && : > "$HOME/.local/share/NuGet/Migrations/1" && dotnet restore ` +
		quote(path.Base(projects[0])) + " --use-lock-file --force-evaluate"
	u.Files = []string{p.file}
	return true
}

// property writes the new version at an MSBuild property.
func (p *planner) property(files []string, name string) bool {
	n := regexp.QuoteMeta(name)
	re := regexp.MustCompile(`<` + n + `>\s*([0-9][^<\s]*)\s*</` + n + `>`)
	for _, f := range files {
		text := p.text(f)
		if m := re.FindStringSubmatchIndex(text); m != nil {
			p.changed[f] = text[:m[2]] + p.u.To + text[m[3]:]
			return true
		}
	}
	return false
}

func (p *planner) addItem(f, line string) bool {
	text := p.text(f)
	i := strings.LastIndex(text, "</Project>")
	if i < 0 {
		return false
	}
	nl := "\n"
	if strings.Contains(text, "\r\n") {
		nl = "\r\n"
	}
	p.changed[f] = text[:i] + "  <ItemGroup>" + nl + "    " + line + nl + "  </ItemGroup>" + nl + text[i:]
	return true
}

// ---------------------------------------------------------------------------
// Rust

var cargoDeps = regexp.MustCompile(`(?:^|\.)(?:dev-|build-)?dependencies$`)

func (p *planner) cargo() bool {
	u := p.u
	for _, f := range p.find("Cargo.toml") {
		text := p.text(f)
		at := tomlVersions(text, regexp.QuoteMeta(u.Name), "package", cargoDeps.MatchString)
		if len(at) > 0 && !p.raiseIn(f, text, at, cargoRange) {
			return false
		}
	}
	u.Manager = "cargo"
	var moves []string
	for _, c := range p.copies {
		moves = append(moves, "cargo update -p "+quote(u.Name+"@"+c)+" --precise "+quote(u.To))
	}
	// When the project's own range no longer allows the locked version, Cargo
	// takes the newest one, whatever --precise says. So the exact version is
	// asked for first, and the range is put back when it is locked.
	u.Refresh = p.prelude() + p.pinned(strings.Join(moves, " && "), "", "cargo update --workspace")
	u.Files = append(sortedKeys(p.changed), p.file)
	return true
}

// ---------------------------------------------------------------------------
// PHP

const getComposer = ` && php -r '$x = getenv("HTTPS_PROXY"); $o = $x ? ["http" => ["proxy" => str_replace("http://", "tcp://", rtrim($x, "/")), "request_fulluri" => true]] : []; ` +
	`exit(copy("https://getcomposer.org/download/latest-2.x/composer.phar", getenv("HOME") . "/bin/composer", stream_context_create($o)) ? 0 : 1);' && chmod 755 "$HOME/bin/composer"`

func (p *planner) composer() bool {
	u := p.u
	file := p.at("composer.json")
	text := p.text(file)
	if text == "" {
		return false
	}
	var at []span
	for _, s := range jsonTexts(text) {
		if len(s.path) == 2 && (s.path[0] == "require" || s.path[0] == "require-dev") && strings.EqualFold(s.path[1], u.Name) {
			at = append(at, s.span)
		}
	}
	if len(at) > 0 && !p.raiseIn(file, text, at, composerRange) {
		return false
	}
	u.Manager, u.Pins = "composer", nil
	update := "composer update " + quote(u.Name, "--with", u.Name+":"+u.To) +
		" --with-dependencies --minimal-changes --no-install --no-scripts --no-plugins --no-progress --no-interaction --ignore-platform-reqs"
	// Composer refuses every version with a known flaw. When that leaves none,
	// the version without this flaw is still better than the one in use.
	u.Refresh = p.prelude() + getComposer + " && { " + update + " || COMPOSER_NO_SECURITY_BLOCKING=1 " + update + "; }"
	u.Files = append(sortedKeys(p.changed), p.file)
	return true
}

// ---------------------------------------------------------------------------
// Ruby

var rubyText = regexp.MustCompile(`["']([^"'\n]*)["']`)

func (p *planner) bundler() bool {
	u := p.u
	gemfile := p.at("Gemfile")
	if strings.HasPrefix(path.Base(p.file), "gems.") {
		return false // gems.rb and gems.locked: Bundler does not use the Gemfile then
	}
	text := p.text(gemfile)
	if text == "" {
		return false
	}
	files := []string{gemfile}
	entries, _ := os.ReadDir(filepath.Join(p.root, filepath.FromSlash(p.dir)))
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".gemspec") {
			files = append(files, p.at(e.Name()))
		}
	}
	re := regexp.MustCompile(`(?m)^([ \t]*(?:gem|\w+\.add_(?:runtime_|development_)?dependency)[ \t]*\(?[ \t]*["']` + regexp.QuoteMeta(u.Name) + `["'](?:\.freeze)?)((?:[ \t]*,[ \t]*["'][^"'\n]*["'])*)`)
	for _, f := range files {
		t := p.text(f)
		if !re.MatchString(t) {
			continue
		}
		ok := true
		edit := func(exact bool) string {
			return re.ReplaceAllStringFunc(t, func(l string) string {
				m := re.FindStringSubmatch(l)
				var specs []string
				for _, s := range rubyText.FindAllStringSubmatch(m[2], -1) {
					specs = append(specs, s[1])
				}
				parts := []string{u.To}
				if !exact {
					if len(specs) == 0 {
						return l
					}
					var fine bool
					parts, fine = raise(strings.Join(specs, ", "), u.To, rubyRange)
					ok = ok && fine
				}
				q := `"`
				if strings.Contains(m[1], "'") {
					q = "'"
				}
				return m[1] + ", " + q + strings.Join(parts, q+", "+q) + q
			})
		}
		next := edit(false)
		if !ok {
			return false
		}
		if next != t {
			p.changed[f] = next
		}
		u.Pins[f], u.Direct = edit(true), true
	}
	if !u.Direct {
		// Naming the gem for a moment moves the locked version; Bundler keeps
		// it when the name is gone again.
		u.Pins[gemfile] = strings.TrimRight(text, "\n") + "\ngem \"" + u.Name + "\", \"" + u.To + "\"\n"
	}
	u.Manager = "bundler"
	u.Refresh = p.prelude() + ` && export GEM_HOME="$HOME/gems" BUNDLE_USER_HOME="$HOME/bundler"` +
		p.pinned("bundle lock --update "+quote(u.Name)+" --conservative", "", "bundle lock")
	u.Files = append(sortedKeys(p.changed), p.file)
	return true
}
