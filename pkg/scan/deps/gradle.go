// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package deps

import (
	"path"
	"regexp"
	"sort"
	"strings"
)

const (
	// gradleConf is the name of a list of packages, such as implementation,
	// testImplementation or debugApi, up to where the package itself starts.
	gradleConf = `\b((?:[a-z]\w*)?(?:[iI]mplementation|[aA]pi|[cC]ompileOnly|[cC]ompileOnlyApi|[rR]untimeOnly|[cC]ompile|[rR]untime|[pP]rovided|[aA]nnotationProcessor|[kK]apt|[kK]sp|[cC]lasspath|[dD]evelopmentOnly|coreLibraryDesugaring)|kapt[A-Z]\w*|ksp[A-Z]\w*)\b` + gradleOpen
	// gradleAny is any word at the start of a line. In a dependencies block it
	// can be a configuration that the build makes itself, such as shade.
	gradleAny   = `(?m)(?:^|[;{])[ \t]*["']?([A-Za-z_]\w*)\b` + gradleOpen
	gradleOpen  = `["']?[\s(\[,]*(?:(?:platform|enforcedPlatform|testFixtures)[\s(]*)?`
	gradleText  = `(?:"([^"\n]*)"|'([^'\n]*)')`
	gradlePairs = `((?:\b\w+\s*[:=]\s*(?:"[^"\n]*"|'[^'\n]*'|[\w.]+)\s*,?\s*){2,})`
	gradleWord  = `\*?([A-Za-z_]\w*)` + gradleEnd
	gradleEnd   = `[ \t]*(?:[)\n\r,;}]|$)`
)

var (
	gradleKnownRe  = regexp.MustCompile(`^(?:` + gradleConf + `)$`)
	gradleStringRe = regexp.MustCompile(gradleConf + gradleText)
	gradleOwnRe    = regexp.MustCompile(gradleAny + gradleText)
	gradleMapRe    = regexp.MustCompile(gradleConf + gradlePairs)
	gradleOwnMapRe = regexp.MustCompile(gradleAny + gradlePairs)
	// A variable: implementation lib, implementation(*libs).
	gradleWordRe    = regexp.MustCompile(gradleConf + gradleWord)
	gradleOwnWordRe = regexp.MustCompile(gradleAny + `\*?([A-Za-z_][\w.]*)` + gradleEnd)
	gradleMoreRe    = regexp.MustCompile(`^\s*,\s*\*?([A-Za-z_][\w.]*)` + gradleEnd)
	gradleRefRe     = regexp.MustCompile(gradleConf + `([A-Za-z]\w*(?:\.\w+)+)`)
	gradleTextRe    = regexp.MustCompile(gradleText)
	gradleNextRe    = regexp.MustCompile(`^\s*,\s*` + gradleText)
	gradlePlusRe    = regexp.MustCompile(`^\s*\+\s*([\w.]+)`)
	gradleBlockRe   = regexp.MustCompile(`\bdependencies\s*\{`)
	gradleConfsRe   = regexp.MustCompile(`\bconfigurations\s*\{([^{}]*)|\b(\w+)\s+by\s+configurations\b`)
	gradleNameRe    = regexp.MustCompile(`\w+`)
	gradleOwnerRe   = regexp.MustCompile(`([\w.]+)\s*=\s*(?:\[|(?:map|mutableMap|list|mutableList|set|array)Of\s*\()`)
	gradleItemRe    = regexp.MustCompile(`\b([\w\-]+)["']?\s*(?::|\bto\b)\s*(?:["']([^"'\n]+)["'])?`)
	gradlePairRe    = regexp.MustCompile(`\b(\w+)\s*[:=]\s*(?:"([^"\n]*)"|'([^'\n]*)'|([\w.]+))`)
	gradleCoordRe   = regexp.MustCompile(`^([\w.\-${}]+):([\w.\-${}]+)(?::(.*))?$`)
	gradleVarRe     = regexp.MustCompile(`\$\{\s*([\w.]+)\s*\}|\$(\w+(?:\.\w+)*)`)

	gradleSetRe  = regexp.MustCompile(`([\w.\-]+)["'\])]*\s*(?:=|by\s+extra\s*\()\s*["']([^"'\n]+)["']`)
	gradleCallRe = regexp.MustCompile(`\bset\s*\(\s*["']([\w.\-]+)["']\s*,\s*["']([^"'\n]+)["']`)
	gradleListRe = regexp.MustCompile(`\b([\w\-]+)["']?\s*:\s*["']([^"'\n]+)["']`)
	gradlePropRe = regexp.MustCompile(`(?m)^[ \t]*([\w.\-]+)[ \t]*[=:][ \t]*([^\s#]+)[ \t]*\r?$`)

	catalogLineRe   = regexp.MustCompile(`^["']?([\w.\-]+)["']?\s*=\s*(.+)$`)
	catalogModuleRe = regexp.MustCompile(`\bmodule\s*=\s*["']([^"':]+:[^"':]+)["']`)
	catalogGroupRe  = regexp.MustCompile(`\bgroup\s*=\s*["']([^"']+)["']`)
	catalogNameRe   = regexp.MustCompile(`\bname\s*=\s*["']([^"']+)["']`)
	catalogRefRe    = regexp.MustCompile(`\b(?:version\.)?ref\s*=\s*["']([^"']+)["']`)
	catalogVerRe    = regexp.MustCompile(`\bversion\s*=\s*["']([^"']+)["']`)
	catalogRichRe   = regexp.MustCompile(`\b(?:strictly|require)\s*=\s*["']([^"']+)["']`)

	mavenExactRe = regexp.MustCompile(`^[A-Za-z0-9][\w.\-]*$`)
	hasDigitRe   = regexp.MustCompile(`\d`)
)

// mavenExact gives a version that names one release: no range, no + or
// latest.release, no variable that is still open.
func mavenExact(v string) string {
	v = strings.TrimSpace(v)
	if len(v) > maxValue || !mavenExactRe.MatchString(v) || !hasDigitRe.MatchString(v) || strings.HasPrefix(v, "latest.") {
		return ""
	}
	return v
}

// gradleCode blanks the comments and keeps every place in the text.
func gradleCode(text string) string {
	b := []byte(text)
	quote := byte(0)
	blank := func(i int) {
		if b[i] != '\n' {
			b[i] = ' '
		}
	}
	for i := 0; i < len(b); i++ {
		c := b[i]
		switch {
		case quote != 0:
			if c == '\\' {
				i++
			} else if c == quote || c == '\n' {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '/' && i+1 < len(b) && b[i+1] == '/':
			for ; i < len(b) && b[i] != '\n'; i++ {
				blank(i)
			}
		case c == '/' && i+1 < len(b) && b[i+1] == '*':
			end := strings.Index(text[i+2:], "*/")
			if end < 0 {
				end = len(b) - i - 2
			} else {
				end += 2
			}
			for end += i + 2; i < end; i++ {
				blank(i)
			}
			i--
		}
	}
	return string(b)
}

// gradleVars collects the versions that a text gives a name. A name with two
// different values is of no use: which one counts is not guessed.
func gradleVars(text string, properties bool) map[string]string {
	out := map[string]string{}
	set := func(k, v string) {
		if old, ok := out[k]; ok && old != v {
			v = ""
		}
		out[k] = v
	}
	add := func(k, v string) {
		k = gradleName(k)
		set(k, v)
		if i := strings.LastIndexByte(k, '.'); i >= 0 {
			set(k[i+1:], v)
		}
	}
	if properties {
		for _, m := range gradlePropRe.FindAllStringSubmatch(text, -1) {
			add(m[1], m[2])
		}
		return out
	}
	for owner, l := range gradleLists(text) { // versions = [log4j: '2.17.1']
		owner = gradleName(owner)
		if len(owner) > maxValue {
			continue
		}
		if len(l.pairs) > 0 {
			out[owner+"."] = "map" // its values are known, see gradleLookup
		}
		for _, v := range l.pairs {
			set(owner+"."+v[1], v[2])
		}
	}
	for _, re := range []*regexp.Regexp{gradleSetRe, gradleCallRe, gradleListRe} {
		for _, m := range re.FindAllStringSubmatch(text, -1) {
			if re == gradleListRe && (m[1] == "group" || m[1] == "name" || m[1] == "version") {
				continue // implementation group: 'g', name: 'a', version: '1'
			}
			add(m[1], m[2])
		}
	}
	return out
}

// gradleInside is the text from a place after a bracket to the one that
// closes it.
func gradleInside(code string, from int) string {
	depth, quote := 1, byte(0)
	for i := from; i < len(code); i++ {
		switch c := code[i]; {
		case quote != 0:
			if c == '\\' {
				i++
			} else if c == quote || c == '\n' {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '(' || c == '[' || c == '{':
			depth++
		case c == ')' || c == ']' || c == '}':
			if depth--; depth == 0 {
				return code[from:i]
			}
		}
	}
	return code[from:]
}

// gradleName drops the owner of a name: rootProject.ext.versions.x is
// versions.x.
func gradleName(n string) string {
	for {
		p, rest, ok := strings.Cut(n, ".")
		if !ok || p != "rootProject" && p != "project" && p != "ext" && p != "extra" {
			return n
		}
		n = rest
	}
}

// maxGradle bounds a build file: many patterns look through all of it, and
// none of them can be stopped half way.
const maxGradle = 1 << 20

// gradleText is a build file without its comments, or "" when it cannot be
// read, is too large, or the scan is over.
func (r *reader) gradleText(file string) string {
	t := r.file(file)
	if len(t) > maxGradle || r.ctx.Err() != nil {
		return ""
	}
	return gradleCode(t)
}

// gradleLookup finds the value of a name: in the file itself, and then in the
// properties and build files from its folder up.
func (r *reader) gradleLookup(dir, text string) func(string) string {
	places := []map[string]string{gradleVars(text, false)}
	for d := dir; ; d = path.Dir(d) {
		for _, n := range []string{"gradle.properties", "build.gradle", "build.gradle.kts"} {
			f := path.Join(d, n)
			v, ok := r.vars[f]
			if !ok {
				if t := r.gradleText(f); t != "" {
					v = gradleVars(t, n == "gradle.properties")
				}
				r.vars[f] = v
			}
			places = append(places, v)
		}
		if d == "." || d == "/" || d == "" {
			break
		}
	}
	return func(ref string) string {
		ref = gradleName(ref)
		for _, p := range places {
			if v, ok := p[ref]; ok {
				return v
			}
		}
		if i := strings.LastIndexByte(ref, '.'); i >= 0 {
			for _, p := range places {
				if p[ref[:i+1]] != "" {
					return "" // a list of values that does not have this one
				}
			}
			for _, p := range places {
				if v, ok := p[ref[i+1:]]; ok {
					return v
				}
			}
		}
		return ""
	}
}

// gradlePrivate reports whether the build may take packages from a repository
// of its own.
func (r *reader) gradlePrivate(dir, text string) bool {
	own := func(t string) bool { return strings.Contains(t, "maven {") || strings.Contains(t, "maven(") }
	if own(text) {
		return true
	}
	for d := dir; ; d = path.Dir(d) {
		for _, n := range []string{"settings.gradle", "settings.gradle.kts", "build.gradle", "build.gradle.kts"} {
			if own(r.file(path.Join(d, n))) {
				return true
			}
		}
		if d == "." || d == "/" || d == "" {
			return false
		}
	}
}

// catalogNear reports whether a version catalogue belongs to a folder.
func (r *reader) catalogNear(dir string) bool {
	return r.near(dir, "gradle/libs.versions.toml") != ""
}

// gradleNotCode are objects of the build itself, not packages.
var gradleNotCode = map[string]bool{"projects": true, "project": true, "rootProject": true, "sourceSets": true, "configurations": true, "gradle": true, "dependencies": true, "layout": true, "true": true, "false": true, "null": true}

// gradleDeclared reads a build.gradle or build.gradle.kts: string and map
// notation, with the variables that the build files spell out.
func (r *reader) gradleDeclared(file, text string) []Declared {
	dir, code := path.Dir(file), gradleCode(text)
	value := r.gradleLookup(dir, code)
	private := r.gradlePrivate(dir, code)
	catalog := r.catalogNear(dir)
	var starts []int
	for i := range len(code) {
		if code[i] == '\n' {
			starts = append(starts, i)
		}
	}
	fill := func(s string) string {
		return fillIn(gradleVarRe, s, func(v string) string {
			m := gradleVarRe.FindStringSubmatch(v)
			if x := value(m[1] + m[2]); x != "" {
				return x
			}
			return v
		})
	}
	var out []Declared
	add := func(at int, conf, group, name, version string) {
		group, name = fill(group), fill(name)
		d := Declared{Ecosystem: Maven, Name: group + ":" + name, Line: sort.SearchInts(starts, at) + 1, Private: private, Dev: gradleDev(conf)}
		version, _, _ = strings.Cut(fill(version), "@")
		version, _, _ = strings.Cut(version, ":")
		d.Version = mavenExact(strings.TrimSuffix(version, "!!"))
		if strings.Contains(d.Name, "$") {
			d.Private, d.Version = true, "" // not a name that can be asked for
		}
		out = append(out, d)
	}
	// Each package of "a", "b" would start such a row again.
	row, before := 0, 0
	inRow := func(m []int) bool {
		if m[0] < before { // the matches come in several rounds
			row = 0
		}
		before = m[0]
		return m[0] < row || r.ctx.Err() != nil
	}
	if r.ctx.Err() != nil {
		return nil
	}
	for _, m := range gradleFind(code, gradleStringRe, gradleOwnRe) {
		if inRow(m) {
			continue
		}
		conf := code[m[2]:m[3]]
		var list []string
		last := m[1]
		for at := m[4:8]; ; {
			i := 0
			if at[0] < 0 {
				i = 2
			}
			list = append(list, code[at[i]:at[i+1]])
			n := gradleNextRe.FindStringSubmatchIndex(code[last:])
			if n == nil {
				break
			}
			for k := range n {
				if n[k] >= 0 {
					n[k] += last
				}
			}
			last, at = n[1], n[2:6]
		}
		row = last
		if len(list) > 1 && len(list) < 4 && !strings.Contains(strings.Join(list, ""), ":") { // implementation("group", "name", "1.0")
			add(m[2], conf, list[0], list[1], strings.Join(list[2:], ""))
			continue
		}
		for i, s := range list {
			c := gradleCoordRe.FindStringSubmatch(s)
			if c == nil {
				continue
			}
			if c[3] == "" && i == len(list)-1 { // "group:name:" + version
				if p := gradlePlusRe.FindStringSubmatch(code[last:]); p != nil {
					c[3] = value(p[1])
				}
			}
			add(m[2], conf, c[1], c[2], c[3])
		}
	}
	if r.ctx.Err() != nil {
		return nil
	}
	for _, m := range gradleFind(code, gradleMapRe, gradleOwnMapRe) {
		part := map[string]string{}
		for _, p := range gradlePairRe.FindAllStringSubmatch(code[m[4]:m[5]], -1) {
			part[p[1]] = p[2] + p[3]
			if p[4] != "" {
				part[p[1]] = value(p[4])
			}
		}
		if part["group"] != "" && part["name"] != "" {
			add(m[2], code[m[2]:m[3]], part["group"], part["name"], part["version"])
		}
	}
	if r.ctx.Err() != nil {
		return nil
	}
	confs := map[string]bool{"shade": true, "shadow": true, "library": true}
	for _, m := range gradleConfsRe.FindAllStringSubmatch(code, -1) {
		for _, n := range gradleNameRe.FindAllString(m[1]+m[2], -1) {
			confs[n] = true
		}
	}
	lists := gradleLists(code)
	type use struct {
		ref        string
		dev, known bool
	}
	used := map[use]bool{} // a list says the same each time
	one := func(at int, conf, ref string) {
		known := confs[conf] || gradleKnownRe.MatchString(conf)
		u := use{ref, gradleDev(conf), known}
		if used[u] {
			return
		}
		used[u] = true
		first, _, dotted := strings.Cut(ref, ".")
		if gradleNotCode[first] || dotted && catalog && strings.HasSuffix(strings.ToLower(first), "libs") {
			return // the catalogue is read as a file of its own
		}
		var list []string
		all := true
		if !dotted {
			l := r.gradleListOf(dir, lists, ref)
			list, all = l.texts, l.all
		}
		if len(list) == 0 { // libraries.log4j = 'group:name:1.0'
			list, all = []string{value(ref)}, true
		}
		found := false
		for _, s := range list {
			if c := gradleCoordRe.FindStringSubmatch(s); c != nil {
				if r.listed++; r.listed > maxListed || r.ctx.Err() != nil {
					r.cut[file] = true
					return
				}
				add(at, conf, c[1], c[2], c[3])
				found = true
			} else {
				all = false
			}
		}
		if !all && (found || known) {
			out = append(out, Declared{Ecosystem: Maven, Name: ref, Line: sort.SearchInts(starts, at) + 1, Private: true})
		}
	}
	if r.ctx.Err() != nil {
		return nil
	}
	refs := append(gradleRefRe.FindAllStringSubmatchIndex(code, -1), gradleFind(code, gradleWordRe, gradleOwnWordRe)...)
	row, before = 0, 0
	for _, m := range refs {
		if inRow(m) {
			continue
		}
		conf := code[m[2]:m[3]]
		one(m[2], conf, code[m[4]:m[5]])
		for at := m[5]; ; { // implementation a, b
			n := gradleMoreRe.FindStringSubmatchIndex(code[at:])
			if n == nil {
				break
			}
			one(m[2], conf, code[at+n[2]:at+n[3]])
			at += n[3]
			row = at
		}
	}
	return out
}

// maxListed bounds the packages of one project that come from lists with a
// name: many parts of a build can use one long list.
const maxListed = 20000

// gradleDev reports whether a configuration is not a part of the product.
func gradleDev(conf string) bool {
	return strings.HasPrefix(conf, "test") || strings.HasPrefix(conf, "androidTest") || conf == "classpath" || strings.HasSuffix(conf, "Test") || strings.HasPrefix(conf, "developmentOnly")
}

// maxValue bounds a version, and a text after the values of its names are
// filled in.
const maxValue = 500

// fillIn puts values in the place of names. A text that gets too long stays
// as it is.
func fillIn(re *regexp.Regexp, s string, value func(string) string) string {
	if !strings.Contains(s, "$") {
		return s
	}
	size := len(s)
	out := re.ReplaceAllStringFunc(s, func(v string) string {
		if size > maxValue {
			return v
		}
		x := value(v)
		size += len(x)
		return x
	})
	if size > maxValue {
		return s
	}
	return out
}

// gradleFind lists the matches of known, and those of own in the dependencies
// blocks that have a configuration known does not match. A word on its own is
// only a package inside such a block.
func gradleFind(code string, known, own *regexp.Regexp) [][]int {
	var out [][]int
	if known != gradleWordRe {
		out = known.FindAllStringSubmatchIndex(code, -1)
	}
	end := 0
	for _, b := range gradleBlockRe.FindAllStringIndex(code, -1) {
		if b[0] < end {
			continue // inside the block before
		}
		block := gradleInside(code, b[1])
		end = b[1] + len(block)
		take := func(re *regexp.Regexp, keep bool) {
			for _, m := range re.FindAllStringSubmatchIndex(block, -1) {
				if conf := block[m[2]:m[3]]; keep || conf != "exclude" && !gradleKnownRe.MatchString(conf) {
					for i := range m {
						if m[i] >= 0 {
							m[i] += b[1]
						}
					}
					out = append(out, m)
				}
			}
		}
		take(own, false)
		if known == gradleWordRe {
			take(known, true)
		}
	}
	return out
}

// gradleList is a list or a map that a build file gives a name.
type gradleList struct {
	texts []string
	all   bool       // false when it also has something else in it
	pairs [][]string // key: 'text' and key: something else
}

func gradleLists(code string) map[string]gradleList {
	out := map[string]gradleList{}
	end := 0
	for _, m := range gradleOwnerRe.FindAllStringSubmatchIndex(code, -1) {
		name := code[m[2]:m[3]]
		if _, ok := out[name]; ok || m[0] < end {
			continue
		}
		in := gradleInside(code, m[1])
		end = m[1] + len(in)
		l := gradleList{pairs: gradleItemRe.FindAllStringSubmatch(in, -1)}
		for _, s := range gradleTextRe.FindAllStringSubmatch(in, -1) {
			l.texts = append(l.texts, s[1]+s[2])
		}
		l.all = strings.Trim(gradleTextRe.ReplaceAllString(in, ""), ", \t\r\n") == ""
		out[name] = l
	}
	return out
}

// gradleListOf finds a list by its name: in the file itself, and then in the
// build files from its folder up.
func (r *reader) gradleListOf(dir string, own map[string]gradleList, name string) gradleList {
	if l, ok := own[name]; ok {
		return l
	}
	for d := dir; ; d = path.Dir(d) {
		for _, n := range []string{"build.gradle", "build.gradle.kts"} {
			f := path.Join(d, n)
			lists, ok := r.lists[f]
			if !ok {
				lists = gradleLists(r.gradleText(f))
				r.lists[f] = lists
			}
			if l, ok := lists[name]; ok {
				return l
			}
		}
		if d == "." || d == "/" || d == "" {
			return gradleList{}
		}
	}
}

// catalogDeclared reads the libraries of a Gradle version catalogue.
func catalogDeclared(text string, private bool) []Declared {
	rich := func(spec string) string {
		if m := tomlTextRe.FindStringSubmatch(spec); m != nil && m[0] == spec {
			return mavenExact(strings.TrimSuffix(m[1]+m[2], "!!"))
		}
		if m := catalogRichRe.FindStringSubmatch(spec); m != nil {
			return mavenExact(m[1])
		}
		return ""
	}
	lines := strings.Split(text, "\n")
	each := func(want string, do func(line int, key, value string)) {
		section := ""
		for i, raw := range lines {
			l := strings.TrimSpace(tomlCode(raw))
			if strings.HasPrefix(l, "[") {
				section = strings.Trim(l, "[] ")
			} else if m := catalogLineRe.FindStringSubmatch(l); m != nil && section == want {
				do(i+1, m[1], strings.TrimSpace(m[2]))
			}
		}
	}
	versions := map[string]string{}
	each("versions", func(_ int, k, v string) { versions[k] = rich(v) })
	var out []Declared
	each("libraries", func(line int, _, v string) {
		d := Declared{Ecosystem: Maven, Line: line, Private: private}
		if m := tomlTextRe.FindStringSubmatch(v); m != nil && m[0] == v {
			c := gradleCoordRe.FindStringSubmatch(m[1] + m[2])
			if c == nil {
				return
			}
			d.Name, d.Version = c[1]+":"+c[2], mavenExact(c[3])
			out = append(out, d)
			return
		}
		if m := catalogModuleRe.FindStringSubmatch(v); m != nil {
			d.Name = m[1]
		} else if g, n := catalogGroupRe.FindStringSubmatch(v), catalogNameRe.FindStringSubmatch(v); g != nil && n != nil {
			d.Name = g[1] + ":" + n[1]
		}
		if m := catalogRefRe.FindStringSubmatch(v); m != nil {
			d.Version = versions[m[1]]
		} else if m := catalogVerRe.FindStringSubmatch(v); m != nil {
			d.Version = mavenExact(m[1])
		} else {
			d.Version = rich(v)
		}
		if d.Name != "" {
			out = append(out, d)
		}
	})
	return out
}
