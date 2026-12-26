// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package deps

import (
	"path"
	"regexp"
	"strings"
	"unicode"
)

// This file finds calls of a package's function in one source file. It
// follows the names the import gives (aliases, named imports, objects made
// from the package's classes) instead of searching for the bare name.

// code is a source file with comments removed, and the same text with the
// insides of strings removed too. Both keep every offset.
type code struct {
	imports string // comments blank
	calls   string // comments and strings blank
}

// mask blanks comments, and strings for calls. style: c (// and /* */),
// hash (#), php (both).
func mask(text, style string) code {
	a, b := []byte(text), []byte(text)
	blank := func(d []byte, i int) {
		if d[i] != '\n' && d[i] != '\r' {
			d[i] = ' '
		}
	}
	c, hash := style != "hash", style != "c"
	for i := 0; i < len(text); {
		switch {
		case hash && text[i] == '#' && !(style == "php" && i+1 < len(text) && text[i+1] == '['),
			c && strings.HasPrefix(text[i:], "//"):
			for i < len(text) && text[i] != '\n' {
				blank(a, i)
				blank(b, i)
				i++
			}
		case c && strings.HasPrefix(text[i:], "/*"):
			end := strings.Index(text[i+2:], "*/")
			if end < 0 {
				end = len(text)
			} else {
				end += i + 4
			}
			for ; i < end; i++ {
				blank(a, i)
				blank(b, i)
			}
		case !c && (strings.HasPrefix(text[i:], `"""`) || strings.HasPrefix(text[i:], `'''`)):
			end := strings.Index(text[i+3:], text[i:i+3])
			if end < 0 {
				end = len(text)
			} else {
				end += i + 6
			}
			for ; i < end; i++ {
				blank(a, i)
				blank(b, i)
			}
		case text[i] == '"' || text[i] == '\'' || text[i] == '`':
			q := text[i]
			j := i + 1
			for j < len(text) && text[j] != q {
				if text[j] == '\n' && q != '`' {
					break // an apostrophe in text, or a lifetime in Rust
				}
				if text[j] == '\\' {
					j++
				}
				j++
			}
			if j < len(text) && text[j] == q {
				for k := i + 1; k < j; k++ {
					blank(b, k)
				}
				i = j + 1
			} else {
				i++
			}
		default:
			i++
		}
	}
	return code{imports: string(a), calls: string(b)}
}

func styleOf(eco Ecosystem) string {
	switch eco {
	case PyPI, RubyGems:
		return "hash"
	case Packagist:
		return "php"
	}
	return "c"
}

// names is what one file calls a package by.
type names struct {
	// ns are names of the package as a whole: _, yaml, Yaml::.
	ns map[string]bool
	// own maps a name in the file to the function or class it stands for.
	own map[string]string
	// wild is true when the package's names are used without a prefix.
	wild bool
	line int
}

func newNames() *names { return &names{ns: map[string]bool{}, own: map[string]string{}} }

func (n *names) found() bool { return len(n.ns) > 0 || len(n.own) > 0 || n.wild }

func (n *names) at(text string, off int) {
	if n.line == 0 {
		n.line = strings.Count(text[:off], "\n") + 1
	}
}

const jsSpec = `["']((?:@[\w.\-]+/)?[\w.\-]+)((?:/[\w.\-]+)*)["']`

var (
	jsRequireRe = regexp.MustCompile(`(?:\b(?:const|let|var)\s+|[,{(;=]\s*|(?m:^)\s*)(?:([\w$]+)|\{([^{}]*)\})\s*(?::[^=\n]{1,60})?=\s*(?:await\s+)?(?:__importDefault\(|__importStar\(|_interop\w+\()?(?:require|import)\(\s*` + jsSpec + `\s*\)\)?(?:\.([\w$]+))?`)
	jsInlineRe  = regexp.MustCompile(`(?:require|import)\(\s*` + jsSpec + `\s*\)\.([\w$]+)`)
	jsFromRe    = regexp.MustCompile(`\bimport\s+(type\s+)?([\w$*{][^;"']*?)\s*\bfrom\s*` + jsSpec)
	jsNamedRe   = regexp.MustCompile(`([\w$]+)(?:\s*(?:\bas\b|:)\s*([\w$]+))?`)

	goNamedRe = regexp.MustCompile(`(?m)^\s*(?:import\s+)?(?:([\w.]+)\s+)?"([^"\s]+)"`)
	goMajorRe = regexp.MustCompile(`^v\d+$`)

	pyFromRe   = regexp.MustCompile(`(?m)^[ \t]*from\s+([\w.]+)\s+import\s+(\([^)]*\)|[^\n]+)`)
	pyModRe    = regexp.MustCompile(`(?m)^[ \t]*import\s+([^\n]+)`)
	pyAsRe     = regexp.MustCompile(`^([\w.]+)(?:\s+as\s+(\w+))?$`)
	javaImpRe  = regexp.MustCompile(`(?m)^\s*import\s+(static\s+)?([\w.]+?)(\.\*)?\s*(?:\bas\s+(\w+)\s*)?;?\s*$`)
	csImpRe    = regexp.MustCompile(`(?m)^\s*(?:global\s+)?using\s+(static\s+)?(?:(\w+)\s*=\s*)?([\w.]+)\s*;`)
	phpImpRe   = regexp.MustCompile(`(?m)^\s*use\s+(?:function\s+)?\\?([\w\\]+)(?:\s+as\s+(\w+))?\s*;`)
	phpGroupRe = regexp.MustCompile(`(?m)^\s*use\s+\\?([\w\\]+)\\\{([^}]*)\}\s*;`)
	rustUseRe  = regexp.MustCompile(`(?s)\buse\s+(?:::)?(\w+)((?:::)[^;]*)?(?:\s+as\s+(\w+))?;`)
	assignRe   = `(?m)(?:^|[\s,(;{])(?:(?:const|let|var|final|auto|mut)\s+)*([\w$]+)(?:\s*:\s*[^=\n]{1,60})?\s*:?=\s*(?:await\s+)?`
)

// bind reads what names a file gives to package p.
func bind(p Package, file string, c code) *names {
	n := newNames()
	t := c.imports
	switch p.Ecosystem {
	case NPM:
		sub := func(rest string) string { // lodash/template is the function template
			rest = strings.TrimSuffix(path.Base(rest), path.Ext(rest))
			if rest == "." || rest == "/" || rest == "index" {
				return ""
			}
			return rest
		}
		take := func(name, rest string) {
			if f := sub(rest); f != "" {
				n.own[name] = f
			}
			n.ns[name] = true
		}
		list := func(s string) {
			for _, part := range strings.Split(s, ",") {
				part = strings.TrimPrefix(strings.TrimSpace(part), "type ")
				if m := jsNamedRe.FindStringSubmatch(part); m != nil {
					as := m[2]
					if as == "" {
						as = m[1]
					}
					if m[1] == "default" {
						n.ns[as] = true
					} else {
						n.own[as] = m[1]
					}
				}
			}
		}
		for _, m := range jsRequireRe.FindAllStringSubmatchIndex(t, -1) {
			g := groups(t, m)
			if g[3] != p.Name {
				continue
			}
			n.at(t, m[6])
			switch {
			case g[1] != "" && g[5] != "" && g[5] != "default":
				n.own[g[1]] = g[5]
			case g[1] != "":
				take(g[1], g[4])
			default:
				list(g[2])
			}
		}
		for _, m := range jsInlineRe.FindAllStringSubmatchIndex(t, -1) {
			if g := groups(t, m); g[1] == p.Name {
				n.at(t, m[2])
				n.own["\x00"+g[3]] = g[3] // used on the spot
			}
		}
		for _, m := range jsFromRe.FindAllStringSubmatchIndex(t, -1) {
			g := groups(t, m)
			if g[3] != p.Name || g[1] != "" {
				continue
			}
			n.at(t, m[0])
			clause := g[2]
			if i := strings.IndexByte(clause, '{'); i >= 0 {
				end := strings.IndexByte(clause, '}')
				if end < i {
					end = len(clause)
				}
				list(clause[i+1 : end])
				clause = clause[:i]
			}
			for _, part := range strings.Split(clause, ",") {
				part = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(part), "* as "))
				if part != "" {
					take(part, g[4])
				}
			}
		}
	case Go:
		for _, m := range goNamedRe.FindAllStringSubmatchIndex(importBlock(t), -1) {
			g := groups(t, m)
			if g[2] != p.Name && !strings.HasPrefix(g[2], p.Name+"/") {
				continue
			}
			n.at(t, m[4])
			switch g[1] {
			case "_":
			case ".":
				n.wild = true
			case "":
				base := path.Base(g[2])
				if goMajorRe.MatchString(base) {
					base = path.Base(path.Dir(g[2]))
				}
				if i := strings.Index(base, ".v"); i > 0 { // gopkg.in/yaml.v3
					base = base[:i]
				}
				n.ns[base], n.ns[strings.TrimPrefix(base, "go-")] = true, true
			default:
				n.ns[g[1]] = true
			}
		}
	case PyPI:
		mods := pyModulesOf(p.Name)
		match := func(m string) bool {
			for _, x := range mods {
				if strings.EqualFold(m, x) || len(m) > len(x) && strings.EqualFold(m[:len(x)+1], x+".") {
					return true
				}
			}
			return false
		}
		for _, m := range pyModRe.FindAllStringSubmatchIndex(t, -1) {
			for _, part := range strings.Split(t[m[2]:m[3]], ",") {
				if g := pyAsRe.FindStringSubmatch(strings.TrimSpace(part)); g != nil && match(g[1]) {
					n.at(t, m[2])
					if g[2] != "" {
						n.ns[g[2]] = true
					} else {
						n.ns[g[1]] = true
						n.ns[strings.SplitN(g[1], ".", 2)[0]] = true
					}
				}
			}
		}
		for _, m := range pyFromRe.FindAllStringSubmatchIndex(t, -1) {
			if !match(t[m[2]:m[3]]) {
				continue
			}
			n.at(t, m[2])
			for _, part := range strings.Split(strings.Trim(strings.TrimSpace(t[m[4]:m[5]]), "()"), ",") {
				part = strings.TrimSpace(part)
				if part == "*" {
					n.wild = true
				} else if g := pyAsRe.FindStringSubmatch(part); g != nil {
					as := g[2]
					if as == "" {
						as = g[1]
					}
					n.own[as] = g[1]
					n.ns[as] = true // it may be a module of the package
				}
			}
		}
	case Maven:
		pre := javaPrefixes(p.Name)
		for _, m := range javaImpRe.FindAllStringSubmatchIndex(t, -1) {
			g := groups(t, m)
			if !hasDotPrefix(g[2], pre) {
				continue
			}
			n.at(t, m[4])
			last := g[2][strings.LastIndexByte(g[2], '.')+1:]
			switch {
			case g[3] != "":
				n.wild = true
				if g[1] == "" {
					continue
				}
				n.ns[last] = true
			case g[4] != "":
				n.own[g[4]] = last
			default:
				n.own[last] = last
			}
		}
		for _, m := range javaFullRe.FindAllStringSubmatchIndex(c.calls, -1) {
			if full := c.calls[m[2]:m[3]]; hasDotPrefix(full, pre) {
				n.at(t, m[2])
				n.own[full] = full[strings.LastIndexByte(full, '.')+1:]
			}
		}
	case NuGet:
		for _, m := range csFullRe.FindAllStringSubmatchIndex(c.calls, -1) {
			if full := c.calls[m[2]:m[3]]; len(full) > len(p.Name) && strings.EqualFold(full[:len(p.Name)+1], p.Name+".") {
				n.at(t, m[2])
				n.own[full] = full[strings.LastIndexByte(full, '.')+1:]
			}
		}
		for _, m := range csImpRe.FindAllStringSubmatchIndex(t, -1) {
			g := groups(t, m)
			if !strings.EqualFold(g[3], p.Name) && !strings.HasPrefix(strings.ToLower(g[3]), strings.ToLower(p.Name)+".") {
				continue
			}
			n.at(t, m[6])
			if g[2] != "" {
				n.own[g[2]] = g[3][strings.LastIndexByte(g[3], '.')+1:]
			} else {
				n.wild = true
			}
		}
	case Packagist:
		match := phpMatcher(p)
		add := func(full, as string, off int) {
			if !match(full) {
				return
			}
			n.at(t, off)
			last := full[strings.LastIndexByte(full, '\\')+1:]
			if as == "" {
				as = last
			}
			n.own[as] = last
			n.ns[as] = true
		}
		for _, m := range phpImpRe.FindAllStringSubmatchIndex(t, -1) {
			g := groups(t, m)
			add(g[1], g[2], m[2])
		}
		for _, m := range phpFullRe.FindAllStringSubmatchIndex(c.calls, -1) {
			if full := c.calls[m[2]:m[3]]; match(full) {
				add(full, full, m[2])
			}
		}
		for _, m := range phpGroupRe.FindAllStringSubmatchIndex(t, -1) {
			g := groups(t, m)
			for _, part := range strings.Split(g[2], ",") {
				f := strings.Fields(part)
				if len(f) == 1 {
					add(g[1]+`\`+f[0], "", m[2])
				} else if len(f) == 3 {
					add(g[1]+`\`+f[0], f[2], m[2])
				}
			}
		}
	case RubyGems:
		for _, k := range rubyConstants(p.Name) {
			if loc := regexp.MustCompile(`\b` + regexp.QuoteMeta(k) + `(?:::|\.|\b)`).FindStringIndex(c.calls); loc != nil {
				n.at(t, loc[0])
				n.ns[k] = true
			}
		}
	case Crates:
		mod := strings.ReplaceAll(p.Name, "-", "_")
		for _, m := range rustUseRe.FindAllStringSubmatchIndex(t, -1) {
			g := groups(t, m)
			if g[1] != mod {
				continue
			}
			n.at(t, m[2])
			n.ns[mod] = true
			for _, w := range regexp.MustCompile(`(\w+)(?:\s+as\s+(\w+))?(?:\s*[,}]|\s*$)`).FindAllStringSubmatch(g[2], -1) {
				if w[2] != "" {
					n.own[w[2]] = w[1]
				} else {
					n.own[w[1]] = w[1]
				}
				n.ns[w[1]] = true
			}
			if strings.Contains(g[2], "*") {
				n.wild = true
			}
		}
		if loc := regexp.MustCompile(`(?:^|[^:\w])` + regexp.QuoteMeta(mod) + `::`).FindStringIndex(c.calls); loc != nil {
			n.at(t, loc[0])
			n.ns[mod] = true
		}
	}
	return n
}

func groups(t string, m []int) []string {
	out := make([]string, len(m)/2)
	for i := range out {
		if m[2*i] >= 0 {
			out[i] = t[m[2*i]:m[2*i+1]]
		}
	}
	return out
}

// tooCommon are method names that many types have. They count only when the
// object is known to come from the package.
var tooCommon = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(`get set add put run call open close read write load save parse format render send request exec execute
		query find match test search replace update delete remove insert push pop append extend merge copy clone create build make
		start stop init connect filter map each forEach reduce sort split join keys values items size length toString string
		equals hash next done then catch finally on off emit bind apply use listen process handle compile encode decode encrypt
		decrypt sign verify url path name file files data json text body head options post patch index show list from into`) {
		m[strings.ToLower(w)] = true
	}
	return m
}()

// use finds the first call of fn (Name or Class.name) through the names a
// file gives the package. strong allows a method on any object of the file
// when the name is not a common one.
func (n *names) use(p Package, c code, fn string, strong bool) (off int, ok bool) {
	parts := strings.Split(sepReplacer.Replace(fn), ".")
	last := parts[len(parts)-1]
	class := ""
	if len(parts) > 1 {
		class = parts[len(parts)-2]
	}
	if last == "" {
		return 0, false
	}
	best := -1
	see := func(expr string) {
		if loc := regexp.MustCompile(expr).FindStringSubmatchIndex(c.calls); loc != nil {
			at := loc[0]
			if len(loc) > 2 && loc[2] >= 0 {
				at = loc[2]
			}
			if best < 0 || at < best {
				best = at
			}
		}
	}
	q := regexp.QuoteMeta
	// after a name: .fn, ::fn, ->fn, ?.fn, also through a few levels.
	const sep = `\s*(?:\?\.|\.|::|->)\s*`
	const mid = `(?:` + sep + `[\w$]+){0,3}`
	const pre = `(?:^|[^\w$.>:])`
	end := `(?:[^\w$]|$)`
	for name := range n.ns {
		see(pre + `(` + q(name) + mid + sep + q(last) + `)` + end)
		if sameName(name, last) || sameName(p.Name, last) && !strings.Contains(name, ".") {
			see(pre + `(` + q(name) + `)\s*\(`)
		}
	}
	for name, stands := range n.own {
		if strings.HasPrefix(name, "\x00") {
			if stands == last || stands == class {
				see(`(?:require|import)\([^()\n]*\)\s*\.\s*(` + q(stands) + `)` + end)
			}
			continue
		}
		if stands == last {
			// Not the import itself: a call, a new object or a reference.
			see(pre + `(` + q(name) + `)\s*(?:<[^<>\n]*>\s*)?[(!{]`)
			see(`\bnew\s+(` + q(name) + `)\b`)
		}
		if stands == class || class == "" {
			see(pre + `(` + q(name) + sep + q(last) + `)` + end)
		}
	}
	if n.wild {
		if class != "" {
			see(pre + `(` + q(class) + sep + q(last) + `)` + end)
		} else {
			see(pre + `(` + q(last) + `)\s*(?:<[^<>\n]*>\s*)?\(`)
		}
	}
	if best >= 0 {
		return best, true
	}
	// Objects made from the package: x = new Zip(...); x.extractAllTo(...).
	for obj := range n.objects(c, class) {
		see(`(?:^|[^\w$.])(` + q(obj) + sep + q(last) + `)` + end)
	}
	if best < 0 && strong && (p.Ecosystem == Go || !tooCommon[strings.ToLower(last)] && len(last) > 3) {
		see(`(?:\.|::|->)(` + q(last) + `)\s*(?:<[^<>\n]*>\s*)?\(`)
	}
	return best, best >= 0
}

// objects lists variables that hold something made by the package.
func (n *names) objects(c code, class string) map[string]bool {
	out := map[string]bool{}
	var heads []string
	for name := range n.ns {
		heads = append(heads, regexp.QuoteMeta(name))
	}
	for name := range n.own {
		if !strings.HasPrefix(name, "\x00") {
			heads = append(heads, regexp.QuoteMeta(name))
		}
	}
	if n.wild && class != "" {
		heads = append(heads, regexp.QuoteMeta(class))
	}
	if len(heads) == 0 {
		return out
	}
	alt := `(?:` + strings.Join(heads, "|") + `)`
	for _, m := range regexp.MustCompile(assignRe+`(?:new\s+)?\\?`+alt+`(?:[^\w$]|$)`).FindAllStringSubmatch(c.calls, 200) {
		out[m[1]] = true
	}
	// Typed: Yaml yaml, (Yaml $yaml), val x: Yaml
	for _, m := range regexp.MustCompile(`(?:^|[^\w$.])`+alt+`(?:<[^<>\n]*>)?[ \t]+&?\$?([A-Za-z_]\w*)\s*[=;,)]`).FindAllStringSubmatch(c.calls, 200) {
		out[m[1]] = true
	}
	for _, m := range regexp.MustCompile(`\b([A-Za-z_]\w*)\s*:\s*&?(?:mut\s+)?`+alt+`(?:[^\w$]|$)`).FindAllStringSubmatch(c.calls, 200) {
		out[m[1]] = true
	}
	return out
}

func sameName(a, b string) bool {
	clean := func(s string) string {
		s = s[strings.LastIndexByte(s, '/')+1:]
		return strings.ToLower(strings.NewReplacer("-", "", "_", "", ".", "").Replace(s))
	}
	return clean(a) == clean(b)
}

// pyModulesOf lists the modules a distribution installs.
func pyModulesOf(name string) []string {
	n := normalizePyPI(name)
	if m := pyModules[n]; m != "" {
		return []string{m}
	}
	return []string{strings.ReplaceAll(n, "-", "_"), strings.ReplaceAll(n, "-", ".")}
}

// javaRoots names the packages of artifacts whose group does not start them.
var javaRoots = map[string]string{
	"commons-io:commons-io": "org.apache.commons.io", "commons-fileupload:commons-fileupload": "org.apache.commons.fileupload",
	"commons-collections:commons-collections": "org.apache.commons.collections", "commons-beanutils:commons-beanutils": "org.apache.commons.beanutils",
	"commons-httpclient:commons-httpclient": "org.apache.commons.httpclient", "commons-codec:commons-codec": "org.apache.commons.codec",
	"commons-lang:commons-lang": "org.apache.commons.lang", "commons-net:commons-net": "org.apache.commons.net",
	"com.google.guava:guava": "com.google.common", "log4j:log4j": "org.apache.log4j", "junit:junit": "org.junit", "dom4j:dom4j": "org.dom4j",
	"com.h2database:h2": "org.h2", "mysql:mysql-connector-java": "com.mysql", "com.mysql:mysql-connector-j": "com.mysql", "jdom:jdom": "org.jdom", "org.jdom:jdom2": "org.jdom2",
	"xerces:xercesImpl": "org.apache.xerces", "xalan:xalan": "org.apache.xalan", "io.undertow:undertow-core": "io.undertow",
	"org.codehaus.groovy:groovy": "groovy", "org.apache.groovy:groovy": "groovy", "com.squareup.okhttp3:okhttp": "okhttp3", "org.jsoup:jsoup": "org.jsoup",
	"org.apache.httpcomponents:httpclient": "org.apache.http", "org.apache.httpcomponents:httpcore": "org.apache.http",
	"org.freemarker:freemarker": "freemarker", "org.beanshell:bsh": "bsh", "velocity:velocity": "org.apache.velocity", "org.apache.velocity:velocity-engine-core": "org.apache.velocity",
	"com.auth0:java-jwt": "com.auth0.jwt", "org.apache.poi:poi-ooxml": "org.apache.poi", "com.itextpdf:itextpdf": "com.itextpdf",
	"org.yaml:snakeyaml": "org.yaml.snakeyaml", "com.alibaba:fastjson": "com.alibaba.fastjson", "net.minidev:json-smart": "net.minidev.json", "org.json:json": "org.json",
	"org.postgresql:postgresql": "org.postgresql", "org.apache.logging.log4j:log4j-core": "org.apache.logging.log4j", "com.thoughtworks.xstream:xstream": "com.thoughtworks.xstream",
}

// wideGroups hold many unrelated artifacts, so an import from the group says
// nothing about one of them.
var wideGroups = map[string]bool{"org.apache.commons": true, "org.springframework": true, "org.springframework.boot": true, "org.springframework.security": true,
	"org.apache.httpcomponents": true, "com.google.code.gson": false, "org.eclipse.jetty": true, "io.netty": true, "org.bouncycastle": true}

// javaPrefixes lists the package prefixes an artifact may use, the most
// likely first.
func javaPrefixes(name string) []string {
	if r := javaRoots[name]; r != "" {
		return []string{r}
	}
	g, a, _ := strings.Cut(name, ":")
	tail := g[strings.LastIndexByte(g, '.')+1:]
	a = strings.TrimSuffix(strings.TrimSuffix(strings.TrimPrefix(a, tail+"-"), "-core"), "-all")
	out := []string{}
	if a != "" && a != tail {
		out = append(out, g+"."+strings.ReplaceAll(a, "-", "."), g+"."+strings.ReplaceAll(a, "-", ""))
		if strings.HasPrefix(a, "jackson-") { // com.fasterxml.jackson.core:jackson-databind
			out = append(out, "com.fasterxml.jackson."+strings.TrimPrefix(a, "jackson-"))
		}
	}
	if !wideGroups[g] {
		out = append(out, g)
	}
	return out
}

func hasDotPrefix(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if s == p || strings.HasPrefix(s, p+".") {
			return true
		}
	}
	return false
}

// phpMatcher reports whether a PHP class belongs to a package: by the
// namespaces the lockfile records, else by the usual naming.
func phpMatcher(p Package) func(string) bool {
	if len(p.Namespaces) > 0 {
		return func(full string) bool {
			full = strings.ToLower(strings.TrimPrefix(full, `\`)) + `\`
			for _, ns := range p.Namespaces {
				if ns = strings.ToLower(ns); ns != "" && strings.HasPrefix(full, strings.TrimSuffix(ns, `\`)+`\`) {
					return true
				}
			}
			return false
		}
	}
	clean := func(s string) string { return strings.ToLower(strings.NewReplacer("-", "", "_", "").Replace(s)) }
	vendor, pkg, _ := strings.Cut(p.Name, "/")
	return func(full string) bool {
		parts := strings.Split(strings.TrimPrefix(full, `\`), `\`)
		if len(parts) < 2 || clean(parts[0]) != clean(vendor) && clean(parts[0]) != clean(pkg) {
			return false
		}
		if clean(vendor) == clean(pkg) {
			return true
		}
		for _, x := range parts {
			if clean(x) == clean(pkg) {
				return true
			}
		}
		return false
	}
}

// rubyConstants lists the constants a gem defines by the usual naming:
// nokogiri is Nokogiri, active_record and activerecord are ActiveRecord,
// rails-html-sanitizer is Rails::Html.
func rubyConstants(gem string) []string {
	known := map[string]string{"activerecord": "ActiveRecord", "activesupport": "ActiveSupport", "actionpack": "ActionController", "actionview": "ActionView",
		"activestorage": "ActiveStorage", "activejob": "ActiveJob", "actionmailer": "ActionMailer", "rubyzip": "Zip", "json": "JSON", "redcarpet": "Redcarpet",
		"jwt": "JWT", "httparty": "HTTParty", "rails-html-sanitizer": "Rails::Html", "omniauth": "OmniAuth", "graphql": "GraphQL", "rexml": "REXML", "psych": "YAML",
		"erb": "ERB", "bcrypt": "BCrypt", "yard": "YARD", "ox": "Ox", "oj": "Oj", "cgi": "CGI", "uri": "URI", "webrick": "WEBrick", "carrierwave": "CarrierWave"}
	if k := known[strings.ToLower(gem)]; k != "" {
		return []string{k}
	}
	camel := func(s string) string {
		var b strings.Builder
		for _, w := range strings.Split(s, "_") {
			if w != "" {
				b.WriteString(strings.ToUpper(w[:1]) + w[1:])
			}
		}
		return b.String()
	}
	var parts []string
	for _, w := range strings.Split(gem, "-") {
		if w != "" {
			parts = append(parts, camel(w))
		}
	}
	if len(parts) == 0 || !unicode.IsUpper(rune(parts[0][0])) {
		return nil
	}
	out := []string{strings.Join(parts, "::")}
	if len(parts) > 1 {
		out = append(out, strings.Join(parts, ""))
	}
	return out
}
