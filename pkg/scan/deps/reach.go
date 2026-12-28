// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package deps

import (
	"path"
	"regexp"
	"sort"
	"strings"
)

// Reachability is a hint, not proof: a package that is imported may still
// not reach the vulnerable function, and dynamic imports can be missed.
type Reachability int

const (
	ReachUnknown Reachability = iota
	ReachNotImported
	ReachImported
	ReachCalled // a vulnerable function of the advisory is called
	// ReachNotCalled: imported, but none of the functions the advisory
	// names is called.
	ReachNotCalled
	// ReachThrough: another package that the code uses calls a vulnerable
	// function.
	ReachThrough
)

// Reach is the hint for one package.
type Reach struct {
	State  Reachability
	Where  string // file:line of the first import or call
	Symbol string // the vulnerable function seen, for ReachCalled and ReachThrough
	// Named are the vulnerable functions that were looked for.
	Named []string
	// Chain leads from a package the code uses to this one, for a package
	// that the code does not import itself.
	Chain []string
}

type importSite struct {
	file string
	line int
}

// ImportIndex records which packages the project's own code imports.
type ImportIndex struct {
	byEco   map[Ecosystem]map[string][]importSite // module or package -> where
	hasLang map[Ecosystem]bool
	read    func(string) ([]byte, error)
	masked  map[string]code
	bound   map[string]*names
}

var (
	jsImportRe   = regexp.MustCompile(`(?:require\(\s*|\bfrom\s+|\bimport\s*\(\s*|\bimport\s+)["']((?:@[\w.\-]+/)?[\w.\-]+)`)
	pyImportRe   = regexp.MustCompile(`(?m)^\s*(?:from\s+([\w.]+)\s+import\b|import\s+([\w., ]+))`)
	goImportRe   = regexp.MustCompile(`(?m)^\s*(?:import\s+)?(?:[\w.]+\s+)?"([^"\s]+)"`)
	rubyImportRe = regexp.MustCompile(`(?m)^\s*require\s+["']([\w\-/]+)["']`)
	rubyConstRe  = regexp.MustCompile(`\b[A-Z]\w*(?:::[A-Z]\w*)*`)
	rustImportRe = regexp.MustCompile(`(?m)^\s*(?:pub(?:\([^)]*\))?\s+)?(?:use\s+(?:::)?(\w+)\b|extern\s+crate\s+(\w+))`)
	rustPathRe   = regexp.MustCompile(`(?:^|[^:\w])([a-z_]\w*)::`)
	// A class written with its full name needs no import.
	phpFullRe  = regexp.MustCompile(`(?:^|[^\w$\\])\\?([A-Za-z_]\w*(?:\\\w+)+)`)
	javaFullRe = regexp.MustCompile(`(?:^|[^\w$.])([a-z_]\w*(?:\.[a-z_]\w*)+\.[A-Z]\w*)`)
	csFullRe   = regexp.MustCompile(`(?:^|[^\w$.])(?:global::)?([A-Z]\w*(?:\.[A-Z]\w*)+)`)
	phpUseRe   = regexp.MustCompile(`(?m)^\s*use\s+(?:function\s+)?\\?([\w\\]+)`)
)

// pyModules maps PyPI names to the module they install when it differs.
var pyModules = map[string]string{
	"pyyaml": "yaml", "pillow": "PIL", "beautifulsoup4": "bs4", "scikit-learn": "sklearn", "python-dateutil": "dateutil",
	"protobuf": "google.protobuf", "opencv-python": "cv2", "opencv-python-headless": "cv2", "psycopg2-binary": "psycopg2",
	"pyjwt": "jwt", "python-jose": "jose", "pycryptodome": "Crypto", "pycryptodomex": "Cryptodome", "python-multipart": "multipart",
	"djangorestframework": "rest_framework", "msgpack-python": "msgpack", "pyopenssl": "OpenSSL", "attrs": "attr",
	"python-dotenv": "dotenv", "google-cloud-storage": "google.cloud.storage", "setuptools": "pkg_resources", "lxml-html-clean": "lxml_html_clean",
	"mysqlclient": "MySQLdb", "pymongo": "pymongo", "gitpython": "git", "ruamel.yaml": "ruamel.yaml", "markupsafe": "markupsafe",
}

// BuildImportIndex scans source files for import statements.
func BuildImportIndex(files []string, read func(string) ([]byte, error)) *ImportIndex {
	ix := &ImportIndex{byEco: map[Ecosystem]map[string][]importSite{}, hasLang: map[Ecosystem]bool{}, read: read, masked: map[string]code{}, bound: map[string]*names{}}
	for _, f := range files {
		eco := langOf(f)
		if eco == "" || eco == Go && strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := read(f)
		if err != nil {
			continue
		}
		ix.hasLang[eco] = true
		ix.index(eco, f, string(b))
	}
	return ix
}

// langOf is the ecosystem a source file's imports belong to.
func langOf(f string) Ecosystem {
	switch strings.ToLower(path.Ext(f)) {
	case ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte":
		return NPM
	case ".py":
		return PyPI
	case ".go":
		return Go
	case ".rb", ".erb", ".rake":
		return RubyGems
	case ".rs":
		return Crates
	case ".java", ".kt", ".scala", ".groovy":
		return Maven
	case ".cs", ".vb", ".fs":
		return NuGet
	case ".php":
		return Packagist
	}
	return ""
}

func (ix *ImportIndex) index(eco Ecosystem, f, text string) {
	c := mask(text, styleOf(eco))
	add := func(name string, off int) {
		m := ix.byEco[eco]
		if m == nil {
			m = map[string][]importSite{}
			ix.byEco[eco] = m
		}
		if l := m[name]; len(l) == 0 || l[len(l)-1].file != f {
			m[name] = append(l, importSite{f, strings.Count(text[:off], "\n") + 1})
		}
	}
	each := func(re *regexp.Regexp, t string, use func(g []string, off int)) {
		for _, m := range re.FindAllStringSubmatchIndex(t, -1) {
			use(groups(t, m), m[0]+len(t[m[0]:m[1]])-len(strings.TrimLeft(t[m[0]:m[1]], " \t\r\n")))
		}
	}
	switch eco {
	case NPM:
		each(jsImportRe, c.imports, func(g []string, off int) { add(g[1], off) })
	case PyPI:
		each(pyImportRe, c.imports, func(g []string, off int) {
			if g[1] != "" {
				add(g[1], off)
				return
			}
			for _, mod := range strings.Split(g[2], ",") {
				if w := strings.Fields(mod); len(w) > 0 {
					add(w[0], off)
				}
			}
		})
	case Go:
		each(goImportRe, importBlock(text), func(g []string, off int) { add(g[1], off) })
	case RubyGems:
		each(rubyImportRe, c.imports, func(g []string, off int) { add(g[1], off) })
		each(rubyConstRe, c.calls, func(g []string, off int) { add(g[0], off) })
	case Crates:
		each(rustImportRe, c.imports, func(g []string, off int) { add(g[1]+g[2], off) })
		each(rustPathRe, c.calls, func(g []string, off int) { add(g[1], off) })
	case Maven:
		each(javaImpRe, c.imports, func(g []string, off int) { add(g[2], off) })
		each(javaFullRe, c.calls, func(g []string, off int) { add(g[1], off) })
	case NuGet:
		each(csImpRe, c.imports, func(g []string, off int) { add(g[3], off) })
		each(csFullRe, c.calls, func(g []string, off int) { add(g[1], off) })
	case Packagist:
		each(phpUseRe, c.imports, func(g []string, off int) { add(strings.ToLower(g[1]), off) })
		each(phpFullRe, c.calls, func(g []string, off int) { add(strings.ToLower(g[1]), off) })
	}
}

// importBlock returns the import section of a Go file.
func importBlock(text string) string {
	end := len(text)
	for _, marker := range []string{"\nfunc ", "\ntype ", "\nvar ", "\nconst "} {
		if i := strings.Index(text, marker); i >= 0 && i < end {
			end = i
		}
	}
	return text[:end]
}

// sites lists where the project's code imports p, in file order.
func (ix *ImportIndex) sites(p Package) []importSite {
	if p.Import != "" {
		p.Name = p.Import
	}
	m := ix.byEco[p.Ecosystem]
	var pred func(n string) bool
	switch p.Ecosystem {
	case NPM:
		return m[p.Name]
	case PyPI:
		mods := pyModulesOf(p.Name)
		pred = func(n string) bool {
			for _, x := range mods {
				if strings.EqualFold(n, x) || strings.HasPrefix(n, x+".") {
					return true
				}
			}
			return false
		}
	case Go:
		pred = func(n string) bool { return n == p.Name || strings.HasPrefix(n, p.Name+"/") }
	case RubyGems:
		alt, ks := strings.ReplaceAll(p.Name, "-", "/"), rubyConstants(p.Name)
		pred = func(n string) bool {
			if n == p.Name || n == alt || strings.HasPrefix(n, p.Name+"/") {
				return true
			}
			for _, k := range ks {
				if n == k || strings.HasPrefix(n, k+"::") {
					return true
				}
			}
			return false
		}
	case Crates:
		return m[strings.ReplaceAll(p.Name, "-", "_")]
	case Maven:
		pre := javaPrefixes(p.Name)
		pred = func(n string) bool { return hasDotPrefix(n, pre) }
	case NuGet:
		low := strings.ToLower(p.Name)
		pred = func(n string) bool { n = strings.ToLower(n); return n == low || strings.HasPrefix(n, low+".") }
	case Packagist:
		pred = phpMatcher(p)
	default:
		return nil
	}
	seen := map[string]bool{}
	var out []importSite
	for n, l := range m {
		if !pred(n) {
			continue
		}
		for _, s := range l {
			if !seen[s.file] {
				seen[s.file] = true
				out = append(out, s)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].file < out[j].file })
	return out
}

// Uses reports whether the project's code imports p.
func (ix *ImportIndex) Uses(p Package) bool { return ix != nil && len(ix.sites(p)) > 0 }

// maxCallFiles bounds how many importing files are read for one package.
const maxCallFiles = 400

// calls looks for the first call of one of fns in the files that import p.
func (ix *ImportIndex) calls(p Package, sites []importSite, fns []string, strong bool) (Reach, bool) {
	for i, s := range sites {
		if i >= maxCallFiles {
			break
		}
		c, ok := ix.masked[s.file]
		if !ok {
			b, err := ix.read(s.file)
			if err != nil {
				continue
			}
			c = mask(string(b), styleOf(p.Ecosystem))
			ix.masked[s.file] = c
		}
		bk := p.Key() + "|" + s.file
		n := ix.bound[bk]
		if n == nil {
			n = bind(p, s.file, c)
			ix.bound[bk] = n
		}
		for _, fn := range fns {
			if at, ok := n.use(p, c, fn, strong); ok {
				return Reach{State: ReachCalled, Where: s.file + ":" + itoa(strings.Count(c.calls[:at], "\n")+1), Symbol: fn, Named: fns}, true
			}
		}
	}
	return Reach{}, false
}

// Reach estimates whether p is used. symbols are the vulnerable functions
// that the advisory lists (Type.Method or Func).
func (ix *ImportIndex) Reach(p Package, symbols []string) Reach {
	return ix.ReachAdvisory(p, Advisory{Symbols: symbols})
}

// reachStdlib looks for the affected packages of the Go standard library.
func (ix *ImportIndex) reachStdlib(a Advisory) Reach {
	r := Reach{State: ReachNotImported}
	for _, imp := range a.Imports {
		p := Package{Ecosystem: Go, Name: imp.Path, Version: "go"}
		var sites []importSite
		for _, s := range ix.byEco[Go][imp.Path] {
			sites = append(sites, s)
		}
		if len(sites) == 0 {
			continue
		}
		if c, ok := ix.calls(p, sites, imp.Symbols, true); ok {
			c.Symbol = imp.Path + "." + c.Symbol
			return c
		}
		if r.State != ReachImported {
			r.State, r.Where, r.Named = ReachNotCalled, sites[0].file+":"+itoa(sites[0].line), append(r.Named, imp.Symbols...)
			if len(imp.Symbols) == 0 {
				r.State = ReachImported
			}
		}
	}
	if len(a.Imports) == 0 {
		return Reach{State: ReachImported}
	}
	return r
}

// ReachAdvisory estimates whether the code reaches the flaw of an advisory:
// it looks for calls of the functions the advisory lists, or names in its
// text. Names from the text can only raise the answer, unless the summary
// itself names them.
func (ix *ImportIndex) ReachAdvisory(p Package, a Advisory) Reach {
	if ix == nil || !ix.hasLang[p.Ecosystem] {
		return Reach{State: ReachUnknown}
	}
	if p.Ecosystem == Go && p.Name == "stdlib" {
		return ix.reachStdlib(a)
	}
	if p.Import != "" {
		p.Name = p.Import
	}
	sites := ix.sites(p)
	if len(sites) == 0 {
		return Reach{State: ReachNotImported}
	}
	listed, all := a.Symbols, []string(nil)
	if len(listed) == 0 {
		listed, all = NamedFunctions(a.Summary, a.Details)
	}
	if r, ok := ix.calls(p, sites, listed, true); ok {
		return r
	}
	if r, ok := ix.calls(p, sites, all, false); ok {
		return r
	}
	r := Reach{State: ReachImported, Where: sites[0].file + ":" + itoa(sites[0].line)}
	if len(listed) > 0 {
		r.State, r.Named = ReachNotCalled, listed
	}
	return r
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
