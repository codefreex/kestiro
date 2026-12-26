// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package access

import (
	"context"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// project is the index of everything that was read.
type project struct {
	files    []*file
	byPath   map[string]*file
	stems    map[string][]*file // by path without extension
	classes  map[string][]*class
	enums    map[string][]*class // lists of named values
	funcs    map[string][]*fn    // functions outside classes
	methods  map[string][]*fn
	subs     map[string][]*class // classes by the name of a base
	models   map[string]*model
	stmts    map[string]string // named statements of .sql files
	single   map[string]bool   // records the store keeps once for each user
	user     *class            // the class of the accounts
	userOnce bool
	mods     map[*file]*module
	insts    map[*class]*val
	dirs     map[string][]*file

	attrs   map[string]*val // what the project puts on the request
	deco    map[string]*val // what Fastify plugins add to the application
	texts   []Input         // files that are not source code: templates, settings, schemas
	routes  []*route
	routers []*router
	globals []*guard // hold for the whole application
	steps   int
	cut     bool
	failed  int
	unread  []string // files the parser gave up
	langs   map[lang]int
	sess    map[string]uint8 // session keys and whose word their value is
	used    map[string]bool  // library modules imported anywhere
	finds   []Finding
	setup   settings
	ctx     context.Context
	done    map[*fn]bool // functions that have been run on their own
	served  []string     // folders whose files anybody can fetch
	askBack bool         // messages of PayPal are sent back to it, which answers VERIFIED
	shield  bool         // a CSRF check covers the whole application
	ai      int8
	isWP    int8

	matchers   []matcher
	goMux      *router
	aspAll     *entry
	laravel    map[*file]*router
	aliases    map[string]string // Laravel middleware names
	drfSet     bool
	drfList    []*val
	gqlContext *closure
	gqlOptions bool      // gqlContext makes all options from the request
	gqlRoots   []*object // root values: functions that take (args, context)
	nestSet    bool
	nestAll    []step
	springDone map[*fn]bool
	filled     map[*class]map[string][]filling
	behind     map[*class]*class   // Go: the type behind an interface
	having     map[string][]*class // Go: types by the name of a method
}

// filling is one place that gives a field of a Go struct its value:
// platform.Guards{Org: s.requireOrg}.
type filling struct {
	fn *fn
	x  *expr
}

// settings are facts about how the whole application is configured.
type settings struct {
	csrf       place // a check for the whole application
	csrfOff    place
	switchOff  Input // the setting that switches the check off
	cookies    bool  // sign-in by cookie
	sameSite   bool
	stateless  bool
	passport   bool // passport.session(): the caller is known by a session cookie
	bearer     bool
	templates  bool
	signInAny  bool
	multiUser  bool
	rlsClient  bool
	rateLimits bool
	jsonOnly   bool // bodies are read as JSON and in no other form
}

// module is a file whose top level has been run.
type module struct {
	f       *file
	scope   *scope
	state   int
	exports *object
	def     *val // module.exports
}

func newProject(in []Input) *project {
	p := &project{byPath: map[string]*file{}, stems: map[string][]*file{}, classes: map[string][]*class{}, enums: map[string][]*class{}, funcs: map[string][]*fn{}, methods: map[string][]*fn{}, subs: map[string][]*class{},
		models: map[string]*model{}, mods: map[*file]*module{}, insts: map[*class]*val{}, dirs: map[string][]*file{}, attrs: map[string]*val{}, langs: map[lang]int{}, sess: map[string]uint8{}, used: map[string]bool{}, done: map[*fn]bool{}, ctx: context.Background()}
	json, form := false, false
	for _, x := range in {
		if anyOf(x.Text, "ameSite", "amesite", "ame_site", "AMESITE", "AME_SITE") && sameSite.MatchString(x.Text) {
			p.setup.sameSite = true
		}
		p.setup.passport = p.setup.passport || strings.Contains(x.Text, "passport.session(")
		json = json || anyOf(x.Text, ".json(", "fastify") && jsonBodies.MatchString(x.Text)
		form = form || anyOf(x.Text, "urlencoded(", "fastify", "bodyParser()", "multer(", "express-fileupload", "formidable") && formBodies.MatchString(x.Text)
		if p.ai == 0 && anyOf(x.Text, "OpenAI", "Anthropic", "RubyLLM", "springframework.ai", "langchain4j", "com.openai", "com.anthropic", "com.theokanning", "com.google.genai", "Azure.AI", "SemanticKernel", "Extensions.AI", "Prism", "LLPhant", "Gemini") && aiUse.MatchString(x.Text) {
			p.ai = 1
		}
		if m := csrfSwitch.FindStringIndex(x.Text); m != nil && p.setup.csrfOff.file == nil {
			p.setup.switchOff = Input{Path: x.Path, Text: x.Text[:m[0]]}
		}
		f, failed := readFile(x.Path, x.Text)
		if failed {
			p.unread = append(p.unread, x.Path)
		}
		if f == nil {
			p.texts = append(p.texts, x)
			continue
		}
		p.addFile(f)
		if p.setup.switchOff.Path == x.Path && x.Path != "" {
			p.setup.csrfOff = place{f, int32(1 + strings.Count(p.setup.switchOff.Text, "\n")), "WTF_CSRF_ENABLED"}
		}
		p.askBack = p.askBack || strings.Contains(x.Text, "_notify-validate")
		if at := djangoNoCSRF(x.Path, x.Text); at > 0 && p.setup.csrfOff.file == nil {
			p.setup.csrfOff = place{f, at, "MIDDLEWARE"}
		}
	}
	p.setup.jsonOnly = json && !form
	p.gather()
	return p
}

// anyOf is the quick test before a pattern is tried on a whole file.
func anyOf(text string, words ...string) bool {
	return slices.ContainsFunc(words, func(w string) bool { return strings.Contains(text, w) })
}

// gather brings the methods of a Go type together that are written down in
// other files of its package.
func (p *project) gather() {
	for name, cs := range p.classes {
		if len(cs) < 2 {
			continue
		}
		main := map[string]*class{}
		for _, c := range cs {
			if c.file.lang == golang && len(c.fields)+len(c.bases) > 0 && !c.iface {
				main[c.file.dir] = c
			}
		}
		var keep []*class
		for _, c := range cs {
			m := main[c.file.dir]
			if c.file.lang != golang || m == nil || m == c || len(c.fields)+len(c.bases) > 0 {
				keep = append(keep, c)
				continue
			}
			m.funcs = append(m.funcs, c.funcs...)
			for _, f := range c.funcs {
				f.cls = m
			}
			c.funcs = nil
			c.file.classes = slices.DeleteFunc(c.file.classes, func(x *class) bool { return x == c })
		}
		p.classes[name] = keep
	}
}

// The session cookie is not sent along with requests that other sites start.
// A page of another site can send a form or plain text, but not a body that is
// marked as JSON. Frameworks that insist on the mark are safe from that.
var (
	jsonBodies = regexp.MustCompile(`\b(?:express|bodyParser)\.json\(|require\(["']fastify["']\)|from ["']fastify["']`)
	// Libraries for language models whose use an import line does not show.
	aiUse      = regexp.MustCompile(`\bOpenAI::(?:client|factory|Client|chat)\b|\bAnthropic::(?:Client|client|factory|messages)\b|\bRubyLLM\.|\bimport (?:org\.springframework\.ai|dev\.langchain4j|com\.openai|com\.anthropic|com\.theokanning\.openai|com\.google\.genai)\.|\busing (?:OpenAI|Azure\.AI\.OpenAI|Azure\.AI\.Inference|Microsoft\.SemanticKernel|Microsoft\.Extensions\.AI|Anthropic)\b|\buse (?:OpenAI|Prism|LLPhant|Gemini|Anthropic)\\`)
	formBodies = regexp.MustCompile(`urlencoded\(|["']@?fastify[/-](?:formbody|multipart)|\bbodyParser\(\)|\bmulter\(|express-fileupload|\bformidable\b`)
)

var sameSite = regexp.MustCompile(`(?i)same_?site["']?\]?\s*(?:[:=,]|=>)\s*["']?(?:http\.SameSite|SameSiteMode\.|CookieSameSite\w*\.)?(?:lax|strict|true)`)

// Flask-WTF checks forms unless this is set.
var csrfSwitch = regexp.MustCompile(`WTF_CSRF_ENABLED["']?\]?\s*[:=]\s*False`)

var djangoMiddleware = regexp.MustCompile(`(?m)^MIDDLEWARE(?:_CLASSES)?\s*=\s*[\[(]([^\])]*)[\])]`)

// djangoNoCSRF gives the line of a list of middleware that knows sessions and
// leaves the check of Django against requests from other sites out.
func djangoNoCSRF(name, text string) int32 {
	if !strings.HasSuffix(name, ".py") || !strings.Contains(text, "SessionMiddleware") {
		return 0
	}
	m := djangoMiddleware.FindStringSubmatchIndex(text)
	if m == nil {
		return 0
	}
	list := text[m[2]:m[3]]
	if !strings.Contains(list, "SessionMiddleware") || strings.Contains(text, "CsrfViewMiddleware") || strings.Contains(strings.ToLower(list), "csrf") {
		return 0
	}
	return int32(1 + strings.Count(text[:m[0]], "\n"))
}

func (p *project) addFile(f *file) {
	p.files = append(p.files, f)
	p.byPath[f.path] = f
	p.langs[f.lang]++
	p.dirs[f.dir] = append(p.dirs[f.dir], f)
	stem := strings.TrimSuffix(f.path, path.Ext(f.path))
	base := path.Base(stem)
	p.stems[base] = append(p.stems[base], f)
	if base == "index" || base == "__init__" {
		b := path.Base(path.Dir(stem))
		p.stems[b] = append(p.stems[b], f)
	}
	for _, m := range f.imports {
		p.used[strings.TrimPrefix(m.mod, "node:")] = true
	}
	for _, c := range f.enums {
		p.enums[c.name] = append(p.enums[c.name], c)
	}
	inClass := map[*fn]bool{}
	for _, c := range f.classes {
		if c.name != "" {
			p.classes[c.name] = append(p.classes[c.name], c)
		}
		for _, b := range c.bases {
			if i := strings.IndexByte(b, '<'); i > 0 {
				b = b[:i]
			}
			p.subs[lastName(b)] = append(p.subs[lastName(b)], c)
		}
		for _, m := range c.funcs {
			inClass[m] = true
			p.methods[m.name] = append(p.methods[m.name], m)
		}
	}
	for _, x := range f.funcs {
		if !inClass[x] && x.name != "" {
			p.funcs[x.name] = append(p.funcs[x.name], x)
		}
	}
	p.requires(f)
}

// requires notes modules loaded with require().
func (p *project) requires(f *file) {
	if f.lang != js {
		return
	}
	walkStmts(f.top, true, func(e *expr) bool {
		if e.op == xCall && e.x != nil && e.x.op == xIdent && e.x.name == "require" && len(e.args) == 1 {
			if s, ok := e.args[0].str(); ok {
				p.used[strings.TrimPrefix(s, "node:")] = true
			}
		}
		return true
	})
}

// uses reports whether a library is imported anywhere.
func (p *project) uses(names ...string) bool {
	for _, n := range names {
		if p.used[n] {
			return true
		}
	}
	return false
}

func common(a, b string) int {
	n := 0
	for i := 0; i < len(a) && i < len(b) && a[i] == b[i]; i++ {
		if a[i] == '/' {
			n++
		}
	}
	return n
}

// class finds a class by name, preferring one near the file that asks.
func (p *project) class(name string, from *file) *class {
	name = typeBase(name)
	if name == "" {
		return nil
	}
	cs := p.classes[name]
	if len(cs) == 0 {
		return nil
	}
	if from == nil {
		return cs[0]
	}
	var best *class
	score := -1
	for _, c := range cs {
		n := common(c.file.path, from.path)
		if c.file == from {
			n += 100
		}
		if m, ok := from.imports[name]; ok && strings.HasSuffix(strings.TrimSuffix(c.file.path, path.Ext(c.file.path)), strings.ReplaceAll(strings.TrimLeft(m.mod, "./@~"), ".", "/")) {
			n += 50
		}
		if (c.file.lang == from.lang) && n > score {
			best, score = c, n
		}
	}
	return best
}

// typeBase takes the class out of List<Order>, *Order, app.Order and Order?.
func typeBase(t string) string {
	t = strings.TrimLeft(t, "*&?")
	if i := strings.IndexByte(t, '<'); i > 0 {
		inner := t[i+1:]
		switch lastName(t[:i]) {
		case "List", "Optional", "Collection", "Set", "Iterable", "Page", "Task", "ActionResult", "ResponseEntity", "Mono", "Flux", "IEnumerable", "ICollection", "Array", "Promise", "DbSet", "Sequence", "Query", "Mapped", "Provider", "Lazy", "ValueTask", "Stream", "Partial", "Omit", "Pick", "Readonly":
			return typeBase(strings.TrimRight(inner, ">"))
		}
		t = t[:i]
	}
	if i := strings.IndexByte(t, '|'); i > 0 {
		t = t[:i]
	}
	return lastName(strings.TrimRight(t, "[]?"))
}

// lineage is the class with its bases, nearest first.
func (p *project) lineage(c *class) []*class {
	var out []*class
	seen := map[*class]bool{}
	var add func(*class)
	add = func(x *class) {
		if x == nil || seen[x] || len(out) > 12 {
			return
		}
		seen[x] = true
		out = append(out, x)
		for _, b := range x.bases {
			if i := strings.IndexByte(b, '<'); i > 0 {
				b = b[:i]
			}
			add(p.class(b, x.file))
		}
	}
	add(c)
	return out
}

// method finds a method in the class or its bases.
func (p *project) method(c *class, name string) *fn {
	for _, x := range p.lineage(c) {
		for _, f := range x.funcs {
			if f.name == name && f.body != nil {
				return f
			}
		}
	}
	if name == "constructor" { // constructor(private db = new Db()) {}
		for _, x := range p.lineage(c) {
			for _, f := range x.funcs {
				if f.name == name && len(f.params) > 0 {
					return f
				}
			}
		}
	}
	return nil
}

// implementer finds the class behind an interface.
func (p *project) implementer(c *class) *class {
	if c == nil {
		return nil
	}
	if c.file != nil && c.file.lang == golang {
		return p.goImplementer(c)
	}
	subs := p.subs[c.name]
	if len(subs) == 1 {
		return subs[0]
	}
	for _, s := range subs {
		if strings.HasSuffix(s.name, "Impl") || "I"+s.name == c.name {
			return s
		}
	}
	return nil
}

// goImplementer finds the type that has all methods of a Go interface. Types
// that stand in for the real one in tests do not count. With several real
// ones, only a type that keeps data in a database is taken.
func (p *project) goImplementer(c *class) *class {
	if !c.iface {
		return nil
	}
	if im, ok := p.behind[c]; ok {
		return im
	}
	if p.having == nil {
		p.behind, p.having = map[*class]*class{}, map[string][]*class{}
		for _, f := range p.files {
			if f.lang != golang || isTestPath(f.path) {
				continue
			}
			for _, x := range f.classes {
				for _, m := range x.funcs {
					if m.body != nil {
						p.having[m.name] = append(p.having[m.name], x)
					}
				}
			}
		}
	}
	p.behind[c] = nil
	var wants []string
	for _, x := range p.lineage(c) {
		wants = append(wants, x.wants...)
	}
	if len(wants) == 0 {
		return nil
	}
	var real, kept []*class
	for _, x := range p.having[wants[0]] {
		if x.iface || slices.Contains(real, x) || hasAny(plain(x.name), "mock", "fake", "stub", "noop", "dummy", "spy", "memory", "inmem") || hasAny("/"+strings.ToLower(x.file.path), "/mock", "/fake", "/stub") {
			continue
		}
		if slices.ContainsFunc(wants, func(m string) bool { return p.method(x, m) == nil }) {
			continue
		}
		real = append(real, x)
		if hasAny(plain(x.name)+"/"+plain(x.file.path), "postgres", "pg", "sql", "gorm", "mongo", "database", "repo", "store", "impl") {
			kept = append(kept, x)
		}
	}
	if len(real) != 1 {
		real = kept
	}
	if len(real) > 0 {
		p.behind[c] = real[0]
	}
	return p.behind[c]
}

func (p *project) bases(c *class) []string {
	var out []string
	for _, x := range p.lineage(c) {
		for _, b := range x.bases {
			out = append(out, b)
		}
	}
	return out
}

func (p *project) isA(c *class, names ...string) bool {
	for _, b := range p.bases(c) {
		b = lastName(b)
		if i := strings.IndexByte(b, '<'); i > 0 {
			b = b[:i]
		}
		for _, n := range names {
			if b == n {
				return true
			}
		}
	}
	return false
}

func hasDeco(ds []*deco, names ...string) *deco {
	for _, d := range ds {
		for _, n := range names {
			if d.name == n || lastName(d.name) == n || strings.TrimSuffix(lastName(d.name), "Attribute") == n {
				return d
			}
		}
	}
	return nil
}

// typeValue is an instance of a declared type.
func (p *project) typeValue(typ string, from *file) *val {
	base := typeBase(typ)
	if i := strings.IndexByte(typ, '<'); i > 0 && p.class(base, from) == nil {
		switch strings.TrimPrefix(base, "I") { // Repository<Order>, Model<OrderDocument>
		case "Repository", "Model", "PaginateModel", "SoftDeleteModel", "EntityRepository", "MongoRepository", "TreeRepository", "ReturnModelType", "GenericRepository", "AsyncRepository", "BaseRepository", "MongoCollection", "Table", "ReadRepository", "RepositoryBase":
			arg := typeBase(strings.TrimRight(typ[i+1:], ">"))
			if j := strings.IndexAny(arg, ",&"); j > 0 {
				arg = arg[:j]
			}
			arg = strings.TrimSpace(arg)
			if m := p.modelName(p.class(arg, from)); m != "" {
				return &val{lib: "model", model: m, typ: typ}
			}
			if r := resource(strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(arg, "Document"), "Entity"), "Model")); r != "" && len(arg) > 1 {
				return &val{lib: "model", model: r, typ: typ}
			}
		}
	}
	if h := libraryType(base); h != nil {
		h.typ = typ
		return h
	}
	c := p.class(base, from)
	if c == nil {
		if r := repositoryType(base); r != "" {
			return &val{lib: "model", model: r, typ: typ}
		}
		return nil
	}
	return p.instance(c)
}

// instance makes one shared object of a class whose fields are filled by
// the framework or by its declarations.
func (p *project) instance(c *class) *val {
	if v, ok := p.insts[c]; ok {
		return v
	}
	v := &val{typ: c.name, obj: &object{cls: c, fields: map[string]*val{}}}
	p.insts[c] = v
	if r := p.repositoryOf(c); r != "" {
		v.lib, v.model = "model", r
	}
	return v
}

// module runs the top level of a file once.
func (p *project) module(f *file) *module {
	if m, ok := p.mods[f]; ok {
		return m
	}
	m := &module{f: f, scope: &scope{}, exports: &object{fields: map[string]*val{}}}
	m.scope.mod = m
	p.mods[f] = m
	for _, x := range f.funcs {
		if x.outer == nil && x.cls == nil && !x.lambda {
			m.scope.define(x.name, &val{fn: &closure{fn: x, env: m.scope}, line: x.line})
		}
	}
	for _, c := range f.classes {
		if c.name != "" {
			m.scope.define(c.name, &val{cls: c, line: c.line})
		}
	}
	if f.lang == php || f.lang == java || f.lang == kt || f.lang == rb {
		return m // run by the route finders
	}
	m.state = 1
	e := p.newEv(f, 40_000)
	e.quiet = true
	m.scope.self = &val{obj: m.exports}
	e.exec(f.top, m.scope)
	p.steps += e.steps
	m.state = 2
	return m
}

func (p *project) newEv(f *file, limit int) *ev {
	if p.steps > projectSteps {
		limit = min(limit, lateSteps)
	}
	return &ev{p: p, file: f, limit: limit, attrs: map[string]*val{}, sess: map[string]*val{}}
}

// export returns what a module gives under a name.
func (p *project) export(f *file, name string) *val {
	return p.exportOf(f, name, 0)
}

func (p *project) exportOf(f *file, name string, depth int) *val {
	if f == nil || depth > 6 {
		return nil
	}
	m := p.module(f)
	if f.lang == js {
		if name == "" || name == "*" {
			if m.def != nil {
				return m.def
			}
			o := &object{fields: map[string]*val{}}
			for k := range f.exports {
				o.fields[k] = p.exportOf(f, k, depth+1)
				o.order = append(o.order, k)
			}
			sort.Strings(o.order)
			for _, k := range m.exports.order {
				o.set(k, m.exports.fields[k])
			}
			for k, im := range f.imports {
				if strings.HasPrefix(k, "$all:") {
					if g := p.resolve(f, im.mod); g != nil && g != f {
						if w := p.exportOf(g, "", depth+1); w != nil && w.obj != nil {
							for _, n := range w.obj.order {
								if _, ok := o.fields[n]; !ok {
									o.set(n, w.obj.fields[n])
								}
							}
						}
					}
				}
			}
			return &val{obj: o}
		}
		if x, ok := f.exports[name]; ok {
			if x.op == xIdent {
				if v, ok := m.scope.lookup(x.name); ok {
					return v
				}
				if im, ok := f.imports[x.name]; ok {
					if g := p.resolve(f, im.mod); g != nil && g != f {
						return p.exportOf(g, im.name, depth+1)
					}
					return libImport(im)
				}
				return nil
			}
			if v, ok := m.scope.lookup("$export:" + name); ok {
				return v
			}
			e := p.newEv(f, 20_000)
			e.quiet = true
			v := e.eval(x, m.scope)
			m.scope.define("$export:"+name, v)
			return v
		}
		if v := m.exports.get(name); v != nil {
			return v
		}
		if m.def != nil {
			if name == "default" {
				return m.def
			}
			if m.def.obj != nil {
				if v := m.def.obj.get(name); v != nil {
					return v
				}
			}
			if m.def.cls != nil && m.def.cls.name == name {
				return m.def
			}
		}
		for k, im := range f.imports {
			if strings.HasPrefix(k, "$all:") {
				if g := p.resolve(f, im.mod); g != nil && g != f {
					if v := p.exportOf(g, name, depth+1); v != nil {
						return v
					}
				}
			}
		}
		return nil
	}
	if v, ok := m.scope.lookup(name); ok {
		return v
	}
	if f.lang == py {
		if im, ok := f.imports[name]; ok {
			return p.imported(f, im, depth+1)
		}
		for k, im := range f.imports {
			if strings.HasPrefix(k, "$all:") {
				if g := p.resolve(f, im.mod); g != nil && g != f {
					if v := p.exportOf(g, name, depth+1); v != nil {
						return v
					}
				}
			}
		}
	}
	return nil
}

// imported gives the value behind an import.
func (p *project) imported(f *file, im imp, depth int) *val {
	if depth > 6 {
		return nil
	}
	if f.lang == py {
		if im.name != "" {
			// from package import module
			sep := "."
			if strings.HasSuffix(im.mod, ".") {
				sep = ""
			}
			if g := p.resolve(f, im.mod+sep+im.name); g != nil && g != f {
				return &val{lib: "file:" + g.path}
			}
		}
		if g := p.resolve(f, im.mod); g != nil && g != f {
			if im.name == "" {
				return &val{lib: "file:" + g.path}
			}
			if v := p.exportOf(g, im.name, depth+1); v != nil {
				return v
			}
		}
		return libImport(im)
	}
	if g := p.resolve(f, im.mod); g != nil && g != f {
		if v := p.exportOf(g, im.name, depth+1); v != nil {
			return v
		}
		return nil
	}
	return libImport(im)
}

func libImport(im imp) *val {
	mod := strings.TrimPrefix(im.mod, "node:")
	if im.name == "" || im.name == "default" {
		return &val{lib: "mod:" + mod}
	}
	if modelImport(mod, im.name) {
		return &val{lib: "model", model: resource(im.name)}
	}
	return &val{lib: "mod:" + mod + "#" + im.name}
}

// modelImport: import { Order } from "./models", from shop.models import
// Order, where the file itself is not part of what was given.
func modelImport(mod, name string) bool {
	if name == "" || name[0] < 'A' || name[0] > 'Z' || strings.ToUpper(name) == name || hasAny(name, "Schema", "Model", "Type", "Base", "Error", "Status", "Enum") {
		return false
	}
	parts := strings.FieldsFunc(mod, func(r rune) bool { return r == '/' || r == '.' })
	if len(parts) == 0 {
		return false
	}
	if strings.Contains(mod, "/") {
		if mod[0] != '.' && mod[0] != '@' && mod[0] != '~' || mod[0] == '@' && !strings.HasPrefix(mod, "@/") {
			return false // a package
		}
	} else {
		switch root, _, _ := strings.Cut(parts[0], "_"); root {
		case "django", "sqlalchemy", "transformers", "keras", "torch", "torchvision", "tensorflow", "langchain", "openai", "anthropic", "google", "pydantic",
			"rest", "wagtail", "mongoengine", "peewee", "tortoise", "marshmallow", "flask", "fastapi", "starlette", "odoo", "gensim", "sklearn", "ollama", "cohere":
			return false
		}
	}
	switch strings.ToLower(parts[len(parts)-1]) {
	case "models", "model", "entities", "entity", "orm":
		return true
	}
	return false
}

// resolve finds the file an import names.
func (p *project) resolve(f *file, mod string) *file {
	switch f.lang {
	case js:
		return p.resolveJS(f, mod)
	case py:
		return p.resolvePy(f, mod)
	}
	return nil
}

var jsExts = []string{"", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", "/index.ts", "/index.js", "/index.tsx", "/index.mjs"}

func (p *project) tryJS(base string) *file {
	for _, e := range jsExts {
		if g, ok := p.byPath[base+e]; ok && g.lang == js {
			return g
		}
	}
	if t := strings.TrimSuffix(base, ".js"); t != base { // "./x.js" that is x.ts
		for _, e := range []string{".ts", ".tsx", ".mts"} {
			if g, ok := p.byPath[t+e]; ok {
				return g
			}
		}
	}
	return nil
}

func (p *project) resolveJS(f *file, mod string) *file {
	if strings.HasPrefix(mod, ".") {
		return p.tryJS(path.Join(f.dir, mod))
	}
	m := mod
	for _, pre := range []string{"@/", "~/", "src/", "@src/", "#/", "$lib/", "@app/", "/"} {
		if strings.HasPrefix(m, pre) {
			m = m[len(pre):]
			break
		}
	}
	if m == mod && (!strings.Contains(m, "/") && len(p.stems[m]) == 0 || strings.HasPrefix(m, "@") && !strings.Contains(m, "/")) {
		return nil
	}
	if !strings.HasPrefix(mod, "@/") && !strings.HasPrefix(mod, "~/") && !strings.HasPrefix(mod, "src/") && !strings.HasPrefix(mod, "#/") && !strings.HasPrefix(mod, "$lib/") && !strings.HasPrefix(mod, "@src/") && !strings.HasPrefix(mod, "@app/") {
		// A bare name is a library, unless the project has aliases for it.
		if i := strings.IndexByte(mod, '/'); i > 0 && !strings.HasPrefix(mod, "@") {
			if len(p.dirsNamed(mod[:i])) == 0 {
				return nil
			}
		} else if strings.HasPrefix(mod, "@") {
			m = strings.TrimPrefix(mod, "@")
			if i := strings.IndexByte(m, '/'); i > 0 && len(p.dirsNamed(m[:i])) == 0 {
				m = m[i+1:]
				if !strings.Contains(m, "/") {
					return nil
				}
			}
		} else {
			return nil
		}
	}
	// Climb from the importing file to the root.
	for d := f.dir; ; d = path.Dir(d) {
		for _, sub := range []string{"", "src", "app", "server"} {
			if g := p.tryJS(path.Join(d, sub, m)); g != nil {
				return g
			}
		}
		if d == "." || d == "/" || d == "" || d == path.Dir(d) {
			break
		}
	}
	return nil
}

func (p *project) dirsNamed(name string) []string {
	var out []string
	for d := range p.dirs {
		if path.Base(d) == name || strings.HasPrefix(d, name+"/") || strings.Contains(d, "/"+name+"/") {
			out = append(out, d)
		}
	}
	return out
}

func (p *project) resolvePy(f *file, mod string) *file {
	base := ""
	if strings.HasPrefix(mod, ".") {
		d := f.dir
		m := mod[1:]
		for strings.HasPrefix(m, ".") {
			d, m = path.Dir(d), m[1:]
		}
		base = path.Join(d, strings.ReplaceAll(m, ".", "/"))
		for _, e := range []string{".py", "/__init__.py"} {
			if g, ok := p.byPath[base+e]; ok {
				return g
			}
		}
		return nil
	}
	m := strings.ReplaceAll(mod, ".", "/")
	for d := f.dir; ; d = path.Dir(d) {
		for _, e := range []string{".py", "/__init__.py"} {
			if g, ok := p.byPath[path.Join(d, m)+e]; ok {
				return g
			}
		}
		if d == "." || d == "/" || d == "" || d == path.Dir(d) {
			break
		}
	}
	// A source root the importing file is not under.
	last := path.Base(m)
	for _, g := range p.stems[last] {
		if g.lang == py && strings.Contains(m, "/") {
			s := strings.TrimSuffix(strings.TrimSuffix(g.path, ".py"), "/__init__")
			if strings.HasSuffix(s, "/"+m) {
				return g
			}
		}
	}
	return nil
}

var goStd = set("net encoding crypto os io database html text time path math sync log go container compress archive hash image index mime runtime testing unicode regexp errors fmt strings strconv sort bytes bufio context embed expvar flag maps slices cmp reflect syscall iter")

// packageFiles are the Go files behind an import path.
func (p *project) packageFiles(mod string) []*file {
	first := mod
	if i := strings.IndexByte(mod, '/'); i > 0 {
		first = mod[:i]
	}
	if goStd[first] {
		return nil
	}
	for m := mod; m != ""; {
		best := ""
		for d, fs := range p.dirs {
			if fs[0].lang == golang && (d == m || strings.HasSuffix(d, "/"+m)) && (best == "" || len(d) < len(best) || len(d) == len(best) && d < best) {
				best = d
			}
		}
		if best != "" {
			return p.dirs[best]
		}
		i := strings.IndexByte(m, '/')
		if i < 0 {
			break
		}
		m = m[i+1:]
	}
	return nil
}

// goMember is a function, type or variable of another package of the project:
// handlers.GetOrder, database.DB.
func (p *project) goMember(mod, name string) *val {
	fs := p.packageFiles(mod)
	if f := topFunc(fs, name); f != nil && f.body != nil {
		return &val{fn: &closure{fn: f, env: p.module(f.file).scope}, line: f.line}
	}
	for _, g := range fs {
		if g.lang != golang {
			continue
		}
		if v, ok := p.module(g).scope.lookup(name); ok {
			if blank(v) && dbName(name) {
				return &val{lib: "db"}
			}
			return v
		}
	}
	return nil
}

// filledField returns the function a field of a Go struct holds, when the
// whole project sets that field in one place.
func (p *project) filledField(c *class, name string) *val {
	if p.filled == nil {
		p.filled = map[*class]map[string][]filling{}
		for _, f := range p.files {
			if f.lang != golang || isTestPath(f.path) {
				continue
			}
			for _, fnn := range f.funcs {
				walkStmts(fnn.body, true, func(x *expr) bool {
					if x.op != xNew || len(x.args) != 1 || x.args[0] == nil || x.args[0].op != xObj {
						return true
					}
					t := p.class(typeBase(x.name), f)
					if t == nil {
						return true
					}
					for _, a := range x.args[0].args {
						if a == nil || a.op != xPair || a.name == "" || len(a.args) == 0 {
							continue
						}
						if p.filled[t] == nil {
							p.filled[t] = map[string][]filling{}
						}
						p.filled[t][a.name] = append(p.filled[t][a.name], filling{fnn, a.args[0]})
					}
					return true
				})
			}
		}
	}
	in := p.filled[c][name]
	if len(in) != 1 || in[0].x == nil {
		return nil
	}
	f := in[0].fn
	e := p.newEv(f.file, 2_000)
	e.quiet = true
	s := newScope(p.module(f.file).scope)
	s.fn = f
	if f.cls != nil {
		s.self = p.instance(f.cls)
	}
	e.stack = append(e.stack, f)
	e.frame = &frame{fn: f}
	e.bind(f, s, nil, nil)
	if v := e.eval(in[0].x, s); v != nil && v.fn != nil {
		return v
	}
	return nil
}

func topFunc(fs []*file, name string) *fn {
	for _, f := range fs {
		for _, x := range f.funcs {
			if x.name == name && x.cls == nil && x.outer == nil {
				return x
			}
		}
	}
	return nil
}
