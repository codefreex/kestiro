// Copyright 2026 Codefreex. Licensed under the Apache License, Version 2.0.

package flow

import (
	"context"
	"path"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// Input is one file to read. Properties files (".properties") give the
// values of settings the code looks up by name.
type Input struct {
	Path string // slash-separated, relative to the project
	Text string
}

// Options tune one run.
type Options struct {
	// Library also treats the arguments of public methods as untrusted, for
	// code whose callers are other people's programs.
	Library bool
}

// Finding is one place where a dangerous call is reached.
type Finding struct {
	Sink Sink
	File string
	Line int
	// Source is where the untrusted data entered. It is empty for weak
	// algorithms and settings, where Detail names what was found.
	Source     string
	SourceFile string
	SourceLine int
	// Param: the source is an argument of a public method (Library), so it
	// is only a flaw when a caller passes untrusted data.
	Param  bool
	Detail string
	// Lang is the language of File, by the scan package's names.
	Lang string
	// Steps are the calls from the entry point to the sink ("file:line").
	Steps []string
}

// Result is what one run found and how much of the project it covered.
type Result struct {
	Findings []Finding
	// Parsed holds the files that were read in a language whose answer can
	// replace simpler checks; callers use it to decide where a simpler check
	// is still needed.
	Parsed map[string]bool
	// Funcs are the functions of those files, innermost last for a line.
	Funcs map[string][]Func
	// Cut counts functions whose budget ran out.
	Cut int
	// Unread are the code files that were too large or could not be parsed.
	Unread []string
}

// Func says how far one function was followed.
type Func struct {
	Name       string
	Start, End int
	// Followed: the whole function was run as an entry point.
	Followed bool
	// Checked are the kinds of dangerous calls seen in it, safe or not.
	Checked Sink
}

type engine struct {
	ctx     context.Context
	opts    Options
	fields  map[*class]map[string]val
	files   []*file
	classes map[string][]*class
	subs    map[string][]*class
	mods    map[string][]*file // module name -> its files
	gfuncs  map[string][]*fn   // global top-level functions, by language and name
	globals map[*file]map[string]val
	busy    map[*file]bool
	props   map[string]map[string]string
	sources []source
	srcIdx  map[source]int
	found   map[string]*Finding
	steps   int
	nextObj int
	stack   []*fn
	hints   map[*fn]int8
	queue   []*closure
	queued  map[*fn]bool
	cut     int
	entered map[*fn]bool
	checked map[*fn]Sink
	// thrown holds, for each try being run, the taint of what was thrown
	// inside it, callees included.
	thrown [][]taint
	common map[[2]string]string
	// shallow: the entry point used up its budget; calls are no longer
	// followed into project code.
	shallow bool
	defs    map[*file]*defIndex
}

const maxFileBytes = 1 << 20

// Analyze reads the files and returns every dangerous use it can reach.
func Analyze(ctx context.Context, in []Input, opts Options) *Result {
	e := &engine{ctx: ctx, opts: opts, fields: map[*class]map[string]val{}, classes: map[string][]*class{}, subs: map[string][]*class{}, mods: map[string][]*file{}, gfuncs: map[string][]*fn{}, globals: map[*file]map[string]val{},
		busy: map[*file]bool{}, props: map[string]map[string]string{}, srcIdx: map[source]int{}, found: map[string]*Finding{}, hints: map[*fn]int8{}, queued: map[*fn]bool{},
		entered: map[*fn]bool{}, checked: map[*fn]Sink{}, common: map[[2]string]string{}, defs: map[*file]*defIndex{}}
	res := &Result{Parsed: map[string]bool{}}
	parsed := parseAll(ctx, in)
	for n, i := range in {
		if ctx.Err() != nil {
			return res
		}
		f := parsed[n]
		if f == nil {
			if path.Ext(i.Path) == ".properties" && len(i.Text) <= maxFileBytes {
				e.props[baseName(i.Path)] = readProps(i.Text)
			} else if LangOf(i.Path) != "" {
				res.Unread = append(res.Unread, i.Path)
			}
			continue
		}
		e.addModule(f)
		e.files = append(e.files, f)
		res.Parsed[i.Path] = f.lang().replaces
		for _, c := range f.Classes {
			e.addClass(c)
		}
	}
	for _, f := range e.files {
		if ctx.Err() != nil {
			break
		}
		if l := f.lang(); !l.static {
			if l.top {
				e.topEntry(f)
			} else {
				e.moduleVars(f)
			}
			for _, s := range f.Top {
				if s.K == sDef {
					e.entry(s.Fn, nil, nil)
				}
			}
		}
		for _, c := range f.Classes {
			e.classEntries(c)
		}
		for len(e.queue) > 0 {
			q := e.queue[0]
			e.queue = e.queue[1:]
			e.entry(q.f, q.env, q)
		}
	}
	keys := make([]string, 0, len(e.found))
	for k := range e.found {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		res.Findings = append(res.Findings, *e.found[k])
	}
	sort.SliceStable(res.Findings, func(i, j int) bool {
		a, b := res.Findings[i], res.Findings[j]
		if a.File != b.File {
			return a.File < b.File
		}
		return a.Line < b.Line
	})
	res.Cut = e.cut
	res.Funcs = e.funcs()
	return res
}

// funcs lists every function with how far it was followed.
func (e *engine) funcs() map[string][]Func {
	out := map[string][]Func{}
	add := func(f *fn) {
		if f.File != nil && f.End >= f.Line {
			out[f.File.Path] = append(out[f.File.Path], Func{Name: f.Name, Start: f.Line, End: f.End, Followed: e.entered[f], Checked: e.checked[f]})
		}
	}
	var members func(c *class)
	members = func(c *class) {
		for _, f := range c.Fns {
			add(f)
		}
		for _, i := range c.Inner {
			members(i)
		}
	}
	for _, f := range e.files {
		for _, c := range f.Classes {
			if c.Outer == nil {
				members(c)
			}
		}
		walkStmts(f.Top, func(*expr) {}, func(s *stmt) {
			if s.K == sDef {
				add(s.Fn)
				walkStmts(s.Fn.Body, func(*expr) {}, func(in *stmt) {
					if in.K == sDef {
						add(in.Fn)
					}
				})
			}
		})
	}
	return out
}

// parseAll parses the code files on every core; other files stay nil.
func parseAll(ctx context.Context, in []Input) []*file {
	out := make([]*file, len(in))
	var next atomic.Int64
	var wg sync.WaitGroup
	for range min(runtime.GOMAXPROCS(0), 16) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				n := int(next.Add(1)) - 1
				if n >= len(in) || ctx.Err() != nil {
					return
				}
				if len(in[n].Text) > maxFileBytes {
					continue
				}
				if l := byExt[strings.ToLower(path.Ext(in[n].Path))]; l != nil && l.parse != nil {
					out[n] = parseSafe(l, in[n].Path, in[n].Text)
				}
			}
		}()
	}
	wg.Wait()
	return out
}

func (e *engine) addClass(c *class) {
	e.classes[c.Name] = append(e.classes[c.Name], c)
	for _, s := range append([]string{c.Super}, c.Ifaces...) {
		if s != "" {
			e.subs[s] = append(e.subs[s], c)
		}
	}
	for _, i := range c.Inner {
		e.addClass(i)
	}
}

// parseSafe parses one file. A parser bug must not stop the scan: the file
// is then left to the line patterns.
func parseSafe(l *language, p, src string) (f *file) {
	defer func() {
		if r := recover(); r != nil {
			f = nil
		}
	}()
	return l.parse(p, src)
}

func (e *engine) addModule(f *file) {
	l := f.lang()
	if l.global {
		for _, s := range f.Top {
			if s.K == sDef {
				k := f.Lang + "\x00" + s.Fn.Name
				e.gfuncs[k] = append(e.gfuncs[k], s.Fn)
			}
		}
	}
	if l.modules == nil {
		return
	}
	for i, n := range l.modules(f) {
		switch {
		case l.pkg:
			e.mods[n] = append(e.mods[n], f)
		case i == 0 || len(e.mods[n]) == 0:
			// The full name wins; a shorter one goes to the first file.
			e.mods[n] = []*file{f}
		}
	}
}

// topEntry runs a module's top-level code as an entry point: route handlers
// registered there are followed with request data.
func (e *engine) topEntry(f *file) {
	if _, ok := e.globals[f]; ok {
		return
	}
	e.stack = e.stack[:0]
	e.moduleVars(f)
}

// findModule resolves an import name to project files: the name itself, or
// the longest tail of it that a module has ("github.com/acme/shop/db" is
// the folder "db" of this project).
func (e *engine) findModule(name, sep string) []*file {
	for n := name; n != ""; {
		if fs := e.mods[n]; len(fs) > 0 {
			return fs
		}
		i := strings.Index(n, sep)
		if i < 0 {
			break
		}
		n = n[i+len(sep):]
	}
	return nil
}

func (e *engine) classNamed(name string, from *file) *class {
	cs := e.classes[name]
	if len(cs) == 0 {
		return nil
	}
	for _, c := range cs {
		if c.File == from {
			return c
		}
	}
	if from == nil || len(cs) == 1 {
		if from != nil && cs[0].File.Lang != from.Lang {
			return nil
		}
		return cs[0]
	}
	want := strings.ReplaceAll(from.Imports[name], ".", "/")
	for _, c := range cs {
		p := strings.TrimSuffix(c.File.Path, path.Ext(c.File.Path))
		if want != "" && strings.HasSuffix(p, want) || path.Dir(c.File.Path) == path.Dir(from.Path) {
			return c
		}
	}
	return cs[0]
}

func readProps(s string) map[string]string {
	out := map[string]string{}
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || l[0] == '#' || l[0] == '!' {
			continue
		}
		if i := strings.IndexAny(l, "=:"); i > 0 {
			out[strings.TrimSpace(l[:i])] = strings.TrimSpace(l[i+1:])
		}
	}
	return out
}

// moduleVars runs a Python module's top level once and keeps its names.
func (e *engine) moduleVars(f *file) map[string]val {
	if g, ok := e.globals[f]; ok {
		return g
	}
	if e.busy[f] {
		return nil
	}
	e.busy[f] = true
	st := &state{v: map[string]val{}, h: map[int]*obj{}, cost: &e.steps}
	fr := &frame{f: &fn{Name: "<module>", File: f}, file: f}
	keep, sh := e.steps, e.shallow
	e.steps, e.shallow = 0, false
	e.guarded(func() { e.block(fr, st, f.Top) })
	e.steps, e.shallow = keep, sh
	g := map[string]val{}
	for k, v := range st.v {
		if v.fn != nil {
			continue // functions are found by name
		}
		// Objects of the module belong to its heap; keep what they carry.
		v.t = st.all(v)
		v.o = 0
		g[k] = v
	}
	e.globals[f] = g
	return g
}

func (e *engine) guarded(f func()) {
	defer func() {
		if r := recover(); r != nil {
			if _, is := r.(tooLong); !is {
				panic(r)
			}
			e.cut++
		}
	}()
	f()
}

// libraryArgs gives the arguments of a public method when callers are not
// trusted.
func (e *engine) libraryArg(fr *frame, p param) []taint {
	f := fr.f
	if !e.opts.Library || f.File.Lang != "java" || !f.Public || f.Cls == nil || !f.Cls.Public {
		return nil
	}
	switch strings.TrimSuffix(p.T, "[]") {
	case "String", "CharSequence", "URI", "URL", "List", "Collection", "Map", "Set":
		s := source{File: f.File.Path, Line: f.Line, Name: "the argument \"" + p.Name + "\" of " + f.Name + "()", Param: true}
		return []taint{{src: e.source(s), clean: whole}}
	}
	return nil
}

// ownFields runs the constructors and setters of a class with untrusted
// arguments and returns the fields that keep them.
func (e *engine) ownFields(c *class) map[string]val {
	if g, ok := e.fields[c]; ok {
		return g
	}
	e.fields[c] = nil
	if !e.opts.Library || !c.Public || c.File.Lang != "java" {
		return nil
	}
	out := map[string]val{}
	for _, f := range c.Fns {
		if !f.Public || len(f.Params) == 0 || !(f.Ctor || strings.HasPrefix(f.Name, "set") && len(f.Params) == 1) {
			continue
		}
		fr := &frame{f: f, file: f.File, cls: c}
		st := &state{v: map[string]val{}, h: map[int]*obj{}, cost: &e.steps}
		any := false
		for _, p := range f.Params {
			v := val{typ: p.T, t: e.libraryArg(fr, p)}
			any = any || len(v.t) > 0
			st.v[p.Name] = v
		}
		if !any {
			continue
		}
		fr.this = val{typ: c.Name, o: e.alloc(st, &obj{k: oInst, keys: map[string]val{}, cls: c})}
		id := fr.this.o
		e.steps, e.stack, e.shallow = 0, append(e.stack[:0], f), false
		var end *state
		e.guarded(func() { end = e.block(fr, st, f.Body) })
		if end = e.join(end, fr.out); end == nil || end.h[id] == nil {
			continue
		}
		for k, v := range end.h[id].keys {
			if ts := end.all(v); len(ts) > 0 && k[0] != 0 {
				w := val{t: unionT(out[k].t, ts), typ: v.typ}
				if fd := c.Fields[k]; fd != nil {
					w.typ = fd.T
				}
				out[k] = w
			}
		}
	}
	e.fields[c] = out
	return out
}

func (e *engine) classEntries(c *class) {
	for _, f := range c.Fns {
		e.entry(f, nil, nil)
	}
	for _, i := range c.Inner {
		e.classEntries(i)
	}
}

// nested queues a function defined inside another one: a route handler
// runs later, with the variables around it.
func (e *engine) nested(c *closure) {
	if !e.queued[c.f] && len(e.queue) < 10000 {
		e.queued[c.f] = true
		e.queue = append(e.queue, c)
	}
}

// entry follows one function as if something outside the project called it.
func (e *engine) entry(f *fn, env map[string]val, cl *closure) {
	if len(f.Body) == 0 || e.ctx.Err() != nil {
		return
	}
	var own map[string]val
	if f.Cls != nil && !f.Static && !f.Ctor {
		own = e.ownFields(f.Cls)
		if f.File.Lang == "java" && f.Public && len(f.Params) == 0 && e.strutsAction(f.Cls) {
			fields := e.actionFields(&frame{f: f, file: f.File}, f.Cls)
			for k, v := range own {
				fields[k] = v
			}
			own = fields
		}
	}
	if len(own) == 0 && !e.interesting(f) {
		return
	}
	fr := &frame{f: f, file: f.File, cls: f.Cls, env: env}
	if cl != nil {
		fr.cls, fr.this = cl.cls, cl.this
		fr.this.o = 0
	}
	st := &state{v: map[string]val{}, h: map[int]*obj{}, cost: &e.steps}
	if f.Cls != nil {
		fr.this = val{typ: f.Cls.Name}
		// JavaScript, PHP and Ruby methods write fields on the object
		// directly; give them one to write to.
		l := f.File.lang()
		if len(own) > 0 || !l.static && !l.self && !f.Static {
			keys := make(map[string]val, len(own))
			for k, v := range own {
				keys[k] = v
			}
			fr.this.o = e.alloc(st, &obj{k: oInst, keys: keys, cls: f.Cls})
		}
	}
	route := pyRoute(f)
	l := f.File.lang()
	py := f.File.Lang == "python"
	for i, p := range f.Params {
		v := val{typ: p.T}
		switch {
		case f.File.Lang == "java":
			for _, a := range p.Ann {
				if javaInputAnn[a] {
					v.t = e.origin(fr, f.Line, "the request parameter \""+p.Name+"\"")
				}
			}
			if len(v.t) == 0 && implicitInput(f, p) {
				v.t = e.origin(fr, f.Line, "the request parameter \""+p.Name+"\"")
			}
			if len(v.t) == 0 && networkMessage(f, i) {
				v.t = e.origin(fr, f.Line, "a message received over the network (\""+p.Name+"\")")
			}
			if len(v.t) == 0 && i == 0 && validatorCheck(f) {
				v.t = e.origin(fr, f.Line, "the value being validated (\""+p.Name+"\")")
			}
			if len(v.t) == 0 {
				v.t = e.libraryArg(fr, p)
			}
		case l.self && i == 0 && f.Cls != nil && !f.Static:
			v = fr.this
		case py && (p.Name == "request" || p.Name == "req" && route):
			v = val{mod: flaskRequest}
		case py && route && !strings.HasPrefix(p.Name, "_") && !numericType(p.T) && p.T != "Session" && !hasDepends(p.Ann):
			v.t = e.origin(fr, f.Line, "the request parameter \""+p.Name+"\"")
		case l.param != nil:
			if w, ok := l.param(e, fr, f, i); ok {
				v = w
			}
		}
		st.v[p.Name] = v
	}
	e.steps, e.stack, e.thrown, e.shallow = 0, append(e.stack[:0], f), e.thrown[:0], false
	cut := e.cut
	e.guarded(func() { e.block(fr, st, f.Body) })
	e.entered[f] = e.cut == cut && !e.shallow
}

// validatorCheck reports the check method of a bean validation constraint:
// its first argument is the value a client submitted.
func validatorCheck(f *fn) bool {
	if f.Name != "isValid" || len(f.Params) != 2 || f.Cls == nil || !strings.HasPrefix(f.Params[1].T, "ConstraintValidatorContext") {
		return false
	}
	for _, i := range f.Cls.Ifaces {
		if i == "ConstraintValidator" {
			return true
		}
	}
	return false
}

func hasDepends(ann []string) bool {
	for _, a := range ann {
		if a == "Depends" || a == "Security" {
			return true
		}
	}
	return false
}

func pyRoute(f *fn) bool {
	if f.File.Lang != "python" {
		return false
	}
	for _, a := range f.Ann {
		switch simple(a.Name) {
		case "route", "get", "post", "put", "delete", "patch", "api_route", "websocket", "api_view", "require_http_methods":
			return strings.Contains(a.Name, ".") || simple(a.Name) != "get"
		}
	}
	return false
}

// interesting reports whether following a function on its own can find
// something: it reads request data or uses a checked algorithm or setting.
func (e *engine) interesting(f *fn) bool {
	if f.File.Lang == "java" {
		if validatorCheck(f) || networkMessage(f, 1) || len(f.Params) > 0 && (springRoute(f) || jaxrsRoute(f)) {
			return true
		}
		if f.Public && !f.Static && f.Cls != nil && len(f.Params) == 0 && f.Ret == "String" && e.strutsAction(f.Cls) {
			return true
		}
		for _, p := range f.Params {
			if requestType(p.T) {
				return true
			}
			for _, a := range p.Ann {
				if javaInputAnn[a] {
					return true
				}
			}
			if len(e.libraryArg(&frame{f: f}, p)) > 0 {
				return true
			}
		}
	} else if f.File.Lang == "python" {
		if pyRoute(f) || len(f.Params) > 0 && f.Params[0].Name == "request" {
			return true
		}
	} else if l := f.File.lang(); l.entry != nil && l.entry(e, f) {
		return true
	}
	return e.reads(f, 0) || e.weakUse(f)
}

var weakCalls = map[string]bool{"getInstance": true, "random": true, "addCookie": true, "set_cookie": true, "md5": true, "sha1": true, "md5Hex": true, "sha1Hex": true, "shaHex": true, "new": true,
	"randint": true, "choice": true, "randrange": true, "getrandbits": true, "choices": true, "uniform": true, "sample": true, "randbytes": true, "normalvariate": true, "gauss": true}

func (e *engine) weakUse(f *fn) bool {
	hit := false
	walkStmts(f.Body, func(x *expr) {
		switch x.K {
		case eCall:
			hit = hit || weakCalls[x.S] && (x.S != "new" || f.File.Lang == "java" || f.File.Lang == "python")
		case eNew:
			hit = hit || x.T == "Random"
		}
	}, nil)
	return hit
}

// reads reports whether a function, or project code it calls by name, reads
// request data without being handed it.
func (e *engine) reads(f *fn, depth int) bool {
	if h, ok := e.hints[f]; ok {
		return h == 1
	}
	if depth > 3 {
		return false
	}
	e.hints[f] = 0 // stops recursion
	hit := false
	l := f.File.lang()
	java := f.File.Lang == "java"
	var callees []*fn
	walkStmts(f.Body, func(x *expr) {
		if l.reads != nil && !hit && l.reads(f.File, x) {
			hit = true
		}
		switch x.K {
		case eCall:
			if java && javaSourceName(x) {
				hit = true
			}
			if x.X == nil || x.X.K == eName {
				n := 0
				if l.static {
					cls := f.Cls
					if x.X != nil {
						cls = e.classNamed(x.X.S, f.File)
					}
					if m := e.method(cls, x.S, len(x.L)); m != nil && n < 8 {
						callees = append(callees, m)
					}
				} else if x.X == nil {
					if m, _ := e.pyResolve(&frame{file: f.File}, importName(f.File, x.S)); m != nil {
						callees = append(callees, m)
					}
				}
			}
		case eName:
			hit = hit || f.File.Lang == "python" && (x.S == "request" || isRequestMod(f.File.Imports[x.S]))
		}
	}, func(s *stmt) {
		if s.K == sDef {
			hit = true // nested handlers are found by running the outer function
		}
	})
	for _, c := range callees {
		if hit {
			break
		}
		hit = e.reads(c, depth+1)
	}
	if hit {
		e.hints[f] = 1
	}
	return hit
}

func importName(f *file, n string) string {
	if m := f.Imports[n]; m != "" {
		return m
	}
	return n
}

var javaOwnReads = map[string]bool{"getParameter": true, "getParameterValues": true, "getParameterMap": true, "getQueryString": true, "getCookies": true, "getNextEntry": true,
	"entries": true, "getNextTarEntry": true, "getNextZipEntry": true, "getNextJarEntry": true, "getFileHeaders": true,
	"getRequestParameterMap": true, "getRequestParameterValuesMap": true, "getRequestHeaderMap": true, "getRequestPathInfo": true, "getRequestCookieMap": true}

func javaSourceName(x *expr) bool {
	if javaOwnReads[x.S] || x.S == "getName" && x.X != nil && x.X.K == eName && strings.Contains(strings.ToLower(x.X.S), "entry") {
		return true
	}
	// An attachment's name, and the name an embedded document gives itself.
	if x.S == "getFileName" && x.X != nil && x.X.K == eName {
		n := strings.ToLower(x.X.S)
		return strings.Contains(n, "part") || strings.Contains(n, "attach")
	}
	return x.S == "get" && len(x.L) == 1 && strings.Contains(strings.ToUpper(dotted(x.L[0])), "RESOURCE_NAME")
}

// walkStmts visits every expression of a body.
func walkStmts(ss []*stmt, f func(*expr), g func(*stmt)) {
	var ex func(x *expr)
	ex = func(x *expr) {
		if x == nil {
			return
		}
		f(x)
		ex(x.X)
		ex(x.Y)
		ex(x.Z)
		for _, l := range x.L {
			ex(l)
		}
		if x.Fn != nil {
			walkStmts(x.Fn.Body, f, g)
		}
		if x.St != nil {
			walkStmts([]*stmt{x.St}, f, g)
		}
	}
	for _, s := range ss {
		if s == nil {
			continue
		}
		if g != nil {
			g(s)
		}
		ex(s.E)
		ex(s.X)
		walkStmts(s.Init, f, g)
		walkStmts(s.Body, f, g)
		walkStmts(s.Else, f, g)
		walkStmts(s.Post, f, g)
		for _, a := range s.Cases {
			for _, m := range a.Match {
				ex(m)
			}
			walkStmts(a.Body, f, g)
		}
	}
}

// ---------------------------------------------------------------- results

func (e *engine) origin(fr *frame, line int, name string) []taint {
	return []taint{{src: e.source(source{File: fr.file.Path, Line: line, Name: name})}}
}

func (e *engine) source(s source) int {
	i, ok := e.srcIdx[s]
	if !ok {
		i = len(e.sources)
		e.sources = append(e.sources, s)
		e.srcIdx[s] = i
	}
	return i
}

// report records that untrusted data reached a sink it is not safe for.
func (e *engine) report(c *callCtx, s Sink, ts []taint) {
	if len(e.stack) > 0 {
		if f := e.stack[0]; f.File == c.fr.file && c.x.Line >= f.Line && c.x.Line <= f.End {
			e.checked[f] |= s
		}
	}
	// Request data first: it needs no careless caller.
	for _, param := range []bool{false, true} {
		for _, t := range ts {
			src := e.sources[t.src]
			if src.Param != param || t.clean&s != 0 || t.clean&whole != 0 && s&needsJoin != 0 {
				continue
			}
			e.record(c, Finding{Sink: s, Source: src.Name, SourceFile: src.File, SourceLine: src.Line, Param: param})
			return
		}
	}
}

// flag records a weak algorithm or setting.
func (e *engine) flag(c *callCtx, s Sink, detail string) {
	e.record(c, Finding{Sink: s, Detail: detail})
}

func (e *engine) record(c *callCtx, f Finding) {
	f.File, f.Line, f.Lang = c.fr.file.Path, c.x.Line, c.fr.file.Lang
	k := f.File + "\x00" + strconv.Itoa(f.Line) + "\x00" + strconv.Itoa(int(f.Sink))
	if _, dup := e.found[k]; dup {
		return
	}
	for _, s := range e.stack {
		if s.File != nil && s.Name != "<lambda>" && s.Name != "<ref>" {
			f.Steps = append(f.Steps, s.File.Path+":"+strconv.Itoa(s.Line)+" "+s.Name)
		}
	}
	e.found[k] = &f
}

// onReturn: what a route handler returns is sent to the browser as HTML.
func (e *engine) onReturn(fr *frame, st *state, v val, s *stmt) {
	if fr.depth > 0 || s.E == nil {
		return
	}
	c := &callCtx{fr: fr, st: st, x: &expr{Line: s.Line}}
	if pyRoute(fr.f) && (e.imports(fr.file, "flask") || e.imports(fr.file, "bottle")) {
		if v.typ == "dict" || v.typ == "Json" {
			return
		}
		if o := st.h[v.o]; o != nil && o.k == oList && o.ordered && len(o.list) > 0 { // (body, status)
			v = o.list[0]
			if v.typ == "dict" || v.typ == "Json" {
				return
			}
		}
		e.report(c, XSS, st.all(v))
	}
	if fr.file.Lang == "java" && fr.f.Ret == "String" && fr.cls != nil && (hasAnn(fr.cls.Ann, "RestController") || hasAnn(fr.f.Ann, "ResponseBody")) {
		for _, a := range fr.f.Ann {
			for _, x := range a.Args {
				if strings.Contains(strings.ToLower(dotted(x)+x.S), "json") || strings.Contains(strings.ToLower(x.S), "plain") {
					return
				}
			}
		}
		e.report(c, XSS, st.all(v))
	}
	if fr.file.Lang == "java" && springRoute(fr.f) && redirectPrefix(s.E) {
		e.report(c, Redirect, st.all(v))
	}
	if l := fr.file.lang(); l.ret != nil {
		l.ret(e, fr, st, v, s)
	}
}

// redirectPrefix: a Spring handler returning "redirect:" followed directly
// by other text sends the browser wherever that text points. A fixed path
// after the prefix ("redirect:/home?x=") keeps it on the same site.
func redirectPrefix(x *expr) bool {
	for x != nil && x.K == eBin && x.S == "+" {
		x = x.X
	}
	return x != nil && x.K == eStr && x.S == "redirect:"
}
