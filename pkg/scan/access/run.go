// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package access

import (
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// guard is a check that is known without running it.
type guard struct {
	name  string
	facts facts
}

// asked is a call to a language model.
type asked struct {
	v  *val
	at place
}

// route is one way into the application, with everything a request to it
// passes through.
type route struct {
	kind    string // the framework
	method  string
	path    string
	slash   bool   // the address ends with a slash
	name    string // of the handler
	file    *file
	line    int32
	steps   []step
	h       step
	view    *class
	action  string
	anon    bool
	late    []step
	metas   []*deco // of the method and its class
	params  []string
	model   string
	shape   string
	setup   func(*ev) // extra facts before the steps
	input   *val
	ev      *ev
	start   facts    // known when the handler starts
	checks  []string // names of the checks that said something
	hollow  *step    // a check that never refuses anybody
	matched string   // the rule of the whole application that covers it
	csrfOff bool
	noCSRF  bool // cannot be called by a form of another site
	loose   bool // nothing is known about its address and checks
	open    bool // the settings of the application open its address to everybody
	id      int
	wrapper facts // what the function around the handler asks for, by its name
	inner   bool  // the handler is called by the function around it, and that has been reached
}

var pathParam = regexp.MustCompile(`\(\?P<(\w+)>|<(?:\w+(?:\([^)]*\))?:)?(\w+)>|\{\*{0,2}(\w+)[^}]*\}|:(\w+)|\[(?:\.\.\.)?(\w+)\]|\*(\w+)`)

func pathParams(p string) []string {
	var out []string
	for _, m := range pathParam.FindAllStringSubmatch(p, -1) {
		for _, g := range m[1:] {
			if g != "" {
				out = append(out, g)
				break
			}
		}
	}
	return out
}

// address writes the path the same way for every framework: the parameters
// in braces, /orders/{id}, and a slash at the end where it is needed.
func (r *route) address() string {
	if r.path == "" || r.path[0] != '/' {
		return r.path
	}
	p := pathParam.ReplaceAllStringFunc(r.path, func(m string) string {
		if n := pathParams(m); len(n) == 1 {
			return "{" + n[0] + "}"
		}
		return m
	})
	if r.slash && !strings.HasSuffix(p, "/") {
		p += "/"
	}
	return p
}

// readable writes an address given as a pattern the way people do:
// orders/(?P<id>\d+)/? becomes orders/<id>.
func readable(p string) string {
	for {
		i := strings.Index(p, "(?P<")
		if i < 0 {
			break
		}
		name, _, ok := strings.Cut(p[i+4:], ">")
		depth, end := 0, -1
		for j := i; j < len(p) && end < 0; j++ {
			switch p[j] {
			case '\\':
				j++
			case '(':
				depth++
			case ')':
				if depth--; depth == 0 {
					end = j + 1
				}
			}
		}
		if !ok || end < 0 {
			return p
		}
		p = p[:i] + "<" + name + ">" + p[end:]
	}
	if q, ok := strings.CutSuffix(p, "/?"); ok {
		p = q
	}
	return p
}

func joinPath(a, b string) string {
	b = strings.TrimPrefix(strings.TrimSuffix(strings.TrimPrefix(b, "^"), "$"), "~")
	if b == "" || b == "*" || b == "/" && a != "" {
		if a == "" {
			return "/"
		}
		return a
	}
	return "/" + strings.Trim(strings.Trim(a, "/")+"/"+strings.Trim(b, "/"), "/")
}

// under reports whether p lies below the address pre.
func under(p, pre string) bool {
	if pre == "" || pre == "/" || pre == "*" || pre == "/*" {
		return true
	}
	pre = strings.TrimSuffix(strings.TrimSuffix(pre, "*"), "/")
	return p == pre || strings.HasPrefix(p, pre+"/")
}

func (p *project) ran(f *fn) { p.done[f] = true }

// wire runs the top level of the project, so that its routers get their
// routes.
func (p *project) wire() {
	for _, f := range p.files {
		if f.lang == php && (strings.Contains(f.path, "routes/") || p.usesRouteFacade(f)) {
			e := p.newEv(f, 60_000)
			e.quiet = true
			e.router = p.laravelFile(f)
			e.exec(f.top, p.module(f).scope)
			p.steps += e.steps
			continue
		}
		if f.lang == js && strings.HasSuffix(f.path, ".d.ts") {
			continue
		}
		p.module(f)
	}
	type start struct {
		f    *fn
		rank int
	}
	var todo []start
	for _, f := range p.files {
		if f.lang == php || f.lang == java || f.lang == rb || f.lang == kt {
			continue
		}
		for _, x := range f.funcs {
			if x.lambda && x.name == "" || p.done[x] || x.outer != nil {
				continue
			}
			switch {
			case x.name == "main" && f.lang == golang:
				todo = append(todo, start{x, 0})
			case makesRouter(x):
				todo = append(todo, start{x, 1})
			case takesRouter(x):
				todo = append(todo, start{x, 2})
			}
		}
	}
	// In Go, what another of them calls comes after it: "func (s *Server)
	// routes()" says little before New has made the router it fills.
	calls := map[string]map[string][]*fn{}
	for _, t := range todo {
		if t.f.file.lang != golang {
			continue
		}
		dir := path.Dir(t.f.file.path)
		if calls[dir] == nil {
			calls[dir] = map[string][]*fn{}
		}
		walkStmts(t.f.body, true, func(x *expr) bool {
			if x.op == xCall {
				if on, n := callee(x); n != "" {
					if on != nil { // s.routes(), but not New of another package
						n = "." + n
					}
					calls[dir][n] = append(calls[dir][n], t.f)
				}
			}
			return true
		})
	}
	for i, t := range todo {
		n := t.f.name
		if t.f.cls != nil {
			n = "." + n
		}
		if t.f.file.lang == golang && t.rank > 0 && slices.ContainsFunc(calls[path.Dir(t.f.file.path)][n], func(by *fn) bool { return by != t.f }) {
			todo[i].rank += 2
		}
	}
	sort.SliceStable(todo, func(i, j int) bool { return todo[i].rank < todo[j].rank })
	for _, t := range todo {
		if p.done[t.f] {
			continue
		}
		p.begin(t.f)
	}
}

func (p *project) usesRouteFacade(f *file) bool {
	found := false
	for _, s := range f.top {
		walk(s.x, func(x *expr) bool {
			if x.op == xIdent && x.name == "Route" {
				found = true
			}
			return !found
		})
		if found {
			return true
		}
	}
	return false
}

var makerNames = set("express Router fastify Fastify Hono Koa NewRouter NewServeMux Flask FastAPI Blueprint APIRouter Elysia CreateBuilder NewMux OpenAPIHono HandleFunc")

func makesRouter(f *fn) bool {
	found := false
	walkStmts(f.body, true, func(x *expr) bool {
		if x.op == xCall || x.op == xNew {
			r, n := callee(x)
			if makerNames[n] || (n == "Default" || n == "New") && r != nil && (r.name == "gin" || r.name == "echo" || r.name == "fiber") {
				found = true
			}
		}
		return !found
	})
	return found
}

func takesRouter(f *fn) bool {
	for _, p := range f.params {
		if p.typ != "$recv" && routerParam(p) && routerKind(p, f.file) != "" {
			return true
		}
	}
	return false
}

// begin runs one function on its own.
func (p *project) begin(f *fn) {
	e := p.newEv(f.file, 60_000)
	e.quiet = true
	m := p.module(f.file)
	args := make([]*val, 0, len(f.params))
	for _, q := range f.params {
		if q.typ == "$recv" {
			continue
		}
		if q.name == "self" && f.cls != nil && f.file.lang == py {
			continue
		}
		var v *val
		if routerParam(q) {
			if k := routerKind(q, f.file); k != "" {
				r := &router{kind: k, tmp: true, at: place{f.file, f.line, f.name}}
				p.routers = append(p.routers, r)
				v = &val{router: r}
			}
		} else if q.typ != "" {
			v = p.typeValue(q.typ, f.file)
		}
		args = append(args, v)
	}
	var self *val
	if f.cls != nil {
		self = p.instance(f.cls)
		if f.name != "constructor" && f.name != "__init__" {
			if c := p.method(f.cls, "constructor"); c != nil && !p.done[c] {
				e.run(&closure{fn: c, env: m.scope}, self, nil, nil)
				e.dead = false
			}
			if p.done[f] { // the constructor called it
				return
			}
		}
	}
	p.ran(f)
	e.run(&closure{fn: f, env: m.scope}, self, args, nil)
	p.steps += e.steps
}

// expandAll turns the entries of all routers into routes.
func (p *project) expandAll() {
	for _, r := range p.routers {
		if !r.mounted {
			p.expand(r, "", nil, 0)
		}
	}
}

func (p *project) expand(r *router, prefix string, steps []step, depth int) {
	if depth > 12 || len(p.routes) > 6000 {
		return
	}
	prefix = joinPath(prefix, r.prefix)
	steps = steps[:len(steps):len(steps)]
	for _, en := range r.list {
		if en.kind == enUse && en.any {
			steps = append(steps, placed(en, prefix)...)
		}
	}
	for _, en := range r.list {
		switch en.kind {
		case enUse:
			if !en.any {
				steps = append(steps, placed(en, prefix)...)
			}
		case enMount:
			if len(en.steps) > 0 {
				p.expand(en.sub, joinPath(prefix, en.path), append(steps[:len(steps):len(steps)], en.steps...), depth+1)
				continue
			}
			p.expand(en.sub, joinPath(prefix, en.path), steps, depth+1)
		case enRoute:
			p.fromEntry(r, en, prefix, steps)
		}
	}
}

func placed(en *entry, prefix string) []step {
	var out []step
	for _, st := range en.steps {
		if st.base = prefix; st.path != "" {
			st.path = joinPath(prefix, st.path)
			st.base = st.path
		}
		out = append(out, st)
	}
	return out
}

func (p *project) fromEntry(r *router, en *entry, prefix string, steps []step) {
	rt := &route{kind: r.kind, method: en.method, path: joinPath(prefix, en.path), file: en.at.file, line: en.at.line, h: en.h, view: en.view, action: en.action, anon: en.anon, late: en.late, model: en.model, input: en.limited}
	rt.params = pathParams(rt.path)
	rt.slash = en.at.file != nil && en.at.file.lang == py && strings.HasSuffix(strings.TrimSuffix(en.path, "$"), "/")
	for _, st := range steps {
		if st.path != "" && !under(rt.path, st.path) {
			continue
		}
		if st.param != "" {
			ok := false
			for _, q := range rt.params {
				ok = ok || q == st.param
			}
			if !ok {
				continue
			}
		}
		skip := false
		for _, o := range en.off {
			skip = skip || o == st.name
		}
		if !skip {
			rt.steps = append(rt.steps, st)
		}
	}
	rt.steps = append(rt.steps, en.steps...)
	if en.view != nil && en.view.file.lang == php {
		p.phpController(rt)
	}
	if h := rt.h.h; h != nil && h.fn != nil && h.fn.fn != nil {
		f := h.fn.fn
		rt.name = f.name
		if f.cls != nil && rt.view == nil {
			rt.name = f.cls.name + "." + f.name
		}
		if f.file != nil {
			rt.file, rt.line = f.file, f.line
		}
		if g := inner(h.fn); g != f {
			rt.name = g.name
			if g.name == "" && rt.h.name != "" {
				rt.name = rt.h.name
			}
			if g.file != nil {
				rt.file, rt.line = g.file, g.line
			}
		}
		if r.kind == "urls" || r.kind == "flask" && r.list == nil {
			p.decoSteps(rt, f)
		}
	} else if rt.view != nil {
		rt.name = rt.view.name + "." + rt.action
		rt.file, rt.line = rt.view.file, rt.view.line
		if f := p.method(rt.view, rt.action); f != nil {
			rt.file, rt.line = f.file, f.line
		}
	} else if rt.h.name != "" {
		rt.name = rt.h.name
	}
	if rt.file == nil {
		return
	}
	p.addRoute(rt)
}

// inner finds the handler inside wrappers such as asyncHandler(handler).
func inner(c *closure) *fn {
	for i := 0; i < 4 && c.fn.outer != nil && c.env != nil; i++ {
		var in *closure
		for _, q := range c.fn.outer.params {
			if v := c.env.vars[q.name]; v != nil && v.fn != nil && v.fn.fn != nil && v.fn.fn != c.fn && v.fn.fn.body != nil {
				in = v.fn
			}
		}
		if in == nil {
			break
		}
		c = in
	}
	return c.fn
}

func (p *project) addRoute(r *route) {
	if r.path != "" && r.path[0] != '/' && r.path[0] != '^' && !r.loose {
		switch r.method {
		case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "ANY":
			r.path = "/" + r.path
		}
	}
	if r.params == nil {
		r.params = pathParams(r.path)
	}
	r.path = readable(r.path)
	r.id = len(p.routes) + 1
	p.routes = append(p.routes, r)
}

// decoSteps adds the decorators of a function as checks.
func (p *project) decoSteps(r *route, f *fn) {
	e := p.newEv(f.file, 20_000)
	e.quiet = true
	s := p.module(f.file).scope
	for _, d := range f.decos {
		switch lastName(d.name) {
		case "api_view", "require_http_methods":
			if len(d.args) > 0 {
				if v := e.eval(d.args[0], s); v != nil {
					r.method = methodsOf(v, "GET")
				}
			}
			if d.name == "api_view" {
				r.setup = p.drfDefault(r)
			}
			continue
		case "require_POST":
			r.method = "POST"
			continue
		case "require_GET", "require_safe":
			r.method = "GET"
			continue
		case "csrf_exempt":
			r.csrfOff = true
			continue
		case "permission_classes":
			r.setup = nil
			if len(d.args) > 0 {
				v := e.eval(d.args[0], s)
				r.steps = append(r.steps, step{h: &val{lib: "permissions", list: v.listOrNil()}, name: "permission_classes", at: place{f.file, d.line, d.name}})
			}
			continue
		case "field", "mutation", "subscription", "staticmethod", "classmethod", "query": // of a GraphQL type
			continue
		case "authentication_classes", "throttle_classes", "parser_classes", "renderer_classes", "cache_page", "never_cache", "swagger_auto_schema", "extend_schema", "action", "transaction", "atomic":
			continue
		}
		r.steps = append(r.steps, step{h: e.decoValue(d, s), name: d.name, at: place{f.file, d.line, d.name}})
	}
}

// visit follows a request to the route through its checks and its handler.
func (p *project) visit(r *route) {
	e := p.newEv(r.file, entrySteps)
	e.route = r
	r.ev, r.inner = e, false
	if r.shape == "" {
		r.shape = r.kind
	}
	if r.setup != nil {
		r.setup(e)
	}
	for i := range r.steps {
		e.base = r.steps[i].base
		e.pass(r, &r.steps[i])
	}
	e.base = ""
	if r.anon {
		// Open on purpose: what a wider rule asked for does not hold.
		var keep facts
		for _, f := range e.facts {
			if f.k != fSignIn && f.k != fRole && f.k != fAuthz {
				keep = append(keep, f)
			}
		}
		e.facts = keep
	}
	if len(r.wrapper) > 0 {
		e.grant(r.wrapper, r.wrapper[0].at.name)
	}
	r.start = e.facts
	e.hot = true
	var v *val
	switch {
	case r.view != nil && (r.file.lang == py || r.view.file.lang == py):
		v = e.runView(r)
	case r.h.h != nil && r.h.h.fn != nil:
		h := r.h.h
		if h.guard != nil {
			e.grant(h.guard.facts, h.guard.name)
			r.start = e.facts
		}
		if h.fn.fn != nil && h.fn.fn.file != nil {
			e.file = h.fn.fn.file
		}
		args, named := e.args(r, h.fn.fn, true)
		if x := h.fn.fn.file; x != nil && (x.lang == py || x.lang == java || x.lang == kt) {
			r.start = e.facts // a check that comes in as a parameter: Depends(current_user)
		}
		n := e.handed
		v = e.run(h.fn, h.fn.self, args, named)
		if v != nil && v.fn != nil && v.fn.fn != nil && v.fn.fn != h.fn.fn && v.op == nil && e.handed == n && len(v.fn.fn.params) > 0 {
			args, named = e.args(r, v.fn.fn, true) // a function that makes the handler
			v = e.run(v.fn, nil, args, named)
		}
	}
	e.dead = false
	e.show(v, r.line)
	if r.kind == "rails" && r.h.h != nil && r.h.h.fn != nil && r.h.h.fn.self != nil && !r.isWrite() {
		// The page of the action sees every @variable.
		for _, k := range r.h.h.fn.self.obj.order {
			e.show(r.h.h.fn.self.obj.get(k), r.line)
		}
	}
	p.steps += e.steps
	if e.over() {
		p.cut = true
	}
	if len(r.wrapper) == 0 && !r.signedIn() && !r.hasRole() && !e.facts.has(fSignIn) {
		if r.wrapper = p.wrappedBy(r); len(r.wrapper) > 0 {
			r.checks, r.hollow = nil, nil
			p.visit(r)
		}
	}
}

// wrappedBy: a function such as requireToken(handler) stands around the
// handler and turns some callers away, for reasons that cannot be read. Its
// name says what it asks for, like the name of a check in front of a route.
func (p *project) wrappedBy(r *route) facts {
	if r.h.h == nil || r.h.h.fn == nil || r.h.h.fn.fn == nil {
		return nil
	}
	f := r.h.h.fn.fn
	if !f.lambda || f.outer == nil || f.file == nil || f.file.lang != golang || !slices.ContainsFunc(f.outer.params, func(q param) bool { return q.typ == "func" || strings.Contains(q.typ, "Handler") }) || !refuses(f) {
		return nil
	}
	return guardFacts(f.outer.name, place{f.file, f.outer.line, f.outer.name})
}

func (e *ev) grant(f facts, name string) {
	if len(f) == 0 {
		return
	}
	n := len(e.facts)
	e.facts = e.facts.and(f)
	if len(e.facts) > n && e.route != nil && name != "" {
		e.route.checks = append(e.route.checks, name)
	}
}

// guardFacts says what a check does when only its name is known.
func guardFacts(name string, at place) facts {
	n := plain(name)
	at.name = name
	is := func(k ...factKind) facts {
		var out facts
		for _, x := range k {
			out = append(out, fact{k: x, at: at})
		}
		return out
	}
	switch {
	case hasAny(n, "csrfexempt", "ratelimit", "limiter", "slowdown", "bruteforce", "throttle", "cors", "optional", "redirectif", "guest", "notauthenticated", "helmet", "logger", "bodyparser", "cookie", "maybeauth", "softauth", "cache", "allowany", "noauth", "skipauth", "public", "anonymous", "isnot", "errorhandler", "compression", "morgan", "timeout", "requestid", "metrics", "i18n", "locale", "initialize", "passportsession", "sessionmiddleware"):
		return nil // passport.session() only reads who the caller is
	case hasAny(n, "csrf", "xsrf", "antiforgery", "forgery"):
		return is(fCSRF)
	case hasAny(n, "webhooksign", "verifysignature", "hmac", "signature", "verifywebhook"):
		return is(fSig, fProof)
	case hasAny(n, "admin", "requirerole", "hasrole", "checkrole", "rolesguard", "roleguard", "permission", "staff", "superuser", "moderator", "abilit", "authorize", "isgranted", "haspolicy", "requirescope", "rbac", "acl", "restrictto", "allowroles", "rolesallowed", "secured", "preauthorize", "userpassestest", "haspermission", "requiresrole", "privilege", "guardcheck") || strings.HasPrefix(n, "can") && len(n) > 3 && !strings.HasPrefix(n, "cancel") || strings.HasPrefix(n, "role"):
		return is(fSignIn, fRole, fAuthz)
	case hasAny(n, "owner", "ownership", "belongsto", "sameuser", "isself", "memberof", "checkaccess", "hasaccess", "verifyaccess", "requireaccess"):
		return is(fSignIn, fAuthz)
	case n == "author", hasAny(n, "authors", "authorid", "authorname"):
		return nil
	case strings.Contains(n, "current") && hasAny(n, "user", "member", "customer", "account", "principal", "person", "employee"):
		return is(fSignIn)
	case hasAny(n, "auth", "login", "signin", "signedin", "loggedin", "jwt", "protect", "requireuser", "ensureuser", "requiresession", "validatesession", "checksession", "verifysession", "requiretoken", "verifytoken", "validatetoken", "checktoken", "apikey", "requiremember", "currentuser", "guardroute", "secured", "accesstoken", "sessionrequired", "tokenrequired", "requiresuser", "userrequired", "bearer", "verifyuser", "checkuser", "ensureverified", "passport"):
		return is(fSignIn)
	}
	return nil
}

// pass sends the request through one check.
func (e *ev) pass(r *route, st *step) {
	h := st.h
	if h == nil || h.fn == nil && h.cls == nil && h.guard == nil && h.router == nil && (h.lib == "" || strings.HasPrefix(h.lib, "name:") || strings.HasPrefix(h.lib, "mod:")) {
		name := st.name
		if h != nil && h.lit && h.text != "" {
			name = h.text
		}
		if h != nil && h.fn == nil && h.obj != nil && h.obj.cls != nil {
			e.classGuard(r, h.obj.cls, h, st)
			return
		}
		e.grant(guardFacts(name, st.at), name)
		return
	}
	if h.guard != nil {
		n := h.guard.name
		if n == "" {
			n = st.name
		}
		e.grant(h.guard.facts, n)
	}
	switch h.lib {
	case "optional", "static", "csrf", "llm", "db":
		return
	case "permissions":
		e.drfPermissions(r, h.list, st)
		return
	case "depends":
		e.depend(h, st.name)
		return
	case "extract":
		return
	case "passport-callback":
		base := e.facts
		e.hand = nil
		n := e.handed
		e.run(h.fn, nil, []*val{{err: true}, {id: idTrusted, from: st.at}, nil}, nil)
		e.dead = false
		if e.handed > n {
			e.facts = e.handFacts()
		} else {
			e.facts = base.and(h.pos)
		}
		return
	case "permit":
		args, named := e.args(r, h.fn.fn, false)
		v := e.run(h.fn, h.fn.self, args, named)
		e.dead = false
		if pos, _ := v.truthy(); len(pos) > 0 {
			e.grant(pos, st.name)
		} else if v == nil || !v.lit {
			e.grant(guardFacts(h.fn.fn.name, st.at), st.name)
		}
		return
	case "multer":
		e.uploadStep(h, "file", st.at.line)
		return
	}
	if h.cls != nil && h.fn == nil {
		e.classGuard(r, h.cls, h, st)
		return
	}
	if h.fn == nil || h.fn.fn == nil {
		return
	}
	f := h.fn.fn
	if len(f.params) == 4 && f.file != nil && f.file.lang == js && hasAny(plain(f.params[0].name), "err") {
		return
	}
	base, saveFile, refused := e.facts, e.file, len(e.refuses)
	ops := len(e.ops)
	e.hand = nil
	n := e.handed
	if f.file != nil {
		e.file = f.file
	}
	var v *val
	if takesHandler(f) {
		v = e.run(h.fn, nil, []*val{{lib: "next"}}, nil)
	} else {
		args, named := e.args(r, f, false)
		v = e.run(h.fn, h.fn.self, args, named)
	}
	if v != nil && v.fn != nil && v.fn.fn != nil && v.fn.fn != f && v.op == nil && e.handed == n {
		e.dead = false
		g := v.fn
		if takesHandler(g.fn) { // decorator factories
			v = e.run(g, nil, []*val{{lib: "next"}}, nil)
			if v != nil && v.fn != nil && e.handed == n {
				g = v.fn
			}
		}
		args, named := e.args(r, g.fn, false)
		v = e.run(g, nil, args, named)
	}
	e.file = saveFile
	dead := e.dead
	e.dead, e.quit = false, dead
	if e.handed > n {
		e.facts = e.handFacts()
	} else if dead {
		e.facts = base
	} else if f.file != nil && f.file.lang == py && len(e.last) > 1 {
		// Flask's before_request: giving something back is the answer, and
		// the request goes on when nothing is returned.
		var on []ret
		for _, x := range e.last {
			if !x.says || x.v != nil && x.v.isnull {
				on = append(on, x)
			}
		}
		if len(on) > 0 && len(on) < len(e.last) {
			e.facts = on[0].facts
			for _, x := range on[1:] {
				e.facts = meet(e.facts, x.facts)
			}
		}
	}
	if v != nil && e.handed == n && v.pos.has(fSignIn) && (f.file == nil || f.file.lang != rb) { // Rails does not look at what a before_action gives back
		e.facts = e.facts.and(v.pos)
	}
	if len(e.facts) > len(base) {
		if news(e.facts, base) {
			r.checks = append(r.checks, st.name)
		}
		return
	}
	if gf := guardFacts(st.name, st.at); len(gf) > 0 {
		if e.bare {
			return
		}
		if len(e.refuses) > refused || refuses(f) {
			if gf.has(fSignIn) && !gf.has(fRole) && e.p.optional(r, st) {
				return
			}
			for _, o := range e.ops[min(ops, len(e.ops)):] {
				if o.identity() == idClaimed && gf.has(fSignIn) && !gf.has(fClaim) { // the user is the one a token names, and nobody checked it
					gf = gf.and(facts{{k: fClaim, at: gf.get(fSignIn).at}})
				}
			}
			e.grant(gf, st.name) // it turns some callers away, for reasons that cannot be read
		} else if !e.over() && !e.meta {
			r.hollow = st
		}
	}
}

// optional tells whether a check lets a caller pass who sends no token at
// all. It only learns who the caller is, for handlers that want to know.
func (p *project) optional(r *route, st *step) bool {
	e := p.newEv(r.file, 20_000)
	like := *r
	like.checks, like.hollow, like.ev = nil, nil, e
	e.route, e.bare = &like, true
	e.pass(&like, st)
	p.steps += e.steps
	if e.missed == 0 || len(e.refuses) > 0 || e.over() || e.quit {
		return false
	}
	f := st.h.fn.fn
	return e.handed > 0 || f.file != nil && (f.file.lang == rb || (f.file.lang == golang || f.file.lang == py) && !takesHandler(f))
}

func news(now, was facts) bool {
	for _, f := range now[len(was):] {
		if f.k == fSignIn || f.k == fRole || f.k == fAuthz || f.k == fOwn || f.k == fSelf || f.k == fCSRF || f.k == fSig {
			return true
		}
	}
	return false
}

func (e *ev) handFacts() facts {
	if len(e.hand) == 0 {
		return e.facts
	}
	f := e.hand[0]
	for _, g := range e.hand[1:] {
		f = meet(f, g)
	}
	return f
}

// refuses reports whether a function has a branch that stops the request.
func refuses(f *fn) bool {
	found := false
	if f.file != nil && f.file.lang == rb { // what a filter gives back says nothing
		walkStmts(f.body, true, func(x *expr) bool {
			_, n := callee(x)
			if x.op == xIdent {
				n = x.name
			}
			switch n {
			case "render", "redirect_to", "redirect_back", "head", "raise", "abort", "halt", "deny_access", "access_denied", "not_found", "$throw":
				found = true
			}
			return !found
		})
		return found
	}
	var look func(ss []*stmt)
	look = func(ss []*stmt) {
		for _, s := range ss {
			if s.kind == sIf {
				if ends(s.body) || ends(s.alt) {
					found = true
				}
			}
			look(s.body)
			look(s.alt)
			look(s.more)
		}
	}
	look(f.body)
	walkStmts(f.body, true, func(x *expr) bool {
		if x.fn != nil {
			look(x.fn.body)
		}
		if x.op == xCall && x.name != "" {
			return !found
		}
		return !found
	})
	return found
}

func ends(ss []*stmt) bool {
	if len(ss) == 0 {
		return false
	}
	k := ss[len(ss)-1].kind
	return k == sReturn || k == sThrow
}

// takesHandler: the function wraps a handler.
func takesHandler(f *fn) bool {
	if len(f.params) != 1 || f.file == nil {
		return false
	}
	p := f.params[0]
	switch f.file.lang {
	case golang:
		return strings.Contains(p.typ, "Handler") && !strings.HasPrefix(p.typ, "*")
	case py:
		n := plain(p.name)
		return n == "f" || n == "func" || n == "fn" || n == "function" || n == "view" || n == "viewfunc" || n == "handler" || n == "viewfunction" || n == "wrapped" || n == "route" || n == "method"
	}
	return false
}

// args gives the parameters of a handler or check their values.
func (e *ev) args(r *route, f *fn, last bool) ([]*val, map[string]*val) {
	if f == nil {
		return nil, nil
	}
	ps := f.params
	if len(ps) > 0 && (ps[0].typ == "$recv" || f.cls != nil && !f.static && f.file != nil && f.file.lang == py) {
		ps = ps[1:]
	}
	out := make([]*val, len(ps))
	hand, named := e.handArgs, e.handNamed
	if last && r.shape == "trpc" && len(hand) > 0 && hand[0] != nil {
		// next({ ctx: { user } }) adds to the context, and keeps the input.
		if c := hand[0].objGet("ctx"); c != nil && c.obj != nil {
			for _, k := range c.obj.order {
				if v := c.obj.fields[k]; v != nil {
					e.attrs[k] = v
				}
			}
		}
		hand = nil
	}
	for i, p := range ps {
		if last && i < len(hand) && hand[i] != nil && (hand[i].id != 0 || hand[i].op != nil || (hand[i].caller() != nil || hand[i].claimed() != nil || hand[i].account()) && hand[i].lib != "request") {
			out[i] = hand[i]
			continue
		}
		if last {
			if v := named[p.name]; v != nil {
				out[i] = v
				continue
			}
		}
		out[i] = e.param(r, f, i, len(ps), p)
	}
	return out, nil
}

func (r *route) hasParam(n string) bool {
	if r == nil {
		return false
	}
	for _, p := range r.params {
		if plain(p) == plain(n) {
			return true
		}
	}
	return false
}

func (r *route) isWrite() bool {
	return r.method != "GET" && r.method != "HEAD" && r.method != "OPTIONS" && r.method != "QUERY"
}

// param gives one parameter its value.
func (e *ev) param(r *route, f *fn, i, n int, p param) *val {
	line := f.line
	pn := plain(p.name)
	for _, d := range p.decos {
		if v, ok := e.paramDeco(r, f, d, p); ok {
			return v
		}
	}
	switch f.file.lang {
	case js:
		return e.jsParam(r, f, i, n, p)
	case golang:
		t := strings.TrimLeft(p.typ, "*")
		switch {
		case strings.HasSuffix(t, "ResponseWriter"):
			return &val{lib: "name:w"}
		case strings.HasSuffix(t, "http.Request"), strings.HasSuffix(t, "gin.Context"), strings.HasSuffix(t, "echo.Context"), strings.HasSuffix(t, "fiber.Ctx"), t == "Request", t == "Context" && !strings.HasPrefix(p.typ, "context"):
			return e.request()
		case strings.HasSuffix(t, "context.Context"):
			return e.request()
		case strings.HasSuffix(t, "httprouter.Params"):
			return e.part(srcPath, "")
		case strings.Contains(t, "Handler"):
			return &val{lib: "next"}
		}
		return nil
	case py:
		return e.pyParam(r, f, i, p)
	}
	base := typeBase(p.typ)
	if v := libraryType(base); v != nil {
		if v.lib == "request" {
			return e.request()
		}
		if v.file != nil {
			return e.newFile(p.name, line)
		}
		if v.id != 0 {
			if u, ok := e.attrs["user"]; ok && u != nil {
				return u
			}
			v.from = e.at(line, base)
			e.principal(f, p, v.from)
		}
		return v
	}
	if responseTypes[base] || base == "CancellationToken" || base == "Pageable" {
		return &val{lib: "name:" + p.name}
	}
	if pn == "next" && (base == "Closure" || base == "RequestDelegate" || f.file.lang == php) {
		return &val{lib: "next"}
	}
	if f.file.lang == php && pn == "request" {
		if base != "" && e.p.class(base, f.file) != nil {
			return e.formRequestParam(p.typ, f)
		}
		return e.request()
	}
	c := e.p.class(base, f.file)
	if c != nil && f.file.lang == php {
		if m := e.p.modelName(c); m != "" && (len(r.params) > 0 || r.kind == "symfony") {
			key := p.name
			if !r.hasParam(p.name) && len(r.params) > 0 {
				key = r.params[0]
			}
			o := e.boundRecord(key, m, line, p.typ+" $"+p.name)
			return recordOf(o, line)
		}
		if e.p.method(c, "rules") != nil {
			return e.formRequestParam(p.typ, f)
		}
		return e.p.typeValue(p.typ, f.file)
	}
	if c == nil && f.file.lang == php && r.kind == "laravel" && r.hasParam(p.name) && base != "" && !isPlainType(base) {
		// A model whose file is not part of the project.
		return recordOf(e.boundRecord(p.name, resource(lastName(base)), line, p.typ+" $"+p.name), line)
	}
	if r.hasParam(p.name) {
		return &val{src: srcPath, key: p.name, line: line}
	}
	if r.kind == "laravel" && len(r.params) > 0 && (base == "" || isPlainType(base)) { // filled in order, whatever the name
		k := 0
		for _, q := range f.params[:i] {
			if q.typ == "" || isPlainType(typeBase(q.typ)) {
				k++
			}
		}
		if k < len(r.params) {
			return &val{src: srcPath, key: r.params[k], line: line}
		}
	}
	if c != nil {
		if c.iface || e.p.repositoryOf(c) != "" || e.p.dbContext(c) || strings.HasSuffix(c.name, "Service") || strings.HasSuffix(c.name, "Repository") || strings.HasSuffix(c.name, "Context") || strings.HasSuffix(c.name, "Manager") {
			return e.p.typeValue(p.typ, f.file)
		}
		return e.body(c, p.typ, line)
	}
	if strings.HasPrefix(base, "I") && len(base) > 2 && base[1] >= 'A' && base[1] <= 'Z' || strings.HasSuffix(base, "Service") || strings.HasSuffix(base, "Repository") || strings.HasSuffix(base, "Context") {
		return e.p.typeValue(p.typ, f.file)
	}
	src := srcQuery
	if r.isWrite() && f.file.lang != cs {
		src = srcQuery | srcBody
	}
	return &val{src: src, key: p.name, line: line}
}

// dbContext: a class that stands for the database in Entity Framework.
func (p *project) dbContext(c *class) bool {
	for _, x := range p.lineage(c) {
		for _, b := range x.bases {
			if strings.Contains(b, "DbContext") {
				return true
			}
		}
	}
	return false
}

// body is the request body read into a class.
func (e *ev) body(c *class, typ string, line int32) *val {
	v := &val{src: srcBody, whole: true, typ: typ, line: line}
	if c != nil {
		v.limit, v.keys = true, bodyNames(e.p, c)
		e.facts = e.facts.and(e.p.fieldChecks(c))
	}
	return v
}

// bodyNames are the fields of a class that a request body can fill.
func bodyNames(p *project, c *class) []string {
	if c.file.lang == golang {
		return jsonNames(p, c)
	}
	var out []string
	for _, x := range p.lineage(c) {
		for _, f := range x.fields {
			if strings.HasPrefix(f.name, "$") || f.name == "model_config" {
				continue
			}
			if d := hasDeco(f.decos, "JsonIgnore", "BindNever", "Exclude", "ReadOnly"); d != nil {
				continue
			}
			if d := hasDeco(f.decos, "JsonProperty", "Schema"); d != nil && strings.Contains(exprText(namedArg(d.args, "access", "accessMode")), "READ_ONLY") {
				continue
			}
			out = append(out, f.name)
		}
	}
	if d := hasDeco(c.decos, "JsonIgnoreProperties"); d != nil {
		skip := map[string]bool{}
		for _, a := range d.args {
			walk(a, func(x *expr) bool {
				if x.op == xStr {
					skip[x.name] = true
				}
				return true
			})
		}
		var keep []string
		for _, n := range out {
			if !skip[n] {
				keep = append(keep, n)
			}
		}
		return keep
	}
	return out
}

func exprText(e *expr) string {
	if e == nil {
		return ""
	}
	return dotted(e)
}

// fieldChecks are the number checks declared on the fields of a class.
func (p *project) fieldChecks(c *class) facts {
	var out facts
	for _, x := range p.lineage(c) {
		for _, f := range x.fields {
			ok := hasDeco(f.decos, "Min", "Positive", "PositiveOrZero", "DecimalMin", "Range", "IsPositive", "IsIn", "IsEnum", "Digits") != nil
			if d := hasDeco(f.decos, "$tag"); d != nil && len(d.args) > 0 {
				t, _ := d.args[0].str()
				ok = ok || hasAny(t, "min=", "gt=", "gte=", "oneof=")
			}
			if hasAny(f.typ, "Positive", "conint", "confloat", "condecimal", "NonNegative", "Literal") {
				ok = true
			}
			if f.init != nil && f.init.op == xCall && namedArg(f.init.args, "gt", "ge", "min_value") != nil {
				ok = true
			}
			if ok {
				out = append(out, fact{k: fRange, key: f.name})
			}
		}
	}
	return out
}

// paramDeco reads @Param("id"), @RequestBody, [FromRoute], @CurrentUser().
func (e *ev) paramDeco(r *route, f *fn, d *deco, p param) (*val, bool) {
	name := ""
	if len(d.args) > 0 {
		a := d.args[0]
		if a.op == xNamed {
			a = namedArg(d.args, "value", "name", "Name")
		}
		if s, ok := a.str(); ok {
			name = s
		}
	}
	if x := namedArg(d.args, "value", "name", "Name"); x != nil {
		if s, ok := x.str(); ok {
			name = s
		}
	}
	key := name
	if key == "" {
		key = p.name
	}
	line := f.line
	one := func(src uint16) *val {
		v := e.reqField(&val{src: src, whole: true}, key, line)
		return v
	}
	n := strings.TrimSuffix(lastName(d.name), "Attribute")
	switch n {
	case "Param", "PathVariable", "PathParam", "FromRoute":
		if n == "Param" && name == "" && r.kind == "nest" {
			return e.part(srcPath, ""), true
		}
		return one(srcPath), true
	case "Query", "RequestParam", "QueryParam", "FromQuery":
		if n == "Query" && name == "" && r.kind == "nest" {
			return e.typedPart(srcQuery, p, f), true
		}
		if fileTypes[typeBase(p.typ)] {
			return e.newFile(key, line), true
		}
		return one(srcQuery), true
	case "Body", "RequestBody", "FromBody", "ModelAttribute", "BeanParam", "FromForm", "MapRequestPayload", "Payload", "RequestPart":
		if fileTypes[typeBase(p.typ)] {
			return e.newFile(key, line), true
		}
		if n == "Body" && name != "" {
			return one(srcBody), true
		}
		return e.typedPart(srcBody, p, f), true
	case "FormParam", "FormDataParam", "Field":
		return one(srcBody), true
	case "Arg", "Args", "Argument", "InputArgument":
		if name == "" && r.kind != "spring" {
			return e.typedPart(srcBody, p, f), true
		}
		v := e.typedPart(srcBody, p, f)
		if v.limit {
			return v, true
		}
		return one(srcBody), true
	case "Headers", "RequestHeader", "HeaderParam", "FromHeader":
		if name == "" && n == "Headers" {
			return e.part(srcHeader, ""), true
		}
		return one(srcHeader), true
	case "CookieValue", "CookieParam", "Cookies":
		return one(srcCookie), true
	case "Req", "Request", "Ctx", "Context", "Root", "Parent":
		if n == "Root" || n == "Parent" {
			return nil, true
		}
		if typeBase(p.typ) == "SecurityContext" {
			return &val{id: idTrusted, from: e.at(line, "SecurityContext")}, true
		}
		return e.request(), true
	case "Res", "Response", "Next", "FromServices", "Inject", "Autowired", "Info", "Autowire", "FromKeyedServices":
		return e.p.typeValue(p.typ, f.file), true
	case "UploadedFile", "UploadedFiles":
		return e.newFile("file", line), true
	case "Session", "SessionAttribute":
		if name != "" {
			return e.sessMember(name, line), true
		}
		return &val{lib: "session"}, true
	case "AuthenticationPrincipal", "CurrentUser", "User", "GetUser", "AuthUser", "CurrentUserId", "UserId", "ActiveUser", "LoggedInUser", "GetCurrentUser", "Auth", "Principal", "CurrentAccount", "GetCurrentUserId", "ReqUser", "UserDecorator", "LoginUser", "GetUserId":
		v := &val{id: idTrusted, from: e.at(line, n), field: idFieldOf(n)}
		if n == "User" || n == "CurrentUser" || n == "GetUser" || n == "Auth" {
			v.field = name
			if name == "" && typeBase(p.typ) != "" && (plain(p.typ) == "string" || plain(p.typ) == "number") {
				v.field = "id"
			}
		}
		if u, ok := e.attrs["user"]; ok && u != nil && u.id != 0 {
			c := *u
			c.field = joinField(u.field, v.field)
			v = &c
		}
		e.principal(f, p, e.at(line, n))
		return v, true
	case "MapEntity":
		return nil, false
	}
	return nil, false
}

// principal: a Java or Kotlin handler that takes the signed-in user as a
// parameter does not work without one.
func (e *ev) principal(f *fn, p param, at place) {
	if e.route != nil && e.route.open {
		return // it is null for callers who are not signed in
	}
	if (f.file.lang == java || f.file.lang == kt) && !strings.HasSuffix(p.typ, "?") && !strings.HasPrefix(p.typ, "Optional") {
		e.facts = e.facts.and(facts{{k: fSignIn, at: at}})
	}
}

// typedPart is a body or query read into the class of the parameter.
func (e *ev) typedPart(src uint16, p param, f *fn) *val {
	c := e.p.class(typeBase(p.typ), f.file)
	v := &val{src: src, whole: true, typ: p.typ, line: f.line}
	if c != nil && len(c.fields) > 0 {
		v.limit, v.keys = true, bodyNames(e.p, c)
		if len(v.keys) > 0 {
			e.facts = e.facts.and(e.p.fieldChecks(c))
		}
	}
	if p.typ != "" && c == nil && isPlainType(p.typ) {
		return &val{src: src, key: p.name, line: f.line}
	}
	return v
}

func isPlainType(t string) bool {
	switch plain(typeBase(t)) {
	case "string", "int", "integer", "long", "number", "boolean", "bool", "uuid", "guid", "float", "double", "decimal", "bigdecimal", "str", "short":
		return true
	}
	return false
}

func (e *ev) jsParam(r *route, f *fn, i, n int, p param) *val {
	pn := plain(p.name)
	switch r.shape {
	case "koa", "hono":
		if i == 0 {
			return e.request()
		}
		return &val{lib: "next"}
	case "approute":
		if i == 0 {
			return e.request()
		}
		if i == 1 {
			return &val{obj: &object{fields: map[string]*val{"params": e.part(srcPath, "")}, order: []string{"params"}}}
		}
		return nil
	case "action":
		if hasAny(pn, "prevstate", "prev", "previousstate", "initialstate") || p.name == "_" {
			return nil
		}
		if v := libraryType(typeBase(p.typ)); v != nil && v.id != 0 {
			return &val{src: srcBody, key: p.name}
		}
		if hasAny(pn, "formdata", "data", "values", "input", "payload", "form", "body") || p.pat != nil || typeBase(p.typ) == "FormData" {
			return e.typedPart(srcBody, p, f)
		}
		if c := e.p.class(typeBase(p.typ), f.file); c != nil {
			return e.typedPart(srcBody, p, f)
		}
		return &val{src: srcBody, key: p.name, line: f.line}
	case "page": // a server component or getServerSideProps
		if i == 0 {
			if f.name == "getServerSideProps" {
				return e.request()
			}
			return &val{obj: &object{fields: map[string]*val{"params": e.part(srcPath, ""), "searchParams": e.part(srcQuery, "")}, order: []string{"params", "searchParams"}}}
		}
		return nil
	case "graphqlroot":
		switch i {
		case 0:
			return e.part(srcBody, "args")
		case 1:
			return e.request()
		}
		return nil
	case "graphql":
		switch i {
		case 1:
			return e.part(srcBody, "args")
		case 2:
			return e.request()
		}
		return nil
	case "trpc":
		if i == 0 {
			in := r.input
			if in == nil {
				in = e.part(srcBody, "input")
			}
			return &val{obj: &object{fields: map[string]*val{"ctx": e.request(), "input": in, "next": {lib: "next"}, "rawInput": e.part(srcBody, "input")}, order: []string{"ctx", "input", "next", "rawInput"}}}
		}
		return nil
	case "nest":
		if v := e.p.typeValue(p.typ, f.file); v != nil {
			if v.lib == "request" {
				return e.request()
			}
			return v
		}
		if r.hasParam(p.name) {
			return &val{src: srcPath, key: p.name, line: f.line}
		}
		return nil
	}
	switch i {
	case 0:
		if n >= 3 && (pn == "err" || pn == "error") {
			return &val{err: true}
		}
		return e.request()
	case 1:
		if n >= 4 {
			return e.request()
		}
		if hasAny(pn, "next", "done") {
			return &val{lib: "next"}
		}
		return &val{lib: "name:res"}
	case 2:
		return &val{lib: "next"}
	case 3:
		return &val{src: srcPath, key: p.name, line: f.line}
	}
	return nil
}

func (e *ev) pyParam(r *route, f *fn, i int, p param) *val {
	line := f.line
	pn := plain(p.name)
	s := e.p.module(f.file).scope
	if p.def != nil {
		save := e.file
		e.file = f.file
		d := e.eval(p.def, s)
		e.file = save
		if v, ok := e.settled(r, d, p, f); ok {
			return e.orTyped(v, p, f)
		}
	}
	if p.typ != "" {
		v, ok := s.lookup(p.typ)
		if !ok && !strings.ContainsAny(p.typ, "[ (") { // CurrentUser, written down in another file
			save := e.file
			e.file = f.file
			v = e.eval(&expr{op: xIdent, name: p.typ, line: line}, s)
			e.file = save
		}
		if v != nil && v.lib == "annotated" {
			for _, x := range v.list {
				if w, ok := e.settled(r, x, p, f); ok {
					return e.orTyped(w, p, f)
				}
			}
		}
	}
	base := typeBase(p.typ)
	if v := libraryType(base); v != nil && base != "Client" {
		if v.lib == "request" {
			return e.request()
		}
		if v.file != nil {
			return e.newFile(p.name, line)
		}
		return v
	}
	switch {
	case pn == "request" || pn == "req":
		return e.request()
	case pn == "args" && !r.hasParam(p.name):
		if r.view != nil {
			return &val{list: []*val{nil, e.request()}} // self, request
		}
		if h := r.h.h; h != nil && h.fn != nil && h.fn.fn != nil && r.kind != "flask" && r.kind != "fastapi" { // args[0], or args[1] behind self
			if h.fn.fn.cls != nil {
				return &val{list: []*val{nil, e.request()}}
			}
			return &val{list: []*val{e.request()}}
		}
		return nil
	case pn == "kwargs" && !r.hasParam(p.name):
		return e.part(srcPath, "")
	case pn == "info" && r.shape == "graphql":
		return &val{obj: &object{fields: map[string]*val{"context": e.request()}, order: []string{"context"}}}
	case r.shape == "graphql":
		if i == 0 && (pn == "root" || pn == "parent" || pn == "source" || pn == "obj") {
			return nil
		}
		if e.p.class(base, f.file) == nil {
			return &val{src: srcBody, key: p.name, line: line}
		}
		return e.typedPart(srcBody, p, f)
	case r.hasParam(p.name):
		return &val{src: srcPath, key: p.name, line: line}
	}
	if c := e.p.class(base, f.file); c != nil {
		if e.p.isA(c, "BaseModel", "SQLModel", "Schema", "TypedDict", "Struct", "BaseSchema") || len(c.fields) > 0 && len(c.funcs) == 0 {
			return e.body(c, p.typ, line)
		}
		return e.p.typeValue(p.typ, f.file)
	}
	if r.kind == "fastapi" {
		if base == "dict" || base == "Dict" || base == "Any" {
			return e.part(srcBody, "")
		}
		return &val{src: srcQuery, key: p.name, line: line}
	}
	if r.kind == "urls" || r.kind == "view" {
		if i == 0 && r.kind == "urls" {
			return e.request()
		}
		return &val{src: srcPath, key: p.name, line: line}
	}
	return nil
}

// orTyped falls back on the type and the name of a parameter when the
// dependency behind it says nothing.
func (e *ev) orTyped(v *val, p param, f *fn) *val {
	if v != nil && (v.lib != "" && !strings.HasPrefix(v.lib, "mod:") || v.id != 0 || v.op != nil || v.src != 0 || v.obj != nil || v.cls != nil || v.model != "" || v.lit) {
		return v
	}
	if w := libraryType(typeBase(p.typ)); w != nil {
		return w
	}
	if dbName(p.name) {
		return &val{lib: "db"}
	}
	if w := e.p.typeValue(p.typ, f.file); w != nil {
		return w
	}
	if v != nil {
		return v
	}
	return &val{lib: "name:" + p.name}
}

// settled gives the value of a FastAPI default: Depends(f), Form(...).
func (e *ev) settled(r *route, d *val, p param, f *fn) (*val, bool) {
	if d == nil {
		return nil, false
	}
	switch d.lib {
	case "depends":
		return e.depend(d, d.text), true
	case "extract":
		return &val{src: d.src, key: d.key}, true
	case "param":
		src := map[string]uint16{"form": srcBody, "body": srcBody, "file": srcFile, "header": srcHeader, "cookie": srcCookie, "query": srcQuery, "path": srcPath}[d.text]
		if src == srcFile || fileTypes[typeBase(p.typ)] {
			return e.newFile(p.name, f.line), true
		}
		if d.text == "body" || d.text == "form" {
			if c := e.p.class(typeBase(p.typ), f.file); c != nil {
				return e.body(c, p.typ, f.line), true
			}
		}
		if x := p.def; x != nil && namedArg(x.args, "gt", "ge") != nil {
			e.facts = e.facts.and(facts{{k: fRange, key: p.name}})
		}
		return e.reqField(&val{src: src, whole: true}, p.name, f.line), true
	}
	return nil, false
}

// depend runs a FastAPI dependency and gives its result.
func (e *ev) depend(d *val, name string) *val {
	if d.guard != nil {
		e.grant(d.guard.facts, name)
	}
	src := argAt(d.parts, 0)
	if src != nil && src.lib == "extract" {
		return &val{src: src.src, key: src.key}
	}
	if d.cls != nil && d.fn == nil {
		if v := e.p.typeValue(d.cls.name, d.cls.file); v != nil {
			return v
		}
		return &val{typ: d.cls.name}
	}
	k := d.fn
	if k == nil && d.obj != nil && d.obj.cls != nil { // RoleChecker(["admin"])
		if f := e.p.method(d.obj.cls, "__call__"); f != nil {
			k = &closure{fn: f, env: e.p.module(f.file).scope, self: src}
		}
	}
	if k == nil || k.fn == nil {
		if src != nil && (src.lib == "db" || src.router != nil) {
			return src
		}
		if f := guardFacts(name, place{}); len(f) > 0 {
			e.grant(f, name)
			return &val{id: idTrusted, from: place{name: name}}
		}
		if src != nil {
			return derive(src)
		}
		return nil
	}
	if v, ok := e.deps[depKey{k.fn, k.env}]; ok {
		return v
	}
	base := e.facts
	args, named := e.args(e.route, k.fn, false)
	v := e.run(k, k.self, args, named)
	e.dead = false
	if v == nil || v.lib != "db" { // get_session() of FastAPI may give the database
		v = e.named(&callSite{x: &expr{op: xCall, x: &expr{op: xIdent, name: k.fn.name, line: k.fn.line}, line: k.fn.line}, name: k.fn.name}, v)
	}
	// Its result is only there when the dependency let the caller through.
	pos, _ := v.truthy()
	if len(e.facts) == len(base) && v != nil && v.id != 0 {
		e.facts = e.facts.and(pos)
	}
	if who := v.caller(); who != nil && who.id == idTrusted && !e.facts.has(fSignIn) {
		always := len(e.last) > 0
		for _, r := range e.last {
			always = always && r.v != nil && !r.v.isnull
		}
		if always { // no way through without a caller
			e.facts = e.facts.and(facts{{k: fSignIn, at: place{k.fn.file, k.fn.line, k.fn.name}}})
		}
	}
	if news2(e.facts, base) && e.route != nil {
		e.route.checks = append(e.route.checks, k.fn.name)
	}
	if e.deps == nil {
		e.deps = map[depKey]*val{}
	}
	e.deps[depKey{k.fn, k.env}] = v
	return v
}

// depKey: get_repository(Orders) and get_repository(Users) are the same inner
// function with other values around it.
type depKey struct {
	fn  *fn
	env *scope
}

func news2(now, was facts) bool { return len(now) > len(was) && news(now, was) }

// classGuard runs a check that is a class: a NestJS guard, a Laravel or
// Django middleware, an ASP.NET filter.
func (e *ev) classGuard(r *route, c *class, h *val, st *step) {
	self := h
	if h.cls != nil {
		self = e.p.instance(c)
	}
	at := place{c.file, c.line, c.name}
	for _, n := range []string{"canActivate", "handle", "use", "process_request", "__call__", "OnAuthorization", "OnActionExecuting", "OnActionExecutionAsync", "OnAuthorizationAsync", "preHandle", "InvokeAsync", "Invoke", "doFilterInternal", "doFilter", "call", "filter", "intercept", "before"} {
		f := e.p.method(c, n)
		if f == nil {
			continue
		}
		base, refused := e.facts, len(e.refuses)
		args := make([]*val, len(f.params))
		for i, p := range f.params {
			pn := plain(p.name)
			switch {
			case hasAny(pn, "next", "chain", "handler") || typeBase(p.typ) == "Closure":
				args[i] = &val{lib: "next"}
			case i == 0 || hasAny(pn, "request", "req", "context", "ctx"):
				args[i] = e.request()
			case hasAny(pn, "res"):
				args[i] = &val{lib: "name:res"}
			case hasAny(pn, "role", "perm", "guard", "abilit"):
				args[i] = text(afterColon(st.name))
			}
		}
		if c.file.lang == py {
			args = []*val{e.request()}
		}
		e.hand = nil
		k := e.handed
		saveFile := e.file
		e.file = f.file
		v := e.run(&closure{fn: f, env: e.p.module(f.file).scope}, self, args, nil)
		e.file = saveFile
		e.dead = false
		if e.handed > k {
			e.facts = e.handFacts()
		} else if pos, _ := v.truthy(); len(pos) > 0 {
			e.facts = e.facts.and(pos)
		}
		if news2(e.facts, base) {
			r.checks = append(r.checks, c.name)
			return
		}
		both := st.name + " " + c.name
		if st.name == c.name {
			both = c.name
		}
		if gf := guardFacts(both, at); len(gf) > 0 {
			if e.meta && v != nil && v.lit && v.truth > 0 {
				return // it lets this route through, which has no annotation
			}
			if len(e.refuses) > refused || refuses(f) || v != nil && !v.lit {
				e.grant(gf, c.name)
			} else if v != nil && v.lit && v.truth > 0 {
				if !e.meta {
					r.hollow = st
				}
			} else {
				e.grant(gf, c.name)
			}
		}
		return
	}
	// No code of its own: the base class does the work.
	name := c.name
	for _, b := range e.p.bases(c) {
		name += " " + b
	}
	if hasAny(name, "AuthGuard", "Authenticate", "AuthenticationMiddleware", "LoginRequired") {
		e.grant(facts{{k: fSignIn, at: at}}, c.name)
		return
	}
	e.grant(guardFacts(name, at), c.name)
}

func afterColon(s string) string {
	if i := strings.IndexByte(s, ':'); i >= 0 {
		return s[i+1:]
	}
	return ""
}

func dirOf(p string) string { return path.Dir(p) }

// loose adds handlers that no route was found for: their routes may be made
// in a way the analysis cannot follow, or lie outside the scan. What checks
// they have is not known, so a missing sign-in is not reported for them.
func (p *project) loose() {
	used := map[*fn]bool{}
	var mark func(k *closure, depth int)
	mark = func(k *closure, depth int) {
		if k == nil || k.fn == nil || depth > 3 {
			return
		}
		used[k.fn] = true
		for _, a := range k.args {
			if a != nil {
				mark(a.fn, depth+1)
			}
		}
		for s := k.env; s != nil && s.up != nil; s = s.up { // the handler inside: requireUser(listOrders)
			for _, v := range s.vars {
				if v != nil && v.fn != nil {
					mark(v.fn, depth+1)
				}
			}
		}
	}
	for _, r := range p.routes {
		if h := r.h.h; h != nil && h.fn != nil {
			mark(h.fn, 0)
		}
		for _, st := range r.steps {
			if st.h != nil && st.h.fn != nil {
				mark(st.h.fn, 1)
			}
		}
	}
	for _, f := range p.files {
		for _, x := range f.funcs {
			if used[x] || x.name == "" || x.outer != nil || x.body == nil || len(p.routes) > 6000 || isTestPath(f.path) {
				continue
			}
			kind := ""
			ps := x.params
			if len(ps) > 0 && ps[0].typ == "$recv" {
				ps = ps[1:]
			}
			switch f.lang {
			case js:
				if len(ps) >= 2 && (ps[0].name == "req" || ps[0].name == "request") && (ps[1].name == "res" || ps[1].name == "response" || ps[1].name == "reply") {
					if len(ps) >= 3 && len(guardFacts(x.name, place{})) > 0 {
						continue
					}
					kind = "express"
				}
			case golang:
				if len(ps) == 2 && strings.HasSuffix(ps[0].typ, "ResponseWriter") || len(ps) == 1 && (ps[0].typ == "*gin.Context" || strings.HasSuffix(ps[0].typ, "echo.Context") || ps[0].typ == "*fiber.Ctx") {
					kind = "chi"
				}
			case py:
				if len(ps) > 0 && ps[0].name == "request" && x.cls == nil && strings.Contains(path.Base(f.path), "view") {
					kind = "urls"
				}
			}
			if kind == "" {
				continue
			}
			var self *val
			if x.cls != nil {
				self = p.instance(x.cls)
			}
			r := &route{kind: kind, method: "ANY", path: x.name, name: x.name, file: f, line: x.line, loose: true}
			r.h = step{h: &val{fn: &closure{fn: x, env: p.module(f).scope, self: self}}, name: x.name}
			if f.lang == py {
				p.decoSteps(r, x)
			}
			p.addRoute(r)
		}
	}
}

func isTestPath(s string) bool {
	return hasAny("/"+strings.ToLower(s), "/test/", "/tests/", "/__tests__/", "/spec/", ".test.", ".spec.", "_test.", "/test_", "/fixtures/", "/cypress/", "/e2e/", "/__mocks__/")
}

// boundRecord is the record the framework loads for a parameter of the
// address. Every place that asks for it gets the same one.
func (e *ev) boundRecord(key, res string, line int32, via string) *dataOp {
	if o := e.bounds[key]; o != nil && o.res == res {
		return o
	}
	o := e.newOp(opRead, res, line, via)
	o.conds = []cond{{field: "id", v: &val{src: srcPath, key: key, line: line}}}
	o.bound = true
	if e.bounds == nil {
		e.bounds = map[string]*dataOp{}
	}
	e.bounds[key] = o
	return o
}
