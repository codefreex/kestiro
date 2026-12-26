// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package access

import (
	"strings"
)

// Routers are values. The top level of a project is run, and every call on
// a router adds an entry. Mounting one router in another is then only a
// matter of walking the entries.

type entryKind uint8

const (
	enUse entryKind = iota
	enRoute
	enMount
)

// step is one function that a request passes through.
type step struct {
	h     *val
	name  string
	path  string // only for addresses below it
	param string // only for routes with this parameter
	base  string // where its router is mounted
	at    place
}

type entry struct {
	kind    entryKind
	method  string
	path    string
	steps   []step // checks before the handler, in order
	h       step   // the handler
	sub     *router
	at      place
	around  *fn  // Go: the function that wraps the whole router
	any     bool // a hook that holds for the whole router, whatever the order
	anon    bool // open to everybody on purpose
	off     []string
	view    *class // a class-based view
	action  string
	late    []step // checks written where they have no effect
	model   string // Route::resource
	limited *val   // schema of the input
}

type router struct {
	kind    string
	prefix  string
	list    []*entry
	mounted bool
	ent     *entry // stands for one route that is still being described
	up      *router
	at      place
	ctrl    *val // Laravel: Route::controller
	tmp     bool // made for a function that nobody calls
	bare    bool // Django REST framework: no slash at the end
}

func (e *ev) makeRouter(kind string, c *callSite) *val {
	r := &router{kind: kind, at: e.at(c.line(), c.name)}
	for _, k := range c.order {
		switch k {
		case "trailing_slash":
			r.bare = isFalse(c.named[k]) || c.named[k] != nil && c.named[k].lit && c.named[k].truth < 0
		case "url_prefix", "prefix":
			if v := c.named[k]; v != nil && v.lit {
				r.prefix = v.text
			}
		case "dependencies":
			for _, d := range c.named[k].listOrNil() {
				r.list = append(r.list, &entry{kind: enUse, steps: []step{{h: d, name: "dependency", at: r.at}}, any: true, at: r.at})
			}
		case "auth":
			if v := c.named[k]; v != nil && !v.isnull {
				r.list = append(r.list, &entry{kind: enUse, steps: []step{{h: v, name: "auth", at: r.at}}, any: true, at: r.at})
			}
		}
	}
	if o := argAt(c.args, 0); o != nil && o.obj != nil {
		if v := o.obj.get("prefix"); v != nil && v.lit {
			r.prefix = v.text
		}
	}
	e.p.routers = append(e.p.routers, r)
	return &val{router: r, line: c.line()}
}

var httpVerbs = map[string]string{"get": "GET", "post": "POST", "put": "PUT", "patch": "PATCH", "delete": "DELETE", "del": "DELETE", "all": "ANY", "any": "ANY", "head": "HEAD", "options": "OPTIONS",
	"mapget": "GET", "mappost": "POST", "mapput": "PUT", "mapdelete": "DELETE", "mappatch": "PATCH", "map": "ANY", "opts": "OPTIONS", "query": "QUERY", "trace": "TRACE"}

// stepsOf turns arguments into steps.
func (e *ev) stepsOf(c *callSite, from, to int, path string) []step {
	var out []step
	var add func(v *val, name string)
	add = func(v *val, name string) {
		if v != nil && len(v.list) > 0 {
			for _, x := range v.list {
				add(x, name)
			}
			return
		}
		if v != nil && v.lit && v.text == "" && len(v.list) == 0 {
			return
		}
		if v != nil && v.obj != nil && v.obj.cls == nil && v.fn == nil && v.lib == "" { // fastify options
			for _, k := range []string{"onRequest", "preParsing", "preValidation", "preHandler", "beforeHandle", "middleware"} {
				if h := v.obj.get(k); h != nil {
					add(h, k)
				}
			}
			return
		}
		out = append(out, step{h: v, name: name, path: path, at: e.at(c.line(), name)})
	}
	for i := from; i < to && i < len(c.args); i++ {
		name := ""
		if i < len(c.argx) && c.argx[i] != nil {
			name = strings.Trim(dotted(c.argx[i]), "_.")
			if a := c.argx[i]; a.op == xCall && len(a.args) > 0 {
				if s, ok := a.args[0].str(); ok && len(s) < 40 {
					name = strings.TrimSuffix(name, "()") + "(" + s + ")"
				}
			}
		}
		add(c.args[i], name)
	}
	return out
}

func (r *router) add(en *entry) *entry {
	r.list = append(r.list, en)
	return en
}

func (e *ev) mount(r *router, path string, sub *router, at place) {
	if sub == nil || sub == r {
		return
	}
	sub.mounted = true
	r.add(&entry{kind: enMount, path: path, sub: sub, at: at})
}

// routerCall handles methods of routers.
func (e *ev) routerCall(c *callSite) (*val, bool) {
	r := c.recv
	if r == nil {
		if c.fnv != nil && c.fnv.lib == "capture" { // multer: cb(null, value)
			e.caught = argAt(c.args, 1)
			if isTrue(e.caught) {
				e.caughtFacts = e.facts
			} else if pos, _ := e.caught.truthy(); len(pos) > 0 { // cb(null, types.includes(file.mimetype))
				e.caughtFacts = e.facts.and(pos)
			}
			return nil, true
		}
		if c.fnv != nil && c.fnv.lib == "next" {
			e.handArgs, e.handNamed = c.args, c.named
			e.handOver()
			return nil, true
		}
		if c.fnv != nil && c.fnv.guard != nil && c.fnv.fn == nil && len(c.args) > 1 { // jwt({...})(c, next)
			if a := c.args[len(c.args)-1]; a != nil && a.lib == "next" {
				e.grant(c.fnv.guard.facts, c.fnv.guard.name)
				e.handOver()
				return nil, true
			}
		}
		if c.fnv != nil && c.fnv.router != nil {
			return c.fnv, true
		}
		return nil, false
	}
	if r.lib == "multer" { // upload.single("avatar"), upload.array("files", 5)
		return r, true
	}
	if r.lib == "next" { // next.ServeHTTP(w, r), next.handle()
		e.handOver()
		return nil, true
	}
	n := plain(c.name)
	if n == "servehttp" && r.fn != nil && r.fn.fn != nil { // a handler wrapped by hand
		return e.run(r.fn, r.fn.self, c.args, nil), true
	}
	if r.router == nil {
		if e.file.lang == php && (r.lib == "name:Route" || strings.HasSuffix(r.lib, "Facades#Route") || strings.HasSuffix(r.lib, `\Route`)) {
			return e.laravelRoute(c, e.p.laravelTop(e), n), true
		}
		return nil, false
	}
	rt := r.router
	at := e.at(c.line(), c.name)
	a0 := argAt(c.args, 0)
	switch rt.kind {
	case "laravel":
		return e.laravelRoute(c, rt, n), true
	case "drf":
		if n == "register" && len(c.args) >= 1 {
			p := ""
			if a0 != nil && a0.lit {
				p = a0.text
			}
			if v := argAt(c.args, 1); v != nil && v.cls != nil {
				e.viewset(rt, p, v.cls, at)
			} else if v != nil && v.router != nil {
				e.mount(rt, p, v.router, at)
			}
		}
		return r, true
	case "urls":
		return r, true
	}
	if rt.ent != nil {
		if v, ok := e.describe(c, r, n); ok {
			return v, true
		}
	}
	base := rt
	pre := ""
	if rt.kind == "route" { // app.route("/x").get(...)
		base, pre = rt.up, rt.prefix
	}
	pathArg := func(i int) (string, bool) {
		a := argAt(c.args, i)
		if a == nil {
			return "", false
		}
		if a.lit && a.truth == 0 && len(a.list) == 0 {
			return strings.ReplaceAll(a.text, holeMark, "*"), true
		}
		if len(a.list) > 0 && a.list[0] != nil && a.list[0].lit {
			return a.list[0].text, true
		}
		return "", false
	}
	if rt.kind == "aspnet" && rt.ent == nil { // app.MapGroup("/orders").RequireAuthorization()
		switch n {
		case "requireauthorization":
			f := facts{{k: fSignIn, at: at}}
			if len(c.args) > 0 {
				f = append(f, fact{k: fRole, at: at})
			}
			rt.list = append(rt.list, &entry{kind: enUse, steps: []step{{h: &val{guard: &guard{name: c.name, facts: f}}, name: c.name, at: at}}, any: true, at: at})
			return r, true
		case "allowanonymous", "withtags", "withopenapi", "addendpointfilter", "requirecors", "requireratelimiting", "withgroupname", "withmetadata", "disableantiforgery":
			return r, true
		}
	}
	if (n == "decorate" || n == "decorateroute") && len(c.args) >= 2 && a0 != nil && a0.lit { // fastify
		if c.args[1] != nil {
			if e.p.deco == nil {
				e.p.deco = map[string]*val{}
			}
			e.p.deco[a0.text] = c.args[1]
		}
		return r, true
	}
	if m, ok := httpVerbs[n]; ok && !(n == "map" && base.kind != "aspnet") && !(n == "query" && base.kind != "hono") {
		i, p := 0, pre
		if rt.kind != "route" {
			s, ok := pathArg(0)
			if !ok {
				if len(c.args) < 2 || a0 == nil || a0.fn != nil {
					return r, true
				}
				s = "*"
			}
			i, p = 1, s
			if s2, ok := pathArg(1); ok && base.kind == "koa" && len(c.args) > 2 { // a name first
				i, p = 2, s2
			}
		}
		if len(c.args) <= i {
			return nil, true // app.get("setting")
		}
		en := &entry{kind: enRoute, method: m, path: p, at: at}
		if base.kind == "echo" { // the handler comes first
			st := e.stepsOf(c, i, len(c.args), "")
			if len(st) > 0 {
				en.h, en.steps = st[0], st[1:]
			}
		} else {
			e.handlerOf(en, c, i, len(c.args))
		}
		base.add(en)
		if rt.kind == "route" {
			return r, true
		}
		if base.kind == "chi" || base.kind == "aspnet" || base.kind == "gin" || base.kind == "echo" || base.kind == "fiber" {
			return &val{router: &router{kind: base.kind, ent: en, up: base}}, true
		}
		return r, true
	}
	switch n {
	case "handle", "handlefunc", "method", "methodfunc", "add", "match", "on", "maproute", "mapmethods", "handlerfunc", "handler":
		m, i := "ANY", 0
		if s, ok := pathArg(0); ok {
			if n == "method" || n == "methodfunc" || n == "add" || n == "on" || (n == "handle" || n == "handler" || n == "handlerfunc") && base.kind != "chi" || (n == "handle" || n == "handler") && len(c.args) >= 3 {
				if s2, ok := pathArg(1); ok {
					m, s, i = strings.ToUpper(s), s2, 1
				}
			} else if n == "mapmethods" {
				i = 1
			}
			if j := strings.IndexByte(s, ' '); j > 0 { // "GET /orders/{id}"
				m, s = s[:j], strings.TrimSpace(s[j:])
			}
			en := &entry{kind: enRoute, method: m, path: s, at: at}
			if sub := argAt(c.args, i+1); sub != nil && sub.router != nil {
				e.mount(base, s, sub.router, at)
				return r, true
			}
			e.handlerOf(en, c, i+1, len(c.args))
			if e.isStatic(en, s) {
				return r, true
			}
			base.add(en)
			return &val{router: &router{kind: base.kind, ent: en, up: base}}, true
		}
	case "route":
		s, _ := pathArg(0)
		if a := argAt(c.args, 1); a != nil {
			if a.router != nil { // hono: app.route("/x", sub)
				e.mount(base, s, a.router, at)
				return r, true
			}
			if a.fn != nil { // chi: r.Route("/x", func(r chi.Router) {...})
				sub := &router{kind: base.kind, prefix: "", at: at}
				e.mount(base, s, sub, at)
				e.fill(a.fn, sub)
				return r, true
			}
		}
		if a0 != nil && a0.obj != nil { // fastify.route({method, url, handler})
			en := &entry{kind: enRoute, method: "ANY", at: at}
			if m := a0.obj.get("method"); m != nil {
				if m.lit {
					en.method = strings.ToUpper(m.text)
				} else if len(m.list) > 0 && m.list[0] != nil {
					en.method = strings.ToUpper(m.list[len(m.list)-1].text)
				}
			}
			for _, k := range []string{"url", "path"} {
				if u := a0.obj.get(k); u != nil && u.lit {
					en.path = u.text
				}
			}
			cc := *c
			en.steps = e.stepsOf(&cc, 0, 1, "")
			for _, k := range []string{"handler", "handle"} {
				if h := a0.obj.get(k); h != nil {
					en.h = step{h: h, name: "handler", at: at}
				}
			}
			base.add(en)
			return r, true
		}
		return &val{router: &router{kind: "route", prefix: s, up: base}}, true
	case "use", "usefunc", "useglobalguards", "before", "interceptors", "guard", "with":
		i, p := 0, pre
		if s, ok := pathArg(0); ok {
			i, p = 1, s
		}
		if n == "with" {
			sub := &router{kind: base.kind, at: at}
			for _, st := range e.stepsOf(c, 0, len(c.args), "") {
				sub.add(&entry{kind: enUse, steps: []step{st}, at: at})
			}
			e.mount(base, "", sub, at)
			return &val{router: sub}, true
		}
		for _, st := range e.stepsOf(c, i, len(c.args), "") {
			if st.h != nil && st.h.router != nil {
				e.mount(base, p, st.h.router, at)
				continue
			}
			if st.h != nil && st.h.lib == "static" {
				e.p.public(st.h.text)
				continue
			}
			st.path = p
			base.add(&entry{kind: enUse, path: p, steps: []step{st}, at: at, any: n == "useglobalguards"})
		}
		return r, true
	case "addhook":
		if len(c.args) >= 2 && a0 != nil && a0.lit && hasAny(plain(a0.text), "onrequest", "prehandler", "prevalidation", "preparsing") {
			for _, st := range e.stepsOf(c, 1, len(c.args), "") {
				base.add(&entry{kind: enUse, steps: []step{st}, any: true, at: at})
			}
		}
		return r, true
	case "param":
		if a0 != nil && a0.lit && len(c.args) > 1 {
			for _, st := range e.stepsOf(c, 1, len(c.args), "") {
				st.param = a0.text
				base.add(&entry{kind: enUse, steps: []step{st}, any: true, at: at})
			}
		}
		return r, true
	case "mount", "register", "registerblueprint", "includerouter", "addrouter", "registerrouter", "registermodule", "mapgroup", "group", "basepath", "prefix", "blueprint", "pathprefix", "subrouter", "addnamespace", "nest":
		return e.nest(c, r, base, n, at, pathArg)
	case "addurlrule":
		s, _ := pathArg(0)
		h := c.named["view_func"]
		if h == nil {
			h = argAt(c.args, 2)
		}
		en := &entry{kind: enRoute, method: methodsOf(c.named["methods"], "GET"), path: s, at: at, h: step{h: h, name: "view", at: at}}
		if h != nil && h.cls != nil {
			e.p.methodView(base, s, h.cls, h, at)
			return r, true
		}
		base.add(e.wrapped(en))
		return r, true
	case "addresource":
		if a0 != nil && a0.cls != nil {
			for i := 1; i < len(c.args); i++ {
				if s, ok := pathArg(i); ok {
					e.p.methodView(base, s, a0.cls, nil, at)
				}
			}
		}
		return r, true
	case "addget", "addpost", "addput", "addpatch", "adddelete", "addview": // aiohttp
		if s, _ := pathArg(0); base.kind == "flask" && len(c.args) > 1 {
			m := strings.ToUpper(strings.TrimPrefix(n, "add"))
			if m == "VIEW" {
				m = "ANY"
			}
			base.add(e.wrapped(&entry{kind: enRoute, method: m, path: s, at: at, h: step{h: c.args[1], name: "endpoint", at: at}}))
		}
		return r, true
	case "addroutes":
		for _, x := range a0.listOrNil() {
			if x != nil && x.router != nil {
				e.mount(base, "", x.router, at)
			}
		}
		if a0 != nil && a0.router != nil {
			e.mount(base, "", a0.router, at)
		}
		return r, true
	case "addapiroute", "addroute":
		if m := argAt(c.args, 0); len(c.args) > 2 && m != nil && m.lit && (m.text == "*" || httpVerbs[strings.ToLower(m.text)] != "") {
			s, _ := pathArg(1) // add_route("GET", "/orders", orders) of aiohttp
			m := strings.ToUpper(m.text)
			if m == "*" {
				m = "ANY"
			}
			base.add(e.wrapped(&entry{kind: enRoute, method: m, path: s, at: at, h: step{h: c.args[2], name: "endpoint", at: at}}))
			return r, true
		}
		s, _ := pathArg(0)
		if h := argAt(c.args, 1); h != nil {
			base.add(e.wrapped(&entry{kind: enRoute, method: methodsOf(c.named["methods"], "GET"), path: s, at: at, h: step{h: h, name: "endpoint", at: at}}))
		}
		return r, true
	case "beforerequest", "beforeapprequest":
		for _, st := range e.stepsOf(c, 0, 1, "") {
			base.add(&entry{kind: enUse, steps: []step{st}, any: true, at: at})
		}
		return r, true
	case "initapp":
		if a0 != nil && a0.router != nil {
			e.mount(a0.router, "", base, at)
		}
		return r, true
	case "openapi":
		if a0 != nil && a0.obj != nil && len(c.args) >= 2 {
			en := &entry{kind: enRoute, method: "ANY", at: at}
			if m := a0.obj.get("method"); m != nil {
				en.method = strings.ToUpper(m.text)
			}
			if m := a0.obj.get("path"); m != nil {
				en.path = m.text
			}
			if m := a0.obj.get("middleware"); m != nil {
				en.steps = append(en.steps, step{h: m, name: "middleware", at: at})
			}
			en.h = step{h: c.args[1], name: "handler", at: at}
			base.add(en)
		}
		return r, true
	case "static", "staticfs", "servestatic", "servefiles", "staticfile":
		if a := argAt(c.args, 1); a != nil && a.lit {
			e.p.public(a.text)
		}
		return r, true
	case "useauthentication", "useauthorization", "usecors", "userouting":
		return r, true
	case "useantiforgery":
		e.p.setup.csrf = at
		return r, true
	case "mapcontrollers", "mapcontrollerroute", "mapdefaultcontrollerroute", "maprazorpages", "mapblazorhub", "maphub", "mapfallbacktofile":
		en := &entry{at: at}
		if n == "mapcontrollers" || n == "mapcontrollerroute" || n == "mapdefaultcontrollerroute" {
			e.p.aspAll = en
		}
		return &val{router: &router{kind: base.kind, ent: en, up: base}}, true
	}
	return r, true
}

// handlerOf reads "check, check, handler".
func (e *ev) handlerOf(en *entry, c *callSite, from, to int) {
	st := e.stepsOf(c, from, to, "")
	// An options object may follow the handler or come before it.
	for i := from; i < to && i < len(c.args); i++ {
		if a := c.args[i]; a != nil && a.obj != nil && a.obj.cls == nil {
			if h := a.obj.get("handler"); h != nil {
				st = append(st, step{h: h, name: "handler", at: en.at})
			}
		}
	}
	if len(st) == 0 {
		return
	}
	n := len(st) - 1
	// router.get(path, handler, guard.check(...)): what follows the handler
	// is never reached.
	if e.file.lang == js && n > 0 && !st[n].project() {
		for i := n - 1; i >= 0; i-- {
			if st[i].project() {
				if f := st[i].h.fn.fn; len(f.params) == 2 && plain(f.params[1].name) != "next" { // it cannot hand the request on
					en.late, n = st[i+1:], i
				}
				break
			}
		}
	}
	en.h, en.steps = st[n], st[:n]
}

// project: the step is a function of the project itself.
func (st step) project() bool { return st.h != nil && st.h.fn != nil && st.h.fn.fn != nil }

func (e *ev) isStatic(en *entry, path string) bool {
	return en.h.h != nil && en.h.h.lib == "static"
}

// public notes a folder that is served to everybody.
func (p *project) public(dir string) {
	dir = strings.Trim(strings.ReplaceAll(strings.ReplaceAll(dir, holeMark, ""), `\`, "/"), "./ ")
	if dir != "" {
		p.served = append(p.served, dir)
	}
}

// fill runs a function that adds routes to the router it is given.
func (e *ev) fill(k *closure, sub *router) {
	args := make([]*val, len(k.fn.params))
	set := false
	for i, p := range k.fn.params {
		if !set && (i == 0 || routerParam(p)) {
			args[i] = &val{router: sub}
			set = true
		}
	}
	if len(args) == 0 {
		args = []*val{{router: sub}}
	}
	save := e.router
	e.router = sub
	e.p.ran(k.fn)
	e.run(k, nil, args, nil)
	e.dead = false
	e.router = save
}

func (e *ev) nest(c *callSite, r *val, base *router, n string, at place, pathArg func(int) (string, bool)) (*val, bool) {
	s, hasPath := pathArg(0)
	switch n {
	case "prefix", "basepath", "pathprefix":
		if n == "prefix" {
			base.prefix = s
			return r, true
		}
		sub := &router{kind: base.kind, at: at}
		e.mount(base, s, sub, at)
		return &val{router: sub}, true
	case "subrouter":
		return r, true
	}
	for _, k := range []string{"url_prefix", "prefix"} {
		if v := c.named[k]; v != nil && v.lit {
			s = v.text
		}
	}
	for _, a := range c.args {
		if a != nil && a.obj != nil {
			if v := a.obj.get("prefix"); v != nil && v.lit {
				s = v.text
			}
		}
	}
	sub := &router{kind: base.kind, at: at}
	for _, d := range c.named["dependencies"].listOrNil() {
		sub.add(&entry{kind: enUse, steps: []step{{h: d, name: "dependency", at: at}}, any: true, at: at})
	}
	from := 0
	if hasPath {
		from = 1
	}
	var filled bool
	for i := from; i < len(c.args); i++ {
		a := c.args[i]
		switch {
		case a == nil:
		case a.router != nil:
			e.mount(sub, "", a.router, at)
			filled = true
		case strings.HasPrefix(a.lib, "file:"): // include_router(orders) with the module
			if f := e.p.byPath[a.lib[5:]]; f != nil {
				if v := e.p.export(f, "router"); v != nil && v.router != nil {
					e.mount(sub, "", v.router, at)
					filled = true
				}
			}
		case a.fn != nil && a.lib == "flat" && n == "register":
			e.fill(a.fn, base)
			return r, true
		case a.fn != nil && i == len(c.args)-1 && (base.kind != "gin" && base.kind != "echo" && base.kind != "fiber"), a.fn != nil && n == "register":
			e.mount(base, s, sub, at)
			filled = true
			e.fill(a.fn, sub)
			return r, true
		case a.fn != nil || a.guard != nil || a.lib != "":
			for _, st := range e.stepsOf(c, i, i+1, "") {
				sub.add(&entry{kind: enUse, steps: []step{st}, at: at})
			}
		case a.obj != nil:
			if a.obj.cls == nil { // elysia: guard({beforeHandle})
				for _, st := range e.stepsOf(c, i, i+1, "") {
					sub.add(&entry{kind: enUse, steps: []step{st}, at: at})
				}
			}
		}
	}
	_ = filled
	e.mount(base, s, sub, at)
	if n == "mapgroup" || n == "group" {
		return &val{router: sub}, true
	}
	return r, true
}

// describe handles what follows a route: .Methods("GET"),
// .RequireAuthorization("Admin"), .AllowAnonymous().
func (e *ev) describe(c *callSite, r *val, n string) (*val, bool) {
	en := r.router.ent
	at := e.at(c.line(), c.name)
	switch n {
	case "methods":
		if a := argAt(c.args, 0); a != nil {
			if a.lit {
				en.method = strings.ToUpper(a.text)
			}
			for _, x := range c.args {
				if x != nil && x.lit && x.text != "GET" && x.text != "HEAD" && x.text != "OPTIONS" {
					en.method = strings.ToUpper(x.text)
				}
			}
		}
		return r, true
	case "requireauthorization":
		f := facts{{k: fSignIn, at: at}}
		if len(c.args) > 0 {
			f = append(f, fact{k: fRole, at: at})
		}
		en.steps = append(en.steps, step{h: &val{guard: &guard{name: c.name, facts: f}}, name: c.name, at: at})
		return r, true
	case "allowanonymous":
		en.anon = true
		return r, true
	case "disableantiforgery":
		return r, true
	case "name", "withname", "withtags", "produces", "withopenapi", "withsummary", "withdescription", "queries", "headers", "schemes", "accepts", "producesproblem", "producesvalidationproblem", "requirecors", "requireratelimiting", "host", "cacheoutput", "withmetadata", "withgroupname", "withdisplayname":
		return r, true
	case "addendpointfilter":
		return r, true
	}
	return nil, false
}

func methodsOf(v *val, def string) string {
	out := ""
	for _, m := range v.listOrNil() {
		if m != nil && m.lit {
			u := strings.ToUpper(m.text)
			if out == "" || u != "GET" && u != "HEAD" && u != "OPTIONS" {
				if out != "" && out != "GET" && out != "HEAD" && out != u {
					u = out + "|" + u
				}
				out = u
			}
		}
	}
	if v != nil && v.lit && v.text != "" {
		out = strings.ToUpper(v.text)
	}
	if out == "" {
		return def
	}
	return out
}

// routerParam: a parameter that takes a router.
func routerParam(p param) bool {
	switch lastName(strings.TrimLeft(p.typ, "*")) {
	case "Engine", "RouterGroup", "IRouter", "IRoutes", "Router", "Mux", "Echo", "Group", "Express", "Application", "FastifyInstance", "Hono", "App", "ServeMux", "IEndpointRouteBuilder", "WebApplication", "RouteGroupBuilder", "Flask", "FastAPI", "APIRouter", "Koa", "INestApplication", "Blueprint":
		return true
	}
	if p.typ != "" && p.typ != "any" {
		return false
	}
	switch plain(p.name) {
	case "app", "router", "server", "fastify", "api", "express", "expressapp", "route", "routes", "instance":
		return true
	}
	return false
}

func routerKind(p param, f *file) string {
	switch f.lang {
	case golang:
		t := p.typ
		switch {
		case strings.Contains(t, "gin."):
			return "gin"
		case strings.Contains(t, "echo."):
			return "echo"
		case strings.Contains(t, "fiber."):
			return "fiber"
		case strings.Contains(t, "chi.") || strings.Contains(t, "mux.") || strings.Contains(t, "ServeMux"):
			return "chi"
		}
		return ""
	case cs:
		return "aspnet"
	case py:
		if strings.Contains(p.typ, "FastAPI") || strings.Contains(p.typ, "APIRouter") {
			return "fastapi"
		}
		return "flask"
	}
	n := plain(p.name)
	if n == "fastify" || n == "instance" || strings.Contains(p.typ, "Fastify") {
		return "fastify"
	}
	return "express"
}

// decorate handles Python decorators that make a function a route or a
// check: @app.route("/x"), @bp.before_request.
func (e *ev) decorate(f *fn, s *scope) {
	for i, d := range f.decos {
		j := strings.LastIndexByte(d.name, '.')
		if j < 0 {
			continue
		}
		recv := e.eval(dottedExpr(d.name[:j], d.line), s)
		if recv == nil || recv.router == nil {
			continue
		}
		rt := recv.router
		name := plain(d.name[j+1:])
		h := step{h: &val{fn: &closure{fn: f, env: s}, line: f.line}, name: f.name, at: place{f.file, f.line, f.name}}
		c := &callSite{x: &expr{op: xCall, line: d.line, args: d.args}, s: s, argx: d.args}
		e.arguments(c)
		m, ok := httpVerbs[name]
		switch {
		case ok, name == "route", name == "apiroute", name == "operation":
			p := ""
			if a := argAt(c.args, 0); a != nil && a.lit {
				p = a.text
			}
			for _, k := range []string{"path", "rule"} {
				if v := c.named[k]; v != nil && v.lit {
					p = v.text
				}
			}
			if !ok {
				m = methodsOf(c.named["methods"], "GET")
			}
			en := &entry{kind: enRoute, method: m, path: p, at: place{f.file, d.line, f.name}, h: h}
			for _, k := range []string{"dependencies", "auth"} {
				if v := c.named[k]; v != nil {
					ds := v.list
					if k == "auth" {
						ds = []*val{v}
					}
					for _, x := range ds {
						en.steps = append(en.steps, step{h: x, name: k, at: en.at})
					}
				}
			}
			for k, x := range f.decos {
				if k == i || strings.HasPrefix(x.name, d.name[:j+1]) {
					continue
				}
				st := step{h: e.decoValue(x, s), name: x.name, at: place{f.file, x.line, x.name}}
				if k > i {
					en.steps = append(en.steps, st)
				} else {
					en.late = append(en.late, st)
				}
			}
			rt.add(en)
		case name == "beforerequest" || name == "beforeapprequest" || name == "middleware" || name == "onrequest":
			rt.add(&entry{kind: enUse, steps: []step{h}, any: true, at: h.at})
		}
	}
}

// wrapped adds the decorators of a Python function that is registered by its
// name: add_url_rule("/orders", view_func=orders).
func (e *ev) wrapped(en *entry) *entry {
	h := en.h.h
	if h == nil || h.fn == nil || h.fn.fn == nil || h.fn.fn.file == nil || h.fn.fn.file.lang != py {
		return en
	}
	f := h.fn.fn
	save := e.file
	e.file = f.file
	s := e.p.module(f.file).scope
	for _, x := range f.decos {
		en.steps = append(en.steps, step{h: e.decoValue(x, s), name: x.name, at: place{f.file, x.line, x.name}})
	}
	e.file = save
	return en
}

// decoValue gives the function behind a decorator, called with its
// arguments when it has some.
func (e *ev) decoValue(d *deco, s *scope) *val {
	x := dottedExpr(d.name, d.line)
	if d.args == nil && !d.called() {
		return e.eval(x, s)
	}
	v := e.eval(&expr{op: xCall, x: x, args: d.args, line: d.line}, s)
	e.dead = false
	return v
}

func (d *deco) called() bool { return len(d.args) > 0 }

func dottedExpr(n string, line int32) *expr {
	ps := strings.Split(n, ".")
	x := &expr{op: xIdent, name: ps[0], line: line}
	for _, p := range ps[1:] {
		x = &expr{op: xMember, x: x, name: p, line: line}
	}
	return x
}

// frameworkCall handles functions of web frameworks that are not methods of
// a router.
func (e *ev) frameworkCall(c *callSite, full string) (*val, bool) {
	at := e.at(c.line(), c.name)
	a0 := argAt(c.args, 0)
	guarded := func(k ...factKind) *val {
		var f facts
		for _, x := range k {
			f = append(f, fact{k: x, at: at})
		}
		return &val{guard: &guard{name: c.name, facts: f}, line: c.line()}
	}
	switch full {
	case "express#static", "koa-static", "serve-static", "@fastify/static", "hono/serve-static#serveStatic":
		if a0 != nil && a0.lit {
			return &val{lib: "static", text: a0.text}, true
		}
		return &val{lib: "static"}, true
	case "net/http#FileServer", "net/http#StripPrefix":
		for _, a := range c.args {
			if a != nil && a.lib == "static" {
				return a, true
			}
		}
		return &val{lib: "static", text: strings.TrimSpace(textOf(a0))}, true
	case "net/http#Dir":
		return &val{lib: "static", text: textOf(a0)}, true
	case "net/http#HandlerFunc":
		if a0 != nil {
			return a0, true
		}
	case "context#WithValue": // context.WithValue(r.Context(), userKey, id)
		if a0 != nil && a0.lib == "request" && len(c.args) == 3 {
			key := textOf(c.args[1])
			if k := keyName(c.argx[1]); k != "" {
				key = k
			}
			e.setMember(&val{lib: "locals"}, key, c.args[2], c.x, c.s)
			return a0, true
		}
	case "net/http#HandleFunc", "net/http#Handle":
		cc := *c
		if e.p.goMux == nil {
			e.p.goMux = &router{kind: "chi", at: at}
			e.p.routers = append(e.p.routers, e.p.goMux)
		}
		cc.recv = &val{router: e.p.goMux}
		return e.routerCall(&cc)
	case "net/http#ListenAndServe":
		return nil, true
	case "github.com/gorilla/mux#Vars", "github.com/julienschmidt/httprouter#ParamsFromContext":
		return e.part(srcPath, ""), true
	case "github.com/go-chi/chi#URLParam", "github.com/go-chi/chi/v5#URLParam":
		return &val{src: srcPath, key: textOf(argAt(c.args, 1)), line: c.line()}, true
	case "gorm.io/gorm#Expr", "github.com/jinzhu/gorm#Expr":
		return sqlExpr(c), true
	case "net/http#MaxBytesReader": // http.MaxBytesReader(w, r.Body, 1<<20)
		if b := argAt(c.args, 1); b != nil {
			return b, true
		}
	case "encoding/json#NewDecoder", "io#ReadAll", "io/ioutil#ReadAll", "io#LimitReader", "io#NopCloser", "bufio#NewReader", "github.com/goccy/go-json#NewDecoder", "github.com/bytedance/sonic#NewDecoder", "encoding/xml#NewDecoder":
		if a0 != nil {
			return a0, true
		}
	case "github.com/go-chi/render#DecodeJSON", "github.com/go-chi/render#Decode", "github.com/go-chi/render#Bind", "github.com/go-chi/render#DecodeForm":
		if a0 != nil && len(c.argx) > 1 {
			e.bindTo(c.argx[1], srcBody, c.s)
		}
		return &val{err: true}, true
	case "encoding/json#Unmarshal":
		if a0 != nil && a0.request() != nil && len(c.argx) > 1 {
			e.bindTo(c.argx[1], srcBody, c.s)
		}
		return &val{err: true}, true
	case "encoding/json#NewEncoder":
		return &val{lib: "encoder"}, true
	case "fastapi#Depends", "fastapi#Security", "fastapi.params#Depends":
		if a0 == nil {
			return nil, true
		}
		return &val{lib: "depends", fn: a0.fn, cls: a0.cls, obj: a0.obj, guard: a0.guard, parts: []*val{a0}, line: c.line(), text: lastName(dotted(argx(c, 0)))}, true
	case "fastapi#Form", "fastapi#Body", "fastapi#File", "fastapi#Header", "fastapi#Cookie", "fastapi#Query", "fastapi#Path", "ninja#Form", "ninja#File", "ninja#Query", "ninja#Body":
		return &val{lib: "param", text: strings.ToLower(c.name)}, true
	case "fastapi.security#OAuth2PasswordBearer", "fastapi.security#HTTPBearer", "fastapi.security#APIKeyHeader", "fastapi.security#OAuth2AuthorizationCodeBearer", "fastapi.security.api_key#APIKeyHeader", "fastapi.security#APIKeyCookie", "fastapi.security#APIKeyQuery", "fastapi.security#HTTPBasic":
		k := "authorization"
		if v := c.named["name"]; v != nil && v.lit {
			k = v.text
		}
		s := srcHeader
		if strings.HasSuffix(c.name, "Cookie") {
			s = srcCookie
		}
		return &val{lib: "extract", src: s, key: k}, true
	case "flask_restful#Api", "flask_restx#Api", "flask_smorest#Api", "flask_restx#Namespace", "flask_smorest#Blueprint", "flask_restplus#Api", "flask_restplus#Namespace":
		v := e.makeRouter("flask", c)
		if a0 != nil && a0.router != nil {
			e.mount(a0.router, "", v.router, at)
		} else if a0 != nil && a0.lit && c.name == "Namespace" {
			v.router.prefix = "/" + a0.text
		}
		return v, true
	case "aiohttp.web#get", "aiohttp.web#post", "aiohttp.web#put", "aiohttp.web#patch", "aiohttp.web#delete", "aiohttp.web#view": // entries of a list of routes
		if a0 == nil || !a0.lit || len(c.args) < 2 {
			return nil, false
		}
		m := strings.ToUpper(c.name)
		if m == "VIEW" {
			m = "ANY"
		}
		one := &router{kind: "flask", at: at}
		one.add(e.wrapped(&entry{kind: enRoute, method: m, path: a0.text, at: at, h: step{h: c.args[1], name: "endpoint", at: at}}))
		return &val{router: one, line: c.line()}, true
	case "flask_wtf.csrf#CSRFProtect", "flask_wtf#CSRFProtect", "flask_seasurf#SeaSurf":
		e.p.setup.csrf = at
		return &val{lib: "csrf"}, true
	case "django.urls#path", "django.urls#re_path", "django.conf.urls#url", "django.urls#url":
		return e.djangoPath(c, at), true
	case "django.urls#include", "django.conf.urls#include":
		if a0 != nil && a0.lit {
			if f := e.p.resolve(e.file, a0.text); f != nil {
				if v := e.p.export(f, "urlpatterns"); v != nil {
					return v, true
				}
			}
			return nil, true
		}
		if a0 != nil && len(a0.list) > 0 && a0.list[0] != nil && len(a0.list[0].list) > 0 {
			return a0.list[0], true
		}
		return a0, true
	case "passport#authenticate", "passport.authenticate":
		return e.passport(c, at), true
	case "@nestjs/passport#AuthGuard":
		return guarded(fSignIn), true
	case "express-jwt", "express-jwt#expressjwt", "express-jwt#jwt", "koa-jwt", "hono/jwt#jwt", "hono/bearer-auth#bearerAuth", "hono/basic-auth#basicAuth", "express-basic-auth", "express-oauth2-jwt-bearer#auth", "@clerk/express#requireAuth", "@clerk/clerk-sdk-node#ClerkExpressRequireAuth", "express-openid-connect#requiresAuth", "connect-ensure-login#ensureLoggedIn", "aws-jwt-verify":
		if a0.objGet("credentialsRequired") != nil && isFalse(a0.objGet("credentialsRequired")) || isTrue(a0.objGet("passthrough")) {
			return &val{lib: "optional"}, true
		}
		if a0.objHas("token") && !a0.objHas("verifyToken") || a0.objHas("password") || a0.objHas("users") {
			return guarded(fSignIn, fRole, fAuthz), true // one secret for whoever runs the application
		}
		return guarded(fSignIn), true
	case "@clerk/express#clerkMiddleware", "@clerk/clerk-sdk-node#ClerkExpressWithAuth", "express-openid-connect#auth":
		return &val{lib: "optional"}, true
	case "csurf", "csrf-csrf#doubleCsrf", "lusca#csrf", "lusca", "tiny-csrf", "csrf-sync#csrfSync", "hono/csrf#csrf", "koa-csrf", "@dr.pogodin/csurf", "@fastify/csrf-protection", "github.com/gorilla/csrf#Protect", "github.com/justinas/nosurf#New":
		e.p.setup.csrf = at
		return guarded(fCSRF), true
	case "multer":
		return e.multer(c), true
	case "multer#diskStorage":
		return &val{lib: "storage", obj: objOf(a0), line: c.line()}, true
	case "multer#memoryStorage":
		return &val{lib: "memory"}, true
	case "fastify-plugin", "fastify-plugin#fastifyPlugin": // it shares its hooks with the application around it
		if a0 != nil && a0.fn != nil {
			v := *a0
			v.lib = "flat"
			return &v, true
		}
		return a0, a0 != nil
	case "express-async-handler", "express-async-errors", "async-middleware#wrap", "functools#wraps", "react#cache", "http-proxy-middleware#createProxyMiddleware":
		if a0 != nil {
			return a0, true
		}
	case "graphql-shield#shield", "graphql-shield#rule", "graphql-shield#and":
		e.p.shield = true
		return &val{lib: "shield"}, true
	case "next-auth", "next-auth#default":
		return &val{obj: &object{fields: map[string]*val{"auth": {lib: "mod:next-auth#auth"}, "handlers": {}, "signIn": {}, "signOut": {}}, order: []string{"auth", "handlers", "signIn", "signOut"}}}, true
	case "@trpc/server#initTRPC.create", "@trpc/server#initTRPC.context", "@trpc/server#initTRPC.context.create":
		return &val{lib: "trpc"}, true
	case "next/cache#unstable_cache":
		return a0, true
	}
	return nil, false
}

func objOf(v *val) *object {
	if v == nil {
		return nil
	}
	return v.obj
}

func textOf(v *val) string {
	if v == nil {
		return ""
	}
	return v.text
}

func argx(c *callSite, i int) *expr {
	if i < len(c.argx) {
		return c.argx[i]
	}
	return nil
}

func (e *ev) passport(c *callSite, at place) *val {
	name := ""
	if a := argAt(c.args, 0); a != nil {
		name = textOf(a)
		if len(a.list) > 0 {
			name = textOf(a.list[0])
		}
	}
	f := facts{{k: fSignIn, at: at}}
	if hasAny(plain(name), "local", "login", "ldap") {
		f = append(f, fact{k: fProof, key: "password", at: at})
	}
	v := &val{guard: &guard{name: "passport." + name, facts: f}, line: c.line()}
	if name == "anonymous" {
		return &val{lib: "optional"}
	}
	if k := c.callbacks(); len(k) > 0 { // authenticate("jwt", (err, user) => ...)(req, res, next)
		v = &val{fn: &closure{fn: k[0].fn, env: k[0].env, self: k[0].self}, lib: "passport"}
		pos := facts{{k: fSignIn, at: at}}
		v.pos = nil
		return &val{lib: "passport-callback", fn: v.fn, pos: pos}
	}
	return v
}

// multer reads how uploads are named and filtered.
func (e *ev) multer(c *callSite) *val {
	v := &val{lib: "multer", line: c.line(), obj: &object{}}
	if o := objOf(argAt(c.args, 0)); o != nil {
		v.obj = o
	}
	return v
}

// uploadStep runs a multer middleware: the file is stored before the
// handler starts.
func (e *ev) uploadStep(m *val, field string, line int32) {
	cfg := m.obj
	u := &upload{line: m.line}
	f := &val{src: srcFile, key: field, file: u, line: line}
	base := e.facts
	capture := func(k *closure) *val {
		if k == nil || k.fn == nil {
			return nil
		}
		e.caught = nil
		e.run(k, nil, []*val{e.request(), f, {lib: "capture"}}, nil)
		e.dead = false
		return e.caught
	}
	var typed facts
	if k := cfg.get("fileFilter"); k != nil && k.fn != nil {
		e.caughtFacts = nil
		capture(k.fn)
		typed = e.caughtFacts
	}
	e.facts = base.and(typed)
	var dir, name *val
	if s := cfg.get("storage"); s != nil && s.lib == "storage" && s.obj != nil {
		if d := s.obj.get("destination"); d != nil {
			if d.fn != nil {
				dir = capture(d.fn)
			} else {
				dir = d
			}
		}
		if n := s.obj.get("filename"); n != nil && n.fn != nil {
			save := e.facts
			name = capture(n.fn)
			e.facts = save
		}
	} else if d := cfg.get("dest"); d != nil {
		dir = d
	}
	if name != nil {
		ev := e.add(evUpload, m.line, "multer", concat(dir, text("/"), name), f)
		ev.up = u
	}
	e.attrs["file"] = f
	e.attrs["files"] = &val{src: srcFile, whole: true}
	e.typedUpload = typed.has(fType)
}
