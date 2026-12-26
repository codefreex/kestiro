// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package access

import (
	"path"
	"slices"
	"strings"
)

// Laravel routes, WordPress hooks and plain PHP pages.

// laravelFile is the router of a routes file.
func (p *project) laravelFile(f *file) *router {
	if r := p.laravel[f]; r != nil {
		return r
	}
	r := &router{kind: "laravel", at: place{f, 1, "routes"}}
	if path.Base(f.path) == "api.php" {
		r.prefix = "/api"
	}
	if p.laravel == nil {
		p.laravel = map[*file]*router{}
	}
	p.laravel[f] = r
	p.routers = append(p.routers, r)
	return r
}

func (p *project) laravelTop(e *ev) *router {
	if e.router != nil && e.router.kind == "laravel" {
		return e.router
	}
	return p.laravelFile(e.file)
}

func words2(v *val) []string {
	var out []string
	for _, x := range flatten([]*val{v}) {
		switch {
		case x == nil:
		case x.lit && x.text != "":
			out = append(out, x.text)
		case x.cls != nil:
			out = append(out, x.cls.name)
		case strings.HasPrefix(x.lib, "name:"):
			out = append(out, x.lib[5:])
		}
	}
	return out
}

func (e *ev) laravelSteps(c *callSite, from int) []step {
	var out []step
	at := e.at(c.line(), c.name)
	for i := from; i < len(c.args); i++ {
		for _, x := range flatten([]*val{c.args[i]}) {
			if x == nil {
				continue
			}
			st := step{h: x, at: at}
			switch {
			case x.lit:
				st.name, st.h = x.text, e.p.alias(x.text, e.file)
			case x.cls != nil:
				st.name = x.cls.name
			case strings.HasPrefix(x.lib, "name:"):
				st.name = x.lib[5:]
			default:
				st.name = lastPart(strings.ReplaceAll(x.lib, "#", "."))
			}
			st.at.name = st.name
			out = append(out, st)
		}
	}
	return out
}

// alias finds the class a middleware name stands for.
func (p *project) alias(name string, f *file) *val {
	if p.aliases == nil {
		p.aliases = map[string]string{}
		for _, g := range p.files {
			if g.lang != php {
				continue
			}
			for _, c := range g.classes {
				for _, fl := range c.fields {
					if fl.name == "routeMiddleware" || fl.name == "middlewareAliases" {
						p.aliasList(fl.init)
					}
				}
			}
			if strings.HasSuffix(g.path, "bootstrap/app.php") {
				walkStmts(g.top, true, func(x *expr) bool {
					if _, n := callee(x); n == "alias" {
						p.aliasList(arg(x, 0))
					}
					return true
				})
			}
		}
	}
	n := name
	if i := strings.IndexByte(n, ':'); i > 0 {
		n = n[:i]
	}
	if c := p.aliases[n]; c != "" {
		if k := p.class(c, f); k != nil && p.method(k, "handle") != nil {
			return &val{cls: k}
		}
	}
	return nil
}

func (p *project) aliasList(x *expr) {
	if x == nil {
		return
	}
	for _, a := range x.args {
		if a == nil || a.op != xPair && a.op != xNamed || len(a.args) == 0 {
			continue
		}
		k := a.name
		if k == "" {
			k, _ = a.x.str()
		}
		v := strings.TrimSuffix(dotted(a.args[0]), ".class")
		p.aliases[k] = lastName(v)
	}
}

// controllerOf turns [OrderController::class, "show"], "OrderController@show"
// and an invokable class into the class and its method.
func (e *ev) controllerOf(v *val, rt *router) (*class, string) {
	if v == nil {
		return nil, ""
	}
	find := func(n string) *class { return e.p.class(lastName(strings.ReplaceAll(n, `\`, ".")), e.file) }
	if len(v.list) == 2 {
		var c *class
		if a := v.list[0]; a != nil {
			if c = a.cls; c == nil && a.lit {
				c = find(a.text)
			}
		}
		return c, textOf(v.list[1])
	}
	if v.cls != nil {
		return v.cls, "__invoke"
	}
	if v.lit && v.text != "" {
		if i := strings.IndexByte(v.text, '@'); i > 0 {
			return find(v.text[:i]), v.text[i+1:]
		}
		for r := rt; r != nil; r = r.up {
			if r.ctrl != nil {
				if r.ctrl.cls != nil {
					return r.ctrl.cls, v.text
				}
			}
		}
		if strings.HasSuffix(v.text, "Controller") {
			return find(v.text), "__invoke"
		}
	}
	return nil, ""
}

func (e *ev) laravelRoute(c *callSite, rt *router, n string) *val {
	at := e.at(c.line(), c.name)
	a0 := argAt(c.args, 0)
	self := func(r *router) *val { return &val{router: r, line: c.line()} }
	add := func(r *router, m, p string, h *val) *entry {
		en := &entry{kind: enRoute, method: m, path: p, at: at, h: step{h: h, at: at}}
		if k, a := e.controllerOf(h, r); k != nil {
			en.view, en.action = k, a
		}
		return r.add(en)
	}
	if rt.ent != nil { // a route that is being described
		switch n {
		case "middleware":
			rt.ent.steps = append(rt.ent.steps, e.laravelSteps(c, 0)...)
		case "withoutmiddleware":
			rt.ent.off = append(rt.ent.off, words2(a0)...)
		case "can":
			rt.ent.steps = append(rt.ent.steps, step{name: "can:" + textOf(a0), at: at})
		case "prefix":
			rt.ent.path = joinPath(textOf(a0), rt.ent.path)
		}
		return self(rt)
	}
	// Attributes make a group of their own.
	group := func() *router {
		if rt.tmp {
			return rt
		}
		g := &router{kind: "laravel", at: at, tmp: true, up: rt}
		e.mount(rt, "", g, at)
		return g
	}
	switch n {
	case "middleware":
		g := group()
		for _, st := range e.laravelSteps(c, 0) {
			g.add(&entry{kind: enUse, steps: []step{st}, any: true, at: at})
		}
		return self(g)
	case "withoutmiddleware":
		return self(group())
	case "prefix":
		g := group()
		g.prefix = joinPath(g.prefix, textOf(a0))
		return self(g)
	case "controller":
		g := group()
		g.ctrl = a0
		return self(g)
	case "name", "domain", "as", "namespace", "scopebindings", "where", "withoutscopedbindings":
		return self(group())
	case "group":
		g := group()
		sub := &router{kind: "laravel", at: at, up: g}
		e.mount(g, "", sub, at)
		last := argAt(c.args, len(c.args)-1)
		if len(c.args) > 1 && a0 != nil && a0.obj != nil {
			if v := a0.obj.get("prefix"); v != nil {
				sub.prefix = joinPath("", textOf(v))
			}
			if v := a0.obj.get("middleware"); v != nil {
				cc := *c
				cc.args = []*val{v}
				for _, st := range e.laravelSteps(&cc, 0) {
					sub.add(&entry{kind: enUse, steps: []step{st}, any: true, at: at})
				}
			}
			if v := a0.obj.get("controller"); v != nil {
				sub.ctrl = v
			}
		}
		save := e.router
		e.router = sub
		if last != nil && last.fn != nil {
			e.p.ran(last.fn.fn)
			e.run(last.fn, nil, []*val{self(sub)}, nil)
			e.dead = false
		} else if last != nil && last.lit {
			name := last.text
			if i := strings.LastIndex(name, holeMark); i >= 0 {
				name = name[i+1:]
			}
			if f := e.p.phpFile(e.file, strings.TrimLeft(name, "/")); f != nil {
				if r := e.p.laravel[f]; r != nil {
					e.mount(sub, "", r, at)
				} else {
					r := e.p.laravelFile(f)
					r.prefix = ""
					e.mount(sub, "", r, at)
				}
			}
		}
		e.router = save
		return self(g)
	case "get", "post", "put", "patch", "delete", "any":
		m := httpVerbs[n]
		return self(&router{kind: "laravel", ent: add(rt, m, textOf(a0), argAt(c.args, 1)), up: rt})
	case "match":
		return self(&router{kind: "laravel", ent: add(rt, methodsOf(a0, "ANY"), textOf(argAt(c.args, 1)), argAt(c.args, 2)), up: rt})
	case "resource", "apiresource", "singleton", "apisingleton":
		g := &router{kind: "laravel", at: at, up: rt, tmp: true}
		e.mount(rt, "", g, at)
		name := textOf(a0)
		one := singular(lastPart(name))
		k, _ := e.controllerOf(argAt(c.args, 1), rt)
		if k == nil {
			return self(g)
		}
		var only, except []string
		if o := argAt(c.args, 2); o != nil && o.obj != nil {
			only, except = words2(o.obj.get("only")), words2(o.obj.get("except"))
			if m := o.obj.get("middleware"); m != nil {
				cc := *c
				cc.args = []*val{m}
				for _, st := range e.laravelSteps(&cc, 0) {
					g.add(&entry{kind: enUse, steps: []step{st}, any: true, at: at})
				}
			}
		}
		var b strings.Builder
		parts := strings.Split(name, ".")
		for i, x := range parts {
			b.WriteString("/" + x)
			if i < len(parts)-1 {
				b.WriteString("/{" + strings.ReplaceAll(singular(x), "-", "_") + "}")
			}
		}
		base, item := b.String(), b.String()+"/{"+strings.ReplaceAll(one, "-", "_")+"}"
		for _, x := range []struct{ a, m, p string }{{"index", "GET", base}, {"store", "POST", base}, {"show", "GET", item}, {"edit", "GET", item + "/edit"}, {"update", "PUT", item}, {"destroy", "DELETE", item}} {
			if n != "resource" && x.a == "edit" || len(only) > 0 && !contains(only, x.a) || contains(except, x.a) || e.p.method(k, x.a) == nil {
				continue
			}
			g.add(&entry{kind: enRoute, method: x.m, path: x.p, at: at, view: k, action: x.a, h: step{name: x.a, at: at}})
		}
		return self(g)
	case "only", "except":
		ws := words2(&val{list: c.args})
		if a0 != nil && len(a0.list) > 0 { // ->only(['index', 'show'])
			ws = words2(a0)
		}
		var keep []*entry
		for _, en := range rt.list {
			if en.kind != enRoute || contains(ws, en.action) == (n == "only") {
				keep = append(keep, en)
			}
		}
		rt.list = keep
		return self(rt)
	case "resources", "apiresources":
		if a0 != nil && a0.obj != nil {
			for _, k := range a0.obj.order {
				cc := *c
				cc.args = []*val{text(k), a0.obj.fields[k]}
				e.laravelRoute(&cc, rt, strings.TrimSuffix(n, "s"))
			}
		}
	}
	return self(rt)
}

func contains(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}

// phpController points a route at the method of its controller and adds
// the middleware the controller asks for itself.
func (p *project) phpController(r *route) {
	c, action := r.view, r.action
	f := p.method(c, action)
	r.view = nil
	if f == nil {
		return
	}
	r.h = step{h: &val{fn: &closure{fn: f, env: p.module(f.file).scope, self: p.instance(c)}}, name: c.name + "." + action, at: place{f.file, f.line, f.name}}
	e := p.newEv(c.file, 5000)
	e.quiet = true
	if k := p.method(c, "__construct"); k != nil && givesClass(k) {
		e.run(&closure{fn: k, env: p.module(k.file).scope, self: r.h.h.fn.self}, r.h.h.fn.self, nil, nil)
		e.dead = false
	}
	add := func(names *expr, only, except *expr, at place, f *file) {
		v := e.eval(names, &scope{})
		if only != nil && !contains(words2(e.eval(only, &scope{})), action) {
			return
		}
		if except != nil && contains(words2(e.eval(except, &scope{})), action) {
			return
		}
		e.file = f
		cc := &callSite{x: &expr{op: xCall, line: at.line}, args: []*val{v}, name: "middleware"}
		r.steps = append(r.steps, e.laravelSteps(cc, 0)...)
	}
	for _, x := range p.lineage(c) {
		for _, m := range x.funcs {
			switch m.name {
			case "__construct":
				walkStmts(m.body, false, func(q *expr) bool {
					if q.op != xCall {
						return true
					}
					recv, n := callee(q)
					var only, except *expr
					for n == "only" || n == "except" {
						if n == "only" {
							only = arg(q, 0)
						} else {
							except = arg(q, 0)
						}
						q = recv
						recv, n = callee(q)
					}
					if n == "middleware" && recv != nil && recv.name == "this" {
						if o := arg(q, 1); o != nil {
							only, except = o.key("only"), o.key("except")
						}
						add(arg(q, 0), only, except, place{x.file, q.line, n}, x.file)
						return false
					}
					if n == "authorizeResource" && recv != nil && recv.name == "this" {
						at := place{x.file, q.line, n}
						r.steps = append(r.steps, step{h: &val{guard: &guard{name: n, facts: facts{{k: fSignIn, at: at}, {k: fAuthz, at: at}}}}, name: n, at: at})
					}
					return true
				})
			case "middleware":
				if !m.static {
					continue
				}
				walkStmts(m.body, false, func(q *expr) bool {
					if q.op == xNew && lastName(dotted(q.x)) == "Middleware" {
						add(arg(q, 0), namedArg(q.args, "only"), namedArg(q.args, "except"), place{x.file, q.line, "middleware"}, x.file)
						return false
					}
					if q.op == xStr && q.name != "" {
						add(q, nil, nil, place{x.file, q.line, "middleware"}, x.file)
					}
					return true
				})
			}
		}
	}
}

// givesClass: parent::__construct(Order::class), the setup of a controller
// that shares its actions with others and only says which records it serves.
func givesClass(f *fn) bool {
	found := false
	walkStmts(f.body, false, func(q *expr) bool {
		if q.op == xCall {
			if recv, n := callee(q); n == "__construct" && recv != nil && recv.name == "parent" {
				if a := arg(q, 0); a != nil && a.op == xMember && a.name == "class" {
					found = true
				}
			}
		}
		return !found
	})
	return found
}

// container is the service container of Laravel: app(Order::class),
// App::make($class). A model comes back as the model, another class as one
// of its objects.
func (e *ev) container(c *callSite) *val {
	switch c.name {
	case "app", "resolve":
		if c.recvx != nil {
			return nil
		}
	case "make", "makeWith":
		if c.recvx == nil || !strings.EqualFold(lastName(dotted(c.recvx)), "app") && lastName(dotted(c.recvx)) != "app()" {
			return nil
		}
	default:
		return nil
	}
	a := argAt(c.args, 0)
	if a == nil || a.cls == nil || len(c.args) > 2 {
		return nil
	}
	if e.p.modelName(a.cls) != "" {
		return a
	}
	return e.p.instance(a.cls)
}

// formRequestParam is a Laravel form request: its authorize() runs before
// the handler.
func (e *ev) formRequestParam(typ string, f *fn) *val {
	c := e.p.class(typeBase(typ), f.file)
	v := &val{lib: "request", typ: typ}
	if c == nil {
		return v
	}
	if a := e.p.method(c, "authorize"); a != nil {
		res := e.run(&closure{fn: a, env: e.p.module(a.file).scope, self: v}, v, nil, nil)
		e.dead = false
		pos, _ := res.truthy()
		e.settle(pos)
		if len(pos) > 0 {
			e.grant(pos, c.name+".authorize")
		} else if res != nil && !res.lit {
			e.grant(facts{{k: fSignIn, at: place{a.file, a.line, "authorize"}}, {k: fAuthz, at: place{a.file, a.line, "authorize"}}}, c.name+".authorize")
		}
	}
	return v
}

// wordpress knows the functions of WordPress that load and change records.
func (e *ev) wordpress(c *callSite, n string) (*val, bool) {
	if c.recv != nil {
		if c.recv.lib == "db" && c.recvx != nil && lastName(dotted(c.recvx)) == "wpdb" {
			return e.wpdb(c, n)
		}
		return nil, false
	}
	line := c.line()
	a0 := argAt(c.args, 0)
	op := func(k opKind, res string, id *val, sets ...*val) (*val, bool) {
		o := e.newOp(k, res, line, c.text())
		if id != nil {
			o.conds = []cond{{field: "id", v: id}}
		}
		if len(sets) > 0 {
			o.sets, o.all = setsOf(sets, nil, nil)
		}
		return recordOf(o, line), true
	}
	switch n {
	case "getpost", "wcgetorder", "wcgetproduct", "gettheauthormeta", "getuserdata", "getuserby", "getcomment", "getattachedfile", "wpgetattachmenturl":
		res := map[string]string{"getpost": "post", "wcgetorder": "order", "wcgetproduct": "product", "getuserdata": "user", "getuserby": "user", "getcomment": "comment", "gettheauthormeta": "user"}[n]
		if res == "" {
			res = "attachment"
		}
		if n == "getuserby" {
			a0 = argAt(c.args, 1)
		}
		return op(opRead, res, a0)
	case "wpupdatepost", "wpinsertpost":
		k := opUpdate
		if n == "wpinsertpost" {
			k = opCreate
		}
		var id *val
		if a0 != nil && a0.obj != nil {
			id = a0.obj.get("ID")
		}
		return op(k, "post", id, a0)
	case "wpdeletepost", "wptrashpost", "wpdeleteattachment":
		return op(opDelete, "post", a0)
	case "wpdeleteuser":
		return op(opDelete, "user", a0)
	case "wpupdateuser", "wpinsertuser":
		var id *val
		if a0 != nil && a0.obj != nil {
			id = a0.obj.get("ID")
		}
		return op(opUpdate, "user", id, a0)
	case "wpsetpassword":
		return op(opUpdate, "user", argAt(c.args, 1), &val{obj: &object{fields: map[string]*val{"password": a0}, order: []string{"password"}}})
	case "updateusermeta", "addusermeta":
		k := textOf(argAt(c.args, 1))
		if k == "" {
			if q := argAt(c.args, 1).request(); q != nil { // the caller names the setting, and one of them is the role
				k = "wp_capabilities"
				return op(opUpdate, "user", a0, &val{obj: &object{fields: map[string]*val{"role": {src: q.src, key: k, line: line}}, order: []string{"role"}}})
			}
			k = "meta"
		}
		return op(opUpdate, "user", a0, &val{obj: &object{fields: map[string]*val{k: argAt(c.args, 2)}, order: []string{k}}})
	case "getusermeta":
		return op(opRead, "user", a0)
	case "updatepostmeta", "addpostmeta":
		k := textOf(argAt(c.args, 1))
		if k == "" {
			k = "meta"
		}
		return op(opUpdate, "post", a0, &val{obj: &object{fields: map[string]*val{k: argAt(c.args, 2)}, order: []string{k}}})
	case "deletepostmeta", "deleteusermeta":
		return op(opDelete, map[bool]string{true: "user", false: "post"}[n == "deleteusermeta"], a0)
	case "updateoption", "addoption", "deleteoption":
		k := opUpdate
		if n == "deleteoption" {
			k = opDelete
		}
		o := e.newOp(k, "site setting", line, c.text())
		if a0 != nil && a0.request() != nil {
			o.conds = []cond{{field: "name", v: a0}}
		}
		if v := argAt(c.args, 1); v != nil {
			o.sets = []cond{{field: "value", v: v}}
		}
		return recordOf(o, line), true
	case "getposts", "getusers":
		return op(opList, map[bool]string{true: "user", false: "post"}[n == "getusers"], nil)
	case "wphandleupload", "mediahandleupload", "wphandlesideload":
		return nil, true // they check the type themselves
	}
	return nil, false
}

// wpdb handles $wpdb->insert($table, $row), update($table, $row, $where) and
// delete($table, $where).
func (e *ev) wpdb(c *callSite, n string) (*val, bool) {
	kind, set, where := opCreate, 1, -1
	switch n {
	case "insert", "replace":
	case "update":
		kind, where = opUpdate, 2
	case "delete":
		kind, set, where = opDelete, -1, 1
	default:
		return nil, false
	}
	t := argAt(c.args, 0)
	name := ""
	if t != nil {
		name = t.text
	}
	if i := strings.LastIndex(name, holeMark); i >= 0 { // $wpdb->prefix . 'bookings'
		name = name[i+1:]
	}
	res := resource(tableName(strings.TrimLeft(name, "_")))
	if res == "" && len(c.argx) > 0 {
		res = resource(strings.TrimPrefix(plain(lastName(dotted(c.argx[0]))), "table"))
	}
	o := e.newOp(kind, res, c.line(), c.text())
	if set > 0 {
		o.sets, o.all = setsOf([]*val{argAt(c.args, set)}, nil, nil)
	}
	if where > 0 {
		o.conds = objConds(argAt(c.args, where), 0)
	}
	return recordOf(o, c.line()), true
}

// wordpressRoutes finds REST routes, admin-ajax actions and form handlers.
func (p *project) wordpressRoutes() {
	for _, f := range p.files {
		if f.lang != php || !p.wpFile(f) {
			continue
		}
		var self *val
		visit := func(ss []*stmt) {
			walkStmts(ss, true, func(x *expr) bool {
				if x.op != xCall || x.x == nil || x.x.op != xIdent {
					return true
				}
				switch x.x.name {
				case "register_rest_route":
					p.restRoute(f, x, self)
				case "add_action":
					h, _ := arg(x, 0).str()
					kind := ""
					for _, k := range []string{"wp_ajax_nopriv_", "wp_ajax_", "admin_post_nopriv_", "admin_post_"} {
						if strings.HasPrefix(h, k) {
							kind = k
							break
						}
					}
					if kind == "" {
						return true
					}
					e := p.newEv(f, 2000)
					e.quiet = true
					hv := e.callable(arg(x, 1), self)
					if hv == nil {
						return true
					}
					r := &route{kind: "wordpress", method: "POST", path: "/wp-admin/" + map[bool]string{true: "admin-ajax.php", false: "admin-post.php"}[strings.HasPrefix(kind, "wp_ajax")] + "?action=" + h[len(kind):], name: h, file: hv.fn.fn.file, line: hv.fn.fn.line, h: step{h: hv, name: h}}
					if !strings.Contains(kind, "nopriv") {
						at := place{f, x.line, h}
						r.steps = append(r.steps, step{h: &val{guard: &guard{name: h, facts: facts{{k: fSignIn, at: at}}}}, name: "sign-in", at: at})
					}
					p.addRoute(r)
				}
				return true
			})
		}
		visit(f.top)
		for _, c := range f.classes {
			self = p.instance(c)
			for _, m := range c.funcs {
				visit(m.body)
			}
			self = nil
		}
		for _, x := range f.funcs {
			if x.cls == nil && !x.lambda && x.outer == nil {
				visit(x.body)
			}
		}
	}
}

func (p *project) wpFile(f *file) bool {
	if p.isWP == 0 {
		p.isWP = -1
		for _, g := range p.files {
			if g.lang != php {
				continue
			}
			look := func(ss []*stmt) {
				walkStmts(ss, true, func(x *expr) bool {
					if x.op == xIdent && (x.name == "add_action" || x.name == "register_rest_route" || x.name == "ABSPATH") {
						p.isWP = 1
					}
					return p.isWP < 0
				})
			}
			look(g.top)
			for _, x := range g.funcs {
				look(x.body)
			}
			for _, k := range g.classes {
				for _, x := range k.funcs {
					look(x.body)
				}
			}
			if p.isWP > 0 {
				break
			}
		}
	}
	return p.isWP > 0
}

// callable finds the function behind "name", [$this, "name"] or a closure.
func (e *ev) callable(x *expr, self *val) *val {
	if x == nil {
		return nil
	}
	s := &scope{self: self}
	v := e.eval(x, s)
	switch {
	case v == nil:
	case v.fn != nil:
		return v
	case v.lit && v.text != "":
		n := v.text
		if i := strings.Index(n, "::"); i > 0 {
			if c := e.p.class(lastName(strings.ReplaceAll(n[:i], `\`, ".")), e.file); c != nil {
				if f := e.p.method(c, n[i+2:]); f != nil {
					return &val{fn: &closure{fn: f, env: &scope{}, self: e.p.instance(c)}}
				}
			}
			return nil
		}
		if fs := e.p.funcs[n]; len(fs) > 0 {
			return &val{fn: &closure{fn: fs[0], env: e.p.module(fs[0].file).scope}}
		}
	case len(v.list) == 2 && v.list[0] != nil && v.list[1] != nil && v.list[1].lit:
		c := v.list[0].cls
		if c == nil && v.list[0].obj != nil {
			c = v.list[0].obj.cls
		}
		if c == nil && v.list[0].lit {
			c = e.p.class(lastName(strings.ReplaceAll(v.list[0].text, `\`, ".")), e.file)
		}
		if c != nil {
			if f := e.p.method(c, v.list[1].text); f != nil {
				return &val{fn: &closure{fn: f, env: e.p.module(f.file).scope, self: e.p.instance(c)}}
			}
		}
	}
	return nil
}

func (p *project) restRoute(f *file, x *expr, self *val) {
	ns, _ := arg(x, 0).str()
	rt, _ := arg(x, 1).str()
	opts := arg(x, 2)
	if opts == nil {
		return
	}
	one := func(o *expr) {
		cb := o.key("callback")
		if cb == nil {
			return
		}
		e := p.newEv(f, 2000)
		e.quiet = true
		h := e.callable(cb, self)
		if h == nil {
			return
		}
		m := "GET"
		if v := o.key("methods"); v != nil {
			t, ok := v.str()
			if !ok {
				t = dotted(v)
			}
			switch {
			case strings.Contains(t, "CREATABLE") || strings.Contains(t, "POST"):
				m = "POST"
			case strings.Contains(t, "EDITABLE") || strings.Contains(t, "PUT") || strings.Contains(t, "PATCH"):
				m = "PUT"
			case strings.Contains(t, "DELET"):
				m = "DELETE"
			case strings.Contains(t, "ALLMETHODS"):
				m = "ANY"
			}
		}
		r := &route{kind: "wordpress", method: m, path: "/wp-json/" + strings.Trim(ns, "/") + "/" + strings.Trim(rt, "/"), name: h.fn.fn.name, file: h.fn.fn.file, line: h.fn.fn.line, h: step{h: h}, noCSRF: true}
		if pc := o.key("permission_callback"); pc != nil {
			if t, _ := pc.str(); t == "__return_true" {
				r.anon = false
			} else if g := e.callable(pc, self); g != nil {
				r.steps = append(r.steps, step{h: &val{lib: "permit", fn: g.fn}, name: "permission_callback", at: place{f, pc.line, "permission_callback"}})
			} else if t == "is_user_logged_in" {
				at := place{f, pc.line, t}
				r.steps = append(r.steps, step{h: &val{guard: &guard{name: t, facts: facts{{k: fSignIn, at: at}}}}, name: t, at: at})
			}
		}
		p.addRoute(r)
	}
	if opts.key("callback") != nil {
		one(opts)
		return
	}
	for _, a := range opts.args {
		if a != nil && a.op == xArr {
			one(a)
		}
	}
}

// phpPages: every PHP file that reads the request at its top level is a
// page of its own.
func (p *project) phpPages() {
	if p.langs[php] == 0 {
		return
	}
	included := map[*file]bool{}
	for _, f := range p.files {
		if f.lang != php {
			continue
		}
		e := p.newEv(f, 0)
		walkStmts(f.top, true, func(x *expr) bool {
			if x.op == xCall && x.x != nil && x.x.op == xIdent && (x.x.name == "include" || x.x.name == "include_once" || x.x.name == "require" || x.x.name == "require_once") {
				if t := includeName(arg(x, 0)); t != "" {
					if g := p.phpFile(f, t); g != nil && g != f {
						included[g] = true
					}
				}
			}
			return true
		})
		_ = e
	}
	for _, f := range p.files {
		if f.lang != php || p.laravel[f] != nil || strings.Contains(f.path, "/config/") || strings.HasSuffix(f.path, ".blade.php") {
			continue
		}
		if !p.isPage(f) || included[f] && !p.answers(f) {
			continue
		}
		pa := f.path
		for _, r := range []string{"public/", "public_html/", "htdocs/", "www/", "html/", "web/", "src/", "app/"} {
			if i := strings.LastIndex("/"+pa, "/"+r); i >= 0 {
				pa = ("/" + pa)[i+1+len(r):]
			}
		}
		k := &fn{name: path.Base(f.path), file: f, body: f.top, line: 1}
		m := "GET"
		walkStmts(f.top, true, func(x *expr) bool {
			if x.op == xIdent && (x.name == "_POST" || x.name == "_FILES") {
				m = "POST"
			}
			return true
		})
		p.addRoute(&route{kind: "page", method: m, path: "/" + pa, name: k.name, file: f, line: 1, h: step{h: &val{fn: &closure{fn: k, env: p.module(f).scope}}, name: k.name}})
	}
}

func includeName(x *expr) string {
	name := ""
	walk(x, func(y *expr) bool {
		if y.op == xStr {
			name = y.name
		}
		return true
	})
	if i := strings.LastIndex(name, holeMark); i >= 0 {
		name = name[i+1:]
	}
	return strings.TrimLeft(name, "/")
}

func (p *project) isPage(f *file) bool {
	found, hooks := false, false
	walkStmts(f.top, false, func(x *expr) bool {
		if x.op == xCall && x.x != nil && x.x.op == xIdent && (x.x.name == "add_action" || x.x.name == "add_filter" || x.x.name == "add_shortcode" || x.x.name == "register_activation_hook") {
			hooks = true // a WordPress plugin: its functions run when WordPress calls them
		}
		return true
	})
	if readsRequest(f, !hooks) {
		return true
	}
	if !hooks && len(f.classes) == 0 { // it answers, and a file it includes knows the caller
		says, knows := echoes(f.top), false
		walkStmts(f.top, false, func(x *expr) bool {
			if x.op != xCall || x.x == nil || x.x.op != xIdent {
				return true
			}
			switch x.x.name {
			case "print", "header", "http_response_code", "readfile", "printf":
				says = true
			case "include", "include_once", "require", "require_once":
				if t := includeName(arg(x, 0)); t != "" {
					if g := p.phpFile(f, t); g != nil && g != f {
						knows = knows || readsRequest(g, true)
					}
				}
			}
			return true
		})
		found = says && knows
	}
	return found || f.html && len(f.top) > 0 && len(f.classes) == 0
}

func echoes(ss []*stmt) bool {
	return slices.ContainsFunc(ss, func(s *stmt) bool {
		return s != nil && (s.kind == sEcho || echoes(s.body) || echoes(s.alt) || echoes(s.more))
	})
}

// readsRequest: the file uses the request, a cookie or the session.
func readsRequest(f *file, deep bool) bool {
	found := false
	walkStmts(f.top, deep, func(x *expr) bool {
		if x.op == xIndex && x.x != nil && x.x.op == xIdent && x.x.name == "_SERVER" { // $_SERVER['HTTP_AUTHORIZATION']
			if k, ok := arg(x, 0).str(); ok && strings.HasPrefix(k, "HTTP_") && (hasAny(plain(k), "auth", "token", "key", "cookie")) {
				found = true
			}
		}
		if x.op == xIdent {
			switch x.name {
			case "_GET", "_POST", "_REQUEST", "_COOKIE", "_FILES", "_SESSION", "session_start", "filter_input", "filter_input_array":
				found = true
			}
		}
		return !found
	})
	return found
}

// answers: an included file that also reads input of its own.
func (p *project) answers(f *file) bool {
	found := false
	walkStmts(f.top, true, func(x *expr) bool {
		if x.op == xIdent && (x.name == "_GET" || x.name == "_POST" || x.name == "_FILES" || x.name == "_REQUEST") {
			found = true
		}
		return !found
	})
	return found
}
