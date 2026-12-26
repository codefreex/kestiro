// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package access

import (
	"slices"
	"strings"
)

// A check for the whole application often looks at the address or the method
// first: "/login" is open, everything below "/api/" is not. While a check runs
// for one route, both are known, so only the branch for that route counts.

// address is the path a check sees, up to its first parameter. more tells
// whether something follows.
func (e *ev) address(field string) (p string, more, ok bool) {
	if e.route == nil || e.quiet || e.hot || e.route.loose || !strings.HasPrefix(e.route.path, "/") {
		return "", false, false
	}
	p = e.route.path
	if field == "path" && e.file != nil && e.file.lang == js && e.route.kind == "express" && e.base != "" && e.base != "/" {
		p = strings.TrimPrefix(p, strings.TrimSuffix(e.base, "/")) // Express takes off the part where the router is mounted
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
	}
	if i := strings.IndexAny(p, ":{[<*("); i >= 0 {
		return p[:i], true, true
	}
	return p, false, true
}

// aboutAddress: the value is the address of the request.
func aboutAddress(v *val) bool {
	return v != nil && v.lib == "about" && (v.field == "path" || v.field == "pathname" || v.field == "originalurl" || v.field == "requesturi" || v.field == "pathinfo")
}

// askedWhere decides path == "/login", method != "GET" and path in open.
func (e *ev) askedWhere(op string, l, r *val) *val {
	swap := false
	switch op {
	case "==", "===", "in":
	case "!=", "!==", "notin":
		swap = true
	default:
		return nil
	}
	l, r = e.wholeURL(l, r), e.wholeURL(r, l)
	if op != "in" && op != "notin" && l != nil && l.lib != "about" {
		l, r = r, l
	}
	if l == nil || l.lib != "about" || r == nil {
		return nil
	}
	var with []*val
	switch {
	case r.lit && r.text != "" && len(r.list) == 0 && op != "in" && op != "notin":
		with = []*val{r}
	case op == "in" || op == "notin":
		if with = members(r); len(with) == 0 || len(with) > 200 {
			return nil
		}
	default:
		return nil
	}
	answer := e.isAddress
	if l.field == "method" {
		answer = e.isMethod
	} else if !aboutAddress(l) {
		return nil
	}
	hit := false
	for _, w := range with {
		if w == nil || !w.lit || w.text == "" || strings.Contains(w.text, holeMark) {
			return nil
		}
		yes, known := answer(l.field, w.text)
		if !known {
			return nil
		}
		hit = hit || yes
	}
	return yes(hit != swap)
}

// wholeURL: req.url in JavaScript is the address when it is held against one.
// Elsewhere it is an object that has the address in it.
func (e *ev) wholeURL(v, with *val) *val {
	if v == nil || with == nil || v.lib != "request" || e.file == nil || e.file.lang != js {
		return v
	}
	ts := []*val{with}
	if !with.lit {
		ts = members(with)
	}
	if len(ts) == 0 || ts[0] == nil || !ts[0].lit || !strings.HasPrefix(ts[0].text, "/") {
		return v
	}
	return &val{lib: "about", field: "path"}
}

// members are the values of a list, of a set such as {"/a", "/b"} or
// new Set([...]), or the keys of a map.
func members(v *val) []*val {
	switch {
	case v == nil:
		return nil
	case len(v.list) > 0:
		return v.list
	case v.obj != nil && v.obj.cls == nil:
		var out []*val
		for _, k := range v.obj.order {
			if strings.HasPrefix(k, "#") {
				out = append(out, v.obj.fields[k])
			} else {
				out = append(out, text(k))
			}
		}
		return out
	case len(v.parts) == 1:
		return members(v.parts[0])
	}
	return nil
}

func (e *ev) isAddress(field, text string) (is, known bool) {
	p, more, ok := e.address(field)
	switch {
	case !ok:
		return false, false
	case more:
		return false, !strings.HasPrefix(text, p) // "/orders/{id}" is never "/login"
	}
	return p == text, true
}

func (e *ev) isMethod(_, text string) (is, known bool) {
	if e.route == nil || e.quiet || e.hot {
		return false, false
	}
	switch e.route.method {
	case "GET", "POST", "PUT", "PATCH", "DELETE":
		return strings.EqualFold(e.route.method, text), true
	}
	return false, false
}

// askedPrefix decides path.startsWith("/public/").
func (e *ev) askedPrefix(c *callSite, n string) *val {
	if n != "startswith" && n != "hasprefix" && n != "strstartswith" {
		return nil
	}
	v, args := c.recv, c.args
	if !aboutAddress(v) && len(args) > 1 {
		v, args = args[0], args[1:]
	}
	v = e.wholeURL(v, argAt(args, 0))
	if !aboutAddress(v) || len(args) == 0 || args[0] == nil {
		return nil
	}
	with := []*val{args[0]}
	if len(args[0].list) > 0 { // startswith(("/a", "/b"))
		with = args[0].list
	}
	p, more, ok := e.address(v.field)
	if !ok {
		return nil
	}
	hit := false
	for _, w := range with {
		switch {
		case w == nil || !w.lit || w.text == "" || strings.Contains(w.text, holeMark):
			return nil
		case strings.HasPrefix(p, w.text):
			hit = true
		case more && strings.HasPrefix(w.text, p):
			return nil // depends on the parameter
		}
	}
	return yes(hit)
}

// aroundRouter: requireKey(mux) in Go is a check in front of every route of
// the router, and so is requireKey(http.HandlerFunc(s.serve)) when serve only
// hands requests on to it.
func (e *ev) aroundRouter(c *callSite) *val {
	if e.file.lang != golang || len(c.args) != 1 || c.args[0] == nil {
		return nil
	}
	v := c.fnv
	self := (*val)(nil)
	if c.recv != nil {
		f := e.methodOf(c.recv, c.name)
		if f == nil {
			return nil
		}
		v = &val{fn: &closure{fn: f, env: e.p.module(f.file).scope, self: c.recv}}
		self = c.recv
	}
	if v == nil || v.fn == nil || v.fn.fn == nil || v.fn.fn.body == nil {
		return nil
	}
	ps := v.fn.fn.params
	if len(ps) > 0 && ps[0].typ == "$recv" {
		ps = ps[1:]
	}
	if len(ps) != 1 || lastName(ps[0].typ) != "Handler" && lastName(ps[0].typ) != "HandlerFunc" {
		return nil
	}
	in := c.args[0]
	rs := e.routersBehind(in, 0)
	if len(rs) == 0 {
		return nil
	}
	st := step{h: v, name: c.text(), at: e.at(c.line(), c.name)}
	if self != nil {
		st.h.fn.self = self
	}
	for _, r := range rs {
		if !slices.ContainsFunc(r.list, func(en *entry) bool { return en.around == v.fn.fn }) {
			r.list = append(r.list, &entry{kind: enUse, any: true, steps: []step{st}, at: st.at, around: v.fn.fn})
		}
	}
	return in
}

// routersBehind finds the routers a handler hands its requests to.
func (e *ev) routersBehind(v *val, depth int) []*router {
	if v == nil || depth > 2 {
		return nil
	}
	if v.router != nil {
		if v.router.ent != nil {
			return nil
		}
		return []*router{v.router}
	}
	if v.fn == nil || v.fn.fn == nil || v.fn.fn.file == nil || v.fn.fn.file.lang != golang {
		return nil
	}
	f := v.fn.fn
	s := newScope(v.fn.env)
	s.self = v.fn.self
	if len(f.params) > 0 && f.params[0].typ == "$recv" {
		s.define(f.params[0].name, v.fn.self)
	}
	var out []*router
	walkStmts(f.body, false, func(x *expr) bool {
		if x.op != xCall || x.x == nil || x.x.op != xMember || x.x.name != "ServeHTTP" || x.x.x == nil {
			return true
		}
		q := e.p.newEv(f.file, 500)
		q.quiet = true
		q.frame = &frame{fn: f}
		for _, r := range e.routersBehind(q.eval(x.x.x, s), depth+1) {
			if !slices.Contains(out, r) {
				out = append(out, r)
			}
		}
		return true
	})
	return out
}

// routeTable: for _, rt := range s.routes() { r.Method(rt.Method, rt.Path, h) }
// adds one route for every row, so the loop runs once for each.
func routeTable(e *ev, st *stmt, it *val) []*val {
	if e.route != nil || !e.quiet || st.vars == nil || st.keys != nil || it == nil || len(it.list) < 2 || len(it.list) > 500 {
		return nil
	}
	adds := false
	walkStmts(st.body, false, func(x *expr) bool {
		if x.op == xCall {
			switch on, n := callee(x); plain(n) {
			case "method", "methodfunc", "handle", "handlefunc", "addurlrule", "addapiroute", "addroute", "get", "post", "put", "patch", "delete":
				adds = adds || on != nil && len(x.args) > 1
			}
		}
		return !adds
	})
	if !adds {
		return nil
	}
	for _, v := range it.list {
		e.wholeRow(v)
	}
	return it.list
}

// wholeRow: what a row of a route table says is fixed, and in Go a field it
// leaves out is false or empty. So "if !rt.Public" is decided for each route.
func (e *ev) wholeRow(v *val) {
	if v == nil || v.obj == nil {
		return
	}
	for k, w := range v.obj.fields {
		if w != nil && w.lit && len(w.parts)+len(w.list) == 0 {
			c := *w
			c.row = true
			v.obj.fields[k] = &c
		}
	}
	if v.obj.cls == nil || v.obj.cls.file == nil || v.obj.cls.file.lang != golang {
		return
	}
	for _, f := range v.obj.cls.fields {
		if v.obj.get(f.name) != nil {
			continue
		}
		switch f.typ {
		case "bool":
			v.obj.set(f.name, yes(false))
		case "string":
			c := *text("")
			c.row = true
			v.obj.set(f.name, &c)
		}
	}
}

// askedRow decides rt.Perm != "" for a row of a route table.
func askedRow(op string, l, r *val) *val {
	if l == nil || r == nil || !l.row && !r.row || !l.lit || !r.lit || l.isnull || r.isnull || strings.Contains(l.text+r.text, holeMark) {
		return nil
	}
	switch op {
	case "==", "===":
		return yes(l.text == r.text)
	case "!=", "!==":
		return yes(l.text != r.text)
	}
	return nil
}

// realHandler: in Go a wrapper checks the caller and then calls the handler it
// was given, as in "h(w, r, user)" or "rt.H(w, r, user)". What came before is
// a check, and the route is about the handler.
func (e *ev) realHandler(c *callSite, k *closure) {
	r := e.route
	if r == nil || r.inner || e.quiet || !e.hot || e.file.lang != golang || k.fn == nil || k.fn.body == nil || e.frame == nil || e.frame.fn == nil || !e.frame.fn.lambda {
		return
	}
	if r.h.h == nil || r.h.h.fn == nil || r.h.h.fn.fn != e.frame.fn || k.fn.outer == e.frame.fn {
		return
	}
	req, w := false, false
	for _, a := range c.args {
		req = req || a != nil && a.lib == "request"
		w = w || a != nil && a.lib == "name:w"
	}
	if !req || !w {
		return
	}
	if c.recv == nil { // h, a parameter of the function that made the wrapper
		x := c.x.x
		if x == nil || x.op != xIdent || e.frame.fn.outer == nil || !slices.ContainsFunc(e.frame.fn.outer.params, func(p param) bool { return p.name == x.name }) {
			return
		}
	}
	r.inner = true
	r.start = e.facts
	for _, o := range e.ops {
		o.pre = true
	}
	if k.fn.file != nil && k.fn.name != "" {
		r.name, r.file, r.line = k.fn.name, k.fn.file, k.fn.line
	}
}
