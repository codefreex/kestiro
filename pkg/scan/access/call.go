// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package access

import (
	"path"
	"slices"
	"strings"
)

// callSite is one call with its arguments worked out.
type callSite struct {
	x     *expr
	s     *scope
	recvx *expr
	recv  *val
	fnv   *val
	name  string
	args  []*val
	argx  []*expr
	named map[string]*val
	order []string // names of the named arguments, in order
	hint  string   // the resource the receiver is named after
	model string
	stub  *fn // the declaration, when it has no body
}

func (c *callSite) line() int32 {
	if c.x == nil {
		return 0
	}
	if c.x.x != nil && c.x.x.line > c.x.line {
		return c.x.x.line // the method name, in a long chain
	}
	return c.x.line
}

// text is the call as written, short enough for a message.
func (c *callSite) text() string {
	if c.x == nil || c.x.x == nil {
		return c.name + "()"
	}
	t := strings.ReplaceAll(strings.ReplaceAll(dotted(c.x.x), "$", ""), "_.", "")
	if len(t) > 60 {
		t = c.name
	}
	return t + "()"
}

func (c *callSite) argName(i int) string {
	if c.stub != nil && i < len(c.stub.params) {
		return c.stub.params[i].name
	}
	if i < len(c.argx) && c.argx[i] != nil {
		return lastName(dotted(c.argx[i]))
	}
	return "id"
}

func (c *callSite) closure(i int) *closure {
	if a := argAt(c.args, i); a != nil {
		return a.fn
	}
	return nil
}

// callbacks are the arguments that are functions.
func (c *callSite) callbacks() []*closure {
	var out []*closure
	for _, a := range c.args {
		if a != nil && a.fn != nil && a.fn.fn != nil {
			out = append(out, a.fn)
		}
	}
	return out
}

func (e *ev) call(x *expr, s *scope) *val {
	if x.x == nil {
		return nil
	}
	c := &callSite{x: x, s: s, argx: x.args}
	if x.op == xNew {
		return e.construct(c)
	}
	switch x.x.op {
	case xMember:
		c.recvx, c.name = x.x.x, x.x.name
		c.recv = e.eval(c.recvx, s)
		if len(c.name) > 0 && c.recv == nil {
			c.hint = e.hintOf(c.recvx)
		} else if c.recv != nil && c.recv.model == "" && c.recv.op == nil {
			c.hint = e.hintOf(c.recvx)
		}
	case xIdent:
		c.name = x.x.name
		switch c.name {
		case "$throw":
			for _, a := range x.args {
				e.eval(a, s)
			}
			if len(x.args) > 0 {
				e.refuse(x.args[0], x.line)
			}
			e.dead = true
			return nil
		case "$return", "$break", "$continue":
			var v *val
			for _, a := range x.args {
				v = e.eval(a, s)
			}
			if e.frame != nil && c.name == "$return" {
				e.frame.rets = append(e.frame.rets, ret{v, e.facts, len(x.args) > 0})
			}
			e.dead = true
			return nil
		case "isset", "empty", "defined?", "block_given?":
			var v *val
			var pos facts
			for _, a := range x.args {
				v = e.eval(a, s)
				p, _ := v.truthy()
				pos = pos.and(p)
			}
			_, neg := v.truthy()
			if c.name == "empty" {
				return &val{pos: neg, neg: pos}
			}
			return &val{pos: pos, neg: neg}
		}
		c.fnv = e.ident(x.x, s)
	default:
		c.fnv = e.eval(x.x, s)
	}
	if r := s.self; e.file.lang == rb && x.x.op == xIdent && r != nil && (r.op != nil || r.id == idTrusted) && r.field == "" && !r.col && s.class() != nil && e.p.method(s.class(), c.name) == nil {
		// update!(status: "paid") in a method of the record itself
		if vb, ok := verbOf(c.name); ok && vb.kind >= opCreate || rubyMakes[c.name] {
			c.recv, c.fnv = r, nil
			c.recvx = &expr{op: xIdent, name: "self", line: x.line}
		}
	}
	e.billing(c)
	e.arguments(c)
	if x.name == "$tag" && len(c.args) == 1 { // sql`...`
		if isSQL(c.args[0]) {
			return e.sqlOp(c.args[0], nil, c.line(), c.text())
		}
		if a := c.args[0]; a != nil && c.name != "" && hasAny(plain(c.name), "html", "raw", "sql") {
			return a
		}
		return c.args[0]
	}
	return e.invoke(c)
}

func (e *ev) arguments(c *callSite) {
	for _, a := range c.argx {
		if a == nil {
			continue
		}
		if a.op == xNamed {
			if c.named == nil {
				c.named = map[string]*val{}
			}
			var v *val
			if len(a.args) > 0 {
				v = e.eval(a.args[0], c.s)
			}
			c.named[a.name] = v
			c.order = append(c.order, a.name)
		}
	}
	for _, a := range c.argx {
		if a != nil && a.op == xSpread { // f(**fields), f(*list), f(...list)
			v := e.eval(a.x, c.s)
			if v != nil && v.whole && v.src == srcPath && v.key == "" && e.file.lang == py {
				for _, k := range e.putNames {
					if w := e.attrs["$put"+itoa(int(srcPath))+plain(k)]; w != nil {
						if c.named == nil {
							c.named = map[string]*val{}
						}
						c.named[k] = w
						c.order = append(c.order, k)
					}
				}
			}
			if v != nil && v.whole && v.src&srcBody != 0 && v.limit && v.obj == nil && len(v.keys) > 0 && e.file.lang == py { // update_user(**data.dict())
				if c.named == nil {
					c.named = map[string]*val{}
				}
				for _, k := range v.keys {
					if _, ok := c.named[k]; !ok {
						c.named[k] = &val{src: v.src, key: k, line: v.line}
						c.order = append(c.order, k)
					}
				}
				continue
			}
			if v != nil && v.obj != nil && v.obj.cls == nil && e.file.lang == py {
				for _, k := range v.obj.order {
					if c.named == nil {
						c.named = map[string]*val{}
					}
					c.named[k] = v.obj.fields[k]
					c.order = append(c.order, k)
				}
				continue
			}
			if v != nil && len(v.list) > 0 {
				c.args = append(c.args, v.list...)
				continue
			}
			c.args = append(c.args, v)
			continue
		}
		if a == nil || a.op == xNamed {
			continue
		}
		c.args = append(c.args, e.eval(a, c.s))
	}
}

// hintOf names the resource a receiver is about, from how it is written:
// orderRepository, this.orders, Order.
func (e *ev) hintOf(x *expr) string {
	for x != nil {
		switch x.op {
		case xIdent, xMember:
			n := x.name
			switch plain(n) {
			case "this", "self", "array", "object", "list", "map", "set", "string", "json", "math", "document", "window", "", "ctx", "context", "c", "req", "request", "res", "response", "str", "utils", "helper", "helpers", "_", "lodash", "path", "fs", "cache", "redis", "config", "env", "app", "server", "router", "form", "data", "result", "results", "items", "rows", "row", "node", "dom", "el", "element", "headers", "params", "body", "query", "http", "https", "axios", "fetch", "client", "log", "logger", "console", "db", "database", "conn", "connection", "prisma", "session":
				return ""
			}
			return resource(n)
		case xCall, xTyped, xUn, xIndex:
			x = x.x
		default:
			return ""
		}
	}
	return ""
}

// invoke works out a call: the project's own functions first, then the
// libraries the analysis knows.
func (e *ev) invoke(c *callSite) *val {
	e.holdMine(c)
	e.examine(c)
	e.settleRecords(c)
	e.calling = c
	v, ok := e.project(c)
	e.calling = nil
	if ok {
		return v
	}
	if e.file.lang == php {
		if v := e.container(c); v != nil {
			return v
		}
	}
	if v := e.namedStatement(c); v != nil {
		return v
	}
	if x := c.recvx; x != nil && x.op == xIdent && c.recv != nil && c.recv.model != "" && c.recv.op == nil { // function load(Model, id) { return Model.findById(id) }
		e.spot = e.asker(x)
		defer func() { e.spot = place{} }()
	}
	if v, ok := e.routerCall(c); ok {
		return v
	}
	if v, ok := e.viewCall(c, plain(c.name)); ok {
		return v
	}
	if v, ok := e.trpcCall(c, plain(c.name)); ok {
		return v
	}
	e.cookieCall(c)
	if e.roleCall(c) {
		return nil
	}
	if v, ok := e.identityCall(c); ok {
		return v
	}
	if plain(c.name) == "setvalues" && c.recv != nil && c.recv.op != nil && len(c.args) == 1 { // Entry(user).CurrentValues.SetValues(model)
		rec := *c.recv
		rec.field = ""
		return e.mergeInto(&rec, c.args, c.line())
	}
	if n := plain(c.name); n == "copyproperties" || n == "map" || n == "updateentity" || n == "updatefromdto" || n == "partialupdate" {
		if v, ok := e.copyFields(c); ok {
			return v
		}
	}
	if v, ok := e.known(c); ok {
		return v
	}
	if v, ok := e.requestCall(c); ok {
		return v
	}
	if v, ok := e.sessionCall(c); ok {
		return v
	}
	if v, ok := e.phpStatement(c); ok {
		return v
	}
	if v, ok := e.dataCall(c); ok {
		e.mustExist(c, v)
		if e.file.lang == js && v != nil {
			e.tell(c, v)
		}
		return v
	}
	if v, ok := e.builtin(c); ok {
		return v
	}
	if v := e.callerOf(c); v != nil {
		return v
	}
	return e.unknown(c)
}

// mustExist: findOneOrFail and get_object_or_404 end the request when there is
// no such record, so what follows knows that there is one.
func (e *ev) mustExist(c *callSite, v *val) {
	if v == nil || v.op == nil || v.field != "" || v.op.write() || v.op.pre && !e.hot {
		return
	}
	n := strings.TrimSuffix(plain(c.name), "async")
	if !strings.HasSuffix(n, "orfail") && !strings.HasSuffix(n, "orthrow") && !strings.HasSuffix(n, "or404") && n != "sole" &&
		!(strings.HasPrefix(c.name, "find_by") && strings.HasSuffix(c.name, "!")) &&
		!(e.file.lang == py && n == "get" && strings.HasSuffix(dotted(c.recvx), ".objects")) {
		return
	}
	pos, _ := v.truthy()
	e.facts = e.facts.and(pos)
	e.settle(pos)
}

// cookieCall notes the cookies a handler sets.
func (e *ev) cookieCall(c *callSite) {
	n := plain(c.name)
	recv := plain(lastWord(c.recvx))
	switch {
	case n == "setcookie" || n == "setsecurecookie" || n == "addcookie":
	case n == "cookie" && e.file.lang == js && len(c.args) >= 2:
	case (n == "set" || n == "append" || n == "put") && hasAny(recv, "cookie"):
	default:
		return
	}
	name, v := argAt(c.args, 0), argAt(c.args, 1)
	if name == nil {
		name = either1([]*val{c.named["key"], c.named["name"]})
	}
	if v == nil {
		v = c.named["value"]
	}
	if v == nil && name != nil && name.obj != nil { // cookies().set({name, value})
		name, v = name.objGet("name"), name.objGet("value")
	}
	if name != nil && name.lit && v != nil {
		e.add(evCookie, c.line(), name.text, v)
	}
}

// roleCall is a library function that gives an account a role.
func (e *ev) roleCall(c *callSite) bool {
	switch strings.TrimSuffix(plain(c.name), "async") {
	case "addtorole", "addtoroles", "assignrole", "assignroles", "syncroles", "addrole", "attachrole", "giverole", "grantrole", "givepermissionto", "syncpermissions":
	default:
		return false
	}
	user, role := c.recv, argAt(c.args, 0)
	if len(c.args) >= 2 && (user == nil || user.op == nil) {
		user, role = c.args[0], c.args[1]
	}
	if user == nil || user.op == nil && user.obj == nil || role == nil {
		return false
	}
	if user.op != nil {
		if !userResource(user.op.res) {
			return false
		}
		e.write(user, "role", role, c.line())
		return true
	}
	o := e.newOp(opUpdate, "user", c.line(), c.text())
	o.sets = []cond{{field: "role", v: role}}
	return true
}

// callerOf: the token or the session of the request is given to a function
// whose code is not part of the project, such as users.FromToken(header). It
// gives back who that is, or nothing.
func (e *ev) callerOf(c *callSite) *val {
	n := plain(c.name)
	if !hasAny(n, "verif", "valid", "check", "auth", "lookup", "user", "account", "session", "principal", "identity", "introspect", "member", "current") ||
		hasAny(n, "parse", "decode", "split", "trim", "extract", "strip", "encode", "hash", "log", "format", "header", "has", "print", "create", "new", "save", "delete", "reset", "csrf") {
		return nil
	}
	for _, a := range c.args {
		q := a.request()
		if q == nil || q.whole || q.src&(srcHeader|srcCookie) == 0 || q.id != idNone {
			continue
		}
		if k := plain(q.key); !hasAny(k, "authorization", "token", "session", "jwt", "apikey") && k != "sid" || hasAny(k, "csrf", "xsrf") {
			continue
		}
		at := e.at(c.line(), c.name)
		return &val{id: idTrusted, field: idFieldOf(c.name), from: at, pos: facts{{k: fSignIn, at: at}}}
	}
	return nil
}

// tell gives the result of a query to its callback: find(..., (err, rows) => ...).
func (e *ev) tell(c *callSite, v *val) {
	n := len(c.args)
	if n == 0 || c.args[n-1] == nil || c.args[n-1].fn == nil || c.args[n-1].fn.fn == nil {
		return
	}
	k := c.args[n-1].fn
	ps := k.fn.params
	if len(ps) == 0 || !hasAny(plain(ps[0].name), "err") && plain(ps[0].name) != "e" {
		return
	}
	pos, neg := v.truthy()
	args := make([]*val, len(ps))
	args[0] = &val{err: true, pos: neg, neg: pos}
	if len(ps) > 1 {
		args[1] = v
	}
	base := e.facts
	e.run(k, nil, args, nil)
	e.dead, e.facts = false, base
}

// project runs functions and methods of the project itself.
func (e *ev) project(c *callSite) (*val, bool) {
	if v := e.aroundRouter(c); v != nil {
		return v, true
	}
	if x := c.recvx; x != nil && x.op == xCall && x.x != nil && x.x.op == xIdent && x.x.name == "super" && c.s.self != nil && c.s.fn != nil && c.s.fn.cls != nil { // super().save()
		for _, b := range e.p.lineage(c.s.fn.cls)[1:] {
			for _, f := range b.funcs {
				if f.name == c.name && f.body != nil {
					return e.run(&closure{fn: f, env: e.p.module(f.file).scope}, c.s.self, c.args, c.named), true
				}
			}
		}
		c.recv = c.s.self // the method of the library
		return nil, false
	}
	if m := c.fnv; m != nil && len(m.many) > 0 || c.recv != nil && len(c.recv.many) > 0 {
		if m == nil || len(m.many) == 0 {
			m = c.recv
		}
		var out []*val
		for _, f := range m.many {
			out = append(out, e.run(f.fn, f.fn.self, c.args, c.named))
			e.dead = false
		}
		return derive(out...), true
	}
	if c.recv == nil {
		v := c.fnv
		if v == nil {
			return nil, false
		}
		if v.fn != nil && v.fn.fn != nil {
			if v.fn.fn.body == nil {
				c.stub = v.fn.fn
				return nil, false
			}
			e.realHandler(c, v.fn)
			e.exact = !c.spread()
			return e.named(c, e.run(v.fn, nil, c.args, c.named)), true
		}
		if v.cls != nil {
			return e.construct(c), true
		}
		if v.model != "" && v.lib == "model" && v.op == nil && e.file.lang == py && (len(c.order) > 0 || len(c.args) > 0) && c.name != "" && c.name[0] >= 'A' && c.name[0] <= 'Z' { // Order(total=1)
			return e.fresh(v.model, c), true
		}
		return nil, false
	}
	r := c.recv
	if e.file.lang == rb && c.name == "new" && r.cls != nil {
		cc := *c
		cc.fnv, cc.recv = r, nil
		return e.construct(&cc), true
	}
	if e.file.lang == golang && r.obj != nil && r.obj.cls != nil && r.obj.get(c.name) == nil { // a function kept in a field: guards.Org(perm)
		if slices.ContainsFunc(r.obj.cls.fields, func(fl *field) bool { return fl.name == c.name && fl.typ == "func" }) {
			e.classField(r, r.obj.cls, c.name)
		}
	}
	if f := r.obj.get(c.name); f != nil {
		if f.fn != nil && f.fn.fn != nil && f.fn.fn.body != nil {
			self := r
			if f.fn.self != nil && f.fn.fn.lambda && (f.fn.fn.arrow || f.fn.fn.file == nil || f.fn.fn.file.lang != js) {
				self = nil
			}
			e.realHandler(c, f.fn)
			e.exact = !c.spread()
			return e.named(c, e.run(f.fn, self, c.args, c.named)), true
		}
		if f.cls != nil {
			c.fnv = f
			return e.construct(c), true
		}
		if f.lib != "" && r.obj.cls == nil {
			c.fnv = f
			c.recv = nil
			v, ok := e.known(c)
			c.recv = r
			return v, ok
		}
	}
	if r.obj != nil && r.obj.cls != nil && e.file.lang == py && e.p.method(r.obj.cls, c.name) == nil {
		if fl, own := e.p.fieldOf(r.obj.cls, c.name); fl != nil && fl.init != nil { // self.serializer_class(...)
			if k := e.p.class(lastName(dotted(fl.init)), own.file); k != nil {
				c.fnv = &val{cls: k}
				return e.construct(c), true
			}
		}
	}
	if e.file.lang == golang && r.obj != nil && r.obj.cls != nil && r.obj.cls.iface { // the real type has the fields the method uses
		if im := e.p.implementer(r.obj.cls); im != nil {
			r = e.p.instance(im)
		}
	}
	if w := e.askUser(r, c.name, c.args); w != nil {
		return w, true
	}
	if f := e.methodOf(r, c.name); f != nil {
		c.stub = f
		if f.body != nil {
			env := &scope{}
			if f.file != nil {
				env = e.p.module(f.file).scope
			}
			e.exact = !c.spread()
			if f.file != nil && f.file.lang == py && r.cls != nil && r.obj == nil && !f.static && len(c.args) > 0 && hasDeco(f.decos, "classmethod", "staticmethod") == nil && len(f.params) > 0 && f.params[0].name == "self" { // User.to_json(user)
				return e.named(c, e.run(&closure{fn: f, env: env}, c.args[0], c.args[1:], c.named)), true
			}
			return e.named(c, e.run(&closure{fn: f, env: env}, r, c.args, c.named)), true
		}
		if q := hasDeco(f.decos, "Query", "Select", "Update", "Delete", "Insert", "SqlQuery", "SqlUpdate"); q != nil {
			return e.annotated(c, f, q), true
		}
		return nil, false
	}
	// super.method(...)
	if c.recvx != nil && c.recvx.op == xIdent && (c.recvx.name == "super" || c.recvx.name == "parent" || c.recvx.name == "base") && c.s.self != nil && c.s.fn != nil && c.s.fn.cls != nil {
		for _, b := range e.p.lineage(c.s.fn.cls)[1:] {
			for _, f := range b.funcs {
				if f.name == c.name && f.body != nil {
					return e.run(&closure{fn: f, env: e.p.module(f.file).scope}, c.s.self, c.args, c.named), true
				}
			}
		}
	}
	if strings.HasPrefix(r.lib, "file:") {
		if f := e.p.byPath[r.lib[5:]]; f != nil {
			if v := e.p.export(f, c.name); v != nil {
				if v.fn != nil && v.fn.fn != nil && v.fn.fn.body != nil {
					e.exact = !c.spread()
					return e.named(c, e.run(v.fn, nil, c.args, c.named)), true
				}
				if v.cls != nil {
					c.fnv = v
					return e.construct(c), true
				}
			}
		}
		return nil, false
	}
	if strings.HasPrefix(r.lib, "mod:") && e.file.lang == golang {
		fs := e.p.packageFiles(r.lib[4:])
		if f := topFunc(fs, c.name); f != nil && f.body != nil {
			return e.named(c, e.run(&closure{fn: f, env: e.p.module(f.file).scope}, nil, c.args, c.named)), true
		}
	}
	return nil, false
}

func argExpr(c *callSite, i int) *expr {
	if i < len(c.argx) {
		return c.argx[i]
	}
	return nil
}

// askUser runs a method of the application's own user class for the signed-in
// user, as in current_user.compliance?, when it says that he has a role.
func (e *ev) askUser(v *val, name string, args []*val) *val {
	if v == nil || v.id != idTrusted || v.op != nil || v.field != "" || v.col {
		return nil
	}
	c := e.p.userClass()
	if c == nil {
		return nil
	}
	f := e.p.method(c, name)
	if f == nil || f.body == nil || len(e.stack) > 0 && e.stack[len(e.stack)-1] == f {
		return nil
	}
	base, dead := e.facts, e.dead
	env := e.p.module(f.file).scope
	w := e.run(&closure{fn: f, env: env}, v, args, nil)
	e.facts, e.dead = base, dead
	if pos, _ := w.truthy(); pos.has(fRole) {
		return w
	}
	return nil
}

// userClass is the class of the accounts, if there is just one.
func (p *project) userClass() *class {
	if p.userOnce {
		return p.user
	}
	p.userOnce = true
	for _, n := range []string{"User", "Account", "Member", "Customer", "ApplicationUser", "AppUser", "CustomUser"} {
		for _, c := range p.classes[n] {
			if r := p.modelName(c); r != "" && userResource(r) {
				p.user = c
				return c
			}
		}
	}
	return nil
}

// methodOf finds the function a method call reaches.
func (e *ev) methodOf(r *val, name string) *fn {
	if r == nil {
		return nil
	}
	var c *class
	switch {
	case r.cls != nil:
		c = r.cls
	case r.obj != nil && r.obj.cls != nil:
		c = r.obj.cls
	case r.op != nil && r.field == "" && !r.col:
		// A method the model class defines: order.owned_by?(user).
		c = e.p.class(camel(r.op.res), e.file)
	case r.model != "" && r.typ == "":
		c = e.p.class(camel(r.model), e.file)
	}
	if c == nil {
		return nil
	}
	if f := e.p.method(c, name); f != nil {
		return f
	}
	if im := e.p.implementer(c); im != nil {
		if f := e.p.method(im, name); f != nil {
			return f
		}
	}
	for _, x := range e.p.lineage(c) { // a declaration without a body
		for _, f := range x.funcs {
			if f.name == name {
				return f
			}
		}
	}
	return nil
}

// locked: the repository method is declared with @Lock, so that nobody else can
// change the row before this transaction ends.
func (c *callSite) locked() bool {
	return c.stub != nil && c.stub.body == nil && hasDeco(c.stub.decos, "Lock") != nil
}

// annotated runs @Query("select ... where id = :id") of a repository.
func (e *ev) annotated(c *callSite, f *fn, q *deco) *val {
	args := &object{}
	for i, p := range f.params {
		n := p.name
		if d := hasDeco(p.decos, "Param", "Bind"); d != nil && len(d.args) > 0 {
			if s, ok := d.args[0].str(); ok {
				n = s
			}
		}
		args.set(n, argAt(c.args, i))
	}
	var t *expr
	if len(q.args) > 0 {
		t = q.args[0]
		if t.op == xNamed {
			t = namedArg(q.args, "value", "nativeQuery")
		}
	}
	if s, ok := t.str(); ok {
		if v := e.sqlOp(&val{lit: true, text: s}, []*val{{obj: args}}, c.line(), c.text()); v != nil {
			if v.op != nil && c.locked() {
				v.op.lock = true
			}
			return v
		}
	}
	return derive(c.args...)
}

// named adds what a function's name says when its body did not show it.
func (e *ev) named(c *callSite, v *val) *val {
	if e.dead {
		return v
	}
	if v != nil && (v.fn != nil || v.guard != nil || v.router != nil) { // requireUser(handler) gives a handler
		return v
	}
	n := plain(c.name)
	if identityGetter(n) && v.caller() == nil && v.claimed() == nil && (v == nil || !v.lit || v.isnull) && !v.hasFact(fSignIn) {
		if e.facts.has(fSignIn) && v == nil {
			return v
		}
		out := &val{id: idTrusted, from: e.at(c.line(), c.name)}
		if strings.HasSuffix(n, "id") {
			out.field = "id"
		}
		if strings.HasPrefix(n, "require") || strings.HasPrefix(n, "ensure") || strings.HasPrefix(n, "must") || strings.HasPrefix(n, "assert") {
			e.facts = e.facts.and(facts{{k: fSignIn, at: out.from}})
		}
		return out
	}
	return v
}

func (v *val) hasFact(k factKind) bool {
	return v != nil && (v.pos.has(k) || v.neg.has(k))
}

// construct makes an instance, a new record or a library object.
func (e *ev) construct(c *callSite) *val {
	var cv *val
	name := ""
	if c.x.x != nil {
		name = lastName(dotted(c.x.x))
	}
	if c.fnv != nil && c.fnv.cls != nil {
		cv = c.fnv
	} else if c.x.op == xNew {
		cv = e.eval(c.x.x, c.s)
		if len(c.args) == 0 && c.named == nil {
			e.arguments(c)
		}
	}
	c.name = name
	line := c.line()
	if pkg, typ, ok := strings.Cut(strings.TrimLeft(c.x.name, "*&"), "."); ok && e.file.lang == golang && (cv == nil || cv.cls == nil) { // handlers.Orders{DB: db}
		if im, ok := e.file.imports[pkg]; ok {
			if v := e.p.goMember(im.mod, typ); v != nil && v.cls != nil {
				cv = v
			}
		}
	}
	if cv != nil && cv.fn != nil && cv.fn.fn != nil { // new Handler(db), a function used as a class
		self := &val{obj: &object{fields: map[string]*val{}}, typ: name, line: line}
		v := e.run(cv.fn, self, c.args, c.named)
		e.dead = false
		if v != nil && v.obj != nil {
			return v
		}
		return self
	}
	if cv == nil || cv.cls == nil {
		if cv != nil && cv.model != "" && !strings.HasPrefix(cv.lib, "mod:") { // new Order({...}) with a mongoose model
			return e.fresh(cv.model, c)
		}
		c.fnv = cv
		c.recv = nil
		if v, ok := e.library(c); ok {
			return v
		}
		if a := argAt(c.args, 0); name == "Collection" && a != nil && a.lit && a.text != "" { // new Mongo.Collection("orders")
			return &val{lib: "model", model: resource(tableName(a.text)), line: line}
		}
		if name == "NextResponse" || name == "Response" || name == "HTMLResponse" || name == "HtmlResponse" {
			for _, a := range c.args {
				e.show(a, line)
			}
			if h := argAt(c.args, 1); name[0] == 'H' || h != nil && h.obj != nil && strings.Contains(strings.ToLower(allText(h, 3)), "text/html") {
				e.htmlOut(c, "nextresponse", line)
			}
		}
		v := derive(c.args...)
		if v == nil {
			v = &val{}
		} else {
			n := *v
			v = &n
		}
		v.typ = name
		for _, a := range c.args {
			if a != nil && a.obj != nil && a.obj.cls == nil {
				v.obj = a.obj
			}
		}
		if len(c.order) > 0 {
			o := &object{}
			for _, k := range c.order {
				o.set(k, c.named[k])
			}
			v.obj = o
		}
		return v
	}
	cl := cv.cls
	if a := argAt(c.args, 0); e.file.lang == golang && len(c.args) == 1 && a != nil && a.fn != nil {
		for _, x := range e.p.lineage(cl) {
			if x.call { // Handler(s.getOrder): the same function, seen as another type
				return a
			}
		}
	}
	if e.file.lang == py {
		if e.p.isA(cl, "FlaskForm") || e.p.isA(cl, "Form") && strings.HasPrefix(cl.file.imports["Form"].mod, "wtforms") {
			return e.wtForm(cl, c, line)
		}
		if e.p.isSerializer(cl) {
			return e.serializer(cl, c, "", line)
		}
	}
	if r := e.p.modelName(cl); r != "" {
		return e.fresh(r, c)
	}
	v := &val{typ: cl.name, obj: &object{cls: cl, fields: map[string]*val{}}, line: line}
	if r := e.p.repositoryOf(cl); r != "" {
		v.lib, v.model = "model", r
	}
	for _, p := range e.p.instance(cl).obj.order {
		v.obj.set(p, e.p.instance(cl).obj.fields[p])
	}
	for _, n := range []string{"constructor", "__init__", "__construct", "initialize", cl.name} {
		if f := e.p.method(cl, n); f != nil {
			e.run(&closure{fn: f, env: e.p.module(f.file).scope}, v, c.args, c.named)
			e.dead = false
			break
		}
	}
	// new Command(slug), Kotlin data classes, C# records: fields by position.
	set := func(k string, a *val) {
		if a != nil && v.obj.get(k) == nil {
			v.obj.set(k, a)
		}
	}
	for i, a := range c.args {
		if a != nil && a.op != nil && a.field == "" && !a.col && e.file.lang == py && c.spread() { // Order(**row)
			for _, x := range e.p.lineage(cl) {
				for _, f := range x.fields {
					v.obj.set(f.name, &val{op: a.op, field: f.name, line: line})
				}
			}
			continue
		}
		if a != nil && a.obj != nil && a.obj.cls == nil && (e.file.lang == cs || e.file.lang == golang && c.x.name != "") && i == len(c.args)-1 {
			for _, k := range a.obj.order {
				set(k, a.obj.fields[k])
			}
			continue
		}
		if i < len(cl.fields) {
			set(cl.fields[i].name, a)
		}
	}
	for _, k := range c.order {
		set(k, c.named[k])
	}
	return v
}

// allText is every constant text in an object, however deep.
func allText(v *val, depth int) string {
	if v == nil || depth < 0 {
		return ""
	}
	t := ""
	if v.lit {
		t = v.text + " "
	}
	if v.obj != nil {
		for _, k := range v.obj.order {
			t += k + " " + allText(v.obj.fields[k], depth-1)
		}
	}
	for _, x := range v.list {
		t += allText(x, depth-1)
	}
	return t
}

// fresh is a new record that is not stored yet.
func (e *ev) fresh(res string, c *callSite) *val {
	e.seq++
	o := &dataOp{kind: opCreate, res: res, file: e.file, line: c.line(), facts: e.facts, seq: e.seq, fresh: true, pre: !e.hot, via: c.text()}
	o.sets, o.all = setsOf(c.args, c.named, c.order)
	return recordOf(o, c.line())
}

// builtin handles functions of the languages themselves.
func (e *ev) builtin(c *callSite) (*val, bool) {
	r := c.recv
	cbs := c.callbacks()
	n := plain(c.name)
	if r != nil {
		switch n {
		case "then", "ifpresent", "flatmap", "let", "also", "map", "foreach", "each", "filter", "tap", "ifpresentorelse", "some", "every", "find", "findindex", "reduce", "sort", "collect", "select", "any", "all", "eachwithindex", "mapnotnull", "firstornull", "run", "apply", "use", "find_each", "findeach", "transform", "anymatch", "allmatch", "reject", "detect":
			if len(cbs) == 0 {
				if (n == "map" || n == "collect" || n == "find" || n == "filter") && len(c.args) == 0 {
					return r, true
				}
				break
			}
			arg := r
			if n != "then" && n != "ifpresent" && n != "let" && n != "tap" && n != "also" && n != "apply" && n != "run" && n != "use" && n != "ifpresentorelse" {
				arg = elem(r)
			}
			a := []*val{arg}
			if n == "reduce" {
				a = []*val{nil, arg}
			}
			base := e.facts
			pos, _ := r.truthy()
			if r.op != nil && (n == "map" || n == "ifpresent" || n == "let") {
				e.facts = e.facts.and(pos)
			}
			v := e.run(cbs[0], nil, a, nil)
			after := e.facts
			dead := e.dead
			e.dead = false
			e.facts = base
			if n == "then" && !dead {
				e.facts = after // a promise that goes on
			}
			for _, k := range cbs[1:] {
				e.run(k, nil, nil, nil)
				e.dead = false
				e.facts = base
			}
			switch n {
			case "foreach", "each", "eachwithindex", "also", "tap", "apply", "findeach", "filter", "sort", "reject", "find", "detect", "firstornull":
				if v != nil && len(v.conds) == 0 && (n == "filter" || n == "find" || n == "detect") {
					// Rows picked by comparing them in memory.
					if pos, _ := v.truthy(); len(pos) > 0 {
						out := *r
						out.pos = pos
						if r.op != nil && pos.owns(r.op) {
							r.op.owned = true
						}
						return &out, true
					}
				}
				return r, true
			case "some", "every", "any", "all", "anymatch", "allmatch":
				if v != nil {
					return &val{pos: v.pos, neg: v.neg, parts: []*val{r}}, true
				}
				return derive(r), true
			case "map", "collect", "mapnotnull", "select":
				if v == nil {
					return derive(r), true
				}
				return v, true
			}
			if v == nil && dead {
				return nil, true
			}
			return v, true
		case "catch", "finally", "rescue":
			for _, k := range cbs {
				base := e.facts
				e.cond++
				e.run(k, nil, []*val{{err: true}}, nil)
				e.cond--
				e.dead, e.facts = false, base
			}
			return r, true
		case "orelsethrow", "orelse", "orelseget", "get", "getorthrow", "unwrap", "expect", "orthrow", "value", "result", "await", "getawaiter", "getresult", "block", "join", "topromise", "isok", "lean", "exec":
			if len(cbs) > 0 && (n == "orelseget" || n == "orelse") {
				base := e.facts
				e.run(cbs[0], nil, nil, nil)
				e.dead, e.facts = false, base
			}
			if n == "orelsethrow" || n == "getorthrow" || n == "unwrap" || n == "orthrow" || n == "expect" {
				pos, _ := r.truthy()
				e.facts = e.facts.and(pos)
				e.settle(pos)
			}
			if n == "get" || n == "value" || n == "join" {
				if len(c.args) > 0 {
					if k := c.args[0]; k != nil && k.lit && n == "get" {
						return e.member(r, k.text, c.x, c.s), true
					} else if n == "join" && k != nil && k.lit && !r.lit && r.op == nil && r.src == 0 && r.lib == "" && len(r.list)+len(r.parts) > 0 { // [order.id, order.email].join(",")
						return derive(append(append([]*val{}, r.list...), r.parts...)...), true
					}
					break
				}
			}
			return r, true
		case "ispresent", "present", "exists", "isnotempty", "isnotnull", "notnull":
			if r.absent {
				return yes(false), true
			}
			pos, neg := r.truthy()
			return &val{pos: pos, neg: neg, parts: []*val{r}}, true
		case "isempty", "blank", "isnull", "nil", "isnullorempty", "isnullorwhitespace":
			t := r
			if len(c.args) == 1 { // string.IsNullOrEmpty(x)
				t = c.args[0]
			}
			if t != nil && t.absent {
				return yes(true), true
			}
			pos, neg := t.truthy()
			return &val{pos: neg, neg: pos, parts: []*val{t}}, true
		case "equals", "equalsignorecase", "eql", "is", "localecompare", "iseq", "isequal":
			if len(c.args) >= 1 {
				l, w := r, c.args[0]
				if len(c.args) == 2 && (r.lib != "" || r.cls != nil) { // Objects.equals(a, b)
					l, w = c.args[0], c.args[1]
				}
				return e.compare("==", l, w, c.line()), true
			}
		case "includes", "contains", "indexof", "has", "haskey", "containskey", "include", "member", "in", "hasownproperty", "test", "matches", "match", "exec1", "endswith", "startswith", "search":
			if len(c.args) >= 1 {
				l, w := c.args[0], r
				if n == "endswith" || n == "startswith" || n == "search" || n == "match" && r.src != 0 {
					l, w = r, c.args[0]
				}
				v := e.compare("in", l, w, c.line())
				if v != nil && v.file == nil {
					e.fileCheck(l, w, n, v)
				}
				return v, true
			}
		case "push", "append", "add", "unshift":
			if r.obj == nil && r.op == nil && r.lib == "" && r.src == 0 && r.id == 0 && r.model == "" {
				r.list = append(r.list, c.args...)
				r.lit = false
				return r, true
			}
		case "bind", "call":
			if r.fn != nil {
				if n == "bind" {
					f := *r.fn
					f.args = append(append([]*val{}, f.args...), c.args[min(1, len(c.args)):]...)
					if len(c.args) > 0 {
						f.self = c.args[0]
					}
					return &val{fn: &f, line: r.line}, true
				}
				return e.run(r.fn, argAt(c.args, 0), c.args[min(1, len(c.args)):], nil), true
			}
		case "assign":
			// Object.assign(user, req.body)
			if len(c.args) >= 2 && c.args[0] != nil {
				return e.mergeInto(c.args[0], c.args[1:], c.line()), true
			}
		case "format":
			if r.lit && r.text != "" {
				return format(r, &val{list: append([]*val{}, c.args...)}), true
			}
		case "stringify", "parse", "string", "parseint", "tostring", "trim", "strip", "tolowercase", "touppercase", "lower", "upper", "toint", "tos", "toi", "fromstring", "valueof", "decode", "encode", "replace", "number", "tolower", "toupper", "toguid", "asstring", "tolong", "touuid", "tryparse":
			v := r
			if len(c.args) > 0 && (r.lib != "" || r.cls != nil || r.typ != "") {
				v = c.args[0]
			}
			if v != nil {
				return v, true
			}
		}
		if r.fn != nil && n == "apply" {
			return e.run(r.fn, nil, flatten(c.args[min(1, len(c.args)):]), nil), true
		}
		return nil, false
	}
	if e.file.lang == php && c.name == "require" {
		return e.include(c), true
	}
	switch c.name {
	case "wrap": // MikroORM: wrap(order).assign(data)
		if a := argAt(c.args, 0); e.file.lang == js && a != nil && a.field == "" && (a.op != nil || a.id == idTrusted) {
			return a, true
		}
	case "require", "import":
		if a := argAt(c.args, 0); a != nil && a.lit && e.file.lang == js {
			if g := e.p.resolve(e.file, a.text); g != nil {
				return e.p.export(g, ""), true
			}
			return &val{lib: "mod:" + strings.TrimPrefix(a.text, "node:")}, true
		}
	case "filter_input", "filter_input_array": // filter_input(INPUT_GET, "id", FILTER_VALIDATE_INT)
		if e.file.lang == php && len(c.argx) > 0 {
			src := map[string]uint16{"INPUT_GET": srcQuery, "INPUT_POST": srcBody, "INPUT_COOKIE": srcCookie, "INPUT_SERVER": srcHeader}[lastName(dotted(c.argx[0]))]
			if c.name == "filter_input_array" {
				return &val{src: src, whole: true, limit: len(c.args) > 1}, src != 0
			}
			return &val{src: src, key: textOf(argAt(c.args, 1)), line: c.line()}, src != 0
		}
	case "str", "int", "String", "Number", "parseInt", "intval", "strval", "trim", "strtolower", "htmlspecialchars", "addslashes", "BigInt", "Boolean", "bool", "UUID", "ObjectId", "list", "tuple", "dict", "set", "sorted", "reversed", "Integer", "abs", "round", "float", "parseFloat", "floatval", "Array", "iter", "next", "enumerate", "json_decode", "unquote", "urldecode", "filter_var", "mysqli_real_escape_string", "escape", "stripslashes", "sanitize_text_field", "absint", "wp_unslash", "esc_html", "strip_tags", "strtoupper", "nl2br", "toRaw", "unref", "structuredClone", "cache":
		a := argAt(c.args, 0)
		if c.name == "mysqli_real_escape_string" {
			a = argAt(c.args, 1)
		}
		if len(cbs) > 0 && c.name == "cache" {
			return c.args[0], true
		}
		if a == nil && len(c.order) > 0 {
			o := &object{}
			for _, k := range c.order {
				o.set(k, c.named[k])
			}
			return &val{obj: o}, true
		}
		if a != nil && a.lit {
			return &val{lit: true, text: a.text, parts: a.parts, truth: a.truth}, true
		}
		return a, true
	case "zip", "array_combine": // dict(zip(names, row))
		return derive(c.args...), len(c.args) > 1
	case "type":
		if a := argAt(c.args, 0); e.file.lang == py && c.recv == nil && len(c.args) == 1 && a != nil && a.field == "" { // query(type(current_user))
			switch {
			case a.id == idTrusted && a.op == nil:
				return &val{model: "user"}, true
			case a.op != nil && a.op.res != "" && !a.col:
				return &val{model: a.op.res}, true
			}
		}
	case "getattr":
		if k := argAt(c.args, 1); k != nil && k.lit {
			return e.member(c.args[0], k.text, c.x, c.s), true
		}
	case "setattr":
		if len(c.args) == 3 && c.args[0] != nil {
			if k := c.args[1]; k != nil && k.lit {
				e.setMember(c.args[0], k.text, c.args[2], c.x, c.s)
			} else if names := fixedNames(k); names != nil { // for key in ("name", "city")
				for _, n := range names {
					e.setMember(c.args[0], n, &val{src: c.args[2].request().srcOr0(), key: n, line: c.line(), parts: []*val{c.args[2]}}, c.x, c.s)
				}
			} else if c.args[2].request() != nil {
				r := c.args[0].record()
				if a := c.args[0]; r == nil && a.id == idTrusted && a.op == nil && a.field == "" {
					r = e.self(a, c.line())
				}
				if r != nil {
					e.write(r, "", e.openBody(c.args[2]), c.line())
				}
			}
			return nil, true
		}
	case "strcmp", "strcasecmp", "strncmp": // 0 when both are the same
		if len(c.args) >= 2 && c.recv == nil {
			if v := e.compare("==", c.args[0], c.args[1], c.line()); v != nil {
				return &val{pos: v.neg, neg: v.pos, line: c.line()}, true
			}
		}
	case "includes", "contains", "has", "include?", "member?":
		if c.recvx != nil && r == nil && len(c.args) == 1 {
			if fs := e.listed(c.args[0], nil, c.recvx, c.line()); fs != nil {
				return &val{pos: fs, line: c.line()}, true
			}
		}
	case "in_array":
		if len(c.args) >= 2 {
			v := e.compare("in", c.args[0], c.args[1], c.line())
			if fs := e.listed(c.args[0], c.args[1], argExpr(c, 1), c.line()); fs != nil && len(v.pos)+len(v.neg) == 0 {
				v.pos = fs
			}
			e.fileCheck(c.args[0], c.args[1], "in", v)
			return v, true
		}
	case "strpos", "stripos", "str_contains", "preg_match", "str_ends_with", "strstr", "stristr":
		if len(c.args) >= 2 {
			l, w := c.args[0], c.args[1]
			if c.name == "preg_match" {
				l, w = w, l
			}
			v := e.compare("in", l, w, c.line())
			e.fileCheck(l, w, plain(c.name), v)
			return v, true
		}
	case "array_merge", "array_replace", "copyProperties", "extend", "merge":
		return derive(c.args...), true
	case "asyncio", "gather":
		return &val{list: c.args}, true
	case "isinstance", "len", "count", "sizeof", "typeof", "is_array", "is_null", "is_string", "is_numeric":
		a := argAt(c.args, 0)
		pos, neg := a.truthy()
		if c.name == "is_null" {
			pos, neg = neg, pos
		}
		return &val{pos: pos, neg: neg, parts: []*val{a}}, true
	case "include", "include_once", "require_once":
		return e.include(c), true
	}
	return nil, false
}

// copyFields is BeanUtils.copyProperties(from, to, "id") and the like: all
// fields of a request go into a stored record, except the ones named.
func (e *ev) copyFields(c *callSite) (*val, bool) {
	if len(c.args) < 2 {
		return nil, false
	}
	from, to := c.args[0], c.args[1]
	if from != nil && from.op != nil && to != nil && to.whole { // Apache Commons has it the other way round
		from, to = to, from
	}
	if from == nil || !from.whole || to == nil || to.op == nil || to.field != "" || to.col {
		return nil, false
	}
	w := *from
	w.keys = append([]string(nil), from.keys...)
	for _, a := range c.args[2:] {
		for _, x := range append([]*val{a}, a.listOrNil()...) {
			if x != nil && x.lit && x.text != "" {
				w.drop(x.text)
			}
		}
	}
	e.write(to, "", &w, c.line())
	return to, true
}

// fixedNames are the names a value can have when all of them are written in
// the code.
func fixedNames(k *val) []string {
	if k == nil || !k.alt || len(k.parts) == 0 {
		return nil
	}
	var out []string
	for _, p := range k.parts {
		if p == nil || !p.lit || p.text == "" {
			return nil
		}
		out = append(out, p.text)
	}
	return out
}

func (v *val) srcOr0() uint16 {
	if v == nil {
		return 0
	}
	return v.src
}

// openBody is a value that carries whatever field the caller sent.
func (e *ev) openBody(v *val) *val {
	if w := wholeIn(v); w != nil {
		return w
	}
	return &val{src: srcBody, whole: true}
}

// mergeInto copies fields into a target: a record, or a plain object.
func (e *ev) mergeInto(t *val, from []*val, line int32) *val {
	if t.id == idTrusted && t.op == nil && t.field == "" && t.obj == nil { // Object.assign(req.user, req.body)
		e.mergeInto(e.self(t, line), from, line)
		return t
	}
	if t.op != nil && t.field == "" {
		sets, all := setsOf(from, nil, nil)
		if all != nil {
			e.write(t, "", all, line)
		}
		for _, s := range sets {
			e.write(t, s.field, s.v, line)
		}
		return t
	}
	out := &val{obj: &object{}, line: line}
	for _, x := range append([]*val{t}, from...) {
		if x == nil {
			continue
		}
		if x.obj != nil {
			for _, k := range x.obj.order {
				out.obj.set(k, x.obj.fields[k])
				if t.obj != nil && x != t {
					t.obj.set(k, x.obj.fields[k])
				}
			}
			out.parts = append(out.parts, x.parts...)
		} else {
			out.parts = append(out.parts, x)
			if t.obj != nil && x != t {
				t.parts = append(t.parts, x)
			}
		}
	}
	return out
}

// include runs a PHP file at the place where it is included.
func (e *ev) include(c *callSite) *val {
	a := argAt(c.args, 0)
	if a == nil || !a.lit || e.file.lang != php {
		return nil
	}
	name := a.text
	if i := strings.LastIndex(name, holeMark); i >= 0 {
		name = name[i+1:]
	}
	name = strings.TrimLeft(strings.ReplaceAll(name, `\`, "/"), "/")
	g := e.p.phpFile(e.file, name)
	if g == nil {
		return nil
	}
	if e.included == nil {
		e.included = map[*file]bool{}
	}
	if e.included[g] || len(e.stack) >= maxDepth {
		return nil
	}
	e.included[g] = true
	for _, x := range g.funcs {
		if x.outer == nil && x.cls == nil && !x.lambda {
			c.s.define(x.name, &val{fn: &closure{fn: x, env: e.p.module(g).scope}, line: x.line})
		}
	}
	save := e.file
	e.file = g
	ret := false
	n := 0
	if e.frame != nil {
		n = len(e.frame.rets)
	}
	ret = e.exec(g.top, c.s)
	e.file = save
	if ret && e.frame != nil {
		if len(e.frame.rets) > n { // "return [...]" gives the value to include
			v := e.frame.rets[len(e.frame.rets)-1].v
			e.frame.rets = e.frame.rets[:n]
			return v
		}
		e.dead = true
	}
	return nil
}

func (p *project) phpFile(from *file, name string) *file {
	name = path.Clean(name)
	for d := from.dir; ; d = path.Dir(d) {
		if g, ok := p.byPath[path.Join(d, name)]; ok {
			return g
		}
		if d == "." || d == "/" || d == "" || d == path.Dir(d) {
			break
		}
	}
	base := strings.TrimSuffix(path.Base(name), path.Ext(name))
	var best *file
	for _, g := range p.stems[base] {
		if g.lang == php && strings.HasSuffix(g.path, strings.TrimLeft(strings.ReplaceAll(name, "../", ""), "./")) && (best == nil || common(g.path, from.path) > common(best.path, from.path)) {
			best = g
		}
	}
	return best
}

// handles: a function that looks like a request handler.
func handles(f *fn) bool {
	if f == nil {
		return false
	}
	for i, p := range f.params {
		if i > 1 {
			break
		}
		switch plain(p.name) {
		case "req", "request", "ctx", "context", "c", "r", "res", "event", "w":
			return true
		}
	}
	return f.file != nil && f.file.lang == py && len(f.params) > 0
}

// unknown is a call the analysis cannot look into: its result is made of
// its arguments, and functions it was given may run.
var builtinPy = set("hasattr getattr setattr isinstance callable id type print repr str url_for update_wrapper wraps")

func (e *ev) unknown(c *callSite) *val {
	if e.quiet && c.recv == nil || e.quiet && c.recv != nil && strings.HasPrefix(c.recv.lib, "mod:") {
		// A handler wrapped by a library: withAuth(handler).
		for i := len(c.args) - 1; i >= 0; i-- {
			a := c.args[i]
			if a == nil || a.fn == nil && a.cls == nil || a.fn != nil && !handles(a.fn.fn) {
				continue
			}
			out := *a
			if f := guardFacts(c.name, e.at(c.line(), c.name)); len(f) > 0 {
				g := &guard{name: c.name, facts: f}
				if a.guard != nil {
					g = &guard{name: a.guard.name, facts: a.guard.facts.and(f)}
				}
				out.guard = g
			}
			return &out
		}
	}
	res := derive(append([]*val{c.recv}, c.args...)...)
	if c.recv != nil && (c.recv.lib != "" || c.recv.model != "" || c.recv.obj != nil || c.recv.router != nil) && c.recv.id == 0 && c.recv.op == nil && c.recv.src == 0 {
		res = derive(c.args...)
	}
	for _, k := range c.order {
		if v := c.named[k]; v != nil && !v.lit {
			res = derive(res, v)
		}
	}
	base := e.facts
	locked, hard := lockWord(c.x.x), hardLock(c.x)
	passed := false // db.InTx(ctx, func(tx pgx.Tx) error {...}) gives back the error of its block
	for _, k := range c.callbacks() {
		if e.file.lang == golang {
			passed = passed || k.fn.ret == "error"
			locked = locked || slices.ContainsFunc(k.fn.params, func(p param) bool { return lastName(p.typ) == "Tx" })
		}
	}
	if locked {
		e.tx++
	}
	if hard {
		e.lk++
		defer func() { e.lk-- }()
	}
	var out *val
	for _, k := range c.callbacks() {
		if e.file.lang == py && !k.fn.lambda && builtinPy[c.name] {
			continue // hasattr(view, "done") does not call it
		}
		args := make([]*val, len(k.fn.params))
		for i, p := range k.fn.params {
			pn := plain(p.name)
			switch {
			case i == 0 && len(k.fn.params) > 1 && hasAny(pn, "err"):
				pos, neg := res.truthy()
				args[i] = &val{err: true, pos: neg, neg: pos}
			case pn == "tx" || pn == "trx" || pn == "transaction" || pn == "t" || pn == "manager" || pn == "client":
				args[i] = &val{lib: "db"}
			case pn == "req" || pn == "request" || pn == "ctx" || pn == "context" || pn == "c":
				args[i] = e.req
			case pn == "res" || pn == "response" || pn == "next":
				args[i] = &val{lib: "name:" + p.name}
			default:
				args[i] = elem(res)
			}
		}
		v := e.run(k, nil, args, nil)
		if v != nil {
			out = v
		}
		dead := e.dead
		e.dead = false
		if locked && !dead {
			continue // the block of a transaction is part of the flow
		}
		e.facts = base
	}
	if locked {
		e.tx--
	}
	if out != nil && (locked || passed || len(c.args) == 1) {
		return out
	}
	return res
}

// spread: some arguments are a list whose length is not known.
func (c *callSite) spread() bool {
	for _, a := range c.argx {
		if a != nil && a.op == xSpread {
			return true
		}
	}
	return false
}
