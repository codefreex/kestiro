// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package access

import (
	"slices"
	"strings"
)

// Where the parts of a request are found, in the words of every framework.
var requestParts = map[string]uint16{
	"body": srcBody, "json": srcBody, "data": srcBody, "form": srcBody, "post": srcBody, "payload": srcBody, "rawbody": srcBody, "parsedbody": srcBody, "request": 0, "values": srcBody | srcQuery,
	"postform": srcBody, "multipartform": srcBody, "formdata": srcBody, "bodyparser": srcBody, "validateddata": srcBody, "event": 0,
	"params": srcPath, "kwargs": srcPath, "viewargs": srcPath, "pathparams": srcPath, "routevalues": srcPath, "pathparameters": srcPath, "pathvariables": srcPath, "vars": srcPath, "matchinfo": srcPath,
	"query": srcQuery, "args": srcQuery, "get": srcQuery, "queryparams": srcQuery, "querystring": srcQuery, "searchparams": srcQuery, "querystringparameters": srcQuery, "rawquery": srcQuery,
	"headers": srcHeader, "header": srcHeader, "meta": srcHeader, "server": srcHeader,
	"cookies": srcCookie, "cookie": srcCookie, "signedcookies": srcSigned,
	"files": srcFile, "file": srcFile,
	"req": 0, "raw": 0, "routeoptions": 0, "nexturl": 0, "url": 0, "native": 0, "nativerequest": 0, "httprequest": 0, "input": srcBody,
}

// phpRequestPart are the parts of a PHP request object. Every other name is a
// field the caller sent.
var phpRequestPart = set("request query attributes cookies files server headers session")

var sessionKeys = set("user uid userid username loggedin isloggedin login logged authenticated isauthenticated auth account accountid member memberid customer customerid email admin isadmin role userrole id currentuser usr userinfo usertype profile client employee student staff isauth authuser signedin sub identity principal level access privilege permissions employeeid clientid adminid name passport orgid organizationid tenantid companyid")

// identityWord: a name that says who the caller is or what he may do.
func identityWord(name string) bool {
	n := plain(name)
	return sessionKeys[n] && n != "name" && n != "id" && n != "level" && n != "access" && n != "client" && n != "profile" || strings.HasSuffix(n, "userid") || strings.HasSuffix(n, "username") || strings.HasSuffix(n, "userrole") || strings.HasSuffix(n, "isadmin") || n == "jwtpayload" || n == "tokenpayload" || n == "authpayload"
}

func identityGetter(n string) bool {
	switch n {
	case "getserversession", "getsession", "auth", "currentuser", "getcurrentuser", "getauth", "getuser", "getidentity", "getjwtidentity", "getuserid", "getcurrentuserid", "getauthuser", "getauthenticateduser", "getloggedinuser", "getuserfromrequest", "getuserfromtoken", "getuserfromsession", "loaduser", "currentuserid", "requestuser", "authenticateduser", "wpgetcurrentuser", "getauthenticateduserid", "userfromrequest", "userfromcontext", "getuserfromcontext", "getsessionuser", "getsessionuserid", "getauthsession", "unstablegetserversession", "getclaims", "getverifiedsession", "verifysession", "loggedinuser", "getloggedinuserid", "authenticaterequest", "extractuserid", "currentmember", "currentaccount", "currentcustomer", "currentperson", "authuser", "authenticateduserid", "getprincipal", "getusercontext":
		return true
	}
	for _, p := range []string{"require", "ensure", "must", "assert"} {
		if strings.HasPrefix(n, p) && hasAny(n, "user", "auth", "session", "login", "signedin", "signin") && !hasAny(n, "param", "unique", "exists", "notexist") {
			return true
		}
	}
	return false
}

// blank: nothing is known about the value.
func blank(v *val) bool {
	return v == nil || v.src == 0 && v.id == 0 && v.op == nil && (v.lib == "" || strings.HasPrefix(v.lib, "mod:") || strings.HasPrefix(v.lib, "name:")) && v.obj == nil && v.cls == nil && v.fn == nil && v.model == "" && !v.lit && len(v.list) == 0 && v.router == nil && v.guard == nil && !v.ai && !v.doc && !v.env && !v.mac
}

// name gives the value of a bare name.
// knownWord: lists of things everybody knows, not records of somebody.
var knownWord = set("rate currency symbol country label unit color status state")

func (e *ev) ident(x *expr, s *scope) *val { return e.nameOf(x.name, x.line, s, false) }

func (e *ev) nameOf(n string, line int32, s *scope, calling bool) *val {
	if v, ok := s.lookup(n); ok {
		if v != nil && v.model == "" && v.lib == "" && (v.obj != nil && v.obj.cls == nil || len(v.list) > 0 || v.lit && v.text == "") && v.op == nil && v.src == 0 && v.id == 0 {
			// A list or map kept in memory by the module is a table.
			if h := s.holder(n); h != nil && h.up == nil && h.mod != nil && s.fn != nil {
				if r := resource(n); r != "" && r != strings.Join(words(n), " ") && !hasAny(r, "option", "config", "setting", "header", "route", "extension", "type", "role", "permission", "method", "origin", "language", "constant", "error", "field", "key", "allowed", "static") && !knownWord[r[strings.LastIndexByte(r, ' ')+1:]] {
					c := *v
					c.model, c.lib = r, "model"
					return &c
				}
			}
		}
		if blank(v) && dbName(n) {
			return &val{lib: "db"}
		}
		return e.named1(v)
	}
	f := e.file
	if n == "this" {
		return s.self
	}
	if f.lang == cs && (n == "User" || n == "HttpContext" || n == "Request" || n == "Session") {
		switch n {
		case "User":
			return &val{id: idTrusted, from: e.at(line, "User"), lib: "principal"}
		case "Session":
			return &val{lib: "session"}
		}
		return e.request()
	}
	if s.self != nil && s.self.obj != nil {
		if v, ok := s.self.obj.fields[n]; ok {
			return v
		}
	}
	if v := e.ownMember(s, n, line); v != nil {
		return v
	}
	if im, ok := f.imports[n]; ok {
		var v *val
		if f.lang == js || f.lang == py || f.lang == golang {
			v = e.p.imported(f, im, 0)
			if v != nil {
				if w := libValue(v.lib, e, line); w != nil {
					v = w
				}
			}
			if blank(v) && dbName(n) {
				return &val{lib: "db"}
			}
			return v
		}
	}
	if f.lang == golang {
		if g := topFunc(e.p.dirs[f.dir], n); g != nil {
			return &val{fn: &closure{fn: g, env: e.p.module(g.file).scope}, line: g.line}
		}
		for _, g := range e.p.dirs[f.dir] {
			if g != f && g.lang == golang {
				if v, ok := e.p.module(g).scope.lookup(n); ok {
					return v
				}
			}
		}
	}
	if f.lang == php || f.lang == rb || f.lang == kt {
		if gs := e.p.funcs[n]; len(gs) > 0 && f.lang == gs[0].file.lang {
			best := gs[0]
			for _, g := range gs {
				if common(g.file.path, f.path) > common(best.file.path, f.path) {
					best = g
				}
			}
			return &val{fn: &closure{fn: best, env: &scope{}}, line: best.line}
		}
	}
	if len(n) > 0 && n[0] >= 'A' && n[0] <= 'Z' && f.lang != golang {
		if c := e.p.class(n, f); c != nil {
			return &val{cls: c, line: line}
		}
		if f.stored[n] {
			return &val{lib: "model", model: resource(n), line: line}
		}
		if c := e.p.enum(n, f); c != nil {
			return &val{cls: c, line: line}
		}
	}
	if f.lang == py {
		for k, im := range f.imports {
			if strings.HasPrefix(k, "$all:") {
				if g := e.p.resolve(f, im.mod); g != nil && g != f {
					if v := e.p.export(g, n); v != nil {
						return v
					}
				}
				if v := libValue("mod:"+im.mod+"#"+n, e, line); v != nil {
					return v
				}
			}
		}
	}
	if v := e.global(n, line, s); v != nil {
		return v
	}
	if r := dbName(n); r {
		return &val{lib: "db"}
	}
	return &val{lib: "name:" + n}
}

func dbName(n string) bool {
	switch plain(n) {
	case "db", "prisma", "database", "knex", "conn", "connection", "sequelize", "dbcontext", "mysqli", "pdo", "em", "entitymanager", "supabase", "pool", "tx", "trx", "mongo", "mongodb", "jdbctemplate", "wpdb", "cursor", "cur", "dbsession", "firestore", "dbclient", "orm", "applicationdbcontext", "appdbcontext", "drizzle", "supabaseadmin", "supabaseclient", "prismaclient", "namedparameterjdbctemplate", "con", "dbconn", "sqlx", "gormdb", "link":
		return true
	}
	return false
}

// ownMember finds a method or field of the current object by its bare name.
func (e *ev) ownMember(s *scope, n string, line int32) *val {
	if r := s.self; r != nil && r.op != nil && r.field == "" && r.obj == nil && s.class() != nil { // getOwner() { return owner; } on a loaded record
		switch e.file.lang {
		case java, cs, kt:
			for _, x := range e.p.lineage(s.class()) {
				for _, fl := range x.fields {
					if fl.name == n {
						return e.recField(r, n, line)
					}
				}
			}
		case rb:
			if f := e.p.method(s.class(), n); f != nil {
				if len(f.params) > 0 || e.running(f) {
					return nil
				}
				return e.run(&closure{fn: f, env: e.p.module(f.file).scope, self: r}, r, nil, nil)
			}
			if n == strings.ToLower(n) && len(e.p.funcs[n]) == 0 {
				return e.recField(r, n, line)
			}
		}
	}
	if r := s.self; r != nil && r.id == idTrusted && r.op == nil && r.field == "" && r.obj == nil && s.class() != nil { // def admin? = role == "admin"
		switch e.file.lang {
		case java, cs, kt:
			for _, x := range e.p.lineage(s.class()) {
				for _, fl := range x.fields {
					if fl.name == n {
						return e.member(r, n, nil, s)
					}
				}
			}
		case rb:
			if f := e.p.method(s.class(), n); f != nil {
				if len(f.params) > 0 || e.running(f) {
					return nil
				}
				return e.run(&closure{fn: f, env: e.p.module(f.file).scope, self: r}, r, nil, nil)
			}
			if n == strings.ToLower(n) && len(e.p.funcs[n]) == 0 {
				return e.member(r, n, nil, s)
			}
		}
	}
	if s.self == nil || s.self.obj == nil && s.self.cls == nil {
		return nil
	}
	c := s.self.cls
	if c == nil {
		c = s.self.obj.cls
	}
	if c == nil {
		return nil
	}
	if f := e.p.method(c, n); f != nil && (e.file.lang != py && e.file.lang != js && e.file.lang != php) {
		cl := &closure{fn: f, env: e.p.module(f.file).scope, self: s.self}
		if e.file.lang == rb && len(f.params) == 0 {
			v := e.run(cl, s.self, nil, nil)
			return e.named(&callSite{x: &expr{op: xCall, x: &expr{op: xIdent, name: n, line: line}, line: line}, s: s, name: n}, v)
		}
		return &val{fn: cl, line: f.line}
	}
	if e.file.lang == java || e.file.lang == cs || e.file.lang == kt {
		return e.classField(s.self, c, n)
	}
	return nil
}

// ownField reports a field of the class a method belongs to, written there
// without "this".
func (e *ev) ownField(s *scope, n string) bool {
	if s.self == nil || s.fn == nil || s.fn.cls == nil || s.fn.static || e.file.lang != java && e.file.lang != cs && e.file.lang != kt {
		return false
	}
	for _, x := range e.p.lineage(s.fn.cls) {
		for _, fl := range x.fields {
			if fl.name == n {
				return true
			}
		}
	}
	return false
}

// classField gives the value a class declares for a field.
func (e *ev) classField(self *val, c *class, n string) *val {
	for _, x := range e.p.lineage(c) {
		for _, fl := range x.fields {
			if fl.name != n {
				continue
			}
			if r := e.dbSet(fl.typ); r != "" {
				return &val{lib: "model", model: r}
			}
			var v *val
			if fl.init != nil && len(e.stack) < maxDepth {
				save := e.file
				e.file = x.file
				sc := newScope(e.p.module(x.file).scope)
				sc.self = self
				e.stack = append(e.stack, nil)
				v = e.eval(fl.init, sc)
				e.stack = e.stack[:len(e.stack)-1]
				e.file = save
			}
			if v == nil && fl.typ == "func" && x.file != nil && x.file.lang == golang {
				v = e.p.filledField(x, n)
			}
			if fl.typ != "" {
				if t := e.p.typeValue(fl.typ, x.file); t != nil && (v == nil || v.typ == "" && v.lib == "" && v.obj == nil && !v.lit) {
					v = t
				} else if v == nil {
					v = &val{typ: fl.typ}
				}
			}
			if v == nil {
				if dbName(n) {
					v = &val{lib: "db"}
				} else {
					return nil
				}
			}
			if self != nil && self.obj != nil && self.obj.cls != nil {
				self.obj.set(n, v)
			}
			return v
		}
	}
	return nil
}

func (e *ev) dbSet(typ string) string {
	for _, p := range []string{"DbSet<", "IDbSet<", "Table<", "ITable<", "IMongoCollection<", "MongoCollection<"} {
		if strings.HasPrefix(typ, p) {
			return resource(strings.TrimRight(typ[len(p):], ">?"))
		}
	}
	return ""
}

func (e *ev) request() *val {
	if e.req == nil {
		e.req = &val{lib: "request"}
	}
	return e.req
}

// global gives names that a language or framework puts everywhere.
func (e *ev) global(n string, line int32, s *scope) *val {
	switch e.file.lang {
	case php:
		switch n {
		case "_GET":
			return &val{src: srcQuery, whole: true}
		case "_POST":
			return &val{src: srcBody, whole: true}
		case "_REQUEST":
			return &val{src: srcBody | srcQuery, whole: true}
		case "_COOKIE":
			return &val{src: srcCookie, whole: true}
		case "_FILES":
			return &val{src: srcFile, whole: true}
		case "_SERVER":
			return &val{src: srcHeader, whole: true, lib: "server"}
		case "_SESSION":
			return &val{lib: "session"}
		case "_ENV":
			return &val{env: true}
		case "Auth":
			return &val{lib: "auth"}
		}
	case rb:
		switch n {
		case "params":
			return &val{src: srcPath | srcQuery | srcBody, whole: true}
		case "cookies":
			return &val{src: srcCookie, whole: true}
		case "session":
			return &val{lib: "session"}
		case "request":
			return e.request()
		case "current_user", "current_account", "current_member", "current_admin", "current_customer", "current_admin_user", "current_person", "current_employee", "logged_in_user":
			return &val{id: idTrusted, from: e.at(line, n), field: map[bool]string{true: "admin"}[strings.Contains(n, "admin")]}
		case "user_signed_in?", "logged_in?", "signed_in?", "authenticated?":
			return &val{pos: facts{{k: fSignIn, at: e.at(line, n)}}}
		}
	case js:
		switch n {
		case "process", "env":
			return &val{lib: "env"}
		case "module":
			return &val{lib: "module"}
		case "exports":
			if s.mod != nil {
				return &val{obj: s.mod.exports}
			}
		case "arguments":
			return nil
		}
	case java, kt:
		switch n {
		case "SecurityContextHolder", "SecurityUtils", "AuthenticationFacade", "SecurityContext":
			return &val{id: idTrusted, from: e.at(line, n), lib: "principal"}
		}
	}
	return nil
}

// partMember is member for one part of a value. Values are built from each
// other in loops and branches, so the ways down can be endless: like find, it
// stops after a few levels and a few hundred parts.
func (e *ev) partMember(p *val, name string, x *expr, s *scope) *val {
	if e.partDepth == 0 {
		e.partsLeft = 400
	}
	if e.partDepth >= 9 || e.partsLeft <= 0 {
		return nil
	}
	e.partsLeft--
	e.partDepth++
	m := e.member(p, name, x, s)
	e.partDepth--
	return m
}

// member reads v.name.
func (e *ev) member(v *val, name string, x *expr, s *scope) *val {
	if v != nil && v.absent {
		switch plain(name) {
		case "present", "any", "presence":
			return yes(false)
		case "blank", "nil", "empty":
			return yes(true)
		}
		return v
	}
	line := int32(0)
	if x != nil {
		line = x.line
	}
	if v != nil && v.lit && !v.isnull && len(v.parts) == 0 && (name == "value" || name == "name") { // OrderStatus::Paid->value
		return v
	}
	if v == nil {
		if dbName(name) {
			return &val{lib: "db"}
		}
		if x != nil && x.op == xMember && e.file.lang == js && len(name) > 1 && name[0] >= 'A' && name[0] <= 'Z' && x.x != nil && x.x.op != xCall { // models.User, db.Order
			switch plain(x.x.name) {
			case "models", "model", "db", "database", "entities", "sequelize", "collections":
				return &val{lib: "model", model: resource(name)}
			}
		}
		return nil
	}
	if v.isnull && v.lit && e.file.lang == js { // options?.skip
		return v
	}
	pn := plain(name)
	if v.fn != nil && name == "ServeHTTP" && e.file.lang == golang {
		return v
	}
	switch {
	case v.router != nil: // router.urls, router.routes
		if d := e.p.deco[name]; d != nil {
			return d
		}
		if v.router.kind == "fastify" && (pn == "pg" || pn == "mysql" || pn == "mongo" || pn == "sqlite" || dbName(name)) {
			return &val{lib: "db"}
		}
		return v
	case v.lib == "request":
		return e.reqMember(name, line)
	case v.lib == "locals":
		return e.local(name, line)
	case v.lib == "answer":
		return e.answerPart(v, name)
	case v.lib == "session":
		return e.sessMember(name, line)
	case v.lib == "trpc":
		if name == "procedure" {
			return &val{proc: &proc{}, line: line}
		}
		return &val{lib: "trpc", field: name, line: line} // const router = t.router
	case v.lib == "serializer" && name == "instance":
		return &val{lib: "instance", parts: []*val{v}, line: line}
	case v.lib == "env" || v.env:
		return &val{env: true, field: name}
	case v.lib == "module" && name == "exports":
		if s != nil && s.mod != nil {
			if s.mod.def != nil {
				return s.mod.def
			}
			return &val{obj: s.mod.exports}
		}
	case v.lib == "db":
		if vb, ok := verbOf(name); ok && (vb.how != hChain || name == "from" || name == "table" || name == "model") {
			return nil
		}
		switch pn {
		case "session", "client", "manager", "connection", "query", "db", "orm", "engine", "database", "raw", "schema", "public", "tx", "auth":
			if m := e.p.models[resource(name)]; m != nil && e.file.lang == js { // prisma.session
				return &val{lib: "model", model: m.res, line: line}
			}
			return v
		}
		if r := resource(name); r != "" {
			return &val{lib: "model", model: r}
		}
		return v
	case strings.HasPrefix(v.lib, "file:"):
		if f := e.p.byPath[v.lib[5:]]; f != nil {
			return e.p.export(f, name)
		}
		return nil
	case strings.HasPrefix(v.lib, "mod:"):
		return e.libMember(v.lib, name, line)
	case v.lib == "auth": // Auth.user
		return &val{lib: "auth"}
	}
	if pn == "length" || pn == "size" || pn == "count" || pn == "rowcount" || pn == "affectedrows" || pn == "numrows" {
		pos, neg := v.truthy()
		if v.obj.get(name) == nil {
			return &val{pos: pos, neg: neg, parts: []*val{v}}
		}
	}
	if v.obj != nil {
		if f, ok := v.obj.fields[name]; ok {
			return f
		}
		if c := v.obj.cls; c != nil {
			if f := e.classField(v, c, name); f != nil {
				return f
			}
			if f := e.p.method(c, name); f != nil {
				cl := &closure{fn: f, env: e.p.module(f.file).scope, self: v}
				if hasDeco(f.decos, "property", "cached_property") != nil || e.file.lang == rb && len(f.params) == 0 {
					return e.run(cl, v, nil, nil)
				}
				return &val{fn: cl, line: f.line}
			}
			if v.model != "" {
				return v
			}
			if dbName(name) || dbName(strings.TrimPrefix(name, "_")) {
				return &val{lib: "db"}
			}
			if r := repositoryType(name); r != "" {
				return &val{lib: "model", model: r, typ: name}
			}
			return nil
		}
		for _, p := range v.parts {
			if m := e.partMember(p, name, x, s); m != nil {
				return m
			}
		}
		if e.file.lang == js && len(name) > 1 && name[0] >= 'A' && name[0] <= 'Z' && (v.obj.fields["sequelize"] != nil || v.obj.fields["Sequelize"] != nil) {
			// The index of a Sequelize project fills the object from the files of a folder.
			return &val{lib: "model", model: resource(name), line: line}
		}
		return nil
	}
	if v.cls != nil {
		return e.static(v, name, line)
	}
	if v.col {
		f := name
		if v.field != "" {
			f = v.field + "." + name
		}
		return &val{col: true, op: v.op, model: v.model, field: f, line: line}
	}
	if v.op != nil {
		return e.recField(v, name, line)
	}
	if v.id != idNone {
		if w := e.askProperty(v, name); w != nil {
			return w
		}
		c := *v
		c.pos, c.neg, c.parts = nil, nil, nil
		c.field = joinField(v.field, name)
		return &c
	}
	if v.file != nil || v.src&srcFile != 0 && !v.whole {
		return e.fileMember(v, pn, line)
	}
	if v.src != 0 {
		if !v.whole && name == "data" && e.file.lang == py { // form.email.data
			return v
		}
		return e.reqField(v, name, line)
	}
	if v.model != "" {
		switch name {
		case "objects", "query", "c", "columns", "prototype", "all_objects", "default", "session", "active", "published":
			return v
		}
		return &val{col: true, model: v.model, field: name, line: line}
	}
	if v.ai || v.doc || v.weak || v.mac {
		c := *v
		c.pos, c.neg = nil, nil
		return &c
	}
	if v.table && len(v.parts) == 2 { // PLANS[body.plan].price is a price of the table
		return derive(e.partMember(v.parts[0], name, x, s), v.parts[1])
	}
	if len(v.parts) > 0 {
		var out []*val
		for _, p := range v.parts {
			if p == nil {
				continue
			}
			if m := e.partMember(p, name, x, s); m != nil {
				out = append(out, m)
			}
			if len(out) == 3 {
				break
			}
		}
		return either1(out)
	}
	if v.typ != "" || v.lib != "" {
		if dbName(name) {
			return &val{lib: "db"}
		}
		if pn == "locals" && strings.HasPrefix(v.lib, "name:") {
			return &val{lib: "locals"}
		}
	}
	return nil
}

func joinField(a, b string) string {
	if a == "" {
		return b
	}
	return a + "." + b
}

func (e *ev) recField(v *val, name string, line int32) *val {
	switch plain(name) {
	case "rows", "data", "0", "value", "result", "docs", "recordset", "items", "records", "error", "entity", "row":
		if plain(name) == "error" {
			pos, neg := v.truthy()
			return &val{err: true, pos: neg, neg: pos}
		}
		if v.field == "" && v.op.kind != opCreate {
			if m := e.p.models[v.op.res]; m == nil || m.field(name) == nil {
				return v
			}
		}
	}
	out := &val{op: v.op, field: joinField(v.field, name), line: line}
	if v.op.fresh || v.op.kind == opCreate {
		for i := len(v.op.sets) - 1; i >= 0; i-- {
			if v.op.sets[i].field == name && v.op.sets[i].v != nil {
				return v.op.sets[i].v
			}
		}
	}
	return out
}

// static reads Class.name.
func (e *ev) static(v *val, name string, line int32) *val {
	c := v.cls
	switch name {
	case "class":
		return v
	case "objects", "query", "all_objects", "session", "_default_manager":
		return &val{lib: "model", model: resource(c.name), cls: c}
	}
	if f := e.p.method(c, name); f != nil {
		return &val{fn: &closure{fn: f, env: e.p.module(f.file).scope, self: v}, line: f.line}
	}
	if r := e.p.modelName(c); r != "" {
		return &val{col: true, model: r, field: name, line: line}
	}
	for _, x := range e.p.lineage(c) {
		for _, fl := range x.fields {
			if fl.name == name {
				if fl.init != nil && len(e.stack) < maxDepth {
					save := e.file
					e.file = x.file
					e.stack = append(e.stack, nil)
					w := e.eval(fl.init, e.p.module(x.file).scope)
					e.stack = e.stack[:len(e.stack)-1]
					e.file = save
					if w != nil {
						return w
					}
				}
				return &val{lit: true, text: c.name + "." + name}
			}
		}
	}
	if len(name) > 0 && name[0] >= 'A' && name[0] <= 'Z' { // an enum value
		return &val{lit: true, text: name}
	}
	return nil
}

// reqMember reads a part of the request object.
func (e *ev) reqMember(name string, line int32) *val {
	if v, ok := e.attrs[name]; ok && v != nil {
		return v
	}
	pn := plain(name)
	if e.file.lang == php && !phpRequestPart[name] { // $request->price is a field that was sent
		if v, ok := e.p.attrs[name]; ok && v != nil {
			return v
		}
		if e.route != nil && e.route.hasParam(name) {
			return e.reqField(e.part(srcPath, ""), name, line)
		}
		return e.reqField(e.part(srcBody|srcQuery, ""), name, line)
	}
	switch pn {
	case "session":
		return &val{lib: "session"}
	case "locals", "state", "attributes", "items", "var", "context", "custom", "resource", "extensions", "env":
		return &val{lib: "locals"}
	case "db", "prisma", "supabase", "database", "knex", "orm", "app":
		if pn != "app" {
			return &val{lib: "db"}
		}
	case "ip", "method", "path", "pathname", "originalurl", "hostname", "protocol", "requesturi", "pathinfo", "remoteaddr", "log", "t", "i18n", "io", "isajax":
		if v, ok := e.p.attrs[name]; ok {
			return v
		}
		if pn == "hostname" {
			return &val{src: srcHeader, key: "host"}
		}
		return &val{lib: "about", field: pn}
	case "host":
		return &val{src: srcHeader, key: "host"}
	}
	if v, ok := e.p.attrs[name]; ok && v != nil {
		return v
	}
	if src, ok := requestParts[pn]; ok {
		if pn == "json" && e.file.lang == py || pn == "body" && e.file.lang == js && e.p.setup.jsonOnly {
			e.strict = true
		}
		if src == 0 {
			return e.request()
		}
		if src == srcSigned {
			return &val{src: srcSigned, whole: true}
		}
		v := &val{src: src, whole: true, line: line}
		if src == srcFile && pn == "file" {
			return e.newFile("file", line)
		}
		return v
	}
	if identityWord(name) || pn == "auth" || pn == "principal" || pn == "claims" || pn == "jwt" || pn == "token" {
		return &val{id: idTrusted, field: idFieldOf(name), from: e.at(line, "req."+name)}
	}
	return nil
}

// idFieldOf names the part of an identity a variable such as userId holds.
func idFieldOf(name string) string {
	n := plain(name)
	switch {
	case roleField(name):
		return name
	case strings.HasSuffix(n, "id") || n == "uid" || n == "sub":
		return "id"
	case strings.HasSuffix(n, "email"):
		return "email"
	case strings.HasSuffix(n, "username"), n == "login":
		return "username"
	}
	return ""
}

func (e *ev) local(name string, line int32) *val {
	if v, ok := e.attrs[name]; ok {
		return v
	}
	if v, ok := e.p.attrs[name]; ok {
		return v
	}
	if dbName(name) {
		return &val{lib: "db"}
	}
	if identityWord(name) || plain(name) == "claims" {
		return &val{id: idTrusted, field: idFieldOf(name), from: e.at(line, name)}
	}
	return nil
}

func (e *ev) sessMember(name string, line int32) *val {
	if v, ok := e.sess[name]; ok && v != nil && v.src == 0 {
		return v
	}
	switch plain(name) {
	case "passport", "data", "session", "attributes", "values", "auth":
		if plain(name) != "auth" {
			return &val{lib: "session"}
		}
	}
	if k := e.p.sess[plain(name)]; k == idClaimed {
		return &val{id: idClaimed, field: idFieldOf(name), from: e.at(line, "session "+name)}
	}
	if identityWord(name) || sessionKeys[plain(name)] {
		e.cookie = true
		return &val{id: idTrusted, field: idFieldOf(name), from: e.at(line, "session "+name)}
	}
	return &val{lib: "stored", field: name}
}

// reqField reads one field of the body, the query, the cookies ...
func (e *ev) reqField(v *val, name string, line int32) *val {
	pn := plain(name)
	if e.bare && (v.src&(srcHeader|srcCookie) != 0 && hasAny(pn, "auth", "token", "session", "jwt", "key", "sid", "cookie") || v.src&srcQuery != 0 && hasAny(pn, "token", "apikey")) {
		e.missed++
		return &val{isnull: true, lit: true, truth: -1, absent: true}
	}
	if v.whole && v.src == srcPath|srcQuery|srcBody && e.route != nil { // params of Rails
		w := *v
		if w.src = srcQuery | srcBody; e.route.hasParam(name) {
			w.src = srcPath
		}
		v = &w
	}
	if v.lib == "server" {
		switch pn {
		case "requestmethod", "scriptname", "phpself", "documentroot", "remoteaddr", "serverport", "https", "requesttime", "pathinfo", "querystring", "requesturi", "servername", "serveraddr":
			return &val{lib: "about", field: strings.TrimPrefix(pn, "request")}
		}
	}
	if v.src == srcFile && v.whole {
		return e.newFile(name, line)
	}
	if !v.whole {
		// body.user.email: the last name says what it is.
		out := &val{src: v.src, key: name, line: line, parts: nil}
		if v.src&(srcCookie|srcHeader) != 0 && identityWord(name) && (e.facts.has(fSig) || plain(v.key) == "authorization" && e.passed()) {
			// A token the code checked by hand before it read it.
			return &val{id: idTrusted, field: idFieldOf(name), from: e.at(line, v.key)}
		}
		if v.src&(srcCookie|srcHeader) != 0 && identityWord(name) {
			out.id, out.field, out.from = idClaimed, idFieldOf(name), e.at(line, map[bool]string{true: "cookie ", false: "header "}[v.src&srcCookie != 0]+v.key)
		}
		return out
	}
	if w, ok := e.attrs["$put"+itoa(int(v.src))+pn]; ok {
		if w.id == idNone && w.op == nil && w.obj == nil && len(w.parts) == 0 {
			return nil
		}
		return w
	}
	switch pn {
	case "headers", "body", "query", "params":
		if v.src&srcBody != 0 && pn != "body" {
			break
		}
		return v
	}
	out := &val{src: v.src, key: name, line: line}
	if v.lib == "server" {
		out.key = strings.ToLower(strings.ReplaceAll(strings.TrimPrefix(name, "HTTP_"), "_", "-"))
	}
	if v.src == srcSigned {
		return &val{id: idTrusted, field: idFieldOf(name), from: e.at(line, "signed cookie "+name)}
	}
	if v.src&(srcCookie|srcHeader) != 0 && !hasAny(pn, "session", "token", "csrf") {
		k := strings.TrimPrefix(strings.TrimPrefix(plain(out.key), "x"), "auth")
		if identityWord(k) || identityWord(pn) {
			out.id, out.field, out.from = idClaimed, idFieldOf(k), e.at(line, map[bool]string{true: "cookie ", false: "header "}[v.src&srcCookie != 0]+out.key)
		}
	}
	return out
}

// passed: a check before this place already looked at the token of the
// caller, so what the code reads from it again is genuine.
func (e *ev) passed() bool { return e.facts.has(fSignIn) && !e.facts.has(fClaim) }

// index reads v[k].
// picked are the functions behind tools[name] when the name was written by a
// language model.
func (e *ev) picked(v, k *val) *val {
	if v == nil || v.obj == nil || k == nil || k.leaf(func(x *val) bool { return x.ai }) == nil {
		return nil
	}
	out := &val{lib: "picked", line: v.line}
	for _, n := range v.obj.order {
		if f := v.obj.fields[n]; f != nil && f.fn != nil && f.fn.fn != nil {
			out.many = append(out.many, f)
		} else if f != nil && f.obj != nil { // {refund: {run: async (args) => ...}}
			for _, m := range f.obj.order {
				if g := f.obj.fields[m]; g != nil && g.fn != nil && g.fn.fn != nil {
					out.many = append(out.many, g)
				}
			}
		}
		if len(out.many) > 20 {
			break
		}
	}
	if len(out.many) == 0 {
		return nil
	}
	return out
}

func (e *ev) index(v, k *val, x *expr, s *scope) *val {
	if x != nil && x.x != nil && (v == nil || v.src == 0 && v.op == nil && v.id == idNone && !v.env) {
		if w := e.sessionOf(lastName(dotted(x.x)), k, x.line); w != nil {
			return w
		}
	}
	if v == nil {
		return nil
	}
	if strings.HasSuffix(v.lib, "#Annotated") && x != nil { // Annotated[User, Depends(current_user)]
		return &val{lib: "annotated", list: e.evals(x.args, s)}
	}
	if v.lib == "request" && e.file.lang == php && k != nil && k.lit && k.text != "" && !isDigit(k.text[0]) { // $request['id']
		if w := e.member(v, k.text, x, s); w != nil {
			return w
		}
		if e.route.hasParam(k.text) {
			return &val{src: srcPath, key: k.text, line: x.line}
		}
		return &val{src: srcBody, key: k.text, line: x.line}
	}
	if k != nil && k.lit && len(k.parts) == 0 {
		if k.text != "" && isDigit(k.text[0]) || k.text == "-1" {
			i := 0
			for _, c := range k.text {
				if c < '0' || c > '9' {
					i = -1
					break
				}
				i = i*10 + int(c-'0')
			}
			if i >= 0 && i < len(v.list) {
				return v.list[i]
			}
			if v.op != nil && v.field == "" {
				if v.op.kind == opList {
					v.op.kind = opRead
				}
				if !v.op.sql || e.file.lang != py || len(v.op.cols) == 0 {
					return v
				}
				if v.one { // cur.fetchone()[1]
					if f := v.op.column(i); f != "" {
						return e.recField(v, f, x.line)
					}
					return v
				}
				c := *v
				c.one = true
				return &c
			}
			return elem(v)
		}
		if v.id != idNone && v.op == nil && v.field == "" && x != nil && x.x != nil && x.x.name == "signed" {
			return v
		}
		return e.member(v, k.text, x, s)
	}
	if k == nil || k.isnull {
		return elem(v)
	}
	if w := e.picked(v, k); w != nil {
		return w
	}
	if v.model != "" && v.op == nil && k.request() != nil { // orders[req.params.id]
		o := e.newOp(opRead, v.model, x.line, dotted(x.x)+"[...]")
		o.conds = []cond{{field: "id", v: k}}
		return recordOf(o, x.line)
	}
	if v.model != "" && v.op == nil {
		o := e.newOp(opRead, v.model, x.line, dotted(x.x)+"[...]")
		o.conds = []cond{{field: "id", v: k}}
		return recordOf(o, x.line)
	}
	if v.src != 0 && v.whole {
		return &val{src: v.src, line: x.line, parts: []*val{k}}
	}
	if v.op != nil || v.id != 0 {
		c := *v
		c.pos, c.neg = nil, nil
		return &c
	}
	if v.obj != nil && v.obj.cls == nil && len(v.obj.order) > 0 {
		var vs []*val
		for i, n := range v.obj.order {
			if i == 12 {
				break
			}
			vs = append(vs, v.obj.fields[n])
		}
		out := derive(v, k)
		if w := either1(vs); w != nil && w.fn == nil && !w.lit {
			out = derive(w, k)
			out.table = len(out.parts) == 2 && !slices.ContainsFunc(vs, func(x *val) bool { return x == nil || x.obj == nil })
		}
		if k.request() != nil || k.leaf(func(x *val) bool { return x.ai }) != nil { // allowed[ext]
			keys := &val{}
			for _, n := range v.obj.order {
				keys.list = append(keys.list, &val{lit: true, text: n})
			}
			in := e.compare("in", k, keys, x.line)
			e.fileCheck(k, keys, "has", in)
			out.pos, out.neg = out.pos.and(in.pos), out.neg.and(in.neg)
		}
		return out
	}
	return derive(v, k)
}

const (
	sessionTable = "session table"
	tokenTable   = "token table" // the caller sends the token himself, a browser does not add it
)

// sessionOf is a look into a table of sessions the program keeps in memory:
// sessions[token], tokenMap.get(token).
func (e *ev) sessionOf(table string, k *val, line int32) *val {
	q := k.request()
	if q == nil || q.whole {
		return nil
	}
	n := plain(table)
	if !hasAny(n, "session", "token", "loggedin", "authenticated", "activeuser", "onlineuser") || hasAny(n, "csrf", "reset", "blacklist", "revoked", "invalid", "verification") {
		return nil
	}
	if q.src&(srcCookie|srcHeader) == 0 && !hasAny(plain(q.key), "session", "token", "sid") {
		return nil
	}
	at := e.at(line, sessionTable)
	if q.src&srcCookie == 0 {
		at.name = tokenTable
	}
	return &val{id: idTrusted, from: at, pos: facts{{k: fSignIn, at: at}}}
}

// setMember stores v.name = w.
func (e *ev) setMember(v *val, name string, w *val, x *expr, s *scope) {
	if v == nil {
		return
	}
	line := x.line
	switch {
	case v.lib == "request" || v.lib == "locals":
		if v.lib == "request" && (plain(name) == "body" || plain(name) == "query" || plain(name) == "params") && w.request() == nil {
			break
		}
		if w != nil && w.isnull && e.cond > 0 && e.attrs[name] != nil && !e.attrs[name].isnull {
			return // catch { req.user = null }: that is only one of the ways
		}
		if w != nil {
			e.attrs[name] = w
			if _, ok := e.p.attrs[name]; !ok && (w.id != 0 || w.op != nil || w.caller() != nil) {
				e.p.attrs[name] = strip(w)
			}
		}
		return
	case v.lib == "instance" && len(v.parts) == 1: // form.instance.owner = request.user
		v.parts[0].conds = append(v.parts[0].conds, cond{field: name, v: w})
		return
	case v.lib == "session":
		e.sess[name] = w
		e.startSession(name, w, line)
		return
	case v.lib == "module" && name == "exports":
		if s.mod != nil {
			s.mod.def = w
		}
		return
	case v.op != nil && !v.col:
		if e.file.lang == golang && v.op.sql && w.request() == nil {
			return // database/sql: only the variable changes, the UPDATE is a statement of its own
		}
		e.write(v, joinField(v.field, name), w, line)
		return
	case v.obj != nil:
		v.obj.set(name, w)
		if v.obj.cls != nil && e.p.insts[v.obj.cls] == nil && w != nil {
			e.p.instance(v.obj.cls)
		}
		return
	case v.whole && v.src != 0: // req.body.role = undefined, req.body.userId = req.user.id
		if e.file.lang == py && v.src == srcPath && v.key == "" {
			e.putNames = append(e.putNames, name)
		}
		if (e.cond == 0 || e.file.lang == py && v.src == srcPath && v.key == "") && w.request() == nil {
			v.drop(name)
			if w == nil {
				w = &val{}
			}
			e.attrs["$put"+itoa(int(v.src))+plain(name)] = w
		}
		if v.src == srcCookie && w != nil { // cookies[:token] = ...
			e.add(evCookie, line, name, w)
		}
		return
	case v.id == idTrusted && v.op == nil:
		// user.email = ... on the signed-in user is a change of that user.
		e.write(e.self(v, line), joinField(v.field, name), w, line)
		return
	}
	switch plain(name) {
	case "innerhtml", "outerhtml", "srcdoc":
		e.sink("html", w, line, name)
	}
	if v.typ != "" || v.lib == "" && v.src == 0 && v.id == 0 {
		if v.obj == nil {
			v.obj = &object{}
		}
		v.obj.set(name, w)
	}
}

// self is the stored record of the signed-in user.
func (e *ev) self(v *val, line int32) *val {
	return &val{op: &dataOp{kind: opRead, res: "user", file: e.file, line: line, facts: e.facts, owned: true, tests: e.mine, conds: []cond{{field: "id", v: v}}}}
}

// strip keeps of a value what may be shared between entry points.
func strip(v *val) *val {
	c := *v
	c.pos, c.neg = nil, nil
	return &c
}

// startSession notes that the caller is signed in from now on.
func (e *ev) startSession(name string, w *val, line int32) {
	if w == nil || w.isnull || w.lit && w.truth < 0 {
		return
	}
	if !identityWord(name) && !sessionKeys[plain(name)] {
		return
	}
	e.begin(w, e.at(line, name), false)
}

// unset removes a field: delete body.role.
func (e *ev) unset(x *expr, s *scope) {
	v := e.eval(x.x, s)
	name := x.name
	if x.op == xIndex && len(x.args) > 0 {
		k := e.eval(x.args[0], s)
		if k == nil || !k.lit {
			if v != nil && v.model != "" { // del orders[id]
				o := e.newOp(opDelete, v.model, x.line, "delete")
				o.conds = []cond{{field: "id", v: k}}
			}
			return
		}
		name = k.text
	}
	if v != nil && v.whole {
		v.drop(name)
	}
}

// drop notes that a field was taken out of the body.
func (v *val) drop(name string) {
	v.keys = append(v.keys, "-"+name)
}

// allows reports whether the caller can still send a field.
func (v *val) allows(name string) bool {
	if v == nil || !v.whole {
		return false
	}
	n := plain(name)
	for _, k := range v.keys {
		if strings.HasPrefix(k, "-") && plain(k) == n {
			return false
		}
	}
	if !v.limit {
		return true
	}
	for _, k := range v.keys {
		if plain(k) == n {
			return true
		}
	}
	return false
}

// realType is what a library finds out about a file from its content.
const realType = "file content type"

// newFile is an uploaded file.
func (e *ev) newFile(name string, line int32) *val {
	return &val{src: srcFile, key: name, file: &upload{line: line}, line: line}
}

func (e *ev) fileMember(v *val, pn string, line int32) *val {
	u := v.file
	if u == nil {
		u = &upload{line: line}
	}
	if v.key == realType || pn == "getmimetype" && e.file.lang == php {
		return &val{src: srcFile, key: realType, file: u, line: line}
	}
	switch pn {
	case "originalname", "filename", "name", "originalfilename", "clientoriginalname", "fullpath", "submittedfilename", "getoriginalfilename", "getclientoriginalname", "getsubmittedfilename", "clientfilename", "getclientfilename":
		return &val{src: srcFile, key: "file name", file: u, line: line}
	case "mimetype", "type", "contenttype", "clientmimetype", "getcontenttype", "getclientmimetype", "getclientmediatype", "mime":
		return &val{src: srcFile, key: "file type", file: u, line: line}
	case "clientoriginalextension", "getclientoriginalextension", "extension", "ext", "guessextension", "getextension":
		return &val{src: srcFile, key: "file extension", file: u, line: line}
	case "size", "length", "error":
		return nil
	}
	return &val{src: srcFile, key: v.key, file: u, line: line}
}

// askProperty is askUser for what looks like a field: a method without
// arguments in Ruby, a property in Python, a getter elsewhere.
func (e *ev) askProperty(v *val, name string) *val {
	if v.id != idTrusted || v.op != nil || v.field != "" || e.file == nil {
		return nil
	}
	c := e.p.userClass()
	if c == nil {
		return nil
	}
	f := e.p.method(c, name)
	if f == nil || f.file == nil {
		return nil
	}
	if f.file.lang == rb && len(f.params) == 0 || hasDeco(f.decos, "property", "cached_property") != nil || f.file.lang == js && len(f.params) == 0 {
		return e.askUser(v, name, nil)
	}
	return nil
}

// class is the class of the method that this block or method stands in.
func (s *scope) class() *class {
	for f := s.fn; f != nil; f = f.outer {
		if f.cls != nil {
			return f.cls
		}
		if !f.lambda {
			return nil
		}
	}
	return nil
}
