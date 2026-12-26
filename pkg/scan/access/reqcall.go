// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package access

import "strings"

// Methods of request objects, bodies, sessions and uploaded files.

var readsField = map[string]uint16{
	"param": srcPath, "pathvalue": srcPath, "urlparam": srcPath, "params": srcPath, "paramsint": srcPath, "pathparam": srcPath, "getpathvariable": srcPath, "route": srcPath,
	"query": srcQuery, "defaultquery": srcQuery, "queryparam": srcQuery, "getquery": srcQuery, "queryarray": srcQuery, "queryint": srcQuery, "getqueryparam": srcQuery, "queries": srcQuery,
	"formvalue": srcBody, "postform": srcBody, "defaultpostform": srcBody, "postformvalue": srcBody, "getpostform": srcBody, "input": srcBody, "post": srcBody, "getparameter": srcBody | srcQuery, "getparam": srcBody | srcQuery,
	"string": srcBody, "integer": srcBody, "boolean": srcBody, "float": srcBody, "date": srcBody, "enum": srcBody, "str": srcBody, "getparametervalues": srcBody | srcQuery, "getvar": srcBody | srcQuery, "getpost": srcBody | srcQuery,
	"header": srcHeader, "getheader": srcHeader, "gethttpheader": srcHeader, "headers": srcHeader, "getfirstheader": srcHeader, "getheaderline": srcHeader,
	"cookie": srcCookie, "getcookie": srcCookie, "cookies": srcCookie,
}

var readsWhole = map[string]uint16{
	"json": srcBody, "formdata": srcBody, "text": srcBody, "body": srcBody, "all": srcBody | srcQuery, "validated": srcBody, "validate": srcBody, "parsebody": srcBody, "toarray": srcBody, "post": srcBody, "getjson": srcBody, "getrawdata": srcBody,
	"getparsedbody": srcBody, "getjsonbody": srcBody, "getbody": srcBody, "arraybuffer": srcBody, "getcontent": srcBody, "getinputstream": srcBody, "getreader": srcBody, "getparametermap": srcBody | srcQuery, "getquerystring": srcQuery, "getqueryparams": srcQuery, "form": srcBody, "getjsonobject": srcBody, "safe": srcBody, "validatejson": srcBody, "blob": srcBody,
	"query": srcQuery, "queries": srcQuery, "param": srcPath, "params": srcPath, "allparams": srcPath, "readformasync": srcBody, "getjsonarray": srcBody, "valid": srcBody, "getcookieparams": srcCookie, "getcookies": srcCookie, "cookies": srcCookie, "getparams": srcBody | srcQuery, "getjsonparams": srcBody, "getbodyparams": srcBody, "geturlparams": srcPath,
}

var bindsTo = map[string]uint16{
	"bind": srcBody, "shouldbind": srcBody, "shouldbindjson": srcBody, "bindjson": srcBody, "bodyparser": srcBody, "shouldbindwith": srcBody, "mustbindwith": srcBody, "shouldbindbodywith": srcBody, "bindform": srcBody,
	"shouldbindquery": srcQuery, "bindquery": srcQuery, "queryparser": srcQuery, "shouldbinduri": srcPath, "binduri": srcPath, "paramsparser": srcPath,
}

// part keeps one value per part of the request, so that removing a field
// from the body is remembered.
func (e *ev) part(src uint16, lib string) *val {
	key := "$part" + itoa(int(src)) + lib
	if v, ok := e.attrs[key]; ok {
		return v
	}
	v := &val{src: src, whole: true, lib: lib}
	e.attrs[key] = v
	return v
}

// contextKey shortens the name of a key of a request context: userKey,
// ctxUser, contextKeyUser.
func contextKey(key string) string {
	if key == "_" {
		return "user"
	}
	for _, w := range []string{"Key", "ContextKey", "Ctx", "Context"} {
		key = strings.TrimSuffix(key, w)
	}
	return strings.TrimPrefix(strings.TrimPrefix(key, "ctx"), "ContextKey")
}

// keyName is the name of a constant or type used as a key: userKey,
// auth.UserKey, ctxKey{}.
func keyName(x *expr) string {
	if x == nil || x.op != xIdent && x.op != xMember && x.op != xNew && x.op != xCall && x.op != xObj && x.op != xTyped {
		return ""
	}
	n := lastName(dotted(x))
	if n == "" || n == "_" {
		return ""
	}
	return contextKey(n)
}

func (e *ev) requestCall(c *callSite) (*val, bool) {
	r, n := c.recv, plain(c.name)
	line := c.line()
	if from := argAt(c.args, 1); n == "decode" && e.file.lang == golang && len(c.argx) == 2 && from != nil && from.src != 0 && from.whole { // schema.NewDecoder().Decode(&in, r.PostForm)
		e.bindTo(c.argx[0], from.src, c.s)
		return &val{err: true}, true
	}
	if r == nil {
		return nil, false
	}
	a := argAt(c.args, 0)
	key, hasKey := "", false
	if a != nil && a.lit && len(a.parts) == 0 {
		key, hasKey = a.text, true
		if e.file.lang == golang && len(c.argx) > 0 && (n == "value" || n == "get" || n == "set" || n == "mustget") && keyName(c.argx[0]) != "" {
			hasKey = false // a constant names the entry, its value says nothing
		}
	}
	if n == "getjson" && r.lib == "request" && e.file.lang == py && !isTrue(c.named["force"]) {
		e.strict = true
	}
	switch {
	case r.lib == "request" && n == "route" && e.file.lang == php && hasKey && e.route != nil:
		// Laravel: the record that belongs to the parameter.
		if k := e.p.class(strings.ToUpper(key[:min(1, len(key))])+key[min(1, len(key)):], e.file); k != nil {
			if m := e.p.modelName(k); m != "" {
				return recordOf(e.boundRecord(key, m, line, c.text()), line), true
			}
		}
		return e.reqField(e.part(srcPath, ""), key, line), true
	case r.lib == "request" || r.lib == "locals":
		if src, ok := bindsTo[n]; ok && len(c.argx) > 0 {
			e.bindTo(c.argx[0], src, c.s)
			return &val{err: true}, true
		}
		switch n {
		case "get", "value", "mustget", "getstring", "getint", "getuint", "getint64", "locals", "getattribute", "getattr", "keys":
			if n == "get" && e.file.lang == php && hasKey {
				return e.reqField(e.part(srcBody|srcQuery, ""), key, line), true
			}
			if len(c.args) == 2 && (n == "locals") {
				e.setMember(&val{lib: "locals"}, key, c.args[1], c.x, c.s)
				return nil, true
			}
			if !hasKey && len(c.argx) > 0 { // ctx.Value(userKey)
				key = contextKey(lastName(dotted(c.argx[0])))
			}
			if v := e.local(key, line); v != nil {
				return v, true
			}
			if e.file.lang == js && n == "get" && !identityWord(key) && !(e.route != nil && e.route.shape == "hono") { // req.get("X-Header")
				return e.reqField(e.part(srcHeader, ""), key, line), true
			}
			return nil, true
		case "set", "setattribute", "withvalue", "put", "attach", "setuserprincipal":
			if len(c.args) >= 2 {
				if !hasKey && len(c.argx) > 0 {
					key = contextKey(lastName(dotted(c.argx[0])))
				}
				e.setMember(&val{lib: "locals"}, key, c.args[len(c.args)-1], c.x, c.s)
			}
			return r, true
		case "user", "getuser", "auth", "getuserprincipal", "getremoteuser", "getattributeuser", "currentuser", "getauth", "principal":
			if v, ok := e.attrs["user"]; ok && v != nil {
				return v, true
			}
			return &val{id: idTrusted, from: e.at(line, c.name)}, true
		case "session", "getsession", "getsessions":
			return &val{lib: "session"}, true
		case "isauthenticated", "authenticate":
			return &val{pos: facts{{k: fSignIn, at: e.at(line, c.name)}}}, true
		case "isunauthenticated":
			return &val{neg: facts{{k: fSignIn, at: e.at(line, c.name)}}}, true
		case "isuserinrole", "hasrole":
			return &val{pos: facts{{k: fSignIn, at: e.at(line, c.name)}, {k: fRole, at: e.at(line, c.name)}}}, true
		case "login", "logininasync":
			if a != nil {
				e.begin(a, e.at(line, c.name), false)
			}
			for _, k := range c.callbacks() {
				e.run(k, nil, nil, nil)
				e.dead = false
			}
			return nil, true
		case "context", "withcontext", "getcontext", "clone", "request", "getrequest", "req", "getnativerequest", "url", "copy", "next", "tocontext", "usercontext", "requestcontext", "switchtohttp", "gethandler", "getclass", "getargs", "gethttpcontext":
			if n == "next" {
				return nil, false
			}
			return e.request(), true
		case "file", "formfile", "getpart", "getfile", "getuploadedfile":
			if hasKey {
				return e.newFile(key, line), true
			}
			return e.newFile("file", line), true
		case "files", "getuploadedfiles", "getfiles", "getparts", "allfiles", "saverequestfiles":
			return &val{src: srcFile, whole: true}, true
		case "hasfile", "has", "filled", "exists", "wantsjson", "ajax", "expectsjson", "is", "ismethod", "ip", "path", "method", "fullurl", "host", "gethost", "validateresolved", "exists1", "missing":
			if n == "host" || n == "gethost" {
				return &val{src: srcHeader, key: "host"}, true
			}
			return nil, true
		case "only":
			v := &val{src: srcBody | srcQuery, whole: true, limit: true, line: line}
			for _, x := range flatten(c.args) {
				if x != nil && x.lit {
					v.keys = append(v.keys, x.text)
				}
			}
			return v, true
		case "except":
			v := &val{src: srcBody | srcQuery, whole: true, line: line}
			for _, x := range flatten(c.args) {
				if x != nil && x.lit {
					v.keys = append(v.keys, "-"+x.text)
				}
			}
			return v, true
		case "validate":
			if a != nil && a.obj != nil {
				return e.rules(e.part(srcBody|srcQuery, ""), a), true
			}
		case "validated", "safe":
			if v := e.formRequest(c); v != nil {
				return v, true
			}
			if hasKey {
				return e.reqField(e.part(srcBody, ""), key, line), true
			}
			return &val{src: srcBody, whole: true, limit: true}, true
		case "saveuploadedfile", "savefile":
			if len(c.args) >= 2 {
				e.stored(c.args[0], c.args[1], line, c.text())
			}
			return &val{err: true}, true
		}
		if hasKey {
			if src, ok := readsField[n]; ok {
				lib := ""
				if n == "input" && strings.Contains(key, ".") {
					key = lastName(key)
				}
				return e.reqField(e.part(src, lib), key, line), true
			}
		}
		if src, ok := readsWhole[n]; ok {
			for _, k := range c.callbacks() {
				_ = k
			}
			return e.part(src, ""), true
		}
		if src, ok := readsField[n]; ok && len(c.args) > 0 {
			return &val{src: src, parts: []*val{a}, line: line}, true
		}
		return nil, false
	case r.file != nil:
		return e.fileCall(c)
	case r.src != 0 && r.whole:
		if n == "decode" && e.file.lang == golang && len(c.argx) == 1 { // json.NewDecoder(r.Body).Decode(&in)
			e.bindTo(c.argx[0], r.src, c.s)
			return &val{err: true}, true
		}
		switch n {
		case "get", "getlist", "getall", "getfirst", "pop", "fetch", "value", "getone", "first", "getvalue", "dig", "int", "string", "getalphanum", "getdigits", "getint", "getboolean", "query", "param":
			if n == "get" && r.src == srcHeader && hasKey || hasKey {
				if n == "dig" && len(c.args) > 1 {
					key = c.args[len(c.args)-1].text
				}
				return e.reqField(r, key, line), true
			}
			if len(c.args) > 0 {
				return &val{src: r.src, line: line}, true
			}
			return r, true
		case "has", "haskey", "containskey", "contains", "key", "include", "includes":
			return nil, true
		case "merge", "reversemerge", "withdefaults":
			if e.file.lang == rb && (a != nil && a.obj != nil || len(c.order) > 0) { // order_params.merge(user: current_user)
				o := &object{}
				if a != nil && a.obj != nil {
					for _, k := range a.obj.order {
						o.set(k, a.obj.fields[k])
					}
				}
				for _, k := range c.order {
					o.set(k, c.named[k])
				}
				return &val{obj: o, parts: []*val{r}, line: line}, true
			}
			return r, true
		case "require", "expect":
			if n == "expect" && e.file.lang == rb {
				if hasKey {
					return e.reqField(r, key, line), true
				}
				for _, k := range c.order { // params.expect(order: [:title, :body])
					v := &val{src: r.src &^ srcPath, whole: true, limit: true, line: line}
					for _, x := range flatten([]*val{c.named[k]}) {
						if x != nil && x.lit {
							v.keys = append(v.keys, x.text)
						}
					}
					return v, true
				}
			}
			if len(c.args) > 1 || a != nil && len(a.list) > 0 {
				break
			}
			// params.require(:order) is the nested object.
			return &val{src: r.src &^ srcPath, whole: true, limit: r.limit, keys: r.keys, line: line}, true
		case "permit":
			if c.name == "permit!" {
				return &val{src: r.src, whole: true, line: line}, true
			}
			v := &val{src: r.src, whole: true, limit: true, line: line}
			for _, x := range flatten(c.args) {
				if x == nil {
					continue
				}
				if x.lit {
					v.keys = append(v.keys, x.text)
				}
				if x.obj != nil {
					v.keys = append(v.keys, x.obj.order...)
				}
			}
			for _, k := range c.order {
				v.keys = append(v.keys, k)
			}
			return v, true
		case "only", "slice", "pick", "extract":
			v := &val{src: r.src, whole: true, limit: true, line: line}
			for _, x := range flatten(c.args) {
				if x != nil && x.lit {
					v.keys = append(v.keys, x.text)
				}
			}
			return v, true
		case "except", "omit", "without", "delete", "remove":
			for _, x := range flatten(c.args) {
				if x != nil && x.lit {
					r.drop(x.text)
				}
			}
			return r, true
		case "dict", "modeldump", "toarray", "toh", "tounsafeh", "todict", "tojson", "all", "copy", "entries", "clone", "asdict", "toobject", "json", "text", "iterator", "getjson", "tolist", "strip", "decode", "read", "items", "values", "tohash", "toentity", "tomodel", "todomain", "todto", "mapto":
			if ex := c.named["exclude"]; ex != nil {
				v := *r
				v.keys = append([]string{}, r.keys...)
				for _, x := range append(flatten([]*val{ex}), objKeys(ex)...) {
					if x != nil && x.lit {
						v.drop(x.text)
					}
				}
				return &v, true
			}
			return r, true
		case "isvalid", "valid", "validate", "safeparse", "check":
			return nil, true
		}
	}
	// getUserId(), isAdmin(), setOwner(x) on values with fields.
	if len(c.args) == 0 && (r.op != nil || r.id != 0 || r.whole && r.src != 0) {
		if r.op != nil && r.field == "" {
			switch n {
			case "getresultlist", "getresultstream", "getresult", "getarrayresult":
				if r.op.kind == opRead {
					r.op.kind = opList
				}
				return r, true
			case "getsingleresult", "getoneornullresult", "getfirstresult":
				return r, true
			}
		}
		if f := getter(c.name); f != "" {
			return e.member(r, f, c.x, c.s), true
		}
		if r.id != 0 && r.op == nil && (n == "getname" || n == "getusername" || n == "username" || n == "name" || n == "id" || n == "getid") {
			return e.member(r, strings.TrimPrefix(n, "get"), c.x, c.s), true
		}
		if r.op != nil && r.typ == "" && e.file.lang == java && c.name != "toString" && !strings.HasPrefix(n, "find") { // records: order.userId()
			if _, ok := verbOf(c.name); !ok && !sameRecord[n] {
				return e.member(r, c.name, c.x, c.s), true
			}
		}
	}
	if len(c.args) == 1 && strings.HasPrefix(c.name, "set_") && len(c.name) > 4 && r.op != nil && e.file.lang == py { // user.set_password(new)
		e.setMember(r, c.name[4:], a, c.x, c.s)
		return r, true
	}
	if len(c.args) == 1 && strings.HasPrefix(c.name, "set") && len(c.name) > 3 && c.name[3] >= 'A' && c.name[3] <= 'Z' && (r.op != nil || r.obj != nil) {
		e.setMember(r, strings.ToLower(c.name[3:4])+c.name[4:], a, c.x, c.s)
		return r, true
	}
	return nil, false
}

func objKeys(v *val) []*val {
	if v == nil || v.obj == nil {
		return nil
	}
	var out []*val
	for _, k := range v.obj.order {
		w := v.obj.fields[k]
		if w != nil && w.lit && strings.HasPrefix(k, "#") {
			out = append(out, w) // {"a", "b"}, a Python set
			continue
		}
		out = append(out, text(k))
	}
	return out
}

// getter returns the field behind getUserId and isAdmin.
func getter(n string) string {
	for _, p := range []string{"get", "is"} {
		if strings.HasPrefix(n, p) && len(n) > len(p) && n[len(p)] >= 'A' && n[len(p)] <= 'Z' {
			if p == "is" {
				return n
			}
			return strings.ToLower(n[3:4]) + n[4:]
		}
	}
	return ""
}

// bindTo fills &input from the request.
func (e *ev) bindTo(x *expr, src uint16, s *scope) {
	if x != nil && x.op == xUn && x.name == "&" {
		x = x.x
	}
	if x == nil {
		return
	}
	old := e.eval(x, s)
	v := &val{src: src, whole: true, line: x.line}
	if old != nil && old.whole { // a second bind adds the path or the query
		v.src |= old.src
	}
	if old != nil && old.typ != "" {
		v.typ = old.typ
		c := e.p.class(old.typ, e.file)
		if c != nil && src&(srcBody|srcQuery) != 0 {
			e.facts = e.facts.and(e.p.fieldChecks(c)) // `binding:"min=1"`
		}
		if c != nil && len(c.fields) > 0 {
			v.limit, v.keys = true, jsonNames(e.p, c)
		}
	} else if old != nil && old.obj != nil && len(old.obj.order) > 0 {
		v.limit, v.keys = true, old.obj.order
	}
	if old != nil && old.obj != nil && old.obj.cls != nil {
		// A pointer to a struct: everybody who holds it sees the values.
		if old.typ == "" {
			e.facts = e.facts.and(e.p.fieldChecks(old.obj.cls))
		}
		e.fillIn(old, src, 0)
		old.src, old.whole, old.limit, old.keys = v.src, true, v.limit, v.keys
		return
	}
	save := e.cond
	e.cond = 0
	e.assign(x, v, s, false)
	e.cond = save
}

// fillIn gives the fields of a struct the values of the request.
func (e *ev) fillIn(v *val, src uint16, depth int) {
	for _, c := range e.p.lineage(v.obj.cls) {
		for _, f := range c.fields {
			if d := hasDeco(f.decos, "$tag"); d != nil && len(d.args) > 0 {
				if t, _ := d.args[0].str(); strings.Contains(t, `json:"-"`) {
					continue
				}
			}
			if x := v.obj.fields[f.name]; x != nil && x.obj != nil && x.obj.cls != nil && depth < 3 {
				e.fillIn(x, src, depth+1)
				continue
			}
			if k := e.p.class(f.typ, c.file); k != nil && len(k.fields) > 0 && depth < 3 && k != c {
				x := &val{typ: f.typ, obj: &object{cls: k, fields: map[string]*val{}}}
				e.fillIn(x, src, depth+1)
				x.src, x.whole, x.limit, x.keys = src, true, true, jsonNames(e.p, k)
				v.obj.set(f.name, x)
				continue
			}
			v.obj.set(f.name, &val{src: src, key: f.name})
		}
	}
}

// jsonNames are the fields of a Go struct that a body can fill.
func jsonNames(p *project, c *class) []string {
	var out []string
	for _, x := range p.lineage(c) {
		for _, f := range x.fields {
			if d := hasDeco(f.decos, "$tag"); d != nil && len(d.args) > 0 {
				if t, _ := d.args[0].str(); strings.Contains(t, `json:"-"`) {
					continue
				}
			}
			out = append(out, f.name)
		}
	}
	return out
}

func (e *ev) sessionCall(c *callSite) (*val, bool) {
	r, n := c.recv, plain(c.name)
	if r != nil && e.file.lang == golang && managesSessions(r.typ) { // sessions.Put(ctx, "user_id", id)
		if n == "loadandsave" || n == "enable" || n == "load" || n == "commit" || len(c.args) == 0 {
			return nil, false
		}
		me := *c
		me.recv, me.args, me.argx = &val{lib: "session", line: r.line}, c.args[1:], argsAfter(c.argx, 1)
		return e.sessionCall(&me)
	}
	if r == nil || r.lib != "session" {
		return nil, false
	}
	a := argAt(c.args, 0)
	switch n {
	case "getint64", "getbool", "popstring", "popint", "popint64", "popbool", "getbytes", "popbytes", "get", "getattribute", "getstring", "getint", "getint32", "pull", "pop", "fetch", "value", "read", "getvalue", "userdata":
		if a != nil && a.lit {
			if len(c.args) == 2 && e.file.lang == go1 && c.args[1] != nil && c.args[1].lit { // store.Get(r, "session")
				return r, true
			}
			return e.sessMember(a.text, c.line()), true
		}
		return r, true
	case "set", "setattribute", "put", "setstring", "setint32", "push", "add", "store", "setvalue", "setuserdata":
		if len(c.args) >= 2 {
			name := ""
			if a != nil && a.lit {
				name = a.text
			} else if len(c.argx) > 0 {
				name = lastName(dotted(c.argx[0]))
			}
			e.setMember(r, name, c.args[1], c.x, c.s)
		} else if a != nil && a.obj != nil {
			for _, k := range a.obj.order {
				e.setMember(r, k, a.obj.fields[k], c.x, c.s)
			}
		}
		return nil, true
	case "regenerate":
		for _, k := range c.callbacks() {
			e.run(k, nil, nil, nil)
			e.dead = false
		}
		return nil, true
	case "has", "exists", "containskey", "key", "haskey":
		if a != nil && a.lit {
			pos, neg := e.sessMember(a.text, c.line()).truthy()
			return &val{pos: pos, neg: neg}, true
		}
	case "renewtoken", "save", "destroy", "invalidate", "clear", "delete", "remove", "forget", "flush", "flash", "commit", "removeattribute", "unset":
		return nil, true
	}
	return r, true
}

const go1 = golang

// managesSessions: a library of Go that keeps sessions by the context of the
// request.
func managesSessions(typ string) bool {
	t := strings.TrimPrefix(typ, "*")
	return t == "scs.SessionManager" || t == "scs.Session"
}

func argsAfter(xs []*expr, n int) []*expr {
	if len(xs) <= n {
		return nil
	}
	return xs[n:]
}

// rules reads validation rules such as Laravel's ['price' => 'integer|min:1'].
func (e *ev) rules(body, spec *val) *val {
	v := &val{src: body.src, whole: true, limit: true, line: spec.line}
	for _, k := range spec.obj.order {
		v.keys = append(v.keys, k)
		w := spec.obj.fields[k]
		t := ruleText(w)
		if hasAny(t, "min:", "gt:", "gte:", "between:", "digits", "in:", "enum") {
			e.facts = e.facts.and(facts{{k: fRange, key: k}})
		}
		if hasAny(t, "mimes:", "image", "extensions:", "mimetypes:") {
			e.facts = e.facts.and(facts{{k: fType}})
		}
		if hasAny(t, "current_password") {
			e.facts = e.facts.and(facts{{k: fProof, key: "password"}})
		}
	}
	return v
}

func ruleText(w *val) string {
	if w == nil {
		return ""
	}
	if w.lit && w.text != "" {
		return w.text
	}
	var b strings.Builder
	for _, x := range w.list {
		if x != nil && x.lit {
			b.WriteString(x.text + "|")
		}
	}
	return b.String()
}

// formRequest reads the rules() of a Laravel form request class.
func (e *ev) formRequest(c *callSite) *val {
	if c.recv == nil || c.recv.typ == "" {
		return nil
	}
	cl := e.p.class(c.recv.typ, e.file)
	if cl == nil {
		return nil
	}
	f := e.p.method(cl, "rules")
	if f == nil {
		return nil
	}
	v := e.run(&closure{fn: f, env: e.p.module(f.file).scope}, c.recv, nil, nil)
	if v == nil || v.obj == nil {
		return nil
	}
	return e.rules(&val{src: srcBody | srcQuery}, v)
}

// fileCall is a method on an uploaded file.
func (e *ev) fileCall(c *callSite) (*val, bool) {
	r, n := c.recv, plain(c.name)
	line := c.line()
	if len(c.args) == 0 || n == "get" {
		if n == "get" && len(c.args) > 0 && c.args[0] != nil && c.args[0].lit {
			return e.fileMember(r, plain(c.args[0].text), line), true
		}
		switch n {
		case "split", "lower", "tolowercase", "trim", "read", "getinputstream", "openreadstream", "open", "getbytes", "bytes", "arraybuffer", "stream", "tobuffer", "chunks", "getvalue", "tolower", "strtolower", "readlines", "isvalid", "isempty", "getsize", "hashname", "getclientsize":
			if n == "isvalid" || n == "isempty" || n == "getsize" {
				return nil, true
			}
			if n == "hashname" {
				return &val{}, true
			}
			return r, true
		}
		return e.fileMember(r, n, line), true
	}
	switch n {
	case "save", "saveas", "mv", "transferto", "moveto", "write", "copyto", "copytoasync", "savetofile", "transfer", "toFile":
		e.stored(r, c.args[0], line, c.text())
		return nil, true
	case "move":
		if len(c.args) >= 2 {
			e.stored(r, concat(c.args[0], text("/"), c.args[1]), line, c.text())
		} else { // a random or the original name, depending on the library
			e.stored(r, concat(c.args[0], text("/"), &val{src: srcFile, key: "file name", file: r.file}), line, c.text())
		}
		return nil, true
	case "storeas", "storepubliclyas", "putfileas":
		p := c.args[0]
		if len(c.args) >= 2 {
			p = concat(c.args[0], text("/"), c.args[1])
		}
		if s := e.stored(r, p, line, c.text()); s != nil && len(c.args) > 2 {
			s.at.name += " " + ruleText(c.args[2])
		}
		return nil, true
	case "store", "storepublicly": // the library makes up the name and takes the type from the content
		return nil, true
	case "split", "rsplit", "endswith", "startswith", "lastindexof", "substring", "substr", "slice", "replace", "match", "includes", "contains", "pipe", "each", "download", "test", "partition", "getclientoriginalname", "indexof", "extension":
		if n == "endswith" || n == "includes" || n == "contains" || n == "startswith" || n == "match" {
			return nil, false
		}
		out := *r
		if n == "split" || n == "rsplit" || n == "substring" || n == "slice" || n == "substr" {
			if r.key == "file name" {
				out.key = "file extension"
			}
		}
		out.pos, out.neg = nil, nil
		return &out, true
	}
	return nil, false
}
