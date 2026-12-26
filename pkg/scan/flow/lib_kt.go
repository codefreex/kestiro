// Copyright 2026 Codefreex. Licensed under the Apache License, Version 2.0.

package flow

import "strings"

func init() {
	registerLang(&language{name: "kotlin", exts: []string{".kt", ".kts"}, parse: parseKotlin, concat: true, loose: true,
		modules: dirModules, pkg: true, lib: ktLib, member: ktMember, index: ktIndex, param: ktParam, entry: ktEntry,
		reads: ktReads, ret: ktRet, setField: ktSetField, wellKnown: map[string]string{ktCall: ktorCtx}})
}

// Module-like values for the objects a web framework hands a handler.
const (
	ktorCtx    = "ktor.ctx"    // a Ktor ApplicationCall
	ktorForm   = "ktor.form"   // the form fields of a Ktor request
	javalinCtx = "javalin.ctx" // a Javalin Context
)

func ktFile(f *file, flag string) bool { return f != nil && f.Imports["\x00"+flag] != "" }

// ktRouteMark is the framework a closure was registered with as a route
// handler, or "".
func ktRouteMark(f *fn) string {
	for _, a := range f.Ann {
		if a.Name == "\x00route" && len(a.Args) == 1 {
			return a.Args[0].S
		}
	}
	return ""
}

// ktRoute marks a closure as a route handler and queues it to be followed
// with request data.
func ktRoute(e *engine, cl *closure, fw string) {
	if ktRouteMark(cl.f) == "" {
		cl.f.Ann = append(cl.f.Ann, annotation{Name: "\x00route", Args: []*expr{{K: eStr, S: fw}}})
	}
	e.nested(cl)
}

var ktorRoutes = map[string]bool{"routing": true, "route": true, "get": true, "post": true, "put": true, "delete": true, "patch": true, "head": true,
	"options": true, "authenticate": true, "webSocket": true, "sse": true, "rateLimit": true, "host": true, "method": true, "param": true, "accept": true,
	"contentType": true, "staticFiles": false, "intercept": true, "handle": true}

var javalinRoutes = map[string]bool{"get": true, "post": true, "put": true, "delete": true, "patch": true, "head": true, "options": true, "before": true,
	"after": true, "path": true, "ws": true, "crud": false, "routes": true, "addHandler": true, "beforeMatched": true, "afterMatched": true, "exception": false}

func ktCtxType(f *file, t string) string {
	switch t {
	case "ApplicationCall", "RoutingCall", "PipelineContext", "RoutingContext":
		return ktorCtx
	case "Context":
		if ktFile(f, "javalin") {
			return javalinCtx
		}
	}
	return ""
}

func ktParam(e *engine, fr *frame, f *fn, i int) (val, bool) {
	p := f.Params[i]
	if ktRouteMark(f) == "javalin" && i == 0 {
		return val{mod: javalinCtx}, true
	}
	if m := ktCtxType(f.File, p.T); m != "" {
		return val{mod: m}, true
	}
	if p.Name == "this" && hasAnn(f.Ann, "\x00ext") {
		return val{typ: p.T}, true
	}
	src := func() (val, bool) {
		if numericType(p.T) {
			return val{typ: p.T}, true
		}
		return val{t: e.origin(fr, f.Line, "the request parameter \""+p.Name+"\""), typ: p.T}, true
	}
	for _, a := range p.Ann {
		if javaInputAnn[a] {
			return src()
		}
	}
	if implicitInput(f, p) {
		return src()
	}
	return val{}, false
}

func ktEntry(e *engine, f *fn) bool {
	if ktRouteMark(f) != "" || springRoute(f) || jaxrsRoute(f) {
		return true
	}
	for _, p := range f.Params {
		if requestType(p.T) || ktCtxType(f.File, p.T) != "" {
			return true
		}
		for _, a := range p.Ann {
			if javaInputAnn[a] {
				return true
			}
		}
	}
	ktor, javalin := ktFile(f.File, "ktor"), ktFile(f.File, "javalin")
	if !ktor && !javalin {
		return false
	}
	hit := false
	walkStmts(f.Body, func(x *expr) {
		if hit || x.K != eCall && x.K != eNew {
			return
		}
		if x.K == eNew && x.T != "Handler" {
			return
		}
		if x.K == eCall && !(ktor && x.X == nil && ktorRoutes[x.S] || javalin && javalinRoutes[x.S]) {
			return
		}
		for _, a := range x.L {
			if a.K == eLambda {
				hit = true
			}
		}
	}, nil)
	return hit
}

var ktorReadProps = map[string]bool{"parameters": true, "queryParameters": true, "rawQueryParameters": true, "headers": true, "cookies": true, "uri": true,
	"receiveText": true, "receive": true, "receiveParameters": true, "receiveMultipart": true, "receiveNullable": true, "receiveChannel": true, "queryString": true}

var javalinReads = map[string]bool{"queryParam": true, "queryParams": true, "queryParamMap": true, "pathParam": true, "pathParamMap": true, "formParam": true,
	"formParams": true, "formParamMap": true, "header": true, "headerMap": true, "cookie": true, "cookieMap": true, "body": true, "bodyAsBytes": true,
	"bodyAsClass": true, "bodyAsInputStream": true, "uploadedFile": true, "uploadedFiles": true, "url": true, "fullUrl": true, "path": true,
	"queryString": true, "userAgent": true, "host": true, "splat": true, "bodyStreamAsClass": true, "formParamAsClass": true, "queryParamAsClass": true,
	"pathParamAsClass": true, "headerAsClass": true}

var servletReadProps = map[string]bool{"queryString": true, "requestURI": true, "requestURL": true, "cookies": true, "inputStream": true, "reader": true,
	"parameterMap": true, "pathInfo": true, "headerNames": true, "parameterNames": true, "parts": true}

// ktReads: request data read through a request object by its usual name,
// for the quick look into callees.
func ktReads(f *file, x *expr) bool {
	if x.K == eName {
		return x.S == ktCall
	}
	if x.K != eCall {
		return false
	}
	if ktIsGet(x) {
		r := x.L[0]
		if r.K != eName {
			return false
		}
		name := x.L[1].S
		switch r.S {
		case "call", ktCall:
			return ktorReadProps[name] || name == "request"
		case "request", "req", "httpRequest", "servletRequest":
			return servletReadProps[name]
		}
		return false
	}
	if x.X == nil || x.X.K != eName {
		return false
	}
	switch x.X.S {
	case "call", ktCall:
		return ktorReadProps[x.S]
	case "ctx", "context":
		return javalinReads[x.S]
	case "request", "req", "httpRequest", "servletRequest":
		return javaRequestReads[x.S]
	}
	return false
}

// ktRet: a Spring controller method returns its response body.
func ktRet(e *engine, fr *frame, st *state, v val, s *stmt) {
	f := fr.f
	if f.Cls == nil || !springRoute(f) || s.E == nil {
		return
	}
	c := &callCtx{fr: fr, st: st, x: &expr{Line: s.Line}}
	if ktRedirectPrefix(s.E) {
		e.report(c, Redirect, st.all(v))
		return
	}
	text := f.Ret == "String" || f.Ret == "" && (v.typ == "String" || v.typ == "Html")
	if !text || !(hasAnn(f.Cls.Ann, "RestController") || hasAnn(f.Ann, "ResponseBody")) {
		return
	}
	for _, a := range f.Ann {
		for _, x := range a.Args {
			if t := strings.ToLower(ktText(x)); strings.Contains(t, "json") || strings.Contains(t, "plain") {
				return
			}
		}
	}
	e.report(c, XSS, st.all(v))
}

// ktText is the text of an annotation argument: strings and dotted names,
// in lists too.
func ktText(x *expr) string {
	switch {
	case x == nil:
		return ""
	case x.K == eStr || x.K == eName:
		return x.S
	case ktIsGet(x):
		return ktText(x.L[0]) + "." + x.L[1].S
	case x.K == eList:
		var sb strings.Builder
		for _, y := range x.L {
			sb.WriteString(ktText(y) + " ")
		}
		return sb.String()
	}
	return ""
}

// ktRedirectPrefix: "redirect:$url" sends the browser wherever url points;
// a fixed path after the prefix keeps it on the same site.
func ktRedirectPrefix(x *expr) bool {
	for x != nil && x.K == eBin && x.S == "+" {
		x = x.X
	}
	if x == nil {
		return false
	}
	if x.K == eStr {
		return x.S == "redirect:"
	}
	return x.K == eFormat && len(x.L) > 1 && x.L[0].K == eStr && x.L[0].S == "redirect:"
}

// ktSetField: "response.contentType = ..." sets the content type.
func ktSetField(e *engine, fr *frame, st *state, b val, name string, v val, x *expr) {
	if (b.typ == "HttpServletResponse" || b.typ == "ServletResponse") && name == "contentType" {
		st.v[ctKey] = v
	}
}

func ktIndex(e *engine, fr *frame, b, k val, x *expr) (val, bool) {
	if b.o != 0 || b.mod == "" {
		return val{}, false
	}
	name := ""
	switch b.mod {
	case ktorCtx + ".parameters":
		name = "call.parameters"
	case ktorCtx + ".request.queryParameters", ktorCtx + ".request.rawQueryParameters":
		name = "call.request.queryParameters"
	case ktorCtx + ".request.headers":
		name = "call.request.headers"
	case ktorCtx + ".request.cookies":
		name = "call.request.cookies"
	case ktorForm:
		name = "call.receiveParameters()"
	default:
		return val{}, false
	}
	if k.c != nil && k.c.k == 's' {
		name += "[\"" + k.c.s + "\"]"
	}
	return val{t: e.origin(fr, x.Line, name), typ: "String"}, true
}

// ktMember reads a property of a module-like value.
func ktMember(e *engine, fr *frame, full string, x *expr) (val, bool) {
	if !strings.HasPrefix(full, "ktor.") {
		return val{}, false
	}
	switch strings.TrimPrefix(full, ktorCtx+".") {
	case "parameters", "request.queryParameters", "request.rawQueryParameters", "request.headers", "request.cookies":
		return val{mod: full, t: e.origin(fr, x.Line, "call."+strings.TrimPrefix(full, ktorCtx+"."))}, true
	case "request.uri", "request.local.uri", "request.origin.uri", "request.path", "request.queryString", "request.document":
		return val{t: e.origin(fr, x.Line, "call."+strings.TrimPrefix(full, ktorCtx+".")), typ: "String"}, true
	}
	return val{mod: full}, true
}

// ------------------------------------------------------------------ calls

func ktLib(e *engine, c *callCtx) val {
	switch c.full {
	case ktFnGet:
		return ktProp(e, c)
	case ktFnComp:
		return ktComp(e, c)
	}
	ktFixRecv(e, c)
	if v, ok := ktProject(e, c); ok {
		return v
	}
	if v, ok := ktFramework(e, c); ok {
		return v
	}
	if c.ctor {
		return ktNew(e, c)
	}
	if c.x.X == nil && !c.has {
		// Inside "sb.apply { append(x) }" the receiver is implicit; the
		// lambda gets it as "it".
		if it, ok := c.st.v["it"]; ok {
			if o := c.st.h[it.o]; o != nil && o.k != oInst {
				cc := *c
				cc.recv, cc.has, cc.typ = it, true, it.typ
				if v, ok := e.container(&cc); ok {
					return v
				}
			}
		}
	}
	if v, ok := ktStd(e, c); ok {
		return v
	}
	if ktSinks(e, c) {
		return val{typ: "String"}
	}
	e.javaSinks(c)
	if v, ok := e.javaSource(c); ok {
		return v
	}
	if v, ok := e.javaLib(c); ok {
		return v
	}
	return e.unknown(c)
}

// ktFixRecv: a call on a capitalised name that is no variable is a call of
// a class or object ("Paths.get(x)", "Runtime.getRuntime()").
func ktFixRecv(e *engine, c *callCtx) {
	if c.recv.mod == "" || c.recv.o != 0 || c.x.X == nil || strings.HasPrefix(c.recv.mod, "ktor.") || strings.HasPrefix(c.recv.mod, "javalin.") {
		return
	}
	m := c.recv.mod
	seg := m[strings.LastIndexAny(m, "./")+1:]
	if ktUpper(seg) && c.recv.typ == "" && len(c.recv.t) == 0 {
		c.typ, c.has, c.recv = seg, false, val{}
	}
}

// ktProject follows calls into project code that the shared resolution
// does not find: an object or companion member of another package, a
// method of an interface or abstract class, and an extension function.
func ktProject(e *engine, c *callCtx) (val, bool) {
	if x := c.x.X; x != nil && x.K == eName && x.S == "this" && c.fr.cls != nil && c.name != "" {
		if f := e.method(c.fr.cls, c.name, len(c.args)); f != nil {
			return e.invoke(c, f, c.recv), true
		}
	}
	if c.x.X != nil && !c.has && c.typ != "" && c.name != "" {
		if cls := e.classNamed(c.typ, c.fr.file); cls != nil && cls.File.Lang == "kotlin" {
			if f := e.method(cls, c.name, len(c.args)); f != nil {
				return e.invoke(c, f, val{typ: cls.Name}), true
			}
		}
	}
	if c.has && c.recv.typ != "" && c.recv.mod == "" && c.name != "" {
		if cls := e.classNamed(c.recv.typ, c.fr.file); cls != nil && cls.File.Lang == "kotlin" && ktImplemented(e, cls, c.name) {
			return e.dispatch(c, cls), true
		}
	}
	if c.x.X != nil && c.has && c.name != "" && c.recv.mod == "" {
		if f := ktExtension(e, c); f != nil {
			sub := *c
			sub.args = append([]val{c.recv}, c.args...)
			return e.invoke(&sub, f, val{}), true
		}
	}
	return val{}, false
}

// ktImplemented reports a class of the project below cls that has a method
// with a body by that name.
func ktImplemented(e *engine, cls *class, name string) bool {
	seen := map[*class]bool{}
	var walk func(n string, d int) bool
	walk = func(n string, d int) bool {
		if d > 4 {
			return false
		}
		for _, s := range e.subs[n] {
			if seen[s] {
				continue
			}
			seen[s] = true
			for _, f := range s.Fns {
				if f.Name == name && len(f.Body) > 0 {
					return true
				}
			}
			if walk(s.Name, d+1) {
				return true
			}
		}
		return false
	}
	return walk(cls.Name, 0)
}

// ktExtKey stands for the index of extension functions in engine.defs.
var ktExtKey = &file{Path: "\x00kotlin extension functions"}

func ktExtension(e *engine, c *callCtx) *fn {
	ix := e.defs[ktExtKey]
	if ix == nil {
		ix = &defIndex{fns: map[string]*fn{}}
		for _, f := range e.files {
			if f.Lang != "kotlin" {
				continue
			}
			for _, s := range f.Top {
				if s.K != sDef || !hasAnn(s.Fn.Ann, "\x00ext") || len(s.Fn.Params) == 0 {
					continue
				}
				for _, k := range []string{s.Fn.Name + "\x00" + s.Fn.Params[0].T, s.Fn.Name} {
					if ix.fns[k] == nil {
						ix.fns[k] = s.Fn
					}
				}
			}
		}
		e.defs[ktExtKey] = ix
	}
	if c.recv.typ != "" {
		if f := ix.fns[c.name+"\x00"+c.recv.typ]; f != nil {
			return f
		}
	}
	f := ix.fns[c.name]
	if f == nil {
		return nil
	}
	rt := f.Params[0].T
	if rt == "" || c.recv.typ == "" || e.classNamed(c.recv.typ, c.fr.file) == nil && e.classNamed(rt, f.File) == nil {
		return f
	}
	return nil
}

// ktProp reads a property x.name.
func ktProp(e *engine, c *callCtx) val {
	st := c.st
	r := c.arg(0)
	k := c.arg(1).c
	if k == nil {
		return val{t: st.all(r)}
	}
	name := k.s
	o := st.h[r.o]
	if o != nil && o.k == oInst {
		if v, ok := o.keys[name]; ok {
			return v
		}
	}
	if r.mod != "" && r.o == 0 {
		full := r.mod + "." + name
		if v, ok := ktMember(e, c.fr, full, c.x); ok {
			return v
		}
		seg := r.mod[strings.LastIndexAny(r.mod, "./")+1:]
		if cls := e.classNamed(seg, c.fr.file); cls != nil && cls.File.Lang == "kotlin" {
			if fd := cls.Fields[name]; fd != nil && fd.Final && ktConstColl(fd.Init) {
				return e.eval(&frame{f: c.fr.f, file: cls.File, cls: cls, depth: c.fr.depth + 1}, st, fd.Init)
			}
			if v, ok := e.fieldVal(c.fr, st, cls, name, 1); ok {
				return v
			}
		}
		if g := e.moduleGlobal(r.mod, name); g != nil {
			return *g
		}
		return val{mod: full}
	}
	if o != nil {
		switch name {
		case "size", "length", "lastIndex":
			if o.k == oList && o.ordered {
				return val{c: kInt(int64(len(o.list))), typ: "int"}
			}
			return val{typ: "int"}
		case "keys", "values", "entries":
			if o.k == oMap {
				cc := *c
				cc.name, cc.recv, cc.has, cc.args = name, r, true, nil
				if name == "keys" {
					cc.name = "keySet"
				}
				if v, ok := e.mapCall(&cc, o); ok {
					return v
				}
			}
		}
	}
	cls := e.classNamed(r.typ, c.fr.file)
	if x := argExpr(c, 0); x != nil && x.K == eName && x.S == "this" && c.fr.cls != nil {
		// Called through an interface, "this" still has the fields of the
		// class whose method runs.
		cls = c.fr.cls
	}
	if cls != nil {
		if v, ok := e.fieldVal(c.fr, st, cls, name, 0); ok {
			v.t = unionT(v.t, r.t)
			return v
		}
	}
	switch name {
	case "size", "length", "lastIndex", "indices":
		return val{typ: "int"}
	case "nameWithoutExtension", "extension", "invariantSeparatorsPath":
		if r.typ == "File" || r.typ == "Path" {
			return val{t: cleaned(st.all(r), Path), typ: "String"}
		}
	case "text":
		if r.typ == "URL" {
			e.report(c, SSRF, st.all(r))
		}
	}
	// A Java getter read as a property: "file.name" is file.getName().
	g := &callCtx{fr: c.fr, st: st, x: c.x, name: "get" + strings.ToUpper(name[:1]) + name[1:], typ: r.typ, recv: r, has: true}
	if strings.HasPrefix(name, "is") && len(name) > 2 && ktUpper(name[2:]) {
		g.name = name
	}
	if v, ok := e.javaSource(g); ok {
		return v
	}
	if v, ok := e.sanitizer(g); ok {
		return v
	}
	if v, ok := e.javaLib(g); ok {
		return v
	}
	out := val{t: st.all(r), typ: resultType(g)}
	if numericType(out.typ) || quietResult(g.name) {
		out.t = nil
	}
	return out
}

// ktComp reads component i of a destructured value: a list item, or the
// i-th constructor property of a data class.
func ktComp(e *engine, c *callCtx) val {
	st := c.st
	r := c.arg(0)
	n := c.arg(1).c
	if n == nil || n.k != 'i' {
		return e.element(st, r, nil)
	}
	i := int(n.i)
	o := st.h[r.o]
	cls := e.classNamed(r.typ, c.fr.file)
	if o != nil && o.cls != nil {
		cls = o.cls
	}
	if cls != nil {
		for _, a := range cls.Ann {
			if a.Name != "\x00ktfields" || i >= len(a.Args) {
				continue
			}
			name := a.Args[i].S
			if o != nil {
				if v, ok := o.keys[name]; ok {
					return v
				}
			}
			if v, ok := e.fieldVal(c.fr, st, cls, name, 0); ok {
				v.t = unionT(v.t, st.all(r))
				return v
			}
		}
	}
	if o != nil && o.k == oList && o.ordered && i < len(o.list) {
		return o.list[i]
	}
	return e.element(st, r, kInt(int64(i)))
}

func lastClosure(c *callCtx) *closure {
	for i := len(c.args) - 1; i >= 0; i-- {
		if a := c.args[i]; a.fn != nil && a.fn.f != nil {
			return a.fn
		}
	}
	return nil
}

func ktArg(c *callCtx, i int, kw string) val {
	if v, ok := c.kw[kw]; ok && kw != "" {
		return v
	}
	return c.arg(i)
}

// ktFramework models Ktor and Javalin: route registration, the call or
// context object, and the Ktor client.
func ktFramework(e *engine, c *callCtx) (val, bool) {
	st := c.st
	file := c.fr.file
	if c.x.X == nil && ktFile(file, "ktor") && ktorRoutes[c.name] {
		if cl := lastClosure(c); cl != nil {
			ktRoute(e, cl, "ktor")
			return val{}, true
		}
	}
	if ktFile(file, "javalin") && javalinRoutes[c.name] {
		ran := false
		for _, a := range c.args {
			if a.fn != nil && a.fn.f != nil {
				ktRoute(e, a.fn, "javalin")
				ran = true
			}
		}
		if ran {
			return c.recv, true
		}
	}
	switch {
	case strings.HasPrefix(c.full, ktorCtx+"."):
		return ktKtor(e, c, strings.TrimPrefix(c.full, ktorCtx+".")), true
	case strings.HasPrefix(c.full, ktorForm+"."):
		return val{t: e.origin(c.fr, c.x.Line, "call.receiveParameters()"), typ: "String"}, true
	case strings.HasPrefix(c.full, javalinCtx+"."):
		return ktJavalin(e, c, strings.TrimPrefix(c.full, javalinCtx+".")), true
	}
	if c.typ == "HttpClient" && c.has {
		switch c.name {
		case "get", "post", "put", "delete", "patch", "head", "options", "request", "prepareGet", "preparePost", "submitForm", "submitFormWithBinaryData":
			e.report(c, SSRF, st.all(ktArg(c, 0, "urlString")))
			e.callbacks(c)
			return val{typ: "HttpResponse"}, true
		}
	}
	return val{}, false
}

func ktKtor(e *engine, c *callCtx, rest string) val {
	st := c.st
	src := func(name string) val {
		v := val{t: e.origin(c.fr, c.x.Line, name), typ: "String"}
		if c.x.T != "" {
			v.typ = c.x.T
		}
		return v
	}
	switch rest {
	case "receiveText", "receive", "receiveNullable", "receiveChannel", "receiveStream", "receiveMultipart", "request.receiveText":
		return src("call." + rest + "()")
	case "receiveParameters":
		return val{mod: ktorForm, t: e.origin(c.fr, c.x.Line, "call.receiveParameters()")}
	case "parameters.get", "parameters.getAll", "parameters.getOrFail", "request.queryParameters.get", "request.queryParameters.getAll",
		"request.rawQueryParameters.get", "request.headers.get", "request.headers.getAll", "request.header", "request.cookies.get",
		"request.queryString", "request.path", "request.uri", "request.document", "request.userAgent", "request.host":
		return src("call." + rest + "()")
	case "respondText":
		ct := ktArg(c, 1, "contentType")
		if ktHTML(ct) {
			e.report(c, XSS, st.all(ktArg(c, 0, "text")))
		}
		return val{}
	case "respondRedirect":
		e.report(c, Redirect, st.all(ktArg(c, 0, "url")))
		return val{}
	case "respondFile":
		ts := st.all(c.arg(0))
		if len(c.args) > 1 {
			ts = unionT(ts, joined(st.all(c.arg(1))))
		}
		e.report(c, Path, ts)
		return val{}
	case "response.header", "response.headers.append":
		if k := c.arg(0).c; k != nil && strings.EqualFold(k.s, "location") {
			e.report(c, Redirect, st.all(c.arg(1)))
		}
		return val{}
	}
	if strings.HasPrefix(rest, "respond") {
		e.callbacks(c)
		return val{}
	}
	return val{mod: c.full}
}

// ktHTML: a content type value that is HTML.
func ktHTML(v val) bool {
	if strings.HasSuffix(v.mod, "ContentType.Text.Html") {
		return true
	}
	return v.c != nil && v.c.k == 's' && strings.Contains(strings.ToLower(v.c.s), "html")
}

func ktJavalin(e *engine, c *callCtx, name string) val {
	st := c.st
	self := val{mod: javalinCtx}
	if javalinReads[name] && !(name == "header" && len(c.args) > 1) {
		v := val{t: e.origin(c.fr, c.x.Line, "ctx."+name+"()"), typ: "String"}
		if strings.HasSuffix(name, "Map") {
			v.typ = "Map"
		}
		return v
	}
	switch name {
	case "html":
		e.report(c, XSS, st.all(c.arg(0)))
	case "result":
		if ct, ok := st.v[ctKey]; ok && ct.c != nil && strings.Contains(strings.ToLower(ct.c.s), "html") {
			e.report(c, XSS, st.all(c.arg(0)))
		}
	case "contentType":
		if len(c.args) == 1 {
			st.v[ctKey] = c.arg(0)
		}
	case "redirect":
		e.report(c, Redirect, st.all(c.arg(0)))
	case "header":
		if k := c.arg(0).c; k != nil && strings.EqualFold(k.s, "location") {
			e.report(c, Redirect, st.all(c.arg(1)))
		}
	}
	return self
}

// ktNew models a constructor of a library class.
func ktNew(e *engine, c *callCtx) val {
	st := c.st
	switch c.typ {
	case "Regex":
		return val{typ: "Regex", c: strOnly(c.arg(0).c)}
	case "Pair", "Triple":
		v := e.newObj(st, oList, c.typ)
		st.h[v.o].list = append([]val(nil), c.args...)
		return v
	case "LocalFileContent":
		ts := st.all(c.arg(0))
		if len(c.args) > 1 {
			ts = unionT(ts, joined(st.all(c.arg(1))))
		}
		e.report(c, Path, ts)
		return val{typ: c.typ}
	case "Handler":
		if ktFile(c.fr.file, "javalin") {
			if cl := lastClosure(c); cl != nil {
				ktRoute(e, cl, "javalin")
				return val{typ: c.typ}
			}
		}
	case "HttpClient", "OkHttpClient":
		return val{typ: c.typ}
	}
	e.javaNewSinks(c)
	return e.javaNew(c)
}

var ktFileOps = map[string]bool{"readText": true, "readBytes": true, "readLines": true, "writeText": true, "writeBytes": true, "appendText": true,
	"appendBytes": true, "forEachLine": true, "useLines": true, "bufferedReader": true, "bufferedWriter": true, "printWriter": true, "reader": true,
	"writer": true, "inputStream": true, "outputStream": true, "deleteRecursively": true, "copyTo": true, "copyRecursively": true, "walk": true,
	"walkTopDown": true, "walkBottomUp": true, "deleteIfExists": true, "deleteExisting": true, "createFile": true, "createDirectories": true,
	"moveTo": true, "readAttributes": true, "listDirectoryEntries": true, "forEachDirectoryEntry": true, "newInputStream": true, "newOutputStream": true}

var jooqSQL = map[string]bool{"query": true, "resultQuery": true, "fetch": true, "fetchOne": true, "fetchSingle": true, "fetchMany": true, "fetchLazy": true,
	"fetchValue": true, "fetchOptional": true, "execute": true, "fetchStream": true, "fetchExists": true, "fetchCount": true}

// ktSinks reports Kotlin and Kotlin-library sinks. It returns true when the
// call reads a file or a URL: the content is not request data.
func ktSinks(e *engine, c *callCtx) bool {
	st := c.st
	switch c.typ {
	case "File", "Path", "ResolvedPath":
		if ktFileOps[c.name] && c.has {
			e.report(c, Path, st.all(c.recv))
			return c.name == "readText" || c.name == "readBytes" || c.name == "readLines"
		}
	case "URL", "URI":
		if (c.name == "readText" || c.name == "readBytes") && c.has {
			e.report(c, SSRF, st.all(c.recv))
			return true
		}
	case "TransactionManager":
		if c.name == "current" || c.name == "currentOrNull" {
			return false
		}
	case "Transaction", "JdbcTransaction":
		if c.name == "exec" {
			e.report(c, SQL, st.all(c.arg(0)))
		}
	case "DSLContext", "DSL":
		if jooqSQL[c.name] && len(c.args) > 0 && c.arg(0).typ != "Query" {
			if a := c.arg(0); a.typ == "String" || a.typ == "Html" || len(a.t) > 0 {
				e.report(c, SQL, st.all(a))
			}
		}
	case "Builder":
		if c.name == "url" && c.has {
			e.report(c, SSRF, st.all(c.arg(0)))
		}
	}
	if c.x.X == nil && c.name == "exec" && ktFile(c.fr.file, "exposed") {
		e.report(c, SQL, st.all(c.arg(0)))
	}
	return false
}

var ktListMakers = map[string]bool{"listOf": true, "mutableListOf": true, "arrayListOf": true, "setOf": true, "mutableSetOf": true, "hashSetOf": true,
	"linkedSetOf": true, "sortedSetOf": true, "arrayOf": true, "listOfNotNull": true, "emptyList": true, "emptySet": true, "sequenceOf": true, "emptyArray": true}

var ktMapMakers = map[string]bool{"mapOf": true, "mutableMapOf": true, "hashMapOf": true, "linkedMapOf": true, "emptyMap": true, "sortedMapOf": true}

var ktRunners = map[string]bool{"run": true, "lazy": true, "buildString": true, "repeat": true, "synchronized": true, "runCatching": true,
	"measureTimeMillis": true, "coroutineScope": true, "withContext": true, "runBlocking": true, "launch": true, "async": true, "transaction": true,
	"newSuspendedTransaction": true, "supervisorScope": true, "suspendedTransactionAsync": true, "thread": true, "measureNanoTime": true}

// ktStd models the Kotlin standard library.
func ktStd(e *engine, c *callCtx) (val, bool) {
	st := c.st
	cl := lastClosure(c)
	elem := func() val {
		v := e.element(st, c.recv, nil)
		if st.h[v.o] == nil {
			v.o = 0
		}
		v.c = nil
		return v
	}
	if c.x.X == nil {
		switch {
		case ktListMakers[c.name]:
			v := e.newObj(st, oList, "List")
			st.h[v.o].list = append([]val(nil), c.args...)
			return v, true
		case ktMapMakers[c.name]:
			v := e.newObj(st, oMap, "Map")
			for _, a := range c.args {
				if o := st.h[a.o]; o != nil && o.k == oList && o.ordered && len(o.list) == 2 {
					e.store(st, v, o.list[0].c, o.list[1])
				} else {
					e.taintObj(st, v.o, st.all(a))
				}
			}
			return v, true
		case c.name == "with" && cl != nil && len(c.args) >= 2:
			return e.handler(c, cl, []val{c.args[0]}), true
		case ktRunners[c.name] && cl != nil:
			r := e.handler(c, cl, []val{{}})
			if c.name == "buildString" {
				return val{t: st.all(r), typ: "String"}, true
			}
			return r, true
		case c.name == "requireNotNull" || c.name == "checkNotNull":
			return c.arg(0), true
		}
		return val{}, false
	}
	if c.typ == "TransactionManager" && (c.name == "current" || c.name == "currentOrNull") {
		return val{typ: "Transaction"}, true
	}
	switch c.name {
	case "let", "also", "run", "apply", "takeIf", "takeUnless", "use":
		if cl != nil {
			r := e.handler(c, cl, []val{c.recv})
			switch c.name {
			case "also", "apply", "takeIf", "takeUnless":
				return c.recv, true
			}
			return r, true
		}
	case "toIntOrNull", "toLongOrNull", "toDoubleOrNull", "toFloatOrNull", "toShortOrNull", "toByteOrNull", "toBigInteger", "toBigDecimal",
		"toBigIntegerOrNull", "toBigDecimalOrNull", "toFloat", "toShort", "toByte", "toUInt", "toULong", "toBoolean", "toBooleanStrict",
		"toBooleanStrictOrNull", "toUUID", "toInt", "toLong", "toDouble":
		return val{typ: "int"}, true
	case "encodeURLParameter", "encodeURLPath", "encodeURLQueryComponent":
		return val{t: cleaned(st.all(c.recv), XSS|Path|SSRF|Redirect), typ: "String"}, true
	case "escapeHTML", "escapeHtml":
		return val{t: cleaned(st.all(c.recv), XSS), typ: "String"}, true
	case "substringAfterLast":
		if a := c.arg(0).c; a != nil && (a.s == "/" || a.s == "\\") {
			return val{t: cleaned(st.all(c.recv), Path), typ: "String"}, true
		}
	case "toRegex":
		return val{typ: "Regex", c: strOnly(c.recv.c)}, true
	case "replace":
		if a := c.arg(0); a.typ == "Regex" && a.c != nil && c.arg(1).c != nil {
			s := replaced(a.c.s, c.arg(1).c.text(), true)
			return val{t: cleaned(st.all(c.recv), s), typ: "String"}, true
		}
	case "format":
		if c.recv.c != nil && c.recv.c.k == 's' {
			out := val{t: joined(e.argTaint(c)), typ: "String"}
			if htmlText(c.recv.c) {
				out.typ = "Html"
			}
			return out, true
		}
	case "map", "mapNotNull", "flatMap", "mapIndexed", "mapValues", "mapKeys", "associate", "associateBy", "associateWith", "groupBy", "mapTo", "flatMapTo":
		if cl != nil {
			args := []val{elem()}
			if c.name == "mapIndexed" {
				args = []val{{typ: "int"}, elem()}
			}
			r := e.handler(c, cl, args)
			v := e.newObj(st, oList, "List")
			o := st.h[v.o]
			o.ordered, o.rest = false, val{t: st.all(r), typ: r.typ}
			return v, true
		}
	case "filter", "filterNot", "filterNotNull", "sortedBy", "sortedByDescending", "distinctBy", "onEach", "sorted", "reversed", "distinct",
		"take", "drop", "toList", "toMutableList", "toSet", "toMutableSet", "asSequence", "asIterable", "shuffled", "toTypedArray", "toHashSet",
		"takeWhile", "dropWhile", "filterIsInstance", "orEmpty", "plus":
		if cl != nil {
			e.handler(c, cl, []val{elem()})
		}
		if c.name == "plus" {
			return val{t: unionT(st.all(c.recv), e.argTaint(c)), typ: c.recv.typ, o: 0}, true
		}
		return c.recv, true
	case "forEach", "forEachIndexed":
		if cl != nil {
			args := []val{elem()}
			if c.name == "forEachIndexed" {
				args = []val{{typ: "int"}, elem()}
			}
			e.handler(c, cl, args)
			return val{}, true
		}
	case "first", "last", "firstOrNull", "lastOrNull", "single", "singleOrNull", "find", "findLast", "random", "randomOrNull", "elementAtOrNull",
		"getOrElse", "getValue", "elementAt", "getOrNull":
		if cl != nil {
			e.handler(c, cl, []val{elem()})
		}
		if len(c.args) > 0 && c.arg(0).c != nil && cl == nil {
			return e.element(st, c.recv, c.arg(0).c), true
		}
		return elem(), true
	case "joinToString":
		if cl != nil {
			r := e.handler(c, cl, []val{elem()})
			return val{t: joined(st.all(r)), typ: "String"}, true
		}
		return val{t: joined(st.all(c.recv)), typ: "String"}, true
	case "ifEmpty", "ifBlank":
		if cl != nil {
			r := e.handler(c, cl, nil)
			return val{t: unionT(st.all(c.recv), st.all(r)), typ: c.recv.typ}, true
		}
	}
	return val{}, false
}
