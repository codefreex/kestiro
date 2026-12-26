// Copyright 2026 Codefreex. Licensed under the Apache License, Version 2.0.

package flow

import (
	"sort"
	"strings"
)

// C#: ASP.NET Core (MVC, Web API, Razor Pages, minimal APIs), classic
// ASP.NET (System.Web) and the .NET libraries that read files, run
// commands, query databases, fetch URLs and parse documents.

func init() {
	registerLang(&language{name: "csharp", exts: []string{".cs"}, parse: parseCS, static: true, concat: true, global: true,
		lib: csLib, member: csMember, index: csIndex, param: csParam, entry: csEntry, reads: csReads, ret: csRet,
		store: csStore, setField: csSetField, binop: csBinop, wellKnown: csWellKnown})
}

// Inside a controller or page, these names are properties of the base
// class: the request, the response and the HTTP context.
var csWellKnown = map[string]string{"Request": "aspnet.Request", "Response": "aspnet.Response", "HttpContext": "aspnet.HttpContext",
	"ControllerContext": "aspnet.ControllerContext", "PageContext": "aspnet.ControllerContext", "Context": "aspnet.HttpContext"}

// ---------------------------------------------------------- web classes

const (
	csNone = iota
	csController
	csPage
	csClassic
)

// csWebKind tells what a class is to the web framework: a controller (or
// hub), a Razor page model, a classic page or handler, or none of these.
func csWebKind(e *engine, c *class) int {
	if c == nil {
		return csNone
	}
	suffix := strings.HasSuffix(c.Name, "Controller") && !c.Iface
	for d := 0; c != nil && d < 8; d++ {
		if hasAnn(c.Ann, "NonController") {
			return csNone
		}
		if hasAnn(c.Ann, "ApiController", "Controller") {
			return csController
		}
		switch c.Super {
		case "Controller", "ControllerBase", "ApiController", "AbpController", "AbpControllerBase", "ODataController", "AsyncController", "Hub":
			return csController
		case "PageModel":
			return csPage
		case "Page", "UserControl", "MasterPage":
			return csClassic
		}
		for _, i := range c.Ifaces {
			if i == "IHttpHandler" || i == "IHttpAsyncHandler" {
				return csClassic
			}
		}
		next := e.classNamed(c.Super, c.File)
		if next == c {
			break
		}
		c = next
	}
	if suffix {
		return csController
	}
	return csNone
}

// Methods of a controller that the framework calls around actions.
var csLifecycle = map[string]bool{"onActionExecuting": true, "onActionExecuted": true, "onActionExecutionAsync": true, "dispose": true,
	"onResultExecuting": true, "onResultExecuted": true, "onPageHandlerSelected": true, "onPageHandlerExecuting": true, "onPageHandlerExecuted": true,
	"onPageHandlerExecutionAsync": true, "onPageHandlerSelectionAsync": true, "onConnectedAsync": true, "onDisconnectedAsync": true}

// csAction: a method the framework calls with request data.
func csAction(e *engine, f *fn) bool {
	if f.Cls == nil || f.Static || f.Ctor || !f.Public || len(f.Body) == 0 || hasAnn(f.Ann, "NonAction", "NonHandler") || csLifecycle[f.Name] {
		return false
	}
	switch csWebKind(e, f.Cls) {
	case csController:
		return true
	case csPage:
		return csPageHandler(f.Name)
	}
	return false
}

func csPageHandler(n string) bool {
	if !strings.HasPrefix(n, "on") {
		return false
	}
	for _, v := range []string{"Get", "Post", "Put", "Delete", "Patch", "Head", "Options"} {
		if strings.HasPrefix(n[2:], v) {
			return true
		}
	}
	return false
}

// Attributes that say where the framework reads a parameter from.
var csFromAnn = map[string]bool{"FromQuery": true, "FromRoute": true, "FromBody": true, "FromForm": true, "FromHeader": true, "FromUri": true,
	"BindProperty": true, "Bind": true, "HttpTrigger": true}

func csFromAnnotated(ann []string) bool {
	for _, a := range ann {
		if csFromAnn[a] {
			return true
		}
	}
	return false
}

func csEntry(e *engine, f *fn) bool {
	if f.Name == "<main>" {
		return true
	}
	if csAction(e, f) {
		return true
	}
	for _, p := range f.Params {
		if _, ok := csFrameworkParam(p); ok || csFromAnnotated(p.Ann) {
			return true
		}
	}
	return csWeakUse(f)
}

// csFrameworkParam: parameters a framework fills with its own request,
// response or context objects.
func csFrameworkParam(p param) (val, bool) {
	switch p.T {
	case "HttpContext", "HttpContextBase":
		return val{mod: "aspnet.HttpContext", typ: "HttpContext"}, true
	case "HttpRequest", "HttpRequestBase", "HttpRequestData":
		return csRequest(), true
	case "HttpResponse", "HttpResponseBase", "HttpResponseData":
		return val{mod: "aspnet.Response", typ: "HttpResponse"}, true
	}
	return val{}, false
}

func csRequest() val { return val{mod: "aspnet.Request", typ: "HttpRequest"} }

func csParam(e *engine, fr *frame, f *fn, i int) (val, bool) {
	p := f.Params[i]
	if v, ok := csFrameworkParam(p); ok {
		return v, true
	}
	if !csAction(e, f) && !csFromAnnotated(p.Ann) {
		return val{}, false
	}
	return csBound(e, fr, f.Line, p), true
}

// Parameter types the framework fills from its services or the connection,
// not from what the client sent.
var csServiceTypes = map[string]bool{"CancellationToken": true, "ClaimsPrincipal": true, "IServiceProvider": true, "ILogger": true, "IConfiguration": true,
	"HttpContext": true, "IFormatProvider": true, "WebSocket": true}

// csBound is a parameter the framework binds from the request: simple
// values from the route or query, objects from the body or form.
func csBound(e *engine, fr *frame, line int, p param) val {
	for _, a := range p.Ann {
		if a == "FromServices" || a == "FromKeyedServices" {
			return val{typ: p.T}
		}
	}
	if numericType(strings.TrimSuffix(p.T, "[]")) || csEnum(e, p.T) {
		return val{typ: p.T}
	}
	if !csFromAnnotated(p.Ann) {
		if csServiceTypes[p.T] || csIfaceName(p.T) && !strings.HasPrefix(p.T, "IForm") {
			return val{typ: p.T}
		}
	}
	return val{t: e.origin(fr, line, "the request parameter \""+p.Name+"\""), typ: p.T}
}

func csEnum(e *engine, t string) bool {
	c := e.classNamed(t, nil)
	return c != nil && c.Super == "Enum"
}

// csWeakUse: a body that makes a weak hash, cipher or random generator.
func csWeakUse(f *fn) bool {
	hit := false
	walkStmts(f.Body, func(x *expr) {
		if x.K != eCall || x.X == nil || x.X.K != eName {
			return
		}
		switch x.X.S {
		case "MD5", "SHA1", "DES", "TripleDES", "RC2", "HashAlgorithm", "CryptoConfig", "SymmetricAlgorithm":
			hit = true
		case "\x00new":
			_, weak := csWeakNew[x.S]
			hit = hit || weak || x.S == "Random"
		}
	}, nil)
	return hit
}

// csReads: an expression that reads the request by itself, or a call of a
// method of the same file that does.
func csReads(f *file, x *expr) bool { return csReadsDepth(f, x, 0) }

func csReadsDepth(f *file, x *expr, depth int) bool {
	switch x.K {
	case eName:
		return x.S == "Request"
	case eField:
		return x.S == "Request" && x.X != nil && x.X.K == eName && (x.X.S == "HttpContext" || x.X.S == "Context")
	case eCall:
		if depth >= 2 || x.X == nil || x.X.K != eName || x.X.S != "this" {
			return false
		}
		hit := false
		var look func(cs []*class)
		look = func(cs []*class) {
			for _, c := range cs {
				for _, m := range c.Fns {
					if m.Name != x.S || hit {
						continue
					}
					walkStmts(m.Body, func(y *expr) {
						if !hit && y != x && csReadsDepth(f, y, depth+1) {
							hit = true
						}
					}, nil)
				}
				look(c.Inner)
			}
		}
		look(f.Classes)
		return hit
	}
	return false
}

// csRet: an action that says it produces HTML sends what it returns as a
// page.
func csRet(e *engine, fr *frame, st *state, v val, s *stmt) {
	if fr.f.Cls == nil || len(fr.f.Params) == 0 && len(st.all(v)) == 0 {
		return
	}
	for _, as := range [][]annotation{fr.f.Ann, fr.f.Cls.Ann} {
		for _, a := range as {
			if a.Name != "Produces" {
				continue
			}
			for _, x := range a.Args {
				if x.K == eStr && strings.Contains(strings.ToLower(x.S), "text/html") {
					e.report(&callCtx{fr: fr, st: st, x: &expr{Line: s.Line}}, XSS, st.all(v))
					return
				}
			}
		}
	}
}

// ------------------------------------------------------- request objects

// csNorm writes the many ways of reaching the request one way.
func csNorm(full string) string {
	for k := 0; k < 4; k++ {
		n := full
		for _, r := range [][2]string{{"aspnet.ControllerContext.HttpContext", "aspnet.HttpContext"}, {"aspnet.HttpContext.Current", "aspnet.HttpContext"},
			{"aspnet.HttpContext.Request", "aspnet.Request"}, {"aspnet.HttpContext.Response", "aspnet.Response"}} {
			if n == r[0] || strings.HasPrefix(n, r[0]+".") {
				n = r[1] + n[len(r[0]):]
			}
		}
		if n == full {
			break
		}
		full = n
	}
	return full
}

// Parts of the request a client cannot use to send text.
var csRequestSafe = map[string]bool{"Method": true, "HttpMethod": true, "Scheme": true, "IsHttps": true, "ContentLength": true, "Protocol": true,
	"HasFormContentType": true, "IsLocal": true, "IsAuthenticated": true, "IsSecureConnection": true, "RequestType": true, "TotalBytes": true,
	"HttpContext": true, "RequestServices": true}

func csMember(e *engine, fr *frame, full string, x *expr) (val, bool) {
	if !strings.HasPrefix(full, "aspnet.") {
		return val{}, false
	}
	full = csNorm(full)
	switch {
	case full == "aspnet.Request":
		return csRequest(), true
	case full == "aspnet.Response":
		return val{mod: full, typ: "HttpResponse"}, true
	case full == "aspnet.HttpContext":
		return val{mod: full, typ: "HttpContext"}, true
	case full == "aspnet.ControllerContext":
		return val{mod: full, typ: "ControllerContext"}, true
	case strings.HasPrefix(full, "aspnet.Request."):
		part := full[len("aspnet.Request."):]
		top := part
		if i := strings.IndexByte(part, '.'); i >= 0 {
			top = part[:i]
		}
		if csRequestSafe[top] {
			if top == "ContentLength" || top == "TotalBytes" {
				return val{typ: "long"}, true
			}
			return val{typ: "String"}, true
		}
		return val{t: e.origin(fr, x.Line, "Request."+part), mod: full, typ: "RequestData"}, true
	case strings.HasPrefix(full, "aspnet.Response."):
		return val{mod: full, typ: "ResponsePart"}, true
	case strings.HasPrefix(full, "aspnet."):
		return val{}, true // the user, session and connection are not request text
	}
	return val{}, false
}

func csIndex(e *engine, fr *frame, b, k val, x *expr) (val, bool) {
	if b.mod != "aspnet.Request" && !strings.HasPrefix(b.mod, "aspnet.Request.") {
		return val{}, false
	}
	name := "Request" + strings.TrimPrefix(b.mod, "aspnet.Request")
	if k.c != nil {
		name += "[\"" + k.c.text() + "\"]"
	}
	return val{t: e.origin(fr, x.Line, name), typ: "String"}, true
}

func csIsReq(c *callCtx) bool {
	switch c.typ {
	case "Request", "HttpRequest", "HttpRequestBase", "HttpRequestData":
		return true
	}
	return c.recv.mod == "aspnet.Request"
}

func csIsResp(c *callCtx) bool {
	switch c.typ {
	case "Response", "HttpResponse", "HttpResponseBase":
		return true
	}
	return c.recv.mod == "aspnet.Response"
}

func csRespVal(b val) bool { return b.mod == "aspnet.Response" || b.typ == "HttpResponse" }

// csSaidHTML: the response was given an HTML content type.
func csSaidHTML(st *state) bool {
	ct, ok := st.v[ctKey]
	return ok && csHTMLType(ct)
}

func csHTMLType(v val) bool {
	s := v.mod
	if v.c != nil {
		s = v.c.text()
	}
	return strings.Contains(strings.ToLower(s), "html")
}

// ------------------------------------------------------ assignment hooks

func csStore(e *engine, fr *frame, st *state, b, k, v val, x *expr) {
	if b.mod != "aspnet.Response.Headers" || k.c == nil {
		return
	}
	csHeader(e, &callCtx{fr: fr, st: st, x: x}, k.c.text(), v)
}

func csHeader(e *engine, c *callCtx, name string, v val) {
	switch strings.ToLower(name) {
	case "location":
		e.report(c, Redirect, c.st.all(v))
	case "content-type":
		c.st.v[ctKey] = v
	}
}

func csSetField(e *engine, fr *frame, st *state, b val, name string, v val, x *expr) {
	c := &callCtx{fr: fr, st: st, x: x}
	switch name {
	case "CommandText":
		if b.typ == "" || strings.HasSuffix(b.typ, "Command") {
			e.report(c, SQL, st.all(v))
		}
	case "FileName", "Arguments":
		if b.typ == "ProcessStartInfo" {
			e.report(c, Command, st.all(v))
		}
	case "Filter":
		if b.typ == "DirectorySearcher" {
			e.report(c, LDAP, st.all(v))
		}
	case "ContentType", "Content":
		if csRespVal(b) && name == "ContentType" {
			st.v[ctKey] = v
		}
		if b.mod == "aspnet.Response.Headers" && name == "ContentType" {
			st.v[ctKey] = v
		}
		if b.typ == "ContentResult" {
			o := st.h[b.o]
			var body, ct val
			if o != nil {
				body, ct = o.keys["Content"], o.keys["ContentType"]
			}
			if name == "Content" {
				body = v
			} else {
				ct = v
			}
			if csHTMLType(ct) {
				e.report(c, XSS, st.all(body))
			}
		}
	case "Location":
		if b.mod == "aspnet.Response.Headers" {
			e.report(c, Redirect, st.all(v))
		}
	case "Mode":
		if strings.HasSuffix(v.mod, "CipherMode.ECB") {
			e.flag(c, WeakCipher, "ECB mode")
		}
	}
}

func csBinop(e *engine, fr *frame, st *state, x *expr, a, b val) (val, bool) {
	switch x.S {
	case "??":
		if a.c != nil {
			if a.c.k == 'n' {
				return b, true
			}
			return a, true
		}
		return e.joinVal(st, a, b), true
	case "..":
		return val{t: unionT(a.t, b.t)}, true
	}
	return val{}, false
}

// ----------------------------------------------------------------- calls

func csLib(e *engine, c *callCtx) val {
	v := csCall(e, c)
	csOutArgs(e, c)
	return v
}

func csCall(e *engine, c *callCtx) val {
	st := c.st
	if c.ctor { // "new T(...)" of a library class written as an eNew
		return csNewLib(e, c)
	}
	switch c.typ {
	case "\x00new":
		return csNew(e, c)
	case "\x00bind":
		t := ""
		if a := c.arg(1).c; a != nil {
			t = a.text()
		}
		if numericType(t) || csEnum(e, t) {
			return val{typ: t}
		}
		return val{t: e.origin(c.fr, c.x.Line, "the request parameter \""+c.arg(0).c.text()+"\""), typ: t}
	case "\x00local":
		v := c.arg(0)
		v.t = cleaned(v.t, Redirect)
		return v
	case "\x00with":
		v := c.arg(0)
		ts := e.argTaint(c)
		if o := st.h[v.o]; o != nil {
			n := *o
			v.o = e.alloc(st, n.copy())
			for i, k := range c.x.Kw {
				if strings.HasPrefix(k, "\x00i:") && i < len(c.args) {
					e.store(st, v, kStr(k[3:]), c.args[i])
				}
			}
			return v
		}
		v.t = ts
		return v
	}
	if x := c.x.X; x != nil && x.K == eName && (x.S == "this" || x.S == "super") {
		if v, ok := csClosure(e, c); ok {
			return v
		}
		if v, ok := csStaticImport(e, c); ok {
			return v
		}
		if csWebKind(e, c.fr.cls) != csNone {
			if v, ok := csHelper(e, c); ok {
				return v
			}
		}
		return e.unknown(c)
	}
	return csCore(e, c)
}

func csCore(e *engine, c *callCtx) val {
	if c.has && c.recv.fn != nil && (c.name == "invoke" || c.name == "" || c.name == "invokeAsync") {
		return e.handler(c, c.recv.fn, c.args)
	}
	if c.name == "" {
		return e.unknown(c)
	}
	if c.has {
		if v, ok := csExtension(e, c); ok {
			return v
		}
	}
	if v, ok := csSource(e, c); ok {
		return v
	}
	if v, ok := csClean(e, c); ok {
		return v
	}
	if v, ok := csSinks(e, c); ok {
		return v
	}
	if v, ok := csValue(e, c); ok {
		return v
	}
	return e.unknown(c)
}

// csClosure calls a local function or a delegate held in a variable.
func csClosure(e *engine, c *callCtx) (val, bool) {
	for _, n := range []string{c.x.T, c.name} {
		if n == "" {
			continue
		}
		v, ok := c.st.v[n]
		if !ok {
			v, ok = c.fr.env[n]
		}
		if ok && v.fn != nil {
			return e.handler(c, v.fn, c.args), true
		}
	}
	return val{}, false
}

// Library classes whose static methods are often imported by "using static".
var csStaticClasses = map[string]bool{"File": true, "Directory": true, "Path": true, "Process": true, "HttpUtility": true, "WebUtility": true,
	"Convert": true, "JsonConvert": true, "Results": true, "TypedResults": true, "CSharpScript": true, "Regex": true, "MD5": true, "SHA1": true}

func csStaticImport(e *engine, c *callCtx) (val, bool) {
	var keys []string
	for k := range c.fr.file.Imports {
		if strings.HasPrefix(k, "\x00static\x00") {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		cls := simple(c.fr.file.Imports[k])
		if pc := e.classNamed(cls, c.fr.file); pc != nil {
			if m := e.method(pc, c.name, len(c.args)); m != nil && len(m.Body) > 0 {
				return e.invoke(c, m, val{typ: cls}), true
			}
			continue
		}
		if csStaticClasses[cls] {
			d := *c
			d.typ, d.recv, d.has = cls, val{}, false
			return csCore(e, &d), true
		}
	}
	return val{}, false
}

// csHelper models the helpers a controller or page inherits.
func csHelper(e *engine, c *callCtx) (val, bool) {
	st := c.st
	switch c.name {
	case "redirect", "redirectPermanent", "redirectPreserveMethod", "redirectPermanentPreserveMethod":
		e.report(c, Redirect, st.all(c.arg(0)))
		return val{typ: "RedirectResult"}, true
	case "content":
		if len(c.args) >= 2 && csHTMLType(c.arg(1)) {
			e.report(c, XSS, st.all(c.arg(0)))
		}
		return val{typ: "ContentResult"}, true
	case "physicalFile":
		e.report(c, Path, st.all(c.arg(0)))
		return val{typ: "FileResult"}, true
	case "file":
		if csPathLike(c.arg(0)) {
			e.report(c, Path, st.all(c.arg(0)))
		}
		return val{typ: "FileResult"}, true
	case "localRedirect", "localRedirectPermanent", "localRedirectPreserveMethod", "localRedirectPermanentPreserveMethod", "redirectToAction",
		"redirectToActionPermanent", "redirectToPage", "redirectToPagePermanent", "redirectToRoute", "redirectToRoutePermanent", "view", "partialView",
		"json", "ok", "badRequest", "notFound", "created", "createdAtAction", "createdAtRoute", "accepted", "acceptedAtAction", "noContent",
		"unauthorized", "forbid", "challenge", "statusCode", "problem", "validationProblem", "page", "conflict", "unprocessableEntity", "signIn",
		"signOut", "viewComponent", "tryValidateModel", "tryUpdateModelAsync":
		return val{typ: "ActionResult"}, true
	}
	return val{}, false
}

// csPathLike: a value that names a file, not one that holds its bytes.
func csPathLike(v val) bool {
	switch v.typ {
	case "String", "Path", "ResolvedPath", "Html":
		return true
	}
	return false
}

// csExtension follows a call of an extension method of the project.
func csExtension(e *engine, c *callCtx) (val, bool) {
	for _, f := range e.gfuncs["csharp\x00"+c.name] {
		n := len(c.args) + 1
		if len(f.Params) != n && !optionalFrom(f.Params, n) {
			continue
		}
		d := *c
		d.args = append([]val{c.recv}, c.args...)
		d.has = false
		this := val{}
		if f.Cls != nil {
			this.typ = f.Cls.Name
		}
		return e.invoke(&d, f, this), true
	}
	return val{}, false
}

// csOutArgs writes what a library call gives back through its "out"
// arguments.
func csOutArgs(e *engine, c *callCtx) {
	var outs []*expr
	for _, a := range c.x.L {
		if a.K == eUnary && a.S == "out" && a.X != nil && a.X.K == eName && a.X.S != "_" {
			outs = append(outs, a)
		}
	}
	if len(outs) == 0 {
		return
	}
	st := c.st
	var v val
	switch {
	case strings.HasPrefix(c.name, "tryParse") || c.typ == "Enum":
		v = val{typ: "int"}
	case strings.HasPrefix(c.name, "try") && c.has && c.name != "tryCreate":
		if o := st.h[c.recv.o]; o != nil && o.k == oMap && len(c.args) > 0 {
			v = e.element(st, c.recv, c.arg(0).c)
		} else {
			v = val{t: st.all(c.recv)}
		}
	default:
		var ts []taint
		for i, a := range c.args {
			if i < len(c.x.L) && c.x.L[i].K == eUnary && c.x.L[i].S == "out" {
				continue
			}
			ts = unionT(ts, st.all(a))
		}
		if c.has {
			ts = unionT(ts, st.all(c.recv))
		}
		v = val{t: ts}
	}
	for _, o := range outs {
		w := v
		if o.T != "" && o.T != "var" {
			w.typ = o.T
			if numericType(o.T) {
				w.t = nil
			}
		}
		if o.T != "" {
			st.v[o.X.S] = w
		} else {
			e.assign(c.fr, st, o.X, w)
		}
	}
}

// ---------------------------------------------------------------- sources

var csRequestReads = map[string]bool{"readFormAsync": true, "readFromJsonAsync": true, "getDisplayUrl": true, "getEncodedUrl": true,
	"getEncodedPathAndQuery": true, "getTypedHeaders": true, "getQueryNameValuePairs": true, "getMultipartBoundary": true, "binaryRead": true,
	"mapPath": false, "getBufferedInputStream": true, "getBufferlessInputStream": true, "validateInput": false}

func csSource(e *engine, c *callCtx) (val, bool) {
	if csIsReq(c) && csRequestReads[c.name] {
		return val{t: e.origin(c.fr, c.x.Line, "Request."+strings.ToUpper(c.name[:1])+c.name[1:]+"()"), typ: "RequestData"}, true
	}
	return val{}, false
}

// ------------------------------------------------------------- sanitizers

var csParseTypes = map[string]bool{"int": true, "Int32": true, "long": true, "Int64": true, "short": true, "Int16": true, "uint": true, "UInt32": true,
	"ulong": true, "UInt64": true, "ushort": true, "UInt16": true, "byte": true, "Byte": true, "sbyte": true, "double": true, "Double": true,
	"float": true, "Single": true, "decimal": true, "Decimal": true, "bool": true, "Boolean": true, "Guid": true, "DateTime": true,
	"DateTimeOffset": true, "DateOnly": true, "TimeOnly": true, "TimeSpan": true, "BigInteger": true, "Half": true, "IPAddress": true}

func csClean(e *engine, c *callCtx) (val, bool) {
	in := e.argTaint(c)
	name := c.name
	recv := dotted(c.x.X)
	if recv == "" {
		recv = c.typ
	}
	clean := func(s Sink) (val, bool) { return val{t: cleaned(in, s), typ: "String"}, true }
	switch {
	case csParseTypes[c.typ] && !c.has && (name == "parse" || name == "tryParse" || name == "parseExact" || name == "tryParseExact"):
		if strings.HasPrefix(name, "try") {
			return val{typ: "boolean"}, true
		}
		return val{typ: csType(c.typ)}, true
	case c.typ == "Convert" && !c.has && strings.HasPrefix(name, "to") && name != "toBase64String" && name != "toString" && name != "toBase64CharArray" && name != "toHexString":
		return val{typ: "int"}, true
	case c.typ == "Enum" && !c.has:
		if name == "isDefined" || strings.HasPrefix(name, "try") {
			return val{typ: "boolean"}, true
		}
		return val{typ: "int"}, true
	case name == "htmlEncode" || name == "htmlAttributeEncode" || name == "javaScriptStringEncode" || name == "htmlFormUrlEncode" || name == "xmlEncode" || name == "xmlAttributeEncode":
		return clean(XSS)
	case name == "urlEncode" || name == "urlPathEncode" || name == "escapeDataString" || name == "urlEncodeUnicode":
		return clean(XSS | Path | SSRF | Redirect)
	case name == "encode" && (strings.HasPrefix(recv, "HtmlEncoder") || strings.HasPrefix(recv, "JavaScriptEncoder") || c.typ == "HtmlEncoder" || c.typ == "JavaScriptEncoder"):
		return clean(XSS)
	case name == "encode" && (strings.HasPrefix(recv, "UrlEncoder") || c.typ == "UrlEncoder"):
		return clean(XSS | Path | SSRF | Redirect)
	case c.typ == "SecurityElement" && name == "escape":
		return clean(XSS)
	case name == "ldapFilterEncode" || name == "ldapDistinguishedNameEncode" || name == "ldapEncode":
		return clean(LDAP)
	case c.typ == "Path" && !c.has && (name == "getFileName" || name == "getFileNameWithoutExtension" || name == "getExtension"):
		return clean(Path)
	case c.typ == "Regex" && name == "fullmatch":
		return val{typ: "boolean"}, true
	case name == "computeHash" || name == "hashData" && c.typ != "MD5" && c.typ != "SHA1" || name == "newGuid" || name == "getBytes" && c.typ == "RandomNumberGenerator":
		return val{typ: "byte[]"}, true
	}
	return val{}, false
}

// ------------------------------------------------------------------ sinks

var csFileOps = map[string][]int{"readAllText": {0}, "readAllBytes": {0}, "readAllLines": {0}, "readLines": {0}, "readAllTextAsync": {0},
	"readAllBytesAsync": {0}, "readAllLinesAsync": {0}, "readLinesAsync": {0}, "openRead": {0}, "openWrite": {0}, "openText": {0}, "open": {0},
	"create": {0}, "createText": {0}, "appendText": {0}, "delete": {0}, "writeAllText": {0}, "writeAllBytes": {0}, "writeAllLines": {0},
	"appendAllText": {0}, "appendAllLines": {0}, "writeAllTextAsync": {0}, "writeAllBytesAsync": {0}, "writeAllLinesAsync": {0},
	"appendAllTextAsync": {0}, "appendAllLinesAsync": {0}, "openHandle": {0}, "encrypt": {0}, "decrypt": {0}, "copy": {0, 1}, "move": {0, 1},
	"replace": {0, 1}, "setAttributes": {0}, "createSymbolicLink": {0, 1}}

var csDirOps = map[string][]int{"createDirectory": {0}, "delete": {0}, "getFiles": {0}, "getDirectories": {0}, "enumerateFiles": {0},
	"enumerateDirectories": {0}, "getFileSystemEntries": {0}, "enumerateFileSystemEntries": {0}, "setCurrentDirectory": {0}, "move": {0, 1},
	"createSymbolicLink": {0, 1}}

var csInfoOps = map[string]bool{"openRead": true, "openWrite": true, "openText": true, "open": true, "create": true, "createText": true,
	"appendText": true, "delete": true, "copyTo": true, "moveTo": true, "replace": true, "encrypt": true, "decrypt": true, "getFiles": true,
	"getDirectories": true, "enumerateFiles": true, "enumerateDirectories": true, "getFileSystemInfos": true, "createSubdirectory": true}

var csDapper = map[string]bool{"query": true, "queryAsync": true, "queryFirst": true, "queryFirstAsync": true, "queryFirstOrDefault": true,
	"queryFirstOrDefaultAsync": true, "querySingle": true, "querySingleAsync": true, "querySingleOrDefault": true, "querySingleOrDefaultAsync": true,
	"queryMultiple": true, "queryMultipleAsync": true, "execute": true, "executeAsync": true, "executeScalar": true, "executeScalarAsync": true,
	"executeReader": true, "executeReaderAsync": true, "queryUnbufferedAsync": true}

var csHTTPSend = map[string]bool{"getAsync": true, "getStringAsync": true, "getByteArrayAsync": true, "getStreamAsync": true, "postAsync": true,
	"putAsync": true, "patchAsync": true, "deleteAsync": true, "sendAsync": true, "send": true, "getFromJsonAsync": true, "postAsJsonAsync": true,
	"putAsJsonAsync": true, "patchAsJsonAsync": true, "deleteFromJsonAsync": true}

var csWebClientOps = map[string]bool{"downloadString": true, "downloadData": true, "downloadFile": true, "openRead": true, "openWrite": true,
	"uploadString": true, "uploadData": true, "uploadFile": true, "uploadValues": true, "downloadStringTaskAsync": true, "downloadDataTaskAsync": true,
	"downloadFileTaskAsync": true, "openReadTaskAsync": true, "uploadStringTaskAsync": true, "downloadStringAsync": true, "downloadDataAsync": true,
	"downloadFileAsync": true, "openReadAsync": true, "uploadStringAsync": true, "uploadDataAsync": true}

var csFormatters = map[string]bool{"BinaryFormatter": true, "SoapFormatter": true, "NetDataContractSerializer": true, "LosFormatter": true,
	"ObjectStateFormatter": true, "IFormatter": true}

var csMapNames = map[string]bool{"mapGet": true, "mapPost": true, "mapPut": true, "mapDelete": true, "mapPatch": true, "mapMethods": true, "map": true,
	"mapFallback": true}

func csSinks(e *engine, c *callCtx) (val, bool) {
	st := c.st
	rep := func(s Sink, i int) {
		if i < len(c.args) {
			e.report(c, s, st.all(c.args[i]))
		}
	}
	name, typ := c.name, c.typ
	switch {
	case csMapNames[name] && len(c.args) >= 2 && c.args[0].c != nil && c.args[0].c.k == 's' && csRoute(e, c):
		return val{typ: "RouteHandlerBuilder"}, true

	// Commands.
	case typ == "Process" && !c.has && name == "start":
		if c.arg(0).typ != "ProcessStartInfo" {
			rep(Command, 0)
			rep(Command, 1)
		}
		return val{typ: "Process"}, true

	// Files.
	case typ == "File" && !c.has && csFileOps[name] != nil:
		for _, i := range csFileOps[name] {
			rep(Path, i)
		}
		return val{typ: csFileResult(name)}, true
	case typ == "Directory" && !c.has && csDirOps[name] != nil:
		for _, i := range csDirOps[name] {
			rep(Path, i)
		}
		return val{typ: "String[]"}, true
	case (typ == "FileInfo" || typ == "DirectoryInfo") && c.has && csInfoOps[name]:
		e.report(c, Path, st.all(c.recv))
		return val{typ: typ}, true
	case typ == "Path" && !c.has:
		switch name {
		case "combine", "join":
			var ts []taint
			for i, a := range c.args {
				if i == 0 {
					ts = st.all(a)
				} else {
					ts = unionT(ts, joined(st.all(a)))
				}
			}
			return val{t: ts, typ: "Path"}, true
		case "getFullPath":
			return val{t: e.argTaint(c), typ: "ResolvedPath"}, true
		case "getDirectoryName", "getPathRoot", "trimEndingDirectorySeparator":
			return val{t: st.all(c.arg(0)), typ: "Path"}, true
		case "getTempPath", "getRandomFileName", "getTempFileName":
			return val{typ: "Path"}, true
		}

	// Databases.
	case name == "fromSqlRaw" || name == "executeSqlRaw" || name == "executeSqlRawAsync" || name == "sqlQueryRaw":
		rep(SQL, 0)
		return val{typ: "DbSet"}, true
	case name == "fromSql" || name == "executeSqlCommand" || name == "executeSqlCommandAsync" || name == "sqlQuery":
		// An interpolated string passed straight in becomes parameters.
		if a := argExpr(c, 0); a == nil || a.K != eFormat {
			rep(SQL, 0)
		}
		return val{typ: "DbSet"}, true
	case name == "fromSqlInterpolated" || name == "executeSqlInterpolated" || name == "executeSqlInterpolatedAsync" || name == "executeSql" || name == "executeSqlAsync":
		return val{typ: "DbSet"}, true
	case csDapper[name] && c.has && csConnection(c):
		rep(SQL, 0)
		return val{typ: "Object"}, true
	case strings.HasSuffix(typ, "Command") && strings.HasPrefix(name, "execute"):
		return val{typ: "DbDataReader"}, true // what a database returns is not the request

	// Outgoing requests.
	case (typ == "HttpClient" || typ == "HttpMessageInvoker") && csHTTPSend[name]:
		rep(SSRF, 0)
		return val{typ: "HttpResponseMessage"}, true
	case typ == "WebClient" && csWebClientOps[name]:
		rep(SSRF, 0)
		if strings.HasPrefix(name, "downloadFile") {
			rep(Path, 1)
		}
		return val{typ: "String"}, true
	case (typ == "WebRequest" || typ == "HttpWebRequest" || typ == "FileWebRequest") && !c.has && (name == "create" || name == "createHttp" || name == "createDefault"):
		rep(SSRF, 0)
		return val{typ: "HttpWebRequest"}, true

	// Responses.
	case csIsResp(c) && (name == "redirect" || name == "redirectPermanent" || name == "redirectToRoute"):
		if name != "redirectToRoute" {
			rep(Redirect, 0)
		}
		return val{}, true
	case csIsResp(c) && (name == "write" || name == "output"):
		// System.Web sends text/html unless the page says otherwise.
		if htmlResponse(st) {
			rep(XSS, 0)
		}
		return val{}, true
	case csIsResp(c) && name == "writeAsync":
		if csSaidHTML(st) {
			rep(XSS, 0)
		}
		return val{}, true
	case csIsResp(c) && (name == "addHeader" || name == "appendHeader") || c.recv.mod == "aspnet.Response.Headers" && (name == "add" || name == "append" || name == "tryAdd"):
		if k := c.arg(0).c; k != nil {
			csHeader(e, c, k.text(), c.arg(1))
		}
		return val{}, true
	case (typ == "Results" || typ == "TypedResults") && !c.has:
		switch name {
		case "redirect":
			rep(Redirect, 0)
		case "content", "text":
			if len(c.args) >= 2 && csHTMLType(c.arg(1)) {
				rep(XSS, 0)
			}
		case "physicalFile":
			rep(Path, 0)
		case "file":
			if csPathLike(c.arg(0)) {
				rep(Path, 0)
			}
		}
		return val{typ: "IResult"}, true
	case (typ == "Html" || typ == "IHtmlHelper" || typ == "HtmlHelper") && name == "raw":
		rep(XSS, 0)
		return val{typ: "Html"}, true
	case typ == "MvcHtmlString" && name == "create":
		rep(XSS, 0)
		return val{typ: "Html"}, true

	// Queries over documents.
	case name == "selectNodes" || name == "selectSingleNode" || name == "xPathSelectElement" || name == "xPathSelectElements" || name == "xPathEvaluate":
		rep(XPath, 0)
		return val{typ: "XmlNode"}, true
	case (typ == "XPathNavigator" || typ == "XPathExpression") && (name == "select" || name == "evaluate" || name == "compile" || name == "matches" || name == "selectSingleNode"):
		rep(XPath, 0)
		return val{typ: "Object"}, true

	// Deserialization.
	case csFormatters[typ] && strings.HasPrefix(name, "deserialize") || csFormatters[typ] && strings.HasPrefix(name, "unsafeDeserialize"):
		rep(Deserialize, 0)
		return val{t: st.all(c.arg(0)), typ: "Object"}, true
	case typ == "JavaScriptSerializer" && c.has && (name == "deserialize" || name == "deserializeObject"):
		if o := st.h[c.recv.o]; o != nil {
			if _, ok := o.keys["\x00resolver"]; ok {
				rep(Deserialize, 0)
			}
		}
		return val{t: st.all(c.arg(0)), typ: "Object"}, true
	case typ == "JsonConvert" && !c.has && (name == "deserializeObject" || name == "populateObject"):
		for i := 1; i < len(c.args); i++ {
			if csTypeNames(st, c.args[i]) {
				rep(Deserialize, 0)
				break
			}
		}
		return val{t: st.all(c.arg(0))}, true
	case typ == "JsonSerializer" && c.has && name == "deserialize":
		if csTypeNames(st, c.recv) {
			rep(Deserialize, 0)
		}
		return val{t: st.all(c.arg(0))}, true

	// External entities.
	case (typ == "XmlDocument" || typ == "XmlDataDocument" || typ == "ConfigXmlDocument") && (name == "load" || name == "loadXml"):
		if o := st.h[c.recv.o]; o != nil && o.keys["XmlResolver"].typ == "XmlUrlResolver" {
			rep(XXE, 0)
		}
		return val{}, true
	case typ == "XmlReader" && !c.has && name == "create":
		if len(c.args) > 1 && csDtdParse(st, c.arg(1)) {
			rep(XXE, 0)
		}
		return val{t: st.all(c.arg(0)), typ: "XmlReader"}, true

	// Code.
	case typ == "CSharpScript" && !c.has && (name == "evaluateAsync" || name == "runAsync" || name == "create" || name == "evaluate" || name == "run"):
		rep(Code, 0)
		return val{}, true
	case name == "compileAssemblyFromSource":
		for i := 1; i < len(c.args); i++ {
			rep(Code, i)
		}
		return val{}, true

	// Weak algorithms.
	case (typ == "MD5" || typ == "SHA1") && !c.has && (name == "create" || name == "hashData" || name == "hashDataAsync"):
		e.flag(c, WeakHash, typ)
		return val{typ: typ}, true
	case (typ == "DES" || typ == "TripleDES" || typ == "RC2") && !c.has && name == "create":
		e.flag(c, WeakCipher, typ)
		return val{typ: typ}, true
	case (typ == "HashAlgorithm" || typ == "CryptoConfig") && (name == "create" || name == "createFromName"):
		if k := c.arg(0).c; k != nil && weakHash(strings.TrimSuffix(k.text(), "CryptoServiceProvider")) {
			e.flag(c, WeakHash, k.text())
		}
		return val{typ: "HashAlgorithm"}, true
	case typ == "SymmetricAlgorithm" && name == "create":
		if k := c.arg(0).c; k != nil && weakCipher(k.text()) {
			e.flag(c, WeakCipher, k.text())
		}
		return val{typ: "SymmetricAlgorithm"}, true
	}
	return val{}, false
}

func csFileResult(name string) string {
	switch {
	case strings.HasPrefix(name, "readAllBytes"):
		return "byte[]"
	case strings.HasPrefix(name, "readAllLines"), strings.HasPrefix(name, "readLines"):
		return "String[]"
	case strings.HasPrefix(name, "readAllText"):
		return "String"
	case strings.HasPrefix(name, "open"), name == "create":
		return "FileStream"
	}
	return ""
}

// csConnection: the receiver of a Dapper call is a database connection.
func csConnection(c *callCtx) bool {
	if strings.HasSuffix(c.typ, "Connection") || strings.HasSuffix(c.typ, "Transaction") {
		return true
	}
	n := strings.ToLower(dotted(c.x.X))
	return c.typ == "" && (strings.Contains(n, "conn") || strings.HasSuffix(n, "db"))
}

// csTypeNames: JSON settings that let the document choose the type to
// create.
func csTypeNames(st *state, v val) bool {
	o := st.h[v.o]
	if o == nil {
		return false
	}
	h, ok := o.keys["TypeNameHandling"]
	return ok && strings.HasPrefix(h.mod, "TypeNameHandling.") && h.mod != "TypeNameHandling.None"
}

// csDtdParse: reader settings that process document type definitions.
func csDtdParse(st *state, v val) bool {
	o := st.h[v.o]
	if o == nil {
		return false
	}
	if d := o.keys["DtdProcessing"]; d.mod == "DtdProcessing.Parse" {
		return true
	}
	p, ok := o.keys["ProhibitDtd"]
	return ok && p.c != nil && p.c.k == 'b' && p.c.i == 0
}

// csRoute runs the handler of a minimal API route with request data; false
// when the last argument is no handler.
func csRoute(e *engine, c *callCtx) bool {
	i := len(c.args) - 1
	cl := c.args[i].fn
	if cl == nil {
		cl = csMethodGroup(e, c, i)
	}
	if cl == nil || cl.f == nil {
		return false
	}
	args := make([]val, len(cl.f.Params))
	for k, p := range cl.f.Params {
		if v, ok := csFrameworkParam(p); ok {
			args[k] = v
			continue
		}
		args[k] = csBound(e, c.fr, cl.f.Line, p)
	}
	e.handler(c, cl, args)
	return true
}

// csMethodGroup finds the method a route names instead of a lambda.
func csMethodGroup(e *engine, c *callCtx, i int) *closure {
	x := argExpr(c, i)
	if x == nil {
		return nil
	}
	var cls *class
	var name string
	switch x.K {
	case eName:
		cls, name = c.fr.cls, csLower(x.S)
	case eField:
		cls, name = e.classNamed(simple(dotted(x.X)), c.fr.file), csLower(x.S)
	default:
		return nil
	}
	for ; cls != nil; cls = cls.Outer {
		for _, f := range cls.Fns {
			if f.Name == name && len(f.Body) > 0 {
				return &closure{f: f, cls: f.Cls, this: val{typ: f.Cls.Name}}
			}
		}
	}
	return nil
}

// --------------------------------------------------------- constructors

var csSQLCommands = map[string]bool{"SqlCommand": true, "OleDbCommand": true, "OdbcCommand": true, "NpgsqlCommand": true, "MySqlCommand": true,
	"SqliteCommand": true, "SQLiteCommand": true, "OracleCommand": true, "SqlCeCommand": true, "DB2Command": true, "FbCommand": true}

var csSQLAdapters = map[string]bool{"SqlDataAdapter": true, "OleDbDataAdapter": true, "OdbcDataAdapter": true, "NpgsqlDataAdapter": true,
	"MySqlDataAdapter": true, "SQLiteDataAdapter": true, "OracleDataAdapter": true}

var csWeakNew = map[string]Sink{"MD5CryptoServiceProvider": WeakHash, "SHA1CryptoServiceProvider": WeakHash, "SHA1Managed": WeakHash,
	"MD5Cng": WeakHash, "SHA1Cng": WeakHash, "DESCryptoServiceProvider": WeakCipher, "TripleDESCryptoServiceProvider": WeakCipher,
	"RC2CryptoServiceProvider": WeakCipher}

// Library objects whose settings the model reads later.
var csSettable = map[string]bool{"ProcessStartInfo": true, "DirectorySearcher": true, "XmlDocument": true, "XmlDataDocument": true,
	"XmlReaderSettings": true, "JsonSerializerSettings": true, "JsonSerializer": true, "JavaScriptSerializer": true, "ContentResult": true,
	"HttpRequestMessage": true, "HttpClient": true, "WebClient": true, "BinaryFormatter": true, "SoapFormatter": true,
	"NetDataContractSerializer": true, "LosFormatter": true, "ObjectStateFormatter": true, "Aes": true, "AesManaged": true,
	"AesCryptoServiceProvider": true, "RijndaelManaged": true}

var csLists = map[string]bool{"List": true, "HashSet": true, "SortedSet": true, "LinkedList": true, "Queue": true, "Stack": true, "Collection": true,
	"ObservableCollection": true, "ConcurrentBag": true, "ConcurrentQueue": true, "ConcurrentStack": true, "Set": true, "ArrayList": true,
	"BlockingCollection": true}

var csMaps = map[string]bool{"Dictionary": true, "SortedDictionary": true, "ConcurrentDictionary": true, "Hashtable": true, "Map": true,
	"SortedList": true, "NameValueCollection": true, "ExpandoObject": true, "RouteValueDictionary": true}

// csNew builds an object: a project class through its constructor, a
// library class through the model, then runs the initializers.
func csNew(e *engine, c *callCtx) val {
	st := c.st
	kws := c.x.Kw
	var args []val
	var inits []int
	for i := range c.args {
		if i < len(kws) && kws[i] != "" {
			inits = append(inits, i)
		} else {
			args = append(args, c.args[i])
		}
	}
	d := *c
	d.args, d.typ, d.name, d.has, d.recv = args, c.name, c.name, false, val{}
	var v val
	switch {
	case c.name == "":
		v = e.newObj(st, oInst, "")
		if len(args) > 0 {
			st.h[v.o].rest.t = e.argTaint(&d)
		}
	default:
		if cls := e.classNamed(c.name, c.fr.file); cls != nil {
			v = e.instance(&d, cls)
		} else {
			v = csNewLib(e, &d)
		}
	}
	for _, i := range inits {
		k, w := kws[i], c.args[i]
		switch {
		case strings.HasPrefix(k, "\x00i:"):
			name := k[3:]
			if c.name != "" {
				csSetField(e, c.fr, st, v, name, w, c.x)
			}
			if st.h[v.o] == nil {
				v.o = e.alloc(st, &obj{k: oInst, keys: map[string]val{}, rest: val{t: v.t}})
			}
			o := st.edit(v.o)
			if o.k == oInst {
				if o.keys == nil {
					o.keys = map[string]val{}
				}
				o.keys[name] = w
			} else {
				o.rest.t = unionT(o.rest.t, st.all(w))
			}
		case k == "\x00a" || k == "\x00k":
			o := st.h[v.o]
			if o == nil {
				v.t = unionT(v.t, st.all(w))
				continue
			}
			pair := st.h[w.o]
			if o.k == oMap && pair != nil && pair.k == oList && pair.ordered && len(pair.list) == 2 {
				e.store(st, v, pair.list[0].c, pair.list[1])
				continue
			}
			n := st.edit(v.o)
			if n.k == oList && n.ordered && len(n.list) < 256 {
				n.list = append(n.list, w)
			} else {
				n.ordered = false
				n.rest.t = unionT(n.rest.t, st.all(w))
			}
		}
	}
	return v
}

func csNewLib(e *engine, c *callCtx) val {
	st := c.st
	t := c.typ
	rep := func(s Sink, i int) {
		if i < len(c.args) {
			e.report(c, s, st.all(c.args[i]))
		}
	}
	settable := func() val {
		return val{o: e.alloc(st, &obj{k: oInst, keys: map[string]val{}}), typ: t}
	}
	switch {
	case csLists[t]:
		v := e.newObj(st, oList, csType(t))
		if len(c.args) == 1 && c.args[0].typ != "int" {
			if src := st.h[c.args[0].o]; src != nil && src.k == oList {
				st.h[v.o] = src.copy()
			} else if ts := st.all(c.args[0]); len(ts) > 0 {
				n := st.h[v.o]
				n.rest.t, n.ordered = ts, false
			}
		}
		return v
	case csMaps[t]:
		v := e.newObj(st, oMap, "Map")
		if len(c.args) == 1 {
			if src := st.h[c.args[0].o]; src != nil && src.k == oMap {
				st.h[v.o] = src.copy()
			}
		}
		return v
	case t == "StringBuilder" || t == "StringWriter" || t == "String":
		d := *c
		if t != "String" {
			d.typ = "StringBuilder"
			if len(c.args) > 1 || len(c.args) == 1 && numericType(c.args[0].typ) {
				d.args = nil
			}
		}
		return e.javaNew(&d)
	case t == "Uri":
		v := val{t: e.argTaint(c), typ: "Uri"}
		if len(c.args) == 1 {
			v.c = c.args[0].c
			if c.args[0].typ == "FixedURL" {
				v.typ = "FixedURL"
			}
		} else {
			v.t = joined(v.t)
		}
		return v
	case csSQLCommands[t]:
		rep(SQL, 0)
		return settable()
	case csSQLAdapters[t]:
		if len(c.args) > 0 && !strings.HasSuffix(c.args[0].typ, "Command") {
			rep(SQL, 0)
		}
		return val{typ: t}
	case t == "ProcessStartInfo":
		rep(Command, 0)
		rep(Command, 1)
		return settable()
	case t == "FileStream" || t == "StreamReader" || t == "StreamWriter" || t == "FileSystemWatcher":
		if len(c.args) > 0 && csPathLike(c.args[0]) {
			rep(Path, 0)
		}
		return val{t: e.argTaint(c), typ: t}
	case t == "FileInfo" || t == "DirectoryInfo":
		return val{t: st.all(c.arg(0)), typ: t}
	case t == "PhysicalFileResult":
		rep(Path, 0)
		return val{typ: t}
	case t == "RestClient" || t == "RestRequest":
		if len(c.args) > 0 && c.args[0].typ != "RestClientOptions" && c.args[0].typ != "HttpClient" {
			rep(SSRF, 0)
		}
		return val{typ: t}
	case t == "HttpRequestMessage":
		v := settable()
		if len(c.args) >= 2 {
			v.t = st.all(c.args[1])
		}
		return v
	case t == "RedirectResult":
		rep(Redirect, 0)
		return val{typ: t}
	case t == "HtmlString" || t == "MarkupString":
		rep(XSS, 0)
		return val{typ: "Html", t: e.argTaint(c)}
	case t == "DirectorySearcher":
		i := 0
		if len(c.args) > 1 || len(c.args) == 1 && c.args[0].typ == "DirectoryEntry" {
			i = 1
		}
		rep(LDAP, i)
		return settable()
	case t == "XmlSerializer":
		rep(Deserialize, 0)
		return val{typ: t}
	case t == "JavaScriptSerializer":
		v := settable()
		if len(c.args) > 0 && c.args[0].typ == "SimpleTypeResolver" {
			st.h[v.o].keys["\x00resolver"] = c.args[0]
		}
		return v
	case csSettable[t]:
		return settable()
	case csWeakNew[t] != 0:
		e.flag(c, csWeakNew[t], t)
		return val{typ: t}
	case t == "Random":
		if len(c.args) <= 1 {
			e.flag(c, WeakRandom, "System.Random")
		}
		return val{typ: t}
	case t == "XmlUrlResolver" || t == "SimpleTypeResolver" || t == "DirectoryEntry" || t == "SqlConnection" || t == "SqlParameter":
		return val{typ: t}
	}
	e.callbacks(c)
	return val{t: e.argTaint(c), typ: t}
}

// ---------------------------------------------------- library values

func csValue(e *engine, c *callCtx) (val, bool) {
	st := c.st
	name, typ := c.name, c.typ
	switch {
	case name == "createCommand":
		return val{typ: "DbCommand"}, true
	case name == "createConnection" || name == "openConnection" && !c.has:
		return val{typ: "DbConnection"}, true
	case name == "createClient":
		return val{typ: "HttpClient"}, true
	case (typ == "Aes" || typ == "SHA256" || typ == "SHA512" || typ == "SHA384" || typ == "RandomNumberGenerator" || typ == "HMACSHA256") && name == "create":
		if typ == "Aes" {
			return val{o: e.alloc(st, &obj{k: oInst, keys: map[string]val{}}), typ: "Aes"}, true
		}
		return val{typ: typ}, true
	case (typ == "String" || typ == "string") && !c.has && (name == "format" || name == "join" || name == "concat"):
		out := val{t: joined(e.argTaint(c)), typ: "String"}
		if len(c.args) > 0 && (htmlText(c.args[0].c) || c.args[0].typ == "Html") {
			out.typ = "Html"
		}
		return out, true
	case typ == "Convert" && name == "fromBase64String", typ == "Encoding" && name == "getBytes", name == "getBytes" && strings.HasPrefix(dotted(c.x.X), "Encoding."):
		return val{t: e.argTaint(c), typ: "byte[]"}, true
	case name == "getString" && strings.HasPrefix(dotted(c.x.X), "Encoding."):
		return val{t: e.argTaint(c), typ: "String"}, true
	case typ == "Environment" || typ == "ConfigurationManager" || typ == "IConfiguration" || typ == "Configuration":
		return val{typ: "String"}, true
	case typ == "Task" && !c.has && name == "fromResult":
		return c.arg(0), true
	case c.has && (name == "configureAwait" || name == "getAwaiter" || name == "getResult" || name == "asTask"):
		return c.recv, true
	case typ == "Type" && !c.has && name == "getType":
		return val{t: e.argTaint(c), typ: "Type"}, true
	}
	if o := st.h[c.recv.o]; c.has && o != nil {
		switch o.k {
		case oList:
			switch name {
			case "toList", "toArray", "toHashSet", "asEnumerable", "asQueryable", "toImmutableList", "toImmutableArray", "where", "orderBy",
				"orderByDescending", "thenBy", "thenByDescending", "distinct", "take", "skip", "takeWhile", "skipWhile", "cast", "ofType",
				"toListAsync", "toArrayAsync", "asReadOnly", "append", "prepend":
				e.callbacks(c)
				if name == "append" || name == "prepend" {
					return val{t: unionT(st.all(c.recv), st.all(c.arg(0)))}, true
				}
				return c.recv, true
			case "select", "selectMany":
				if a := c.arg(0); a.fn != nil {
					r := e.handler(c, a.fn, []val{e.element(st, c.recv, nil)})
					out := e.newObj(st, oList, "")
					n := st.h[out.o]
					n.ordered, n.rest = false, val{t: st.all(r), typ: r.typ}
					return out, true
				}
			case "first", "firstOrDefault", "single", "singleOrDefault", "firstAsync", "firstOrDefaultAsync", "singleAsync", "singleOrDefaultAsync":
				e.callbacks(c)
				if len(c.args) == 0 {
					return e.element(st, c.recv, kInt(0)), true
				}
				return e.element(st, c.recv, nil), true
			case "last", "lastOrDefault", "elementAt", "elementAtOrDefault", "max", "min", "aggregate", "find", "findLast":
				e.callbacks(c)
				if len(c.args) == 0 && (name == "last" || name == "lastOrDefault") {
					return e.element(st, c.recv, kInt(-1)), true
				}
				return e.element(st, c.recv, nil), true
			case "any", "all", "exists", "trueForAll", "anyAsync", "allAsync", "sequenceEqual":
				e.callbacks(c)
				return val{typ: "boolean"}, true
			case "count", "longCount", "countAsync", "sum", "findIndex":
				return val{typ: "int"}, true
			case "addRange", "unionWith":
				d := *c
				d.name = "addAll"
				if v, ok := e.container(&d); ok {
					return v, true
				}
			case "enqueue", "push":
				d := *c
				d.name = "add"
				if v, ok := e.container(&d); ok {
					return v, true
				}
			case "dequeue", "pop", "peek":
				return e.element(st, c.recv, nil), true
			}
		case oMap:
			switch name {
			case "add", "tryAdd", "addOrUpdate", "getOrAdd":
				if len(c.args) >= 2 {
					e.store(st, c.recv, c.args[0].c, c.args[1])
				}
				return val{typ: "boolean"}, true
			case "tryGetValue", "containsValue", "tryRemove":
				return val{typ: "boolean"}, true
			case "getValueOrDefault":
				return e.element(st, c.recv, c.arg(0).c), true
			}
		case oBuilder:
			switch name {
			case "appendLine", "appendFormat", "appendJoin":
				if len(c.args) == 0 {
					n := st.edit(c.recv.o)
					if n.rest.c != nil && n.rest.c.k == 's' {
						n.rest.c = kStr(n.rest.c.s + "\n")
					}
					return c.recv, true
				}
				d := *c
				d.name = "append"
				if v, ok := e.container(&d); ok {
					return v, true
				}
			case "clear":
				st.edit(c.recv.o).rest = val{typ: "String", c: kStr("")}
				return c.recv, true
			}
		}
	}
	return val{}, false
}
