// Copyright 2026 Codefreex. Licensed under the Apache License, Version 2.0.

package flow

import (
	"strings"
)

// phpNS is the hidden name PHP's own arrays and checks hang off; phpMod is
// what the engine calls it ("\x00php._GET").
const (
	phpNS  = "\x00p"
	phpMod = "\x00php"
)

// Module-like values for objects the model knows.
const (
	phpRequest   = "php:request"   // Laravel, Symfony and PSR-7 requests
	phpBag       = "php:bag"       // Symfony $request->query and friends
	phpWPRequest = "php:wprequest" // WP_REST_Request
	phpUpload    = "php:upload"    // an uploaded file object
	phpHTTP      = "php:http"      // Laravel's Http client
	phpResponse  = "php:response"  // response()
	phpRedirect  = "php:redirect"  // redirect()
	phpRoute     = "php:route"     // Route::middleware(...)
	phpStorage   = "php:storage"   // Storage::disk(...)
	phpSession   = "php:session"
	phpProcess   = "php:process" // Laravel's Process facade
	phpServer    = "php:server"
	phpFiles     = "php:files"
	phpFile      = "php:file"
	phpGlobals   = "php:globals"
	phpQuiet     = "php:quiet" // $_ENV, $_SESSION: not from this request
)

func init() {
	registerLang(&language{name: "php", exts: []string{".php", ".phtml", ".inc"}, parse: parsePHP,
		concat: true, loose: true, global: true, top: true, modules: pathModules,
		lib: phpLib, member: phpMember, index: phpIndex, param: phpParam, entry: phpEntry, reads: phpReads, ret: phpRet,
		wellKnown: map[string]string{phpNS: phpMod}})
}

// ---------------------------------------------------------------- sources

func phpSuper(e *engine, fr *frame, name string, line int) val {
	switch name {
	case "_GET", "_POST", "_REQUEST", "_COOKIE":
		return val{t: e.origin(fr, line, "$"+name), typ: "array"}
	case "_FILES":
		return val{t: e.origin(fr, line, "$_FILES"), mod: phpFiles}
	case "_SERVER":
		return val{mod: phpServer}
	case "GLOBALS":
		return val{mod: phpGlobals}
	}
	return val{mod: phpQuiet}
}

// phpServerKeys are the parts of $_SERVER a client sends.
var phpServerKeys = map[string]bool{"REQUEST_URI": true, "QUERY_STRING": true, "PHP_SELF": true, "PATH_INFO": true, "PATH_TRANSLATED": true, "ORIG_PATH_INFO": true,
	"REDIRECT_URL": true, "REDIRECT_QUERY_STRING": true, "PHP_AUTH_USER": true, "PHP_AUTH_PW": true, "CONTENT_TYPE": true, "REMOTE_USER": true}

func phpServerKey(k string) bool { return phpServerKeys[k] || strings.HasPrefix(k, "HTTP_") }

func phpMember(e *engine, fr *frame, full string, x *expr) (val, bool) {
	if strings.HasPrefix(full, phpMod+".") {
		return phpSuper(e, fr, full[len(phpMod)+1:], x.Line), true
	}
	i := strings.LastIndexByte(full, '.')
	if i < 0 {
		return val{}, false
	}
	base, prop := full[:i], full[i+1:]
	switch base {
	case phpRequest:
		switch prop {
		case "query", "request", "attributes", "cookies", "headers", "files", "server":
			return val{t: e.origin(fr, x.Line, "$request->"+prop), mod: phpBag}, true
		}
		return val{t: e.origin(fr, x.Line, "$request->"+prop), typ: "String"}, true
	case phpBag, phpWPRequest:
		return val{t: e.origin(fr, x.Line, "the request's "+prop), typ: "String"}, true
	}
	return val{}, false
}

func phpIndex(e *engine, fr *frame, b, k val, x *expr) (val, bool) {
	key := ""
	if k.c != nil {
		key = k.c.text()
	}
	switch b.mod {
	case phpServer:
		if phpServerKey(key) {
			return val{t: e.origin(fr, x.Line, "$_SERVER['"+key+"']"), typ: "String"}, true
		}
		return val{typ: "String"}, true
	case phpFiles:
		return val{t: e.origin(fr, x.Line, "$_FILES['"+key+"']"), mod: phpFile}, true
	case phpFile:
		switch key {
		case "tmp_name", "size", "error":
			return val{typ: "String"}, true // chosen by PHP, not the client
		}
		return val{t: b.t, typ: "String"}, true
	case phpGlobals:
		switch key {
		case "_GET", "_POST", "_REQUEST", "_COOKIE", "_FILES", "_SERVER", "_ENV", "_SESSION":
			return phpSuper(e, fr, key, x.Line), true
		case "wpdb":
			return val{typ: "wpdb"}, true
		}
		return val{}, true
	case phpQuiet:
		return val{}, true
	}
	if g := x.X; key != "" && g != nil && g.K == eField && g.X != nil && g.X.K == eName && g.X.S == phpNS {
		switch g.S {
		case "_GET", "_POST", "_REQUEST", "_COOKIE":
			return val{t: e.origin(fr, x.Line, "$"+g.S+"['"+key+"']"), typ: "String"}, true
		}
	}
	return val{}, false
}

func phpReads(f *file, x *expr) bool {
	switch x.K {
	case eField:
		if x.X != nil && x.X.K == eName && x.X.S == phpNS {
			switch x.S {
			case "_GET", "_POST", "_REQUEST", "_COOKIE", "_FILES", "_SERVER":
				return true
			}
		}
	case eCall:
		if x.X == nil {
			switch strings.ToLower(x.S) {
			case "getallheaders", "apache_request_headers", "filter_input", "filter_input_array", "get_query_var", "request":
				return true
			case "file_get_contents", "fopen":
				return len(x.L) > 0 && x.L[0].K == eStr && strings.HasPrefix(strings.ToLower(x.L[0].S), "php://input")
			}
		} else if x.X.K == eName && (x.X.S == "Request" || x.X.S == "Input") && phpInputNames[x.S] {
			return true
		}
	}
	return false
}

// phpRequestType reports a parameter type that is the request.
func phpRequestType(e *engine, f *file, t string) bool {
	for d := 0; t != "" && d < 8; d++ {
		switch t {
		case "Request", "FormRequest", "ServerRequestInterface", "ServerRequest", "HttpRequest", "IncomingRequest":
			return true
		}
		c := e.classNamed(t, f)
		if c == nil {
			return false
		}
		t, f = c.Super, c.File
	}
	return false
}

// phpController reports a class that handles routes: one whose parents
// include a framework's Controller. WordPress REST controllers are read
// through their $request parameter instead.
func phpController(e *engine, c *class) bool {
	for d := 0; c != nil && d < 8; d++ {
		if strings.HasPrefix(c.Super, "WP_") {
			return false
		}
		if strings.HasSuffix(c.Super, "Controller") {
			return true
		}
		c = e.classNamed(c.Super, c.File)
	}
	return false
}

// phpSymfony reports a Symfony controller, whose actions must return a
// Response object.
func phpSymfony(e *engine, c *class) bool {
	for d := 0; c != nil && d < 8; d++ {
		if c.Super == "AbstractController" || strings.Contains(c.File.Imports[c.Super], "Symfony") {
			return true
		}
		c = e.classNamed(c.Super, c.File)
	}
	return false
}

func phpRouteAnn(f *fn) bool { return hasAnn(f.Ann, "Route", "Get", "Post", "Put", "Patch", "Delete") }

// phpAction reports a public method of a controller: a route handler.
func phpAction(e *engine, f *fn) bool {
	if f.Cls == nil || !f.Public || f.Static || f.Ctor || strings.HasPrefix(f.Name, "__") {
		return false
	}
	return phpRouteAnn(f) || phpController(e, f.Cls)
}

func phpWPRest(e *engine, f *fn) bool {
	for c, d := f.Cls, 0; c != nil && d < 8; d++ {
		if strings.HasPrefix(c.Super, "WP_REST_") {
			return true
		}
		c = e.classNamed(c.Super, c.File)
	}
	return false
}

func phpEntry(e *engine, f *fn) bool {
	for _, p := range f.Params {
		if p.T == "WP_REST_Request" || phpRequestType(e, f.File, p.T) || p.T == "" && p.Name == "$request" && phpWPRest(e, f) {
			return true
		}
	}
	return phpAction(e, f) || f.Cls == nil && phpRouteAnn(f)
}

// phpRouteType: a route value of this declared type is text.
func phpRouteType(t string) bool { return t == "" || t == "String" || t == "mixed" }

func phpParam(e *engine, fr *frame, f *fn, i int) (val, bool) {
	p := f.Params[i]
	name := strings.TrimPrefix(p.Name, "$")
	switch {
	case p.T == "WP_REST_Request" || p.T == "" && p.Name == "$request" && phpWPRest(e, f):
		return val{t: e.origin(fr, f.Line, "the REST request $"+name), mod: phpWPRequest, typ: "WP_REST_Request"}, true
	case phpRequestType(e, f.File, p.T):
		return val{t: e.origin(fr, f.Line, "the request $"+name), mod: phpRequest, typ: p.T}, true
	case (phpAction(e, f) || f.Cls == nil && phpRouteAnn(f)) && phpRouteType(p.T) && !p.Rest:
		return val{t: e.origin(fr, f.Line, "the route value \""+name+"\""), typ: "String"}, true
	}
	return val{}, false
}

// phpRet: text a Laravel or CodeIgniter action returns is sent as a page.
func phpRet(e *engine, fr *frame, st *state, v val, s *stmt) {
	if !phpAction(e, fr.f) || phpSymfony(e, fr.f.Cls) {
		return
	}
	if v.o != 0 || v.mod != "" || v.typ != "String" && v.typ != "Html" || !htmlResponse(st) {
		return
	}
	e.report(&callCtx{fr: fr, st: st, x: &expr{Line: s.Line}}, XSS, st.all(v))
}

// phpInputNames are the methods of request objects that return what the
// client sent.
var phpInputNames = map[string]bool{"input": true, "get": true, "query": true, "post": true, "all": true, "only": true, "except": true, "cookie": true,
	"header": true, "route": true, "json": true, "getContent": true, "validated": true, "validate": true, "safe": true, "string": true, "str": true,
	"collect": true, "keys": true, "server": true, "bearerToken": true, "getQueryString": true, "getRequestUri": true, "getUri": true, "getPathInfo": true,
	"path": true, "url": true, "fullUrl": true, "fullUrlWithQuery": true, "segment": true, "segments": true, "getParsedBody": true, "getQueryParams": true,
	"getCookieParams": true, "getUploadedFiles": true, "getServerParams": true, "getAttribute": true, "getBody": true, "getHeader": true,
	"getHeaderLine": true, "getHeaders": true, "getPayload": true, "toArray": true, "offsetGet": true, "getGet": true, "getPost": true, "getVar": true,
	"getJSON": true, "getRawInput": true, "getJsonVar": true, "getPostGet": true, "getGetPost": true, "getCookie": true, "getServer": true}

// ---------------------------------------------------------------- library

func phpLib(e *engine, c *callCtx) val {
	x := c.x
	switch x.S {
	case "\x00new":
		return phpNew(e, c)
	case "\x00thisobj":
		this := c.fr.this
		if c.st.h[this.o] != nil || c.fr.cls == nil {
			return this
		}
		return val{o: e.alloc(c.st, &obj{k: oInst, keys: map[string]val{}, cls: c.fr.cls}), typ: c.fr.cls.Name, t: this.t}
	case "\x00key":
		b := c.arg(0)
		if o := c.st.h[b.o]; o != nil {
			if o.k == oList {
				return val{typ: "int"}
			}
			return val{t: unionT(b.t, o.rest.t)}
		}
		return val{t: b.t}
	case "\x00global":
		n := c.arg(0)
		if n.c != nil && n.c.s == "$wpdb" {
			return val{typ: "wpdb"}
		}
		if n.c != nil {
			if g := e.globals[c.fr.file]; g != nil {
				return g[n.c.s]
			}
		}
		return val{}
	case "\x00dyncall":
		return phpDynCall(e, c)
	}
	if x.S == "" && x.X != nil {
		// $fn(): untrusted text names the function that runs.
		e.report(c, Code, c.st.all(val{t: c.recv.t, o: c.recv.o}))
		return e.unknown(c)
	}
	if v, ok := phpProject(e, c); ok {
		return v
	}
	if strings.HasPrefix(c.recv.mod, "php:") && c.recv.o == 0 && x.X != nil {
		if v, ok := phpObject(e, c); ok {
			return v
		}
	}
	if x.X == nil {
		return phpFunc(e, c)
	}
	if cls := phpStaticClass(c); cls != "" {
		if v, ok := phpStatic(e, c, cls); ok {
			return v
		}
	}
	return phpMethod(e, c)
}

// phpStaticClass is the class of "Class::m()", or "".
func phpStaticClass(c *callCtx) string {
	r := c.x.X
	if r == nil || r.K != eName || strings.HasPrefix(r.S, "$") || r.S == "this" || r.S == phpNS {
		return ""
	}
	return r.S
}

// phpProject follows calls into project classes that the shared lookup does
// not find: static calls, parent constructors and trait methods.
func phpProject(e *engine, c *callCtx) (val, bool) {
	var cls *class
	this := c.recv
	if n := phpStaticClass(c); n != "" {
		cls, this = e.classNamed(n, c.fr.file), val{typ: n}
	} else if c.has && c.recv.typ != "" {
		cls = e.classNamed(c.recv.typ, c.fr.file)
	}
	if cls == nil {
		return val{}, false
	}
	if c.name == "__construct" {
		for k, d := cls, 0; k != nil && d < 8; d++ {
			for _, f := range k.Fns {
				if f.Ctor && len(f.Body) > 0 {
					return e.inline(c, f, this), true
				}
			}
			k = e.classNamed(k.Super, k.File)
		}
		return val{}, true
	}
	if f := phpFindMethod(e, cls, c.name); f != nil {
		return e.invoke(c, f, this), true
	}
	return val{}, false
}

// phpFindMethod looks a method up through the class, its parents and the
// traits they use.
func phpFindMethod(e *engine, cls *class, name string) *fn {
	for d := 0; cls != nil && d < 8; d++ {
		for _, f := range cls.Fns {
			if f.Name == name && !f.Ctor && len(f.Body) > 0 {
				return f
			}
		}
		for _, t := range cls.Ifaces {
			if tc := e.classNamed(t, cls.File); tc != nil && tc != cls {
				for _, f := range tc.Fns {
					if f.Name == name && len(f.Body) > 0 {
						return f
					}
				}
			}
		}
		next := e.classNamed(cls.Super, cls.File)
		if next == cls {
			break
		}
		cls = next
	}
	return nil
}

func phpDynCall(e *engine, c *callCtx) val {
	name, recv := c.arg(0), c.arg(1)
	e.report(c, Code, c.st.all(name))
	if name.c != nil && name.c.k == 's' {
		if cls := e.classNamed(recv.typ, c.fr.file); cls != nil {
			if f := phpFindMethod(e, cls, name.c.s); f != nil {
				sub := *c
				sub.name, sub.recv, sub.has = name.c.s, recv, true
				if len(c.args) > 2 {
					sub.args = c.args[2:]
				} else {
					sub.args = nil
				}
				return e.invoke(&sub, f, recv)
			}
		}
	}
	var ts []taint
	for _, a := range c.args[min(1, len(c.args)):] {
		ts = unionT(ts, c.st.all(a))
	}
	return val{t: ts}
}

func phpAll(c *callCtx, i int) []taint { return c.st.all(c.arg(i)) }

// phpArgExpr is the syntax of argument i, or nil.
func phpArgExpr(c *callCtx, i int) *expr {
	if i < len(c.x.L) {
		return c.x.L[i]
	}
	return nil
}

func (e *engine) phpSource(c *callCtx, name string) val {
	return val{t: e.origin(c.fr, c.x.Line, name), typ: "String"}
}

// phpArgText is a short text for a constant first argument: "('id')".
func phpArgText(c *callCtx) string {
	if a := c.arg(0); a.c != nil && a.c.k == 's' && len(a.c.s) < 40 {
		return "('" + a.c.s + "')"
	}
	return "()"
}

// phpObject models the objects the model hands out.
func phpObject(e *engine, c *callCtx) (val, bool) {
	st := c.st
	switch c.recv.mod {
	case phpRequest:
		switch c.name {
		case "file", "allFiles":
			return val{mod: phpUpload}, true
		case "session":
			return val{mod: phpSession}, true
		case "merge", "replace", "offsetSet", "instance", "duplicate", "setJson", "withAttribute", "withParsedBody", "withQueryParams":
			return c.recv, true
		case "integer", "float", "boolean", "date", "has", "hasAny", "filled", "anyFilled", "missing", "isMethod", "method", "getMethod", "ajax", "pjax",
			"wantsJson", "expectsJson", "isJson", "is", "routeIs", "hasFile", "exists", "hasHeader", "hasCookie", "isSecure", "secure", "ip", "ips",
			"getClientIp", "user", "getUser", "prefers", "accepts", "acceptsJson", "acceptsHtml", "isXmlHttpRequest", "getScheme", "getPort", "getLocale":
			return val{typ: "boolean"}, true
		}
		if phpInputNames[c.name] {
			return e.phpSource(c, "$request->"+c.name+phpArgText(c)), true
		}
		return val{}, true
	case phpBag:
		switch c.name {
		case "getInt", "getBoolean", "getDigits", "getAlnum", "getAlpha", "has", "count":
			return val{typ: "int"}, true
		}
		return e.phpSource(c, "the request's "+c.name+phpArgText(c)), true
	case phpWPRequest:
		switch c.name {
		case "get_param", "get_params", "get_json_params", "get_body_params", "get_query_params", "get_url_params", "get_file_params", "get_body",
			"get_header", "get_headers", "offsetGet", "get_default_params":
			return e.phpSource(c, "$request->"+c.name+phpArgText(c)), true
		}
		return val{}, true
	case phpUpload:
		switch c.name {
		case "getClientOriginalName", "getClientOriginalExtension", "getClientMimeType", "getClientFilename", "getClientMediaType", "guessClientExtension",
			"getOriginalName", "getName", "hashName":
			if c.name == "hashName" {
				return val{typ: "String"}, true
			}
			return e.phpSource(c, "the uploaded file's "+c.name+"()"), true
		case "move", "storeAs", "storePubliclyAs", "moveTo":
			for i := range c.args {
				if i < 2 {
					e.report(c, Path, phpAll(c, i))
				}
			}
			return val{typ: "String"}, true
		}
		return val{typ: "String"}, true
	case phpHTTP:
		switch c.name {
		case "get", "post", "put", "patch", "delete", "head":
			e.report(c, SSRF, phpAll(c, 0))
			return val{}, true
		case "send":
			e.report(c, SSRF, phpAll(c, 1))
			return val{}, true
		}
		return c.recv, true
	case phpResponse:
		switch c.name {
		case "json", "jsonp":
			return val{typ: "Json"}, true
		case "download", "file":
			e.report(c, Path, phpAll(c, 0))
			return val{typ: "Response"}, true
		case "make":
			if st.h[c.arg(0).o] == nil && htmlResponse(st) {
				e.report(c, XSS, phpAll(c, 0))
			}
			return val{typ: "Response"}, true
		case "view", "noContent", "streamDownload", "stream":
			return val{typ: "Response"}, true
		}
		return c.recv, true
	case phpRedirect:
		switch c.name {
		case "to", "away":
			phpRedirectTo(e, c, 0)
		}
		return val{typ: "Response"}, true
	case phpRoute:
		return phpRouteCall(e, c), true
	case phpStorage:
		phpStorageCall(e, c)
		return val{}, true
	case phpSession:
		return val{}, true
	case phpProcess:
		switch c.name {
		case "run", "start", "pipe", "command":
			phpCommandArg(e, c, 0)
			return val{}, true
		}
		return c.recv, true
	}
	return val{}, false
}

// phpCommandArg reports a command: a string runs in a shell, a list only
// when untrusted data picks the program.
func phpCommandArg(e *engine, c *callCtx, i int) {
	a := c.arg(i)
	if o := c.st.h[a.o]; o != nil && o.k == oList && o.ordered {
		if len(o.list) > 0 {
			e.report(c, Command, c.st.all(o.list[0]))
		}
		return
	}
	if o := c.st.h[a.o]; o != nil && o.k == oMap {
		if v, ok := o.keys["0"]; ok {
			e.report(c, Command, c.st.all(v))
		}
		return
	}
	e.report(c, Command, phpAll(c, i))
}

func phpStorageCall(e *engine, c *callCtx) {
	switch c.name {
	case "get", "put", "delete", "download", "readStream", "writeStream", "append", "prepend", "path", "putFile", "putFileAs", "response", "makeDirectory", "deleteDirectory":
		e.report(c, Path, phpAll(c, 0))
	case "move", "copy":
		e.report(c, Path, phpAll(c, 0))
		e.report(c, Path, phpAll(c, 1))
	}
}

// phpRouteCall runs a route's closure with the route's values.
func phpRouteCall(e *engine, c *callCtx) val {
	switch c.name {
	case "get", "post", "put", "patch", "delete", "options", "any", "match":
	default:
		e.callbacks(c)
		return val{mod: phpRoute}
	}
	path := ""
	for _, a := range c.args {
		if a.c != nil && a.c.k == 's' && path == "" {
			path = a.c.s
		}
	}
	for _, a := range c.args {
		if a.fn == nil || a.fn.f == nil {
			continue
		}
		var args []val
		for _, p := range a.fn.f.Params {
			n := strings.TrimPrefix(p.Name, "$")
			switch {
			case phpRequestType(e, c.fr.file, p.T):
				args = append(args, val{t: e.origin(c.fr, c.x.Line, "the request $"+n), mod: phpRequest, typ: p.T})
			case phpRouteType(p.T) && strings.Contains(path, "{"):
				args = append(args, val{t: e.origin(c.fr, c.x.Line, "the route value \""+n+"\""), typ: "String"})
			default:
				args = append(args, val{typ: p.T})
			}
		}
		v := e.handler(c, a.fn, args)
		if v.o == 0 && v.mod == "" && (v.typ == "String" || v.typ == "Html") && htmlResponse(c.st) {
			e.report(c, XSS, c.st.all(v))
		}
	}
	return val{mod: phpRoute}
}

// phpLead is the constant text an expression starts with, and whether the
// whole expression is that text.
func phpLead(x *expr) (string, bool) {
	if x == nil {
		return "", false
	}
	switch x.K {
	case eStr:
		return x.S, true
	case eBin:
		if x.S != "+" {
			return "", false
		}
		a, ok := phpLead(x.X)
		if !ok {
			return a, false
		}
		b, ok := phpLead(x.Y)
		return a + b, ok
	case eFormat:
		var sb strings.Builder
		for _, p := range x.L {
			if p.K != eStr {
				return sb.String(), false
			}
			sb.WriteString(p.S)
		}
		return sb.String(), true
	}
	return "", false
}

// phpFixedTarget: a redirect whose constant start is a path on this site,
// a full URL with a host, or already has its query begun cannot be sent to
// another site by what follows.
func phpFixedTarget(lead string) bool {
	lead = strings.TrimSpace(lead)
	return fixedHost.MatchString(lead) || strings.ContainsAny(lead, "?#") ||
		len(lead) >= 2 && lead[0] == '/' && lead[1] != '/' && lead[1] != '\\'
}

func phpRedirectTo(e *engine, c *callCtx, i int) {
	if lead, _ := phpLead(phpArgExpr(c, i)); phpFixedTarget(lead) {
		return
	}
	e.report(c, Redirect, phpAll(c, i))
}

// phpHasConst reports whether a constant name appears in an expression
// ("LIBXML_NOENT | LIBXML_DTDLOAD").
func phpHasConst(x *expr, names ...string) bool {
	hit := false
	walkStmts([]*stmt{{K: sExpr, E: x}}, func(n *expr) {
		if n.K == eName {
			for _, m := range names {
				hit = hit || n.S == m
			}
		}
	}, nil)
	return x != nil && hit
}

func phpConst(x *expr) string {
	if x != nil && x.K == eName && !strings.HasPrefix(x.S, "$") {
		return phpShort(x.S)
	}
	return ""
}

const phpXXEKey = "\x00xxe"

func phpXXE(e *engine, c *callCtx, data, opts int) {
	if phpHasConst(phpArgExpr(c, opts), "LIBXML_NOENT", "LIBXML_DTDLOAD") || c.st.v[phpXXEKey].c != nil {
		e.report(c, XXE, phpAll(c, data))
	}
}

// phpFilter is what a filter_var / filter_input filter makes safe.
func phpFilter(x *expr) Sink {
	switch phpConst(x) {
	case "FILTER_VALIDATE_INT", "FILTER_VALIDATE_FLOAT", "FILTER_VALIDATE_BOOLEAN", "FILTER_VALIDATE_BOOL", "FILTER_SANITIZE_NUMBER_INT",
		"FILTER_SANITIZE_NUMBER_FLOAT", "FILTER_VALIDATE_EMAIL":
		return allSinks
	case "FILTER_VALIDATE_IP", "FILTER_VALIDATE_MAC":
		return allSinks &^ SSRF
	case "FILTER_SANITIZE_SPECIAL_CHARS", "FILTER_SANITIZE_FULL_SPECIAL_CHARS", "FILTER_SANITIZE_STRING", "FILTER_SANITIZE_STRIPPED", "FILTER_SANITIZE_ENCODED",
		"FILTER_SANITIZE_EMAIL", "FILTER_SANITIZE_ADD_SLASHES":
		if phpConst(x) == "FILTER_SANITIZE_ADD_SLASHES" {
			return SQL
		}
		return XSS
	case "FILTER_VALIDATE_URL":
		return Command | Path | Code
	}
	return 0
}

// phpCleaned applies a filter: numbers keep no taint.
func phpCleaned(ts []taint, s Sink) val {
	if s == allSinks {
		return val{typ: "int"}
	}
	return val{t: cleaned(ts, s), typ: "String"}
}

type phpSink struct {
	s    Sink
	args []int // nil: every argument
}

var phpFuncSinks = map[string]phpSink{
	"mysqli_query": {SQL, []int{1}}, "mysqli_multi_query": {SQL, []int{1}}, "mysqli_real_query": {SQL, []int{1}}, "mysqli_prepare": {SQL, []int{1}},
	"mysqli_send_query": {SQL, []int{1}}, "mysql_query": {SQL, []int{0}}, "mysql_unbuffered_query": {SQL, []int{0}}, "mysql_db_query": {SQL, []int{1}},
	"pg_send_query": {SQL, []int{1}}, "pg_prepare": {SQL, []int{2}}, "odbc_exec": {SQL, []int{1}}, "odbc_prepare": {SQL, []int{1}},
	"sqlsrv_query": {SQL, []int{1}}, "sqlsrv_prepare": {SQL, []int{1}}, "oci_parse": {SQL, []int{1}}, "db2_exec": {SQL, []int{1}}, "db2_prepare": {SQL, []int{1}},
	"mssql_query": {SQL, []int{0}}, "sqlite_query": {SQL, nil}, "sqlite_exec": {SQL, nil}, "sqlite_unbuffered_query": {SQL, nil}, "sqlite_array_query": {SQL, nil},
	"system": {Command, []int{0}}, "exec": {Command, []int{0}}, "shell_exec": {Command, []int{0}}, "passthru": {Command, []int{0}}, "popen": {Command, []int{0}},
	"pcntl_exec": {Command, []int{0}}, "expect_popen": {Command, []int{0}},
	"eval": {Code, []int{0}}, "create_function": {Code, []int{0, 1}},
	"file": {Path, []int{0}}, "readfile": {Path, []int{0}}, "file_put_contents": {Path, []int{0}}, "unlink": {Path, []int{0}},
	"rmdir": {Path, []int{0}}, "mkdir": {Path, []int{0}}, "copy": {Path, []int{0, 1}}, "rename": {Path, []int{0, 1}}, "opendir": {Path, []int{0}}, "scandir": {Path, []int{0}},
	"glob": {Path, []int{0}}, "move_uploaded_file": {Path, []int{1}}, "highlight_file": {Path, []int{0}}, "show_source": {Path, []int{0}}, "parse_ini_file": {Path, []int{0}},
	"touch": {Path, []int{0}}, "chmod": {Path, []int{0}}, "chown": {Path, []int{0}}, "chgrp": {Path, []int{0}}, "symlink": {Path, []int{0, 1}}, "link": {Path, []int{0, 1}},
	"readlink": {Path, []int{0}}, "dir": {Path, []int{0}}, "gzopen": {Path, []int{0}}, "gzfile": {Path, []int{0}}, "readgzfile": {Path, []int{0}}, "lchown": {Path, []int{0}},
	"include": {Path, []int{0}}, "require": {Path, []int{0}}, "include_once": {Path, []int{0}}, "require_once": {Path, []int{0}}, "simplexml_load_file": {Path, []int{0}},
	"curl_init": {SSRF, []int{0}}, "wp_remote_get": {SSRF, []int{0}}, "wp_remote_post": {SSRF, []int{0}}, "wp_remote_request": {SSRF, []int{0}}, "wp_remote_head": {SSRF, []int{0}},
	"get_headers": {SSRF, []int{0}}, "fsockopen": {SSRF, []int{0}}, "pfsockopen": {SSRF, []int{0}}, "download_url": {SSRF, []int{0}}, "stream_socket_client": {SSRF, []int{0}},
	"maybe_unserialize": {Deserialize, []int{0}}, "igbinary_unserialize": {Deserialize, []int{0}},
	"wp_die": {XSS, []int{0}},
}

// phpXSSClean are the escapers for HTML.
var phpXSSClean = map[string]bool{"htmlspecialchars": true, "htmlentities": true, "strip_tags": true, "esc_html": true, "esc_attr": true, "esc_textarea": true,
	"esc_js": true, "wp_kses": true, "wp_kses_post": true, "wp_kses_data": true, "sanitize_text_field": true, "sanitize_textarea_field": true, "esc_url": true,
	"esc_url_raw": true, "e": true, "esc_html__": true, "esc_attr__": true, "esc_xml": true, "sanitize_email": true, "wp_strip_all_tags": true}

// phpClean return no text a client chose: "int" for numbers, "String"
// for text such as hashes, dates and stored settings.
var phpClean = map[string]string{}

func init() {
	for _, n := range strings.Fields(`intval floatval boolval absint count strlen mb_strlen crc32 ord time strtotime mktime rand mt_rand random_int
		array_sum round floor ceil abs filesize sizeof strpos stripos strrpos ip2long hexdec octdec bindec get_current_user_id memory_get_usage
		array_key_last array_key_first mysqli_num_rows mysqli_insert_id json_last_error curl_errno http_response_code mysqli_affected_rows`) {
		phpClean[n] = "int"
	}
	for _, n := range strings.Fields(`number_format date gmdate uniqid md5 sha1 hash hash_hmac password_hash crypt bin2hex random_bytes wp_create_nonce
		wp_hash sanitize_key sanitize_title sanitize_html_class microtime settype gettype get_class spl_object_hash wp_generate_password get_option
		get_post_meta get_user_meta getenv phpversion php_uname sys_get_temp_dir mysqli_error mysqli_connect_error json_last_error_msg
		mysqli_fetch_assoc mysqli_fetch_array mysqli_fetch_row mysqli_fetch_object mysqli_fetch_all mysql_fetch_assoc mysql_fetch_array mysql_fetch_row
		pg_fetch_assoc pg_fetch_row pg_fetch_all pg_fetch_array curl_error curl_getinfo session_id session_start password_verify`) {
		phpClean[n] = "String"
	}
	for _, n := range []string{"mysqli_connect", "mysqli_init", "mysql_connect", "mysql_pconnect", "pg_connect", "pg_pconnect", "sqlite_open", "odbc_connect", "sqlsrv_connect", "oci_connect"} {
		phpClean[n] = "mysqli"
	}
}

func phpFunc(e *engine, c *callCtx) val {
	st := c.st
	name := strings.ToLower(c.x.S)
	in := e.argTaint(c)
	if strings.HasPrefix(name, "is_") || strings.HasPrefix(name, "ctype_") {
		return val{typ: "boolean"}
	}
	switch name {
	case "echo", "print", "printf", "vprintf":
		if htmlResponse(st) {
			for i, a := range c.args {
				if st.h[a.o] == nil || name == "vprintf" {
					e.report(c, XSS, phpAll(c, i))
				}
			}
		}
		return val{typ: "int"}
	case "exit":
		if len(c.args) > 0 && htmlResponse(st) && st.h[c.arg(0).o] == nil {
			e.report(c, XSS, phpAll(c, 0))
		}
		return val{}
	case "print_r", "var_export", "var_dump":
		return val{t: in, typ: "String"}
	case "response":
		if len(c.args) == 0 {
			return val{mod: phpResponse}
		}
		if a := c.arg(0); st.h[a.o] == nil && a.typ != "Json" && htmlResponse(st) {
			e.report(c, XSS, phpAll(c, 0))
		}
		return val{mod: phpResponse, typ: "Response"}
	case "redirect":
		if len(c.args) == 0 {
			return val{mod: phpRedirect}
		}
		phpRedirectTo(e, c, 0)
		return val{typ: "Response"}
	case "wp_redirect", "http_redirect":
		phpRedirectTo(e, c, 0)
		return val{typ: "boolean"}
	case "view", "wp_safe_redirect", "redirect_to_route", "route", "url", "asset", "__", "_e", "esc_html_e", "esc_attr_e", "trans", "config", "env", "auth", "session", "csrf_token", "now", "abort":
		return val{typ: "String"}
	case "request":
		if len(c.args) == 0 {
			return val{t: e.origin(c.fr, c.x.Line, "request()"), mod: phpRequest}
		}
		return e.phpSource(c, "request"+phpArgText(c))
	case "header":
		lead, whole := phpLead(phpArgExpr(c, 0))
		l := strings.ToLower(strings.TrimSpace(lead))
		switch {
		case strings.HasPrefix(l, "location:"):
			if !phpFixedTarget(strings.TrimSpace(lead)[len("location:"):]) {
				e.report(c, Redirect, phpAll(c, 0))
			}
		case strings.HasPrefix(l, "content-type:"):
			if ct := strings.TrimSpace(strings.TrimSpace(lead)[len("content-type:"):]); ct != "" || whole {
				st.v[ctKey] = val{c: kStr(ct), typ: "String"}
			}
		}
		return val{}
	case "getallheaders", "apache_request_headers":
		return val{t: e.origin(c.fr, c.x.Line, name+"()"), typ: "array"}
	case "file_get_contents", "fopen", "stream_get_contents":
		if a := c.arg(0); a.c != nil && a.c.k == 's' {
			if strings.HasPrefix(strings.ToLower(a.c.s), "php://input") {
				return e.phpSource(c, "php://input")
			}
			if strings.HasPrefix(strings.ToLower(a.c.s), "php://") {
				return val{typ: "String"}
			}
		}
		if name != "stream_get_contents" {
			e.report(c, Path, phpAll(c, 0))
		}
		return val{t: phpAll(c, 0), typ: "String"}
	case "filter_input":
		kind := phpConst(phpArgExpr(c, 0))
		key := ""
		if k := c.arg(1); k.c != nil {
			key = k.c.text()
		}
		switch kind {
		case "INPUT_GET", "INPUT_POST", "INPUT_COOKIE", "INPUT_REQUEST":
		case "INPUT_SERVER":
			if !phpServerKey(key) {
				return val{typ: "String"}
			}
		default:
			return val{typ: "String"}
		}
		ts := e.origin(c.fr, c.x.Line, "filter_input("+kind+", '"+key+"')")
		return phpCleaned(ts, phpFilter(phpArgExpr(c, 2)))
	case "filter_input_array":
		switch phpConst(phpArgExpr(c, 0)) {
		case "INPUT_GET", "INPUT_POST", "INPUT_COOKIE", "INPUT_REQUEST", "INPUT_SERVER":
			return val{t: e.origin(c.fr, c.x.Line, "filter_input_array()"), typ: "array"}
		}
		return val{}
	case "filter_var":
		return phpCleaned(phpAll(c, 0), phpFilter(phpArgExpr(c, 1)))
	case "parse_str":
		if t := phpArgExpr(c, 1); t != nil && t.K == eName {
			v := e.newObj(st, oMap, "array")
			st.h[v.o].rest = val{t: phpAll(c, 0)}
			st.v[t.S] = v
		}
		return val{}
	case "get_query_var":
		return e.phpSource(c, "get_query_var"+phpArgText(c))
	case "compact":
		v := e.newObj(st, oMap, "array")
		o := st.h[v.o]
		o.keys = map[string]val{}
		for _, a := range c.args {
			if a.c != nil && a.c.k == 's' {
				if w, ok := e.lookup(c.fr, st, "$"+a.c.s); ok {
					o.keys[a.c.s] = w
				}
			}
		}
		return v
	case "array_push", "array_unshift":
		if len(c.args) > 1 {
			var ts []taint
			for i := 1; i < len(c.args); i++ {
				ts = unionT(ts, phpAll(c, i))
			}
			e.taintExpr(c, phpArgExpr(c, 0), ts)
		}
		return val{typ: "int"}
	case "preg_match", "preg_match_all":
		if t := phpArgExpr(c, 2); t != nil && t.K == eName {
			v := e.newObj(st, oList, "array")
			o := st.h[v.o]
			o.ordered, o.rest = false, val{t: phpAll(c, 1), typ: "String"}
			st.v[t.S] = v
		}
		return val{typ: "int"}
	case "preg_replace", "str_replace", "str_ireplace":
		from, to := c.arg(0).c, c.arg(1).c
		subject := phpAll(c, 2)
		if name == "preg_replace" {
			if from != nil && from.k == 's' && phpRegexFlags(from.s, 'e') {
				e.report(c, Code, phpAll(c, 1))
			}
		}
		if from != nil && to != nil && from.k == 's' {
			pat := from.s
			if name == "preg_replace" {
				pat = phpRegex(pat)
			}
			if s := replaced(pat, to.text(), name == "preg_replace"); s != 0 {
				return val{t: cleaned(subject, s), typ: "String"}
			}
		}
		return val{t: unionT(phpAll(c, 1), subject), typ: "String"}
	case "preg_replace_callback":
		e.callbacks(c)
		return val{t: phpAll(c, 2), typ: "String"}
	case "call_user_func", "call_user_func_array", "forward_static_call", "forward_static_call_array":
		f := c.arg(0)
		e.report(c, Code, st.all(val{t: f.t, c: f.c}))
		if f.fn != nil {
			args := c.args[1:]
			if strings.HasSuffix(name, "_array") {
				args = phpSpread(st, c.arg(1))
			}
			return e.handler(c, f.fn, args)
		}
		if f.c != nil && f.c.k == 's' {
			if fn, _ := e.pyResolve(c.fr, f.c.s); fn != nil {
				args := c.args[1:]
				if strings.HasSuffix(name, "_array") {
					args = phpSpread(st, c.arg(1))
				}
				return e.handler(c, &closure{f: fn}, args)
			}
		}
		return val{t: in}
	case "array_map", "array_filter", "array_walk", "usort", "uasort", "uksort", "array_reduce":
		for i, a := range c.args {
			if a.fn == nil && a.c == nil && st.h[a.o] == nil && (i == 0 && name == "array_map" || i == 1 && name != "array_map") {
				e.report(c, Code, a.t)
			}
		}
	case "assert":
		if a := c.arg(0); a.typ == "String" || a.typ == "Html" {
			e.report(c, Code, phpAll(c, 0))
		}
		return val{typ: "boolean"}
	case "unserialize":
		safe := false
		if o := st.h[c.arg(1).o]; o != nil {
			if v, ok := o.keys["allowed_classes"]; ok && !(v.c != nil && v.c.truth()) {
				safe = true
			}
		}
		if !safe {
			e.report(c, Deserialize, phpAll(c, 0))
		}
		return val{t: in}
	case "simplexml_load_string":
		phpXXE(e, c, 0, 2)
		return val{t: in}
	case "libxml_disable_entity_loader":
		if a := c.arg(0); a.c != nil && !a.c.truth() {
			st.v[phpXXEKey] = val{c: kBool(true)}
		}
		return val{typ: "boolean"}
	case "curl_setopt":
		if phpConst(phpArgExpr(c, 1)) == "CURLOPT_URL" {
			e.report(c, SSRF, phpAll(c, 2))
		}
		return val{typ: "boolean"}
	case "curl_setopt_array":
		if d := phpArgExpr(c, 1); d != nil && d.K == eDict {
			for i := 0; i+1 < len(d.L); i += 2 {
				if phpConst(d.L[i]) == "CURLOPT_URL" {
					e.report(c, SSRF, st.all(e.eval(c.fr, st, d.L[i+1])))
				}
			}
		}
		return val{typ: "boolean"}
	case "pg_query", "pg_query_params", "ibase_query":
		i := 1
		if len(c.args) == 1 || name == "pg_query_params" && len(c.args) == 2 {
			i = 0
		}
		e.report(c, SQL, phpAll(c, i))
		return val{}
	case "proc_open":
		phpCommandArg(e, c, 0)
		return val{}
	case "register_rest_route":
		phpRESTRoute(e, c)
		return val{typ: "boolean"}
	case "json_encode", "wp_json_encode", "wp_send_json", "wp_send_json_success", "wp_send_json_error":
		return val{t: cleaned(in, XSS), typ: "Json"}
	case "urlencode", "rawurlencode", "http_build_query":
		return val{t: cleaned(in, XSS|Path|SSRF), typ: "String"}
	case "addslashes", "mysqli_real_escape_string", "mysql_real_escape_string", "mysql_escape_string", "mysqli_escape_string", "esc_sql",
		"pg_escape_string", "pg_escape_literal", "pg_escape_identifier", "sqlite_escape_string", "db2_escape_string":
		return val{t: cleaned(in, SQL), typ: "String"}
	case "escapeshellarg", "escapeshellcmd":
		return val{t: cleaned(in, Command), typ: "String"}
	case "basename", "sanitize_file_name":
		return val{t: cleaned(phpAll(c, 0), Path), typ: "String"}
	case "pathinfo":
		switch phpConst(phpArgExpr(c, 1)) {
		case "PATHINFO_BASENAME", "PATHINFO_FILENAME", "PATHINFO_EXTENSION":
			return val{t: cleaned(phpAll(c, 0), Path), typ: "String"}
		}
		return val{t: in}
	case "realpath":
		return val{t: phpAll(c, 0), typ: "ResolvedPath"}
	case "sprintf", "vsprintf":
		out := val{t: joined(in), typ: "String"}
		if htmlText(c.arg(0).c) {
			out.typ = "Html"
		}
		return out
	case "implode", "join":
		return val{t: joined(in), typ: "String"}
	case "explode", "str_split", "preg_split", "mb_split":
		v := e.newObj(st, oList, "array")
		o := st.h[v.o]
		i := 1
		if name == "str_split" {
			i = 0
		}
		o.ordered, o.rest = false, val{t: phpAll(c, i), typ: "String"}
		return v
	case "isset", "empty", "function_exists", "method_exists", "class_exists", "defined", "file_exists", "wp_verify_nonce", "check_admin_referer",
		"check_ajax_referer", "current_user_can", "is_admin", "is_user_logged_in", "array_key_exists", "in_array", "str_contains", "str_ends_with", "contains",
		"containskey", "startswith", "matches", "isnumeric", "isalphanumeric", "headers_sent":
		return val{typ: "boolean"}
	case "include", "require", "include_once", "require_once", "eval", "create_function", "wp_die":
	}
	if phpXSSClean[name] {
		return val{t: cleaned(phpAll(c, 0), XSS), typ: "String"}
	}
	if t, ok := phpClean[name]; ok {
		return val{typ: t}
	}
	if s, ok := phpFuncSinks[name]; ok {
		for i := range c.args {
			if s.args == nil || hasInt(s.args, i) {
				if s.s == XSS && !htmlResponse(st) {
					continue
				}
				e.report(c, s.s, phpAll(c, i))
			}
		}
		if s.s&(SQL|Command|Path|SSRF) != 0 {
			// What a database, a program, a file or a socket gives back is
			// not this request's data.
			return val{typ: "String"}
		}
	}
	return e.unknown(c)
}

// phpRegexFlags reports a flag after a PCRE literal's closing delimiter.
func phpRegexFlags(s string, flag byte) bool {
	s = strings.TrimSpace(s)
	if len(s) < 2 {
		return false
	}
	shut := s[0]
	switch shut {
	case '(':
		shut = ')'
	case '{':
		shut = '}'
	case '[':
		shut = ']'
	case '<':
		shut = '>'
	}
	end := strings.LastIndexByte(s, shut)
	return end > 0 && strings.IndexByte(s[end+1:], flag) >= 0
}

// phpSpread is the items of an argument list given as an array.
func phpSpread(st *state, v val) []val {
	o := st.h[v.o]
	if o == nil {
		return []val{v}
	}
	if o.ordered {
		return append([]val(nil), o.list...)
	}
	return []val{{t: st.all(v)}}
}

// phpRESTRoute runs the callback of register_rest_route with a request.
func phpRESTRoute(e *engine, c *callCtx) {
	st := c.st
	var opts []*obj
	if o := st.h[c.arg(2).o]; o != nil {
		opts = append(opts, o)
		for _, v := range o.list {
			if p := st.h[v.o]; p != nil {
				opts = append(opts, p)
			}
		}
	}
	for _, o := range opts {
		cb, ok := o.keys["callback"]
		if !ok {
			continue
		}
		req := val{t: e.origin(c.fr, c.x.Line, "the REST request"), mod: phpWPRequest, typ: "WP_REST_Request"}
		switch {
		case cb.fn != nil:
			e.handler(c, cb.fn, []val{req})
		case cb.c != nil && cb.c.k == 's':
			if f, _ := e.pyResolve(c.fr, cb.c.s); f != nil {
				e.handler(c, &closure{f: f}, []val{req})
			}
		default:
			if l := st.h[cb.o]; l != nil && l.ordered && len(l.list) == 2 && l.list[1].c != nil {
				recv := l.list[0]
				if cls := e.classNamed(recv.typ, c.fr.file); cls != nil {
					if f := phpFindMethod(e, cls, l.list[1].c.s); f != nil {
						e.handler(c, &closure{f: f, this: recv, cls: cls}, []val{req})
					}
				}
			}
		}
	}
}

func phpNew(e *engine, c *callCtx) val {
	st := c.st
	name := phpStaticClass(c)
	if name == "" && c.recv.c != nil && c.recv.c.k == 's' {
		name = phpShort(c.recv.c.s)
	}
	if cls := e.classNamed(name, c.fr.file); cls != nil {
		return e.instance(c, cls)
	}
	switch name {
	case "Process":
		phpCommandArg(e, c, 0)
		return val{typ: "Process"}
	case "Response":
		if htmlResponse(st) && !phpNonHTMLHeaders(st, c.arg(2)) && st.h[c.arg(0).o] == nil {
			e.report(c, XSS, phpAll(c, 0))
		}
		return val{typ: "Response"}
	case "RedirectResponse", "TrustedRedirectResponse":
		phpRedirectTo(e, c, 0)
		return val{typ: "Response"}
	case "JsonResponse":
		return val{typ: "Json"}
	case "Client":
		if strings.Contains(c.fr.file.Imports["Client"], "Guzzle") {
			return val{typ: "GuzzleClient"}
		}
	case "SplFileObject":
		e.report(c, Path, phpAll(c, 0))
	case "SimpleXMLElement":
		phpXXE(e, c, 0, 1)
		return val{t: phpAll(c, 0), typ: name}
	case "PDO", "mysqli", "SQLite3", "DOMDocument", "DOMXPath":
		return val{typ: name}
	}
	e.callbacks(c)
	// An object of a library class: it keeps what it was given, and what
	// is stored in its properties.
	return val{o: e.alloc(st, &obj{k: oInst, keys: map[string]val{}, rest: val{t: e.argTaint(c)}}), typ: name}
}

// phpNonHTMLHeaders: a headers array that sets a content type other than
// HTML.
func phpNonHTMLHeaders(st *state, h val) bool {
	o := st.h[h.o]
	if o == nil {
		return false
	}
	for k, v := range o.keys {
		if strings.EqualFold(k, "content-type") && v.c != nil {
			return !strings.Contains(strings.ToLower(v.c.s), "html")
		}
	}
	return false
}

func phpStatic(e *engine, c *callCtx, cls string) (val, bool) {
	switch cls {
	case "DB":
		switch c.name {
		case "select", "selectOne", "selectResultSets", "insert", "update", "delete", "statement", "affectingStatement", "unprepared", "raw", "scalar", "cursor":
			e.report(c, SQL, phpAll(c, 0))
			return val{}, true
		case "table":
			return val{typ: "Builder"}, true
		case "connection", "getPdo":
			return val{typ: "Connection"}, true
		}
	case "Storage", "File":
		if c.name == "disk" || c.name == "build" {
			return val{mod: phpStorage}, true
		}
		phpStorageCall(e, c)
		return val{t: nil}, true
	case "Process":
		switch c.name {
		case "fromShellCommandline":
			e.report(c, Command, phpAll(c, 0))
			return val{typ: "Process"}, true
		case "run", "start", "pipe":
			phpCommandArg(e, c, 0)
			return val{}, true
		}
		return val{mod: phpProcess}, true
	case "Redirect":
		switch c.name {
		case "to", "away":
			phpRedirectTo(e, c, 0)
		}
		return val{typ: "Response"}, true
	case "Http":
		switch c.name {
		case "get", "post", "put", "patch", "delete", "head":
			e.report(c, SSRF, phpAll(c, 0))
			return val{}, true
		case "send":
			e.report(c, SSRF, phpAll(c, 1))
			return val{}, true
		}
		return val{mod: phpHTTP}, true
	case "Route":
		return phpRouteCall(e, c), true
	case "Request", "Input":
		if phpInputNames[c.name] {
			return e.phpSource(c, cls+"::"+c.name+phpArgText(c)), true
		}
	case "Response":
		switch c.name {
		case "json":
			return val{typ: "Json"}, true
		case "make":
			if htmlResponse(c.st) && c.st.h[c.arg(0).o] == nil {
				e.report(c, XSS, phpAll(c, 0))
			}
			return val{typ: "Response"}, true
		}
	case "Str":
		switch c.name {
		case "slug", "uuid", "random", "orderedUuid", "ulid", "length", "wordCount":
			return val{typ: "String"}, true
		}
	}
	if phpEloquent[c.name] && e.classNamed(cls, c.fr.file) != nil {
		// A model of the project: what the database returns is not request
		// data.
		return val{typ: cls}, true
	}
	return val{}, false
}

// phpEloquent are query builder and model methods whose result comes from
// the database.
var phpEloquent = map[string]bool{}

func init() {
	for _, n := range strings.Fields(`where orWhere whereIn whereNotIn whereNull whereNotNull whereBetween whereDate whereHas orWhereHas whereColumn find
		findOrFail findMany first firstOrFail firstWhere firstOrCreate firstOrNew updateOrCreate create get all paginate simplePaginate cursorPaginate
		pluck value count exists doesntExist latest oldest orderBy orderByDesc groupBy limit take skip offset with withCount has select addSelect query
		newQuery save update delete destroy increment decrement fresh refresh load sum avg max min chunk join leftJoin distinct table on lockForUpdate
		sharedLock forPage when unless toBase cursor lazy`) {
		phpEloquent[n] = true
	}
}

// phpModel reports a project class whose parents end in a framework model.
func phpModel(e *engine, c *callCtx) bool {
	k := e.classNamed(c.recv.typ, c.fr.file)
	for d := 0; k != nil && d < 8; d++ {
		switch k.Super {
		case "Model", "Authenticatable", "Pivot", "Eloquent", "MorphPivot":
			return true
		}
		k = e.classNamed(k.Super, k.File)
	}
	return false
}

// phpDBRecv reports a receiver that is a database connection, by type or
// by the name it goes by.
func phpDBRecv(c *callCtx) bool {
	switch c.recv.typ {
	case "PDO", "mysqli", "SQLite3", "Connection", "wpdb", "EntityManager", "EntityManagerInterface", "DBALConnection", "Builder":
		return true
	}
	if c.recv.typ != "" && c.recv.typ != "String" {
		return false
	}
	n := ""
	if r := c.x.X; r != nil && (r.K == eName || r.K == eField || r.K == eCall) {
		n = strings.ToLower(strings.TrimPrefix(r.S, "$"))
	}
	switch n {
	case "db", "pdo", "conn", "connection", "mysqli", "wpdb", "dbh", "link", "database", "sqlite", "em", "entitymanager", "dbal",
		"getpdo", "getconnection", "getentitymanager", "connect":
		return true
	}
	for _, s := range []string{"db", "pdo", "conn", "connection", "database", "mysqli"} {
		if strings.HasSuffix(n, s) || strings.HasPrefix(n, s+"_") {
			return true
		}
	}
	return false
}

// phpWPDB reports WordPress's database object.
func phpWPDB(c *callCtx) bool {
	if c.recv.typ == "wpdb" {
		return true
	}
	r := c.x.X
	return r != nil && (r.K == eName && r.S == "$wpdb" || r.K == eField && r.S == "wpdb")
}

func phpMethod(e *engine, c *callCtx) val {
	st := c.st
	if c.recv.typ == "GuzzleClient" || (c.recv.typ == "Client" || c.recv.typ == "ClientInterface") && strings.Contains(c.fr.file.Imports[c.recv.typ], "Guzzle") {
		switch c.name {
		case "get", "post", "put", "patch", "delete", "head", "request", "getAsync", "postAsync", "requestAsync", "putAsync", "deleteAsync", "headAsync":
			i := 0
			if c.name == "request" || c.name == "requestAsync" {
				i = 1
			}
			e.report(c, SSRF, phpAll(c, i))
			return val{}
		}
	}
	switch c.name {
	case "whereRaw", "orWhereRaw", "selectRaw", "orderByRaw", "havingRaw", "orHavingRaw", "groupByRaw", "fromRaw", "joinRaw", "whereColumnRaw":
		e.report(c, SQL, phpAll(c, 0))
		return val{typ: "Builder"}
	case "prepare":
		if phpWPDB(c) {
			// Placeholders filled by prepare are quoted; the format is not.
			var rest []taint
			for i := 1; i < len(c.args); i++ {
				rest = unionT(rest, phpAll(c, i))
			}
			return val{t: unionT(phpAll(c, 0), cleaned(rest, SQL)), typ: "String"}
		}
		if phpDBRecv(c) || c.recv.typ == "" && st.h[c.arg(0).o] == nil {
			e.report(c, SQL, phpAll(c, 0))
			return val{typ: "Statement"}
		}
	case "get_results", "get_row", "get_var", "get_col", "query", "exec", "multi_query", "real_query", "unbuffered_query", "querySingle", "executeQuery",
		"executeStatement", "executeUpdate", "fetchAllAssociative", "fetchAssociative", "fetchOne", "fetchNumeric", "fetchAllNumeric", "fetchFirstColumn",
		"fetchAllKeyValue", "iterateAssociative", "createQuery", "createNativeQuery", "select", "selectOne", "statement", "unprepared", "raw", "insert",
		"update", "delete", "affectingStatement":
		wp := strings.HasPrefix(c.name, "get_")
		ambiguous := c.name == "select" || c.name == "selectOne" || c.name == "statement" || c.name == "unprepared" || c.name == "raw" ||
			c.name == "insert" || c.name == "update" || c.name == "delete" || c.name == "affectingStatement"
		db := phpDBRecv(c) || phpWPDB(c)
		if ambiguous && !(c.recv.typ == "Connection" || c.recv.typ == "PDO") {
			break
		}
		if wp && !db && c.recv.typ != "" {
			break
		}
		if a := c.arg(0); (db || c.recv.typ == "") && st.h[a.o] == nil && a.fn == nil {
			e.report(c, SQL, phpAll(c, 0))
			return val{}
		}
	case "fetch", "fetchAll", "fetch_assoc", "fetch_array", "fetch_row", "fetch_object", "fetchColumn", "fetchObject", "bind_param", "bindParam",
		"bindValue", "execute", "get_result", "num_rows", "free", "rowCount", "lastInsertId", "insert_id", "affected_rows", "fetch_all", "fetchArray":
		if c.recv.typ == "" || phpDBRecv(c) || c.recv.typ == "Statement" {
			return val{}
		}
	case "real_escape_string", "escape_string", "quote", "escapeString", "esc_like", "_real_escape", "escape_str":
		return val{t: cleaned(e.argTaint(c), SQL), typ: "String"}
	case "escape":
		if phpDBRecv(c) {
			return val{t: cleaned(e.argTaint(c), SQL), typ: "String"}
		}
	case "loadXML":
		phpXXE(e, c, 0, 1)
		return val{typ: "boolean"}
	case "redirect":
		if r := c.x.X; r != nil && r.K == eName && r.S == "this" {
			phpRedirectTo(e, c, 0)
			return val{typ: "Response"}
		}
	case "contains", "containsKey", "startsWith", "matches", "isNumeric", "isAlphanumeric":
		return val{typ: "boolean"}
	}
	if phpEloquent[c.name] && (c.recv.typ == "Builder" || phpModel(e, c)) {
		return val{typ: c.recv.typ}
	}
	// CodeIgniter: $this->input->get('id'), $this->request->getGet('id').
	if r := c.x.X; r != nil && r.K == eField && r.X != nil && r.X.K == eName && r.X.S == "this" && (r.S == "input" || r.S == "request") {
		switch c.name {
		case "get", "post", "cookie", "server", "get_post", "post_get", "user_agent", "request_headers", "get_request_header", "input_stream", "raw_input_stream":
			return e.phpSource(c, "$this->"+r.S+"->"+c.name+phpArgText(c))
		}
		if phpInputNames[c.name] {
			return e.phpSource(c, "$this->"+r.S+"->"+c.name+phpArgText(c))
		}
	}
	return e.unknown(c)
}
