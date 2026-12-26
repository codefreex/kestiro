// Copyright 2026 Codefreex. Licensed under the Apache License, Version 2.0.

package flow

import (
	"path"
	"strings"
)

func init() {
	registerLang(&language{name: "javascript", exts: []string{".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"},
		parse: parseJS, concat: true, loose: true, top: true, modules: jsModules,
		lib: jsLib, member: jsMember, index: jsIndex, param: jsParam, entry: jsEntry, reads: jsReads, setField: jsSetField})
}

// jsModules names a file by its path tails, and each name with ".default"
// for what the file exports by default.
func jsModules(f *file) []string {
	ns := pathModules(f)
	out := append([]string(nil), ns...)
	for _, n := range ns {
		out = append(out, n+".default")
	}
	return out
}

// Module-like values for the request and response objects of the web
// frameworks.
const (
	jsReq     = "express.request"
	jsRes     = "express.response"
	jsNodeReq = "node.request"
	jsFReq    = "fastify.request"
	jsFRep    = "fastify.reply"
	jsKoa     = "koa.ctx"
	jsKoaReq  = "koa.request"
	jsKoaRes  = "koa.response"
	jsKoaCook = "koa.cookies"
	jsHapiReq = "hapi.request"
	jsHapiH   = "hapi.h"
	jsHapiRes = "hapi.response"
	jsWebReq  = "web.request"
	jsNextURL = "web.nexturl"
	jsSearch  = "web.searchparams"
	jsHeaders = "web.headers"
	jsCookies = "web.cookies"
	jsForm    = "web.formdata"
)

// jsFramework guesses the web framework of a file from its imports.
func jsFramework(f *file) string {
	fw := "express"
	for _, m := range f.Imports {
		switch {
		case m == "fastify" || strings.HasPrefix(m, "fastify."):
			return "fastify"
		case m == "koa" || strings.HasPrefix(m, "koa.") || strings.HasPrefix(m, "koa-router") || strings.HasPrefix(m, "@koa/router"):
			return "koa"
		case strings.HasPrefix(m, "@hapi/hapi") || m == "hapi" || strings.HasPrefix(m, "hapi."):
			return "hapi"
		case strings.HasPrefix(m, "next/server"):
			fw = "next"
		}
	}
	return fw
}

func jsRouteMark(f *fn) string {
	for _, a := range f.Ann {
		if a.Name == "\x00route" && len(a.Args) > 0 {
			return a.Args[0].S
		}
	}
	return ""
}

func jsUnderApp(p string) bool { return strings.HasPrefix(p, "app/") || strings.Contains(p, "/app/") }

// jsNextRoute: an exported GET, POST, ... of a Next.js route file.
func jsNextRoute(f *fn) bool {
	if !strings.HasPrefix(path.Base(f.File.Path), "route.") || !jsUnderApp(f.File.Path) {
		return false
	}
	switch f.Name {
	case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS":
		return true
	}
	return false
}

// jsNextPage: the component a Next.js page or layout file exports, whose
// props carry the URL's search parameters and route parameters.
func jsNextPage(f *fn) bool {
	b := path.Base(f.File.Path)
	if !(strings.HasPrefix(b, "page.") || strings.HasPrefix(b, "layout.")) || !jsUnderApp(f.File.Path) {
		return false
	}
	return hasAnn(f.Ann, "\x00default") || f.Name == "default" || f.Name == "generateMetadata"
}

func jsPagesAPI(f *fn) bool {
	return strings.Contains("/"+f.File.Path, "/pages/api/") && (hasAnn(f.Ann, "\x00default") || f.Name == "default")
}

var jsNestInput = map[string]bool{"Query": true, "Param": true, "Body": true, "Headers": true, "Cookies": true, "HostParam": true, "UploadedFile": true,
	"UploadedFiles": true, "MessageBody": true, "Payload": true, "Args": true, "RawBody": true}

// jsParamKind says what parameter i of f holds when f runs as an entry
// point: a module-like request or response object, untrusted data (src
// names it), or a converted value (typ).
func jsParamKind(f *fn, i int) (mod, src, typ string) {
	if i >= len(f.Params) || hasAnn(f.Ann, "\x00alias") {
		return
	}
	p := f.Params[i]
	shown := p.Name
	if strings.HasPrefix(shown, "\x00") {
		shown = "parameter " + shown[2:]
	}
	for _, a := range p.Ann {
		switch a {
		case "ParseIntPipe", "ParseFloatPipe", "ParseBoolPipe", "ParseUUIDPipe", "ParseEnumPipe":
			return "", "", "int"
		}
	}
	for _, a := range p.Ann {
		switch {
		case jsNestInput[a]:
			return "", "@" + a + "() " + shown, ""
		case a == "Req" || a == "Request":
			return jsReq, "", ""
		case a == "Res" || a == "Response":
			return jsRes, "", ""
		}
	}
	fw := jsRouteMark(f)
	route := fw != ""
	if fw == "" {
		fw = jsFramework(f.File)
	}
	if hasAnn(f.Ann, "\x00plugin") && i == 0 {
		return "fastify.app", "", ""
	}
	if hasAnn(f.Ann, "\x00action") {
		if p.T == "FormData" {
			return jsForm, "", ""
		}
		return "", "the server action argument \"" + shown + "\"", ""
	}
	if jsNextRoute(f) {
		switch i {
		case 0:
			return jsWebReq, "", ""
		case 1:
			return "", "the route parameters", ""
		}
		return
	}
	if jsNextPage(f) {
		if i == 0 {
			return "", "the page's searchParams and params", ""
		}
		return
	}
	if jsPagesAPI(f) {
		route, fw = true, "express"
	}
	reqMod, resMod := jsReq, jsRes
	switch fw {
	case "fastify":
		reqMod, resMod = jsFReq, jsFRep
	case "hapi":
		reqMod, resMod = jsHapiReq, jsHapiH
	case "next":
		reqMod = jsWebReq
	case "node", "koa":
		reqMod = jsNodeReq
	}
	switch p.T {
	case "NextRequest":
		return jsWebReq, "", ""
	case "Request":
		return reqMod, "", ""
	case "NextApiRequest", "IncomingMessage":
		return jsReq, "", ""
	case "FastifyRequest":
		return jsFReq, "", ""
	case "Response", "NextApiResponse", "ServerResponse":
		return resMod, "", ""
	case "FastifyReply":
		return jsFRep, "", ""
	case "Context", "ParameterizedContext", "RouterContext":
		if fw == "koa" {
			return jsKoa, "", ""
		}
	case "ResponseToolkit":
		return jsHapiH, "", ""
	case "FastifyInstance":
		return "fastify.app", "", ""
	case "Express", "Application", "Router":
		return "express.app", "", ""
	case "FormData":
		return jsForm, "", ""
	}
	switch strings.ToLower(strings.TrimLeft(p.Name, "_")) {
	case "req", "request":
		return reqMod, "", ""
	case "res", "response":
		return resMod, "", ""
	case "reply":
		return jsFRep, "", ""
	case "h":
		if fw == "hapi" {
			return jsHapiH, "", ""
		}
	case "ctx", "context":
		if fw == "koa" || route && i == 0 {
			return jsKoa, "", ""
		}
	case "app", "router", "server", "api":
		switch fw {
		case "fastify":
			return "fastify.app", "", ""
		case "hapi":
			return "hapi.server", "", ""
		case "koa":
			return "koa.router", "", ""
		}
		return "express.app", "", ""
	case "fastify":
		return "fastify.app", "", ""
	}
	if route {
		switch {
		case i == 0 && fw == "koa":
			return jsKoa, "", ""
		case i == 0:
			return reqMod, "", ""
		case i == 1 && fw != "koa":
			return resMod, "", ""
		}
	}
	return
}

func jsParam(e *engine, fr *frame, f *fn, i int) (val, bool) {
	mod, src, typ := jsParamKind(f, i)
	switch {
	case typ != "":
		return val{typ: typ}, true
	case src != "":
		return val{t: e.origin(fr, f.Line, src)}, true
	case mod != "":
		return val{mod: mod}, true
	}
	return val{}, false
}

func jsEntry(e *engine, f *fn) bool {
	if hasAnn(f.Ann, "\x00alias") {
		return false
	}
	if jsRouteMark(f) != "" || hasAnn(f.Ann, "\x00action") || jsNextRoute(f) || jsNextPage(f) {
		return true
	}
	for i := range f.Params {
		if m, s, _ := jsParamKind(f, i); m != "" || s != "" {
			return true
		}
	}
	return false
}

var jsReadAttrs = map[string]bool{"query": true, "params": true, "body": true, "cookies": true, "headers": true, "url": true, "originalUrl": true,
	"path": true, "payload": true, "nextUrl": true, "request": true, "searchParams": true, "signedCookies": true, "querystring": true}

// jsReads finds request data read through a request object by its usual
// name, so a helper handed the request is followed.
func jsReads(f *file, x *expr) bool {
	if x.K != eField || x.X == nil || x.X.K != eName {
		return false
	}
	switch x.X.S {
	case "req", "request", "ctx":
		return jsReadAttrs[x.S]
	}
	return false
}

func jsMember(e *engine, fr *frame, full string, x *expr) (val, bool) {
	i := strings.LastIndexByte(full, '.')
	if i < 0 {
		return val{}, false
	}
	base, name := full[:i], full[i+1:]
	t := func(s string) (val, bool) { return val{t: e.origin(fr, x.Line, s)}, true }
	switch base {
	case jsReq, jsNodeReq:
		switch name {
		case "query", "params", "body", "cookies", "signedCookies", "headers", "url", "originalUrl", "path", "hostname", "baseUrl", "files", "file",
			"subdomains", "rawHeaders", "host":
			return t("req." + name)
		}
	case jsFReq:
		switch name {
		case "query", "params", "body", "headers", "url", "hostname", "originalUrl":
			return t("request." + name)
		case "raw":
			return val{mod: jsNodeReq}, true
		}
	case jsKoa:
		switch name {
		case "query", "params", "querystring", "search", "path", "url", "originalUrl", "href", "headers", "header", "hostname", "host":
			return t("ctx." + name)
		case "request":
			return val{mod: jsKoaReq}, true
		case "response":
			return val{mod: jsKoaRes}, true
		case "cookies":
			return val{mod: jsKoaCook}, true
		case "req":
			return val{mod: jsNodeReq}, true
		case "res":
			return val{mod: jsRes}, true
		}
	case jsKoaReq:
		switch name {
		case "query", "body", "querystring", "search", "headers", "header", "url", "path", "href", "files", "file", "host", "hostname", "originalUrl":
			return t("ctx.request." + name)
		}
	case jsHapiReq:
		switch name {
		case "query", "params", "payload", "headers", "url", "path", "state":
			return t("request." + name)
		}
	case jsWebReq:
		switch name {
		case "url", "body":
			return t("request." + name)
		case "nextUrl":
			return val{mod: jsNextURL}, true
		case "headers":
			return val{mod: jsHeaders}, true
		case "cookies":
			return val{mod: jsCookies}, true
		}
	case jsNextURL:
		switch name {
		case "searchParams":
			return val{mod: jsSearch}, true
		case "pathname", "search", "href", "hash":
			return t("request.nextUrl." + name)
		}
	}
	return val{}, false
}

func jsIndex(e *engine, fr *frame, b, k val, x *expr) (val, bool) {
	if b.mod != "" && b.o == 0 && k.c != nil && k.c.k == 's' {
		return jsMember(e, fr, b.mod+"."+k.c.s, x)
	}
	return val{}, false
}

// jsHTMLType: the response's content type was set, to HTML.
func jsHTMLType(st *state) bool {
	ct, ok := st.v[ctKey]
	return ok && ct.c != nil && strings.Contains(strings.ToLower(ct.c.text()), "html")
}

// jsSetField handles assignments a framework acts on: Koa's ctx.body and
// ctx.type.
func jsSetField(e *engine, fr *frame, st *state, b val, name string, v val, x *expr) {
	switch b.mod {
	case jsKoa, jsKoaRes:
		switch name {
		case "body":
			// Koa sends a string as HTML only when it starts with "<".
			if v.typ == "Html" || jsHTMLType(st) {
				e.report(&callCtx{fr: fr, st: st, x: x}, XSS, st.all(v))
			}
		case "type":
			st.v[ctKey] = v
		case "redirect":
		}
	case jsRes:
		if name == "statusCode" {
			return
		}
	}
}

// ------------------------------------------------------------------ calls

func jsLib(e *engine, c *callCtx) val {
	st := c.st
	switch c.name {
	case "\x00seq":
		if n := len(c.args); n > 0 {
			return c.args[n-1]
		}
		return val{}
	case "\x00import":
		if a := c.arg(0).c; a != nil && a.k == 's' {
			for _, f := range e.mods[a.s] {
				e.moduleVars(f)
			}
		}
		return val{}
	case "\x00innerHTML":
		a := c.arg(0)
		w := a
		if st.h[a.o] != nil {
			w = e.element(st, a, kStr("__html"))
		}
		e.report(c, XSS, st.all(w))
		return val{}
	}
	if c.has {
		if o := st.h[c.recv.o]; o != nil {
			if v, ok := o.keys[c.name]; ok && v.fn != nil && v.fn.f != nil {
				return e.apply(c, v.fn, c.args)
			}
		}
	}
	if v, ok := e.jsRecv(c); ok {
		return v
	}
	full := jsNorm(c.full)
	if full == "require" {
		if a := c.arg(0).c; a != nil && a.k == 's' {
			m := jsModName(c.fr.file.Path, a.s)
			for _, f := range e.mods[m] {
				e.moduleVars(f)
			}
			return val{mod: m}
		}
		return val{}
	}
	if fs := e.mods[full]; len(fs) > 0 && c.x.T != "new" {
		for _, f := range fs {
			for _, s := range f.Top {
				if s.K == sDef && s.Fn.Name == "default" {
					return e.invoke(c, s.Fn, val{})
				}
			}
		}
	}
	if v, ok := e.jsCall(c, full); ok {
		return v
	}
	return e.unknown(c)
}

var jsShown = map[string]string{jsForm: "formData", jsSearch: "searchParams", jsHeaders: "headers"}

var jsTypeMods = map[string]string{"Repository": "sql.typeorm", "EntityManager": "sql.typeorm", "DataSource": "sql.typeorm", "QueryRunner": "sql.typeorm",
	"Pool": "sql.pg", "PoolClient": "sql.pg", "Client": "sql.pg", "PrismaClient": "sql.prisma", "PrismaService": "sql.prisma", "Knex": "sql.knex",
	"Sequelize": "sql.sequelize"}

// jsRecv recovers what a receiver is when its name came from an import: a
// value the other module keeps (a database pool, a service instance).
func (e *engine) jsRecv(c *callCtx) (val, bool) {
	if c.full == "" {
		if m := jsTypeMods[c.recv.typ]; m != "" && c.recv.mod == "" {
			c.full = m + "." + c.name
		}
		return val{}, false
	}
	i := strings.LastIndexByte(c.full, '.')
	if i <= 0 {
		return val{}, false
	}
	r := c.full[:i]
	var g *val
	if len(e.mods[r]) > 0 {
		g = e.moduleGlobal(r, "default")
	} else if j := strings.LastIndexByte(r, '.'); j > 0 && len(e.mods[r[:j]]) > 0 {
		g = e.moduleGlobal(r[:j], r[j+1:])
	}
	if g == nil {
		return val{}, false
	}
	c.recv, c.has, c.typ = *g, true, g.typ
	if cls := e.classNamed(g.typ, c.fr.file); cls != nil {
		if f := e.method(cls, c.name, len(c.args)); f != nil {
			return e.invoke(c, f, *g), true
		}
	}
	switch {
	case g.mod != "":
		c.full = g.mod + "." + c.name
	case jsTypeMods[g.typ] != "":
		c.full = jsTypeMods[g.typ] + "." + c.name
	default:
		c.full = ""
	}
	return val{}, false
}

var jsPrefixes = [][2]string{{"fs/promises.", "fs."}, {"fs.promises.", "fs."}, {"fs-extra.", "fs."}, {"graceful-fs.", "fs."}, {"node:fs.", "fs."},
	{"mysql2/promise.", "mysql."}, {"mysql2.", "mysql."}, {"lodash/", "lodash."}, {"lodash-es.", "lodash."}, {"isomorphic-dompurify.", "dompurify."},
	{"DOMPurify.", "dompurify."}, {"Handlebars.", "handlebars."}, {"libxmljs2.", "libxmljs."}, {"window.", ""}, {"globalThis.", ""}}

func jsNorm(full string) string {
	for _, p := range jsPrefixes {
		if strings.HasPrefix(full, p[0]) {
			return p[1] + full[len(p[0]):]
		}
	}
	return full
}

// Calls whose first argument is the dangerous one.
var jsArg0 = map[string]Sink{
	"child_process.exec": Command, "child_process.execSync": Command, "shelljs.exec": Command, "execa.execaCommand": Command, "execa.execaCommandSync": Command,
	"execa.command": Command, "execa.commandSync": Command,
	"eval": Code, "vm.runInContext": Code, "vm.runInNewContext": Code, "vm.runInThisContext": Code, "vm.Script": Code, "vm.compileFunction": Code,
	"ejs.render": Code, "ejs.compile": Code, "pug.render": Code, "pug.compile": Code, "jade.render": Code, "jade.compile": Code, "handlebars.compile": Code,
	"handlebars.precompile": Code, "nunjucks.renderString": Code, "lodash.template": Code, "underscore.template": Code, "dot.template": Code, "doT.template": Code,
	"node-serialize.unserialize": Deserialize, "serialize-to-js.deserialize": Deserialize, "funcster.deepDeserialize": Deserialize, "funcster.deserialize": Deserialize,
	"next/navigation.redirect": Redirect, "next/navigation.permanentRedirect": Redirect, "next/server.NextResponse.redirect": Redirect, "Response.redirect": Redirect,
}

// Calls that send a request to the URL in their first argument.
var jsFetch = map[string]bool{"fetch": true, "node-fetch": true, "cross-fetch": true, "isomorphic-fetch": true, "undici.fetch": true, "undici.request": true,
	"axios": true, "got": true, "superagent": true, "request": true, "needle": true, "http.get": true, "http.request": true, "https.get": true, "https.request": true,
	"ky": true, "phin": true, "make-fetch-happen": true}

var jsFetchBase = map[string]bool{"axios": true, "got": true, "superagent": true, "request": true, "needle": true, "ky": true, "undici": true}

var jsFetchVerbs = map[string]bool{"get": true, "post": true, "put": true, "patch": true, "delete": true, "del": true, "head": true, "options": true, "request": true, "stream": true}

var jsFsCalls = map[string]bool{"readFile": true, "readFileSync": true, "createReadStream": true, "createWriteStream": true, "writeFile": true, "writeFileSync": true,
	"appendFile": true, "appendFileSync": true, "unlink": true, "unlinkSync": true, "rm": true, "rmSync": true, "rmdir": true, "rmdirSync": true, "readdir": true,
	"readdirSync": true, "mkdir": true, "mkdirSync": true, "rename": true, "renameSync": true, "copyFile": true, "copyFileSync": true, "open": true, "openSync": true,
	"stat": true, "statSync": true, "lstat": true, "lstatSync": true, "access": true, "accessSync": true, "exists": true, "existsSync": true, "readlink": true,
	"readlinkSync": true, "chmod": true, "chmodSync": true, "truncate": true, "truncateSync": true, "opendir": true, "opendirSync": true, "cp": true, "cpSync": true,
	"symlink": true, "symlinkSync": true, "link": true, "linkSync": true, "outputFile": true, "outputFileSync": true, "readJson": true, "readJSON": true,
	"readJsonSync": true, "writeJson": true, "writeJSON": true, "outputJson": true, "remove": true, "removeSync": true, "pathExists": true, "ensureFile": true,
	"ensureDir": true, "copy": true, "copySync": true, "move": true, "moveSync": true, "emptyDir": true}

var jsTwoPaths = map[string]bool{"rename": true, "renameSync": true, "copyFile": true, "copyFileSync": true, "cp": true, "cpSync": true, "link": true, "linkSync": true,
	"symlink": true, "symlinkSync": true, "copy": true, "copySync": true, "move": true, "moveSync": true}

var jsRawSQL = map[string]bool{"$queryRawUnsafe": true, "$executeRawUnsafe": true, "whereRaw": true, "orWhereRaw": true, "andWhereRaw": true, "havingRaw": true,
	"orHavingRaw": true, "orderByRaw": true, "groupByRaw": true, "joinRaw": true, "fromRaw": true}

var jsVerbs = map[string]bool{"get": true, "post": true, "put": true, "patch": true, "delete": true, "del": true, "all": true, "use": true, "options": true, "head": true}

var jsApps = map[string]string{"express.app": "express", "express.router": "express", "express.route": "express", "koa.app": "koa", "koa.router": "koa",
	"fastify.app": "fastify", "hapi.server": "hapi", "node.server": "node"}

// jsCall models library calls: sinks, sources, sanitizers and the objects
// of web and database libraries.
func (e *engine) jsCall(c *callCtx, full string) (val, bool) {
	st := c.st
	name := c.name
	base := ""
	if i := strings.LastIndexByte(full, '.'); i > 0 {
		base = full[:i]
	}
	in := e.argTaint(c)
	if name == "bind" {
		if c.recv.fn != nil {
			return c.recv, true
		}
		if x := c.x.X; x != nil {
			if cl := e.jsHandler(c, c.recv, x, 0); cl != nil {
				return val{fn: cl}, true
			}
		}
	}
	if v, ok := e.jsRoutes(c, full, base); ok {
		return v, true
	}
	e.jsSinks(c, full, base)
	if strings.HasPrefix(full, "sql.") {
		return e.jsSQL(c, full, base), true
	}
	if c.x.T == "tagged" {
		switch name {
		case "sql", "SQL", "$queryRaw", "$executeRaw", "html", "css", "gql", "graphql":
			return val{typ: "String"}, true
		}
	}
	switch base {
	case jsReq, jsNodeReq:
		switch name {
		case "get", "header", "param":
			return val{t: e.origin(c.fr, c.x.Line, "req."+name+"()"), typ: "String"}, true
		case "is", "accepts", "acceptsLanguages", "acceptsCharsets":
			return val{typ: "boolean"}, true
		}
	case jsKoa:
		switch name {
		case "get":
			return val{t: e.origin(c.fr, c.x.Line, "ctx.get()"), typ: "String"}, true
		case "redirect", "set", "throw", "assert", "attachment", "remove":
			return val{}, true
		}
	case jsKoaCook, jsCookies:
		if name == "get" || name == "getAll" {
			return val{t: e.origin(c.fr, c.x.Line, "cookies."+name+"()")}, true
		}
		return val{}, true
	case jsWebReq:
		switch name {
		case "json", "text", "arrayBuffer", "blob":
			return val{t: e.origin(c.fr, c.x.Line, "request."+name+"()")}, true
		case "formData":
			return val{mod: jsForm}, true
		}
	case jsForm, jsSearch, jsHeaders:
		switch name {
		case "get", "getAll", "entries", "values", "toString":
			return val{t: e.origin(c.fr, c.x.Line, jsShown[base]+"."+name+"()")}, true
		case "contains":
			return val{typ: "boolean"}, true
		}
	case jsRes, jsFRep, jsHapiH, jsHapiRes, jsKoaRes:
		switch name {
		case "send", "json", "jsonp", "end", "redirect", "render", "sendFile", "download", "sendStatus", "write", "writeHead", "location", "setHeader":
			return val{}, true
		}
		return val{mod: base}, true
	}
	switch full {
	case "next/headers.cookies":
		return val{mod: jsCookies}, true
	case "next/headers.headers":
		return val{mod: jsHeaders}, true
	case "express":
		return val{mod: "express.app"}, true
	case "express.Router", "express.router":
		return val{mod: "express.router"}, true
	case "express.static", "serve-static", "express.json", "express.urlencoded":
		return val{}, true
	case "koa":
		return val{mod: "koa.app"}, true
	case "koa-router", "@koa/router", "koa-router.Router", "@koa/router.Router":
		return val{mod: "koa.router"}, true
	case "fastify", "fastify.fastify", "fastify.default":
		return val{mod: "fastify.app"}, true
	case "@hapi/hapi.server", "@hapi/hapi.Server", "hapi.server", "hapi.Server":
		return val{mod: "hapi.server"}, true
	case "mysql.createConnection", "mysql.createPool", "mysql.createPoolCluster":
		return val{mod: "sql.mysql"}, true
	case "pg.Pool", "pg.Client":
		return val{mod: "sql.pg"}, true
	case "sqlite3.Database", "sqlite.open":
		return val{mod: "sql.sqlite3"}, true
	case "sqlite3.verbose":
		return val{mod: "sqlite3"}, true
	case "better-sqlite3":
		return val{mod: "sql.bsqlite"}, true
	case "sequelize.Sequelize", "sequelize":
		return val{mod: "sql.sequelize"}, true
	case "knex", "knex.knex", "knex.default":
		return val{mod: "sql.knex"}, true
	case "typeorm.DataSource", "typeorm.createConnection", "typeorm.getConnection", "typeorm.getManager", "typeorm.getRepository", "typeorm.createQueryBuilder":
		return val{mod: "sql.typeorm"}, true
	case "@prisma/client.PrismaClient":
		return val{mod: "sql.prisma"}, true
	case "mssql.Request", "mssql.connect", "mssql.ConnectionPool":
		return val{mod: "sql.mssql"}, true
	case "postgres":
		return val{mod: "sql.pgjs"}, true
	case "axios.create":
		if o := st.h[c.arg(0).o]; o != nil {
			if b := o.keys["baseURL"]; b.c != nil && fixedHost.MatchString(b.c.text()) {
				return val{mod: "axios.fixed"}, true
			}
		}
		return val{mod: "axios"}, true
	case "parseInt", "parseFloat", "Number", "Number.parseInt", "Number.parseFloat", "BigInt", "Date.parse", "validator.toInt", "validator.toFloat":
		return val{typ: "int"}, true
	case "Boolean", "Array.isArray", "isNaN", "isFinite", "Number.isNaN", "Number.isFinite", "Number.isNumeric":
		return val{typ: "boolean"}, true
	case "encodeURIComponent", "querystring.escape", "qs.escape":
		return val{t: cleaned(in, XSS|Path|SSRF|Redirect), typ: "String"}, true
	case "encodeURI":
		return val{t: cleaned(in, XSS), typ: "String"}, true
	case "escape-html", "he.encode", "he.escape", "lodash.escape", "underscore.escape", "validator.escape", "xss", "xss.filterXSS", "sanitize-html",
		"dompurify.sanitize", "html-entities.encode", "entities.encode", "entities.encodeHTML", "escape-goat.htmlEscape", "lodash.escape.default":
		return val{t: cleaned(in, XSS), typ: "String"}, true
	case "path.basename", "path.extname", "path.posix.basename", "path.win32.basename", "sanitize-filename":
		return val{t: cleaned(in, Path), typ: "String"}, true
	case "path.join", "path.resolve", "path.normalize", "path.posix.join", "path.posix.resolve", "path.posix.normalize", "path.win32.join", "path.win32.resolve":
		return val{t: joined(in), typ: "ResolvedPath"}, true
	case "mysql.escape", "mysql.format", "sqlstring.escape", "sqlstring.format", "pg-format", "pg-format.literal", "pg-format.ident", "mysql.escapeId":
		return val{t: cleaned(in, SQL), typ: "String"}, true
	case "shell-quote.quote", "shell-escape", "shescape.quote", "shescape.escape", "any-shell-escape":
		return val{t: cleaned(in, Command), typ: "String"}, true
	case "JSON.stringify":
		return val{t: cleaned(in, XSS), typ: "Json"}, true
	case "Set", "Array.from":
		if a := c.arg(0); st.h[a.o] != nil {
			cp := st.h[a.o].copy()
			return val{o: e.alloc(st, cp), typ: "List"}, true
		}
		return e.newObj(st, oList, "List"), true
	case "Object.keys", "Object.values", "Object.entries":
		l := e.newObj(st, oList, "List")
		o := st.h[l.o]
		o.ordered, o.rest = false, val{t: in}
		return l, true
	case "uuid.v4", "crypto.randomUUID", "nanoid", "Date.now", "process.cwd":
		return val{typ: "String"}, true
	}
	if base == "Math" {
		return val{typ: "int"}, true
	}
	if name == "escapeLiteral" || name == "escapeIdentifier" || name == "escape" && jsDBName(c.x.X) {
		return val{t: cleaned(in, SQL), typ: "String"}, true
	}
	return val{}, false
}

// jsSinks reports dangerous calls.
func (e *engine) jsSinks(c *callCtx, full, base string) {
	st := c.st
	name := c.name
	if s := jsArg0[full]; s != 0 {
		e.report(c, s, st.all(c.arg(0)))
	}
	switch full {
	case "child_process.spawn", "child_process.spawnSync", "child_process.execFile", "child_process.execFileSync", "child_process.fork", "execa", "execa.execa",
		"execa.execaSync", "execa.sync", "cross-spawn", "cross-spawn.sync":
		e.jsSpawn(c)
	case "Function":
		for _, a := range c.args {
			e.report(c, Code, st.all(a))
		}
	case "setTimeout", "setInterval", "setImmediate":
		if a := c.arg(0); a.fn == nil && st.h[a.o] == nil {
			e.report(c, Code, st.all(a))
		}
	case "js-yaml.load", "js-yaml.loadAll":
		if o := st.h[c.arg(1).o]; o != nil {
			if s := o.keys["schema"]; strings.Contains(s.mod, "FULL") || strings.Contains(strings.ToLower(s.mod), "unsafe") {
				e.report(c, Deserialize, st.all(c.arg(0)))
			}
		}
	case "libxmljs.parseXml", "libxmljs.parseXmlString", "libxmljs.parseXmlAsync":
		if o := st.h[c.arg(1).o]; o != nil {
			if v := o.keys["noent"]; v.c != nil && v.c.truth() {
				e.report(c, XXE, st.all(c.arg(0)))
			}
		}
	case "Response", "next/server.NextResponse":
		if c.x.T == "new" && e.jsHTMLHeaders(st, c.arg(1)) {
			e.report(c, XSS, st.all(c.arg(0)))
		}
	case "mssql.query":
		if c.x.T != "tagged" {
			e.report(c, SQL, st.all(c.arg(0)))
		}
	}
	if jsFetch[full] || jsFetchBase[base] && jsFetchVerbs[name] {
		i := 0
		if full == "needle" && len(c.args) > 1 {
			i = 1
		}
		e.report(c, SSRF, e.jsURL(st, c.arg(i)))
	}
	if base == "fs" && jsFsCalls[name] {
		e.report(c, Path, st.all(c.arg(0)))
		if jsTwoPaths[name] {
			e.report(c, Path, st.all(c.arg(1)))
		}
	}
	switch base {
	case jsRes:
		e.jsExpressRes(c)
	case jsFRep:
		switch name {
		case "send":
			if a := c.arg(0); st.h[a.o] == nil && a.typ != "Json" && jsHTMLType(st) {
				e.report(c, XSS, st.all(a))
			}
		case "type":
			st.v[ctKey] = c.arg(0)
		case "header":
			e.jsHeaderArgs(c)
		case "redirect":
			for _, a := range c.args {
				e.report(c, Redirect, st.all(a))
			}
		}
	case jsKoa, jsKoaRes:
		switch name {
		case "redirect":
			e.report(c, Redirect, st.all(c.arg(0)))
		case "set":
			e.jsHeaderArgs(c)
		}
	case jsHapiH, jsHapiRes:
		switch name {
		case "redirect":
			e.report(c, Redirect, st.all(c.arg(0)))
		case "response":
			if a := c.arg(0); a.typ == "Html" {
				e.report(c, XSS, st.all(a))
			}
		}
	}
	if !strings.HasPrefix(full, "sql.") {
		switch {
		case jsRawSQL[name]:
			e.report(c, SQL, e.jsSQLText(st, c.arg(0)))
		case (name == "query" || name == "execute") && c.has && c.x.T != "tagged" && (jsDBName(c.x.X) || e.jsImportsSQL(c.fr.file)):
			e.report(c, SQL, e.jsSQLText(st, c.arg(0)))
		case name == "raw" && c.has && jsDBName(c.x.X):
			e.report(c, SQL, e.jsSQLText(st, c.arg(0)))
		}
	}
}

func (e *engine) jsExpressRes(c *callCtx) {
	st := c.st
	switch c.name {
	case "send", "write", "end":
		if a := c.arg(0); st.h[a.o] == nil && a.typ != "Json" && htmlResponse(st) {
			e.report(c, XSS, st.all(a))
		}
	case "redirect":
		if n := len(c.args); n > 0 {
			e.report(c, Redirect, st.all(c.args[n-1]))
		}
	case "location":
		e.report(c, Redirect, st.all(c.arg(0)))
	case "sendFile":
		if !e.jsHasKey(st, c.arg(1), "root") {
			e.report(c, Path, st.all(c.arg(0)))
		}
	case "download":
		root := false
		for _, a := range c.args[min(1, len(c.args)):] {
			root = root || e.jsHasKey(st, a, "root")
		}
		if !root {
			e.report(c, Path, st.all(c.arg(0)))
		}
	case "set", "header", "setHeader", "append":
		e.jsHeaderArgs(c)
	case "type", "contentType":
		st.v[ctKey] = c.arg(0)
	case "writeHead":
		for _, a := range c.args[min(1, len(c.args)):] {
			if o := st.h[a.o]; o != nil {
				for k, v := range o.keys {
					e.jsHeader(c, k, v)
				}
			}
		}
	}
}

// jsHeaderArgs handles set(name, value) and set({name: value}).
func (e *engine) jsHeaderArgs(c *callCtx) {
	if k := c.arg(0).c; k != nil && k.k == 's' {
		e.jsHeader(c, k.s, c.arg(1))
	} else if o := c.st.h[c.arg(0).o]; o != nil {
		for k, v := range o.keys {
			e.jsHeader(c, k, v)
		}
	}
}

func (e *engine) jsHeader(c *callCtx, k string, v val) {
	switch strings.ToLower(k) {
	case "content-type":
		c.st.v[ctKey] = v
	case "location", "refresh":
		e.report(c, Redirect, c.st.all(v))
	}
}

func (e *engine) jsHasKey(st *state, v val, k string) bool {
	o := st.h[v.o]
	if o == nil {
		return false
	}
	_, ok := o.keys[k]
	return ok
}

// jsHTMLHeaders: options whose headers say the body is HTML.
func (e *engine) jsHTMLHeaders(st *state, opts val) bool {
	o := st.h[opts.o]
	if o == nil {
		return false
	}
	h := st.h[o.keys["headers"].o]
	if h == nil {
		return false
	}
	for k, v := range h.keys {
		if strings.EqualFold(k, "content-type") && v.c != nil && strings.Contains(strings.ToLower(v.c.text()), "html") {
			return true
		}
	}
	return false
}

// jsURL is the taint of a request target: a URL, or the parts of an
// options object that pick the host.
func (e *engine) jsURL(st *state, a val) []taint {
	o := st.h[a.o]
	if o == nil || o.k == oList {
		return st.all(a)
	}
	var ts []taint
	for _, k := range []string{"url", "uri", "href", "baseURL", "host", "hostname", "origin", "prefixUrl"} {
		if v, ok := o.keys[k]; ok {
			ts = unionT(ts, st.all(v))
		}
	}
	return unionT(ts, o.rest.t)
}

// jsSpawn: the program is dangerous, and its arguments too when a shell
// runs them or the program is a shell given "-c".
func (e *engine) jsSpawn(c *callCtx) {
	st := c.st
	shell := false
	var list *obj
	for i, a := range c.args {
		o := st.h[a.o]
		if o == nil {
			continue
		}
		if o.k == oList && i > 0 && list == nil {
			list = o
			continue
		}
		if v, ok := o.keys["shell"]; ok && (v.c == nil || v.c.truth()) {
			shell = true
		}
	}
	prog := c.arg(0)
	e.report(c, Command, st.all(prog))
	if list == nil {
		return
	}
	if shell {
		for _, v := range list.list {
			e.report(c, Command, st.all(v))
		}
		e.report(c, Command, list.rest.t)
		return
	}
	if p := prog.c; p != nil && jsShell(p.text()) {
		for i, v := range list.list {
			if i > 0 {
				if q := list.list[i-1].c; q != nil && (q.text() == "-c" || strings.EqualFold(q.text(), "/c") || strings.EqualFold(q.text(), "-Command")) {
					e.report(c, Command, st.all(v))
				}
			}
		}
		if !list.ordered {
			e.report(c, Command, list.rest.t)
		}
	}
}

func jsShell(p string) bool {
	switch strings.ToLower(path.Base(strings.ReplaceAll(p, "\\", "/"))) {
	case "sh", "bash", "zsh", "dash", "ksh", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh":
		return true
	}
	return false
}

// jsSQLText is the query text of a query call: a string, or the text of a
// query config object.
func (e *engine) jsSQLText(st *state, a val) []taint {
	o := st.h[a.o]
	if o == nil {
		return st.all(a)
	}
	if o.k == oList {
		return nil
	}
	var ts []taint
	for _, k := range []string{"text", "sql", "query"} {
		if v, ok := o.keys[k]; ok {
			ts = unionT(ts, st.all(v))
		}
	}
	return ts
}

var jsSQLLibs = []string{"mysql", "pg", "sqlite3", "better-sqlite3", "sequelize", "knex", "typeorm", "@prisma/client", "mssql", "oracledb", "postgres", "tedious", "sqlite"}

func (e *engine) jsImportsSQL(f *file) bool {
	for _, m := range f.Imports {
		for _, l := range jsSQLLibs {
			if m == l || strings.HasPrefix(m, l+".") || strings.HasPrefix(m, l+"/") {
				return true
			}
		}
	}
	return false
}

// jsDBName reports a receiver whose name says it is a database handle.
func jsDBName(x *expr) bool {
	if x == nil {
		return false
	}
	n := strings.ToLower(simple(dotted(x)))
	if n == "" {
		return false
	}
	for _, w := range []string{"db", "pool", "conn", "client", "sql", "knex", "sequelize", "database", "mysql", "repo", "manager", "datasource", "queryrunner", "prisma", "postgres", "sqlite"} {
		if strings.Contains(n, w) {
			return true
		}
	}
	return n == "pg" || n == "tx" || n == "trx" || strings.HasSuffix(n, "tx")
}

// jsSQL models the objects of database libraries: the query text is the
// sink, parameters are not, and what the database returns is not request
// data.
func (e *engine) jsSQL(c *callCtx, full, base string) val {
	st := c.st
	root := full
	if parts := strings.SplitN(full, ".", 3); len(parts) >= 2 {
		root = parts[0] + "." + parts[1]
	}
	if base == "sql" || base == "" { // knex('users'), or a tag on postgres.js
		return val{mod: root}
	}
	name := c.name
	switch name {
	case "query", "execute", "unsafe", "$queryRawUnsafe", "$executeRawUnsafe", "raw", "whereRaw", "orWhereRaw", "andWhereRaw", "havingRaw", "orHavingRaw",
		"orderByRaw", "groupByRaw", "joinRaw", "fromRaw":
		if c.x.T != "tagged" && (name != "raw" || root == "sql.knex" || root == "sql.sequelize") {
			e.report(c, SQL, e.jsSQLText(st, c.arg(0)))
		}
	case "run", "all", "get", "each", "exec", "prepare":
		if root == "sql.sqlite3" || root == "sql.bsqlite" {
			e.report(c, SQL, e.jsSQLText(st, c.arg(0)))
		}
	case "where", "andWhere", "orWhere", "having", "andHaving", "orHaving", "orderBy", "addOrderBy", "groupBy", "addGroupBy", "select", "addSelect":
		if a := c.arg(0); root == "sql.typeorm" && st.h[a.o] == nil && a.fn == nil {
			e.report(c, SQL, st.all(a))
		}
	case "escape", "format", "escapeId", "escapeLiteral", "escapeIdentifier":
		return val{t: cleaned(e.argTaint(c), SQL), typ: "String"}
	}
	switch name {
	case "getConnection", "connect", "promise", "request", "transaction", "getRepository", "createQueryBuilder", "createQueryRunner", "getManager", "manager",
		"where", "andWhere", "orWhere", "having", "orderBy", "addOrderBy", "groupBy", "select", "addSelect", "from", "leftJoin", "innerJoin", "leftJoinAndSelect",
		"innerJoinAndSelect", "setParameter", "setParameters", "limit", "offset", "skip", "take", "table", "into", "update", "insert", "delete", "returning":
		return val{mod: root}
	}
	if root == "sql.knex" && name != "then" && name != "catch" && name != "first" {
		return val{mod: root}
	}
	if root == "sql.prisma" && strings.Count(full, ".") == 2 && !strings.HasPrefix(name, "$") {
		return val{mod: full}
	}
	return val{}
}

// jsRoutes follows handlers registered with a router or server.
func (e *engine) jsRoutes(c *callCtx, full, base string) (val, bool) {
	st := c.st
	fw, app := jsApps[base]
	switch {
	case full == "http.createServer" || full == "https.createServer" || full == "http2.createServer" || full == "http2.createSecureServer":
		for i := range c.args {
			e.jsRegister(c, i, "node")
		}
		return val{mod: "node.server"}, true
	case c.name == "register" && base == "fastify.app":
		for i, a := range c.args {
			if cl := e.jsHandler(c, a, argExpr(c, i), 0); cl != nil {
				if !hasAnn(cl.f.Ann, "\x00plugin") {
					cl.f.Ann = append(cl.f.Ann, annotation{Name: "\x00plugin"})
				}
				e.nested(cl)
			}
		}
		return val{mod: base}, true
	case c.name == "route":
		if a := c.arg(0); a.c != nil && a.c.k == 's' && (app || c.recv.mod == "" && strings.HasPrefix(a.c.s, "/")) {
			return val{mod: "express.route"}, true
		}
		if app || c.recv.mod == "" {
			if !app {
				fw = jsFramework(c.fr.file)
			}
			found := false
			for _, a := range c.args {
				var items []val
				if o := st.h[a.o]; o != nil && o.k == oList {
					items = o.list
				} else {
					items = []val{a}
				}
				for _, it := range items {
					o := st.h[it.o]
					if o == nil {
						continue
					}
					h := o.keys["handler"]
					if h.fn == nil {
						if opt := st.h[o.keys["options"].o]; opt != nil {
							h = opt.keys["handler"]
						} else if opt := st.h[o.keys["config"].o]; opt != nil {
							h = opt.keys["handler"]
						}
					}
					if h.fn != nil && h.fn.f != nil {
						e.jsRoute(h.fn, fw)
						found = true
					}
				}
			}
			if found || app {
				return val{mod: base}, true
			}
		}
	case jsVerbs[c.name]:
		if !app {
			a := c.arg(0)
			if c.recv.mod != "" || len(c.args) < 2 || a.c == nil || a.c.k != 's' || !(strings.HasPrefix(a.c.s, "/") || a.c.s == "*") {
				return val{}, false
			}
			fw = jsFramework(c.fr.file)
		}
		n := 0
		for i := range c.args {
			n += e.jsRegister(c, i, fw)
		}
		if !app && n == 0 {
			return val{}, false
		}
		if base == "" {
			base = "express.app"
		}
		return val{mod: base}, true
	}
	return val{}, false
}

func (e *engine) jsRegister(c *callCtx, i int, fw string) int {
	a := c.arg(i)
	if o := c.st.h[a.o]; o != nil && o.k == oList {
		n := 0
		for _, v := range o.list {
			if v.fn != nil && v.fn.f != nil {
				e.jsRoute(v.fn, fw)
				n++
			}
		}
		return n
	}
	if cl := e.jsHandler(c, a, argExpr(c, i), 0); cl != nil {
		e.jsRoute(cl, fw)
		return 1
	}
	return 0
}

// jsHandler finds the function a handler argument names: a closure, a
// project function, a method of a controller object, or the function a
// wrapper such as asyncHandler(fn) was given.
func (e *engine) jsHandler(c *callCtx, a val, x *expr, depth int) *closure {
	if a.fn != nil && a.fn.f != nil {
		return a.fn
	}
	if a.mod != "" {
		if f, _ := e.pyResolve(c.fr, a.mod); f != nil {
			return &closure{f: f}
		}
	}
	if x == nil || depth > 3 {
		return nil
	}
	switch x.K {
	case eField:
		recv := e.eval(c.fr, c.st.copy(), x.X)
		if cls := e.classNamed(recv.typ, c.fr.file); cls != nil {
			if m := e.method(cls, x.S, 0); m != nil && len(m.Body) > 0 {
				return &closure{f: m, this: val{typ: cls.Name}, cls: cls}
			}
		}
	case eCall:
		if x.S == "bind" && x.X != nil {
			return e.jsHandler(c, e.eval(c.fr, c.st.copy(), x.X), x.X, depth+1)
		}
		for _, y := range x.L {
			if y.K == eLambda {
				return &closure{f: y.Fn, env: c.st.v, this: c.fr.this, cls: c.fr.cls}
			}
		}
		for _, y := range x.L {
			if y.K == eName || y.K == eField {
				if cl := e.jsHandler(c, e.eval(c.fr, c.st.copy(), y), y, depth+1); cl != nil {
					return cl
				}
			}
		}
	}
	return nil
}

// jsRoute marks a function as a route handler of a framework and queues it
// to be followed with request data.
func (e *engine) jsRoute(cl *closure, fw string) {
	if jsRouteMark(cl.f) == "" {
		cl.f.Ann = append(cl.f.Ann, annotation{Name: "\x00route", Args: []*expr{{K: eStr, S: fw}}})
	}
	e.nested(cl)
}
