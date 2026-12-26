// Copyright 2026 Codefreex. Licensed under the Apache License, Version 2.0.

package flow

import "strings"

func init() {
	registerLang(&language{name: "ruby", exts: []string{".rb", ".rake", ".ru"}, parse: parseRuby,
		concat: true, loose: true, global: true, top: true, modules: pathModules,
		lib: rbLib, index: rbIndex, param: rbParam, entry: rbEntry, reads: rbReads, ret: rbRet,
		store: rbStore, setField: rbSetField, binop: rbBinop})
}

// Module-like values for the objects a web framework hands its code.
const (
	rbParams      = "rb:params"   // params, request.params
	rbRequest     = "rb:request"  // request, Rack::Request, Roda's r
	rbCookies     = "rb:cookies"  // cookies as the browser sent them
	rbSigned      = "rb:signed"   // cookies.signed, cookies.encrypted: set by the server
	rbSession     = "rb:session"  // kept by the server
	rbHeaders     = "rb:headers"  // request.headers
	rbEnv         = "rb:env"      // the Rack environment
	rbBody        = "rb:body"     // request.body
	rbResponse    = "rb:response" // response
	rbRespHeaders = "rb:respheaders"
)

// Types of values the model follows.
const (
	rbRelation = "Relation" // an ActiveRecord or Sequel query
	rbConn     = "rb:conn"  // a database connection that runs SQL text
	rbHTTP     = "rb:http"  // an HTTP client object
	rbPathname = "Pathname"
	rbSafe     = "SafeHtml" // text marked as safe HTML
	rbBinding  = "Binding"
)

func rbSrc(e *engine, c *callCtx, name, typ string) val {
	return val{t: e.origin(c.fr, c.x.Line, name), typ: typ}
}

func rbKey(base string, k *konst) string {
	if k == nil {
		return base + "[...]"
	}
	if k.k == 's' {
		return base + "[:" + k.s + "]"
	}
	return base + "[" + k.text() + "]"
}

// rbIn is the taint of a call's arguments, keyword arguments included.
func rbIn(c *callCtx) []taint {
	var ts []taint
	for _, a := range c.args {
		if a.fn == nil {
			ts = unionT(ts, c.st.all(a))
		}
	}
	for k, v := range c.kw {
		if k != "&" {
			ts = unionT(ts, c.st.all(v))
		}
	}
	return ts
}

// rbArgExpr is the expression of positional argument i.
func rbArgExpr(c *callCtx, i int) *expr {
	n := 0
	for j, a := range c.x.L {
		if j < len(c.x.Kw) && c.x.Kw[j] != "" {
			continue
		}
		if n == i {
			return a
		}
		n++
	}
	return nil
}

// rbPrefix is the fixed text an expression starts with, when it is written
// as a literal, an interpolation or a concatenation.
func rbPrefix(x *expr) string {
	for x != nil {
		switch x.K {
		case eStr:
			return x.S
		case eFormat:
			if len(x.L) > 0 && x.L[0].K == eStr {
				return x.L[0].S
			}
			return ""
		case eBin:
			if x.S != "+" {
				return ""
			}
			x = x.X
		default:
			return ""
		}
	}
	return ""
}

// rbSamePath: text that starts with "/x" stays on the same site; "//x"
// and "/\x" do not.
func rbSamePath(p string) bool {
	return len(p) >= 2 && p[0] == '/' && p[1] != '/' && p[1] != '\\'
}

func rbURLPrefix(p string) bool {
	p = strings.ToLower(p)
	return strings.HasPrefix(p, "http://") || strings.HasPrefix(p, "https://") || strings.HasPrefix(p, "ftp://")
}

func rbSuper(c *class) string {
	for _, a := range c.Ann {
		if a.Name == rbSuperAnn && len(a.Args) == 1 {
			return a.Args[0].S
		}
	}
	return ""
}

// rbAncestry walks a class and its parents and reports whether any full
// parent name passes the test.
func rbAncestry(e *engine, c *class, test func(name string) bool) bool {
	for d := 0; c != nil && d < 8; d++ {
		if test(c.Name) || test(rbSuper(c)) {
			return true
		}
		if c.Super == "" {
			return false
		}
		n := e.classNamed(c.Super, c.File)
		if n == c {
			return false
		}
		c = n
	}
	return false
}

// rbController reports a Rails controller: its public methods are actions.
func rbController(e *engine, c *class) bool {
	return c != nil && rbAncestry(e, c, func(n string) bool {
		return strings.HasSuffix(n, "Controller") || strings.HasPrefix(n, "ActionController.")
	})
}

// rbFind looks a method up in a class, the times it is reopened, the
// modules it includes and its parents.
func rbFind(e *engine, cls *class, name string) *fn {
	if name == "<body>" || name == "" {
		return nil
	}
	seen := map[*class]bool{}
	var walk func(c *class, d int) *fn
	walk = func(c *class, d int) *fn {
		if c == nil || d > 8 || seen[c] || c.File == nil || c.File.Lang != "ruby" {
			return nil
		}
		for _, k := range append([]*class{c}, e.classes[c.Name]...) {
			if seen[k] || k.File == nil || k.File.Lang != "ruby" {
				continue
			}
			seen[k] = true
			for _, f := range k.Fns {
				if f.Name == name {
					return f
				}
			}
		}
		for _, i := range c.Ifaces {
			if f := walk(e.classNamed(i, c.File), d+1); f != nil {
				return f
			}
		}
		if c.Super == "" {
			return nil
		}
		return walk(e.classNamed(c.Super, c.File), d+1)
	}
	return walk(cls, 0)
}

// rbHasField reports an attribute declared with attr_reader and friends.
func rbHasField(e *engine, cls *class, name string) bool {
	for d := 0; cls != nil && d < 8; d++ {
		for _, k := range append([]*class{cls}, e.classes[cls.Name]...) {
			if k.File != nil && k.File.Lang == "ruby" && k.Fields[name] != nil && !k.Fields[name].Static {
				return true
			}
		}
		if cls.Super == "" {
			return false
		}
		n := e.classNamed(cls.Super, cls.File)
		if n == cls {
			return false
		}
		cls = n
	}
	return false
}

// rbClassOf is the project class a constant receiver names ("User",
// "Reports::Export").
func rbClassOf(e *engine, c *callCtx) *class {
	if !c.has || c.recv.mod == "" || c.recv.o != 0 || strings.HasPrefix(c.recv.mod, "rb:") {
		return nil
	}
	n := simple(c.recv.mod)
	if n == "" || n[0] < 'A' || n[0] > 'Z' {
		return nil
	}
	if cls := e.classNamed(n, c.fr.file); cls != nil && cls.File.Lang == "ruby" {
		return cls
	}
	return nil
}

// ------------------------------------------------------------------ hooks

func rbIndex(e *engine, fr *frame, b, k val, x *expr) (val, bool) {
	key := ""
	if k.c != nil {
		key = k.c.text()
	}
	src := func(name, mod string) (val, bool) {
		return val{t: e.origin(fr, x.Line, name), mod: mod}, true
	}
	switch b.mod {
	case rbParams:
		return src(rbKey("params", k.c), rbParams)
	case rbRequest:
		return src(rbKey("request", k.c), rbParams)
	case rbCookies:
		return src(rbKey("cookies", k.c), "")
	case rbHeaders:
		return src("request.headers[\""+key+"\"]", "")
	case rbEnv:
		return rbEnvKey(e, fr, x.Line, k.c)
	case rbSigned, rbSession:
		return val{}, true
	case "Dir":
		e.report(&callCtx{fr: fr, x: x}, Path, k.t)
		return val{typ: "List"}, true
	case "DB":
		return rbSequelIndex(e, fr, k, x), true
	}
	if b.typ == "rb:sequel" {
		return rbSequelIndex(e, fr, k, x), true
	}
	return val{}, false
}

// rbSequelIndex: DB["select ..."] runs the text; DB[:table] names a table.
func rbSequelIndex(e *engine, fr *frame, k val, x *expr) val {
	if k.c == nil || k.c.k == 's' && x.Y != nil && x.Y.T != "sym" {
		e.report(&callCtx{fr: fr, x: x}, SQL, k.t)
	}
	return val{typ: rbRelation}
}

// rbEnvKey: the Rack environment keys a client sends.
func rbEnvKey(e *engine, fr *frame, line int, k *konst) (val, bool) {
	if k == nil {
		return val{}, true
	}
	key := k.text()
	switch {
	case strings.HasPrefix(key, "HTTP_"), key == "QUERY_STRING", key == "REQUEST_URI", key == "PATH_INFO", key == "REQUEST_PATH", key == "ORIGINAL_FULLPATH", key == "CONTENT_TYPE":
		return val{t: e.origin(fr, line, "env[\""+key+"\"]"), typ: "String"}, true
	case key == "rack.input":
		return val{t: e.origin(fr, line, "env[\"rack.input\"]"), mod: rbBody}, true
	case key == "rack.request.query_hash", key == "rack.request.form_hash", key == "action_dispatch.request.parameters", key == "rack.request.form_vars":
		return val{t: e.origin(fr, line, "env[\""+key+"\"]"), mod: rbParams, typ: "Params"}, true
	}
	return val{}, true
}

// rbParam gives the parameters of an entry point: a Rack app's env, a
// Hanami action's request and params.
func rbParam(e *engine, fr *frame, f *fn, i int) (val, bool) {
	p := f.Params[i]
	switch {
	case p.Name == "&":
		return val{}, false
	case f.Name == "call" && p.Name == "env":
		return val{mod: rbEnv}, true
	case (f.Name == "handle" || f.Name == "call") && f.Cls != nil && (p.Name == "req" || p.Name == "request"):
		return val{mod: rbRequest}, true
	case (f.Name == "handle" || f.Name == "call") && f.Cls != nil && p.Name == "params":
		return val{t: e.origin(fr, f.Line, "params"), mod: rbParams, typ: "Params"}, true
	case (f.Name == "handle" || f.Name == "call") && f.Cls != nil && (p.Name == "res" || p.Name == "response"):
		return val{mod: rbResponse}, true
	}
	return val{}, false
}

var rbRouteVerbs = map[string]bool{"get": true, "post": true, "put": true, "patch": true, "delete": true, "head": true, "options": true, "link": true, "unlink": true}

// rbEntry: controller actions, route registrations, Rack apps and code
// that uses a weak algorithm are followed on their own.
func rbEntry(e *engine, f *fn) bool {
	switch {
	case f.Name == "<lambda>":
		return false
	case f.Name == "<body>":
		hit := false
		walkStmts(f.Body, func(x *expr) {
			if x.K == eCall && x.X == nil && (rbRouteVerbs[x.S] || x.S == "route" || x.S == "namespace" || x.S == "before" || x.S == "after" || x.S == "resource" || x.S == "resources" || x.S == "group") {
				for _, a := range x.L {
					hit = hit || a.K == eLambda
				}
			}
		}, nil)
		return hit || rbWeakUse(f)
	case f.Cls != nil && f.Public && !f.Static && !f.Ctor && rbController(e, f.Cls):
		return true
	case (f.Name == "call" || f.Name == "handle") && len(f.Params) > 0 && (f.Params[0].Name == "env" || f.Params[0].Name == "req" || f.Params[0].Name == "request" || f.Params[0].Name == "params"):
		return true
	}
	return rbWeakUse(f)
}

// rbWeakUse reports a function that names a weak algorithm or the plain
// random number generator.
func rbWeakUse(f *fn) bool {
	hit := false
	walkStmts(f.Body, func(x *expr) {
		if hit || x.K != eCall {
			return
		}
		if x.X == nil {
			hit = x.S == "rand"
			return
		}
		n := dotted(x.X)
		hit = strings.HasPrefix(n, "Digest.MD5") || strings.HasPrefix(n, "Digest.SHA1") || strings.HasPrefix(n, "OpenSSL.Cipher") || strings.HasPrefix(n, "OpenSSL.Digest") ||
			n == "Random" && (x.S == "rand" || x.S == "bytes")
	}, nil)
	return hit
}

func rbReads(f *file, x *expr) bool {
	if x.K != eCall || x.X != nil {
		return false
	}
	switch x.S {
	case "params", "request", "cookies", "env":
		return true
	}
	return false
}

// rbRet: a Rack app returns [status, headers, body]; the body is a page
// unless the headers say otherwise.
func rbRet(e *engine, fr *frame, st *state, v val, s *stmt) {
	f := fr.f
	if f == nil || f.Name != "call" || len(f.Params) == 0 || f.Params[0].Name != "env" {
		return
	}
	o := st.h[v.o]
	if o == nil || o.k != oList || !o.ordered || len(o.list) < 3 {
		return
	}
	if rbHTMLHeaders(st, o.list[1]) {
		e.report(&callCtx{fr: fr, st: st, x: &expr{Line: s.Line}}, XSS, st.all(o.list[2]))
	}
}

func rbHTMLHeaders(st *state, h val) bool {
	o := st.h[h.o]
	if o == nil || o.k != oMap {
		return true
	}
	for k, v := range o.keys {
		if strings.EqualFold(k, "content-type") {
			return v.c == nil || strings.Contains(strings.ToLower(v.c.text()), "html")
		}
	}
	return true
}

func rbStore(e *engine, fr *frame, st *state, b, k, v val, x *expr) {
	if b.mod == rbRespHeaders && k.c != nil && strings.EqualFold(k.c.text(), "location") {
		e.report(&callCtx{fr: fr, st: st, x: x}, Redirect, st.all(v))
	}
}

// rbSetField: "@x = v" in a method of an object that has no heap object
// yet makes one, so that later reads and calls see it; a response's body
// or location set directly is a page or a redirect.
func rbSetField(e *engine, fr *frame, st *state, b val, name string, v val, x *expr) {
	if x.X != nil && x.X.K == eName && x.X.S == "this" && st.h[b.o] == nil && fr.cls != nil {
		fr.this.o = e.alloc(st, &obj{k: oInst, keys: map[string]val{name: v}, cls: fr.cls})
		if fr.this.typ == "" {
			fr.this.typ = fr.cls.Name
		}
		return
	}
	if b.mod == rbResponse {
		c := &callCtx{fr: fr, st: st, x: x}
		switch name {
		case "body":
			if v.typ != "Json" {
				e.report(c, XSS, st.all(v))
			}
		case "location":
			e.report(c, Redirect, st.all(v))
		}
	}
}

// rbBinop: Pathname + name and Pathname / name join paths.
func rbBinop(e *engine, fr *frame, st *state, x *expr, a, b val) (val, bool) {
	if (x.S == "+" || x.S == "/") && (a.typ == rbPathname || a.typ == "ResolvedPath") {
		return val{t: unionT(st.all(a), joined(st.all(b))), typ: rbPathname}, true
	}
	return val{}, false
}

// ------------------------------------------------------------------ calls

func rbLib(e *engine, c *callCtx) val {
	if c.x.X == nil {
		if v, ok := rbOwn(e, c); ok {
			return v
		}
	} else if v, ok := rbProject(e, c); ok {
		return v
	}
	// Library code runs the block it is given with what the receiver holds.
	blk, hasBlk := c.kw["&"]
	if hasBlk && blk.fn != nil {
		c.args = append(c.args, blk)
	}
	if v, ok := rbSymProc(e, c, blk); ok {
		return v
	}
	rbWeak(e, c)
	v, ok, ran := rbModel(e, c)
	if !ok {
		return rbDefault(e, c)
	}
	if hasBlk && blk.fn != nil && !ran {
		e.callbacks(c)
	}
	return v
}

// rbSymProc: list.map(&:to_i) and friends make numbers.
func rbSymProc(e *engine, c *callCtx, blk val) (val, bool) {
	if blk.fn != nil || blk.c == nil || blk.c.k != 's' {
		return val{}, false
	}
	switch blk.c.s {
	case "to_i", "to_f", "to_r", "to_d", "size", "length", "count", "to_c", "hash":
	default:
		return val{}, false
	}
	switch c.name {
	case "map", "collect", "flat_map", "filter_map", "map!", "collect!":
		return e.newObj(c.st, oList, "List"), true
	case "sum", "max", "min", "count":
		return val{typ: "int"}, true
	}
	return val{}, false
}

// rbOwn resolves a call with no receiver inside a class: a method of the
// class, its parents or its modules, or an attribute.
func rbOwn(e *engine, c *callCtx) (val, bool) {
	fr := c.fr
	if c.name == "\x00super" {
		if fr.cls != nil && fr.f != nil {
			if p := e.classNamed(fr.cls.Super, fr.cls.File); p != nil && p != fr.cls {
				if f := rbFind(e, p, fr.f.Name); f != nil {
					return e.invoke(c, f, fr.this), true
				}
			}
		}
		return e.unknown(c), true
	}
	if fr.cls == nil {
		return val{}, false
	}
	if f := rbFind(e, fr.cls, c.name); f != nil {
		return e.invoke(c, f, fr.this), true
	}
	if len(c.args) == 0 && rbHasField(e, fr.cls, c.name) {
		if o := c.st.h[fr.this.o]; o != nil {
			if v, ok := o.keys[c.name]; ok {
				return v, true
			}
		}
		return val{}, true
	}
	return val{}, false
}

// rbProject follows calls into project classes that the generic lookup
// does not see: inherited class methods, included modules, Class.new.
func rbProject(e *engine, c *callCtx) (val, bool) {
	if cls := rbClassOf(e, c); cls != nil {
		if c.name == "new" {
			return rbNew(e, c, cls), true
		}
		if f := rbFind(e, cls, c.name); f != nil {
			return e.invoke(c, f, val{typ: cls.Name}), true
		}
		return val{}, false
	}
	if !c.has {
		return val{}, false
	}
	t := c.recv.typ
	if o := c.st.h[c.recv.o]; o != nil && o.cls != nil {
		t = o.cls.Name
	}
	if t == "" || t == rbRelation {
		return val{}, false
	}
	if cls := e.classNamed(t, c.fr.file); cls != nil && cls.File.Lang == "ruby" {
		if c.name == "class" {
			return val{mod: cls.Name}, true
		}
		if f := rbFind(e, cls, c.name); f != nil {
			return e.invoke(c, f, c.recv), true
		}
	}
	return val{}, false
}

// rbNew builds an object of a project class and runs its initialize,
// inherited ones included.
func rbNew(e *engine, c *callCtx, cls *class) val {
	st := c.st
	v := val{o: e.alloc(st, &obj{k: oInst, keys: map[string]val{}, cls: cls}), typ: cls.Name}
	in := rbIn(c)
	if f := rbFind(e, cls, "initialize"); f != nil && c.fr.depth < maxCallDepth && (len(in) > 0 || e.worth(c, f, val{})) {
		e.inline(c, f, v)
	} else if len(in) > 0 {
		st.edit(v.o).rest.t = in
	}
	return v
}

func rbDefault(e *engine, c *callCtx) val {
	st := c.st
	if c.has {
		if o := st.h[c.recv.o]; o != nil && o.k == oInst && len(c.args) == 0 {
			if v, ok := o.keys[c.name]; ok {
				return v
			}
		}
		if c.recv.typ == rbRelation {
			e.callbacks(c)
			return val{typ: rbRelation}
		}
	}
	switch c.name {
	case "find", "detect", "first", "last", "min", "max", "sample", "min_by", "max_by", "find_last":
		if c.has {
			e.callbacks(c)
			v := e.element(st, c.recv, nil)
			if c.name == "first" || c.name == "last" {
				if o := st.h[c.recv.o]; o != nil && o.k == oList && o.ordered && len(c.args) == 0 {
					at := int64(0)
					if c.name == "last" {
						at = -1
					}
					v = e.element(st, c.recv, kInt(at))
				}
			}
			return v
		}
	}
	if strings.HasSuffix(c.name, "?") {
		e.callbacks(c)
		return val{typ: "boolean"}
	}
	v := e.unknown(c)
	if !numericType(v.typ) && v.typ != "boolean" {
		for k, w := range c.kw {
			if k != "&" {
				v.t = unionT(v.t, st.all(w))
			}
		}
	}
	return v
}

// ------------------------------------------------------------------ model

var rbHTTPVerbs = map[string]bool{"get": true, "post": true, "put": true, "patch": true, "delete": true, "head": true, "options": true}

// rbHTTPClients are libraries whose verb methods take a URL first.
var rbHTTPClients = map[string]bool{"HTTParty": true, "Faraday": true, "RestClient": true, "Excon": true, "HTTP": true, "Typhoeus": true, "Curl": true, "HTTPX": true, "HTTPClient": true}

var rbDeserialize = map[string]bool{"Marshal.load": true, "Marshal.restore": true, "YAML.load": true, "YAML.unsafe_load": true, "YAML.load_stream": true,
	"YAML.unsafe_load_file": true, "YAML.load_file": true, "Psych.load": true, "Psych.unsafe_load": true, "Psych.load_stream": true, "Psych.unsafe_load_file": true,
	"Psych.load_file": true, "JSON.load": true, "JSON.restore": true, "Oj.object_load": true}

// rbPathCalls name file calls and the arguments that are paths (nil: all).
var rbPathCalls = map[string][]int{
	"File.read": {0}, "File.binread": {0}, "File.readlines": {0}, "File.foreach": {0}, "File.open": {0}, "File.new": {0}, "File.write": {0}, "File.binwrite": {0},
	"File.delete": nil, "File.unlink": nil, "File.rename": nil, "File.symlink": nil, "File.link": nil, "File.truncate": {0}, "File.exist?": {0}, "File.exists?": {0},
	"File.file?": {0}, "File.directory?": {0}, "File.size": {0}, "File.stat": {0}, "File.lstat": {0}, "File.readlink": {0}, "File.chmod": {1, 2, 3, 4}, "File.utime": {2, 3, 4},
	"IO.read": {0}, "IO.binread": {0}, "IO.readlines": {0}, "IO.foreach": {0}, "IO.write": {0}, "IO.binwrite": {0}, "IO.sysopen": {0}, "IO.copy_stream": nil,
	"Dir.glob": {0}, "Dir.entries": {0}, "Dir.children": {0}, "Dir.each_child": {0}, "Dir.foreach": {0}, "Dir.mkdir": {0}, "Dir.rmdir": {0}, "Dir.delete": {0},
	"Dir.unlink": {0}, "Dir.open": {0}, "Dir.new": {0}, "Dir.exist?": {0}, "Dir.chdir": {0}, "Kernel.load": nil,
}

var rbCommandCalls = map[string]bool{"Kernel.system": true, "Kernel.exec": true, "Kernel.spawn": true, "Process.spawn": true, "Process.exec": true, "PTY.spawn": true,
	"Open3.capture2": true, "Open3.capture2e": true, "Open3.capture3": true, "Open3.popen3": true, "Open3.popen2": true, "Open3.popen2e": true,
	"Open3.pipeline": true, "Open3.pipeline_r": true, "Open3.pipeline_w": true, "Open3.pipeline_rw": true, "Open3.pipeline_start": true}

// rbCleanCalls are escaping functions and what their result is safe for.
var rbCleanCalls = map[string]Sink{
	"ERB.Util.html_escape": XSS, "ERB.Util.h": XSS, "CGI.escapeHTML": XSS, "CGI.escape_html": XSS, "Rack.Utils.escape_html": XSS, "CGI.escapeElement": XSS,
	"CGI.escape": XSS | Path | SSRF, "URI.encode_www_form_component": XSS | Path | SSRF, "URI.encode_uri_component": XSS | Path | SSRF, "ERB.Util.url_encode": XSS | Path | SSRF,
	"ERB.Util.u": XSS | Path | SSRF, "URI.encode_www_form": XSS | Path | SSRF, "Rack.Utils.escape": XSS | Path | SSRF, "Rack.Utils.escape_path": XSS | Path | SSRF,
	"Shellwords.escape": Command, "Shellwords.shellescape": Command, "Shellwords.join": Command, "Shellwords.shelljoin": Command,
	"File.basename": Path, "File.extname": Path,
	"ActiveRecord.Base.sanitize_sql_array": SQL, "ActiveRecord.Base.sanitize_sql_for_conditions": SQL, "ActiveRecord.Base.sanitize_sql_for_order": SQL,
	"ActiveRecord.Base.sanitize": SQL, "ActiveRecord.Base.quote_value": SQL,
}

// rbARAlways are query methods whose first argument is SQL text on any
// receiver; rbARChain are ones that are only queries on a model or query.
var rbARAlways = map[string]bool{"where": true, "rewhere": true, "order": true, "reorder": true, "joins": true, "having": true, "find_by_sql": true, "count_by_sql": true,
	"update_all": true, "delete_all": true, "destroy_all": true, "find_by": true, "find_by!": true}
var rbARChain = map[string]bool{"select": true, "from": true, "group": true, "pluck": true, "not": true, "exists?": true, "calculate": true, "sum": true, "average": true,
	"minimum": true, "maximum": true, "reselect": true, "lock": true, "or": false}

// rbFinders return records, which hold what the database holds.
var rbFinders = map[string]bool{"find": true, "find_by": true, "find_by!": true, "first": true, "last": true, "take": true, "find_sole_by": true, "sole": true,
	"first!": true, "last!": true, "take!": true, "find_each": true, "find_in_batches": true, "all": true, "none": true, "limit": true, "offset": true, "includes": true,
	"eager_load": true, "preload": true, "references": true, "distinct": true, "unscoped": true, "readonly": true, "page": true, "per": true, "where": true, "order": true,
	"joins": true, "left_joins": true, "left_outer_joins": true, "group": true, "having": true, "select": true, "from": true, "find_by_sql": true, "reorder": true,
	"rewhere": true, "not": true, "or": true, "and": true, "merge": true, "extending": true, "lock": true, "unscope": true, "only": true, "except": true}

func rbModel(e *engine, c *callCtx) (val, bool, bool) {
	st := c.st
	in := rbIn(c)
	if c.x.X == nil {
		if v, ok, ran := rbBare(e, c, in); ok {
			return v, true, ran
		}
	}
	if c.has && c.recv.o == 0 {
		switch c.recv.mod {
		case rbParams:
			if v, ok := rbParamsCall(e, c, in); ok {
				return v, true, false
			}
		case rbRequest:
			return rbRequestCall(e, c)
		case rbCookies:
			switch c.name {
			case "signed", "encrypted":
				return val{mod: rbSigned}, true, false
			case "permanent":
				return c.recv, true, false
			case "[]", "fetch":
				return rbSrc(e, c, rbKey("cookies", c.arg(0).c), "String"), true, false
			case "to_h", "to_hash":
				return rbSrc(e, c, "cookies", ""), true, false
			}
		case rbSigned, rbSession:
			switch c.name {
			case "[]", "fetch", "dig", "to_h", "to_hash", "permanent", "signed", "encrypted":
				return val{mod: c.recv.mod}, true, false
			}
		case rbHeaders:
			switch c.name {
			case "[]", "fetch", "get", "dig":
				return rbSrc(e, c, "request.headers[\""+rbText(c.arg(0).c)+"\"]", "String"), true, false
			}
		case rbEnv:
			switch c.name {
			case "[]", "fetch", "dig":
				v, _ := rbEnvKey(e, c.fr, c.x.Line, c.arg(0).c)
				return v, true, false
			}
		case rbBody:
			switch c.name {
			case "read", "string", "gets", "each_line", "readlines", "to_s", "readpartial":
				return rbSrc(e, c, "request.body", "String"), true, false
			case "rewind", "close":
				return val{}, true, false
			}
		case rbResponse:
			switch c.name {
			case "write", "body=", "<<":
				e.report(c, XSS, in)
				return val{}, true, false
			case "headers", "header":
				return val{mod: rbRespHeaders}, true, false
			case "redirect", "location=":
				rbRedirect(e, c, 0)
				return val{}, true, false
			case "set_header", "add_header":
				if k := c.arg(0).c; k != nil && strings.EqualFold(k.text(), "location") {
					e.report(c, Redirect, st.all(c.arg(1)))
				}
				return val{}, true, false
			}
		case rbRespHeaders:
			switch c.name {
			case "[]=", "store", "merge!", "update":
				if k := c.arg(0).c; k != nil && strings.EqualFold(k.text(), "location") {
					e.report(c, Redirect, st.all(c.arg(1)))
				}
				if loc, ok := c.kw["Location"]; ok {
					e.report(c, Redirect, st.all(loc))
				}
				return val{}, true, false
			}
		}
	}
	if v, ok, ran := rbNamed(e, c, in); ok {
		return v, true, ran
	}
	if v, ok := rbTyped(e, c, in); ok {
		return v, true, false
	}
	if v, ok := rbAR(e, c, false); ok {
		return v, true, false
	}
	if v, ok := rbMethod(e, c, in); ok {
		return v, true, false
	}
	return val{}, false, false
}

func rbText(k *konst) string {
	if k == nil {
		return "..."
	}
	return k.text()
}

func rbParamsCall(e *engine, c *callCtx, in []taint) (val, bool) {
	st := c.st
	switch c.name {
	case "require", "permit", "permit!", "to_unsafe_h", "to_unsafe_hash", "to_h", "to_hash", "slice", "except", "merge", "reverse_merge", "with_indifferent_access",
		"transform_keys", "deep_transform_keys", "compact", "deep_dup", "dup", "extract!", "as_json", "values_at", "filter_map", "compact_blank":
		ts := unionT(st.all(c.recv), in)
		if c.name == "require" {
			ts = unionT(e.origin(c.fr, c.x.Line, rbKey("params", c.arg(0).c)), ts)
		}
		return val{t: ts, mod: rbParams, typ: "Params"}, true
	case "fetch", "dig", "[]":
		return val{t: e.origin(c.fr, c.x.Line, rbKey("params", c.arg(0).c)), mod: rbParams}, true
	case "permitted?", "key?", "has_key?", "containsKey", "empty?", "blank?", "present?", "contains":
		return val{typ: "boolean"}, true
	}
	return val{}, false
}

func rbRequestCall(e *engine, c *callCtx) (val, bool, bool) {
	st := c.st
	name := c.name
	switch name {
	case "params", "parameters", "query_parameters", "request_parameters", "GET", "POST", "path_parameters", "filtered_parameters", "query_hash", "form_data":
		return val{t: e.origin(c.fr, c.x.Line, "request."+name), mod: rbParams, typ: "Params"}, true, false
	case "path", "fullpath", "url", "original_url", "original_fullpath", "referer", "referrer", "host", "host_with_port", "query_string", "raw_post",
		"user_agent", "path_info", "request_uri", "authorization", "domain", "subdomain", "subdomains", "base_url", "content_type", "media_type", "accept",
		"server_name", "script_name", "x_forwarded_host", "forwarded_host", "url_for", "full_path":
		return rbSrc(e, c, "request."+name, "String"), true, false
	case "body":
		return val{t: e.origin(c.fr, c.x.Line, "request.body"), mod: rbBody}, true, false
	case "headers":
		return val{t: e.origin(c.fr, c.x.Line, "request.headers"), mod: rbHeaders}, true, false
	case "env":
		return val{mod: rbEnv}, true, false
	case "cookies", "cookie_jar":
		return val{t: e.origin(c.fr, c.x.Line, "request.cookies"), mod: rbCookies}, true, false
	case "session":
		return val{mod: rbSession}, true, false
	case "[]", "fetch":
		return rbSrc(e, c, rbKey("request.params", c.arg(0).c), ""), true, false
	case "get_header":
		v, _ := rbEnvKey(e, c.fr, c.x.Line, c.arg(0).c)
		return v, true, false
	case "redirect":
		rbRedirect(e, c, 0)
		return val{}, true, false
	case "on", "is", "root", "get", "post", "put", "patch", "delete", "halt", "run":
		// Roda's routing tree: the block runs with the matched path parts.
		blk := c.kw["&"]
		if blk.fn == nil {
			return val{}, true, false
		}
		v := e.handler(c, blk.fn, rbCaptures(e, c, blk.fn.f))
		if name != "on" && !rbStructured(st, v) {
			e.report(&callCtx{fr: c.fr, st: st, x: &expr{Line: rbLastLine(blk.fn.f)}}, XSS, st.all(v))
		}
		return v, true, true
	}
	return val{}, true, false
}

// rbCaptures are the values a route block's parameters get: parts of the
// request path.
func rbCaptures(e *engine, c *callCtx, f *fn) []val {
	var out []val
	for _, p := range f.Params {
		if p.Name == "_1" || p.Name == "&" {
			out = append(out, val{})
			continue
		}
		out = append(out, rbSrc(e, c, "the route parameter \""+p.Name+"\"", "String"))
	}
	return out
}

func rbLastLine(f *fn) int {
	if n := len(f.Body); n > 0 && f.Body[n-1] != nil {
		return f.Body[n-1].Line
	}
	return f.Line
}

// rbStructured: a value a framework sends as JSON, not as a page.
func rbStructured(st *state, v val) bool {
	return v.typ == "Json" || st.h[v.o] != nil || numericType(v.typ) || v.typ == "Response"
}

// rbHTMLRoutes: route blocks whose return value is the page (Sinatra,
// Roda), unlike Grape's, which are serialized.
func rbHTMLRoutes(e *engine, fr *frame) bool {
	if fr.cls != nil {
		grape := rbAncestry(e, fr.cls, func(n string) bool { return strings.HasPrefix(n, "Grape") })
		return !grape && rbAncestry(e, fr.cls, func(n string) bool { return strings.HasPrefix(n, "Sinatra") || n == "Roda" })
	}
	return e.imports(fr.file, "sinatra")
}

// rbBare models calls with no receiver: Kernel, Rails controller helpers,
// Sinatra's DSL.
func rbBare(e *engine, c *callCtx, in []taint) (val, bool, bool) {
	st := c.st
	name := c.name
	a0 := c.arg(0)
	switch name {
	case "params":
		return val{t: e.origin(c.fr, c.x.Line, "params"), mod: rbParams, typ: "Params"}, true, false
	case "request":
		return val{mod: rbRequest}, true, false
	case "cookies":
		return val{t: e.origin(c.fr, c.x.Line, "cookies"), mod: rbCookies}, true, false
	case "session", "flash":
		return val{mod: rbSession}, true, false
	case "env":
		return val{mod: rbEnv}, true, false
	case "response":
		return val{mod: rbResponse}, true, false
	case "headers":
		return val{mod: rbRespHeaders}, true, false
	case "\x00sh":
		e.report(c, Command, st.all(a0))
		return val{typ: "String"}, true, false
	case "system", "exec", "spawn":
		rbShell(e, c, c.args)
		return val{typ: "boolean"}, true, false
	case "open":
		rbOpen(e, c)
		return val{}, true, false
	case "eval", "instance_eval", "class_eval", "module_eval":
		if a0.fn == nil {
			e.report(c, Code, st.all(a0))
		}
		return val{}, true, false
	case "send", "public_send", "__send__", "try", "try!", "method", "public_method", "const_get":
		if a0.fn == nil {
			e.report(c, Code, st.all(a0))
		}
		return val{}, true, false
	case "require", "load", "require_relative", "require_dependency":
		e.report(c, Code, st.all(a0))
		return val{}, true, false
	case "raw":
		e.report(c, XSS, in)
		return val{t: in, typ: rbSafe}, true, false
	case "render", "render_to_string":
		rbRender(e, c)
		return val{typ: "Response"}, true, false
	case "redirect_to", "redirect", "redirect!":
		rbRedirect(e, c, 0)
		return val{typ: "Response"}, true, false
	case "redirect_back", "redirect_back_or_to":
		return val{typ: "Response"}, true, false
	case "send_file":
		e.report(c, Path, st.all(a0))
		return val{typ: "Response"}, true, false
	case "send_data", "head", "status", "content_type", "attachment", "cache_control", "etag", "last_modified", "expires":
		return val{typ: "Response"}, true, false
	case "body":
		if len(c.args) > 0 && !rbStructured(st, a0) {
			e.report(c, XSS, st.all(a0))
		}
		return val{typ: "Response"}, true, false
	case "halt", "error":
		for _, a := range c.args {
			if a.fn == nil && !rbStructured(st, a) {
				e.report(c, XSS, st.all(a))
			}
		}
		return val{typ: "Response"}, true, false
	case "erb", "haml", "slim", "liquid", "markdown", "builder", "mustache", "json", "jbuilder", "rabl":
		return val{typ: "Response"}, true, false
	case "route":
		if blk := c.kw["&"]; blk.fn != nil {
			args := make([]val, len(blk.fn.f.Params))
			if len(args) > 0 {
				args[0] = val{mod: rbRequest}
			}
			e.handler(c, blk.fn, args)
			return val{}, true, true
		}
	case "before", "after", "helpers", "configure", "namespace", "loop", "not_found":
		if blk := c.kw["&"]; blk.fn != nil {
			e.handler(c, blk.fn, make([]val, len(blk.fn.f.Params)))
			return val{}, true, true
		}
	case "lambda", "proc":
		if blk := c.kw["&"]; blk.fn != nil {
			return blk, true, true
		}
	case "rand", "srand":
		return val{typ: "int"}, true, false
	case "format", "sprintf":
		v := val{t: joined(in), typ: "String"}
		if htmlText(a0.c) {
			v.typ = "Html"
		}
		return v, true, false
	case "Integer", "Float", "Rational", "Complex", "BigDecimal":
		return val{typ: "int"}, true, false
	case "String":
		return val{t: in, typ: "String"}, true, false
	case "URI":
		return val{t: in, typ: "URI"}, true, false
	case "Pathname":
		return val{t: in, typ: rbPathname}, true, false
	case "h", "html_escape", "sanitize", "strip_tags", "escape_javascript", "j", "escape_once", "strip_links", "html_escape_once":
		return val{t: cleaned(in, XSS), typ: "String"}, true, false
	case "u", "url_encode":
		return val{t: cleaned(in, XSS|Path|SSRF), typ: "String"}, true, false
	case "puts", "p", "print", "pp", "warn", "printf", "raise", "fail", "sleep", "at_exit", "attr_accessor", "attr_reader", "attr_writer", "include", "extend":
		return val{}, true, false
	case "binding":
		return val{typ: rbBinding}, true, false
	case "connection":
		return val{typ: rbConn}, true, false
	case "sanitize_sql", "sanitize_sql_array", "sanitize_sql_for_conditions", "sanitize_sql_for_order", "quote", "quote_string", "quote_value", "sanitize_sql_hash_for_assignment":
		if name == "sanitize_sql" && a0.c == nil && st.h[a0.o] == nil {
			return val{t: in, typ: "String"}, true, false // a plain string comes back as it is
		}
		return val{t: cleaned(in, SQL), typ: "String"}, true, false
	}
	if rbRouteVerbs[name] {
		if blk := c.kw["&"]; blk.fn != nil {
			v := e.handler(c, blk.fn, rbCaptures(e, c, blk.fn.f))
			if rbHTMLRoutes(e, c.fr) && !rbStructured(st, v) {
				e.report(&callCtx{fr: c.fr, st: st, x: &expr{Line: rbLastLine(blk.fn.f)}}, XSS, st.all(v))
			}
			return val{}, true, true
		}
	}
	// Route helpers build paths of this site.
	if strings.HasSuffix(name, "_path") || strings.HasSuffix(name, "_url") {
		return val{t: cleaned(in, Redirect|SSRF), typ: "String"}, true, false
	}
	// ActiveRecord query methods called on the model itself.
	if c.fr.cls != nil {
		if v, ok := rbAR(e, c, true); ok {
			return v, true, false
		}
	}
	return val{}, false, false
}

// rbRender: render inline: runs a template; render file:, template: and
// a computed name pick a file. render html: escapes text not marked safe.
func rbRender(e *engine, c *callCtx) {
	st := c.st
	if v, ok := c.kw["inline"]; ok {
		e.report(c, Code, st.all(v))
	}
	for _, k := range []string{"file", "template", "partial", "layout"} {
		if v, ok := c.kw[k]; ok {
			e.report(c, Path, st.all(v))
		}
	}
	if a := c.arg(0); len(c.args) > 0 && a.fn == nil {
		if o := st.h[a.o]; o == nil && e.classNamed(a.typ, c.fr.file) == nil {
			e.report(c, Path, st.all(a))
		}
	}
}

// rbRedirect: a redirect to text that came from the request, unless the
// text is a path of this site or the target is a record or route hash.
func rbRedirect(e *engine, c *callCtx, i int) {
	st := c.st
	a := c.arg(i)
	if len(c.args) <= i || a.fn != nil {
		return
	}
	if o := st.h[a.o]; o != nil && (o.k == oInst || o.k == oMap) {
		return
	}
	if a.typ != "" && a.typ != "String" && e.classNamed(a.typ, c.fr.file) != nil {
		return
	}
	if v, ok := c.kw["only_path"]; ok && v.c != nil && v.c.truth() {
		return
	}
	if rbSamePath(rbPrefix(rbArgExpr(c, i))) {
		return
	}
	e.report(c, Redirect, st.all(a))
}

// rbShell: one string runs in a shell; with several arguments, or an
// array, only the program (and the text after -c) can run commands.
func rbShell(e *engine, c *callCtx, args []val) {
	st := c.st
	var list []val
	for _, a := range args {
		if a.fn != nil {
			continue
		}
		if o := st.h[a.o]; o != nil && o.k == oMap {
			continue // environment or options
		}
		list = append(list, a)
	}
	if len(list) == 0 {
		return
	}
	if o := st.h[list[0].o]; o != nil && o.k == oList {
		if !o.ordered || len(o.list) == 0 {
			e.report(c, Command, st.all(list[0]))
			return
		}
		if len(list) == 1 {
			rbArgv(e, c, o.list)
			return
		}
		list = append([]val{o.list[0]}, list[1:]...) // [program, argv0]
	}
	if len(list) == 1 {
		e.report(c, Command, st.all(list[0]))
		return
	}
	rbArgv(e, c, list)
}

func rbArgv(e *engine, c *callCtx, list []val) {
	e.report(c, Command, c.st.all(list[0]))
	for i := 1; i < len(list); i++ {
		if p := list[i-1].c; p != nil && (p.text() == "-c" || p.text() == "-e" || strings.EqualFold(p.text(), "/c")) {
			e.report(c, Command, c.st.all(list[i]))
		}
	}
}

// rbOpen: Kernel#open runs a command when the text starts with "|", reads
// a URL with open-uri, and otherwise opens a file.
func rbOpen(e *engine, c *callCtx) {
	ts := c.st.all(c.arg(0))
	if len(ts) == 0 {
		return
	}
	p := rbPrefix(rbArgExpr(c, 0))
	switch {
	case strings.HasPrefix(p, "|"):
		e.report(c, Command, ts)
	case rbURLPrefix(p):
		e.report(c, SSRF, ts)
	case p != "":
		e.report(c, Path, ts)
	default:
		e.report(c, Command, ts)
	}
}

// rbSQL reports SQL text in a query method's first argument. A hash of
// conditions and the template of an array condition are safe.
func rbSQL(e *engine, c *callCtx) {
	st := c.st
	if len(c.args) == 0 {
		return
	}
	v := c.args[0]
	if v.fn != nil || v.typ == "Params" {
		return
	}
	if o := st.h[v.o]; o != nil {
		switch {
		case o.k == oMap || o.k == oInst:
			return
		case o.k == oList && o.ordered && len(o.list) > 0:
			v = o.list[0]
		}
	}
	e.report(c, SQL, st.all(v))
}

// rbAR models ActiveRecord queries: SQL text is a sink, and what a query
// returns comes from the database.
func rbAR(e *engine, c *callCtx, implicit bool) (val, bool) {
	name := c.name
	cls := rbClassOf(e, c)
	model := implicit || cls != nil || c.recv.typ == rbRelation || c.has && c.recv.o == 0 && rbModelConst(c.recv.mod)
	if c.has {
		if o := c.st.h[c.recv.o]; o != nil {
			return val{}, false // a list or a hash
		}
	}
	switch {
	case rbARAlways[name] || rbARChain[name] && model:
		rbSQL(e, c)
		if name == "count_by_sql" || name == "exists?" || name == "sum" || name == "average" || name == "minimum" || name == "maximum" || name == "calculate" {
			return val{typ: "int"}, true
		}
		if name == "update_all" || name == "delete_all" || name == "destroy_all" {
			return val{typ: "int"}, true
		}
		if name == "pluck" {
			return val{}, true
		}
		if (name == "find_by" || name == "find_by!") && cls != nil {
			return val{typ: cls.Name}, true
		}
		return val{typ: rbRelation}, true
	case model && rbFinders[name]:
		if cls != nil && (name == "find" || name == "first" || name == "last" || name == "take" || name == "first!" || name == "last!" || name == "find_sole_by" || name == "sole") {
			return val{typ: cls.Name}, true
		}
		return val{typ: rbRelation}, true
	case (cls != nil || c.has && c.recv.o == 0 && rbModelConst(c.recv.mod)) && (name == "new" || name == "create" || name == "create!" || name == "build" ||
		name == "find_or_create_by" || name == "find_or_initialize_by" || name == "find_or_create_by!" || name == "insert" || name == "upsert"):
		// A record built from what the caller passed in.
		t := simple(c.recv.mod)
		if cls != nil {
			t = cls.Name
		}
		v := val{o: e.alloc(c.st, &obj{k: oInst, keys: map[string]val{}, cls: cls}), typ: t}
		if ts := rbIn(c); len(ts) > 0 {
			c.st.edit(v.o).rest.t = ts
		}
		return v, true
	case model && (name == "connection" || name == "connection_pool"):
		return val{typ: rbConn}, true
	case model && (name == "sanitize_sql" || name == "sanitize_sql_array" || name == "sanitize_sql_for_conditions" || name == "sanitize_sql_for_order" || name == "sanitize" || name == "quote_value"):
		if name == "sanitize_sql" && c.arg(0).c == nil && c.st.h[c.arg(0).o] == nil {
			return val{t: rbIn(c), typ: "String"}, true
		}
		return val{t: cleaned(rbIn(c), SQL), typ: "String"}, true
	}
	return val{}, false
}

// rbLibConsts are library constants that are not models.
var rbLibConsts = map[string]bool{"IO": true, "File": true, "Dir": true, "Kernel": true, "Process": true, "Array": true, "Hash": true, "String": true, "Set": true,
	"JSON": true, "YAML": true, "Time": true, "Date": true, "DateTime": true, "Math": true, "ENV": true, "Struct": true, "Object": true, "Class": true, "Module": true,
	"Integer": true, "Float": true, "Rails": true, "URI": true, "Net": true, "CGI": true, "ERB": true, "Base64": true, "Digest": true, "OpenSSL": true,
	"SecureRandom": true, "Random": true, "Marshal": true, "Psych": true, "Open3": true, "PTY": true, "FileUtils": true, "Pathname": true, "Shellwords": true,
	"Thread": true, "Mutex": true, "Queue": true, "Logger": true, "Socket": true, "Comparable": true, "Enumerable": true, "Range": true, "Regexp": true,
	"Symbol": true, "Proc": true, "Method": true, "Benchmark": true, "Timeout": true, "Zlib": true, "Tempfile": true, "StringIO": true, "Sequel": true, "DB": true}

// rbModelConst: a plain constant that is likely an ActiveRecord model.
func rbModelConst(mod string) bool {
	if mod == "ApplicationRecord" || mod == "ActiveRecord.Base" {
		return true
	}
	return mod != "" && !strings.ContainsAny(mod, ".:") && mod[0] >= 'A' && mod[0] <= 'Z' && !rbLibConsts[mod]
}

// rbNamed models calls on library classes by their full name.
func rbNamed(e *engine, c *callCtx, in []taint) (val, bool, bool) {
	st := c.st
	full := c.full
	if full == "" || !c.has || c.recv.o != 0 {
		return val{}, false, false
	}
	a0 := c.arg(0)
	if s, ok := rbCleanCalls[full]; ok {
		if s == 0 {
			return val{t: in, typ: "String"}, true, false
		}
		return val{t: cleaned(in, s), typ: "String"}, true, false
	}
	if idx, ok := rbPathCalls[full]; ok {
		for i, a := range c.args {
			if a.fn == nil && (idx == nil || hasInt(idx, i)) {
				e.report(c, Path, st.all(a))
			}
		}
		switch c.name {
		case "read", "binread", "readlines":
			return val{typ: "String"}, true, false
		case "exist?", "exists?", "file?", "directory?":
			return val{typ: "boolean"}, true, false
		}
		return val{}, true, false
	}
	if strings.HasPrefix(full, "FileUtils.") && strings.Count(full, ".") == 1 {
		skip := 0
		switch c.name {
		case "chmod", "chmod_R":
			skip = 1
		case "chown", "chown_R":
			skip = 2
		}
		for i, a := range c.args {
			if o := st.h[a.o]; i >= skip && a.fn == nil && (o == nil || o.k != oMap) {
				e.report(c, Path, st.all(a))
			}
		}
		return val{}, true, false
	}
	if rbCommandCalls[full] {
		rbShell(e, c, c.args)
		return val{typ: "String"}, true, false
	}
	if rbDeserialize[full] {
		e.report(c, Deserialize, st.all(a0))
		if strings.HasSuffix(full, "_file") {
			e.report(c, Path, st.all(a0))
		}
		return val{}, true, false
	}
	switch full {
	case "Kernel.eval":
		e.report(c, Code, st.all(a0))
		return val{}, true, false
	case "Kernel.open":
		rbOpen(e, c)
		return val{}, true, false
	case "Kernel.rand", "Random.rand", "Random.bytes", "Random.random_number", "Random.new", "SecureRandom.hex", "SecureRandom.uuid",
		"SecureRandom.random_number", "SecureRandom.base64", "SecureRandom.urlsafe_base64", "SecureRandom.alphanumeric", "SecureRandom.random_bytes":
		return val{typ: "String"}, true, false
	case "IO.popen":
		for _, a := range c.args {
			if o := st.h[a.o]; a.fn == nil && (o == nil || o.k != oMap) {
				rbShell(e, c, []val{a})
				break
			}
		}
		return val{typ: "IO"}, true, false
	case "Oj.load":
		if m := c.kw["mode"]; m.c == nil || !rbSafeOj(m.c.text()) {
			e.report(c, Deserialize, st.all(a0))
		}
		return val{}, true, false
	case "JSON.parse", "JSON.parse!", "Oj.safe_load", "YAML.safe_load", "Psych.safe_load", "YAML.safe_load_file", "MultiJson.load":
		if v := c.kw["create_additions"]; v.c != nil && v.c.truth() {
			e.report(c, Deserialize, st.all(a0))
		}
		return val{t: in}, true, false
	case "JSON.generate", "JSON.dump", "JSON.pretty_generate", "Oj.dump", "ActiveSupport.JSON.encode":
		return val{t: cleaned(in, XSS), typ: "Json"}, true, false
	case "ERB.new", "Erubi.Engine.new", "Erubis.Eruby.new", "Haml.Engine.new", "Tilt.ERBTemplate.new", "Slim.Template.new":
		e.report(c, Code, st.all(a0))
		return val{typ: "Template"}, true, false
	case "Liquid.Template.parse", "Mustache.render":
		return val{typ: "Template"}, true, false
	case "Arel.sql", "Sequel.lit", "Sequel.expr":
		e.report(c, SQL, st.all(a0))
		return val{t: cleaned(in, SQL), typ: "String"}, true, false
	case "URI.open", "OpenURI.open_uri":
		e.report(c, SSRF, st.all(a0))
		return val{typ: "IO"}, true, false
	case "URI.parse", "URI.join", "URI.Generic.build", "URI.HTTP.build", "URI.HTTPS.build", "Addressable.URI.parse":
		return val{t: in, typ: "URI"}, true, false
	case "Net.HTTP.get", "Net.HTTP.get_response", "Net.HTTP.get_print", "Net.HTTP.post", "Net.HTTP.post_form", "Net.HTTP.start", "Net.HTTP.new", "Net.HTTP.put":
		e.report(c, SSRF, st.all(a0))
		if c.name == "new" || c.name == "start" {
			return val{typ: rbHTTP}, true, false
		}
		return val{typ: "String"}, true, false
	case "Faraday.new", "Excon.new", "RestClient.Resource.new", "HTTPClient.new", "Typhoeus.Request.new", "Curl.Easy.new", "Curl.Easy.perform", "HTTPX.with":
		if u, ok := c.kw["url"]; ok {
			e.report(c, SSRF, st.all(u))
		} else if a0.fn == nil && a0.c == nil && len(c.args) > 0 && st.h[a0.o] == nil {
			e.report(c, SSRF, st.all(a0))
		}
		return val{typ: rbHTTP}, true, false
	case "RestClient.Request.execute", "RestClient.Request.new":
		e.report(c, SSRF, st.all(c.kw["url"]))
		return val{}, true, false
	case "HTTP.request":
		e.report(c, SSRF, st.all(c.arg(1)))
		return val{}, true, false
	case "Rack.Request.new", "ActionDispatch.Request.new", "Sinatra.Request.new", "Hanami.Action.Request.new":
		return val{mod: rbRequest}, true, false
	case "Rack.Response.new", "ActionDispatch.Response.new":
		if len(c.args) > 0 && !rbStructured(st, a0) || st.h[a0.o] != nil && st.h[a0.o].k == oList {
			e.report(c, XSS, st.all(a0))
		}
		return val{mod: rbResponse}, true, false
	case "Pathname.new":
		return val{t: in, typ: rbPathname}, true, false
	case "Rails.root", "Rails.public_path", "Pathname.pwd", "Dir.pwd", "Dir.tmpdir", "Rails.application.root":
		return val{typ: rbPathname}, true, false
	case "File.join":
		return val{t: joined(in), typ: "String"}, true, false
	case "File.dirname":
		return val{t: in, typ: "String"}, true, false
	case "File.expand_path", "File.realpath", "File.absolute_path", "File.realdirpath":
		return val{t: in, typ: "ResolvedPath"}, true, false
	case "PG.connect", "PG.Connection.new", "PG.Connection.open", "PG.Connection.connect", "Mysql2.Client.new", "SQLite3.Database.new", "SQLite3.Database.open",
		"ActiveRecord.Base.connection", "ApplicationRecord.connection", "Sequel.connect", "Sequel.sqlite", "Sequel.postgres", "Sequel.mysql2", "Sequel.connect!":
		if strings.HasPrefix(full, "Sequel.") {
			return val{typ: "rb:sequel"}, true, false
		}
		return val{typ: rbConn}, true, false
	case "Proc.new":
		if blk := c.kw["&"]; blk.fn != nil {
			return blk, true, true
		}
	case "Object.const_get", "Kernel.const_get", "Module.const_get", "Class.const_get", "ActiveSupport.Inflector.constantize", "ActiveSupport.Inflector.safe_constantize":
		e.report(c, Code, st.all(a0))
		return val{}, true, false
	}
	// HTTParty.get(url), RestClient.post(url, ...), HTTP.get(url), ...
	if root := full[:strings.IndexByte(full+".", '.')]; rbHTTPClients[root] && strings.Count(full, ".") == 1 {
		if rbHTTPVerbs[c.name] || c.name == "request" && root != "HTTP" {
			rbURL(e, c, 0)
			return val{typ: "String"}, true, false
		}
		// HTTP.headers(...).get(url): the client is configured first.
		return val{typ: rbHTTP}, true, false
	}
	if c.recv.mod == "DB" {
		switch c.name {
		case "run", "fetch", "execute", "execute_ddl", "execute_dui", "execute_insert", "<<":
			e.report(c, SQL, st.all(a0))
			return val{typ: rbRelation}, true, false
		case "from":
			return val{typ: rbRelation}, true, false
		}
	}
	return val{}, false, false
}

func rbSafeOj(m string) bool {
	switch m {
	case "strict", "compat", "null", "json", "rails", "wab", "custom":
		return true
	}
	return false
}

// rbURL reports a URL argument unless it is a path below a fixed base.
func rbURL(e *engine, c *callCtx, i int) {
	if rbSamePath(rbPrefix(rbArgExpr(c, i))) {
		return
	}
	e.report(c, SSRF, c.st.all(c.arg(i)))
}

// rbTyped models calls on values whose type the model knows.
func rbTyped(e *engine, c *callCtx, in []taint) (val, bool) {
	st := c.st
	if !c.has {
		return val{}, false
	}
	a0 := c.arg(0)
	recvT := st.all(c.recv)
	switch c.recv.typ {
	case rbConn, "rb:sequel":
		switch c.name {
		case "execute", "exec_query", "select_all", "select_value", "select_values", "select_rows", "select_one", "exec_update", "exec_delete", "exec_insert",
			"exec", "exec_params", "async_exec", "query", "execute2", "execute_batch", "get_first_row", "get_first_value", "run", "fetch", "insert", "update", "delete", "prepare":
			e.report(c, SQL, st.all(a0))
			return val{typ: rbRelation}, true
		case "quote", "quote_string", "escape", "escape_string", "escape_literal", "escape_identifier", "quote_ident", "literal":
			return val{t: cleaned(in, SQL), typ: "String"}, true
		case "transaction", "synchronize", "with_connection":
			return val{}, false
		}
		return val{}, true
	case rbPathname, "ResolvedPath":
		switch c.name {
		case "read", "binread", "readlines", "write", "binwrite", "open", "delete", "unlink", "rmtree", "each_line", "children", "entries", "rename",
			"mkdir", "mkpath", "rmdir", "make_symlink", "opendir", "exist?", "file?", "directory?", "size", "foreach", "truncate", "each_child", "glob":
			e.report(c, Path, recvT)
			if c.name == "read" || c.name == "binread" {
				return val{typ: "String"}, true
			}
			return val{}, true
		case "join":
			return val{t: unionT(recvT, joined(in)), typ: rbPathname}, true
		case "expand_path", "realpath", "cleanpath", "realdirpath":
			return val{t: recvT, typ: "ResolvedPath"}, true
		case "to_s", "to_path", "to_str":
			return val{t: recvT, typ: c.recv.typ}, true
		case "basename", "extname":
			return val{t: cleaned(recvT, Path), typ: "String"}, true
		case "dirname", "parent", "relative_path_from", "sub_ext", "sub":
			return val{t: recvT, typ: rbPathname}, true
		case "startswith", "start_with?":
			return val{typ: "boolean"}, true
		}
	case "URI":
		switch c.name {
		case "open", "read":
			e.report(c, SSRF, recvT)
			return val{typ: "String"}, true
		case "to_s", "normalize":
			return val{t: recvT, typ: "URI"}, true
		}
	case rbHTTP:
		if rbHTTPVerbs[c.name] || c.name == "request" || c.name == "run" && len(c.args) > 0 {
			rbURL(e, c, 0)
			return val{typ: "String"}, true
		}
		return val{typ: rbHTTP}, true
	case rbBinding:
		if c.name == "eval" || c.name == "local_variable_set" {
			e.report(c, Code, st.all(a0))
			return val{}, true
		}
	case "Template":
		return val{typ: "String"}, true
	}
	return val{}, false
}

// rbMethod models methods by name on any receiver: conversions, escaping,
// dynamic dispatch, marking text as HTML.
func rbMethod(e *engine, c *callCtx, in []taint) (val, bool) {
	st := c.st
	a0 := c.arg(0)
	var recvT []taint
	if c.has {
		recvT = st.all(c.recv)
	}
	switch c.name {
	case "to_i", "to_f", "to_r", "to_c", "to_d", "to_int", "hash", "size", "length", "count", "bytesize", "ord", "object_id", "to_bool":
		return val{typ: "int"}, true
	case "to_s", "to_str", "freeze", "dup", "clone", "itself", "presence", "to_sym", "inspect", "dump", "html_safe?", "force_encoding", "encode", "b", "scrub", "unicode_normalize":
		if c.name == "html_safe?" {
			return val{typ: "boolean"}, true
		}
		v := c.recv
		v.t = recvT
		if st.h[v.o] == nil {
			v.o = 0
		}
		return v, true
	case "to_json", "as_json":
		return val{t: cleaned(unionT(recvT, in), XSS), typ: "Json"}, true
	case "html_safe":
		e.report(c, XSS, recvT)
		return val{t: recvT, typ: rbSafe}, true
	case "constantize", "safe_constantize":
		e.report(c, Code, recvT)
		return val{}, true
	case "send", "public_send", "__send__", "try", "try!", "method", "public_method", "const_get", "instance_variable_get", "define_method":
		if a0.fn == nil && len(c.args) > 0 {
			e.report(c, Code, st.all(a0))
		}
		e.callbacks(c)
		return val{t: recvT}, true
	case "instance_eval", "class_eval", "module_eval", "class_exec":
		if a0.fn == nil && len(c.args) > 0 {
			e.report(c, Code, st.all(a0))
		}
		e.callbacks(c)
		return val{}, true
	case "shellescape":
		return val{t: cleaned(recvT, Command), typ: "String"}, true
	case "shelljoin":
		return val{t: cleaned(recvT, Command), typ: "String"}, true
	case "parameterize":
		return val{typ: "String"}, true // only letters, digits, - and _ are left
	case "call", "yield", "===", "()":
		if c.recv.fn != nil && c.recv.fn.f != nil {
			args := c.args
			if blk, ok := c.kw["&"]; ok && len(args) > 0 && args[len(args)-1].fn == blk.fn {
				args = args[:len(args)-1]
			}
			return e.apply(c, c.recv.fn, args), true
		}
	case "gsub", "sub", "gsub!", "sub!", "tr", "delete", "tr_s":
		if c.name == "delete" && st.h[c.recv.o] != nil {
			break
		}
		if a := a0.c; a != nil && a.k == 's' {
			var s Sink
			switch {
			case c.name == "delete":
				s = replaced("["+a.s+"]", "", true)
			case c.name == "tr" || c.name == "tr_s":
				if b := c.arg(1).c; b != nil && strings.HasPrefix(a.s, "^") {
					s = replaced("["+a.s+"]", b.text(), true)
				}
			default:
				if b := c.arg(1).c; b != nil {
					s = replaced(a.s, b.text(), rbArgExpr(c, 0) != nil && rbArgExpr(c, 0).T == "re")
				}
			}
			if s != 0 {
				v := val{t: cleaned(unionT(recvT, in), s), typ: "String"}
				if x := c.x.X; strings.HasSuffix(c.name, "!") && x != nil && x.K == eName {
					if _, ok := st.v[x.S]; ok {
						st.v[x.S] = v
					}
				}
				return v, true
			}
		}
	case "<<", "push", "append", "unshift", "prepend", "concat":
		if o := st.h[c.recv.o]; o != nil && (o.k == oList || o.k == oBuilder) {
			cc := *c
			switch c.name {
			case "<<", "push", "append":
				cc.name = "add"
			case "unshift", "prepend":
				cc.name = "addFirst"
			case "concat":
				cc.name = "addAll"
			}
			if _, ok := e.container(&cc); ok {
				return c.recv, true
			}
		}
		if c.name == "<<" || c.name == "concat" || c.name == "prepend" {
			if c.x.X != nil && len(in) > 0 {
				e.taintExpr(c, c.x.X, in)
			}
			return val{t: joined(unionT(recvT, in)), typ: "String"}, true
		}
	case "shift", "pop":
		if o := st.h[c.recv.o]; o != nil && o.k == oList {
			cc := *c
			if c.name == "shift" {
				cc.name = "removeFirst"
			} else {
				cc.name = "removeLast"
			}
			return e.container(&cc)
		}
	case "fetch", "dig", "values_at", "store":
		if o := st.h[c.recv.o]; o != nil && o.k == oMap {
			cc := *c
			if c.name == "store" {
				cc.name = "put"
			} else {
				cc.name = "get"
			}
			return e.container(&cc)
		}
	case "join":
		if c.has {
			v := val{t: joined(unionT(recvT, in)), typ: "String"}
			if o := st.h[c.recv.o]; o != nil {
				for _, x := range o.list {
					if x.typ == "Html" || htmlText(x.c) {
						v.typ = "Html"
					}
				}
			}
			return v, true
		}
	case "sanitize_sql_array", "sanitize_sql_for_conditions", "sanitize_sql_for_order", "sanitize_sql_hash_for_assignment", "quote_value", "sanitize_sql":
		if c.name == "sanitize_sql" && a0.c == nil && st.h[a0.o] == nil {
			return val{t: in, typ: "String"}, true // a plain string comes back as it is
		}
		return val{t: cleaned(in, SQL), typ: "String"}, true
	case "digest", "hexdigest", "base64digest", "uuid", "hex", "urlsafe_base64":
		return val{typ: "String"}, true
	case "tap":
		e.callbacks(c)
		return c.recv, true
	case "class":
		if c.recv.typ != "" {
			return val{mod: c.recv.typ}, true
		}
	}
	return val{}, false
}

// rbWeak reports weak hashes, ciphers and random numbers by the name used.
func rbWeak(e *engine, c *callCtx) {
	full := c.full
	switch {
	case c.x.X == nil && c.name == "rand" && len(c.args) <= 1:
		e.flag(c, WeakRandom, "rand()")
	case full == "Kernel.rand" || full == "Random.rand" || full == "Random.bytes":
		e.flag(c, WeakRandom, full+"()")
	case strings.HasPrefix(full, "Digest.MD5.") || strings.HasPrefix(full, "OpenSSL.Digest.MD5."):
		e.flag(c, WeakHash, "MD5")
	case strings.HasPrefix(full, "Digest.SHA1.") || strings.HasPrefix(full, "OpenSSL.Digest.SHA1."):
		e.flag(c, WeakHash, "SHA1")
	case full == "OpenSSL.Digest.new" || full == "OpenSSL.Digest.digest" || full == "OpenSSL.Digest.hexdigest":
		if k := c.arg(0).c; k != nil && weakHash(k.text()) {
			e.flag(c, WeakHash, k.text())
		}
	case full == "OpenSSL.Cipher.new" || full == "OpenSSL.Cipher.Cipher.new":
		if k := c.arg(0).c; k != nil && rbWeakCipher(k.text()) {
			e.flag(c, WeakCipher, k.text())
		}
	case c.name == "new" && (strings.HasPrefix(full, "OpenSSL.Cipher.DES") || strings.HasPrefix(full, "OpenSSL.Cipher.RC4") || strings.HasPrefix(full, "OpenSSL.Cipher.RC2") ||
		strings.HasPrefix(full, "OpenSSL.Cipher.BF") || strings.HasPrefix(full, "OpenSSL.Cipher.Blowfish") || strings.HasPrefix(full, "OpenSSL.Cipher.CAST5")):
		e.flag(c, WeakCipher, strings.TrimSuffix(full, ".new"))
	case c.name == "new" && strings.HasPrefix(full, "OpenSSL.Cipher.AES"):
		for _, a := range c.args {
			if a.c != nil && strings.EqualFold(a.c.text(), "ecb") {
				e.flag(c, WeakCipher, "AES in ECB mode")
			}
		}
	}
}

func rbWeakCipher(a string) bool {
	s := strings.ToLower(a)
	for _, p := range []string{"des", "rc4", "rc2", "bf", "blowfish", "cast"} {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return strings.Contains(s, "-ecb")
}
