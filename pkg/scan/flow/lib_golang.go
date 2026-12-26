// Copyright 2026 Codefreex. Licensed under the Apache License, Version 2.0.

package flow

import (
	"strings"
)

func init() {
	registerLang(&language{name: "go", exts: []string{".go"}, parse: goParse, self: true, loose: true, modules: goModules, pkg: true,
		lib: goLib, member: goMember, index: goIndex, param: goParam, entry: goEntry, reads: goReads, ret: goRet, store: goStore})
}

// goParse reads a .go file; test files are left out.
func goParse(path, src string) *file {
	if strings.HasSuffix(path, "_test.go") {
		return nil
	}
	return parseGolang(path, src)
}

// goModules names a Go file by its folder, as packages are folders.
func goModules(f *file) []string { return dirModules(f) }

// Module-like values for the objects a web framework hands a handler.
const (
	goReq   = "go:req"   // *http.Request
	goResp  = "go:resp"  // http.ResponseWriter
	goGin   = "go:gin"   // *gin.Context
	goEcho  = "go:echo"  // echo.Context
	goFiber = "go:fiber" // *fiber.Ctx
)

// goHandlerTypes are parameter types that make a function a request
// handler.
var goHandlerTypes = map[string]bool{"net/http.Request": true, "net/http.ResponseWriter": true, "gin.Context": true, "echo.Context": true,
	"fiber.Ctx": true, "httprouter.Params": true}

func goHandlerFn(f *fn) bool {
	if f == nil {
		return false
	}
	for _, p := range f.Params {
		if goHandlerTypes[p.T] {
			return true
		}
	}
	return false
}

// goParamVal gives parameter i of a handler: the request, the response,
// the framework's context.
func goParamVal(e *engine, fr *frame, f *fn, i int) (val, bool) {
	switch p := f.Params[i]; p.T {
	case "net/http.Request":
		return val{mod: goReq, typ: p.T}, true
	case "net/http.ResponseWriter":
		return val{mod: goResp, typ: p.T}, true
	case "gin.Context":
		return val{mod: goGin, typ: p.T}, true
	case "echo.Context":
		return val{mod: goEcho, typ: p.T}, true
	case "fiber.Ctx":
		return val{mod: goFiber, typ: p.T}, true
	case "httprouter.Params":
		return val{t: e.origin(fr, f.Line, "httprouter.Params"), typ: p.T}, true
	}
	return val{}, false
}

func goParam(e *engine, fr *frame, f *fn, i int) (val, bool) { return goParamVal(e, fr, f, i) }

// goArgs are the values a handler closure runs with.
func goArgs(e *engine, fr *frame, f *fn) []val {
	out := make([]val, len(f.Params))
	for i, p := range f.Params {
		if v, ok := goParamVal(e, fr, f, i); ok {
			out[i] = v
		} else {
			out[i] = val{typ: p.T}
		}
	}
	return out
}

var goWeakPkgs = map[string]bool{"crypto/md5": true, "crypto/sha1": true, "crypto/des": true, "crypto/rc4": true}

var goRandFuncs = map[string]bool{"Int": true, "Intn": true, "Int31": true, "Int31n": true, "Int63": true, "Int63n": true, "Uint32": true, "Uint64": true,
	"Float32": true, "Float64": true, "Read": true, "N": true, "IntN": true, "Int32": true, "Int32N": true, "Int64": true, "Int64N": true,
	"Uint32N": true, "Uint64N": true, "UintN": true, "Uint": true}

// goEntry: handlers, functions that register handler closures, and
// functions that use a weak algorithm are followed on their own.
func goEntry(e *engine, f *fn) bool {
	if goHandlerFn(f) {
		return true
	}
	hit := false
	walkStmts(f.Body, func(x *expr) {
		if hit {
			return
		}
		switch {
		case x.K == eLambda && goHandlerFn(x.Fn):
			hit = true
		case x.K == eCall && x.X != nil && x.X.K == eName:
			p := f.File.Imports[x.X.S]
			hit = goWeakPkgs[p] || (p == "math/rand" || p == "math/rand/v2") && goRandFuncs[x.S]
		}
	}, nil)
	return hit
}

var goReadCalls = map[string]bool{"FormValue": true, "PostFormValue": true, "FormFile": true, "Cookie": true, "Cookies": true, "Referer": true,
	"UserAgent": true, "PathValue": true, "DefaultQuery": true, "QueryArray": true, "QueryMap": true, "GetQuery": true, "Param": true,
	"PostForm": true, "DefaultPostForm": true, "GetHeader": true, "GetRawData": true, "QueryParam": true, "QueryParams": true, "FormParams": true,
	"BodyParser": true, "QueryParser": true, "ByName": true, "Vars": true, "URLParam": true, "ShouldBind": true, "ShouldBindJSON": true,
	"ShouldBindQuery": true, "ShouldBindUri": true, "Bind": true, "BindJSON": true, "Params": true, "Query": true}

var goReadFields = map[string]bool{"URL": true, "Form": true, "PostForm": true, "Header": true, "Body": true, "RequestURI": true, "MultipartForm": true}

// goReads: a call or field that reads request data, for the quick look
// into callees.
func goReads(f *file, x *expr) bool {
	switch x.K {
	case eCall:
		return x.X != nil && goReadCalls[x.S]
	case eField:
		return goReadFields[x.S] && x.X != nil && x.X.K == eName
	}
	return false
}

// goRet runs a handler closure that a function returns
// ("func (s *Server) handleX() http.HandlerFunc { return func(w, r) {...} }").
func goRet(e *engine, fr *frame, st *state, v val, s *stmt) {
	if v.fn != nil && goHandlerFn(v.fn.f) {
		c := &callCtx{fr: fr, st: st, x: &expr{Line: s.Line}}
		e.handler(c, v.fn, goArgs(e, fr, v.fn.f))
	}
}

// goIndex: an entry of url.Values or http.Header is a list of strings; of
// mux.Vars, a string.
func goIndex(e *engine, fr *frame, b, k val, x *expr) (val, bool) {
	if b.o != 0 {
		return val{}, false
	}
	switch b.typ {
	case "net/url.Values", "net/http.Header":
		return val{t: b.t, typ: "String[]"}, true
	case "Map":
		if len(b.t) > 0 {
			return val{t: b.t, typ: "String"}, true
		}
	}
	return val{}, false
}

// goStore: w.Header()["Content-Type"] = []string{...}.
func goStore(e *engine, fr *frame, st *state, b, k, v val, x *expr) {
	if b.mod != goResp+".Header" || k.c == nil {
		return
	}
	c := &callCtx{fr: fr, st: st, x: x}
	goHeader(e, c, k.c.text(), e.element(st, v, kInt(0)))
}

// goHeader records a response header: the content type, or a redirect.
func goHeader(e *engine, c *callCtx, name string, v val) {
	switch strings.ToLower(name) {
	case "content-type":
		c.st.v[ctKey] = v
	case "location":
		e.report(c, Redirect, c.st.all(v))
	}
}

func goSrc(e *engine, c *callCtx, name string) val {
	return val{t: e.origin(c.fr, c.x.Line, name), typ: "String"}
}

// goMember reads a field of a request object or a package variable of
// another package of the project.
func goMember(e *engine, fr *frame, full string, x *expr) (val, bool) {
	src := func(name, typ string) (val, bool) {
		return val{t: e.origin(fr, x.Line, name), typ: typ}, true
	}
	switch full {
	case goReq + ".URL":
		return val{mod: goReq + ".URL"}, true
	case goReq + ".Form", goReq + ".PostForm":
		return src("r."+x.S, "net/url.Values")
	case goReq + ".Header", goReq + ".Trailer":
		return src("r."+x.S, "net/http.Header")
	case goReq + ".Body":
		return src("r.Body", "io.ReadCloser")
	case goReq + ".MultipartForm", goReq + ".RequestURI", goReq + ".Host":
		return src("r."+x.S, "")
	case goGin + ".Request":
		return val{mod: goReq}, true
	case goGin + ".Writer":
		return val{mod: goResp}, true
	case goGin + ".Params":
		return src("c.Params", "")
	}
	if strings.HasPrefix(full, goReq+".URL.") {
		switch x.S {
		case "Path", "RawPath", "RawQuery", "Fragment", "RawFragment", "Opaque", "Host", "User", "Scheme":
			return src("r.URL."+x.S, "String")
		}
		return val{}, true
	}
	if strings.HasPrefix(full, "go:") {
		return val{}, true
	}
	if p, name := goImportOf(fr.file, full); p != "" && !strings.Contains(name, ".") {
		for _, f := range goPkg(e, p) {
			if v, ok := e.moduleVars(f)[name]; ok {
				return v, true
			}
		}
	}
	return val{}, false
}

// goImportOf splits a dotted callee name into the import path it starts
// with and the rest.
func goImportOf(f *file, full string) (string, string) {
	best := ""
	for _, p := range f.Imports {
		if len(p) > len(best) && strings.HasPrefix(full, p+".") {
			best = p
		}
	}
	if best == "" {
		return "", ""
	}
	return best, full[len(best)+1:]
}

// goPkg returns the files of a package of this project by import path.
func goPkg(e *engine, p string) []*file {
	if goLibPath(p) {
		return nil
	}
	var out []*file
	for _, f := range e.findModule(p, "/") {
		if f.Lang == "go" {
			out = append(out, f)
		}
	}
	return out
}

// goKeyOf is the readable name of a library callee: "net/http.Redirect",
// "gin.Default" for "github.com/gin-gonic/gin.Default".
func goKeyOf(f *file, full string) string {
	if full == "" || strings.HasPrefix(full, "go:") {
		return full
	}
	if p, rest := goImportOf(f, full); p != "" {
		return goLibKey(p) + "." + rest
	}
	return full
}

// ------------------------------------------------------------------ calls

func goLib(e *engine, c *callCtx) val {
	if strings.HasPrefix(c.full, "\x00") {
		return goInternal(e, c)
	}
	goFixRecv(e, c)
	if v, ok := goProject(e, c); ok {
		return v
	}
	switch c.name {
	case "matches", "startsWith", "contains", "containsKey", "equalsIgnoreCase":
		// Checks the parser rewrote (strings.HasPrefix, MatchString, ...).
		if c.recv.c != nil && c.recv.c.k == 's' {
			if k, t := stringMethod(c); k != nil {
				return val{c: k, typ: t}
			}
		}
		return val{typ: "boolean"}
	}
	key := goKeyOf(c.fr.file, c.full)
	handled := goHandlers(e, c)
	goSinks(e, c, key)
	if v, ok := goModel(e, c, key); ok {
		return v
	}
	return goDefault(e, c, handled)
}

// goFixRecv: a receiver named by a package variable of another file of the
// same package ("db.Query(...)" with "var db *sql.DB" elsewhere).
func goFixRecv(e *engine, c *callCtx) {
	if !c.has || c.recv.mod == "" || c.recv.o != 0 || strings.ContainsAny(c.recv.mod, ":/") {
		return
	}
	parts := strings.Split(c.recv.mod, ".")
	if _, ok := c.fr.file.Imports[parts[0]]; ok {
		return
	}
	if _, ok := e.lookup(c.fr, c.st, parts[0]); ok {
		return
	}
	for _, f := range e.pkgFiles(c.fr.file) {
		v, ok := e.moduleVars(f)[parts[0]]
		if !ok {
			continue
		}
		for _, p := range parts[1:] {
			w, found := val{}, false
			if cls := e.classNamed(v.typ, f); cls != nil {
				w, found = e.fieldVal(c.fr, c.st, cls, p, 0)
			}
			if !found {
				w = val{}
			}
			w.t = unionT(w.t, v.t)
			v = w
		}
		c.recv, c.typ, c.full = v, v.typ, ""
		return
	}
}

// goProject follows calls into project code that the shared resolution
// does not find: a function of another package by import path, a method
// declared in another file than its type, a promoted method of an
// embedded type, and a method called through an interface.
func goProject(e *engine, c *callCtx) (val, bool) {
	fr := c.fr
	if c.full != "" && !c.has {
		if p, name := goImportOf(fr.file, c.full); p != "" && !strings.Contains(name, ".") {
			for _, f := range goPkg(e, p) {
				for _, s := range f.Top {
					if s.K == sDef && s.Fn.Name == name && s.Fn.Cls == nil {
						return e.invoke(c, s.Fn, val{}), true
					}
				}
			}
		}
	}
	if !c.has || c.recv.typ == "" || c.recv.mod != "" {
		return val{}, false
	}
	fs := goMethods(e, fr.file, c.recv.typ, c.name, len(e.argTaint(c)) > 0 || len(c.st.all(c.recv)) > 0)
	if len(fs) == 0 {
		return val{}, false
	}
	out := e.invoke(c, fs[0], c.recv)
	for _, f := range fs[1:] {
		out = e.joinVal(c.st, out, e.invoke(c, f, c.recv))
	}
	return out, true
}

// goMethods finds the methods named name of type typ; for an interface,
// the methods of that name in the project (up to four).
func goMethods(e *engine, from *file, typ, name string, dispatch bool) []*fn {
	var out []*fn
	seen := map[string]bool{}
	var find func(typ string, d int) *fn
	find = func(typ string, d int) *fn {
		if typ == "" || seen[typ] || d > 4 {
			return nil
		}
		seen[typ] = true
		var files []*file
		for _, cls := range e.classes[typ] {
			if cls.File.Lang != "go" {
				continue
			}
			if cls.Iface {
				if dispatch && d == 0 {
					out = append(out, goImplementations(e, name)...)
				}
				continue
			}
			for _, f := range cls.Fns {
				if f.Name == name {
					return f
				}
			}
			files = append(files, e.pkgFiles(cls.File)...)
		}
		if len(files) == 0 {
			files = e.pkgFiles(from)
		}
		for _, f := range files {
			for _, s := range f.Top {
				if s.K == sDef && s.Fn.Cls != nil && s.Fn.Cls.Name == typ && s.Fn.Name == name {
					return s.Fn
				}
			}
		}
		for _, cls := range e.classes[typ] {
			if cls.File.Lang != "go" || cls.Iface {
				continue
			}
			for _, emb := range append([]string{cls.Super}, cls.Ifaces...) {
				if f := find(emb, d+1); f != nil {
					return f
				}
			}
		}
		return nil
	}
	if f := find(typ, 0); f != nil {
		return []*fn{f}
	}
	return out
}

// goImplementations are the project's methods with a name, for a call
// through an interface.
func goImplementations(e *engine, name string) []*fn {
	var out []*fn
	for _, f := range e.files {
		if f.Lang != "go" {
			continue
		}
		for _, cls := range f.Classes {
			if cls.Iface {
				continue
			}
			for _, m := range cls.Fns {
				if m.Name == name && len(m.Body) > 0 && len(out) < 4 {
					out = append(out, m)
				}
			}
		}
		for _, s := range f.Top {
			if s.K == sDef && s.Fn.Cls != nil && s.Fn.Name == name && len(s.Fn.Body) > 0 && len(out) < 4 {
				out = append(out, s.Fn)
			}
		}
	}
	return out
}

// goHandlers runs handler closures handed to a router.
func goHandlers(e *engine, c *callCtx) bool {
	ran := false
	for _, a := range c.args {
		if a.fn != nil && a.fn.f != nil && goHandlerFn(a.fn.f) {
			e.handler(c, a.fn, goArgs(e, c.fr, a.fn.f))
			ran = true
		}
	}
	return ran
}

func goLowerFirst(s string) string {
	if s == "" || s[0] < 'A' || s[0] > 'Z' {
		return s
	}
	return string(s[0]+'a'-'A') + s[1:]
}

// goDefault: a library call the model does not know. What goes in comes
// out, and a method that writes ("sb.WriteString(x)") taints its receiver.
func goDefault(e *engine, c *callCtx, handled bool) val {
	in := e.argTaint(c)
	if c.has && len(in) > 0 && mutator(goLowerFirst(c.name)) {
		goTaint(e, c, c.x.X, in)
	}
	if n := goLowerFirst(c.name); quietResult(n) || n == "cap" {
		return val{typ: "boolean"}
	}
	cc := *c
	if handled {
		cc.args = append([]val(nil), c.args...)
		for i := range cc.args {
			if cc.args[i].fn != nil && goHandlerFn(cc.args[i].fn.f) {
				cc.args[i].fn = nil
			}
		}
	}
	v := e.unknown(&cc)
	v.typ = ""
	return v
}

// goTaint adds taint to what an argument expression names: "&v" filled by
// a decoder, "&sb" written by fmt.Fprintf.
func goTaint(e *engine, c *callCtx, x *expr, ts []taint) {
	for x != nil && x.K == eCond && (x.S == "&" || x.S == "*" || x.S == "...") {
		x = x.Y
	}
	if x == nil || len(ts) == 0 {
		return
	}
	st := c.st
	switch x.K {
	case eName:
		v, ok := st.v[x.S]
		if !ok {
			v = c.fr.env[x.S]
		}
		if st.h[v.o] != nil {
			n := st.edit(v.o)
			n.rest.t = unionT(n.rest.t, ts)
			for k, kv := range n.keys {
				kv.t, kv.c = unionT(kv.t, ts), nil
				n.keys[k] = kv
			}
		}
		v.t, v.c = unionT(v.t, ts), nil
		st.v[x.S] = v
	case eField:
		b := e.eval(c.fr, st, x.X)
		if st.h[b.o] != nil {
			n := st.edit(b.o)
			if n.keys == nil {
				n.keys = map[string]val{}
			}
			kv := n.keys[x.S]
			kv.t, kv.c = unionT(kv.t, ts), nil
			n.keys[x.S] = kv
		}
	}
}

// ------------------------------------------------------------- internals

func goInternal(e *engine, c *callCtx) val {
	st := c.st
	num := func(i int) int64 {
		if a := c.arg(i).c; a != nil && a.k == 'i' {
			return a.i
		}
		return 0
	}
	switch c.full {
	case goFnNew:
		t := ""
		if k := c.arg(0).c; k != nil {
			t = k.s
		}
		var cls *class
		if t != "" {
			if k := e.classNamed(t, c.fr.file); k != nil && k.File.Lang == "go" && !k.Iface {
				cls = k
			}
		}
		if cls == nil && goStructType(t) && len(c.args) == 1 {
			return val{typ: t} // a named type that is no struct of the project
		}
		o := &obj{k: oInst, keys: map[string]val{}, cls: cls}
		var order []*expr
		if cls != nil {
			for _, a := range cls.Ann {
				if a.Name == "\x00fields" {
					order = a.Args
				}
			}
		}
		for i := 1; i+1 < len(c.args); i += 2 {
			k := ""
			if kc := c.args[i].c; kc != nil {
				k = kc.s
			}
			if strings.HasPrefix(k, "#") {
				n := (i - 1) / 2
				if n < len(order) {
					k = order[n].S
				}
			}
			o.keys[k] = c.args[i+1]
		}
		return val{o: e.alloc(st, o), typ: t}
	case goFnItem:
		v := c.arg(0)
		i, call, n := num(1), num(2), num(3)
		if o := st.h[v.o]; call == 1 && o != nil && o.k == oList && o.ordered && int64(len(o.list)) == n {
			return o.list[i]
		}
		if i == 0 {
			return v
		}
		if call == 0 {
			return val{typ: "boolean"}
		}
		return val{}
	case goFnKey:
		x := c.arg(0)
		if o := st.h[x.o]; o != nil {
			if o.k == oMap {
				return val{t: st.all(x), typ: "String"}
			}
			return val{typ: "int"}
		}
		if strings.HasSuffix(x.typ, "[]") || x.typ == "String" || x.typ == "int" || x.typ == "chan" {
			return val{typ: "int"}
		}
		return val{t: x.t}
	case goFnSetp:
		p, v := c.arg(0), c.arg(1)
		if st.h[p.o] != nil && st.h[v.o] != nil {
			n := st.edit(p.o)
			src := st.h[v.o]
			n.keys, n.list, n.rest, n.ordered = nil, nil, src.rest, src.ordered
			cp := src.copy()
			n.keys, n.list = cp.keys, cp.list
		} else if x := argExpr(c, 0); x != nil {
			for x.K == eCond && (x.S == "&" || x.S == "*") {
				x = x.Y
			}
			if x.K == eName {
				if old, ok := st.v[x.S]; ok && v.typ == "" {
					v.typ = old.typ
				}
				st.v[x.S] = v
			}
		}
		return val{}
	}
	return val{}
}

// -------------------------------------------------------------- the model

func goModel(e *engine, c *callCtx, key string) (val, bool) {
	st := c.st
	in := e.argTaint(c)
	if c.x.X == nil {
		if v, ok := goBuiltin(e, c); ok {
			return v, true
		}
	}
	if strings.HasPrefix(key, "go:") {
		return goFramework(e, c, key), true
	}
	str := func(ts []taint) val { return val{t: ts, typ: "String"} }
	switch key {
	// ---- sources outside the request object
	case "mux.Vars":
		return val{t: e.origin(c.fr, c.x.Line, "mux.Vars()"), typ: "Map"}, true
	case "chi.URLParam", "chi.URLParamFromCtx":
		return goSrc(e, c, "chi.URLParam()"), true
	// ---- conversions and sanitizers
	case "strconv.Atoi", "strconv.ParseInt", "strconv.ParseUint", "strconv.ParseFloat", "strconv.ParseBool", "strconv.Itoa", "strconv.FormatInt",
		"strconv.FormatUint", "strconv.FormatFloat", "strconv.FormatBool":
		return val{typ: "int"}, true
	case "uuid.Parse", "uuid.MustParse", "uuid.New", "uuid.NewString", "uuid.NewRandom", "uuid.FromString", "uuid.Validate":
		return val{typ: "UUID"}, true
	case "html.EscapeString", "html/template.HTMLEscapeString", "html/template.JSEscapeString", "html/template.HTMLEscaper", "html/template.JSEscaper",
		"text/template.HTMLEscapeString", "text/template.JSEscapeString", "text/template.HTMLEscaper", "text/template.JSEscaper":
		return str(cleaned(in, XSS)), true
	case "net/url.QueryEscape", "net/url.PathEscape", "html/template.URLQueryEscaper", "text/template.URLQueryEscaper":
		// Escaped text has no "/" or ":" left to name another site.
		return str(cleaned(in, XSS|Path|SSRF|Redirect)), true
	case "path/filepath.Base", "path.Base":
		return str(cleaned(in, Path)), true
	case "path/filepath.Clean", "path.Clean":
		// Cleaning "/" + name keeps it under the root; a plain Clean
		// still lets ".." climb, until a prefix check proves it.
		if a := argExpr(c, 0); a != nil && a.K == eBin && a.S == "+" && a.X.K == eStr && strings.HasPrefix(a.X.S, "/") {
			return str(cleaned(in, Path)), true
		}
		return val{t: in, typ: "ResolvedPath"}, true
	case "path/filepath.Abs", "path/filepath.EvalSymlinks":
		return val{t: in, typ: "ResolvedPath"}, true
	case "path/filepath.Join", "path.Join":
		return str(joined(in)), true
	case "encoding/json.Marshal", "encoding/json.MarshalIndent", "encoding/xml.Marshal":
		return val{t: cleaned(in, XSS), typ: "Json"}, true
	case "encoding/json.Unmarshal", "encoding/xml.Unmarshal", "yaml.Unmarshal":
		goTaint(e, c, argExpr(c, 1), st.all(c.arg(0)))
		return val{typ: "error"}, true
	case "net/url.Parse", "net/url.ParseRequestURI":
		return val{t: in, typ: "net/url.URL"}, true
	case "net/url.ParseQuery":
		return val{t: in, typ: "net/url.Values"}, true
	case "fmt.Sprintf", "fmt.Errorf":
		v := goFormat(c, 0)
		if key == "fmt.Errorf" {
			v.typ = "error"
		}
		return v, true
	case "fmt.Sprint", "fmt.Sprintln":
		v := str(joined(in))
		for _, a := range c.args {
			if htmlText(a.c) || a.typ == "Html" {
				v.typ = "Html"
			}
		}
		return v, true
	case "fmt.Fprintf", "fmt.Fprint", "fmt.Fprintln":
		if c.arg(0).mod != goResp {
			goTaint(e, c, argExpr(c, 0), joined(goTaintFrom(c, 1)))
		}
		return val{}, true
	case "io.WriteString", "io.Copy", "io.CopyN", "io.CopyBuffer":
		if c.arg(0).mod != goResp {
			goTaint(e, c, argExpr(c, 0), st.all(c.arg(1)))
		}
		return val{}, true
	case "fmt.Printf", "fmt.Println", "fmt.Print", "log.Printf", "log.Println", "log.Print", "net/http.Error", "net/http.NotFound",
		"net/http.ListenAndServe", "net/http.ListenAndServeTLS", "net/http.HandleFunc", "net/http.Handle", "net/http.HandlerFunc":
		return val{}, true
	case "strings.Split", "strings.SplitN", "strings.Fields", "strings.SplitAfter", "strings.SplitAfterN", "bytes.Split", "bytes.Fields":
		v := e.newObj(st, oList, "String[]")
		o := st.h[v.o]
		o.ordered, o.rest = false, val{t: st.all(c.arg(0)), typ: "String"}
		return v, true
	case "strings.Cut", "bytes.Cut":
		v := e.newObj(st, oList, "")
		part := val{t: st.all(c.arg(0)), typ: "String"}
		st.h[v.o].list = []val{part, part, {typ: "boolean"}}
		return v, true
	case "strings.Join", "bytes.Join":
		return str(joined(in)), true
	case "strings.Replace", "strings.ReplaceAll":
		if a, b := c.arg(1).c, c.arg(2).c; a != nil && b != nil {
			if s := replaced(a.text(), b.text(), false); s != 0 {
				return str(cleaned(st.all(c.arg(0)), s)), true
			}
		}
		return str(in), true
	case "strings.Index", "strings.LastIndex", "strings.Count", "strings.Compare", "strings.IndexByte", "strings.IndexRune", "strings.IndexAny":
		return val{typ: "int"}, true
	case "strings.HasSuffix", "strings.ContainsAny", "strings.ContainsRune", "bytes.HasPrefix", "bytes.Contains", "bytes.Equal", "path/filepath.IsAbs",
		"path/filepath.IsLocal", "path/filepath.Match", "unicode/utf8.ValidString":
		return val{typ: "boolean"}, true
	case "regexp.MustCompile", "regexp.Compile":
		return val{typ: "regexp.Regexp"}, true
	case "context.Background", "context.TODO", "context.WithTimeout", "context.WithCancel", "context.WithValue", "context.WithDeadline":
		return val{typ: "context.Context"}, true
	case "os.Getenv", "os.LookupEnv", "os.Hostname", "os.Getwd", "time.Now", "time.Since", "errors.Is", "errors.As":
		return val{typ: "String"}, true
	// ---- constructors that the sinks recognise by type
	case "database/sql.Open", "database/sql.OpenDB":
		return val{typ: "database/sql.DB"}, true
	case "sqlx.Open", "sqlx.Connect", "sqlx.MustConnect", "sqlx.MustOpen", "sqlx.NewDb":
		return val{typ: "sqlx.DB"}, true
	case "gorm.Open":
		return val{typ: "gorm.DB"}, true
	case "pgx.Connect", "pgx.ConnectConfig":
		return val{typ: "pgx.Conn"}, true
	case "pgxpool.New", "pgxpool.Connect", "pgxpool.NewWithConfig":
		return val{typ: "pgxpool.Pool"}, true
	case "resty.New":
		return val{typ: "resty.Client"}, true
	case "gin.Default", "gin.New":
		return val{typ: "gin.Engine"}, true
	case "echo.New":
		return val{typ: "echo.Echo"}, true
	case "fiber.New":
		return val{typ: "fiber.App"}, true
	case "mux.NewRouter", "chi.NewRouter", "httprouter.New", "net/http.NewServeMux":
		return val{typ: "router"}, true
	case "text/template.New", "text/template.ParseFiles", "text/template.ParseGlob", "text/template.ParseFS":
		return val{typ: "text/template.Template"}, true
	case "html/template.New", "html/template.ParseFiles", "html/template.ParseGlob", "html/template.ParseFS":
		return val{typ: "html/template.Template"}, true
	case "text/template.Must", "html/template.Must":
		return c.arg(0), true
	case "html/template.HTML", "html/template.JS", "html/template.HTMLAttr", "html/template.CSS", "html/template.JSStr", "html/template.Srcset", "html/template.URL":
		return val{t: in, typ: "Html"}, true
	case "net/http.NewRequest", "net/http.NewRequestWithContext":
		return val{typ: "net/http.OutRequest"}, true
	case "net/http.Get", "net/http.Post", "net/http.Head", "net/http.PostForm":
		return val{typ: "net/http.Response"}, true
	case "os/exec.Command", "os/exec.CommandContext":
		return val{typ: "os/exec.Cmd"}, true
	case "encoding/json.NewEncoder", "encoding/xml.NewEncoder":
		return val{typ: "Encoder"}, true
	}
	if strings.HasPrefix(key, "crypto/") || strings.HasPrefix(key, "encoding/hex.") || strings.HasPrefix(key, "math/rand") || strings.HasPrefix(key, "time.") {
		return val{typ: "int"}, true // digests, random numbers and times carry no input
	}
	t := c.recv.typ
	switch {
	case c.recv.mod == "net/http.DefaultClient":
		return val{typ: "net/http.Response"}, true
	case goDBType(t):
		switch c.name {
		case "Begin", "BeginTx":
			return val{typ: "database/sql.Tx"}, true
		case "Beginx", "BeginTxx", "MustBegin":
			return val{typ: "sqlx.Tx"}, true
		}
		if t == "gorm.DB" {
			return val{typ: t}, true // chained query builders
		}
		return val{}, true // what a database returns is not the request
	case t == "text/template.Template" || t == "html/template.Template":
		switch c.name {
		case "New", "Parse", "Funcs", "Option", "Delims", "Lookup", "Clone", "ParseFiles", "ParseGlob", "ParseFS":
			return val{typ: t}, true
		}
		return val{}, true
	case t == "resty.Client" && c.name == "R", t == "resty.Request" && strings.HasPrefix(c.name, "Set"):
		return val{typ: "resty.Request"}, true
	case t == "gin.Engine" || t == "echo.Echo" || t == "fiber.App" || t == "router" || t == "gin.RouterGroup":
		return val{typ: t}, true
	case c.name == "Decode" && c.has:
		goTaint(e, c, argExpr(c, 0), st.all(c.recv))
		return val{typ: "error"}, true
	}
	return val{}, false
}

func goTaintFrom(c *callCtx, from int) []taint {
	var ts []taint
	for i := from; i < len(c.args); i++ {
		ts = unionT(ts, c.st.all(c.args[i]))
	}
	return ts
}

func goDBType(t string) bool {
	switch t {
	case "database/sql.DB", "database/sql.Tx", "database/sql.Conn", "sqlx.DB", "sqlx.Tx", "sqlx.Conn", "gorm.DB", "pgx.Conn", "pgx.Tx",
		"pgxpool.Pool", "pgxpool.Conn", "pgxpool.Tx":
		return true
	}
	return false
}

var goNumConv = map[string]string{"int": "int", "int8": "int", "int16": "int", "int32": "int", "int64": "int", "uint": "int", "uint8": "int",
	"uint16": "int", "uint32": "int", "uint64": "int", "uintptr": "int", "rune": "int", "byte": "int", "float32": "double", "float64": "double",
	"complex64": "double", "complex128": "double", "bool": "boolean", "len": "int", "cap": "int"}

// goBuiltin models Go's predeclared functions and conversions.
func goBuiltin(e *engine, c *callCtx) (val, bool) {
	st := c.st
	if t, ok := goNumConv[c.full]; ok {
		if a := c.arg(0); c.full == "len" {
			if a.c != nil && a.c.k == 's' {
				return val{c: kInt(int64(len(a.c.s))), typ: "int"}, true
			}
			if o := st.h[a.o]; o != nil && o.k == oList && o.ordered {
				return val{c: kInt(int64(len(o.list))), typ: "int"}, true
			}
		}
		return val{typ: t}, true
	}
	switch c.full {
	case "string":
		a := c.arg(0)
		return val{t: st.all(a), c: strOnly(a.c), typ: "String"}, true
	case "make":
		t := ""
		if k := c.arg(0).c; k != nil {
			t = k.s
		}
		switch {
		case t == "Map":
			v := e.newObj(st, oMap, "Map")
			st.h[v.o].keys = map[string]val{}
			return v, true
		case strings.HasSuffix(t, "[]"):
			return e.newObj(st, oList, t), true
		}
		return val{typ: t}, true
	case "append":
		s := c.arg(0)
		v := e.newObj(st, oList, s.typ)
		n := st.h[v.o]
		if o := st.h[s.o]; o != nil && o.k == oList {
			cp := o.copy()
			cp.k = oList
			st.h[v.o] = cp
			n = cp
		} else {
			n.ordered, n.rest = false, val{t: st.all(s)}
		}
		for i := 1; i < len(c.args); i++ {
			a := c.args[i]
			if x := argExpr(c, i); x != nil && x.K == eCond && x.S == "..." {
				if o := st.h[a.o]; o != nil && o.k == oList && o.ordered && n.ordered {
					n.list = append(n.list, o.list...)
					continue
				}
				n.ordered = false
				n.rest.t = unionT(n.rest.t, st.all(a))
				continue
			}
			if n.ordered && len(n.list) < 256 {
				n.list = append(n.list, a)
			} else {
				n.ordered = false
				n.rest.t = unionT(n.rest.t, st.all(a))
			}
		}
		return v, true
	case "copy":
		goTaint(e, c, argExpr(c, 0), st.all(c.arg(1)))
		return val{typ: "int"}, true
	case "delete":
		if o := st.h[c.arg(0).o]; o != nil && o.k == oMap {
			if k := c.arg(1).c; k != nil {
				delete(st.edit(c.arg(0).o).keys, k.text())
			}
		}
		return val{}, true
	case "min", "max":
		v := c.arg(0)
		for _, a := range c.args[1:] {
			v = e.joinVal(st, v, a)
		}
		return v, true
	case "print", "println", "recover", "clear", "close", "panic":
		return val{}, true
	}
	return val{}, false
}

// goFormat models fmt.Sprintf: the text is joined from the arguments, a
// fixed "https://host/" prefix keeps the host, and text with tags is HTML.
func goFormat(c *callCtx, at int) val {
	st := c.st
	f := c.arg(at)
	var ts []taint
	if f.c == nil || f.c.k != 's' {
		for i := at; i < len(c.args); i++ {
			ts = unionT(ts, st.all(c.args[i]))
		}
		return val{t: joined(ts), typ: "String"}
	}
	s := f.c.s
	prefix, lit := "", ""
	arg := at + 1
	first := true
	plain := true
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			lit += string(s[i])
			continue
		}
		j := i + 1
		for j < len(s) && strings.IndexByte("+-# 0123456789.*[]", s[j]) >= 0 {
			if s[j] == '*' || s[j] == '[' {
				plain = false
			}
			j++
		}
		if j >= len(s) {
			break
		}
		verb := s[j]
		i = j
		if verb == '%' {
			lit += "%"
			continue
		}
		if first {
			prefix, first = lit, false
		}
		if arg < len(c.args) && verb != 'x' && verb != 'X' && verb != 'T' {
			ts = unionT(ts, st.all(c.args[arg]))
		}
		arg++
	}
	if !plain {
		ts = nil
		for i := at + 1; i < len(c.args); i++ {
			ts = unionT(ts, st.all(c.args[i]))
		}
	}
	if first {
		prefix = lit
	}
	out := val{t: joined(ts), typ: "String"}
	if strings.Contains(lit, "<") && strings.Contains(lit, ">") {
		out.typ = "Html"
	} else {
		out = afterHost(prefix, out)
	}
	return out
}

// goFramework models calls on the request, the response and the framework
// contexts.
func goFramework(e *engine, c *callCtx, key string) val {
	n := c.name
	src := func(name string) val { return goSrc(e, c, name) }
	bind := func(name string) val {
		goTaint(e, c, argExpr(c, len(c.args)-1), e.origin(c.fr, c.x.Line, name))
		return val{typ: "error"}
	}
	switch strings.TrimSuffix(key, "."+n) {
	case goReq:
		switch n {
		case "FormValue", "PostFormValue", "Referer", "UserAgent", "PathValue", "Cookie", "Cookies", "MultipartReader":
			return src("r." + n + "()")
		case "FormFile":
			v := e.newObj(c.st, oList, "")
			c.st.h[v.o].list = []val{src("r.FormFile()"), src("r.FormFile() file name"), {}}
			return v
		case "BasicAuth":
			v := e.newObj(c.st, oList, "")
			c.st.h[v.o].list = []val{src("r.BasicAuth()"), src("r.BasicAuth()"), {typ: "boolean"}}
			return v
		case "Context":
			return val{typ: "context.Context"}
		case "WithContext", "Clone":
			return val{mod: goReq}
		}
	case goReq + ".URL":
		switch n {
		case "Query":
			return val{t: e.origin(c.fr, c.x.Line, "r.URL.Query()"), typ: "net/url.Values"}
		case "String", "EscapedPath", "RequestURI", "Hostname", "Port", "EscapedFragment", "Redacted":
			return src("r.URL." + n + "()")
		}
	case goResp:
		if n == "Header" {
			return val{mod: goResp + ".Header"}
		}
	case goGin:
		switch n {
		case "Query", "DefaultQuery", "GetQuery", "QueryArray", "GetQueryArray", "QueryMap", "GetQueryMap", "Param", "PostForm", "DefaultPostForm",
			"GetPostForm", "PostFormArray", "GetPostFormArray", "PostFormMap", "GetPostFormMap", "GetHeader", "Cookie", "GetRawData", "FormFile",
			"MultipartForm":
			return src("c." + n + "()")
		case "Bind", "BindJSON", "BindXML", "BindQuery", "BindYAML", "BindHeader", "BindUri", "ShouldBind", "ShouldBindJSON", "ShouldBindXML",
			"ShouldBindQuery", "ShouldBindYAML", "ShouldBindHeader", "ShouldBindUri", "ShouldBindWith", "BindWith", "MustBindWith", "ShouldBindBodyWith":
			return bind("c." + n + "()")
		case "Copy":
			return val{mod: goGin}
		}
	case goEcho:
		switch n {
		case "QueryParam", "QueryParams", "QueryString", "Param", "ParamValues", "FormValue", "FormParams", "FormFile", "MultipartForm", "Cookie", "Cookies":
			return src("c." + n + "()")
		case "Bind":
			return bind("c.Bind()")
		case "Request":
			return val{mod: goReq}
		case "Response":
			return val{mod: goResp}
		}
	case goFiber:
		switch n {
		case "Query", "Params", "FormValue", "Body", "BodyRaw", "Get", "GetReqHeaders", "Cookies", "FormFile", "MultipartForm", "OriginalURL",
			"Hostname", "Queries", "AllParams", "Path":
			return src("c." + n + "()")
		case "BodyParser", "QueryParser", "ParamsParser", "ReqHeaderParser", "CookieParser", "Bind":
			return bind("c." + n + "()")
		}
	}
	return val{}
}

// ------------------------------------------------------------------ sinks

var goPathSinks = map[string]int{"os.Open": 0, "os.OpenFile": 0, "os.Create": 0, "os.ReadFile": 0, "os.WriteFile": 0, "os.Remove": 0,
	"os.RemoveAll": 0, "os.Mkdir": 0, "os.MkdirAll": 0, "os.ReadDir": 0, "os.Chmod": 0, "os.Truncate": 0, "io/ioutil.ReadFile": 0,
	"io/ioutil.WriteFile": 0, "io/ioutil.ReadDir": 0, "net/http.ServeFile": 2}

func goSinks(e *engine, c *callCtx, key string) {
	st := c.st
	rep := func(s Sink, i int) {
		if i < len(c.args) {
			e.report(c, s, st.all(c.args[i]))
		}
	}
	if i, ok := goPathSinks[key]; ok {
		rep(Path, i)
	}
	html := htmlResponse(st)
	switch key {
	case "os.Rename", "os.Link", "os.Symlink":
		rep(Path, 0)
		rep(Path, 1)
	case "os/exec.Command":
		goExec(e, c, 0)
	case "os/exec.CommandContext":
		goExec(e, c, 1)
	case "syscall.Exec", "syscall.ForkExec", "syscall.StartProcess":
		goExec(e, c, 0)
	case "net/http.Get", "net/http.Post", "net/http.Head", "net/http.PostForm":
		rep(SSRF, 0)
	case "net/http.NewRequest":
		rep(SSRF, 1)
	case "net/http.NewRequestWithContext":
		rep(SSRF, 2)
	case "net/http.Redirect":
		rep(Redirect, 2)
	case "net/http.RedirectHandler":
		rep(Redirect, 0)
	case "html/template.HTML", "html/template.JS", "html/template.HTMLAttr", "html/template.CSS", "html/template.JSStr", "html/template.Srcset", "html/template.URL":
		rep(XSS, 0)
	case "fmt.Fprintf", "fmt.Fprint", "fmt.Fprintln":
		if c.arg(0).mod == goResp && html {
			e.report(c, XSS, goTaintFrom(c, 1))
		}
	case "io.WriteString", "io.Copy", "io.CopyN", "io.CopyBuffer":
		if c.arg(0).mod == goResp && html {
			rep(XSS, 1)
		}
	case "crypto/md5.New", "crypto/md5.Sum":
		e.flag(c, WeakHash, "MD5")
	case "crypto/sha1.New", "crypto/sha1.Sum":
		e.flag(c, WeakHash, "SHA1")
	case "crypto/des.NewCipher":
		e.flag(c, WeakCipher, "DES")
	case "crypto/des.NewTripleDESCipher":
		e.flag(c, WeakCipher, "3DES")
	case "crypto/rc4.NewCipher":
		e.flag(c, WeakCipher, "RC4")
	}
	if i := strings.LastIndexByte(key, '.'); i > 0 && (key[:i] == "math/rand" || key[:i] == "math/rand/v2") && goRandFuncs[key[i+1:]] {
		e.flag(c, WeakRandom, key+"()")
	}
	n := c.name
	switch c.recv.mod {
	case goResp:
		if (n == "Write" || n == "WriteString") && html {
			rep(XSS, 0)
		}
		return
	case goResp + ".Header":
		if (n == "Set" || n == "Add") && c.arg(0).c != nil {
			goHeader(e, c, c.arg(0).c.text(), c.arg(1))
		}
		return
	case goGin:
		switch n {
		case "Redirect":
			rep(Redirect, 1)
		case "Data":
			if ct := c.arg(1).c; ct == nil || strings.Contains(strings.ToLower(ct.text()), "html") {
				rep(XSS, 2)
			}
		case "File", "FileAttachment":
			rep(Path, 0)
		case "SaveUploadedFile":
			rep(Path, 1)
		case "Header":
			if k := c.arg(0).c; k != nil {
				goHeader(e, c, k.text(), c.arg(1))
			}
		}
		return
	case goEcho:
		switch n {
		case "HTML", "HTMLBlob":
			rep(XSS, 1)
		case "Blob":
			if ct := c.arg(1).c; ct == nil || strings.Contains(strings.ToLower(ct.text()), "html") {
				rep(XSS, 2)
			}
		case "Redirect":
			rep(Redirect, 1)
		case "File", "Attachment", "Inline":
			rep(Path, 0)
		}
		return
	case goFiber:
		switch n {
		case "Redirect":
			rep(Redirect, 0)
		case "SendFile", "Download":
			rep(Path, 0)
		case "Type":
			if k := c.arg(0).c; k != nil {
				st.v[ctKey] = val{c: kStr("text/" + k.text()), typ: "String"}
			}
		case "Set":
			if k := c.arg(0).c; k != nil {
				goHeader(e, c, k.text(), c.arg(1))
			}
		case "SendString", "Send":
			// Fiber sends plain text unless the handler chose HTML.
			if ct, ok := st.v[ctKey]; ok && ct.c != nil && strings.Contains(strings.ToLower(ct.c.text()), "html") {
				rep(XSS, 0)
			}
		}
		return
	}
	t := c.recv.typ
	switch {
	case t == "text/template.Template" || t == "html/template.Template":
		switch n {
		case "Parse":
			rep(Code, 0)
		case "Execute":
			if t == "text/template.Template" && c.arg(0).mod == goResp && html {
				rep(XSS, 1)
			}
		case "ExecuteTemplate":
			if t == "text/template.Template" && c.arg(0).mod == goResp && html {
				rep(XSS, 2)
			}
		}
	case t == "net/http.Client" || c.recv.mod == "net/http.DefaultClient":
		if n == "Get" || n == "Post" || n == "Head" || n == "PostForm" {
			rep(SSRF, 0)
		}
	case t == "resty.Request":
		switch n {
		case "Get", "Post", "Put", "Patch", "Delete", "Head", "Options":
			rep(SSRF, 0)
		case "Execute":
			rep(SSRF, 1)
		}
	}
	goSQL(e, c)
}

// goShell reports a program that runs its argument as shell text.
func goShell(p string) bool {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		p = p[i+1:]
	}
	switch strings.ToLower(strings.TrimSuffix(strings.ToLower(p), ".exe")) {
	case "sh", "bash", "zsh", "dash", "ksh", "ash", "fish", "cmd", "powershell", "pwsh":
		return true
	}
	return false
}

// goExec: the program name is dangerous; with a shell, so is the text
// after "-c" (or the only argument).
func goExec(e *engine, c *callCtx, at int) {
	st := c.st
	name := c.arg(at)
	e.report(c, Command, st.all(name))
	if name.c == nil || !goShell(name.c.text()) || at+1 > len(c.args) {
		return
	}
	rest := c.args[at+1:]
	if len(rest) == 1 {
		if o := st.h[rest[0].o]; o != nil && o.k == oList && o.ordered {
			rest = o.list
		} else if o != nil {
			e.report(c, Command, st.all(rest[0]))
			return
		}
	}
	shellText := false
	for i, a := range rest {
		if i > 0 {
			if p := rest[i-1].c; p != nil && (p.text() == "-c" || strings.EqualFold(p.text(), "/c")) {
				e.report(c, Command, st.all(a))
				shellText = true
			}
		}
	}
	if !shellText && len(rest) == 1 {
		e.report(c, Command, st.all(rest[0]))
	}
}

// goRecvName is the last name of a receiver expression ("h.db" is "db").
func goRecvName(x *expr) string {
	for d := 0; x != nil && d < 32; d++ {
		switch x.K {
		case eName, eField:
			return strings.ToLower(x.S)
		case eCall:
			if x.X == nil {
				return strings.ToLower(x.S)
			}
			x = x.X
		case eCond:
			x = x.Y
		default:
			return ""
		}
	}
	return ""
}

func goDBName(x *expr) bool {
	n := goRecvName(x)
	for _, p := range []string{"db", "tx", "conn", "pool", "sql", "database", "orm"} {
		if strings.Contains(n, p) {
			return true
		}
	}
	return false
}

// goCtxArg reports an argument that is a context.Context.
func goCtxArg(c *callCtx, i int) bool {
	if c.arg(i).typ == "context.Context" {
		return true
	}
	x := argExpr(c, i)
	if x == nil {
		return false
	}
	if x.K == eName || x.K == eField {
		return strings.Contains(strings.ToLower(x.S), "ctx")
	}
	return x.K == eCall && (x.S == "Context" || x.S == "Background" || x.S == "TODO")
}

func goAddr(x *expr) bool { return x != nil && x.K == eCond && x.S == "&" }

// goSQL reports query text built from untrusted data. Placeholders with
// separate arguments are safe: only the text is checked.
func goSQL(e *engine, c *callCtx) {
	t := c.recv.typ
	typed := goDBType(t)
	if !c.has || !typed && (t != "" || c.recv.mod != "" || !goDBName(c.x.X)) {
		return
	}
	text := -1
	n := c.name
	switch n {
	case "QueryContext", "QueryRowContext", "ExecContext", "PrepareContext", "QueryxContext", "QueryRowxContext", "MustExecContext",
		"NamedExecContext", "NamedQueryContext":
		text = 1
	case "Query", "QueryRow", "Exec", "Prepare", "Queryx", "QueryRowx", "MustExec", "NamedExec", "NamedQuery", "Raw", "Preparex":
		text = 0
		if len(c.args) >= 2 && goCtxArg(c, 0) {
			text = 1
		}
	case "GetContext", "SelectContext":
		if goAddr(argExpr(c, 1)) {
			text = 2
		}
	case "Get", "Select":
		switch {
		case goAddr(argExpr(c, 0)):
			text = 1
		case n == "Select" && (t == "gorm.DB" || !typed):
			text = 0
		}
	case "Where", "Or", "Not", "Order", "Group", "Having", "Joins", "Distinct", "Pluck", "Table":
		if t == "gorm.DB" || !typed {
			text = 0
		}
	}
	if text < 0 || text >= len(c.args) {
		return
	}
	a := c.args[text]
	if o := c.st.h[a.o]; o != nil && (o.k == oInst || o.k == oMap) {
		return // a struct or map of conditions is sent as parameters
	}
	e.report(c, SQL, c.st.all(a))
}
