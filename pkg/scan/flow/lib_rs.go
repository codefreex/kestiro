// Copyright 2026 Codefreex. Licensed under the Apache License, Version 2.0.

package flow

import (
	"strconv"
	"strings"
)

func init() {
	registerLang(&language{name: "rust", exts: []string{".rs"}, parse: parseRs, concat: true, self: true, loose: true, modules: rsModules,
		lib: rsLib, member: rsMember, param: rsParam, entry: rsEntry, reads: rsReads})
}

// Module-like values for what a web framework hands a handler.
const (
	rsActixReq  = "rsx:actix.req"  // actix_web::HttpRequest
	rsActixInfo = "rsx:actix.info" // req.match_info()
	rsHTTPReq   = "rsx:http.req"   // http::Request<Body> (axum, hyper, warp)
	rsHTTPUri   = "rsx:http.uri"   // its Uri, or Rocket's &Origin
	// rsExt prefixes a value extracted from the request into a struct of
	// the project: "rsx:ext:<source>:<Type>". Its fields are read through
	// the member hook, so a number field is not untrusted text.
	rsExt   = "rsx:ext:"
	rsRespT = "\x00resp" // a response being built
)

// rsFw says which web frameworks a file uses.
type rsFw struct{ actix, axum, rocket, other bool }

func (w rsFw) any() bool { return w.actix || w.axum || w.rocket || w.other }

func rsFrameworks(f *file) rsFw {
	var w rsFw
	for k, v := range f.Imports {
		if strings.HasPrefix(k, "\x00") && !strings.HasPrefix(k, "\x00glob:") || strings.HasPrefix(v, "rs:") {
			continue
		}
		if strings.HasPrefix(k, "\x00glob:") {
			v = k[7:]
		}
		root := v
		if i := strings.IndexByte(v, '.'); i >= 0 {
			root = v[:i]
		}
		switch root {
		case "actix_web", "actix_files", "actix_multipart":
			w.actix = true
		case "axum", "axum_extra":
			w.axum = true
		case "rocket":
			w.rocket = true
		case "warp", "hyper", "poem", "salvo", "tide", "http", "tower_http":
			w.other = true
		}
	}
	return w
}

var rsRouteAttrs = map[string]bool{"get": true, "post": true, "put": true, "delete": true, "patch": true, "head": true, "options": true, "route": true}

// rsRouteAttr reports a function with a route attribute ("#[get("/x")]").
func rsRouteAttr(f *fn) bool {
	for _, a := range f.Ann {
		if rsRouteAttrs[a.Name] && len(a.Args) > 0 && strings.HasPrefix(a.Args[0].S, "/") {
			return true
		}
	}
	return false
}

// rsRouteParam reports a parameter named in a Rocket route ("<name>",
// "<path..>", or the data argument).
func rsRouteParam(f *fn, names []string) bool {
	for _, a := range f.Ann {
		if !rsRouteAttrs[a.Name] {
			continue
		}
		for _, x := range a.Args {
			for _, n := range names {
				if n != "" && (strings.Contains(x.S, "<"+n+">") || strings.Contains(x.S, "<"+n+"..>")) {
					return true
				}
			}
		}
	}
	return false
}

func rsParamTy(p param) (*rsTy, []string) {
	var t *rsTy
	names := []string{p.Name}
	for _, a := range p.Ann {
		switch {
		case strings.HasPrefix(a, "\x00ty:"):
			t = rsParseTy(a[4:])
		case strings.HasPrefix(a, "\x00nm:"):
			names = strings.Split(a[4:], ",")
		}
	}
	return t, names
}

var rsGuardWrap = map[string]bool{"Option": true, "Result": true, "Valid": true, "WithRejection": true, "Garde": true, "Validated": true,
	"ValidatedJson": true, "Inner": true}

var rsExtractors = map[string]bool{"Query": true, "Form": true, "Json": true, "Path": true, "MsgPack": true, "Xml": true, "Cbor": true,
	"Yaml": true, "Protobuf": true, "QsQuery": true, "QueryParams": true, "Either": false}

var rsRawSources = map[string]string{"RawQuery": "String", "TypedHeader": "String", "Multipart": "Multipart", "Payload": "Bytes",
	"CookieJar": "", "SignedCookieJar": "", "PrivateCookieJar": "", "Cookies": "", "Host": "String", "OriginalUri": "Uri", "Uri": "Uri",
	"RawPathParams": "", "HeaderMap": "HeaderMap", "RawForm": "Bytes", "BodyStream": "Bytes", "RawBody": "Bytes", "WebSocketUpgrade": ""}

// rsParamKind classifies a parameter of a request handler: "ext" for a
// typed extractor (inner is its type), "raw" for request text, "body" for
// a String or Bytes body, "actix", "http" or "origin" for a request
// object, "route" for a Rocket route parameter.
func rsParamKind(e *engine, f *fn, p param) (string, *rsTy, []string) {
	t, names := rsParamTy(p)
	if t == nil || p.Name == "self" {
		return "", nil, names
	}
	fw := rsFrameworks(f.File)
	o := t
	for d := 0; d < 4 && rsGuardWrap[o.last()] && len(o.args) > 0; d++ {
		o = o.args[0]
	}
	l := o.last()
	if !(rsExtractors[l] && len(o.args) > 0) && rsRouteParam(f, append([]string{p.Name}, names...)) {
		return "route", t, names
	}
	switch {
	case !fw.any():
		return "", nil, names
	case rsExtractors[l] && len(o.args) > 0:
		return "ext", o.args[0], names
	case l == "Data" && len(o.args) == 0 && fw.rocket:
		return "raw", o, names
	}
	if _, ok := rsRawSources[l]; ok {
		return "raw", o, names
	}
	switch l {
	case "String", "Bytes", "str":
		if rsBodyOK(e, f, fw) {
			return "body", o, names
		}
	case "Vec":
		if len(o.args) == 1 && o.args[0].last() == "u8" && rsBodyOK(e, f, fw) {
			return "body", o, names
		}
	case "HttpRequest":
		if fw.actix {
			return "actix", o, names
		}
	case "Request":
		if fw.axum || fw.other {
			return "http", o, names
		}
	case "Origin":
		if fw.rocket {
			return "origin", o, names
		}
	}
	return "", nil, names
}

// rsBodyOK: a String or Bytes parameter is the request body in an actix
// route or a function handed to a router.
func rsBodyOK(e *engine, f *fn, fw rsFw) bool {
	if fw.actix && rsRouteAttr(f) {
		return true
	}
	return (fw.actix || fw.axum) && f.Name != "<lambda>" && len(e.mods["rsx:h:"+f.Name]) > 0
}

// rsTyName names a parsed type the way the parser's tyName does, without
// the file's imports.
func rsTyName(t *rsTy) string {
	for d := 0; t != nil && d < 8; d++ {
		if t.tuple {
			return ""
		}
		if t.slice {
			return "List"
		}
		l := t.last()
		if rsWrappers[l] && len(t.args) > 0 {
			t = t.args[0]
			continue
		}
		if n, ok := rsNumNames[l]; ok {
			return n
		}
		switch l {
		case "String", "str":
			return "String"
		case "Vec", "VecDeque":
			return "List"
		case "HashSet", "BTreeSet":
			return "Set"
		case "HashMap", "BTreeMap", "IndexMap":
			return "Map"
		case "PathBuf", "Path":
			return "Path"
		}
		return l
	}
	return ""
}

// rsParamVal gives the value of a handler parameter.
func rsParamVal(e *engine, fr *frame, f *fn, p param) (val, bool) {
	kind, t, names := rsParamKind(e, f, p)
	name := strings.Join(names, ", ")
	src := func(what string) []taint { return e.origin(fr, f.Line, what) }
	switch kind {
	case "route":
		if rsNumericTy(t) {
			return val{typ: rsCastName(t)}, true
		}
		return val{t: src("the route parameter \"" + name + "\""), typ: rsTyName(t)}, true
	case "ext":
		return rsExtracted(e, fr, f, t, rsTyNameOuter(p)+" ("+name+")"), true
	case "raw", "body":
		typ := rsRawSources[t.last()]
		if kind == "body" {
			typ = "String"
		}
		return val{t: src(t.last() + " (" + name + ")"), typ: typ}, true
	case "actix":
		return val{mod: rsActixReq, typ: "HttpRequest"}, true
	case "http":
		return val{mod: rsHTTPReq, typ: "Request"}, true
	case "origin":
		return val{mod: rsHTTPUri, typ: "Origin"}, true
	}
	return val{}, false
}

func rsTyNameOuter(p param) string {
	t, _ := rsParamTy(p)
	for d := 0; t != nil && d < 4 && rsGuardWrap[t.last()] && len(t.args) > 0; d++ {
		t = t.args[0]
	}
	if t == nil {
		return "request"
	}
	return t.name
}

// rsExtracted is what an extractor gives: nothing untrusted for a number,
// a struct of the project whose fields are read one by one, or text.
func rsExtracted(e *engine, fr *frame, f *fn, inner *rsTy, what string) val {
	if rsNumericTy(inner) {
		return val{typ: rsCastName(inner)}
	}
	ts := e.origin(fr, f.Line, what)
	if cls := e.classNamed(inner.last(), f.File); cls != nil && cls.File.Lang == "rust" && len(cls.Fields) > 0 && !cls.Iface {
		return val{t: ts, typ: cls.Name, mod: rsExt + strconv.Itoa(ts[0].src) + ":" + cls.Name}
	}
	return val{t: ts, typ: rsTyName(inner)}
}

func rsParam(e *engine, fr *frame, f *fn, i int) (val, bool) {
	return rsParamVal(e, fr, f, f.Params[i])
}

// rsMember reads a field of a value extracted from the request.
func rsMember(e *engine, fr *frame, full string, x *expr) (val, bool) {
	if !strings.HasPrefix(full, "rsx:") {
		return val{}, false
	}
	if !strings.HasPrefix(full, rsExt) {
		return val{}, true
	}
	rest := full[len(rsExt):]
	i, j := strings.IndexByte(rest, ':'), strings.LastIndexByte(rest, '.')
	if i < 0 || j < i {
		return val{}, true
	}
	src, err := strconv.Atoi(rest[:i])
	if err != nil || src < 0 || src >= len(e.sources) {
		return val{}, true
	}
	ts := []taint{{src: src}}
	typ, name := rest[i+1:j], rest[j+1:]
	cls := e.classNamed(typ, fr.file)
	if cls == nil {
		return val{t: ts}, true
	}
	fd := cls.Fields[name]
	if fd == nil {
		return val{t: ts}, true
	}
	if numericType(fd.T) {
		return val{typ: fd.T}, true
	}
	if c := e.classNamed(fd.T, fr.file); c != nil && c.File.Lang == "rust" && len(c.Fields) > 0 && !c.Iface {
		return val{t: ts, typ: c.Name, mod: rsExt + strconv.Itoa(src) + ":" + c.Name}, true
	}
	return val{t: ts, typ: fd.T}, true
}

// rsEntry: handlers, functions that hand closures to a router, and
// functions that use a weak hash are followed on their own.
func rsEntry(e *engine, f *fn) bool {
	for _, p := range f.Params {
		if k, _, _ := rsParamKind(e, f, p); k != "" {
			return true
		}
	}
	hit := false
	walkStmts(f.Body, func(x *expr) {
		if hit {
			return
		}
		switch x.K {
		case eLambda:
			for _, p := range x.Fn.Params {
				if k, _, _ := rsParamKind(e, x.Fn, p); k != "" {
					hit = true
				}
			}
		case eCall:
			hit = rsWeakCall(x)
		}
	}, nil)
	return hit
}

func rsWeakCall(x *expr) bool {
	if x.X == nil {
		return false
	}
	n := dotted(x.X)
	switch x.S {
	case "compute":
		return simple(n) == "md5"
	case "new", "digest", "default", "from", "new_with_prefix":
		s := simple(n)
		return s == "Md5" || s == "Sha1"
	}
	return false
}

func rsReads(f *file, x *expr) bool {
	return x.K == eCall && x.X != nil && (x.S == "query_string" || x.S == "match_info")
}

// ------------------------------------------------------------------ calls

func rsLib(e *engine, c *callCtx) val {
	if strings.HasPrefix(c.full, "\x00") {
		return rsInternal(e, c)
	}
	if v, ok := rsProject(e, c); ok {
		return v
	}
	handled := rsHandlers(e, c)
	key := rsKey(c)
	rsSinks(e, c, key)
	if v, ok := rsModel(e, c, key); ok {
		return v
	}
	return rsDefault(e, c, handled)
}

func rsNorm(full string) string {
	for _, p := range []string{"std.", "core.", "alloc.", "tokio.", "async_std."} {
		full = strings.TrimPrefix(full, p)
	}
	return full
}

// rsKey is the readable name of a library callee ("fs.read_to_string",
// "sqlx.query", "reqwest.get"), or "" for a method of a value.
func rsKey(c *callCtx) string {
	full := c.full
	if full == "" || strings.HasPrefix(full, "rsx:") || strings.HasPrefix(full, "rs:") {
		return full
	}
	if !strings.Contains(full, ".") {
		for k := range c.fr.file.Imports {
			if !strings.HasPrefix(k, "\x00glob:") {
				continue
			}
			g := k[7:]
			for _, cand := range []string{g + "." + full, rsRootOf(g) + "." + full} {
				if n := rsNorm(cand); rsKnown(n) {
					return n
				}
			}
		}
	}
	return rsNorm(full)
}

func rsRootOf(s string) string {
	if i := strings.IndexByte(s, '.'); i >= 0 {
		return s[:i]
	}
	return s
}

// rsTail returns the last n dotted parts of a name.
func rsTail(s string, n int) string {
	i := len(s)
	for ; n > 0 && i > 0; n-- {
		j := strings.LastIndexByte(s[:i], '.')
		if j < 0 {
			return s
		}
		i = j
	}
	if n > 0 {
		return s
	}
	return s[i+1:]
}

func rsKnown(k string) bool {
	if _, ok := rsLookup(rsPathCalls, k); ok {
		return true
	}
	_, a := rsSQLCalls[k]
	_, b := rsSSRFCalls[k]
	return a || b || rsRedirectCall(k) || rsXSSCall(k) || rsCommandNew(k) || rsClean[k] != 0
}

func rsLookup(m map[string][]int, k string) ([]int, bool) {
	if v, ok := m[k]; ok {
		return v, true
	}
	if v, ok := m[rsTail(k, 3)]; ok {
		return v, true
	}
	v, ok := m[rsTail(k, 2)]
	return v, ok
}

// rsProject follows calls into project code that the shared resolution
// does not find: a module path written in full ("crate::db::users::find",
// "Type::new" of a type in another module), a method whose impl is in
// another file than its type, a trait's default method, and a method
// called through a trait.
func rsProject(e *engine, c *callCtx) (val, bool) {
	if c.full != "" && !strings.HasPrefix(c.full, "rsx:") && (!c.has || c.recv.o == 0 && c.recv.mod != "") {
		if f, cls := rsResolve(e, c.fr.file, c.full); f != nil {
			if f.Cls != nil && !f.Static && len(c.args) > 0 && len(c.args) == len(f.Params) {
				// Type::method(value, ...) called as a function.
				sub := *c
				sub.args = c.args[1:]
				return e.invoke(&sub, f, c.args[0]), true
			}
			return e.invoke(c, f, val{}), true
		} else if cls != nil {
			return e.instance(c, cls), true
		}
	}
	if c.has && c.recv.typ != "" && (c.recv.mod == "" || strings.HasPrefix(c.recv.mod, rsExt)) {
		fs := rsMethods(e, c.fr.file, c.recv.typ, c.name)
		if len(fs) == 0 {
			return val{}, false
		}
		out := e.invoke(c, fs[0], c.recv)
		for _, f := range fs[1:] {
			out = e.joinVal(c.st, out, e.invoke(c, f, c.recv))
		}
		return out, true
	}
	return val{}, false
}

// rsResolve finds the project function, method or tuple struct a full
// path names.
func rsResolve(e *engine, from *file, full string) (*fn, *class) {
	type cand struct {
		crate string
		rest  []string
	}
	var cands []cand
	if strings.HasPrefix(full, "rs:") {
		segs := strings.FieldsFunc(full[3:], func(r rune) bool { return r == '/' || r == '.' })
		if len(segs) < 2 {
			return nil, nil
		}
		cands = append(cands, cand{segs[0], segs[1:]})
	} else {
		segs := strings.Split(full, ".")
		if len(segs) < 2 {
			return nil, nil
		}
		switch segs[0] {
		case "std", "core", "alloc":
			return nil, nil
		}
		cur, _ := rsModOf(from.Path)
		cands = append(cands, cand{segs[0], segs[1:]}, cand{cur, segs})
	}
	for _, cd := range cands {
		for k := len(cd.rest) - 1; k >= 0; k-- {
			files := e.mods[rsModKey(cd.crate, cd.rest[:k])]
			if len(files) == 0 {
				continue
			}
			item := cd.rest[k:]
			switch len(item) {
			case 1:
				for _, f := range files {
					if f.Lang != "rust" {
						continue
					}
					if fn, cls := e.topDef(f, item[0]); fn != nil || cls != nil {
						return fn, cls
					}
				}
			case 2:
				for _, f := range files {
					if f.Lang != "rust" {
						continue
					}
					if _, cls := e.topDef(f, item[0]); cls != nil {
						if ms := rsMethods(e, f, cls.Name, item[1]); len(ms) > 0 {
							return ms[0], nil
						}
					}
				}
			}
		}
	}
	return nil, nil
}

// rsMethods finds the methods named name of a type: in any impl of it, in
// the traits it implements, or, for a trait, in its implementations.
func rsMethods(e *engine, from *file, typ, name string) []*fn {
	var traits []string
	var impls []*fn
	for _, cls := range e.classes[typ] {
		if cls.File.Lang != "rust" {
			continue
		}
		if cls.Iface {
			for _, s := range e.subs[typ] {
				if s.File.Lang != "rust" {
					continue
				}
				for _, f := range s.Fns {
					if f.Name == name && len(f.Body) > 0 && len(impls) < 4 {
						impls = append(impls, f)
					}
				}
			}
			for _, f := range cls.Fns {
				if f.Name == name && len(impls) == 0 {
					return []*fn{f}
				}
			}
			continue
		}
		for _, f := range cls.Fns {
			if f.Name == name {
				return []*fn{f}
			}
		}
		traits = append(traits, cls.Ifaces...)
	}
	for _, t := range traits {
		for _, cls := range e.classes[t] {
			if cls.File.Lang != "rust" || !cls.Iface {
				continue
			}
			for _, f := range cls.Fns {
				if f.Name == name {
					return []*fn{f}
				}
			}
		}
	}
	return impls
}

// rsHandlers runs closures handed to a router with the request values
// their parameters ask for.
func rsHandlers(e *engine, c *callCtx) bool {
	ran := false
	for _, a := range c.args {
		if a.fn == nil || a.fn.f == nil {
			continue
		}
		f := a.fn.f
		var args []val
		any := false
		for _, p := range f.Params {
			v, ok := rsParamVal(e, c.fr, f, p)
			if ok {
				any = true
			} else {
				v = val{typ: p.T}
			}
			args = append(args, v)
		}
		if any {
			e.handler(c, a.fn, args)
			ran = true
		}
	}
	return ran
}

func rsDefault(e *engine, c *callCtx, handled bool) val {
	cc := *c
	if handled {
		cc.args = append([]val(nil), c.args...)
		for i := range cc.args {
			cc.args[i].fn = nil
		}
	}
	return e.unknown(&cc)
}

// ------------------------------------------------------------- internals

func rsInternal(e *engine, c *callCtx) val {
	st := c.st
	switch c.full {
	case rsFnNew:
		t := ""
		if k := c.arg(0).c; k != nil {
			t = k.s
		}
		var cls *class
		if k := e.classNamed(t, c.fr.file); k != nil && k.File.Lang == "rust" && !k.Iface {
			cls = k
		}
		o := &obj{k: oInst, keys: map[string]val{}, cls: cls}
		for i := 1; i+1 < len(c.args); i += 2 {
			k := ""
			if kc := c.args[i].c; kc != nil {
				k = kc.s
			}
			v := c.args[i+1]
			if k == "\x00rest" {
				if b := st.h[v.o]; b != nil {
					for bk, bv := range b.keys {
						if _, set := o.keys[bk]; !set {
							o.keys[bk] = bv
						}
					}
					o.rest.t = unionT(o.rest.t, b.rest.t)
				} else {
					o.rest.t = unionT(o.rest.t, st.all(v))
				}
				continue
			}
			if cls != nil {
				if fd := cls.Fields[k]; fd != nil && numericType(fd.T) {
					v = val{typ: fd.T}
				}
			}
			o.keys[k] = v
		}
		return val{o: e.alloc(st, o), typ: t}
	case rsFnBool:
		return val{typ: "boolean"}
	case rsFnSafe:
		return val{typ: "sqlx.Query"}
	case rsFnMacro:
		return val{t: joined(e.argTaint(c))}
	}
	return val{}
}

// ------------------------------------------------------------------ sinks

var rsPathCalls = map[string][]int{"fs.read": {0}, "fs.read_to_string": {0}, "fs.write": {0}, "fs.remove_file": {0}, "fs.remove_dir": {0},
	"fs.remove_dir_all": {0}, "fs.create_dir": {0}, "fs.create_dir_all": {0}, "fs.read_dir": {0}, "fs.copy": {0, 1}, "fs.rename": {0, 1},
	"fs.hard_link": {0, 1}, "fs.read_link": {0}, "fs.set_permissions": {0}, "fs.File.open": {0}, "fs.File.create": {0}, "fs.File.create_new": {0},
	"File.open": {0}, "File.create": {0}, "File.create_new": {0}, "NamedFile.open": {0}, "NamedFile.open_async": {0}, "ServeFile.new": {0},
	"ServeDir.new": {0}, "unix.fs.symlink": {0, 1}}

var rsSQLCalls = map[string]int{"sqlx.query": 0, "sqlx.query_as": 0, "sqlx.query_scalar": 0, "sqlx.query_with": 0, "sqlx.query_as_with": 0,
	"sqlx.query_scalar_with": 0, "sqlx.raw_sql": 0, "diesel.sql_query": 0, "diesel.dsl.sql": 0, "diesel.dsl.sql_query": 0,
	"sea_orm.Statement.from_string": 1, "Statement.from_string": 1}

var rsSSRFCalls = map[string]int{"reqwest.get": 0, "reqwest.blocking.get": 0, "ureq.get": 0, "ureq.post": 0, "ureq.put": 0, "ureq.delete": 0,
	"ureq.head": 0, "ureq.patch": 0, "ureq.request": 1, "surf.get": 0, "surf.post": 0, "surf.put": 0, "surf.delete": 0, "surf.head": 0,
	"surf.patch": 0, "isahc.get": 0, "isahc.post": 0, "isahc.put": 0, "isahc.delete": 0, "isahc.head": 0, "attohttpc.get": 0,
	"attohttpc.post": 0, "attohttpc.put": 0, "attohttpc.delete": 0, "minreq.get": 0, "minreq.post": 0, "hyper.Client.get": 0}

var rsWeakHash = map[string]string{"md5.compute": "MD5", "md5.Md5.new": "MD5", "md5.Md5.digest": "MD5", "md5.Md5.default": "MD5",
	"md5.Context.new": "MD5", "md_5.Md5.new": "MD5", "sha1.Sha1.new": "SHA1", "sha1.Sha1.digest": "SHA1", "sha1.Sha1.default": "SHA1",
	"sha1.Sha1.from": "SHA1", "sha1.Sha1.new_with_prefix": "SHA1", "sha1_smol.Sha1.new": "SHA1", "sha1_smol.Sha1.from": "SHA1"}

func rsRedirectCall(k string) bool {
	switch rsTail(k, 2) {
	case "Redirect.to", "Redirect.temporary", "Redirect.permanent", "Redirect.see_other", "Redirect.found", "Redirect.moved", "Redirect.other":
		return true
	}
	return false
}

func rsXSSCall(k string) bool {
	root, last := rsRootOf(k), simple(k)
	switch root {
	case "axum", "poem", "axum_extra":
		return last == "Html" || strings.HasSuffix(k, ".Html.from")
	case "rocket":
		return last == "RawHtml" || last == "Html"
	}
	return k == "warp.reply.html"
}

func rsCommandNew(k string) bool { return k == "process.Command.new" || k == "Command.new" }

func rsShell(p string) bool {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		p = p[i+1:]
	}
	switch strings.TrimSuffix(strings.ToLower(p), ".exe") {
	case "sh", "bash", "zsh", "dash", "ksh", "ash", "fish", "cmd", "powershell", "pwsh":
		return true
	}
	return false
}

var rsHTTPRoots = map[string]bool{"reqwest": true, "hyper": true, "awc": true, "ureq": true, "surf": true, "isahc": true,
	"reqwest_middleware": true, "hyper_util": true, "attohttpc": true}

func rsHTTPClient(t string) bool {
	if !rsHTTPRoots[rsRootOf(t)] || !strings.Contains(t, ".") {
		return false
	}
	switch simple(t) {
	case "Client", "Agent", "HttpClient", "ClientWithMiddleware":
		return true
	}
	return false
}

var rsDBRoots = map[string]bool{"postgres": true, "tokio_postgres": true, "deadpool_postgres": true, "bb8_postgres": true, "mysql": true,
	"mysql_async": true, "rusqlite": true, "sqlx": true, "diesel": true, "r2d2": true, "deadpool": true, "sea_orm": true, "sqlite": true,
	"r2d2_sqlite": true, "tiberius": true, "duckdb": true, "libsql": true}

// rsDBRecv reports a receiver that is a database connection, pool or
// transaction: by its type, or, when its type is unknown, by its name.
func rsDBRecv(c *callCtx) bool {
	t := c.recv.typ
	switch s := simple(t); s {
	case "PgPool", "SqlitePool", "MySqlPool", "AnyPool", "PgConnection", "SqliteConnection", "MySqlConnection", "AnyConnection",
		"PooledConnection", "PooledConn", "DatabaseConnection", "Transaction", "Connection", "Conn", "Pool":
		return true
	case "Client", "Object", "GenericClient":
		return rsDBRoots[rsRootOf(t)] && strings.Contains(t, ".")
	}
	if c.recv.mod != "" || t != "" && (strings.Contains(t, ".") || !rsUnknownType(t)) {
		return false
	}
	n := ""
	x := c.x.X
	for d := 0; x != nil && d < 16; d++ {
		if x.K == eName || x.K == eField {
			n = strings.ToLower(x.S)
			break
		}
		if x.K != eCall {
			break
		}
		x = x.X
	}
	for _, p := range []string{"db", "conn", "pool", "tx", "sql", "database", "transaction", "pg", "sqlite", "mysql"} {
		if strings.Contains(n, p) {
			return true
		}
	}
	return false
}

// rsUnknownType reports a type name that says nothing about the value.
func rsUnknownType(t string) bool {
	switch t {
	case "String", "int", "double", "boolean", "List", "Map", "Set", "Path", "ResolvedPath", "UUID", "Json", "HeaderMap", "Command",
		"OpenOptions", "sqlx.Query", rsRespT, "Response", "File", "char":
		return false
	}
	return true
}

var rsSQLMethods = map[string]int{"execute": 0, "execute_batch": 0, "query": 0, "query_row": 0, "query_map": 0, "prepare": 0,
	"prepare_cached": 0, "query_one": 0, "query_opt": 0, "simple_query": 0, "batch_execute": 0, "query_drop": 0, "query_first": 0,
	"query_iter": 0, "exec_drop": 0, "exec_first": 0, "exec_iter": 0, "query_raw": 0, "fetch_all": 0, "fetch_one": 0, "fetch_optional": 0,
	"execute_unprepared": 0, "query_all": 0}

// rsHeaderName reads a header name given as text or as a constant
// ("header::LOCATION").
func rsHeaderName(v val) string {
	if v.c != nil && v.c.k == 's' {
		return strings.ToLower(v.c.s)
	}
	if v.mod != "" {
		return strings.ReplaceAll(strings.ToLower(simple(v.mod)), "_", "-")
	}
	return ""
}

func rsHTMLType(v val) bool {
	if v.c != nil && v.c.k == 's' {
		return strings.Contains(strings.ToLower(v.c.s), "html")
	}
	return strings.Contains(simple(v.mod), "TEXT_HTML")
}

func rsSinks(e *engine, c *callCtx, key string) {
	st := c.st
	rep := func(s Sink, i int) {
		if i < len(c.args) {
			e.report(c, s, st.all(c.args[i]))
		}
	}
	if key != "" && !strings.HasPrefix(key, "rsx:") {
		if idx, ok := rsLookup(rsPathCalls, key); ok {
			for _, i := range idx {
				rep(Path, i)
			}
		}
		if i, ok := rsSQLCalls[key]; ok {
			rep(SQL, i)
		}
		if i, ok := rsSSRFCalls[key]; ok {
			rep(SSRF, i)
		}
		if rsRedirectCall(key) {
			rep(Redirect, 0)
		}
		if rsXSSCall(key) {
			rep(XSS, 0)
		}
		if rsCommandNew(key) {
			rep(Command, 0)
		}
		if rsTail(key, 2) == "Tera.one_off" {
			rep(Code, 0)
		}
		if w, ok := rsWeakHash[key]; ok {
			e.flag(c, WeakHash, w)
		}
	}
	if !c.has {
		return
	}
	t, n := c.recv.typ, c.name
	switch {
	case t == "Command":
		rsCommandArg(e, c)
	case t == "OpenOptions" && n == "open":
		rep(Path, 0)
	case t == "sqlx.QueryBuilder" && (n == "build" || n == "build_query_as" || n == "build_query_scalar"):
		e.report(c, SQL, st.all(c.recv))
	case rsHTTPClient(t):
		switch n {
		case "get", "post", "put", "delete", "patch", "head":
			rep(SSRF, 0)
		case "request":
			rep(SSRF, 1)
		}
	case t == rsRespT:
		rsRespCall(e, c)
	case simple(t) == "Tera":
		switch n {
		case "render_str", "add_raw_templates":
			rep(Code, 0)
		case "add_raw_template":
			rep(Code, 1)
		}
	case simple(t) == "Handlebars":
		switch n {
		case "render_template", "render_template_with_context":
			rep(Code, 0)
		case "register_template_string":
			rep(Code, 1)
		}
	case t == "minijinja.Environment":
		switch n {
		case "render_str", "template_from_str", "render_named_str":
			rep(Code, 0)
			if n == "render_named_str" {
				rep(Code, 1)
			}
		case "add_template", "add_template_owned":
			rep(Code, 1)
		}
	case t == "rhai.Engine":
		switch n {
		case "eval", "eval_expression", "run", "compile", "compile_expression", "consume":
			rep(Code, 0)
		case "eval_with_scope", "run_with_scope", "eval_expression_with_scope":
			rep(Code, 1)
		}
	}
	if i, ok := rsSQLMethods[n]; ok && i < len(c.args) && rsDBRecv(c) {
		a := c.args[i]
		if o := st.h[a.o]; o == nil || o.k != oInst && o.k != oMap {
			rep(SQL, i)
		}
	}
}

// rsCommandArg: with a shell as the program, the text after "-c" (or
// "/C") is a command line.
func rsCommandArg(e *engine, c *callCtx) {
	st := c.st
	o := st.h[c.recv.o]
	if o == nil {
		return
	}
	prog := o.keys["\x00prog"].c
	shell := prog != nil && rsShell(prog.text())
	prev := o.keys["\x00prev"].c
	flag := func(k *konst) bool {
		return k != nil && (k.text() == "-c" || strings.EqualFold(k.text(), "/c"))
	}
	one := func(v val) {
		if shell && flag(prev) {
			e.report(c, Command, st.all(v))
		}
		prev = v.c
	}
	switch c.name {
	case "arg":
		one(c.arg(0))
	case "args":
		a := c.arg(0)
		if l := st.h[a.o]; l != nil && l.k == oList && l.ordered {
			for _, v := range l.list {
				one(v)
			}
		} else if shell {
			e.report(c, Command, st.all(a))
		}
	default:
		return
	}
	n := st.edit(c.recv.o)
	if n.keys == nil {
		n.keys = map[string]val{}
	}
	n.keys["\x00prev"] = val{c: prev}
}

// rsRespCall follows a response being built: its content type, a
// redirect's location, and a body sent as HTML.
func rsRespCall(e *engine, c *callCtx) {
	st := c.st
	setCT := func(v val) {
		if st.h[c.recv.o] != nil {
			n := st.edit(c.recv.o)
			if n.keys == nil {
				n.keys = map[string]val{}
			}
			n.keys["\x00ct"] = v
		}
	}
	header := func(name, v val) {
		switch rsHeaderName(name) {
		case "content-type":
			setCT(v)
		case "location":
			e.report(c, Redirect, st.all(v))
		}
	}
	switch c.name {
	case "content_type":
		setCT(c.arg(0))
	case "insert_header", "append_header", "header", "set_header":
		if len(c.args) == 2 {
			header(c.args[0], c.args[1])
		} else if a := c.arg(0); st.h[a.o] != nil && st.h[a.o].k == oList && st.h[a.o].ordered && len(st.h[a.o].list) == 2 {
			l := st.h[a.o].list
			header(l[0], l[1])
		} else if a.typ == "ContentType" {
			setCT(a)
		}
	case "body", "streaming", "sized_body":
		if o := st.h[c.recv.o]; o != nil {
			if ct, ok := o.keys["\x00ct"]; ok && rsHTMLType(ct) {
				e.report(c, XSS, st.all(c.arg(0)))
			}
		}
	}
}

// ------------------------------------------------------------------ model

var rsClean = map[string]Sink{"html_escape.encode_text": XSS, "html_escape.encode_safe": XSS, "html_escape.encode_double_quoted_attribute": XSS,
	"html_escape.encode_single_quoted_attribute": XSS, "html_escape.encode_quoted_attribute": XSS, "html_escape.encode_unquoted_attribute": XSS,
	"html_escape.encode_text_minimal": XSS, "ammonia.clean": XSS, "ammonia.clean_text": XSS, "askama_escape.escape": XSS, "v_htmlescape.escape": XSS,
	"htmlescape.encode_minimal": XSS, "htmlescape.encode_attribute": XSS, "tera.escape_html": XSS, "askama.filters.escape": XSS,
	"urlencoding.encode": XSS | Path | SSRF | Redirect, "percent_encoding.utf8_percent_encode": XSS | Path | SSRF | Redirect,
	"percent_encoding.percent_encode": XSS | Path | SSRF | Redirect, "form_urlencoded.byte_serialize": XSS | Path | SSRF | Redirect,
	"url.form_urlencoded.byte_serialize": XSS | Path | SSRF | Redirect, "shell_escape.escape": Command, "shell_escape.unix.escape": Command,
	"shell_escape.windows.escape": Command, "shlex.quote": Command, "shlex.try_quote": Command, "shell_words.quote": Command,
	"sanitize_filename.sanitize": Path}

var rsSameCalls = map[string]bool{"Some": true, "Ok": true, "Err": true, "Box.new": true, "Arc.new": true, "Rc.new": true, "RefCell.new": true,
	"Mutex.new": true, "RwLock.new": true, "Cell.new": true, "String.from": true, "Cow.from": true, "Cow.Borrowed": true, "Cow.Owned": true,
	"OsString.from": true, "str.from_utf8": true, "String.from_utf8": true, "String.from_utf8_lossy": true, "Url.parse": true,
	"Uri.from_str": true, "Uri.try_from": true, "HeaderValue.from_str": true, "HeaderValue.from_static": true, "From.from": true,
	"Into.into": true, "Pin.new": true, "Box.pin": true, "Arc.clone": true, "Rc.clone": true, "Json": true, "web.Json": true,
	"Some.from": true, "borrow.Cow.Borrowed": true, "borrow.Cow.Owned": true, "Option.Some": true}

var rsHashRoots = map[string]bool{"sha2": true, "sha1": true, "md5": true, "sha3": true, "blake2": true, "blake3": true, "hmac": true,
	"ring": true, "argon2": true, "bcrypt": true, "md_5": true, "sha1_smol": true, "digest": true, "pbkdf2": true, "scrypt": true}

var rsNumKeys = map[string]bool{"i8": true, "i16": true, "i32": true, "i64": true, "i128": true, "isize": true, "u8": true, "u16": true,
	"u32": true, "u64": true, "u128": true, "usize": true, "f32": true, "f64": true, "bool": true}

func rsModel(e *engine, c *callCtx, key string) (val, bool) {
	st := c.st
	in := e.argTaint(c)
	if c.has {
		in = unionT(in, st.all(c.recv))
	}
	str := func(ts []taint) val { return val{t: ts, typ: "String"} }
	if strings.HasPrefix(key, "rsx:") {
		return rsFramework(e, c, key)
	}
	if key != "" {
		parts := strings.Split(key, ".")
		root, tail2 := parts[0], rsTail(key, 2)
		switch {
		case rsClean[key] != 0:
			return str(cleaned(e.argTaint(c), rsClean[key])), true
		case rsSameCalls[key] || rsSameCalls[tail2]:
			v := c.arg(0)
			if tail2 == "String.from" || strings.HasPrefix(tail2, "String.from_utf8") {
				v.typ = "String"
			}
			return v, true
		case rsNumKeys[root] && len(parts) == 2:
			return val{typ: "int"}, true
		case tail2 == "Uuid.parse_str" || tail2 == "Uuid.from_str" || tail2 == "Uuid.try_parse" || tail2 == "Uuid.new_v4" || tail2 == "Uuid.now_v7":
			return val{typ: "UUID"}, true
		case tail2 == "Path.new" || tail2 == "PathBuf.from" || tail2 == "PathBuf.new":
			return val{t: e.argTaint(c), typ: "Path"}, true
		case key == "fs.canonicalize":
			return val{t: e.argTaint(c), typ: "ResolvedPath"}, true
		case rsCommandNew(key):
			o := &obj{k: oInst, keys: map[string]val{"\x00prog": c.arg(0)}}
			return val{o: e.alloc(st, o), typ: "Command"}, true
		case tail2 == "OpenOptions.new" || tail2 == "File.options":
			return val{typ: "OpenOptions"}, true
		case rsHas(rsSQLCalls, key):
			return val{typ: "sqlx.Query"}, true
		case tail2 == "QueryBuilder.new":
			// The builder's text so far; push adds text, push_bind a parameter.
			o := &obj{k: oInst, keys: map[string]val{}, rest: val{t: e.argTaint(c)}}
			return val{o: e.alloc(st, o), typ: "sqlx.QueryBuilder"}, true
		case tail2 == "HttpResponse.build" || tail2 == "Response.builder" || tail2 == "HttpResponseBuilder.new" ||
			strings.HasPrefix(tail2, "HttpResponse.") && len(parts[len(parts)-1]) > 0 && parts[len(parts)-1][0] >= 'A' && parts[len(parts)-1][0] <= 'Z':
			return val{o: e.alloc(st, &obj{k: oInst, keys: map[string]val{}}), typ: rsRespT}, true
		case strings.HasPrefix(tail2, "ContentType."):
			switch simple(key) {
			case "html":
				return val{c: kStr("text/html"), typ: "ContentType"}, true
			case "json":
				return val{c: kStr("application/json"), typ: "ContentType"}, true
			case "plaintext":
				return val{c: kStr("text/plain"), typ: "ContentType"}, true
			}
		case rsHTTPRoots[root] && (strings.HasSuffix(key, ".Client.new") || strings.HasSuffix(key, ".Client.default") || strings.HasSuffix(key, ".Client.new_with_config")):
			return val{typ: root + ".Client"}, true
		case rsHTTPRoots[root] && (strings.HasSuffix(key, ".Client.builder") || strings.HasSuffix(key, "ClientBuilder.new")):
			return val{typ: root + ".ClientBuilder"}, true
		case key == "ureq.agent" || tail2 == "Agent.new" && root == "ureq":
			return val{typ: "ureq.Agent"}, true
		case tail2 == "Tera.new" || tail2 == "Tera.default":
			return val{typ: "tera.Tera"}, true
		case tail2 == "Tera.one_off":
			if a := c.arg(2); a.c != nil && !a.c.truth() {
				return str(joined(st.all(c.arg(1)))), true
			}
			return str(cleaned(st.all(c.arg(1)), XSS)), true
		case tail2 == "Handlebars.new":
			return val{typ: "handlebars.Handlebars"}, true
		case tail2 == "Environment.new" && root == "minijinja":
			return val{typ: "minijinja.Environment"}, true
		case tail2 == "Engine.new" && root == "rhai":
			return val{typ: "rhai.Engine"}, true
		case tail2 == "HashMap.new" || tail2 == "HashMap.with_capacity" || tail2 == "BTreeMap.new" || tail2 == "HashMap.default" ||
			tail2 == "Context.new" && (root == "tera" || root == "Context"):
			v := e.newObj(st, oMap, "Map")
			st.h[v.o].keys = map[string]val{}
			return v, true
		case tail2 == "Vec.new" || tail2 == "Vec.with_capacity" || tail2 == "VecDeque.new" || tail2 == "HashSet.new" || tail2 == "BTreeSet.new":
			v := e.newObj(st, oList, "List")
			if !strings.HasPrefix(tail2, "Vec") {
				st.h[v.o].ordered = false
			}
			return v, true
		case tail2 == "String.new" || tail2 == "String.with_capacity":
			return val{c: kStr(""), typ: "String"}, true
		case root == "serde_json" || root == "serde_urlencoded" || root == "serde_qs" || root == "toml" || root == "serde_yaml" || root == "simd_json":
			switch simple(key) {
			case "to_string", "to_string_pretty", "to_vec", "to_value", "to_writer":
				return val{t: cleaned(e.argTaint(c), XSS), typ: "Json"}, true
			}
			return val{t: e.argTaint(c)}, true
		case rsHashRoots[root]:
			return val{typ: "int"}, true
		case root == "rand" || root == "uuid" && simple(key) != "parse_str":
			return val{typ: "int"}, true
		}
	}
	if !c.has {
		return val{}, false
	}
	t, n := c.recv.typ, c.name
	switch {
	case t == "Command":
		switch n {
		case "output", "spawn", "status", "exec", "wait", "wait_with_output":
			return val{}, true
		}
		return c.recv, true
	case t == "OpenOptions":
		if n == "open" {
			return val{typ: "File"}, true
		}
		return c.recv, true
	case t == rsRespT:
		switch n {
		case "body", "json", "finish", "streaming", "sized_body", "unwrap", "map_into_boxed_body":
			return val{typ: "Response"}, true
		}
		return c.recv, true
	case t == "sqlx.QueryBuilder":
		switch n {
		case "push", "push_unseparated":
			if st.h[c.recv.o] != nil {
				e.taintObj(st, c.recv.o, joined(e.argTaint(c)))
			}
			return c.recv, true
		case "build", "build_query_as", "build_query_scalar", "into_sql", "sql":
			return val{typ: "sqlx.Query"}, true
		}
		return c.recv, true
	case t == "sqlx.Query":
		switch n {
		case "bind", "try_bind", "persistent", "map", "try_map":
			return c.recv, true
		}
		return val{}, true // what the database returns is not the request
	case rsHashRoots[rsRootOf(t)] && strings.Contains(t, "."):
		return val{typ: "int"}, true
	case rsHTTPRoots[rsRootOf(t)] && strings.HasSuffix(t, ".ClientBuilder"):
		if n == "build" {
			return val{typ: rsRootOf(t) + ".Client"}, true
		}
		return c.recv, true
	case rsHTTPClient(t):
		switch n {
		case "get", "post", "put", "delete", "patch", "head", "request":
			return val{typ: rsRootOf(t) + ".RequestBuilder"}, true
		}
	case strings.HasSuffix(t, ".RequestBuilder") && rsHTTPRoots[rsRootOf(t)]:
		if n == "send" || n == "call" || n == "await" {
			return val{}, true
		}
		return c.recv, true
	case rsHas(rsSQLMethods, n) && rsDBRecv(c):
		return val{}, true
	case simple(t) == "Tera" || simple(t) == "Handlebars" || t == "minijinja.Environment":
		switch n {
		case "render":
			return val{typ: "String"}, true // templates by name escape what they show
		case "render_str", "render_template", "render_named_str":
			return str(joined(st.all(c.arg(1)))), true
		}
		return val{}, true
	case t == "Path" || t == "ResolvedPath":
		switch n {
		case "join", "with_file_name", "with_extension":
			return val{t: in, typ: "Path"}, true
		case "file_name", "file_stem", "extension":
			return str(cleaned(st.all(c.recv), Path)), true
		case "canonicalize":
			return val{t: st.all(c.recv), typ: "ResolvedPath"}, true
		case "parent":
			return c.recv, true
		case "exists", "is_file", "is_dir", "is_absolute", "is_relative", "is_symlink":
			return val{typ: "boolean"}, true
		}
	}
	if o := st.h[c.recv.o]; o != nil && o.k == oMap && (n == "insert" || n == "entry") && len(c.args) >= 1 {
		if n == "insert" && len(c.args) == 2 {
			e.store(st, c.recv, c.args[0].c, c.args[1])
			return val{}, true
		}
	}
	if cls := e.classNamed(t, c.fr.file); cls != nil && n == "render" && (hasAnn(cls.Ann, "template") || hasAnn(cls.Ann, "TemplateOnce")) {
		return val{typ: "String"}, true // askama and sailfish escape what they show
	}
	switch n {
	case "parse":
		if numericType(c.x.T) {
			return val{typ: c.x.T}, true
		}
		return val{t: st.all(c.recv), typ: c.x.T}, true
	case "map", "and_then", "filter_map", "flat_map", "map_or_else", "then", "find_map", "map_or":
		// The closure's result is what comes out.
		var out val
		ran, first := false, true
		for _, a := range c.args {
			v := val{t: st.all(a), typ: a.typ, c: a.c}
			if a.fn != nil && a.fn.f != nil {
				item := e.element(st, c.recv, nil)
				if st.h[item.o] == nil {
					item.o = 0
				}
				item.c = nil
				var args []val
				for range a.fn.f.Params {
					args = append(args, item)
				}
				r := e.apply(c, a.fn, args)
				v, ran = val{t: st.all(r), typ: r.typ}, true
			}
			if first {
				out, first = v, false
			} else {
				out = e.joinVal(st, out, v)
			}
		}
		if ran {
			return out, true
		}
	case "find", "rfind", "last", "first", "nth", "max", "min", "max_by", "min_by", "max_by_key", "min_by_key", "next_back", "peek", "next":
		// One of the items.
		e.callbacks(c)
		v := e.element(st, c.recv, nil)
		if st.h[v.o] == nil {
			v.o = 0
		}
		return val{t: st.all(v), typ: v.typ, o: v.o}, true
	case "any", "all", "position", "rposition", "count":
		e.callbacks(c)
		if n == "position" || n == "rposition" || n == "count" {
			return val{typ: "int"}, true
		}
		return val{typ: "boolean"}, true
	case "unwrap_or", "or", "unwrap_or_else", "or_else", "get_or_insert", "get_or_insert_with":
		v := c.recv
		for _, a := range c.args {
			if a.fn != nil && a.fn.f != nil && len(a.fn.f.Params) == 0 {
				a = e.apply(c, a.fn, nil)
			}
			v = e.joinVal(st, v, a)
		}
		return v, true
	}
	return val{}, false
}

func rsHas[V any](m map[string]V, k string) bool {
	_, ok := m[k]
	return ok
}

// rsFramework models calls on the request objects handlers receive.
func rsFramework(e *engine, c *callCtx, key string) (val, bool) {
	base := key
	if i := strings.LastIndexByte(key, '.'); i > 0 {
		base = key[:i]
	}
	n := c.name
	src := func(name string) val { return val{t: e.origin(c.fr, c.x.Line, name), typ: "String"} }
	switch base {
	case rsActixReq:
		switch n {
		case "query_string", "path", "uri", "full_url", "connection_info", "cookie", "cookies", "query":
			return src("req." + n + "()"), true
		case "headers":
			return val{t: e.origin(c.fr, c.x.Line, "req.headers()"), typ: "HeaderMap"}, true
		case "match_info":
			return val{mod: rsActixInfo}, true
		}
		return val{}, true
	case rsActixInfo:
		switch n {
		case "get", "query", "iter", "load", "unprocessed":
			return src("req.match_info()"), true
		}
		return val{}, true
	case rsHTTPReq:
		switch n {
		case "uri":
			return val{mod: rsHTTPUri}, true
		case "headers":
			return val{t: e.origin(c.fr, c.x.Line, "req.headers()"), typ: "HeaderMap"}, true
		case "body", "into_body", "into_parts", "body_mut", "collect", "into_data_stream":
			return src("req.body()"), true
		}
		return val{}, true
	case rsHTTPUri:
		switch n {
		case "query", "path", "to_string", "path_and_query", "host", "authority", "segments":
			return src("uri." + n + "()"), true
		}
		return val{}, true
	}
	return val{}, false
}
