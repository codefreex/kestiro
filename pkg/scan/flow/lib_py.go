// Copyright 2026 Codefreex. Licensed under the Apache License, Version 2.0.

package flow

import "strings"

// pyRequestAttrs are the parts of a web request a client controls.
var pyRequestAttrs = map[string]bool{"args": true, "form": true, "values": true, "json": true, "data": true, "files": true, "cookies": true, "headers": true,
	"query_string": true, "url": true, "base_url": true, "full_path": true, "path": true, "stream": true, "view_args": true, "referrer": true, "GET": true, "POST": true, "FILES": true,
	"COOKIES": true, "META": true, "body": true, "query_params": true, "path_params": true, "query": true, "match_info": true, "rel_url": true, "query_arguments": true,
	"body_arguments": true, "REQUEST": true, "path_info": true}

const flaskRequest = "flask.request"

// pyWellKnown gives the full name of well-known functions that a file uses
// without a visible import.
var pyWellKnown = map[string]string{"request": flaskRequest, "secure_filename": "werkzeug.utils.secure_filename", "render_template_string": "flask.render_template_string",
	"render_template": "flask.render_template", "send_file": "flask.send_file", "make_response": "flask.make_response", "jsonify": "flask.jsonify", "redirect": "flask.redirect",
	"escape": "markupsafe.escape", "Markup": "markupsafe.Markup", "basename": "os.path.basename", "escape_filter_chars": "ldap.filter.escape_filter_chars", "urlopen": "urllib.request.urlopen",
	"mark_safe": "django.utils.safestring.mark_safe", "FileResponse": "starlette.responses.FileResponse"}

func isRequestMod(m string) bool {
	switch m {
	case flaskRequest, "bottle.request", "quart.request", "sanic.request":
		return true
	}
	return false
}

// sourceMember handles attributes of module-level names ("request.args").
func (e *engine) sourceMember(fr *frame, full string, x *expr) (val, bool) {
	i := strings.LastIndexByte(full, '.')
	if i > 0 && isRequestMod(full[:i]) && pyRequestAttrs[full[i+1:]] {
		if full[i+1:] == "path" && fixedRoute(e.stack) {
			return val{typ: "String"}, true
		}
		return val{t: e.origin(fr, x.Line, "request."+full[i+1:])}, true
	}
	return val{}, false
}

// fixedRoute reports a handler whose route has no variable part: its
// request path can only be the text in the decorator.
func fixedRoute(stack []*fn) bool {
	if len(stack) == 0 || !pyRoute(stack[0]) {
		return false
	}
	n := 0
	for _, a := range stack[0].Ann {
		if len(a.Args) == 0 || a.Args[0].K != eStr {
			continue
		}
		if n++; strings.ContainsAny(a.Args[0].S, "<{") {
			return false
		}
	}
	return n > 0
}

func (e *engine) sourceIndex(fr *frame, b, k val, x *expr) (val, bool) {
	if b.mod == "os.environ" {
		return val{}, true
	}
	return val{}, false
}

func (e *engine) moduleGlobal(mod, name string) *val {
	for _, f := range e.mods[mod] {
		if v, ok := e.moduleVars(f)[name]; ok {
			return &v
		}
	}
	return nil
}

func (e *engine) pyCall(c *callCtx) val {
	fr, st, x := c.fr, c.st, c.x
	var target val
	switch {
	case x.X == nil:
		if v, ok := e.lookup(fr, st, x.S); ok {
			target = v
		} else if f, cls := e.pyResolve(fr, x.S); f != nil || cls != nil {
			target = val{mod: x.S}
		} else {
			target = val{mod: e.freeName(fr, x.S)}
		}
		c.full = target.mod
		if target.mod == "" && target.fn == nil {
			c.full = x.S
		}
	case x.S == "": // a call on the result of a call
		target = e.eval(fr, st, x.X)
		c.recv, c.has, c.typ = target, true, target.typ
	default:
		c.recv, c.has = e.eval(fr, st, x.X), true
		c.typ = c.recv.typ
		if c.recv.mod != "" && c.recv.o == 0 {
			c.full = c.recv.mod + "." + x.S
			target.mod = c.full
			// A name that is neither assigned nor imported here is an object
			// from somewhere else, not a module.
			_, c.has = fr.file.Imports[dottedRoot(x.X)]
			c.has = !c.has
			if _, ok := e.lookup(fr, st, dottedRoot(x.X)); !ok && c.recv.typ == "" {
				c.typ = simple(c.recv.mod)
			}
		} else if o := st.h[c.recv.o]; o != nil && o.k == oInst {
			if v, ok := o.keys[x.S]; ok && v.fn != nil {
				target = v
			}
		}
	}
	c.kw = map[string]val{}
	for i, a := range x.L {
		v := e.eval(fr, st, a)
		if i < len(x.Kw) && x.Kw[i] != "" {
			c.kw[x.Kw[i]] = v
			continue
		}
		c.args = append(c.args, v)
	}
	if target.fn != nil && target.fn.f != nil {
		return e.apply(c, target.fn, c.args)
	}
	// Code of this project: a function, a class or a method.
	if f, cls := e.pyResolve(fr, c.full); cls != nil {
		return e.instance(c, cls)
	} else if f != nil {
		return e.invoke(c, f, val{})
	}
	if c.has || c.recv.typ != "" {
		if cls := e.classNamed(c.recv.typ, fr.file); cls != nil {
			if f := e.method(cls, x.S, len(c.args)); f != nil {
				return e.invoke(c, f, c.recv)
			}
		}
	}
	if l := fr.file.lang(); l.lib != nil {
		if v, ok := e.container(c); ok {
			return v
		}
		return l.lib(e, c)
	}
	e.pySinks(c)
	if v, ok := e.container(c); ok {
		return v
	}
	return e.pyLib(c)
}

func dottedRoot(x *expr) string {
	n := dotted(x)
	return n[:strings.IndexByte(n+".", '.')]
}

// pyResolve finds the project function or class a dotted name means.
func (e *engine) pyResolve(fr *frame, full string) (*fn, *class) {
	if full == "" {
		return nil, nil
	}
	mod, name := "", full
	if i := strings.LastIndexByte(full, '.'); i > 0 {
		mod, name = full[:i], full[i+1:]
	}
	files := e.pkgFiles(fr.file)
	if mod != "" {
		if files = e.mods[mod]; len(files) == 0 && fr.file.lang().pkg && strings.Contains(mod, "/") {
			files = e.findModule(mod, "/") // an import path ending in a project folder
		}
		if len(files) == 0 {
			if cls := e.pyClass(fr, mod); cls != nil { // Class.method
				for _, m := range cls.Fns {
					if m.Name == name {
						return m, nil
					}
				}
			}
			return nil, nil
		}
	}
	for _, f := range files {
		if fn, c := e.topDef(f, name); fn != nil || c != nil {
			return fn, c
		}
	}
	if mod == "" && fr.file.lang().global {
		if fs := e.gfuncs[fr.file.Lang+"\x00"+name]; len(fs) > 0 {
			return fs[0], nil
		}
		if c := e.classNamed(name, fr.file); c != nil {
			return nil, c
		}
	}
	return nil, nil
}

// topDef finds a top-level function or class of a file by name, through an
// index built the first time the file is asked.
func (e *engine) topDef(f *file, name string) (*fn, *class) {
	ix := e.defs[f]
	if ix == nil {
		ix = &defIndex{fns: map[string]*fn{}, classes: map[string]*class{}}
		for _, s := range f.Top {
			if s.K == sDef {
				if _, dup := ix.fns[s.Fn.Name]; !dup {
					ix.fns[s.Fn.Name] = s.Fn
				}
			}
		}
		for _, c := range f.Classes {
			if _, dup := ix.classes[c.Name]; !dup && c.Outer == nil {
				ix.classes[c.Name] = c
			}
		}
		e.defs[f] = ix
	}
	if fn := ix.fns[name]; fn != nil {
		return fn, nil
	}
	return nil, ix.classes[name]
}

type defIndex struct {
	fns     map[string]*fn
	classes map[string]*class
}

func (e *engine) pyClass(fr *frame, full string) *class {
	mod, name := "", full
	if i := strings.LastIndexByte(full, '.'); i > 0 {
		mod, name = full[:i], full[i+1:]
	}
	files := e.pkgFiles(fr.file)
	if mod != "" {
		files = e.mods[mod]
	}
	for _, f := range files {
		for _, c := range f.Classes {
			if c.Name == name {
				return c
			}
		}
	}
	if mod == "" && fr.file.lang().global {
		return e.classNamed(name, fr.file)
	}
	return nil
}

// ------------------------------------------------------------------ sinks

var pyCallSinks = map[string]Sink{
	"os.system": Command, "os.popen": Command, "subprocess.getoutput": Command, "subprocess.getstatusoutput": Command, "commands.getoutput": Command,
	"asyncio.create_subprocess_shell": Command, "pty.spawn": Command,
	"eval": Code, "exec": Code, "compile": Code, "builtins.eval": Code, "builtins.exec": Code, "flask.render_template_string": Code, "jinja2.Template": Code,
	"sqlalchemy.text": SQL, "sqlalchemy.sql.text": SQL, "django.db.models.expressions.RawSQL": SQL,
	"open": Path, "io.open": Path, "codecs.open": Path, "os.open": Path, "os.remove": Path, "os.unlink": Path, "os.rmdir": Path, "os.mkdir": Path, "os.makedirs": Path,
	"os.listdir": Path, "os.scandir": Path, "os.rename": Path, "os.path.exists": Path, "os.path.isfile": Path, "shutil.rmtree": Path, "shutil.copy": Path,
	"shutil.copyfile": Path, "shutil.move": Path, "flask.send_file": Path, "starlette.responses.FileResponse": Path, "fastapi.responses.FileResponse": Path, "django.http.FileResponse": 0, "zipfile.ZipFile": Path, "tarfile.open": Path, "aiofiles.open": Path,
	"flask.redirect": Redirect, "django.shortcuts.redirect": Redirect, "django.http.HttpResponseRedirect": Redirect, "starlette.responses.RedirectResponse": Redirect,
	"fastapi.responses.RedirectResponse": Redirect, "werkzeug.utils.redirect": Redirect,
	"markupsafe.Markup": XSS, "flask.Markup": XSS, "django.utils.safestring.mark_safe": XSS, "django.http.HttpResponse": XSS, "fastapi.responses.HTMLResponse": XSS,
	"starlette.responses.HTMLResponse": XSS,
	"pickle.loads":                     Deserialize, "pickle.load": Deserialize, "cPickle.loads": Deserialize, "cPickle.load": Deserialize, "dill.loads": Deserialize, "_pickle.loads": Deserialize,
	"yaml.unsafe_load": Deserialize, "yaml.full_load": 0, "jsonpickle.decode": Deserialize, "marshal.loads": Deserialize, "shelve.open": Deserialize, "joblib.load": Deserialize,
	"lxml.etree.XPath": XPath, "lxml.etree.ETXPath": XPath, "elementpath.select": XPath, "elementpath.iter_select": XPath, "elementpath.Selector": XPath,
	"requests.get": SSRF, "requests.post": SSRF, "requests.put": SSRF, "requests.delete": SSRF, "requests.head": SSRF, "requests.patch": SSRF, "requests.request": SSRF,
	"urllib.request.urlopen": SSRF, "urllib.request.urlretrieve": SSRF, "urllib2.urlopen": SSRF, "httpx.get": SSRF, "httpx.post": SSRF, "urllib3.request": SSRF,
}

// onlyFirst names calls whose first argument alone is dangerous.
var pyArgs = map[string][]int{"elementpath.select": {1}, "elementpath.iter_select": {1}, "requests.request": {1}, "urllib3.request": {1}, "shutil.copy": nil, "shutil.copyfile": nil, "shutil.move": nil, "os.rename": nil}

func (e *engine) pySinks(c *callCtx) {
	st := c.st
	n := c.full
	all := func(i int) []taint { return st.all(c.arg(i)) }
	if s := pyCallSinks[n]; s != 0 {
		idx, listed := pyArgs[n]
		if !listed {
			idx = []int{0}
		}
		for i, a := range c.args {
			if idx == nil || hasInt(idx, i) {
				e.report(c, s, st.all(a))
			}
		}
	}
	switch {
	case strings.HasPrefix(n, "subprocess."), n == "asyncio.create_subprocess_exec":
		e.pySubprocess(c)
	case strings.HasPrefix(n, "os.exec"), strings.HasPrefix(n, "os.spawn"):
		e.report(c, Command, e.argTaint(c))
	case n == "yaml.load" || n == "yaml.load_all":
		l := c.kw["Loader"]
		if len(c.args) > 1 {
			l = c.args[1]
		}
		if !strings.HasSuffix(l.mod, "SafeLoader") {
			e.report(c, Deserialize, all(0))
		}
	case n == "hashlib.new", n == "hashlib.md5", n == "hashlib.sha1", n == "Crypto.Hash.MD5.new", n == "Crypto.Hash.SHA1.new":
		if u := c.kw["usedforsecurity"]; u.c != nil && !u.c.truth() {
			break
		}
		if n != "hashlib.new" {
			e.flag(c, WeakHash, simple(strings.TrimSuffix(n, ".new")))
		} else if k := c.arg(0).c; k != nil && weakHash(k.text()) {
			e.flag(c, WeakHash, k.text())
		}
	case strings.HasPrefix(n, "random."):
		switch simple(n) {
		case "SystemRandom", "seed", "shuffle", "Random":
		default:
			if strings.Count(n, ".") == 1 {
				e.flag(c, WeakRandom, n+"()")
			}
		}
	case strings.HasPrefix(n, "Crypto.Cipher.DES"), strings.HasPrefix(n, "Crypto.Cipher.ARC4"), strings.HasPrefix(n, "Crypto.Cipher.Blowfish"):
		if simple(n) == "new" {
			e.flag(c, WeakCipher, n)
		}
	case n == "xml.dom.minidom.parseString" || n == "xml.dom.minidom.parse" || n == "xml.sax.parseString" || n == "xml.sax.parse" || n == "xml.dom.pulldom.parseString":
		// The standard parsers skip external entities unless told not to.
		for _, p := range append(append([]val(nil), c.args[min(1, len(c.args)):]...), c.kw["parser"]) {
			if o := st.h[p.o]; o != nil && o.keys["\x00xxe"].c != nil {
				e.report(c, XXE, all(0))
			}
		}
	case strings.HasPrefix(n, "lxml.etree.") && (simple(n) == "fromstring" || simple(n) == "parse" || simple(n) == "XML"):
		for _, p := range append(append([]val(nil), c.args[min(1, len(c.args)):]...), c.kw["parser"]) {
			if o := st.h[p.o]; o != nil && o.keys["\x00xxe"].c != nil {
				e.report(c, XXE, all(0))
			}
		}
	case n == "flask.session.update":
		e.report(c, Trust, e.argTaint(c))
	}
	if !c.has {
		return
	}
	switch c.name {
	case "execute", "executemany", "executescript", "raw", "mogrify":
		if c.name != "raw" || c.typ == "" {
			e.report(c, SQL, all(0))
		}
	case "xpath":
		e.report(c, XPath, all(0))
	case "search", "search_s", "search_ext_s", "search_st", "search_ext", "paged_search":
		if e.imports(c.fr.file, "ldap") || strings.Contains(c.typ, "Ldap") {
			for i := range c.args {
				if i < 3 {
					e.report(c, LDAP, all(i))
				}
			}
			e.report(c, LDAP, st.all(c.kw["search_filter"]))
		}
	case "exists", "open", "read_text", "read_bytes", "write_text", "write_bytes", "unlink", "is_file", "is_dir", "mkdir", "rmdir", "iterdir", "touch", "rename", "stat":
		if c.typ == "Path" || c.typ == "ResolvedPath" {
			e.report(c, Path, c.recv.t)
		}
	case "set_cookie":
		if s, ok := c.kw["secure"]; !ok || s.c != nil && !s.c.truth() {
			e.flag(c, InsecureCookie, "secure flag not set")
		}
	case "setFeature":
		if o := st.h[c.recv.o]; o != nil && c.arg(1).c != nil && strings.Contains(c.arg(0).mod, "external_") {
			p := st.edit(c.recv.o)
			delete(p.keys, "\x00xxe")
			if c.arg(1).c.truth() {
				p.keys["\x00xxe"] = val{c: kBool(true)}
			}
		}
	}
}

// pySubprocess: a string is dangerous with a shell; a list only when a
// shell runs it or untrusted data picks the program.
func (e *engine) pySubprocess(c *callCtx) {
	st := c.st
	a := c.arg(0)
	if len(c.args) == 0 {
		a = c.kw["args"]
	}
	sh := c.kw["shell"]
	shell := sh.c != nil && sh.c.truth()
	o := st.h[a.o]
	if o == nil || shell || !o.ordered {
		e.report(c, Command, st.all(a))
		return
	}
	for i, v := range o.list {
		if i == 0 {
			e.report(c, Command, st.all(v))
			continue
		}
		if p := o.list[i-1].c; p != nil && (p.text() == "-c" || strings.EqualFold(p.text(), "/c")) {
			e.report(c, Command, st.all(v))
		}
	}
}

// sinkStore reports untrusted data stored where the server trusts it.
func (e *engine) sinkStore(fr *frame, st *state, b, k, v val, x *expr) {
	if b.mod == "flask.session" || strings.HasSuffix(b.mod, ".session") && isRequestMod(strings.TrimSuffix(b.mod, ".session")) {
		c := &callCtx{fr: fr, st: st, x: x}
		e.report(c, Trust, unionT(st.all(v), st.all(k)))
	}
}

// sinkOperator handles "folder / name" on pathlib paths.
func (e *engine) sinkOperator(fr *frame, st *state, x *expr, a, b val) (val, bool) {
	if x.S == "/" && fr.file.Lang == "python" && (a.typ == "Path" || a.typ == "ResolvedPath" || b.typ == "Path") {
		return val{t: unionT(st.all(a), st.all(b)), typ: "Path"}, true
	}
	return val{}, false
}

func (e *engine) imports(f *file, part string) bool {
	for _, m := range f.Imports {
		if strings.Contains(m, part) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- library

func (e *engine) pyLib(c *callCtx) val {
	st := c.st
	recvT := st.all(c.recv)
	in := e.argTaint(c)
	for _, v := range c.kw {
		in = unionT(in, st.all(v))
	}
	flat := unionT(recvT, in)
	switch c.full {
	case "int", "float", "bool", "len", "ord", "hash", "id", "round", "abs", "uuid.UUID", "isinstance", "issubclass", "hasattr", "callable", "type", "ipaddress.ip_address":
		if a := c.arg(0); c.full == "len" {
			if a.c != nil && a.c.k == 's' {
				return val{c: kInt(int64(len(a.c.s))), typ: "int"}
			}
			if o := st.h[a.o]; o != nil && o.k == oList && o.ordered {
				return val{c: kInt(int64(len(o.list))), typ: "int"}
			}
		}
		return val{typ: "int"}
	case "str", "repr", "bytes", "bytearray", "format", "ascii":
		a := c.arg(0)
		if c.full == "str" && a.typ == "ResolvedPath" {
			return a
		}
		return val{t: in, c: strOnly(a.c), typ: "String"}
	case "list", "tuple", "set", "frozenset", "sorted", "reversed", "iter":
		if st.h[c.arg(0).o] != nil && c.full != "reversed" && c.full != "sorted" {
			return c.arg(0)
		}
		v := e.newObj(st, oList, "")
		if len(c.args) > 0 {
			o := st.h[v.o]
			o.ordered, o.rest = false, val{t: in}
		}
		return v
	case "dict", "collections.OrderedDict", "collections.defaultdict":
		v := e.newObj(st, oMap, "dict")
		o := st.h[v.o]
		o.keys = map[string]val{}
		for k, w := range c.kw {
			o.keys[k] = w
		}
		if a := st.h[c.arg(0).o]; a != nil && a.k == oMap {
			cp := a.copy()
			st.h[v.o] = cp
		} else {
			o.rest.t = e.argTaint(c)
		}
		return v
	case "html.escape", "markupsafe.escape", "flask.escape", "cgi.escape", "xml.sax.saxutils.escape", "bleach.clean", "django.utils.html.escape", "django.utils.html.conditional_escape", "nh3.clean":
		return val{t: cleaned(in, XSS), typ: "String"}
	case "urllib.parse.quote", "urllib.parse.quote_plus", "urllib.quote", "urllib.parse.urlencode":
		return val{t: cleaned(in, XSS|Path|SSRF), typ: "String"}
	case "shlex.quote", "pipes.quote":
		return val{t: cleaned(in, Command), typ: "String"}
	case "os.path.basename", "werkzeug.utils.secure_filename", "werkzeug.secure_filename":
		return val{t: cleaned(in, Path), typ: "String"}
	case "os.path.realpath", "os.path.abspath", "os.path.normpath":
		return val{t: in, typ: "ResolvedPath"}
	case "ldap3.utils.conv.escape_filter_chars", "ldap.filter.escape_filter_chars", "ldap.dn.escape_dn_chars", "ldap3.utils.dn.escape_rdn":
		return val{t: cleaned(in, LDAP), typ: "String"}
	case "flask.jsonify", "json.dumps", "django.http.JsonResponse":
		return val{t: cleaned(in, XSS), typ: "Json"}
	case "flask.make_response", "flask.Response", "django.http.HttpResponse":
		if m := c.kw["mimetype"]; m.c != nil && !strings.Contains(m.c.s, "html") {
			return val{t: cleaned(in, XSS), typ: "Response"}
		}
		if m := c.kw["content_type"]; m.c != nil && !strings.Contains(m.c.s, "html") {
			return val{t: cleaned(in, XSS), typ: "Response"}
		}
		if o := st.h[c.arg(0).o]; o != nil && o.k == oList && o.ordered && len(o.list) > 0 {
			in = st.all(o.list[0]) // (body, status, headers): only the body is a page
		} else if o != nil && o.k == oMap {
			in = nil // a dict is sent as JSON
		}
		return val{t: in, typ: "Response", o: e.alloc(st, &obj{k: oInst, keys: map[string]val{}})}
	case "flask.render_template", "render_template", "flask.redirect", "flask.abort", "django.shortcuts.render", "flask.url_for", "flask.send_file":
		return val{typ: "Response"} // templates escape their variables
	case "configparser.ConfigParser", "configparser.RawConfigParser", "configparser.SafeConfigParser":
		return e.newObj(st, oMap, "ConfigParser")
	case "pathlib.Path", "pathlib.PurePath", "pathlib.PosixPath":
		return val{t: in, typ: "Path"}
	case "io.StringIO", "io.BytesIO":
		v := e.newObj(st, oBuilder, "StringIO")
		st.h[v.o].rest = val{t: in, typ: "String"}
		return v
	case "xml.sax.make_parser", "lxml.etree.XMLParser":
		v := val{o: e.alloc(st, &obj{k: oInst, keys: map[string]val{}}), typ: "XmlParser"}
		if r := c.kw["resolve_entities"]; r.c != nil && r.c.truth() {
			st.h[v.o].keys["\x00xxe"] = val{c: kBool(true)}
		}
		return v
	case "hashlib.new", "hashlib.md5", "hashlib.sha1", "hashlib.sha256", "hashlib.sha512", "hashlib.sha384":
		return val{typ: "Hash"}
	case "ldap3.Connection", "ldap.initialize":
		return val{typ: "LdapConnection"}
	case "print", "logging.info", "logging.debug", "logging.error", "logging.warning":
		return val{}
	case "os.path.join":
		return val{t: in, typ: "String"}
	case "os.environ.get", "os.getenv", "sys.exit", "platform.system":
		return val{typ: "String"}
	}
	if strings.HasPrefix(c.full, "hashlib.") || c.typ == "Hash" {
		return val{typ: "String"}
	}
	switch c.name {
	case "resolve", "absolute":
		if c.typ == "Path" || c.typ == "ResolvedPath" {
			return val{t: flat, typ: "ResolvedPath"}
		}
	case "join":
		if c.recv.c != nil || c.typ == "String" {
			ts := st.all(c.arg(0))
			t := "String"
			if htmlText(c.recv.c) {
				t = "Html"
			}
			return val{t: unionT(ts, recvT), typ: t}
		}
	case "format":
		// '{0[key]}' reads only the entries it names.
		v := val{t: flat, typ: "String"}
		if htmlText(c.recv.c) {
			v.typ = "Html"
		}
		return v
	case "replace":
		if a, b := c.arg(0).c, c.arg(1).c; a != nil && b != nil {
			if s := replaced(a.text(), b.text(), false); s != 0 {
				return val{t: cleaned(flat, s), typ: "String"}
			}
		}
	case "cursor", "execute", "fetchall", "fetchone", "fetchmany", "commit", "close", "digest", "hexdigest":
		return val{}
	case "decode", "encode", "strip", "lstrip", "rstrip", "lower", "upper", "title", "splitlines", "partition", "expandtabs", "zfill":
		v := val{t: flat, typ: "String"}
		if c.name == "decode" || c.name == "encode" || c.name == "strip" {
			v.c = strOnly(c.recv.c)
		}
		if len(v.t) == 0 && c.recv.typ != "" {
			v.typ = c.recv.typ
		}
		return v
	case "isdigit", "isalnum", "isalpha":
		return val{typ: "boolean"}
	}
	if c.recv.c != nil && c.recv.c.k == 's' {
		if k, t := stringMethod(c); k != nil {
			return val{c: k, typ: t}
		}
	}
	e.callbacks(c)
	if c.has && len(in) > 0 && mutator(c.name) {
		e.taintExpr(c, c.x.X, in)
	}
	if quietResult(c.name) || c.name == "isfile" || c.name == "isdir" {
		return val{typ: "boolean"}
	}
	t := ""
	if c.full != "" && c.recv.o == 0 && len(simple(c.full)) > 0 && simple(c.full)[0] >= 'A' && simple(c.full)[0] <= 'Z' {
		t = simple(c.full)
	}
	return val{t: flat, typ: t}
}

func strOnly(k *konst) *konst {
	if k != nil && k.k == 's' {
		return k
	}
	if k != nil && k.k == 'i' {
		return kStr(k.text())
	}
	return nil
}
