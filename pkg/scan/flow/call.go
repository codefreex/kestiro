// Copyright 2026 Codefreex. Licensed under the Apache License, Version 2.0.

package flow

import (
	"sort"
	"strings"
)

// callCtx is one call being evaluated.
type callCtx struct {
	fr   *frame
	st   *state
	x    *expr
	name string
	typ  string // receiver type, or the class of a static call
	full string // Python: dotted name of the callee
	recv val
	has  bool // there is a receiver value
	args []val
	kw   map[string]val
	ctor bool // "new T(...)" of a class that is not project code
}

func (c *callCtx) arg(i int) val {
	if i < len(c.args) {
		return c.args[i]
	}
	return val{}
}

func (e *engine) argTaint(c *callCtx) []taint {
	var ts []taint
	for _, a := range c.args {
		ts = unionT(ts, c.st.all(a))
	}
	return ts
}

func (e *engine) call(fr *frame, st *state, x *expr) val {
	if x.S == "\x00enter" { // with e as v
		v := e.eval(fr, st, x.L[0])
		return v
	}
	c := &callCtx{fr: fr, st: st, x: x, name: x.S}
	if fr.file.lang().static {
		return e.javaCall(c)
	}
	return e.pyCall(c)
}

func (e *engine) javaCall(c *callCtx) val {
	fr, st, x := c.fr, c.st, c.x
	if x.X == nil {
		c.args = e.evals(fr, st, x.L)
		if x.S == "this" || x.S == "super" {
			cls := fr.cls
			if x.S == "super" && cls != nil {
				cls = e.classNamed(cls.Super, fr.file)
			}
			if cls != nil {
				for _, f := range cls.Fns {
					if f.Ctor && len(f.Params) == len(c.args) {
						e.inline(c, f, fr.this)
						break
					}
				}
			}
			return val{}
		}
		for cls := fr.cls; cls != nil; cls = cls.Outer {
			if f := e.method(cls, x.S, len(c.args)); f != nil {
				return e.invoke(c, f, fr.this)
			}
		}
		return e.unknown(c)
	}
	if n := dotted(x.X); n != "" && n != "this" {
		root := n[:strings.IndexByte(n+".", '.')]
		if _, ok := e.lookup(fr, st, root); !ok {
			if v := e.eval(fr, st, x.X); v.typ != "" { // a static field of a known class
				c.recv, c.typ, c.has = v, v.typ, true
			} else {
				c.typ = simple(n)
			}
		}
	}
	if c.typ == "" && !c.has {
		c.recv, c.has = e.eval(fr, st, x.X), true
		c.typ = c.recv.typ
	}
	c.args = e.evals(fr, st, x.L)
	if x.X.K == eName && x.X.S == "super" && fr.cls != nil {
		if f := e.method(e.classNamed(fr.cls.Super, fr.file), x.S, len(c.args)); f != nil {
			return e.invoke(c, f, fr.this)
		}
		c.recv, c.typ = fr.this, fr.cls.Super
	}
	if cls := e.classNamed(c.typ, fr.file); cls != nil {
		if o := st.h[c.recv.o]; o != nil && o.cls != nil {
			cls = o.cls
		}
		if f := e.method(cls, x.S, len(c.args)); f != nil {
			if len(f.Body) > 0 {
				return e.invoke(c, f, c.recv)
			}
			return e.dispatch(c, cls)
		}
	}
	if l := fr.file.lang(); l.lib != nil {
		if v, ok := e.container(c); ok {
			return v
		}
		return l.lib(e, c)
	}
	e.javaSinks(c)
	if v, ok := e.javaSource(c); ok {
		return v
	}
	if v, ok := e.container(c); ok {
		return v
	}
	if v, ok := e.javaLib(c); ok {
		return v
	}
	return e.unknown(c)
}

// dispatch follows an interface or abstract method into the classes of the
// project that implement it.
func (e *engine) dispatch(c *callCtx, cls *class) val {
	var out val
	n := 0
	seen := map[*class]bool{}
	var walk func(name string, d int)
	walk = func(name string, d int) {
		for _, s := range e.subs[name] {
			if seen[s] || n >= 32 || d > 4 || e.shallow {
				continue
			}
			seen[s] = true
			for _, f := range s.Fns {
				if f.Name == c.name && len(f.Params) == len(c.args) && len(f.Body) > 0 {
					v := e.invoke(c, f, c.recv)
					if n == 0 {
						out = v
					} else {
						out = e.joinVal(c.st, out, v)
					}
					n++
				}
			}
			walk(s.Name, d+1)
		}
	}
	walk(cls.Name, 0)
	if n == 0 {
		return e.unknown(c)
	}
	return out
}

// unknown models a call into code that is not part of the project: what
// goes in may come out.
func (e *engine) unknown(c *callCtx) val {
	st := c.st
	if v, ok := e.sanitizer(c); ok {
		return v
	}
	in := e.argTaint(c)
	for _, k := range sortedKeys(c.kw) {
		in = unionT(in, st.all(c.kw[k]))
	}
	e.callbacks(c)
	if len(in) > 0 && mutator(c.name) && c.x.X != nil {
		e.taintExpr(c, c.x.X, in)
	}
	if quietResult(c.name) {
		return val{typ: "boolean"}
	}
	out := val{typ: resultType(c)}
	if c.has {
		out.t = st.all(c.recv)
	}
	out.t = unionT(out.t, in)
	if numericType(out.typ) {
		out.t = nil
	}
	return out
}

// taintExpr adds taint to the variable or object an expression names.
func (e *engine) taintExpr(c *callCtx, x *expr, ts []taint) {
	for x != nil && x.K == eCall && x.X != nil {
		x = x.X
	}
	if x == nil {
		return
	}
	if x.K == eName {
		if v, ok := c.st.v[x.S]; ok {
			if c.st.h[v.o] != nil {
				o := c.st.edit(v.o)
				o.rest.t = unionT(o.rest.t, ts)
				return
			}
			v.t, v.c = unionT(v.t, ts), nil
			c.st.v[x.S] = v
		}
	}
}

func sortedKeys(m map[string]val) []string {
	if len(m) == 0 {
		return nil
	}
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

func mutator(n string) bool {
	for _, p := range []string{"set", "add", "append", "put", "write", "push", "insert", "update", "load", "concat", "offer", "print", "param", "with"} {
		if strings.HasPrefix(n, p) {
			return true
		}
	}
	return false
}

var quietNames = map[string]bool{"length": true, "size": true, "equals": true, "equalsIgnoreCase": true, "contains": true, "containsKey": true,
	"containsValue": true, "startsWith": true, "endsWith": true, "startswith": true, "endswith": true, "isEmpty": true, "indexOf": true, "lastIndexOf": true,
	"compareTo": true, "compareToIgnoreCase": true, "hashCode": true, "matches": true, "exists": true, "count": true, "available": true, "find": true,
	"regionMatches": true, "len": true, "isinstance": true, "hasattr": true, "index": true, "ord": true, "getStatus": true, "getContentLength": true, "currentTimeMillis": true}

func quietResult(n string) bool {
	if quietNames[n] {
		return true
	}
	for _, p := range []string{"is", "has", "can"} {
		if len(n) > len(p) && strings.HasPrefix(n, p) && n[len(p)] >= 'A' && n[len(p)] <= 'Z' {
			return true
		}
	}
	return false
}

// callbacks runs closures handed to library code with what the receiver
// holds ("list.forEach(x -> ...)").
func (e *engine) callbacks(c *callCtx) {
	all := c.args
	for _, k := range sortedKeys(c.kw) {
		all = append(all[:len(all):len(all)], c.kw[k])
	}
	for _, a := range all {
		if a.fn == nil || a.fn.f == nil || len(a.fn.f.Params) > 3 {
			continue
		}
		var in []val
		for range a.fn.f.Params {
			v := e.element(c.st, c.recv, nil)
			if c.st.h[v.o] == nil {
				v.o = 0
			}
			v.c = nil
			in = append(in, v)
		}
		e.apply(c, a.fn, in)
	}
}

// apply runs a closure in the current state.
func (e *engine) apply(c *callCtx, cl *closure, args []val) val {
	if c.fr.depth >= maxCallDepth || e.onStack(cl.f) {
		return val{}
	}
	sub := &callCtx{fr: c.fr, st: c.st, x: c.x, name: cl.f.Name, args: args, kw: c.kw}
	return e.run(sub, cl.f, cl.this, cl.env, cl.cls)
}

func (e *engine) onStack(f *fn) bool {
	for _, s := range e.stack {
		if s == f {
			return true
		}
	}
	return false
}

// invoke follows a call into project code when it can matter: when tainted
// data or a request goes in, or the callee reads request data itself.
func (e *engine) invoke(c *callCtx, f *fn, this val) val {
	if !e.worth(c, f, this) {
		return val{typ: f.Ret}
	}
	return e.inline(c, f, this)
}

func (e *engine) worth(c *callCtx, f *fn, this val) bool {
	carries := func(v val) bool {
		if len(c.st.all(v)) > 0 || requestType(v.typ) || v.mod == "flask.request" || v.fn != nil || requestMod(v.mod) {
			return true
		}
		if o := c.st.h[v.o]; o != nil {
			for _, k := range o.keys {
				if requestType(k.typ) || k.mod == "flask.request" {
					return true
				}
			}
		}
		return false
	}
	if carries(this) {
		return true
	}
	for _, a := range c.args {
		if carries(a) {
			return true
		}
	}
	for _, a := range c.kw {
		if carries(a) {
			return true
		}
	}
	return e.reads(f, 0)
}

// requestMod: a module-like value a language gives request objects
// ("express.request", "gin.context"). Handing one to a helper is worth
// following, since the helper may read from it.
func requestMod(m string) bool {
	m = strings.ToLower(m)
	return m != "" && (strings.Contains(m, "request") || strings.HasSuffix(m, ".context") || strings.HasSuffix(m, ".ctx"))
}

func requestType(t string) bool {
	switch t {
	case "HttpServletRequest", "ServletRequest", "HttpServletRequestWrapper", "ServerHttpRequest", "MultipartHttpServletRequest", "WebRequest", "NativeWebRequest", "HttpServletResponse", "ServletResponse", "StaplerRequest", "StaplerRequest2", "StaplerResponse", "StaplerResponse2", "SlingHttpServletRequest", "SlingHttpServletResponse":
		return true
	}
	return false
}

func (e *engine) inline(c *callCtx, f *fn, this val) val {
	if c.fr.depth >= maxCallDepth || e.onStack(f) || len(f.Body) == 0 || e.shallow {
		v := e.unknown(c)
		if v.typ == "" {
			v.typ = f.Ret
		}
		return v
	}
	if this.typ == "" && f.Cls != nil {
		this.typ = f.Cls.Name
	}
	return e.run(c, f, this, nil, f.Cls)
}

// run evaluates a function body with the given arguments in the caller's
// heap and returns the joined result.
func (e *engine) run(c *callCtx, f *fn, this val, env map[string]val, cls *class) val {
	e.stack = append(e.stack, f)
	defer func() { e.stack = e.stack[:len(e.stack)-1] }()
	fr := &frame{f: f, file: f.File, cls: cls, this: this, env: env, depth: c.fr.depth + 1}
	in := &state{v: make(map[string]val, len(f.Params)+4), h: c.st.h, cost: &e.steps}
	if ct, ok := c.st.v[ctKey]; ok {
		in.v[ctKey] = ct
	}
	ps := f.Params
	if f.File != nil && f.File.lang().self && f.Cls != nil && !f.Static && len(ps) > 0 && f.Name != "<lambda>" {
		in.v[ps[0].Name] = this
		ps = ps[1:]
	}
	for i, p := range ps {
		var v val
		switch {
		case p.Rest:
			l := e.newObj(in, oList, "")
			if i < len(c.args) {
				if len(c.args) == i+1 && in.h[c.args[i].o] != nil && in.h[c.args[i].o].k == oList {
					l = c.args[i]
				} else {
					in.h[l.o].list = append([]val(nil), c.args[i:]...)
				}
			}
			v = l
		case i < len(c.args):
			v = c.args[i]
		default:
			if k, ok := c.kw[p.Name]; ok {
				v = k
			} else if p.Def != nil {
				v = e.eval(fr, in, p.Def)
			}
		}
		if p.T != "" && (v.typ == "" || !keepsType[v.typ]) {
			if v.typ == "" || e.classNamed(v.typ, f.File) == nil {
				v.typ = p.T
			}
		}
		in.v[p.Name] = v
	}
	// The callee must not change the caller's map in place.
	in = in.copy()
	end := e.block(fr, in, f.Body)
	out := e.join(fr.out, end)
	if out != nil {
		c.st.h = out.h
		if ct, ok := out.v[ctKey]; ok {
			c.st.v[ctKey] = ct
		}
	}
	v := fr.ret
	if v.typ == "" {
		v.typ = f.Ret
	}
	if numericType(f.Ret) {
		v.t = nil
	}
	return v
}

func (e *engine) construct(fr *frame, st *state, x *expr) val {
	args := e.evals(fr, st, x.L)
	c := &callCtx{fr: fr, st: st, x: x, name: x.T, typ: x.T, args: args}
	cls := x.Cls
	if cls == nil {
		cls = e.classNamed(x.T, fr.file)
	}
	if cls != nil {
		return e.instance(c, cls)
	}
	if l := fr.file.lang(); l.lib != nil {
		// A library class: the language's model decides (c.ctor is set,
		// c.name and c.typ are the class's name).
		c.ctor = true
		return l.lib(e, c)
	}
	e.javaNewSinks(c)
	return e.javaNew(c)
}

// instance builds an object of a project class and runs its constructor.
func (e *engine) instance(c *callCtx, cls *class) val {
	st := c.st
	v := val{o: e.alloc(st, &obj{k: oInst, keys: map[string]val{}, cls: cls}), typ: cls.Name}
	var ctor *fn
	worth := false
	for _, f := range cls.Fns {
		n := len(f.Params)
		if f.File.lang().self {
			n--
		}
		if f.Ctor && (n == len(c.args) || f.File.lang().loose) {
			ctor = f
		}
	}
	if ctor != nil {
		worth = e.worth(c, ctor, val{})
	}
	if worth && c.fr.depth < maxCallDepth {
		e.inline(c, ctor, v)
	} else if ts := e.argTaint(c); len(ts) > 0 {
		st.edit(v.o).rest.t = ts
	}
	return v
}

func (e *engine) method(cls *class, name string, n int) *fn { return e.methodAt(cls, name, n, 0) }

// optionalFrom: every parameter from position n on has a default value, so
// a call with n arguments fits.
func optionalFrom(ps []param, n int) bool {
	if n >= len(ps) {
		return false
	}
	for _, p := range ps[n:] {
		if p.Def == nil {
			return false
		}
	}
	return true
}

// methodAt looks a method up through the class's parents. Types are matched
// by short name, so parents can form a loop; up bounds how far it climbs.
func (e *engine) methodAt(cls *class, name string, n, up int) *fn {
	var loose *fn
	for d := up; cls != nil && d < 8; d++ {
		for _, f := range cls.Fns {
			if f.Name != name || f.Ctor {
				continue
			}
			if len(f.Params) == n || cls.File.lang().loose || optionalFrom(f.Params, n) {
				return f
			}
			if k := len(f.Params); k > 0 && f.Params[k-1].Rest && n >= k-1 {
				loose = f
			}
		}
		if loose != nil {
			return loose
		}
		if cls.Iface {
			for _, i := range cls.Ifaces {
				if p := e.classNamed(i, cls.File); p != nil && p != cls {
					if f := e.methodAt(p, name, n, d+1); f != nil {
						return f
					}
				}
			}
			return nil
		}
		next := e.classNamed(cls.Super, cls.File)
		if next == cls {
			return nil
		}
		cls = next
	}
	return nil
}

// ------------------------------------------------------------- containers

func (e *engine) container(c *callCtx) (val, bool) {
	o := c.st.h[c.recv.o]
	if !c.has || o == nil {
		return val{}, false
	}
	switch o.k {
	case oList:
		return e.listCall(c, o)
	case oMap:
		return e.mapCall(c, o)
	case oBuilder:
		return e.builderCall(c, o)
	}
	return val{}, false
}

func (e *engine) listCall(c *callCtx, o *obj) (val, bool) {
	st, id := c.st, c.recv.o
	java := c.fr.file.lang().static
	idx := func(i int) (int, bool) {
		if a := c.arg(i); a.c != nil && a.c.k == 'i' {
			n := int(a.c.i)
			if n < 0 {
				n += len(o.list)
			}
			return n, n >= 0 && n <= len(o.list)
		}
		return 0, false
	}
	insert := func(at int, v val) {
		n := st.edit(id)
		if !n.ordered || len(n.list) > 256 {
			n.ordered = false
			n.rest.t = unionT(n.rest.t, st.all(v))
			return
		}
		n.list = append(n.list, val{})
		copy(n.list[at+1:], n.list[at:])
		n.list[at] = v
	}
	loosen := func() {
		n := st.edit(id)
		n.rest.t = st.all(c.recv)
		n.list, n.ordered = nil, false
	}
	remove := func(at int) val {
		v := o.list[at]
		n := st.edit(id)
		n.list = append(n.list[:at:at], n.list[at+1:]...)
		return v
	}
	switch c.name {
	case "add", "append", "addLast", "addElement", "offer", "offerLast", "push":
		if c.name == "add" && len(c.args) == 2 {
			if at, ok := idx(0); ok {
				insert(at, c.args[1])
			} else {
				loosen()
				e.taintObj(st, id, st.all(c.args[1]))
			}
			return val{}, true
		}
		insert(len(o.list), c.arg(0))
		return val{typ: "boolean"}, true
	case "insert":
		if at, ok := idx(0); ok {
			insert(at, c.arg(1))
		} else {
			loosen()
			e.taintObj(st, id, st.all(c.arg(1)))
		}
		return val{}, true
	case "addFirst", "offerFirst", "appendleft":
		insert(0, c.arg(0))
		return val{}, true
	case "addAll", "extend":
		a := c.arg(len(c.args) - 1)
		if b := st.h[a.o]; b != nil && b.ordered && o.ordered && len(c.args) == 1 {
			n := st.edit(id)
			n.list = append(n.list, b.list...)
		} else {
			loosen()
			e.taintObj(st, id, st.all(a))
		}
		return val{}, true
	case "remove", "pop", "removeFirst", "removeLast", "removeElementAt", "poll", "pollFirst", "pollLast", "popleft":
		if !o.ordered {
			return val{t: st.all(c.recv)}, true
		}
		at, ok := len(o.list)-1, len(o.list) > 0
		switch {
		case len(c.args) == 0:
			if c.name == "remove" || c.name == "removeFirst" || c.name == "poll" || c.name == "pollFirst" || c.name == "popleft" {
				at = 0
			}
		case c.name == "remove" && !java:
			at, ok = -1, false
			for i, v := range o.list {
				if v.c != nil && sameK(v.c, c.args[0].c) {
					at, ok = i, true
					break
				}
			}
		default:
			at, ok = idx(0)
		}
		if ok && at < len(o.list) {
			return remove(at), true
		}
		loosen()
		return val{t: st.all(c.recv)}, true
	case "get", "elementAt", "getFirst", "getLast", "firstElement", "lastElement", "peek", "element", "peekFirst", "next", "nextElement", "previous":
		switch {
		case len(c.args) == 1:
			return e.element(st, c.recv, c.args[0].c), true
		case strings.HasPrefix(c.name, "get") || strings.HasSuffix(c.name, "Element"):
			at := int64(0)
			if strings.Contains(strings.ToLower(c.name), "last") {
				at = -1
			}
			return e.element(st, c.recv, kInt(at)), true
		}
		return e.element(st, c.recv, nil), true
	case "set", "setElementAt":
		if at, ok := idx(0); ok && at < len(o.list) {
			st.edit(id).list[at] = c.arg(1)
		} else {
			loosen()
			e.taintObj(st, id, st.all(c.arg(1)))
		}
		return val{}, true
	case "clear", "removeAllElements":
		n := st.edit(id)
		n.list, n.rest, n.ordered = nil, val{}, true
		return val{}, true
	case "size", "length", "__len__":
		if o.ordered {
			return val{c: kInt(int64(len(o.list))), typ: "int"}, true
		}
		return val{typ: "int"}, true
	case "isEmpty":
		if o.ordered {
			return val{c: kBool(len(o.list) == 0), typ: "boolean"}, true
		}
		return val{typ: "boolean"}, true
	case "toArray", "iterator", "listIterator", "elements", "stream", "copy", "clone", "asList", "parallelStream", "sorted", "distinct", "limit", "skip", "peekable":
		return c.recv, true
	case "sort", "reverse", "shuffle":
		loosen()
		return val{}, true
	}
	return val{}, false
}

func (e *engine) taintObj(st *state, id int, ts []taint) {
	if len(ts) > 0 && st.h[id] != nil {
		o := st.edit(id)
		o.rest.t = unionT(o.rest.t, ts)
	}
}

func (e *engine) mapCall(c *callCtx, o *obj) (val, bool) {
	st, id := c.st, c.recv.o
	if c.recv.typ == "ConfigParser" && (c.name == "set" || c.name == "get") && len(c.args) >= 2 {
		sec, key := c.args[0].c, c.args[1].c
		if sec == nil || key == nil {
			return val{}, false
		}
		k := kStr(sec.text() + "\x1f" + key.text())
		if c.name == "set" {
			e.store(st, c.recv, k, c.arg(2))
			return val{}, true
		}
		return e.element(st, c.recv, k), true
	}
	read := func(def val) val {
		k := c.arg(0).c
		if k == nil {
			return val{t: unionT(st.all(c.recv), def.t)}
		}
		if v, ok := o.keys[k.text()]; ok {
			if len(o.rest.t) > 0 {
				v.t, v.c = unionT(v.t, o.rest.t), nil
			}
			return v
		}
		def.t = unionT(unionT(def.t, o.rest.t), c.recv.t)
		return def
	}
	switch c.name {
	case "put", "putIfAbsent", "setProperty", "setdefault", "addAttribute", "setAttribute", "__setitem__", "set":
		if len(c.args) >= 2 {
			e.store(st, c.recv, c.args[0].c, c.args[1])
			return c.arg(1), true
		}
	case "get", "getOrDefault", "getProperty", "getAttribute":
		def := c.arg(1)
		return read(def), true
	case "remove", "pop":
		v := read(c.arg(1))
		if k := c.arg(0).c; k != nil {
			delete(st.edit(id).keys, k.text())
		}
		return v, true
	case "putAll", "update":
		b := st.h[c.arg(0).o]
		if b != nil && b.k == oMap {
			n := st.edit(id)
			if n.keys == nil {
				n.keys = map[string]val{}
			}
			for k, v := range b.keys {
				n.keys[k] = v
			}
			n.rest.t = unionT(n.rest.t, b.rest.t)
		} else {
			e.taintObj(st, id, st.all(c.arg(0)))
		}
		for k, v := range c.kw {
			e.store(st, c.recv, kStr(k), v)
		}
		return val{}, true
	case "clear":
		n := st.edit(id)
		n.keys, n.rest = nil, val{}
		return val{}, true
	case "containsKey":
		if k := c.arg(0).c; k != nil {
			if _, ok := o.keys[k.text()]; ok {
				return val{c: kBool(true), typ: "boolean"}, true
			}
		}
		return val{typ: "boolean"}, true
	case "size", "isEmpty":
		return val{typ: "int"}, true
	case "keySet", "keys", "stringPropertyNames":
		l := e.newObj(st, oList, "")
		n := st.h[l.o]
		n.ordered, n.rest = false, val{t: c.recv.t}
		return l, true
	case "values", "entrySet", "items", "elements":
		l := e.newObj(st, oList, "")
		n := st.h[l.o]
		n.ordered, n.rest = false, val{t: st.all(c.recv)}
		if c.name == "values" {
			ks := make([]string, 0, len(o.keys))
			for k := range o.keys {
				ks = append(ks, k)
			}
			sort.Strings(ks)
			if len(ks) == 1 && len(o.rest.t) == 0 {
				n.list, n.ordered, n.rest = []val{o.keys[ks[0]]}, true, val{}
			}
		}
		return l, true
	case "load":
		if a := c.arg(0); a.typ == "ConstStream" && a.c != nil {
			if ps := e.props[baseName(a.c.s)]; ps != nil {
				n := st.edit(id)
				if n.keys == nil {
					n.keys = map[string]val{}
				}
				for k, v := range ps {
					n.keys[k] = val{c: kStr(v), typ: "String"}
				}
				return val{}, true
			}
		}
		e.taintObj(st, id, st.all(c.arg(0)))
		return val{}, true
	case "copy", "clone":
		n := *o
		return val{o: e.alloc(st, n.copy()), typ: c.recv.typ, t: c.recv.t}, true
	}
	return val{}, false
}

func baseName(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		return p[i+1:]
	}
	return p
}

func (e *engine) builderCall(c *callCtx, o *obj) (val, bool) {
	st, id := c.st, c.recv.o
	switch c.name {
	case "append", "insert", "replace", "write", "print", "println", "add":
		n := st.edit(id)
		a := c.arg(len(c.args) - 1)
		ts := e.argTaint(c)
		if n.rest.c != nil && a.c != nil && (c.name == "append" || c.name == "write") && len(c.args) == 1 && len(n.rest.c.s) < 1<<14 {
			n.rest.c = kStr(n.rest.c.s + a.c.text())
		} else {
			if htmlText(n.rest.c) || htmlText(a.c) || a.typ == "Html" {
				n.rest.typ = "Html"
			}
			n.rest.c = nil
		}
		n.rest.t = joined(unionT(n.rest.t, ts))
		return c.recv, true
	case "toString", "substring", "getvalue", "toByteArray", "getBuffer":
		v := o.rest
		if v.typ == "" {
			v.typ = "String"
		}
		if c.name != "toString" && c.name != "getvalue" {
			v.c = nil
		}
		return v, true
	case "setLength", "delete":
		if a := c.arg(0); a.c != nil && a.c.k == 'i' && a.c.i == 0 && (c.name == "setLength" || len(c.args) == 2) {
			n := st.edit(id)
			n.rest = val{typ: "String"}
			if c.name == "setLength" {
				n.rest.c = kStr("")
			}
		}
		return c.recv, true
	case "reverse", "deleteCharAt", "setCharAt":
		n := st.edit(id)
		n.rest.c = nil
		n.rest.t = unionT(n.rest.t, e.argTaint(c))
		return c.recv, true
	case "length", "capacity", "indexOf", "lastIndexOf":
		return val{typ: "int"}, true
	}
	return val{}, false
}
