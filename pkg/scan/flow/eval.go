// Copyright 2026 Codefreex. Licensed under the Apache License, Version 2.0.

package flow

import (
	"regexp"
	"strings"
)

const (
	maxCallDepth  = 6
	stepsPerEntry = 60000
)

// frame is one function being followed.
type frame struct {
	f     *fn
	file  *file
	cls   *class
	this  val
	env   map[string]val // variables of the enclosing function
	ret   val
	out   *state // joined state at every return
	any   bool   // a return value was seen
	depth int
	loops []*loop
	yield *state // joined state at a switch value
	yv    val
	yany  bool
}

type loop struct{ brk, cont *state }

type tooLong struct{}

// step counts work. Past the budget an entry point stops following calls
// into project code (they are then treated like library calls) so that
// its own body still runs to the end; at twice the budget it gives up.
func (e *engine) step() {
	e.steps++
	if e.steps > stepsPerEntry {
		e.shallow = true
		if e.steps > 2*stepsPerEntry {
			panic(tooLong{})
		}
	}
}

func (e *engine) block(fr *frame, st *state, ss []*stmt) *state {
	for _, s := range ss {
		if st == nil {
			return nil
		}
		st = e.exec(fr, st, s)
	}
	return st
}

// exec runs one statement and returns the state after it, or nil when
// control never gets past it.
func (e *engine) exec(fr *frame, st *state, s *stmt) *state {
	e.step()
	switch s.K {
	case sExpr:
		e.eval(fr, st, s.E)
	case sVar:
		v := val{}
		if s.E != nil {
			v = e.eval(fr, st, s.E)
		}
		if s.T != "" && s.T != "var" && (v.typ == "" || !keepsType[v.typ]) {
			v.typ = s.T
		}
		st.v[s.Name] = v
	case sBlock:
		return e.block(fr, st, s.Body)
	case sIf:
		c := e.eval(fr, st, s.E)
		var a, b *state
		if c.c == nil || c.c.truth() {
			a = st.copy()
			e.refine(fr, a, s.E, true)
			a = e.block(fr, a, s.Body)
		}
		if c.c == nil || !c.c.truth() {
			b = st
			e.refine(fr, b, s.E, false)
			b = e.block(fr, b, s.Else)
		}
		return e.join(a, b)
	case sLoop:
		return e.loop(fr, st, s)
	case sEach:
		return e.each(fr, st, s)
	case sSwitch:
		return e.swtch(fr, st, s)
	case sTry:
		st = e.block(fr, st, s.Init)
		if st == nil {
			return nil
		}
		pre := st.copy()
		e.thrown = append(e.thrown, nil)
		out := e.block(fr, st, s.Body)
		caught := e.thrown[len(e.thrown)-1]
		e.thrown = e.thrown[:len(e.thrown)-1]
		in := e.join(pre, out)
		for _, h := range s.Cases {
			hs := in.copy()
			if h.Capture != "" {
				// An exception's message often repeats the text that caused
				// it: what was thrown in the body comes out of getMessage().
				hs.v[h.Capture] = val{typ: "Exception", t: caught}
			}
			out = e.join(out, e.block(fr, hs, h.Body))
		}
		if len(s.Else) > 0 {
			if out == nil {
				e.block(fr, in.copy(), s.Else)
				return nil
			}
			out = e.block(fr, out, s.Else)
		}
		return out
	case sReturn:
		v := val{}
		if s.E != nil {
			v = e.eval(fr, st, s.E)
		}
		e.onReturn(fr, st, v, s)
		if fr.any {
			// Join the values in a state that knows both heaps.
			fr.out = e.join(fr.out, st)
			fr.ret = e.joinVal(fr.out, fr.ret, v)
		} else {
			fr.out, fr.ret, fr.any = st, v, true
		}
		return nil
	case sThrow:
		if s.E != nil {
			v := e.eval(fr, st, s.E)
			if n := len(e.thrown); n > 0 {
				e.thrown[n-1] = unionT(e.thrown[n-1], st.all(v))
			}
		}
		return nil
	case sYield:
		v := e.eval(fr, st, s.E)
		if fr.yany {
			fr.yield = e.join(fr.yield, st)
			fr.yv = e.joinVal(fr.yield, fr.yv, v)
		} else {
			fr.yield, fr.yv, fr.yany = st, v, true
		}
		return nil
	case sBreak, sContinue:
		if n := len(fr.loops); n > 0 {
			l := fr.loops[n-1]
			if s.K == sBreak {
				l.brk = e.join(l.brk, st)
			} else {
				l.cont = e.join(l.cont, st)
			}
		}
		return nil
	case sDef:
		c := &closure{f: s.Fn, env: st.v, cls: fr.cls, this: fr.this}
		if fr.env != nil {
			c.env = make(map[string]val, len(fr.env)+len(st.v))
			for k, v := range fr.env {
				c.env[k] = v
			}
			for k, v := range st.v {
				c.env[k] = v
			}
		}
		st.v[s.Fn.Name] = val{fn: c}
		e.nested(c)
	}
	return st
}

// keepsType are types learned from a call that say more than the declared
// type of the variable (a writer that writes to an HTTP response).
var keepsType = map[string]bool{"ResponseWriter": true, "FixedURL": true, "ConstStream": true, "HttpServletRequest": true, "HttpServletResponse": true, "HttpSession": true}

func (e *engine) loop(fr *frame, st *state, s *stmt) *state {
	st = e.block(fr, st, s.Init)
	if st == nil {
		return nil
	}
	l := &loop{}
	fr.loops = append(fr.loops, l)
	defer func() { fr.loops = fr.loops[:len(fr.loops)-1] }()
	var exit *state
	cur := st
	for pass := 0; pass < 3 && cur != nil; pass++ {
		if !s.DoWhile || pass > 0 {
			c := &konst{k: 'b', i: 1}
			if s.E != nil {
				c = e.eval(fr, cur, s.E).c
			}
			if c == nil || !c.truth() {
				x := cur.copy()
				if s.E != nil {
					e.refine(fr, x, s.E, false)
				}
				exit = e.join(exit, x)
			}
			if c != nil && !c.truth() {
				break
			}
		}
		in := cur.copy()
		if s.E != nil && !s.DoWhile {
			e.refine(fr, in, s.E, true)
		}
		after := e.block(fr, in, s.Body)
		after = e.join(after, l.cont)
		l.cont = nil
		if after != nil {
			after = e.block(fr, after, s.Post)
		}
		if after == nil {
			cur = nil
			break
		}
		if pass == 0 && !s.DoWhile {
			cur = e.join(cur, after)
		} else {
			cur = e.join(cur, after)
			if s.E != nil {
				exit = e.join(exit, cur.copy())
			}
		}
	}
	return e.join(exit, l.brk)
}

func (e *engine) each(fr *frame, st *state, s *stmt) *state {
	it := e.eval(fr, st, s.E)
	item := e.element(st, it, nil)
	if s.T != "" && s.T != "var" {
		item.typ = s.T
	}
	l := &loop{}
	fr.loops = append(fr.loops, l)
	defer func() { fr.loops = fr.loops[:len(fr.loops)-1] }()
	exit := st.copy()
	if o := st.h[it.o]; o != nil && o.ordered && len(o.list) > 0 {
		exit = nil // the body runs at least once
	}
	cur := st
	for pass := 0; pass < 2 && cur != nil; pass++ {
		in := cur.copy()
		if s.X != nil {
			e.assign(fr, in, s.X, item)
		} else {
			in.v[s.Name] = item
		}
		after := e.join(e.block(fr, in, s.Body), l.cont)
		l.cont = nil
		exit = e.join(exit, after)
		if after == nil {
			break
		}
		cur = e.join(cur, after)
	}
	return e.join(exit, l.brk)
}

func (e *engine) swtch(fr *frame, st *state, s *stmt) *state {
	sel := e.eval(fr, st, s.E)
	l := &loop{}
	if fr.file.Lang != "python" {
		// "break" inside an arm leaves the switch (Python's match has none).
		fr.loops = append(fr.loops, l)
		defer func() { fr.loops = fr.loops[:len(fr.loops)-1] }()
	}
	// Which arms can run: all of them, or the one a known value selects.
	first, def := -1, -1
	if sel.c != nil {
		for i, a := range s.Cases {
			if a.Match == nil {
				if def < 0 {
					def = i
				}
				continue
			}
			for _, m := range a.Match {
				if m.K == eBad {
					first = -2
					continue
				}
				if k := e.eval(fr, st.copy(), m).c; k == nil {
					first = -2
				} else if first == -1 && k.text() == sel.c.text() {
					first = i
				}
			}
			if first != -1 {
				break
			}
		}
		if first == -1 {
			if first = def; def < 0 {
				return st
			}
		}
	}
	var out, fall *state
	hasDef := false
	for i, a := range s.Cases {
		hasDef = hasDef || a.Match == nil
		var in *state
		if first < 0 || i == first {
			in = st.copy()
			if a.Capture != "" {
				in.v[a.Capture] = sel
			}
		}
		in = e.join(in, fall)
		fall = nil
		if in == nil {
			continue
		}
		after := e.block(fr, in, a.Body)
		if a.Falls {
			fall = after
		} else {
			out = e.join(out, after)
		}
	}
	out = e.join(e.join(out, fall), l.brk)
	if first < 0 && !hasDef {
		out = e.join(out, st)
	}
	return out
}

// refine narrows variables by a branch condition: a value compared with a
// constant, or checked against an allowlist, is no longer untrusted there.
func (e *engine) refine(fr *frame, st *state, c *expr, truth bool) {
	switch c.K {
	case eUnary:
		if c.S == "!" {
			e.refine(fr, st, c.X, !truth)
		}
		return
	case eBin:
		switch c.S {
		case "&&", "and":
			if truth {
				e.refine(fr, st, c.X, true)
				e.refine(fr, st, c.Y, true)
			}
			return
		case "||", "or":
			if !truth {
				e.refine(fr, st, c.X, false)
				e.refine(fr, st, c.Y, false)
			}
			return
		case "==", "!=":
			if truth == (c.S == "==") {
				e.pin(fr, st, c.X, c.Y)
				e.pin(fr, st, c.Y, c.X)
			}
			return
		case "in", "not in":
			is := truth == (c.S == "in")
			look := st.copy()
			hay := e.eval(fr, look, c.Y)
			if o := look.h[hay.o]; is && o != nil && len(look.all(hay)) == 0 {
				if hostPart(c.X) {
					e.cleanOrigin(st, look.all(e.eval(fr, look, c.X)), Redirect|SSRF)
				}
				e.cleanVar(st, c.X, allSinks)
			}
			if n := e.eval(fr, st.copy(), c.X); !is && n.c != nil && n.c.k == 's' {
				if c.Y.K == eSlice && (n.c.s == "'" || n.c.s == "\"") {
					// Nothing between the outer quotes ends the literal.
					e.cleanVar(st, c.Y.X, Code)
				}
				e.cleanVar(st, c.Y, absent(n.c.s))
			}
			return
		}
	case eCall:
		if c.X == nil {
			return
		}
		arg := func(i int) *konst {
			if i < len(c.L) {
				return e.eval(fr, st.copy(), c.L[i]).c
			}
			return nil
		}
		switch c.S {
		case "equals", "equalsIgnoreCase":
			if truth && len(c.L) == 1 {
				e.pin(fr, st, c.X, c.L[0])
				e.pin(fr, st, c.L[0], c.X)
			}
		case "contains", "containsKey":
			if len(c.L) != 1 {
				return
			}
			look := st.copy()
			recv := e.eval(fr, look, c.X)
			if o := look.h[recv.o]; truth && (o != nil || collectionType(recv.typ)) && len(look.all(recv)) == 0 {
				if hostPart(c.L[0]) {
					e.cleanOrigin(st, look.all(e.eval(fr, look, c.L[0])), Redirect|SSRF)
				}
				e.cleanVar(st, c.L[0], allSinks)
			}
			if k := arg(0); !truth && k != nil && k.k == 's' {
				e.cleanVar(st, c.X, absent(k.s))
			}
		case "matches", "fullmatch", "match":
			if !truth {
				return
			}
			if k := arg(0); k != nil && k.k == 's' && tightPattern(k.s) {
				e.cleanVar(st, c.X, allSinks)
				if len(c.L) == 2 {
					e.cleanVar(st, c.L[1], allSinks)
				}
			}
		case "startsWith", "startswith":
			// A resolved path checked against its base folder.
			if recv := e.eval(fr, st.copy(), c.X); truth && recv.typ == "ResolvedPath" {
				e.cleanOrigin(st, recv.t, Path)
			}
		case "isdigit", "isnumeric", "isdecimal", "isalnum", "isalpha", "isidentifier":
			if truth {
				e.cleanVar(st, c.X, allSinks)
			}
		case "isNumeric", "isAlphanumeric", "isDigits", "isCreatable", "isAlpha", "isParsable":
			if truth && len(c.L) == 1 {
				e.cleanVar(st, c.L[0], allSinks)
			}
		}
	}
}

// absent returns the sinks a value is safe for once a text is known not to
// be in it.
func absent(s string) Sink {
	switch s {
	case "..", "../", "/", "\\":
		return Path
	case "'":
		return SQL | XPath
	case "<", ">":
		return XSS
	case "*", "(", ")":
		return LDAP
	case "\"":
		return XPath
	}
	return 0
}

var tightRe = regexp.MustCompile(`^\^?\(?(?:\[[^\]^]+\]|\\[dw])(?:[+*?]|\{[\d,]+\})?(?:(?:\[[^\]^]+\]|\\[dw]|[\w-])(?:[+*?]|\{[\d,]+\})?)*\)?\$?$`)

// tightPattern reports a pattern that lets only plain characters through.
func tightPattern(p string) bool {
	return tightRe.MatchString(p) && !strings.ContainsAny(p, `'"<>;/|&(`+"`") && !strings.Contains(p, `\s`) && !strings.Contains(p, `\W`)
}

// hostPart reports an expression that names the host of a URL.
func hostPart(x *expr) bool {
	switch x.S {
	case "netloc", "hostname", "host", "getHost", "getAuthority":
		return x.K == eField || x.K == eCall
	}
	return false
}

// cleanOrigin marks everything that came from the same places as ts as safe
// for s: a check on a resolved path or on a URL's host covers every variable
// that holds that input.
func (e *engine) cleanOrigin(st *state, ts []taint, s Sink) {
	fix := func(in []taint) []taint {
		var out []taint
		for i, t := range in {
			for _, u := range ts {
				if u.src == t.src && t.clean&s != s {
					if out == nil {
						out = append([]taint(nil), in...)
					}
					out[i].clean |= s
				}
			}
		}
		if out == nil {
			return in
		}
		return out
	}
	for k, v := range st.v {
		v.t = fix(v.t)
		st.v[k] = v
	}
	for id, o := range st.h {
		if len(st.allDepth(val{o: id}, 2)) == 0 {
			continue
		}
		n := o.copy()
		n.rest.t = fix(n.rest.t)
		for i := range n.list {
			n.list[i].t = fix(n.list[i].t)
		}
		for k, v := range n.keys {
			v.t = fix(v.t)
			n.keys[k] = v
		}
		st.h[id] = n
	}
}

func collectionType(t string) bool {
	switch t {
	case "List", "Set", "Map", "Collection", "ArrayList", "HashSet", "HashMap", "LinkedList", "TreeSet", "TreeMap", "ImmutableSet", "ImmutableList", "EnumSet", "LinkedHashSet", "LinkedHashMap":
		return true
	}
	return false
}

func (e *engine) pin(fr *frame, st *state, x, k *expr) {
	if x.K != eName {
		return
	}
	if v := e.eval(fr, st.copy(), k); v.c != nil && v.c.k != 'n' {
		if cur, ok := st.v[x.S]; ok && len(cur.t) > 0 {
			st.v[x.S] = val{c: v.c, typ: cur.typ}
		}
	}
}

func (e *engine) cleanVar(st *state, x *expr, s Sink) {
	for x != nil && x.K == eCall && x.X != nil && (x.S == "toLowerCase" || x.S == "toUpperCase" || x.S == "trim" || x.S == "strip" || x.S == "lower" || x.S == "toString") {
		x = x.X
	}
	if x == nil || x.K != eName || s == 0 {
		return
	}
	if v, ok := st.v[x.S]; ok {
		v.t = cleaned(v.t, s)
		st.v[x.S] = v
	}
}

// ------------------------------------------------------------ expressions

func (e *engine) lookup(fr *frame, st *state, name string) (val, bool) {
	if v, ok := st.v[name]; ok {
		return v, true
	}
	if v, ok := fr.env[name]; ok {
		return v, true
	}
	if fr.file.lang().static {
		if name == "this" {
			return fr.this, true
		}
		if o := st.h[fr.this.o]; o != nil {
			if v, ok := o.keys[name]; ok {
				return v, true
			}
		}
		for c := fr.cls; c != nil; c = c.Outer {
			if v, ok := e.fieldVal(fr, st, c, name, 0); ok {
				if c == fr.cls && len(fr.this.t) > 0 && !numericType(v.typ) {
					// The whole object came from the request (a bound form or
					// body): so does each of its fields.
					v.t = unionT(v.t, fr.this.t)
				}
				return v, true
			}
		}
		return val{}, false
	}
	if name == "this" && !fr.file.lang().self {
		// JavaScript, PHP and Ruby name the object; parsers write it "this".
		return fr.this, true
	}
	// Module-level names: of this file, or of every file of its package.
	// A module's top level is run the first time one of its names is read.
	for _, f := range e.pkgFiles(fr.file) {
		if v, ok := e.moduleVars(f)[name]; ok {
			return v, true
		}
	}
	if m, ok := fr.file.Imports[name]; ok {
		return val{mod: m}, true
	}
	return val{}, false
}

// freeName is the full name of a name nothing in the file defines. In
// Python these come from a star import or from code not in the scan.
func (e *engine) freeName(fr *frame, name string) string {
	if full, ok := fr.file.lang().wellKnown[name]; ok {
		return full
	}
	return name
}

var fixedHost = regexp.MustCompile(`^(?i)https?://[^/\s{}%$?#]+[/?#]`)

// afterHost: text that starts with a full "https://host/" cannot be sent to
// another host by what follows it.
func afterHost(prefix string, v val) val {
	if fixedHost.MatchString(prefix) {
		v.t, v.typ = cleaned(v.t, SSRF|Redirect), "FixedURL"
	}
	return v
}

// fieldVal reads a declared field: its constant when it cannot change, or
// just its type.
func (e *engine) fieldVal(fr *frame, st *state, c *class, name string, depth int) (val, bool) {
	for d := 0; c != nil && d < 8; d++ {
		if f := c.Fields[name]; f != nil {
			v := val{typ: f.T}
			if f.Init != nil && depth < 3 && (f.Final || !c.File.lang().static) {
				switch f.Init.K {
				case eStr, eNum, eBool, eChar, eBin:
					e.step()
					w := e.eval(&frame{f: fr.f, file: c.File, cls: c, depth: fr.depth + 1}, st, f.Init)
					v.c = w.c
				}
			} else if f.Init != nil && f.Init.K == eNew {
				v.typ = f.Init.T
			}
			return v, true
		}
		c = e.classNamed(c.Super, c.File)
	}
	return val{}, false
}

func (e *engine) evals(fr *frame, st *state, xs []*expr) []val {
	out := make([]val, len(xs))
	for i, x := range xs {
		out[i] = e.eval(fr, st, x)
	}
	return out
}

func (e *engine) eval(fr *frame, st *state, x *expr) val {
	e.step()
	if x == nil {
		return val{}
	}
	switch x.K {
	case eStr:
		return val{c: kStr(x.S), typ: "String"}
	case eChar:
		return val{c: kStr(x.S), typ: "char"}
	case eNum:
		if x.S != "" {
			return val{typ: "double"}
		}
		return val{c: kInt(x.I), typ: "int"}
	case eBool:
		return val{c: kBool(x.I != 0), typ: "boolean"}
	case eNull:
		return val{c: &konst{k: 'n'}}
	case eName:
		if v, ok := e.lookup(fr, st, x.S); ok {
			return v
		}
		return val{mod: e.freeName(fr, x.S)}
	case eField:
		return e.member(fr, st, x)
	case eCall:
		return e.call(fr, st, x)
	case eNew:
		return e.construct(fr, st, x)
	case eIndex:
		b := e.eval(fr, st, x.X)
		k := e.eval(fr, st, x.Y)
		if l := fr.file.lang(); l.index != nil {
			if v, ok := l.index(e, fr, b, k, x); ok {
				return v
			}
		}
		return e.element(st, b, k.c)
	case eSlice:
		return e.slice(fr, st, x)
	case eBin:
		return e.binary(fr, st, x)
	case eUnary:
		v := e.eval(fr, st, x.X)
		switch x.S {
		case "!":
			if v.c != nil {
				return val{c: kBool(!v.c.truth()), typ: "boolean"}
			}
			return val{typ: "boolean"}
		case "-":
			if v.c != nil && v.c.k == 'i' {
				return val{c: kInt(-v.c.i), typ: v.typ}
			}
		case "++", "--":
			n := val{typ: v.typ}
			if v.c != nil && v.c.k == 'i' {
				n.c = kInt(v.c.i + 1)
				if x.S == "--" {
					n.c = kInt(v.c.i - 1)
				}
			}
			e.assign(fr, st, x.X, n)
			return val{c: v.c, typ: v.typ}
		}
		return val{typ: v.typ}
	case eAssign:
		return e.assignment(fr, st, x)
	case eCond:
		c := e.eval(fr, st, x.X)
		if c.c != nil {
			if c.c.truth() {
				return e.eval(fr, st, x.Y)
			}
			return e.eval(fr, st, x.Z)
		}
		a, b := st.copy(), st.copy()
		e.refine(fr, a, x.X, true)
		e.refine(fr, b, x.X, false)
		va, vb := e.eval(fr, a, x.Y), e.eval(fr, b, x.Z)
		j := e.join(a, b)
		v := e.joinVal(j, va, vb)
		st.h = j.h
		return v
	case eList:
		if x.S == "sized" {
			return val{o: e.alloc(st, &obj{k: oList}), typ: x.T}
		}
		v := e.newObj(st, oList, x.T)
		items := e.evals(fr, st, x.L)
		st.h[v.o].list = items
		return v
	case eDict:
		v := e.newObj(st, oMap, "dict")
		keys := map[string]val{}
		var rest val
		for i := 0; i+1 < len(x.L); i += 2 {
			k, w := val{}, e.eval(fr, st, x.L[i+1])
			if x.L[i].K != eBad {
				k = e.eval(fr, st, x.L[i])
			}
			if k.c != nil {
				keys[k.c.text()] = w
			} else {
				rest.t = unionT(rest.t, st.all(w))
			}
		}
		o := st.h[v.o]
		o.keys, o.rest = keys, rest
		return v
	case eFormat:
		out := val{typ: "String"}
		var sb strings.Builder
		known, prefix := true, ""
		for _, p := range x.L {
			v := e.eval(fr, st, p)
			if known && v.c == nil {
				prefix = sb.String()
			}
			out.t = unionT(out.t, st.all(v))
			if v.c == nil {
				known = false
			} else {
				sb.WriteString(v.c.text())
			}
		}
		if known {
			out.c = kStr(sb.String())
		} else if s := sb.String(); strings.Contains(s, "<") && strings.Contains(s, ">") {
			out.typ = "Html"
		} else {
			out = afterHost(prefix, out)
		}
		if len(x.L) > 1 {
			out.t = joined(out.t)
		}
		return out
	case eLambda:
		env := st.v
		if fr.env != nil {
			// A closure inside a closure sees both functions' variables.
			env = make(map[string]val, len(fr.env)+len(st.v))
			for k, v := range fr.env {
				env[k] = v
			}
			for k, v := range st.v {
				env[k] = v
			}
		}
		return val{fn: &closure{f: x.Fn, env: env, this: fr.this, cls: fr.cls}}
	case eCast:
		v := e.eval(fr, st, x.X)
		if numericType(x.T) {
			v.t = nil
		}
		if !keepsType[v.typ] {
			v.typ = x.T
		}
		return v
	case eIs:
		v := e.eval(fr, st, x.X)
		if x.S != "" {
			w := v
			w.typ = x.T
			st.v[x.S] = w
		}
		if v.c != nil && v.c.k == 's' && x.T == "String" {
			return val{c: kBool(true), typ: "boolean"}
		}
		return val{typ: "boolean"}
	case eSwitch:
		sub := &frame{f: fr.f, file: fr.file, cls: fr.cls, this: fr.this, env: fr.env, depth: fr.depth}
		end := e.swtch(sub, st.copy(), x.St)
		if j := e.join(end, sub.yield); j != nil {
			st.v, st.h = j.v, j.h
		}
		if sub.any {
			fr.any = fr.any || sub.any
		}
		return sub.yv
	case eComp:
		return e.comprehension(fr, st, x)
	}
	return val{}
}

func numericType(t string) bool {
	switch t {
	case "int", "long", "short", "byte", "float", "double", "boolean", "Integer", "Long", "Short", "Double", "Float", "Boolean", "BigDecimal", "BigInteger", "UUID":
		return true
	}
	return false
}

func (e *engine) comprehension(fr *frame, st *state, x *expr) val {
	in := st.copy()
	it := e.eval(fr, in, x.St.E)
	item := e.element(in, it, nil)
	if x.St.X != nil {
		e.assign(fr, in, x.St.X, item)
	} else {
		in.v[x.St.Name] = item
	}
	for _, c := range x.St.Post {
		e.eval(fr, in, c.E)
		e.refine(fr, in, c.E, true)
	}
	v := e.eval(fr, in, x.X)
	ts := in.all(v)
	if x.Y != nil {
		ts = unionT(ts, in.all(e.eval(fr, in, x.Y)))
	}
	out := e.newObj(st, oList, "")
	o := st.h[out.o]
	o.ordered, o.rest = false, val{t: ts, typ: v.typ}
	return out
}

// element reads one item of a container (k nil: any item).
func (e *engine) element(st *state, b val, k *konst) val {
	o := st.h[b.o]
	if o == nil {
		if k != nil && k.k == 'i' && b.c != nil && b.c.k == 's' {
			i := int(k.i)
			if i < 0 {
				i += len(b.c.s)
			}
			if i >= 0 && i < len(b.c.s) {
				return val{c: kStr(b.c.s[i : i+1]), typ: "char"}
			}
		}
		return val{t: b.t, typ: strings.TrimSuffix(b.typ, "[]")}
	}
	if k != nil {
		if o.k == oMap || o.k == oInst {
			if v, ok := o.keys[k.text()]; ok {
				if len(o.rest.t) > 0 {
					v.t = unionT(v.t, o.rest.t)
					v.c = nil
				}
				return v
			}
			return val{t: unionT(b.t, o.rest.t), typ: o.rest.typ}
		}
		if k.k == 'i' && o.ordered {
			i := int(k.i)
			if i < 0 {
				i += len(o.list)
			}
			if i >= 0 && i < len(o.list) {
				return o.list[i]
			}
		}
		if k.k == 'i' && !o.ordered && o.keys != nil {
			if v, ok := o.keys[k.text()]; ok {
				v.t = unionT(v.t, o.rest.t)
				return v
			}
			return val{t: unionT(b.t, o.rest.t)}
		}
	}
	out := val{t: st.all(b)}
	if len(o.list) == 1 && o.ordered {
		return o.list[0]
	}
	if len(o.list) > 0 {
		out.typ = o.list[0].typ
	}
	return out
}

func (e *engine) slice(fr *frame, st *state, x *expr) val {
	b := e.eval(fr, st, x.X)
	lo, hi := val{c: kInt(0)}, val{}
	if x.Y != nil {
		lo = e.eval(fr, st, x.Y)
	}
	if x.Z != nil {
		hi = e.eval(fr, st, x.Z)
	}
	if o := st.h[b.o]; o != nil {
		// Known bounds of a list whose items are all known keep only those.
		if o.k != oList || !o.ordered || x.S != "" || lo.c == nil || lo.c.k != 'i' || x.Z != nil && (hi.c == nil || hi.c.k != 'i') {
			return b
		}
		n := len(o.list)
		at := func(i int64) int {
			if i < 0 {
				i += int64(n)
			}
			return int(max(0, min(i, int64(n))))
		}
		from, to := at(lo.c.i), n
		if x.Z != nil {
			to = at(hi.c.i)
		}
		part := e.newObj(st, oList, b.typ)
		if from < to {
			st.h[part.o].list = append([]val(nil), o.list[from:to]...)
		}
		return part
	}
	if b.c != nil && b.c.k == 's' && x.S == "" && lo.c != nil && lo.c.k == 'i' && (x.Z == nil || hi.c != nil && hi.c.k == 'i') {
		a, z := int(lo.c.i), len(b.c.s)
		if x.Z != nil {
			z = int(hi.c.i)
		}
		if a < 0 {
			a += len(b.c.s)
		}
		if z < 0 {
			z += len(b.c.s)
		}
		z = min(z, len(b.c.s))
		if a >= 0 && a <= z {
			return val{c: kStr(b.c.s[a:z]), typ: b.typ}
		}
	}
	return val{t: b.t, typ: b.typ}
}

func (e *engine) binary(fr *frame, st *state, x *expr) val {
	a := e.eval(fr, st, x.X)
	switch x.S {
	case "&&", "and":
		if a.c != nil && !a.c.truth() {
			return a
		}
		s2 := st.copy()
		e.refine(fr, s2, x.X, true)
		b := e.eval(fr, s2, x.Y)
		*st = *e.join(st, s2)
		if a.c != nil {
			return b
		}
		if b.c != nil && !b.c.truth() {
			return val{c: b.c, typ: "boolean"}
		}
		return val{t: unionT(a.t, b.t), o: b.o}
	case "||", "or":
		if a.c != nil && a.c.truth() {
			return a
		}
		s2 := st.copy()
		e.refine(fr, s2, x.X, false)
		b := e.eval(fr, s2, x.Y)
		*st = *e.join(st, s2)
		if a.c != nil {
			return b
		}
		if b.c != nil && b.c.truth() && fr.file.lang().static {
			return val{c: b.c, typ: "boolean"}
		}
		return val{t: unionT(a.t, b.t), o: a.o}
	}
	b := e.eval(fr, st, x.Y)
	if k := foldBin(x.S, a.c, b.c, fr.file.lang().concat); k != nil {
		t := "int"
		if k.k == 's' {
			t = "String"
		} else if k.k == 'b' {
			t = "boolean"
		}
		return val{c: k, typ: t}
	}
	switch x.S {
	case "==", "!=", "<", ">", "<=", ">=", "is", "is not":
		return val{typ: "boolean"}
	case "in", "not in":
		if o := st.h[b.o]; o != nil && a.c != nil && o.ordered && len(o.rest.t) == 0 {
			found, sure := false, true
			for _, v := range o.list {
				if v.c == nil {
					sure = false
				} else if sameK(v.c, a.c) {
					found = true
				}
			}
			if found || sure {
				return val{c: kBool(found == (x.S == "in")), typ: "boolean"}
			}
		}
		return val{typ: "boolean"}
	}
	if l := fr.file.lang(); l.binop != nil {
		if v, ok := l.binop(e, fr, st, x, a, b); ok {
			return v
		}
	}
	if x.S == "%" && a.c != nil && a.c.k == 's' && fr.file.Lang == "python" {
		out := val{t: st.all(b), typ: "String"}
		if strings.Contains(a.c.s, "<") && strings.Contains(a.c.s, ">") {
			out.typ = "Html"
		}
		return out
	}
	out := val{t: joined(unionT(st.all(a), st.all(b)))}
	switch {
	case a.typ == "Html" || b.typ == "Html" || x.S == "+" && (htmlText(a.c) || htmlText(b.c)):
		out.typ = "Html"
	case a.typ == "String" || b.typ == "String" || a.typ == "Path":
		out.typ = a.typ
		if a.typ != "Path" {
			out.typ = "String"
		}
	case x.S != "+" && x.S != "*":
		out.t = nil // arithmetic
		out.typ = a.typ
	default:
		out.typ = a.typ
		if numericType(a.typ) && numericType(b.typ) {
			out.t = nil
		}
	}
	if x.S == "+" {
		if a.c != nil && a.c.k == 's' {
			out = afterHost(a.c.s, out)
		} else if a.typ == "FixedURL" {
			out.t, out.typ = cleaned(out.t, SSRF|Redirect), a.typ
		}
	}
	return out
}

func htmlText(k *konst) bool {
	return k != nil && k.k == 's' && strings.Contains(k.s, "<") && strings.Contains(k.s, ">")
}

func foldBin(op string, a, b *konst, java bool) *konst {
	if a == nil || b == nil {
		return nil
	}
	switch op {
	case "==", "is":
		return kBool(*a == *b)
	case "!=", "is not":
		return kBool(*a != *b)
	}
	if a.k == 's' && b.k == 's' {
		switch op {
		case "+":
			if len(a.s)+len(b.s) > 1<<14 {
				return nil
			}
			return kStr(a.s + b.s)
		case "in":
			return kBool(strings.Contains(b.s, a.s))
		case "not in":
			return kBool(!strings.Contains(b.s, a.s))
		case "<":
			return kBool(a.s < b.s)
		case ">":
			return kBool(a.s > b.s)
		}
		return nil
	}
	if op == "+" && java && (a.k == 's' || b.k == 's') {
		return kStr(a.text() + b.text())
	}
	if a.k != 'i' || b.k != 'i' {
		return nil
	}
	switch op {
	case "+":
		return kInt(a.i + b.i)
	case "-":
		return kInt(a.i - b.i)
	case "*":
		return kInt(a.i * b.i)
	case "/", "//":
		if b.i == 0 || !java && op == "/" && a.i%b.i != 0 {
			return nil
		}
		return kInt(a.i / b.i)
	case "%":
		if b.i == 0 {
			return nil
		}
		return kInt(a.i % b.i)
	case "<":
		return kBool(a.i < b.i)
	case ">":
		return kBool(a.i > b.i)
	case "<=":
		return kBool(a.i <= b.i)
	case ">=":
		return kBool(a.i >= b.i)
	case "&":
		return kInt(a.i & b.i)
	case "|":
		return kInt(a.i | b.i)
	}
	return nil
}

func (e *engine) assignment(fr *frame, st *state, x *expr) val {
	v := e.eval(fr, st, x.Y)
	if x.S != "=" {
		cur := e.eval(fr, st, x.X)
		if o := st.h[cur.o]; o != nil && o.k == oList { // list += items
			n := st.edit(cur.o)
			n.ordered = false
			n.rest.t = unionT(n.rest.t, st.all(v))
			return cur
		}
		op := strings.TrimSuffix(x.S, "=")
		n := val{typ: cur.typ, t: joined(unionT(cur.t, st.all(v)))}
		if k := foldBin(op, cur.c, v.c, fr.file.lang().concat); k != nil {
			n = val{c: k, typ: cur.typ}
		} else if v.typ == "Html" || htmlText(cur.c) || htmlText(v.c) {
			n.typ = "Html"
		}
		if numericType(cur.typ) {
			n.t = nil
		}
		v = n
	}
	e.assign(fr, st, x.X, v)
	return v
}

func (e *engine) assign(fr *frame, st *state, to *expr, v val) {
	switch to.K {
	case eName:
		if old, ok := st.v[to.S]; ok {
			if v.typ == "" {
				v.typ = old.typ
			}
			st.v[to.S] = v
			return
		}
		if fr.file.lang().static && fr.cls != nil {
			if o := st.h[fr.this.o]; o != nil && o.k == oInst {
				n := st.edit(fr.this.o)
				if n.keys == nil {
					n.keys = map[string]val{}
				}
				if f, ok := e.fieldVal(fr, st, fr.cls, to.S, 0); ok && v.typ == "" {
					v.typ = f.typ
				}
				n.keys[to.S] = v
				return
			}
		}
		st.v[to.S] = v
	case eField:
		b := e.eval(fr, st, to.X)
		if l := fr.file.lang(); l.setField != nil {
			l.setField(e, fr, st, b, to.S, v, to)
		}
		if st.h[b.o] == nil {
			return
		}
		n := st.edit(b.o)
		if n.keys == nil {
			n.keys = map[string]val{}
		}
		n.keys[to.S] = v
	case eIndex:
		b := e.eval(fr, st, to.X)
		k := e.eval(fr, st, to.Y)
		if l := fr.file.lang(); l.store != nil {
			l.store(e, fr, st, b, k, v, to)
		}
		e.store(st, b, k.c, v)
		if b.o == 0 && to.X.K == eName {
			if cur, ok := st.v[to.X.S]; ok {
				cur.t = unionT(cur.t, st.all(v))
				st.v[to.X.S] = cur
			}
		}
	case eList:
		for i, t := range to.L {
			e.assign(fr, st, t, e.element(st, v, kInt(int64(i))))
		}
	}
}

// store writes v into container b under k (nil: unknown).
func (e *engine) store(st *state, b val, k *konst, v val) {
	if st.h[b.o] == nil {
		return
	}
	o := st.edit(b.o)
	if k == nil {
		o.rest.t = unionT(o.rest.t, st.all(v))
		return
	}
	if o.k == oList && k.k == 'i' && o.ordered {
		i := int(k.i)
		if i < 0 {
			i += len(o.list)
		}
		if i >= 0 && i < len(o.list) {
			o.list[i] = v
			return
		}
		o.rest.t = unionT(o.rest.t, st.all(v))
		return
	}
	if o.keys == nil {
		o.keys = map[string]val{}
	}
	o.keys[k.text()] = v
}

func (e *engine) member(fr *frame, st *state, x *expr) val {
	// A dotted name that is no variable: a type, a static field or a module.
	if n := dotted(x); n != "" {
		root := n[:strings.IndexByte(n+".", '.')]
		if _, ok := e.lookup(fr, st, root); !ok && root != "this" && root != "super" {
			if fr.file.lang().static {
				if i := strings.LastIndexByte(n, '.'); i > 0 {
					if c := e.classNamed(simple(n[:i]), fr.file); c != nil {
						if v, ok := e.fieldVal(fr, st, c, x.S, 1); ok {
							return v
						}
					}
				}
			}
			if r := e.freeName(fr, root); r != root {
				n = r + n[len(root):]
				if l := fr.file.lang(); l.member != nil {
					if v, ok := l.member(e, fr, n, x); ok {
						return v
					}
				}
			}
			return val{mod: n}
		}
	}
	b := e.eval(fr, st, x.X)
	if b.mod != "" && b.o == 0 {
		full := b.mod + "." + x.S
		if l := fr.file.lang(); l.member != nil {
			if v, ok := l.member(e, fr, full, x); ok {
				return v
			}
		}
		if g := e.moduleGlobal(b.mod, x.S); g != nil {
			return *g
		}
		return val{mod: full}
	}
	if o := st.h[b.o]; o != nil {
		if v, ok := o.keys[x.S]; ok && (o.k == oInst || o.k == oMap) {
			return v
		}
		if x.S == "length" && o.ordered {
			return val{c: kInt(int64(len(o.list))), typ: "int"}
		}
	}
	if x.S == "length" && fr.file.lang().static {
		return val{typ: "int"}
	}
	if c := e.classNamed(b.typ, fr.file); c != nil {
		if v, ok := e.fieldVal(fr, st, c, x.S, 0); ok {
			v.t = unionT(v.t, b.t)
			return v
		}
	}
	return val{t: st.all(b)}
}
