// Copyright 2026 Codefreex. Licensed under the Apache License, Version 2.0.

package flow

import "strconv"

// Sink is one kind of dangerous use. Values are bits, so a taint can carry
// the set of sinks it was made safe for.
type Sink uint32

const (
	SQL Sink = 1 << iota
	Command
	Path
	XSS
	LDAP
	XPath
	Trust
	Redirect
	Code
	SSRF
	Deserialize
	XXE
	WeakHash
	WeakCipher
	WeakRandom
	InsecureCookie

	allSinks Sink = 1<<16 - 1

	// whole marks an argument of a public method that is still exactly what
	// the caller passed. Opening the file or running the query a caller
	// names is what such a method is for; joining the text into a path,
	// query or command is where it can go wrong.
	whole Sink = 1 << 30
)

// needsJoin are the sinks that a whole argument does not count for.
const needsJoin = SQL | Command | Path | SSRF | Redirect | Trust | Deserialize

// source is one place untrusted data enters.
type source struct {
	File string
	Line int
	Name string
	// Param is set for a parameter of a public library method: untrusted
	// only if the caller passes untrusted data.
	Param bool
}

type taint struct {
	src   int  // index into engine.sources
	clean Sink // sinks this value was made safe for
}

// joined marks values as combined with other text.
func joined(ts []taint) []taint {
	for i, t := range ts {
		if t.clean&whole != 0 {
			out := append([]taint(nil), ts...)
			for ; i < len(out); i++ {
				out[i].clean &^= whole
			}
			return out
		}
	}
	return ts
}

// konst is a value known exactly: 's' string, 'i' number, 'b' bool, 'n' null.
type konst struct {
	k byte
	s string
	i int64
}

func kStr(s string) *konst { return &konst{k: 's', s: s} }
func kInt(i int64) *konst  { return &konst{k: 'i', i: i} }
func kBool(b bool) *konst {
	if b {
		return &konst{k: 'b', i: 1}
	}
	return &konst{k: 'b'}
}

func (k *konst) text() string {
	switch k.k {
	case 's':
		return k.s
	case 'i':
		return strconv.FormatInt(k.i, 10)
	case 'b':
		if k.i != 0 {
			return "true"
		}
		return "false"
	}
	return "null"
}

// truth reports a constant's truth value (Python rules cover Java's).
func (k *konst) truth() bool {
	return k.k == 's' && k.s != "" || (k.k == 'i' || k.k == 'b') && k.i != 0
}

func sameK(a, b *konst) bool {
	return a == b || a != nil && b != nil && *a == *b
}

// val is one abstract value.
type val struct {
	t   []taint
	c   *konst
	o   int    // object in the heap, 0 for none
	typ string // simple type name, when known
	mod string // Python: dotted name of a module, class or function
	fn  *closure
}

type closure struct {
	f    *fn
	env  map[string]val
	this val
	cls  *class
}

const maxTaints = 6

func addTaint(ts []taint, t taint) []taint {
	for i, x := range ts {
		if x.src == t.src {
			if x.clean&t.clean == x.clean {
				return ts
			}
			out := append([]taint(nil), ts...)
			out[i].clean &= t.clean
			return out
		}
	}
	if len(ts) >= maxTaints {
		return ts
	}
	return append(ts[:len(ts):len(ts)], t)
}

func unionT(a, b []taint) []taint {
	if len(a) == 0 {
		return b
	}
	for _, t := range b {
		a = addTaint(a, t)
	}
	return a
}

func cleaned(ts []taint, s Sink) []taint {
	if len(ts) == 0 {
		return nil
	}
	if s == allSinks {
		return nil
	}
	out := make([]taint, len(ts))
	for i, t := range ts {
		out[i] = taint{t.src, t.clean | s}
	}
	return out
}

type objKind uint8

const (
	oList objKind = iota
	oMap
	oBuilder
	oInst
)

// obj is a heap object. Objects are never changed in place: a write copies
// the object into the current state, so states can share the rest.
type obj struct {
	k       objKind
	keys    map[string]val // map entries, or fields of an instance
	list    []val
	ordered bool // list holds every element in order
	rest    val  // everything written under an unknown key or position
	cls     *class
}

func (o *obj) copy() *obj {
	n := *o
	if o.keys != nil {
		n.keys = make(map[string]val, len(o.keys)+1)
		for k, v := range o.keys {
			n.keys[k] = v
		}
	}
	n.list = append([]val(nil), o.list...)
	return &n
}

// state is what is known at one point of a function.
type state struct {
	v map[string]val
	h map[int]*obj
	// cost points at the engine's step counter: copying a big state uses up
	// the budget of a function faster than a small one.
	cost *int
}

func (s *state) copy() *state {
	n := &state{v: make(map[string]val, len(s.v)+2), h: make(map[int]*obj, len(s.h)+2), cost: s.cost}
	if s.cost != nil {
		*s.cost += (len(s.v) + len(s.h)) / 4
	}
	for k, v := range s.v {
		n.v[k] = v
	}
	for k, v := range s.h {
		n.h[k] = v
	}
	return n
}

// edit returns a copy of object id that is private to this state.
func (s *state) edit(id int) *obj {
	o := s.h[id]
	if o == nil {
		return &obj{}
	}
	o = o.copy()
	s.h[id] = o
	return o
}

// all returns the taint of a value and everything it holds.
func (s *state) all(v val) []taint { return s.allDepth(v, 0) }

func (s *state) allDepth(v val, d int) []taint {
	ts := v.t
	o := s.h[v.o]
	if v.o == 0 || o == nil || d > 3 {
		return ts
	}
	ts = unionT(ts, s.allDepth(o.rest, d+1))
	for _, x := range o.list {
		ts = unionT(ts, s.allDepth(x, d+1))
	}
	if len(ts) < maxTaints {
		for _, x := range o.keys {
			ts = unionT(ts, s.allDepth(x, d+1))
		}
	}
	return ts
}

func (e *engine) joinVal(st *state, a, b val) val {
	out := val{t: unionT(a.t, b.t)}
	if sameK(a.c, b.c) {
		out.c = a.c
	}
	switch {
	case a.typ == b.typ || b.typ == "":
		out.typ = a.typ
	case a.typ == "":
		out.typ = b.typ
	default:
		// Two classes chosen on different branches: calls on the result
		// go through the type they share.
		out.typ = e.commonType(a.typ, b.typ)
	}
	if a.mod == b.mod {
		out.mod = a.mod
	}
	if a.fn != nil {
		out.fn = a.fn
	} else {
		out.fn = b.fn
	}
	switch {
	case a.o == b.o || b.o == 0:
		out.o = a.o
	case a.o == 0:
		out.o = b.o
	default:
		oa, ob := st.h[a.o], st.h[b.o]
		if oa == nil || ob == nil {
			out.o = a.o
			break
		}
		out.o = e.alloc(st, e.joinObj(st, oa, ob, 0))
	}
	return out
}

// commonType is the nearest project class or interface that both types
// extend or implement, or "" when they share none.
func (e *engine) commonType(a, b string) string {
	k := [2]string{a, b}
	if t, ok := e.common[k]; ok {
		return t
	}
	up := func(name string) []string {
		var out []string
		seen := map[string]bool{}
		next := []string{name}
		for d := 0; d < 6 && len(next) > 0; d++ {
			var more []string
			for _, n := range next {
				if seen[n] {
					continue
				}
				seen[n] = true
				out = append(out, n)
				if c := e.classNamed(n, nil); c != nil {
					more = append(more, c.Super)
					more = append(more, c.Ifaces...)
				}
			}
			next = more
		}
		return out
	}
	t := ""
	if e.classNamed(a, nil) != nil && e.classNamed(b, nil) != nil {
		mine := map[string]bool{}
		for _, n := range up(a) {
			mine[n] = true
		}
		for _, n := range up(b) {
			if n != "" && mine[n] && e.classNamed(n, nil) != nil {
				t = n
				break
			}
		}
	}
	e.common[k] = t
	return t
}

func (e *engine) joinObj(st *state, a, b *obj, depth int) *obj {
	if a == b {
		return a
	}
	n := a.copy()
	if a.cls != b.cls {
		n.cls = nil
	}
	flat := func(v val) val { return val{t: st.all(v), typ: v.typ} }
	merge := func(x, y val) val {
		if depth > 2 || x.o != 0 && y.o != 0 && x.o != y.o {
			x, y = flat(x), flat(y)
		}
		return e.joinVal(st, x, y)
	}
	n.rest = merge(a.rest, b.rest)
	for k, v := range b.keys {
		if o, ok := n.keys[k]; ok {
			n.keys[k] = merge(o, v)
		} else {
			if n.keys == nil {
				n.keys = map[string]val{}
			}
			n.keys[k] = v
		}
	}
	if a.ordered && b.ordered && len(a.list) == len(b.list) {
		for i := range n.list {
			n.list[i] = merge(a.list[i], b.list[i])
		}
		return n
	}
	if len(a.list)+len(b.list) > 0 || a.ordered != b.ordered {
		for _, v := range append(append([]val(nil), a.list...), b.list...) {
			n.rest = merge(n.rest, flat(v))
		}
		n.list, n.ordered = nil, false
	}
	return n
}

// join merges two states that reach the same point (nil: not reached).
func (e *engine) join(a, b *state) *state {
	if a == nil {
		return b
	}
	if b == nil || a == b {
		return a
	}
	n := a.copy()
	for id, o := range b.h {
		if m, ok := n.h[id]; ok {
			if m != o {
				n.h[id] = e.joinObj(n, m, o, 0)
			}
		} else {
			n.h[id] = o
		}
	}
	for k, v := range b.v {
		if m, ok := n.v[k]; ok {
			n.v[k] = e.joinVal(n, m, v)
		} else {
			n.v[k] = v
		}
	}
	return n
}

func (e *engine) alloc(st *state, o *obj) int {
	e.nextObj++
	st.h[e.nextObj] = o
	return e.nextObj
}

func (e *engine) newObj(st *state, k objKind, typ string) val {
	return val{o: e.alloc(st, &obj{k: k, ordered: k == oList}), typ: typ}
}
