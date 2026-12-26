// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package access

import (
	"slices"
	"strings"
)

// Where in a request a value comes from.
const (
	srcPath uint16 = 1 << iota
	srcQuery
	srcBody
	srcHeader
	srcCookie
	srcFile
	srcSigned // a cookie the server signed
)

const srcAny = srcPath | srcQuery | srcBody | srcHeader | srcCookie | srcFile

// Whose word an identity is.
const (
	idNone    uint8 = iota
	idTrusted       // the server worked it out: session, checked token
	idClaimed       // the caller said so: plain cookie, header, unchecked token
)

// val is what the analysis knows about a value. nil means nothing.
type val struct {
	src    uint16
	key    string   // name of the request field
	whole  bool     // all fields of the body or query
	limit  bool     // whole: only the fields in keys can be there
	keys   []string // whole: fields known to be read
	id     uint8
	field  string // field read from an identity or a record
	from   place  // where a claimed identity is read
	op     *dataOp
	col    bool // a column of op's or model's table, used in a condition
	ai     bool // text written by a language model
	doc    bool // text looked up for a prompt
	weak   bool // random value that can be guessed
	mac    bool // keyed hash of something
	digest bool // a plain hash or an encoding: who knows the parts can make it
	env    bool // from the configuration
	file   *upload
	text   string
	lit    bool
	isnull bool
	absent bool // the caller did not send it
	row    bool // written in a row of a route table
	truth  int8 // 1 always true, -1 always false
	cls    *class
	obj    *object
	list   []*val
	tuple  bool // list: the results of a Go function, not one list
	table  bool // an entry of a fixed table and the key it was looked up with
	fn     *closure
	lib    string // handle of a known library: "request", "session", "db", ...
	model  string // resource a data handle works on
	router *router
	typ    string
	conds  []cond
	parts  []*val
	alt    bool  // the value is one of its parts
	pos    facts // hold when the value is true
	neg    facts // hold when it is false
	guard  *guard
	line   int32
	err    bool    // an error handed over by a call
	base   *dataOp // the record a form or serializer changes
	proc   *proc   // a tRPC procedure
	many   []*val  // functions a language model picks one of
	plus   bool    // a sum: the stored number and something on top
	minus  bool    // a difference
	asks   *dataOp // an error that says whether this record was found
	each   bool    // whole: one field after the other, in a loop over the request
	one    bool    // op: one row of the result, read by position
	size   bool    // a number without its sign
}

// upload is a file the caller sent.
type upload struct {
	line      int32
	nameKept  bool // the stored name comes from the caller
	checked   bool
	weakCheck string
	random    bool
}

// object is an instance or a literal object.
type object struct {
	cls    *class
	fields map[string]*val
	order  []string
}

// closure is a function with the variables around it.
type closure struct {
	fn   *fn
	env  *scope
	self *val
	args []*val // already bound
}

func (o *object) get(name string) *val {
	if o == nil {
		return nil
	}
	return o.fields[name]
}

func (v *val) objGet(name string) *val {
	if v == nil {
		return nil
	}
	return v.obj.get(name)
}

// objHas tells whether a literal object names the field, whatever its value.
func (v *val) objHas(name string) bool {
	return v != nil && v.obj != nil && slices.Contains(v.obj.order, name)
}

func (o *object) set(name string, v *val) {
	if o.fields == nil {
		o.fields = map[string]*val{}
	}
	if _, ok := o.fields[name]; !ok {
		o.order = append(o.order, name)
	}
	o.fields[name] = v
}

type scope struct {
	vars map[string]*val
	up   *scope
	self *val
	fn   *fn
	mod  *module
}

func newScope(up *scope) *scope {
	s := &scope{up: up}
	if up != nil {
		s.self, s.mod, s.fn = up.self, up.mod, up.fn
	}
	return s
}

func (s *scope) lookup(name string) (*val, bool) {
	for x := s; x != nil; x = x.up {
		if v, ok := x.vars[name]; ok {
			return v, true
		}
	}
	return nil, false
}

func (s *scope) define(name string, v *val) {
	if name == "" || name == "_" {
		return
	}
	if s.vars == nil {
		s.vars = map[string]*val{}
	}
	s.vars[name] = v
}

// holder is the scope that already has the name, or nil.
func (s *scope) holder(name string) *scope {
	for x := s; x != nil; x = x.up {
		if _, ok := x.vars[name]; ok {
			return x
		}
	}
	return nil
}

func text(s string) *val { return &val{lit: true, text: s} }

// derive makes a value worked out from others.
func derive(parts ...*val) *val {
	v := &val{}
	for _, p := range parts {
		if p != nil && !(p.lit && len(p.parts) == 0) && !holds(v.parts, p) {
			v.parts = append(v.parts, p)
		}
	}
	switch len(v.parts) {
	case 0:
		return nil
	case 1:
		// Conversions keep what is known about the value itself.
		if p := v.parts[0]; p.src != 0 && !p.whole && p.op == nil && p.id == 0 {
			return &val{src: p.src, key: p.key, parts: p.parts, line: p.line}
		}
	}
	return v
}

// find looks for a part of v that matches. The search is bounded, because
// values can be built from each other in loops.
func (v *val) find(ok func(*val) bool) *val {
	n := 400
	return v.search(ok, 9, &n)
}

func (v *val) search(ok func(*val) bool, depth int, n *int) *val {
	if v == nil || depth < 0 || *n <= 0 {
		return nil
	}
	*n--
	if ok(v) {
		return v
	}
	for _, p := range v.parts {
		if x := p.search(ok, depth-1, n); x != nil {
			return x
		}
	}
	for _, p := range v.list {
		if x := p.search(ok, depth-1, n); x != nil {
			return x
		}
	}
	if v.obj != nil && v.obj.cls == nil {
		for _, k := range v.obj.order {
			if x := v.obj.fields[k].search(ok, depth-1, n); x != nil {
				return x
			}
		}
	}
	return nil
}

// request returns the request field v is made of. A record or an identity
// that was looked up with a request field is not that field any more.
func (v *val) request() *val {
	return v.leaf(func(x *val) bool { return x.src&srcAny != 0 })
}

// leaf is find, but it does not look into records, identities and hashes.
func (v *val) leaf(ok func(*val) bool) *val {
	n := 300
	var walk func(*val, int) *val
	walk = func(x *val, d int) *val {
		if x == nil || d < 0 || n <= 0 {
			return nil
		}
		n--
		if ok(x) {
			return x
		}
		if x.op != nil || x.id != idNone || x.mac {
			return nil
		}
		for _, p := range x.parts {
			if r := walk(p, d-1); r != nil {
				return r
			}
		}
		for _, p := range x.list {
			if r := walk(p, d-1); r != nil {
				return r
			}
		}
		if x.obj != nil && x.obj.cls == nil {
			for _, k := range x.obj.order {
				if r := walk(x.obj.fields[k], d-1); r != nil {
					return r
				}
			}
		}
		return nil
	}
	return walk(v, 8)
}

// caller returns the part of v that says who the caller is.
func (v *val) caller() *val {
	return v.leafID(idTrusted)
}

func (v *val) claimed() *val { return v.leafID(idClaimed) }

// mine is what the code takes for the caller: the signed-in user, or the one
// that a token names whose signature nobody checked.
func (v *val) mine() *val {
	if c := v.caller(); c != nil {
		return c
	}
	c := v.claimed()
	if c.token() {
		return c
	}
	if c != nil && c.op != nil { // the account that such a token names
		for _, q := range c.op.root().conds {
			if t := q.v.leaf(func(x *val) bool { return x.token() }); t != nil {
				return &val{id: idClaimed, field: c.field, from: t.from, key: t.key}
			}
		}
	}
	return nil
}

// put lays the fields of a request over an object: each one that the caller may
// send can replace the value that is there.
func (o *object) put(w *val) {
	if o == nil || w == nil || !w.whole || o.cls != nil {
		return
	}
	for _, k := range o.order {
		if old := o.fields[k]; !strings.HasPrefix(k, "#") && w.allows(k) && old.request() == nil {
			o.fields[k] = &val{parts: []*val{{src: w.src, key: k, line: w.line}, old}, alt: true, line: w.line}
		}
	}
}

// named keeps what a check of the field names lets through:
// if key in ALLOWED.
func (e *ev) named1(v *val) *val {
	if v == nil || !v.each || !e.facts.has(fNames) {
		return v
	}
	c := *v
	c.keys = append([]string{}, v.keys...)
	for _, f := range e.facts {
		if f.k != fNames {
			continue
		}
		names := strings.Split(f.key[1:], "\x00")
		switch f.key[0] {
		case '-':
			for _, n := range names {
				c.drop(n)
			}
		case '+':
			c.limit, c.keys = true, names
		default:
			c.limit = true
		}
	}
	return &c
}

// row1 marks the result of fetchone(): its columns come next.
func (v *val) row1(call string) *val {
	if v == nil || v.op == nil || call != "fetchone" && call != "fetchrow" {
		return v
	}
	c := *v
	c.one = true
	return &c
}

// account: an object put together from what is stored about the caller.
func (v *val) account() bool {
	if v == nil || v.obj == nil || v.obj.cls != nil {
		return false
	}
	for _, k := range v.obj.order {
		if r := v.obj.fields[k].record(); r != nil && r.op.identity() != idNone {
			return true
		}
	}
	return false
}

func (v *val) token() bool {
	return v != nil && v.id == idClaimed && v.op == nil && strings.HasPrefix(v.from.name, "a token ")
}

func (v *val) leafID(k uint8) *val {
	return v.find(func(x *val) bool { return x.who() == k })
}

// who says whether v itself names the caller. A record does when it was
// found by the caller's id or by a secret only he knows.
func (v *val) who() uint8 {
	if v.id != idNone {
		return v.id
	}
	if v.op != nil && !v.col {
		return v.op.identity()
	}
	return idNone
}

// record returns the first record v was read from.
func (v *val) record() *val {
	return v.find(func(x *val) bool { return x.op != nil && !x.col })
}

func (v *val) isAI() bool {
	return v.find(func(x *val) bool { return x.ai }) != nil
}

// truthy returns the facts that hold when v is seen as true, and when it is
// seen as false.
func (v *val) truthy() (facts, facts) {
	n := 400
	return v.truth1(&n)
}

func (v *val) truth1(n *int) (facts, facts) {
	if v == nil || *n <= 0 {
		return nil, nil
	}
	*n--
	pos, neg := v.pos, v.neg
	if v.alt && len(pos)+len(neg) == 0 {
		for i, p := range v.parts {
			a, b := p.truth1(n)
			if i == 0 {
				pos, neg = a, b
			} else {
				pos, neg = meet(pos, a), meet(neg, b)
			}
		}
		return pos, neg
	}
	if v.id == idTrusted && v.op == nil {
		pos = pos.and(facts{{k: fSignIn, at: v.from}})
		if roleField(v.field) {
			pos = pos.and(facts{{k: fRole, at: place{name: v.field}}})
		}
		if v.field == "" || !roleField(v.field) {
			neg = neg.and(facts{{k: fAnon}})
		}
	}
	if v.lib == "answer" { // if response: of Python
		pos = pos.and(facts{{k: fSignIn, at: v.from}})
	}
	if v.token() {
		// The check is there, though anybody can write such a token.
		pos = pos.and(facts{{k: fSignIn, at: v.from}, {k: fClaim, at: v.from}})
		if roleField(v.field) {
			pos = pos.and(facts{{k: fRole, at: place{name: v.field}}})
		}
	}
	if v.op != nil && !v.col && v.who() == idClaimed && roleField(v.field) {
		// The check is there; what it believes is reported on its own.
		pos = pos.and(facts{{k: fSignIn}, {k: fClaim}, {k: fRole, at: place{name: v.field}}})
	}
	if v.op != nil && !v.col && v.who() == idTrusted {
		pos = pos.and(facts{{k: fSignIn}})
		if roleField(v.field) {
			pos = pos.and(facts{{k: fRole, at: place{name: v.field}}})
		}
	}
	if v.op != nil && v.field == "" {
		pos = pos.and(v.op.found())
	} else if v.op != nil && !v.col {
		if n := plain(v.field); hasAny(n, "admin", "owner", "manager", "can") { // if (membership.isAdmin)
			pos = pos.and(roleHere(v))
		}
	}
	if len(pos) == 0 && v.src&(srcQuery|srcBody) != 0 && v.id == idNone && !v.whole && strongRole(v.key) { // if (req.query.admin)
		pos = facts{{k: fSaid, key: v.said(), at: place{name: v.key}}}
	}
	if len(pos) == 0 && len(neg) == 0 && v.src == 0 && len(v.parts) > 0 && len(v.parts) < 4 {
		// A conversion or test the analysis cannot name: whatever branch
		// goes on, the caller was looked at.
		for _, p := range v.parts {
			if p != nil && p.id == idTrusted && p.op == nil {
				f := facts{{k: fSignIn, at: p.from}}
				return f, f
			}
		}
	}
	return pos, neg
}

// member names for messages
func (v *val) said() string {
	if v == nil {
		return ""
	}
	where := "request"
	switch {
	case v.src&srcBody != 0 && v.src&srcQuery != 0: // params of Rails, $_REQUEST
	case v.src&srcPath != 0:
		where = "address"
	case v.src&srcQuery != 0:
		where = "query string"
	case v.src&srcCookie != 0:
		where = "cookie"
	case v.src&srcHeader != 0:
		where = "header"
	case v.src&srcFile != 0:
		where = "uploaded file"
	case v.src&srcBody != 0:
		where = "request body"
	}
	if v.key != "" {
		return `"` + v.key + `" from the ` + where
	}
	return "the " + where
}

// concat joins texts, keeping values that are not constant as holes.
func concat(vs ...*val) *val {
	var b strings.Builder
	out := &val{lit: true}
	known := false
	for _, v := range vs {
		if v != nil && v.lit {
			b.WriteString(v.text)
			out.parts = append(out.parts, v.parts...)
			known = true
			continue
		}
		b.WriteString(holeMark)
		out.parts = append(out.parts, v)
	}
	if !known {
		return derive(vs...)
	}
	out.text = b.String()
	return out
}

// yes is true or false, written down.
func yes(b bool) *val {
	if b {
		return &val{lit: true, truth: 1, text: "true"}
	}
	return &val{lit: true, truth: -1, text: "false"}
}
