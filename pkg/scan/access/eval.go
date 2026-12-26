// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package access

import (
	"maps"
	"strings"
)

const (
	maxDepth   = 9      // calls inside calls
	entrySteps = 60_000 // expressions looked at for one route

	// A project of 1,400 files and 230 routes takes 5 million. After
	// projectSteps every further route gets no more than lateSteps, so that a
	// very big or tangled project still ends.
	projectSteps = 15_000_000
	lateSteps    = 5_000
)

// ev runs one entry point without real data. It follows every branch once
// and writes down what the code does with the request, the caller and the
// stored records.
type ev struct {
	p     *project
	steps int
	limit int
	depth int
	stack []*fn
	facts facts
	frame *frame
	tx    int // inside a transaction or lock
	lk    int // inside a lock: nobody else can read in between
	cond  int // inside a branch
	// How far partMember has gone into the value it is looking at.
	partDepth, partsLeft int
	base                 string // where the router of the check that runs is mounted
	file                 *file
	dead                 bool // the last call never returns

	req      *val // the request object of this entry point
	attrs    map[string]*val
	ops      []*dataOp
	hand     []facts // facts at each point that hands over to the next handler
	handed   int
	starts   []start         // identities that are signed in from now on
	sess     map[string]*val // session values written
	events   []event
	refuses  []refusal
	claims   []*val // claimed identities that a decision or lookup uses
	router   *router
	quiet    bool // the module level: no events
	seq      int
	replies  int
	hashed   bool
	included map[*file]bool

	route       *route
	hot         bool            // the handler itself is running
	handArgs    []*val          // what a check handed to the handler
	handNamed   map[string]*val //
	caught      *val            // what a library handed to a callback
	caughtFacts facts
	typedUpload bool // an upload filter compared the file type
	deps        map[depKey]*val
	asked       []asked
	view        *val               // Django: self
	last        []ret              // what the function that ran last gave back
	meta        bool               // a guard asked for the annotations of the route
	perms       []*class           // DRF permission classes that look at the record
	rows        map[string]*val    // what the last statement on a cursor gave back
	putNames    []string           // kwargs["user"] = user, before view(*args, **kwargs)
	checked     map[string]bool    // tokens whose signature was checked, by where they came from
	bounds      map[string]*dataOp // records loaded from the address, by parameter
	forks       map[string]int     // variables that an open branch may replace
	exact       bool               // the next call names every argument
	cookie      bool               // the caller is known by a session cookie
	bare        bool               // the caller sends no token and no cookie
	missed      int                // how often the code looked for one
	quit        bool               // the last check ended the request
	away        int                // how often the caller was sent somewhere else
	ongoing     []ongoing          // checks that answer and then go on
	mine        []test             // what was asked about the caller's own account: user.credits < 5
	held        bool               // that account was read again with a lock
	strict      bool               // it reads a body that only counts as JSON when it says so
	quests      []quest            // the records and fields that conditions looked at
	weighed     map[string]bool    // fields of the request that were compared with something
	there       []string           // keys and tokens of the caller that a condition only looks for
	examined    map[string]bool    // keys and tokens of the caller that were given to some function
	gates       []gate             // refusals because there is no key or token at all
	billed      bool               // a payment service, or the part that talks to it, was called
	calling     *callSite          // the call that enters the next function
	spot        place              // where the data access was asked for, when a helper does it
}

// start is a place where a caller becomes signed in.
type start struct {
	v     *val
	facts facts
	at    place
	token bool // a signed token is handed out, not a session
}

func (e *ev) begin(v *val, at place, token bool) {
	if len(e.starts) < 20 {
		e.starts = append(e.starts, start{v, e.facts, at, token})
	}
}

// ongoing is a check that turns the caller away and forgets to stop: what
// follows runs for him too.
type ongoing struct {
	lost facts // what would hold if it had stopped
	seq  int
	at   place
}

// refusal is an answer such as 401, 403 or a redirect to the login page.
type refusal struct {
	status string
	facts  facts
	at     place
}

type eventKind uint8

const (
	evUpload eventKind = iota + 1
	evPay
	evRefund // money that a payment service gives back
	evMail
	evSink
	evStoreDoc
	evHostLink
	evCookie
)

// event is something else of interest that the code does.
type event struct {
	kind  eventKind
	name  string
	v     *val
	at    place
	facts facts
	up    *upload
	args  []*val
}

type ret struct {
	v     *val
	facts facts
	says  bool // the return has a value, known or not
}

type frame struct {
	rets  []ret
	fn    *fn
	gives bool // a generator: what it yields is what the caller gets
	// How the function was reached: the call, the file it is in and the
	// function that made it.
	call *callSite
	from *file
	up   *frame
	over map[string]*expr // the lists that loops of the function go through, by variable
}

// statements: a loop over a list of statements written down in the code, each
// with its values: for sql, args in [("UPDATE ...", (a, b)), ...]. They run one
// after the other.
func statements(st *stmt, it *val) []*val {
	if it == nil || len(it.list) < 2 || len(it.list) > 12 || st.vars == nil || st.vars.op != xArr || len(st.vars.args) != 2 || st.keys != nil || st.x == nil {
		return nil
	}
	for _, a := range st.vars.args {
		if a == nil || a.op != xIdent {
			return nil
		}
	}
	for _, v := range it.list {
		if v == nil || len(v.list) != 2 || !isSQL(v.list[0]) {
			return nil
		}
	}
	return it.list
}

// asker: x is a parameter of the helper that runs, such as the statement in
// run_query(sql, args). It gives the place that called the helper: that is
// where the work was asked for, and each caller is a case of its own.
func (e *ev) asker(x *expr) place {
	var at place
	for i, fr := 0, e.frame; i < 4 && x != nil && x.op == xIdent && fr != nil && fr.fn != nil && fr.call != nil && fr.from != nil; i++ {
		k, n := -1, 0
		for j, p := range fr.fn.params {
			if p.typ == "$recv" || j == 0 && fr.fn.cls != nil && !fr.fn.static && fr.fn.file != nil && fr.fn.file.lang == py {
				continue
			}
			if p.name == x.name {
				k = n
				break
			}
			n++
		}
		if k < 0 && fr.over[x.name] != nil && fr.over[x.name].name != x.name { // for sql, args in steps
			x = fr.over[x.name]
			continue
		}
		if k < 0 {
			break
		}
		at = place{fr.from, fr.call.line(), fr.call.name}
		x = nil
		if k < len(fr.call.argx) {
			x = fr.call.argx[k]
		}
		fr = fr.up
	}
	return at
}

func (e *ev) at(line int32, name string) place { return place{e.file, line, name} }

func (e *ev) add(k eventKind, line int32, name string, v *val, args ...*val) *event {
	if e.quiet {
		return &event{}
	}
	e.events = append(e.events, event{kind: k, name: name, v: v, at: e.at(line, name), facts: e.facts, args: args})
	return &e.events[len(e.events)-1]
}

func (e *ev) over() bool { return e.steps > e.limit }

// exec runs statements. It reports whether the path ends here: return,
// throw, exit.
func (e *ev) exec(ss []*stmt, s *scope) bool {
	for _, st := range ss {
		if st.kind == sFunc && st.fn != nil && st.fn.name != "" {
			s.define(st.fn.name, &val{fn: &closure{fn: st.fn, env: s, self: s.self}, line: st.line})
		}
	}
	for _, st := range ss {
		if e.over() {
			return false
		}
		if e.stmt(st, s) {
			return true
		}
	}
	return false
}

func (e *ev) stmt(st *stmt, s *scope) bool {
	switch st.kind {
	case sExpr:
		e.dead = false
		e.eval(st.x, s)
		if e.dead {
			e.dead = false
			return true
		}
	case sEcho:
		v := e.eval(st.x, s)
		e.show(v, st.line)
		if e.file.lang == php && v.isAI() && !escaped(st.x) {
			e.sink("html", v, st.line, "echo")
		}
		if e.dead {
			e.dead = false
			return true
		}
	case sReturn:
		e.dead = false
		v := e.eval(st.x, s)
		if x := st.x; x != nil && x.op == xArr && len(x.args) > 1 && e.file.lang == py { // return jsonify(...), 403
			if n := x.args[1]; n != nil && n.op == xNum && (n.name == "401" || n.name == "403") {
				e.refuses = append(e.refuses, refusal{status: n.name, facts: e.facts, at: e.at(st.line, n.name)})
			}
		}
		if e.dead {
			e.dead = false
			return true
		}
		if e.frame != nil {
			if f := e.frame.fn; f != nil && f.ret == "error" && e.file.lang == golang && st.x != nil && plainError(v) {
				v = &val{err: true}
			}
			e.frame.rets = append(e.frame.rets, ret{v, e.facts, st.x != nil})
		}
		return true
	case sThrow:
		e.eval(st.x, s)
		e.refuse(st.x, st.line)
		return true
	case sBreak:
		return true
	case sBlock:
		e.eval(st.x, s)
		if v := lockWord(st.x); v {
			e.tx++
			defer func() { e.tx-- }()
			if hardLock(st.x) {
				e.lk++
				defer func() { e.lk-- }()
			}
		}
		return e.exec(st.body, s)
	case sIf:
		return e.branch(st, s)
	case sLoop:
		it := e.eval(st.x, s)
		if e.file.lang == py && e.rows != nil && st.x != nil && st.vars != nil { // for row in cur
			if v := e.rows[dotted(st.x)]; v != nil {
				it = v
			}
		}
		if rows := routeTable(e, st, it); rows != nil {
			for _, v := range rows {
				one := newScope(s)
				e.assign(st.vars, v, one, true)
				e.exec(st.body, one)
				e.dead = false
			}
			return false
		}
		if rows := statements(st, it); rows != nil {
			if e.frame != nil && st.x.op == xIdent {
				if e.frame.over == nil {
					e.frame.over = map[string]*expr{}
				}
				for _, a := range st.vars.args {
					e.frame.over[a.name] = st.x
				}
			}
			for _, v := range rows {
				e.assign(st.vars, v, s, true)
				if e.exec(st.body, s) {
					break
				}
			}
			e.dead = false
			return false
		}
		pos, _ := it.truthy()
		base := e.facts
		e.cond++
		if it != nil && it.whole && it.src&(srcBody|srcQuery) != 0 {
			c := *it
			c.each = true
			it = &c
		}
		if q := it.request(); st.keys != nil && q != nil { // the caller chooses the names too
			e.assign(st.keys, &val{src: q.src, key: "name", line: st.line}, s, true)
		} else if st.keys != nil {
			e.assign(st.keys, nil, s, true)
		}
		if st.vars != nil {
			e.assign(st.vars, elem(it), s, true)
		} else {
			e.facts = e.facts.and(pos)
		}
		e.exec(st.body, s)
		for _, f := range e.facts { // what was summed up in the loop was checked there
			if f.k == fRange && !ranged(base, f.key) {
				base = base.and(facts{f})
			}
		}
		e.exec(st.alt, s)
		e.cond--
		e.facts = base
	case sTry:
		base, known := e.facts, maps.Clone(e.checked)
		e.eval(st.x, s)
		exit := e.exec(st.body, s)
		after, sure := e.facts, e.checked
		all := true
		for _, c := range st.more {
			e.facts, e.checked = base, maps.Clone(known) // the check of a token failed here
			if c.x != nil && c.x.op == xIdent {
				s.define(c.x.name, &val{err: true})
			}
			e.cond++
			if !e.exec(c.body, s) {
				all = false
				if !exit {
					after = meet(after, e.facts)
				} else {
					after = e.facts
				}
			}
			e.cond--
		}
		e.facts = after
		if !exit {
			e.checked = sure
		} else {
			e.checked = known
		}
		if e.exec(st.alt, s) {
			return true
		}
		return exit && (all || len(st.more) == 0)
	case sSwitch:
		return e.switchCase(st, s)
	case sFunc:
		if e.quiet && st.fn != nil && len(st.fn.decos) > 0 && e.file.lang == py {
			e.decorate(st.fn, s)
		}
	}
	return false
}

func lockWord(x *expr) bool {
	found := false
	walk(x, func(e *expr) bool {
		if e.op == xIdent || e.op == xMember {
			n := plain(e.name)
			if hasAny(n, "atomic", "transaction", "lock", "mutex", "begin", "synchronized") {
				found = true
			}
		}
		return !found
	})
	return found
}

// hardLock: others wait, or have to start again, until the block is done. A
// plain transaction does not do that: two of them can read the same balance.
func hardLock(x *expr) bool {
	found := false
	walk(x, func(e *expr) bool {
		if e.op == xIdent || e.op == xMember || e.op == xStr {
			found = found || hasAny(plain(e.name), "lock", "mutex", "synchronized", "serializable", "semaphore", "runtransaction", "withtransaction")
		}
		return !found
	})
	return found
}

func (e *ev) branch(st *stmt, s *scope) bool {
	e.dead = false
	looks := len(e.there)
	c := e.eval(st.x, s)
	e.asked1(c, st.line)
	pos, neg := c.truthy()
	base := e.facts
	if c != nil && c.truth != 0 && c.lit { // if (false)
		if c.truth > 0 {
			return e.exec(st.body, s)
		}
		return e.exec(st.alt, s)
	}
	e.cond++
	e.facts = base.and(pos)
	n0, away := len(e.refuses), e.away
	vars := e.forked(st, s)
	exit1 := e.exec(st.body, s)
	n1 := len(e.refuses)
	if !exit1 && !e.dead && (n1 > n0 || e.away > away) && len(st.alt) == 0 && !e.quiet && e.route != nil && len(e.ongoing) < 8 {
		var lost facts
		for _, f := range neg {
			if (f.k == fSignIn || f.k == fRole || f.k == fOwn) && !base.has(f.k) {
				lost = append(lost, f)
			}
		}
		if len(lost) > 0 {
			e.ongoing = append(e.ongoing, ongoing{lost, e.seq, place{e.file, st.line, ""}})
		}
	}
	if exit1 && n1 > n0 && len(st.alt) == 0 && len(e.there) > looks && !e.quiet && len(e.gates) < 8 {
		e.gates = append(e.gates, gate{e.there[looks:len(e.there):len(e.there)], place{e.file, st.line, ""}})
	}
	f1 := e.facts
	for i := range vars {
		vars[i].one = vars[i].in.vars[vars[i].name]
		vars[i].in.vars[vars[i].name] = vars[i].was
	}
	e.facts = base.and(neg)
	exit2 := e.exec(st.alt, s)
	f2 := e.facts
	e.cond--
	e.rejoin(vars, st, s, exit1, exit2, f1, f2)
	if q := c.request(); q != nil && q.key != "" && roleField(q.key) && !exit1 && e.route != nil {
		e.steered(q, st.body, s)
	}
	// "You cannot follow yourself" turns the owner away. Only a branch that
	// goes on, or answers, makes the comparison a check of ownership.
	if (exit1 || exit2) && !(exit1 && (n1 > n0 || throws(st.body))) {
		e.settle(pos)
	}
	if (exit1 || exit2) && !(exit2 && (len(e.refuses) > n1 || throws(st.alt))) {
		e.settle(neg)
	}
	if !exit2 && base.known(pos) && c.caller() != nil && c.caller().field == "" {
		exit2 = true // "if user" after the sign-in check: there is no other way
	}
	switch {
	case exit1 && exit2:
		return true
	case exit1:
		e.facts = f2
	case exit2:
		e.facts = f1
	default:
		e.facts = meet(f1, f2)
	}
	return false
}

// steered: if (body.isAdmin) role = "admin". What the caller sent decides
// about the variable, though its value is written in the code.
func (e *ev) steered(q *val, body []*stmt, s *scope) {
	walkStmts(body, false, func(x *expr) bool {
		if x.op == xAssign && x.name == "=" && x.x != nil && x.x.op == xIdent && len(x.args) > 0 && x.args[0] != nil {
			switch a := x.args[0]; a.op {
			case xStr, xNum, xConst, xIdent, xMember:
				if h := s.holder(x.x.name); h != nil {
					if was := h.vars[x.x.name]; was == nil || was.lit || was.alt {
						h.vars[x.x.name] = &val{src: q.src, key: q.key, line: x.line, parts: []*val{q}}
					}
				}
			}
		}
		return x.op != xLambda
	})
}

// forkVar is a variable that a branch sets.
type forkVar struct {
	name     string
	in       *scope
	was, one *val
}

// forked lists the variables from outside that the branches of st set, and
// lets assignments replace them until rejoin puts both sides together.
func (e *ev) forked(st *stmt, s *scope) []forkVar {
	var out []forkVar
	see := func(x *expr) bool {
		if x.op == xAssign && x.name == "=" && x.x != nil && x.x.op == xIdent && len(out) < 12 {
			for i := range out {
				if out[i].name == x.x.name {
					return true
				}
			}
			if h := s.holder(x.x.name); h != nil {
				out = append(out, forkVar{name: x.x.name, in: h, was: h.vars[x.x.name]})
				if e.forks == nil {
					e.forks = map[string]int{}
				}
				e.forks[x.x.name]++
			}
		}
		return x.op != xLambda
	}
	walkStmts(st.body, false, see)
	walkStmts(st.alt, false, see)
	return out
}

func (e *ev) rejoin(vars []forkVar, st *stmt, s *scope, exit1, exit2 bool, f1, f2 facts) {
	for i := range vars {
		k := &vars[i]
		if e.forks[k.name]--; e.forks[k.name] == 0 {
			delete(e.forks, k.name)
		}
		two := k.in.vars[k.name]
		switch {
		case exit1 && exit2:
		case exit1:
		case exit2:
			k.in.vars[k.name] = k.one
		case k.one == two:
		default:
			rs := []ret{{v: k.one, facts: f1}, {v: two, facts: f2}}
			if len(st.alt) == 0 && onlyWhenEmpty(st.x, k.name, s) {
				// if (!error) { error = check() }: when the branch was
				// skipped, there already is an error.
				rs = rs[:1]
			}
			v := joined(rs)
			if v == k.one || v == two || v == nil {
				if v == nil && k.one == nil {
					v = two
				} else if v == nil {
					v = k.one
				}
			}
			k.in.vars[k.name] = v
		}
	}
}

// onlyWhenEmpty: the condition is false only when the variable already has
// a value.
func onlyWhenEmpty(x *expr, name string, s *scope) bool {
	if x == nil {
		return false
	}
	switch {
	case x.op == xUn && (x.name == "!" || x.name == "not"):
		return x.x != nil && x.x.op == xIdent && x.x.name == name
	case x.op == xBin && (x.name == "&&" || x.name == "and") && len(x.args) > 0:
		return alwaysTrue(x.x, s) && onlyWhenEmpty(x.args[0], name, s) || alwaysTrue(x.args[0], s) && onlyWhenEmpty(x.x, name, s)
	}
	return false
}

// alwaysTrue: !options.skip, when the call gives no options.
func alwaysTrue(x *expr, s *scope) bool {
	if x == nil || x.op != xUn || x.name != "!" && x.name != "not" {
		return false
	}
	y := x.x
	for y != nil && y.op == xMember {
		y = y.x
	}
	if y == nil || y.op != xIdent {
		return false
	}
	v, ok := s.lookup(y.name)
	return ok && v != nil && (v.isnull || v.lit && v.truth < 0)
}

func throws(ss []*stmt) bool {
	return len(ss) > 0 && ss[len(ss)-1].kind == sThrow
}

// settle marks records whose owner has been compared in a condition that
// decides whether the code goes on.
func (e *ev) settle(fs facts) {
	for _, f := range fs {
		if f.op != nil && f.k == fOwn {
			f.op.owned = true
		}
	}
}

func (e *ev) switchCase(st *stmt, s *scope) bool {
	subj := e.eval(st.x, s)
	base := e.facts
	var after facts
	open, def, first := false, false, true
	e.cond++
	for _, c := range st.more {
		var pos, neg facts
		if c.x == nil {
			def = true
		} else {
			e.facts = base
			v := e.eval(c.x, s)
			if st.x != nil {
				v = e.compare("==", subj, v, c.line)
			}
			pos, neg = v.truthy()
		}
		e.facts = base.and(pos)
		exit := e.exec(c.body, s)
		over := exit || e.file.lang == golang // the next case is not reached from here
		// "break" leaves the switch, not the function.
		if exit && n(c.body) > 0 && c.body[len(c.body)-1].kind == sBreak {
			exit = false
		}
		if over { // case p == nil: return errSignIn
			base = base.and(neg)
			if exit {
				e.settle(neg)
			}
		}
		if !exit {
			open = true
			if first {
				after, first = e.facts, false
			} else {
				after = meet(after, e.facts)
			}
		}
	}
	e.cond--
	if !def {
		open = true
		if first {
			after = base
		} else {
			after = meet(after, base)
		}
	}
	e.facts = after
	if !open {
		e.facts = base
	}
	return !open && len(st.more) > 0
}

func n(ss []*stmt) int { return len(ss) }

// elem is one element of a list value.
func elem(v *val) *val {
	if v == nil {
		return nil
	}
	if len(v.list) > 0 {
		return either1(v.list)
	}
	if v.op != nil || v.src != 0 || v.id != 0 || v.ai || v.doc {
		c := *v
		c.pos, c.neg = nil, nil
		if c.op != nil && !c.col {
			// A row of a list; its columns come next.
			c.field = v.field
			c.one = c.op.sql && c.field == ""
		}
		return &c
	}
	if len(v.parts) == 1 {
		return elem(v.parts[0])
	}
	return derive(v)
}

// either1 joins values of which the code uses one.
func either1(vs []*val) *val {
	var out []*val
	for _, v := range vs {
		if v != nil && !v.isnull && !(v.lit && v.truth != 0) && !holds(out, v) {
			out = append(out, v)
		}
	}
	switch len(out) {
	case 0:
		if len(vs) > 0 {
			return vs[0]
		}
		return nil
	case 1:
		return out[0]
	}
	v := &val{parts: out, alt: true}
	if a := out[0]; a.op != nil && !a.col { // the same kind of record, found one way or another
		for _, b := range out[1:] {
			if b.op == nil || b.col || b.field != a.field || b.op.res != a.op.res {
				return v
			}
		}
		v.op, v.field, v.line = a.op, a.field, a.line
	}
	return v
}

// holds reports whether a list already says what v says.
func holds(vs []*val, v *val) bool {
	if len(vs) > 12 {
		return true
	}
	for _, w := range vs {
		if w == v || same(w, v) {
			return true
		}
	}
	return false
}

func same(a, b *val) bool {
	if a.src != b.src || a.id != b.id || a.op != b.op || a.field != b.field || a.key != b.key || a.whole != b.whole || a.text != b.text || a.lit != b.lit || a.lib != b.lib || a.typ != b.typ || a.cls != b.cls {
		return false
	}
	if a.obj != nil || b.obj != nil || a.fn != nil || b.fn != nil || len(a.list)+len(b.list)+len(a.pos)+len(b.pos)+len(a.neg)+len(b.neg) > 0 || a.ai != b.ai || a.doc != b.doc || a.weak != b.weak || a.mac != b.mac || a.digest != b.digest || a.file != b.file || a.router != nil || b.router != nil || a.model != b.model || a.guard != b.guard || a.proc != b.proc || a.env != b.env || a.err != b.err {
		return false
	}
	if len(a.parts) != len(b.parts) {
		return false
	}
	for i := range a.parts {
		if a.parts[i] != b.parts[i] {
			return false
		}
	}
	return a.src != 0 || a.id != 0 || a.op != nil || len(a.parts) > 0
}

func (e *ev) evals(xs []*expr, s *scope) []*val {
	out := make([]*val, 0, len(xs))
	for _, x := range xs {
		if x != nil && (x.op == xNamed || x.op == xSpread) {
			if x.op == xSpread {
				v := e.eval(x.x, s)
				if v != nil && len(v.list) > 0 {
					out = append(out, v.list...)
				} else {
					out = append(out, v)
				}
			}
			continue
		}
		out = append(out, e.eval(x, s))
	}
	return out
}

func (e *ev) eval(x *expr, s *scope) *val {
	if x == nil || e.over() {
		return nil
	}
	e.steps++
	switch x.op {
	case xStr:
		if len(x.args) == 0 {
			return &val{lit: true, text: x.name, line: x.line}
		}
		v := &val{lit: true, text: x.name, line: x.line}
		var b strings.Builder
		k := 0
		for i := 0; i < len(x.name); i++ {
			if x.name[i] != holeMark[0] {
				b.WriteByte(x.name[i])
				continue
			}
			if k < len(x.args) {
				h := e.eval(x.args[k], s)
				if h != nil && h.lit {
					b.WriteString(h.text)
					v.parts = append(v.parts, h.parts...)
				} else {
					b.WriteString(holeMark)
					v.parts = append(v.parts, h)
				}
			}
			k++
		}
		v.text = b.String()
		return v
	case xNum:
		return &val{lit: true, text: x.name, line: x.line}
	case xConst:
		v := &val{lit: true, text: x.name, line: x.line, truth: -1}
		if x.name == "true" {
			v.truth = 1
		}
		v.isnull = x.name == "null"
		return v
	case xIdent:
		return e.ident(x, s)
	case xMember:
		v := e.eval(x.x, s)
		if e.file.lang == rb && rubySame[x.name] {
			return v
		}
		if e.file.lang == rb && x.name == "permit!" && v != nil && v.src != 0 {
			return &val{src: v.src, whole: true, line: x.line}
		}
		if e.file.lang == rb && v != nil && v.cls != nil && x.name == "new" {
			return e.call(&expr{op: xCall, line: x.line, x: x}, s)
		}
		if e.file.lang == rb && v != nil && v.op != nil && !v.col { // order.destroy
			if vb, ok := verbOf(x.name); ok && vb.kind >= opCreate || rubyMakes[x.name] {
				return e.call(&expr{op: xCall, line: x.line, x: x}, s)
			}
			if f := e.methodOf(v, x.name); f != nil && f.body != nil && len(f.params) == 0 && !e.running(f) { // order.cancel!
				base := e.facts
				if w := e.call(&expr{op: xCall, line: x.line, x: x}, s); w != nil {
					return w
				}
				if strings.HasSuffix(x.name, "!") {
					return nil
				}
				e.facts, e.dead = base, false
			}
		}
		if v != nil && v.id == idTrusted && (v.from.name == sessionTable || v.from.name == tokenTable) && !x.opt && (e.file.lang == js || e.file.lang == py) {
			e.facts = e.facts.and(v.pos) // it throws when there is no such session
		}
		return e.member(v, x.name, x, s)
	case xIndex:
		recv := e.eval(x.x, s)
		if len(x.args) == 0 {
			return recv
		}
		k := e.eval(x.args[0], s)
		return e.index(recv, k, x, s)
	case xCall, xNew:
		return e.call(x, s)
	case xBin:
		return e.binary(x, s)
	case xUn:
		return e.unary(x, s)
	case xAssign:
		return e.assignExpr(x, s)
	case xObj:
		return e.object(x, s)
	case xArr:
		v := &val{line: x.line}
		pairs := false
		for _, a := range x.args {
			if a != nil && a.op == xPair {
				pairs = true
			}
		}
		if pairs {
			return e.object(x, s)
		}
		v.list, v.tuple = e.evals(x.args, s), x.name == "$multi"
		if len(v.list) == 0 {
			v.lit = true
		}
		return v
	case xPair, xNamed:
		if len(x.args) > 0 {
			return e.eval(x.args[0], s)
		}
	case xSpread:
		return e.eval(x.x, s)
	case xLambda:
		return &val{fn: &closure{fn: x.fn, env: s, self: s.self}, line: x.line}
	case xCond:
		c := e.eval(x.x, s)
		if c != nil && c.lit && yesNo(c) && c.truth != 0 && e.file.lang == py { // f(required=True): _user if required else _maybe_user
			if c.truth > 0 {
				return e.eval(x.args[0], s)
			}
			return e.eval(x.args[1], s)
		}
		pos, neg := c.truthy()
		base := e.facts
		e.facts = base.and(pos)
		a := e.eval(x.args[0], s)
		e.facts = base.and(neg)
		b := e.eval(x.args[1], s)
		e.facts = base
		e.dead = false
		v := either1([]*val{a, b})
		if len(pos)+len(neg) > 0 {
			// "x ? true : false" keeps the meaning of the condition.
			ap, an := a.truthy()
			bp, bn := b.truthy()
			w := &val{parts: []*val{v}, line: x.line}
			if v != nil {
				c := *v
				w = &c
			}
			switch {
			case b != nil && b.lit && b.truth < 0:
				w.pos, w.neg = ap.and(pos), either(an, neg)
			case a != nil && a.lit && a.truth < 0:
				w.pos, w.neg = bp.and(neg), either(bn, pos)
			default:
				w.pos, w.neg = either(ap.and(pos), bp.and(neg)), nil
			}
			if b == nil || !b.lit || a == nil || !a.lit {
				e.settle(pos)
				e.settle(neg)
			}
			return w
		}
		return v
	case xMarkup:
		v := derive(e.evals(plainArgs(x.args), s)...)
		for _, a := range x.args {
			if a.op == xNamed {
				p := e.eval(a.args[0], s)
				e.markup(a.name, p, a.line)
				v = derive(v, p)
			}
		}
		e.show(v, x.line)
		return v
	case xFor:
		n := newScope(s)
		base := e.facts
		defer func() { e.facts = base }()
		for _, a := range x.args {
			if a.op == xNamed && a.x != nil {
				it := e.eval(a.args[0], n)
				if it != nil && it.whole && it.src&(srcBody|srcQuery) != 0 {
					c := *it
					c.each = true
					it = &c
				}
				e.assign(a.x, elem(it), n, true)
			} else if pos, _ := e.eval(a, n).truthy(); len(pos) > 0 { // [k for k in data if k in ALLOWED]
				for _, f := range pos {
					if f.k == fNames {
						e.facts = e.facts.and(facts{f})
					}
				}
			}
		}
		if x.x != nil && x.x.op == xPair {
			v := e.eval(x.x.args[0], n)
			k := e.eval(x.x.x, n)
			return derive(k, v)
		}
		v := e.eval(x.x, n)
		if v != nil && (v.op != nil || v.src != 0) {
			return v
		}
		return derive(v)
	case xTyped:
		v := e.eval(x.x, s)
		return e.typed(v, x.name, s)
	}
	return nil
}

func plainArgs(xs []*expr) []*expr {
	var out []*expr
	for _, x := range xs {
		if x != nil && x.op != xNamed {
			out = append(out, x)
		}
	}
	return out
}

// typed gives an unknown value the type the code declares for it.
func (e *ev) typed(v *val, typ string, s *scope) *val {
	if typ == "" {
		return v
	}
	if v == nil || v.typ == "" && v.obj == nil && v.fn == nil && v.op == nil && v.src == 0 && v.id == 0 && v.lib == "" && v.model == "" && !v.lit && v.router == nil && v.cls == nil {
		n := &val{typ: typ}
		if v != nil {
			c := *v
			n = &c
			n.typ = typ
		}
		if t := e.p.typeValue(typ, e.file); t != nil && len(n.parts) == 0 {
			if e.file.lang == golang && t.obj != nil && t.obj.cls != nil && e.frame != nil && e.frame.fn != nil {
				// var in order: a new value for every request, not a shared one.
				c := *t
				c.obj = &object{cls: t.obj.cls, fields: map[string]*val{}}
				for _, k := range t.obj.order {
					c.obj.set(k, t.obj.fields[k])
				}
				return &c
			}
			return t
		}
		return n
	}
	if v.whole && !v.limit {
		// A body read into a class or struct can only carry its fields.
		if c := e.p.class(strings.TrimPrefix(typ, "*"), e.file); c != nil && len(c.fields) > 0 {
			n := *v
			n.limit, n.keys, n.typ = true, fieldNames(e.p, c), typ
			return &n
		}
	}
	return v
}

func fieldNames(p *project, c *class) []string {
	var out []string
	for _, x := range p.lineage(c) {
		for _, f := range x.fields {
			if !strings.HasPrefix(f.name, "$") {
				out = append(out, f.name)
			}
		}
	}
	return out
}

func (e *ev) unary(x *expr, s *scope) *val {
	if x.name == "delete" && x.x != nil && (x.x.op == xMember || x.x.op == xIndex) {
		e.unset(x.x, s)
		return nil
	}
	v := e.eval(x.x, s)
	switch x.name {
	case "!":
		e.asked1(v, x.line)
		pos, neg := v.truthy()
		out := &val{pos: neg, neg: pos, line: x.line}
		if v != nil && v.lit && v.truth != 0 && len(pos)+len(neg) == 0 {
			out.lit, out.truth = true, -v.truth
			if yesNo(v) {
				out.text = yes(out.truth > 0).text
			}
		}
		return out
	case "typeof":
		if v != nil && !v.lit {
			return &val{lib: "typeof", parts: []*val{v}, line: x.line}
		}
		return nil
	case "void", "delete", "sizeof", "nameof", "unset":
		return nil
	case "-":
		if v != nil && v.lit && x.op == xUn && x.x != nil && x.x.op == xNum {
			return &val{lit: true, text: "-" + v.text, truth: v.truth, line: x.line}
		}
		return derive(v)
	case "yield":
		if e.file.lang == py && e.frame != nil && !e.dead {
			e.frame.rets = append(e.frame.rets, ret{v, e.facts, true})
			e.frame.gives = true
		}
	}
	return v // await, *, &, new-lines and marks
}

func (e *ev) object(x *expr, s *scope) *val {
	o := &object{}
	v := &val{obj: o, line: x.line}
	for i, a := range x.args {
		if a == nil {
			continue
		}
		switch a.op {
		case xSpread:
			w := e.eval(a.x, s)
			if w == nil {
				continue
			}
			if w.obj != nil {
				for _, k := range w.obj.order {
					o.set(k, w.obj.fields[k])
				}
			} else {
				o.put(w)
				v.parts = append(v.parts, w)
			}
		case xPair, xNamed:
			k := a.name
			if k == "" && a.x != nil {
				if kv := e.eval(a.x, s); kv != nil && kv.lit {
					k = kv.text
				} else {
					k = dotted(a.x)
				}
			}
			var w *val
			if len(a.args) > 0 {
				w = e.eval(a.args[0], s)
			}
			o.set(k, w)
		case xFor:
			v.parts = append(v.parts, e.eval(a, s))
		default:
			o.set("#"+itoa(i), e.eval(a, s))
		}
	}
	return v
}

func itoa(i int) string {
	if i < 10 {
		return string(rune('0' + i))
	}
	return itoa(i/10) + string(rune('0'+i%10))
}

func (e *ev) assignExpr(x *expr, s *scope) *val {
	if len(x.args) == 0 {
		return nil
	}
	r := e.eval(x.args[0], s)
	if x.name == "=" || x.name == ":=" {
		if r != nil && r.fn != nil && r.fn.fn != nil && r.fn.fn.name == "" && x.x != nil && x.x.name != "" {
			r.fn.fn.name = x.x.name
		}
		e.assign(x.x, r, s, false)
		return r
	}
	old := e.eval(x.x, s)
	var v *val
	switch x.name {
	case "+=", ".=":
		if w := counted(old, r, x.x, x.args[0]); w != nil {
			v = w
		} else if old != nil && old.lit || r != nil && r.lit {
			v = concat(old, r)
		} else {
			v = sum(old, r)
		}
	case "??=", "||=":
		v = either1([]*val{old, r})
	default:
		if v = derive(old, r); x.name == "-=" {
			v = less(v)
		}
	}
	e.assign(x.x, v, s, false)
	return v
}

// assign stores v in the target. fresh defines a new variable.
func (e *ev) assign(t *expr, v *val, s *scope, fresh bool) {
	if t == nil {
		return
	}
	switch t.op {
	case xIdent:
		h := s.holder(t.name)
		if !fresh && h == nil && e.ownField(s, t.name) { // setBalance(b) { balance = b; }
			e.setMember(s.self, t.name, v, t, s)
			return
		}
		if fresh || h == nil {
			fs := s
			s.define(t.name, v)
			_ = fs
			return
		}
		if old := h.vars[t.name]; e.cond > 0 && e.forks[t.name] == 0 && old != nil && (old.op != nil || old.id != 0) && v != nil && v.isnull {
			return // catch { user = null }: there is a user, or none
		}
		if old := h.vars[t.name]; e.cond > 0 && e.forks[t.name] == 0 && old != nil && !old.lit && !old.isnull && v != nil && !v.isnull && old != v && (old.op != nil || old.id != 0 || old.src != 0 || len(old.parts) > 0) && !samePart(v, old) {
			// Only one of the branches sets it: it may be either.
			v = &val{parts: []*val{v, old}, line: t.line, alt: true}
		}
		h.vars[t.name] = v
	case xMember:
		recv := e.eval(t.x, s)
		e.setMember(recv, t.name, v, t, s)
	case xIndex:
		recv := e.eval(t.x, s)
		if len(t.args) > 0 {
			k := e.eval(t.args[0], s)
			if k != nil && k.lit && len(k.parts) == 0 {
				e.setMember(recv, k.text, v, t, s)
				return
			}
			if names := fixedNames(k); names != nil && v.request() != nil && recv.record() != nil { // for (const f of ["name", "city"]) user[f] = body[f]
				for _, n := range names {
					e.setMember(recv, n, &val{src: v.request().src, key: n, line: t.line, parts: []*val{v}}, t, s)
				}
				return
			}
			if recv != nil && recv.obj != nil && recv.obj.cls == nil && recv.op == nil && (e.file.lang == py || e.file.lang == js) { // options[key] = value, with both from the request
				if w := wholeIn(k); w != nil && v.request() != nil {
					recv.obj.put(w)
					recv.parts = append(recv.parts, w)
					return
				}
			}
			if recv != nil && k.request() != nil && v.request() != nil && recv.record() != nil && (e.file.lang != golang || !recv.record().op.sql) {
				// record[field] = value with both from the request
				if r := recv.record(); r != nil {
					e.write(r, "", &val{src: srcBody, whole: true}, t.line)
				}
			}
			if recv != nil && recv.obj != nil {
				recv.obj.set("#"+itoa(len(recv.obj.order)), derive(k, v))
			}
			if recv != nil && len(k.partsOrNil()) == 0 && recv.lit && len(recv.list) == 0 && recv.obj == nil {
				recv.lit = false
			}
			if recv != nil && recv.obj == nil && recv.op == nil && recv.src == 0 {
				recv.list = append(recv.list, v)
			}
		}
	case xArr:
		multi := t.name == "$multi"
		for i, a := range t.args {
			if a == nil {
				continue
			}
			if a.op == xSpread {
				e.assign(a.x, v, s, fresh)
				continue
			}
			var w *val
			switch {
			case v != nil && i < len(v.list) && len(v.list) > 1:
				w = v.list[i]
			case v == nil:
			case multi && i == 0:
				w = v
			case multi && i == len(t.args)-1:
				w = second(v, a)
			case multi:
				w = derive(v)
			case e.file.lang == py && v.op != nil && v.one && v.op.column(i) != "": // number, balance = cur.fetchone()
				w = e.recField(v, v.op.column(i), t.line)
			default:
				w = elem(v)
			}
			e.assign(a, w, s, fresh)
		}
	case xObj:
		for _, a := range t.args {
			if a == nil {
				continue
			}
			if a.op == xSpread {
				e.assign(a.x, v, s, fresh)
				continue
			}
			if a.op != xPair || len(a.args) == 0 {
				continue
			}
			w := e.member(v, a.name, a, s)
			to := a.args[0]
			if to.op == xAssign {
				if w == nil && len(to.args) > 0 {
					w = e.eval(to.args[0], s)
				}
				to = to.x
			}
			e.assign(to, w, s, fresh)
		}
	case xTyped, xUn, xSpread:
		if t.op == xTyped {
			v = e.typed(v, t.name, s)
		}
		e.assign(t.x, v, s, fresh)
	}
}

func (v *val) partsOrNil() []*val {
	if v == nil {
		return nil
	}
	return v.parts
}

func samePart(v, old *val) bool {
	for _, p := range v.parts {
		if p == old {
			return true
		}
	}
	return false
}

// second is the other result of "value, err :=" and "value, ok :=".
func second(v *val, name *expr) *val {
	pos, neg := v.truthy()
	if name.op == xIdent && hasAny(plain(name.name), "err") {
		w := &val{err: true, pos: neg, neg: pos}
		if rec := v.record(); rec != nil {
			w.asks = rec.op
		}
		return w
	}
	return &val{pos: pos, neg: neg}
}

func (e *ev) binary(x *expr, s *scope) *val {
	l := e.eval(x.x, s)
	switch x.name {
	case "&&", "and":
		e.asked1(l, x.line)
		if yesNo(l) && l.truth < 0 {
			return l
		}
		lp, ln := l.truthy()
		base := e.facts
		e.facts = base.and(lp)
		r := e.eval(x.args[0], s)
		e.facts = base
		if e.dead { // x and abort()
			e.dead = false
			e.facts = base.and(ln)
			e.settle(ln)
			return nil
		}
		e.asked1(r, x.line)
		rp, rn := r.truthy()
		if isTrue(l) && r != nil || yesNo(r) && r.truth < 0 {
			return r
		}
		v := &val{pos: lp.and(rp), neg: either(ln, rn), line: x.line}
		v.conds = append(append(v.conds, l.condsOrNil()...), r.condsOrNil()...)
		if r != nil && !r.lit {
			v.parts = []*val{r}
			if len(v.pos)+len(v.neg)+len(v.conds) == 0 {
				if len(rn) == 0 {
					return r
				}
				c := *r // when the left side is false, the right side was never asked
				c.neg = nil
				return &c
			}
		}
		return v
	case "||", "or", "??", "?:":
		if x.name == "||" || x.name == "or" {
			e.asked1(l, x.line)
			if yesNo(l) && l.truth > 0 {
				return l
			}
		}
		lp, ln := l.truthy()
		base := e.facts
		e.facts = base.and(ln)
		r := e.eval(x.args[0], s)
		e.facts = base
		if e.dead { // user or abort(403)
			e.dead = false
			e.facts = base.and(lp)
			e.settle(lp)
			return l
		}
		e.asked1(r, x.line)
		rp, rn := r.truthy()
		if l != nil && l.lit && isFalse(l) && r != nil || (x.name == "||" || x.name == "or") && yesNo(r) && r.truth > 0 {
			return r
		}
		v := &val{pos: either(lp, rp), neg: ln.and(rn), line: x.line}
		v.conds = append(append(v.conds, l.condsOrNil()...), r.condsOrNil()...)
		if l != nil || r != nil {
			v.parts = nil
			if w := either1([]*val{l, r}); w != nil {
				if len(v.conds) == 0 && (l == nil || l.lit || r == nil || r.lit || r.isnull) {
					c := *w
					if x.name == "||" || x.name == "or" {
						c.pos, c.neg = v.pos, v.neg
					}
					return &c
				}
				v.parts = []*val{w}
			}
		}
		return v
	case "instanceof":
		if l != nil && l.obj != nil && l.obj.cls == nil && l.typ != "" && l.typ == x.args[0].name {
			return &val{lit: true, truth: 1, text: "true", line: x.line} // if (!(this instanceof Dao)) return new Dao(db)
		}
		return l
	case "&", "|":
		r := e.eval(x.args[0], s)
		if lc, rc := l.condsOrNil(), r.condsOrNil(); len(lc)+len(rc) > 0 {
			return &val{conds: append(append([]cond{}, lc...), rc...), line: x.line}
		}
		if x.name == "|" && r != nil && r.lib == "llm" { // prompt | model
			return r
		} else if x.name == "|" && l != nil && l.lib == "llm" {
			return l
		}
		return derive(l, r)
	case "==", "===", "!=", "!==", "<", ">", "<=", ">=", "in", "notin", "=~", "!~", "<<":
		r := e.eval(x.args[0], s)
		if x.name == "<<" {
			if l != nil && l.obj == nil && l.op == nil && l.src == 0 && l.id == 0 && l.lib == "" {
				l.list = append(l.list, r)
				l.lit = false
			}
			return e.invoke(&callSite{x: x, s: s, recv: l, name: "push", args: []*val{r}})
		}
		v := e.compare(x.name, l, r, x.line)
		if x.name == "in" || x.name == "notin" {
			if fs := e.listed(l, r, x.args[0], x.line); fs != nil && len(v.pos)+len(v.neg) == 0 {
				if v.pos = fs; x.name == "notin" {
					v.pos, v.neg = nil, fs
				}
			}
			e.fileCheck(l, r, "in", v)
		}
		return v
	case "+", ".":
		r := e.eval(x.args[0], s)
		if w := counted(l, r, x.x, x.args[0]); w != nil && x.name == "+" {
			return w
		}
		if x.name == "+" && l != nil && r != nil && len(r.list) > 0 && (len(l.list) > 0 || !l.lit) && (e.file.lang == py || e.file.lang == rb) { // values + [user.id]
			items := l.list
			if len(items) == 0 {
				items = []*val{l}
			}
			return &val{list: append(append([]*val{}, items...), r.list...), line: x.line}
		}
		if l != nil && l.lit || r != nil && r.lit {
			return concat(l, r)
		}
		return sum(l, r)
	case "%":
		r := e.eval(x.args[0], s)
		if l != nil && l.lit && e.file.lang == py {
			return format(l, r)
		}
		return derive(l, r)
	}
	r := e.eval(x.args[0], s)
	v := derive(l, r)
	if x.name == "-" {
		return less(v)
	}
	return v
}

// counted is a stored number and a fixed one on top: credits + 100.
func counted(l, r *val, lx, rx *expr) *val {
	v := l
	switch {
	case rx != nil && rx.op == xNum && (lx == nil || lx.op != xNum):
	case lx != nil && lx.op == xNum && (rx == nil || rx.op != xNum):
		v = r
	default:
		return nil
	}
	if v == nil || v.lit || !v.col && v.lib != "sqlexpr" && v.record() == nil && v.caller() == nil {
		return nil
	}
	return &val{parts: []*val{v}, plus: true, line: v.line}
}

// less marks a difference.
func less(v *val) *val {
	if v == nil || v.lit {
		return v
	}
	c := *v
	c.minus = true
	return &c
}

// sum is l + r.
func sum(l, r *val) *val {
	v := derive(l, r)
	if v == nil || l.record() == nil && r.record() == nil {
		return v
	}
	c := *v
	c.plus = true
	return &c
}

func (v *val) condsOrNil() []cond {
	if v == nil {
		return nil
	}
	return v.conds
}

// format fills "%s" and "{}" in a constant text.
func format(l, r *val) *val {
	var vals []*val
	if r != nil {
		if len(r.list) > 0 {
			vals = r.list
		} else {
			vals = []*val{r}
		}
	}
	out := &val{lit: true, line: l.line}
	var b strings.Builder
	t, k := l.text, 0
	out.parts = append(out.parts, l.parts...)
	for i := 0; i < len(t); i++ {
		if t[i] == '%' && i+1 < len(t) && strings.IndexByte("sdrfiq", t[i+1]) >= 0 || t[i] == '{' && i+1 < len(t) && (t[i+1] == '}' || isDigit(t[i+1])) {
			b.WriteString(holeMark)
			if k < len(vals) {
				out.parts = append(out.parts, vals[k])
			} else {
				out.parts = append(out.parts, nil)
			}
			k++
			if t[i] == '{' {
				if j := strings.IndexByte(t[i:], '}'); j > 0 {
					i += j
				}
			} else {
				i++
			}
			continue
		}
		b.WriteByte(t[i])
	}
	out.text = b.String()
	return out
}

func (e *ev) run(c *closure, self *val, args []*val, named map[string]*val) *val {
	f := c.fn
	if f == nil || e.over() {
		return derive(args...)
	}
	same := 0
	for _, x := range e.stack {
		if x == f {
			same++
		}
	}
	if len(e.stack) >= maxDepth || same > 0 {
		return derive(args...)
	}
	if e.quiet {
		e.p.done[f] = true
	}
	s := newScope(c.env)
	s.fn = f
	if self != nil {
		s.self = self
	} else if c.self != nil {
		s.self = c.self
	}
	if len(c.args) > 0 {
		args = append(append([]*val{}, c.args...), args...)
	}
	e.stack = append(e.stack, f)
	saveFrame, saveFile, saveCond, saveSpot := e.frame, e.file, e.cond, e.spot
	e.spot = place{}
	e.frame, e.cond = &frame{fn: f, call: e.calling, from: e.file, up: saveFrame}, 0
	e.calling = nil
	if f.file != nil {
		e.file = f.file
	}
	e.bind(f, s, args, named)
	base := e.facts
	exit := e.exec(f.body, s)
	if !exit && !e.frame.gives {
		e.frame.rets = append(e.frame.rets, ret{nil, e.facts, false})
	}
	rets := e.frame.rets
	e.last = rets
	e.stack = e.stack[:len(e.stack)-1]
	e.frame, e.file, e.cond, e.spot = saveFrame, saveFile, saveCond, saveSpot
	e.dead = false
	if len(rets) == 0 {
		// Every path throws.
		e.facts = base
		e.dead = true
		return nil
	}
	return e.join(rets, base)
}

func (e *ev) bind(f *fn, s *scope, args []*val, named map[string]*val) {
	ps := f.params
	if len(ps) > 0 && (ps[0].typ == "$recv" || f.cls != nil && !f.static && f.file != nil && f.file.lang == py) {
		s.define(ps[0].name, s.self)
		ps = ps[1:]
	}
	exact := e.exact && f.file != nil && f.file.lang == js && len(named) == 0
	e.exact = false
	for i, p := range ps {
		var v *val
		if i < len(args) {
			v = args[i]
		} else if exact && p.def == nil && p.pat == nil {
			v = &val{isnull: true, lit: true, truth: -1}
		}
		if w, ok := named[p.name]; ok {
			v = w
		}
		if v == nil && p.def != nil {
			v = e.eval(p.def, s)
		}
		if p.typ != "" {
			v = e.typed(v, p.typ, s)
		}
		if p.pat != nil {
			e.assign(p.pat, v, s, true)
			continue
		}
		s.define(p.name, v)
	}
	if f.cls != nil && f.file != nil && f.file.lang == js {
		// constructor(private repo: Repo)
		if f.name == "constructor" && s.self != nil && s.self.obj != nil {
			for _, p := range ps {
				for _, d := range p.decos {
					if strings.HasPrefix(d.name, "$") {
						if v, _ := s.lookup(p.name); v != nil {
							s.self.obj.set(p.name, v)
						}
					}
				}
			}
		}
	}
}

func isFalse(v *val) bool { return v == nil || v.lit && v.truth < 0 || v.isnull }
func isTrue(v *val) bool  { return v != nil && v.lit && v.truth > 0 }

// join makes one value of everything a function may return, and keeps what
// is true after the call.
func (e *ev) join(rets []ret, base facts) *val {
	after := rets[0].facts
	for _, r := range rets[1:] {
		after = meet(after, r.facts)
	}
	e.facts = after
	return joined(rets)
}

func joined(rets []ret) *val {
	// Go: (value, error)
	if len(rets) > 0 && multi(rets) {
		return joinMulti(rets)
	}
	var pos, neg facts
	havePos, haveNeg := false, false
	var vs []*val
	for _, r := range rets {
		p, n := r.v.truthy()
		if !isFalse(r.v) {
			t := r.facts.and(p)
			if !havePos {
				pos, havePos = t, true
			} else {
				pos = meet(pos, t)
			}
			vs = append(vs, r.v)
		}
		if !isTrue(r.v) && !(r.v != nil && r.v.lit && r.v.truth == 0) {
			t := r.facts.and(n)
			if !isFalse(r.v) && len(n) == 0 && r.v != nil && (len(r.v.pos) == 0 || r.v.obj != nil && !r.v.alt) {
				continue // an object: never false
			}
			if !haveNeg {
				neg, haveNeg = t, true
			} else {
				neg = meet(neg, t)
			}
		}
	}
	v := either1(vs)
	if len(vs) == 0 && len(rets) > 0 {
		v = rets[0].v
	}
	if o := joinObjects(rets); o != nil {
		v = o
	}
	if len(pos) == 0 && len(neg) == 0 {
		if len(vs) > 0 && isTrue(v) && haveNeg { // true here, false there
			out := *v
			out.lit, out.truth, out.text = false, 0, ""
			return &out
		}
		return v
	}
	var out val
	if v != nil {
		out = *v
	}
	out.pos, out.neg = pos, neg
	if len(vs) > 0 && isTrue(v) && haveNeg {
		out.lit, out.truth = false, 0 // true or false, depending
	}
	if !havePos && v != nil {
		out.lit = true
	}
	return &out
}

// joinObjects joins results such as { error } and { user }: which of them
// has a field says which way the function went.
func joinObjects(rets []ret) *val {
	n := 0
	for _, r := range rets {
		if isFalse(r.v) {
			continue
		}
		if r.v.obj == nil || r.v.obj.cls != nil || r.v.op != nil || r.v.src != 0 || r.v.id != 0 || len(r.v.obj.order) == 0 || len(r.v.obj.order) > 24 {
			return nil
		}
		n++
	}
	if n < 2 {
		return nil
	}
	o := &object{}
	for _, r := range rets {
		if r.v == nil || r.v.obj == nil {
			continue
		}
		for _, k := range r.v.obj.order {
			if _, ok := o.fields[k]; ok {
				continue
			}
			var fs []ret
			for _, q := range rets {
				if q.v == nil || q.v.obj == nil {
					continue
				}
				w, ok := q.v.obj.fields[k]
				if !ok {
					w = &val{isnull: true, lit: true, truth: -1}
				} else if w == nil {
					w = &val{}
				}
				fs = append(fs, ret{v: w, facts: q.facts})
			}
			o.set(k, joined(fs))
		}
	}
	return &val{obj: o}
}

// plainError: what a Go function gives back as its error is not nil, as far as
// anybody can tell: errors.New("..."), ErrNotFound, or the constructor of a
// package that is not here.
func plainError(v *val) bool {
	return v == nil || !v.isnull && !v.lit && !v.err && len(v.pos)+len(v.neg)+len(v.list) == 0 && v.op == nil && v.obj == nil && v.id == idNone
}

func multi(rets []ret) bool {
	for _, r := range rets {
		if r.v == nil || len(r.v.list) < 2 {
			return false
		}
	}
	return true
}

// endsWithError tells "return user, err" from a list that is given back whole,
// like the rows of a route table, whose last one counts as much as the first.
func endsWithError(rets []ret) bool {
	for _, r := range rets {
		last := r.v.list[len(r.v.list)-1]
		if r.v.tuple || last != nil && (last.isnull || last.err || last.lit && last.truth != 0) {
			return true
		}
	}
	return false
}

// givenWith is what is known when the i-th result is there: "return nil, err"
// and "return user, nil" tell p != nil from p == nil.
func givenWith(rets []ret, i int) facts {
	var out facts
	have, none := false, false
	for _, r := range rets {
		if i >= len(r.v.list) || r.v.list[i] == nil {
			return nil // could be anything
		}
		v := r.v.list[i]
		if v.isnull {
			none = true
			continue
		}
		p, _ := v.truthy()
		if fs := r.facts.and(p); have {
			out = meet(out, fs)
		} else {
			out, have = fs, true
		}
	}
	if !none {
		return nil
	}
	return out
}

func joinMulti(rets []ret) *val {
	n := len(rets[0].v.list)
	out := &val{tuple: rets[0].v.tuple}
	for i := 0; i < n; i++ {
		var vs []*val
		for _, r := range rets {
			if i < len(r.v.list) {
				vs = append(vs, r.v.list[i])
			}
		}
		v := either1(vs)
		if fs := givenWith(rets, i); v != nil && i < n-1 && len(fs) > 0 {
			c := *v
			c.pos = c.pos.and(fs)
			v = &c
		}
		out.list = append(out.list, v)
	}
	if !endsWithError(rets) {
		return out
	}
	// The error is nil exactly on the good returns.
	var good facts
	have := false
	for _, r := range rets {
		last := r.v.list[len(r.v.list)-1]
		at := r.facts
		if last != nil && last.err && len(last.neg) > 0 { // return p, err: what the call that gave err found
			at = at.and(last.neg)
		} else if (last == nil || !last.isnull) && !isTrue(last) {
			continue
		}
		if !have {
			good, have = at, true
		} else {
			good = meet(good, at)
		}
	}
	last := rets[0].v.list[n-1]
	if last != nil && (isTrue(last) || last.lit && last.text == "false") {
		out.list[n-1] = &val{pos: good}
	} else {
		out.list[n-1] = &val{err: true, neg: good}
	}
	return out
}
