// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package access

import "strings"

type opKind uint8

const (
	opRead opKind = iota + 1
	opList
	opCreate
	opUpdate
	opDelete
)

func (k opKind) verb() string {
	switch k {
	case opCreate:
		return "create"
	case opUpdate:
		return "change"
	case opDelete:
		return "delete"
	case opList:
		return "list"
	}
	return "read"
}

// cond is a field compared with a value, or a field that is written.
type cond struct {
	field string
	v     *val
	op    string // "", "<", "in", "not"
}

// dataOp is one use of stored data: which records, chosen by what, changed
// how.
type dataOp struct {
	kind   opKind
	res    string
	conds  []cond
	sets   []cond
	all    *val    // a whole request body that is written
	base   *dataOp // the record that is changed
	file   *file
	line   int32
	facts  facts // known when it ran
	owned  bool  // its owner was compared with the caller
	shown  bool  // given back to the caller
	bared  bool  // and at least once without asking for a role after it was read
	leaks  bool  // with the stored password
	tx     bool  // inside a transaction, or the row is locked
	lock   bool  // the row is locked: nobody else reads it in between
	atomic bool  // the database does the arithmetic
	tests  []test
	seq    int
	sql    bool
	via    string // the call, as written
	fresh  bool   // a new record that is not stored yet
	busy   bool
	opaque bool     // built from parts the analysis could not follow
	entity bool     // a whole object from the request is stored, its id included
	bound  bool     // the framework loaded it from the address
	pre    bool     // it ran in a check, before the handler
	dirty  bool     // fields were set on a loaded record, nothing stored it yet
	cols   []string // the columns a statement asks for, in order
	truth  bool     // it only says whether there is such a record
}

// test is a field of a record compared with something.
type test struct {
	field string
	other *val
	line  int32
	op    string
}

func (o *dataOp) root() *dataOp {
	for i := 0; o.base != nil && i < 8; i++ {
		o = o.base
	}
	return o
}

func (o *dataOp) write() bool { return o.kind >= opCreate }

// column is the name of a column of the result, by its position.
func (o *dataOp) column(i int) string {
	if o == nil || !o.sql || i < 0 || i >= len(o.cols) {
		return ""
	}
	return o.cols[i]
}

// identity says whether finding this record tells who the caller is.
func (o *dataOp) identity() uint8 {
	if o == nil || o.busy {
		return idNone
	}
	o.busy = true
	defer func() { o.busy = false }()
	if r := o.root(); r != o {
		return r.identity()
	}
	who, sess := userResource(o.res), sessionResource(o.res)
	if !who && !sess { // an ApiKey, a shop or a device, found by the key in the header
		for _, c := range o.conds {
			sess = sess || secretField(c.field) && c.op != "not" && c.v.leaf(func(x *val) bool { return x.src&srcHeader != 0 }) != nil
		}
	}
	if !who && !sess {
		return idNone
	}
	claimed := false
	for _, c := range o.conds {
		if c.v == nil || c.op == "not" || otherPerson(c.field) {
			continue
		}
		if who && (c.v.caller() != nil || c.v.leaf(func(x *val) bool { return x.lib == "stored" }) != nil) {
			return idTrusted
		}
		if c.v.claimed() != nil {
			claimed = true
		}
		if secretField(c.field) && c.v.leaf(func(x *val) bool { return x.src != 0 }) != nil {
			return idTrusted
		}
	}
	if claimed && who {
		return idClaimed
	}
	return idNone
}

// byCaller: the record was looked up by who the caller is.
func (o *dataOp) byCaller() bool {
	if o == nil {
		return false
	}
	for _, c := range o.root().conds {
		if c.op != "not" && c.v != nil && c.v.mine() != nil {
			return true
		}
	}
	return false
}

// roleHere: v is the role in the caller's own membership, as in
// "membership.role". It counts in that organization only.
func roleHere(v *val) facts {
	if v == nil || v.mine() != nil {
		return nil
	}
	rec := v.record()
	if rec == nil || !roleField(rec.field) || userResource(rec.op.res) || !rec.op.byCaller() {
		return nil
	}
	return facts{{k: fSignIn}, {k: fHere, op: rec.op, at: place{name: rec.op.res + "." + rec.field}}}
}

// found gives what is known once the record exists.
func (o *dataOp) found() facts {
	if o == nil || o.busy {
		return nil
	}
	o.busy = true
	var fs facts
	byCaller, bySecret, claim := false, false, true
	for _, c := range o.conds {
		if c.v == nil || c.op == "not" {
			continue
		}
		if k := c.v.mine(); k != nil {
			byCaller, claim = true, claim && k.id == idClaimed
		}
		if q := c.v.request(); q != nil && secretField(c.field) && q.src&(srcCookie|srcHeader) == 0 {
			bySecret = true
		}
	}
	if byCaller {
		fs = append(fs, fact{k: fSignIn}, fact{k: fOwn, op: o})
		if claim {
			fs = append(fs, fact{k: fClaim})
		}
		for _, c := range o.conds { // where user_id = $1 and role = 'admin'
			if c.v != nil && c.op != "not" && roleField(c.field) && adminWord(c.v) && !c.v.everyday() && !userResource(o.res) {
				fs = append(fs, fact{k: fHere, op: o})
			}
		}
		for _, c := range o.conds {
			if r := c.v.record(); r != nil && r.op != o {
				fs = append(fs, fact{k: fOwn, op: r.op})
			}
			if r := c.v.request(); r != nil && r.key != "" && c.v.mine() == nil {
				fs = append(fs, fact{k: fSelf, key: r.key})
			}
		}
	}
	if bySecret {
		k := "secret"
		if benefit(o.res) { // the code of a coupon is printed in every newsletter
			k = "coupon"
		}
		fs = append(fs, fact{k: fProof, key: k})
	}
	o.busy = false
	if o.identity() == idTrusted {
		fs = append(fs, fact{k: fSignIn})
	}
	return fs
}

// scoped reports whether the record is chosen by who the caller is.
func (o *dataOp) scoped() bool { return o.scopedAt(0) }

func (o *dataOp) scopedAt(depth int) bool {
	if o == nil || depth > 6 {
		return false
	}
	if o.owned || o.facts.owns(o) {
		return true
	}
	if o.base != nil && (o.facts.owns(o.base) || o.base.scopedAt(depth+1)) {
		return true
	}
	if o.base != nil { // loaded first, then compared with the caller, then changed
		for _, c := range o.base.conds {
			if r := c.v.request(); r != nil && o.facts.self(r.key) {
				return true
			}
		}
	}
	for _, c := range o.conds {
		if c.v == nil {
			continue
		}
		if c.v.mine() != nil {
			return true
		}
		if r := c.v.request(); r != nil && o.facts.self(r.key) {
			return true
		}
		if r := c.v.record(); r != nil && r.op != o && r.op.scopedAt(depth+1) {
			return true
		}
	}
	return false
}

// verb is a method of a data library.
type verb struct {
	kind opKind
	how  uint8
	sure bool // the name says enough, whatever it is called on
}

const (
	hNone     uint8 = iota
	hWhere          // the arguments choose records
	hSet            // the arguments are the values
	hWhereSet       // choose, then values
	hChain          // keeps the query going
)

var verbs = map[string]verb{}

func addVerbs(kind opKind, how uint8, sure bool, names string) {
	for _, n := range strings.Fields(names) {
		verbs[n] = verb{kind, how, sure}
	}
}

func init() {
	addVerbs(opRead, hWhere, true, "findbyid findbypk findone findunique finduniqueorthrow findfirst findfirstorthrow findoneby findoneorfail findorfail getor404 firstor404 getreferencebyid getobjector404 firstordefault singleordefault findonebyorfail findby findbyidorfail getorfail findwithtrashed findsole firstorinitialize findoneorthrow getoneorfail findoneornull findbyidorthrow oneornull oneor404 oneornone scalaroneornone")
	addVerbs(opRead, hWhere, false, "find get first single last one getone getbyid load retrieve exists existsby existsbyid any count sole take fetchone fetchbyid reload maybesingle getitem read findorcreate firstorcreate getorcreate firstornew findorinitializeby pluck value firstorfail findandcount max min sum aggregate doc elementat findref getfirst getlast lookup")
	addVerbs(opList, hWhere, true, "findall findmany findandcountall findallby filterby findallbyid")
	addVerbs(opList, hWhere, false, "all filter where list select query tolist toarray scan getall fetchall orwhere andwhere whereor exclude getlist getmany findwhere fetch scalars execute rows")
	addVerbs(opCreate, hSet, true, "insertone insertmany bulkcreate insertgetid createmany createorfail insertorignore insertandreturn createquietly forcecreate createmanyandreturn")
	addVerbs(opCreate, hSet, false, "create insert add addasync addrange store persist put addone createone adddoc")
	addVerbs(opUpdate, hWhereSet, true, "updateone updatemany findbyidandupdate findoneandupdate findoneandreplace replaceone updateorcreate findandmodify updatebyid updateorinsert updateall")
	addVerbs(opUpdate, hSet, true, "updateattributes updatecolumns assignattributes updateattribute updatecolumn forcefill bulkupdate updatequietly")
	addVerbs(opUpdate, hSet, false, "update set values fill patch merge upsert replace modify updates increment decrement incrby edit")
	addVerbs(opUpdate, hNone, false, "save saveandflush saveorfail flush commit savechanges savechangesasync push")
	addVerbs(opDelete, hWhere, true, "deleteone deletemany deletebyid findbyidanddelete findbyidandremove findoneanddelete removeby deleteby destroyall deleteall deletewhere destroyby")
	addVerbs(opDelete, hWhere, false, "delete destroy remove forcedelete softdelete executedelete unlink discard removeall removerange del")
	// They narrow or shape a query and change nothing else.
	addVerbs(0, hChain, false, "limit offset skip order orderby orderbydescending sort latest oldest include includes with preload joins join leftjoin innerjoin populate lean exec group groupby having distinct asnotracking asqueryable options prefetchrelated selectrelated only defer returning lock withtrashed eagerload tosql unscoped model table debug clauses session withcontext thenby reverse references leftouterjoin range throwonerror csv returns asasyncenumerable stream collect iterator as paginate simplepaginate cursor from omit attributes raw projection hint page per selectforupdate lockforupdate sharedlock withlock withforupdate forupdate populateexisting executionoptions enableeagerloads yieldper using")
}

func verbOf(name string) (verb, bool) {
	n := plain(name)
	v, ok := verbs[n]
	if !ok {
		v, ok = verbs[strings.TrimSuffix(n, "async")]
	}
	return v, ok
}

// derivedName reads method names that carry their condition:
// findByIdAndUserId, find_by_email, deleteByIdAndOwner.
func derivedName(name string) (opKind, []string) {
	ws := words(name)
	by := -1
	for i, w := range ws {
		if w == "by" && i > 0 && i < len(ws)-1 {
			by = i
			break
		}
	}
	if by < 0 {
		return 0, nil
	}
	kind := opRead
	switch ws[0] {
	case "find", "get", "read", "query", "search", "stream", "load", "fetch", "select", "retrieve", "lookup", "first":
		if ws[1] == "all" || by > 1 && strings.HasSuffix(ws[by-1], "s") {
			kind = opList
		}
	case "exists", "count", "is", "has":
	case "delete", "remove", "destroy":
		kind = opDelete
	case "update", "set", "edit", "modify":
		kind = opUpdate
	default:
		return 0, nil
	}
	var fields []string
	cur := ""
	flush := func() {
		if cur != "" {
			fields = append(fields, cur)
		}
		cur = ""
	}
	for _, w := range ws[by+1:] {
		switch w {
		case "and", "or", "with", "by":
			flush()
			continue
		case "order", "sorted", "sort":
			flush()
			return kind, fields
		case "in", "is", "equals", "like", "containing", "ignore", "case", "async", "not", "null":
			continue
		}
		if cur != "" {
			cur += "_"
		}
		cur += w
	}
	flush()
	return kind, fields
}

func (e *ev) newOp(kind opKind, res string, line int32, via string) *dataOp {
	e.seq++
	o := &dataOp{kind: kind, res: res, file: e.file, line: line, facts: e.facts, tx: e.tx > 0, lock: e.lk > 0, seq: e.seq, via: via, pre: !e.hot}
	if e.spot.file != nil {
		o.file, o.line = e.spot.file, e.spot.line
	}
	if !e.quiet && len(e.ops) < 600 {
		// A helper that is called from many places says the same each time.
		n := 0
		for _, x := range e.ops {
			if x.line == o.line && x.file == o.file {
				n++
			}
		}
		if n < 6 {
			e.ops = append(e.ops, o)
		}
	}
	return o
}

var whereKeys = set("where filter filters criteria selector condition conditions query params")
var valueKeys = set("data values set defaults create update attributes")
var optionKeys = set("include select orderby order take skip limit offset attributes relations raw transaction transacting new upsert distinct cursor rejectonempty lock paranoid runvalidators lean returning session projection sort logging group")

var lookups = set("gt gte lt lte in exact iexact contains icontains isnull startswith")

// condsOf reads conditions from the arguments of a call in any of the ways
// libraries write them.
func (e *ev) condsOf(c *callSite) []cond {
	var out []cond
	for _, k := range c.order {
		v := c.named[k]
		switch k {
		case "defaults", "session", "db", "using", "synchronize_session":
			continue
		}
		if strings.Index(k, "__") > 0 { // order__user__id, price__lt
			parts, o := strings.Split(k, "__"), ""
			if l := parts[len(parts)-1]; lookups[l] {
				if l != "exact" && l != "iexact" {
					o = l
				}
				parts = parts[:len(parts)-1]
			}
			out = append(out, cond{strings.Join(parts, "."), v, o})
			continue
		}
		if (k == "where" || k == "conditions" || k == "filter") && v != nil && v.obj != nil {
			out = append(out, objConds(v, 0)...)
			continue
		}
		out = append(out, cond{field: k, v: v})
	}
	if len(c.args) == 0 {
		return out
	}
	a := c.args[0]
	// where("id = ? and user_id = ?", id, uid), where("id", id), where("id", "=", id)
	if a != nil && a.lit && a.truth == 0 && a.text != "" {
		t := strings.TrimSpace(a.text)
		if strings.ContainsAny(t, "=<>?") || strings.Contains(strings.ToLower(t), " in ") {
			return append(out, sqlConds(a, c.args[1:])...)
		}
		if len(c.args) == 2 {
			return append(out, cond{field: strings.Trim(t, "\"'`"), v: c.args[1]})
		}
		if len(c.args) >= 3 {
			o := ""
			if x := c.args[1]; x != nil && x.lit && x.text != "=" && x.text != "==" {
				o = x.text
			}
			return append(out, cond{field: t, v: c.args[2], op: o})
		}
	}
	for i, a := range c.args {
		if a == nil {
			if i == 0 && len(c.args) == 1 {
				out = append(out, cond{field: "id"})
			}
			continue
		}
		switch {
		case len(a.conds) > 0:
			out = append(out, a.conds...)
		case a.fn != nil:
			out = append(out, e.lambdaConds(a.fn, c)...)
		case a.obj != nil && a.obj.cls == nil:
			out = append(out, objConds(a, 0)...)
		case a.whole:
			out = append(out, cond{field: "*", v: a})
		case a.cls != nil, a.model != "", a.isnull, a.col, a.typ != "" && a.src == 0 && a.id == 0 && len(a.parts) == 0 && a.op == nil:
		case len(a.list) > 0 && i == 0:
			for _, x := range a.list {
				switch {
				case x != nil && len(x.list) >= 2 && x.list[0] != nil && x.list[0].lit: // [['id', '=', $id]]
					out = append(out, cond{field: x.list[0].text, v: x.list[len(x.list)-1]})
				case x != nil && len(x.conds) > 0:
					out = append(out, x.conds...)
				default:
					out = append(out, cond{field: "id", v: x})
				}
			}
		case a.lit && a.truth != 0:
		default:
			first := c.args[0]
			if i == 0 || i == 1 && first != nil && (first.cls != nil || first.model != "" || first.typ != "" || first.op != nil) {
				out = append(out, cond{field: "id", v: a})
			} else if len(out) > 0 && a.mine() != nil {
				out = append(out, cond{field: "user", v: a}) // get(id, user)
			}
		}
	}
	return out
}

// objConds reads {where: {id, userId}}, {id: {equals: x}}, {$and: [...]}.
func objConds(v *val, depth int) []cond {
	if v == nil || v.obj == nil || depth > 5 {
		return nil
	}
	var out []cond
	for _, p := range v.parts { // {...filter}
		if p != nil && p.obj != nil {
			out = append(out, objConds(p, depth+1)...)
		} else if p != nil {
			out = append(out, cond{field: "*", v: p})
		}
	}
	hasWhere := false
	for _, k := range v.obj.order {
		if w := v.obj.fields[k]; whereKeys[plain(k)] && w != nil && (w.obj != nil || len(w.list) > 0 || len(w.conds) > 0) {
			hasWhere = true
		}
	}
	nested := func(w *val) {
		if w == nil {
			return
		}
		for _, x := range w.list {
			if x != nil && len(x.conds) > 0 {
				out = append(out, x.conds...)
			} else {
				out = append(out, objConds(x, depth+1)...)
			}
		}
		if w.obj != nil {
			out = append(out, objConds(w, depth+1)...)
		}
	}
	for _, k := range v.obj.order {
		w := v.obj.fields[k]
		n := plain(k)
		if hasWhere && !whereKeys[n] {
			continue
		}
		switch {
		case w != nil && len(w.conds) > 0:
			out = append(out, w.conds...)
		case hasWhere, n == "and" || n == "or" || n == "not" || n == "nor":
			nested(w)
		case valueKeys[n] || optionKeys[n] && (w == nil || w.request() == nil):
		case w != nil && w.obj != nil && w.obj.cls == nil:
			inner := false
			for _, o := range w.obj.order {
				switch p := plain(lastPart(o)); p { // gte, $gte, [Op.gte]
				case "equals", "eq", "in":
					inner = true
					out = append(out, cond{field: k, v: w.obj.fields[o]})
				case "ne", "gt", "gte", "lt", "lte", "not", "contains", "like", "regex", "exists", "startswith", "nin", "notin":
					inner = true
					if p == "ne" || p == "nin" || p == "notin" {
						p = "not"
					}
					out = append(out, cond{field: k, v: w.obj.fields[o], op: p})
				}
			}
			if !inner { // a relation: {project: {ownerId: me}}
				for _, x := range objConds(w, depth+1) {
					x.field = k + "." + x.field
					out = append(out, x)
				}
			}
		default:
			out = append(out, cond{field: k, v: w})
		}
	}
	return out
}

func (v *val) listOrNil() []*val {
	if v == nil {
		return nil
	}
	return v.list
}

// lambdaConds runs o => o.Id == id with o standing for the table.
func (e *ev) lambdaConds(c *closure, cs *callSite) []cond {
	row := &val{col: true, model: cs.model}
	v := e.run(c, nil, []*val{row, row}, nil)
	e.dead = false
	return v.condsOrNil()
}

func wholeIn(v *val) *val {
	return v.leaf(func(x *val) bool { return x.whole })
}

// setsOf reads the values a call writes.
func setsOf(args []*val, named map[string]*val, order []string) ([]cond, *val) {
	var out []cond
	var all *val
	for _, v := range args {
		switch {
		case v == nil:
		case v.whole:
			all = v
		case v.obj != nil:
			s, a := objSets(v)
			out = append(out, s...)
			if a != nil {
				all = a
			}
		case len(v.list) > 0:
			for _, x := range v.list {
				if x != nil && (x.obj != nil || x.whole) {
					s, a := setsOf([]*val{x}, nil, nil)
					out = append(out, s...)
					if a != nil {
						all = a
					}
				}
			}
		case v.op == nil:
			if w := wholeIn(v); w != nil {
				all = w
			}
		}
	}
	for _, k := range order {
		if k != "commit" && k != "using" && k != "session" {
			out = append(out, cond{field: k, v: named[k]})
		}
	}
	return out, all
}

func objSets(v *val) (out []cond, all *val) {
	o := v
	for _, k := range []string{"data", "values", "$set", "fields", "attributes"} {
		if w := v.obj.get(k); w != nil && (w.obj != nil || w.whole || len(w.parts) > 0) {
			if w.whole {
				return nil, w
			}
			o = w
			break
		}
	}
	if o.obj == nil {
		return nil, wholeIn(o)
	}
	for _, p := range o.parts {
		if w := wholeIn(p); w != nil {
			all = w
		}
	}
	for _, k := range o.obj.order {
		w := o.obj.fields[k]
		if w != nil && w.obj != nil && w.obj.cls == nil {
			if strings.HasPrefix(k, "$") { // {$inc: {balance: -x}}
				for _, k2 := range w.obj.order {
					out = append(out, cond{field: k2, v: w.obj.fields[k2], op: k})
				}
				continue
			}
			for _, k2 := range w.obj.order { // {balance: {decrement: x}}
				switch k2 {
				case "increment", "decrement":
					out = append(out, cond{field: k, v: w.obj.fields[k2], op: k2})
				case "connect":
					if x := w.obj.fields[k2]; x != nil && x.obj != nil && len(x.obj.order) > 0 {
						out = append(out, cond{field: k + "." + x.obj.order[0], v: x.obj.fields[x.obj.order[0]]})
					}
				}
			}
		}
		out = append(out, cond{field: k, v: w})
	}
	return out, all
}

// recordOf wraps an operation in the value it returns.
func recordOf(o *dataOp, line int32) *val { return &val{op: o, line: line} }

// dataCall handles a method on a table, a query or a record. It returns
// false when the call has nothing to do with stored data.
func (e *ev) dataCall(c *callSite) (*val, bool) {
	recv, name := c.recv, c.name
	pn := plain(name)
	if recv != nil && recv.op != nil && !recv.col {
		return e.recordCall(c)
	}
	if recv != nil && recv.id != idNone && recv.op == nil {
		return e.ownCall(c, pn)
	}
	model := ""
	if recv != nil {
		model = recv.model
		if model == "" && recv.cls != nil && recv.obj == nil { // Story.where(...), Invoice::find($id)
			model = e.p.modelName(recv.cls)
		}
	}
	vb, known := verbOf(name)
	if model == "" {
		if recv != nil && (recv.obj != nil && recv.obj.cls != nil || recv.src != 0 || recv.whole || recv.lib == "request" || recv.lib == "session" || recv.lit || len(recv.list) > 0 || recv.id != 0 || recv.ai) {
			return nil, false
		}
		if pn == "getobjector404" || pn == "getlistor404" {
			return e.objectOr404(c)
		}
		if c.hint == "" {
			return nil, false
		}
		if a := argAt(c.args, 0); a != nil && a.fn != nil && e.file.lang != cs {
			return nil, false // a list in memory: orders.find(o => ...)
		}
		if !known || !vb.sure {
			if k, fs := derivedName(name); k != 0 && len(fs) > 0 {
				c.model = c.hint
				return e.derivedCall(c, k, fs), true
			}
			return nil, false
		}
		model = c.hint
	}
	c.model = model
	if !known {
		if k, fs := derivedName(name); k != 0 && len(fs) > 0 {
			return e.derivedCall(c, k, fs), true
		}
		if recv != nil && recv.lib == "model" && recv.typ != "" {
			// A repository method whose name the analysis does not know.
			o := e.newOp(kindByName(name), model, c.line(), c.text())
			o.lock = o.lock || c.locked()
			for i, a := range c.args {
				o.conds = append(o.conds, cond{field: c.argName(i), v: a})
			}
			o.opaque = true
			return recordOf(o, c.line()), true
		}
		return nil, false
	}
	switch vb.how {
	case hChain:
		o := e.newOp(opList, model, c.line(), c.text())
		o.lock = o.lock || hasAny(pn, "lock", "forupdate")
		o.tx = o.tx || o.lock
		return recordOf(o, c.line()), true
	case hNone:
		if len(c.args) > 0 {
			return e.store(c, model), true
		}
		return nil, true
	}
	return e.runVerb(c, vb, nil, model), true
}

// ownCall is a method on the caller: user.orders.find(id), or in PHP
// $user->orders()->find($id).
func (e *ev) ownCall(c *callSite, pn string) (*val, bool) {
	r := c.recv
	if e.file.lang == rb && c.name == "with_lock" && len(c.callbacks()) > 0 { // current_user.wallet.with_lock do ... end
		return e.unknown(c), true
	}
	list := func(f string) *dataOp {
		me := *r
		me.field = strings.TrimSuffix(strings.TrimSuffix(r.field, lastPart(r.field)), ".")
		if f != "" {
			me.field = r.field
		} else {
			f = lastPart(r.field)
		}
		o := e.newOp(opList, resource(f), c.line(), c.text())
		o.conds = []cond{{field: "user_id", v: &me}}
		return o
	}
	if len(c.args)+len(c.order) == 0 && e.file.lang == php && e.isRelation(&val{field: c.name}) {
		return recordOf(list(c.name), c.line()), true
	}
	if f := plain(lastPart(r.field)); f == "" || f == "user" || f == "account" {
		vb, ok := verbOf(c.name)
		if r.id != idTrusted || !ok || vb.kind != opUpdate || vb.how != hSet || len(c.args)+len(c.order) == 0 {
			return nil, false
		}
		// current_user.update(params), $request->user()->update($request->all())
		me := *c
		me.recv = e.self(r, c.line())
		return e.recordCall(&me)
	}
	if !e.isRelation(r) {
		return nil, false
	}
	if e.file.lang == rb && (c.name == "new" || c.name == "build") { // current_user.orders.new(...): stored by save
		o := list("")
		e.drop(o)
		return e.recordCall(&callSite{x: c.x, s: c.s, recv: recordOf(o, c.line()), recvx: c.recvx, args: c.args, argx: c.argx, named: c.named, order: c.order, name: "new"})
	}
	vb, ok := verbOf(c.name)
	if !ok {
		if k, fs := derivedName(c.name); k != 0 && len(fs) > 0 {
			o := list("")
			o.kind = k
			for i, f := range fs {
				o.conds = append(o.conds, cond{field: f, v: argAt(c.args, i)})
			}
			return recordOf(o, c.line()), true
		}
		return nil, false
	}
	o := list("")
	c.model = o.res
	if vb.how == hChain || vb.how == hNone || len(c.args)+len(c.order) == 0 && vb.kind <= opList {
		return recordOf(o, c.line()), true
	}
	return e.runVerb(c, vb, o, o.res), true
}

// objectOr404 is Django's get_object_or_404(Order, pk=pk).
func (e *ev) objectOr404(c *callSite) (*val, bool) {
	a := argAt(c.args, 0)
	if a == nil {
		return nil, false
	}
	rest := &callSite{x: c.x, s: c.s, args: c.args[1:], named: c.named, order: c.order, name: c.name}
	model := a.model
	var o *dataOp
	switch {
	case a.op != nil: // get_object_or_404(request.user.orders, pk=pk)
		o = e.newOp(opRead, a.op.res, c.line(), c.text())
		o.conds = append(o.conds, a.op.conds...)
		if a.field != "" {
			o.res = resource(lastPart(a.field))
			o.conds = append(o.conds, cond{field: "owner", v: a})
		}
	default:
		if model == "" && a.cls != nil {
			model = resource(a.cls.name)
		}
		if model == "" {
			return nil, false
		}
		o = e.newOp(opRead, model, c.line(), c.text())
	}
	rest.model = o.res
	o.conds = append(o.conds, e.condsOf(rest)...)
	v := recordOf(o, c.line())
	e.mustExist(c, v)
	return v, true
}

func kindByName(name string) opKind {
	ws := words(name)
	if len(ws) == 0 {
		return opRead
	}
	switch ws[0] {
	case "delete", "remove", "destroy":
		return opDelete
	case "update", "set", "edit", "save", "change", "mark", "approve", "cancel":
		return opUpdate
	case "create", "add", "insert", "new":
		return opCreate
	case "list", "all", "search":
		return opList
	}
	if strings.HasSuffix(ws[len(ws)-1], "s") {
		return opList
	}
	return opRead
}

func (e *ev) derivedCall(c *callSite, k opKind, fs []string) *val {
	o := e.newOp(k, c.model, c.line(), c.text())
	o.lock = o.lock || c.locked()
	for i, f := range fs {
		if i < len(c.args) {
			o.conds = append(o.conds, cond{field: f, v: c.args[i]})
		}
	}
	if len(fs) < len(c.args) {
		if k == opUpdate {
			o.sets, o.all = setsOf(c.args[len(fs):], nil, nil)
		}
		for _, a := range c.args[len(fs):] {
			if a.mine() != nil {
				o.conds = append(o.conds, cond{field: "user", v: a})
			}
		}
	}
	return recordOf(o, c.line())
}

// runVerb applies a data method. o is the query so far, or nil.
func (e *ev) runVerb(c *callSite, vb verb, o *dataOp, model string) *val {
	line := c.line()
	pn := strings.TrimSuffix(plain(c.name), "async")
	if o == nil {
		o = e.newOp(vb.kind, model, line, c.text())
	} else if vb.kind != opList && !(vb.kind == opRead && o.write()) {
		o.kind = vb.kind
		if vb.kind >= opCreate {
			o.facts, o.line, o.via = e.facts, line, c.text()
		}
	}
	o.tx, o.lock = o.tx || e.tx > 0, o.lock || e.lk > 0 || c.locked()
	switch vb.how {
	case hWhere:
		if vb.kind == opDelete {
			if a := argAt(c.args, 0); a != nil && a.op != nil && a.field == "" {
				o.base = a.op // remove(order): the record was loaded before
				return nil
			}
			if len(c.args)+len(c.order)+len(o.conds) == 0 && o.base == nil {
				return nil
			}
		}
		if len(c.args)+len(c.order) > 0 {
			o.conds = append(o.conds, e.condsOf(c)...)
		}
		if len(c.args) > 1 && (pn == "getorcreate" || pn == "firstorcreate" || pn == "findorcreate") {
			o.sets, o.all = setsOf(c.args[1:], nil, nil)
		}
	case hSet:
		a := argAt(c.args, 0)
		if a != nil && a.op != nil && a.field == "" && (vb.kind == opCreate || len(c.args) == 1) {
			e.drop(o) // add(record) stores what was made before
			return e.keepRecord(a, c)
		}
		args := c.args
		if len(args) == 2 && a != nil && a.lit && (pn == "set" || pn == "increment" || pn == "decrement" || pn == "updatecolumn" || pn == "updateattribute") {
			v := args[1]
			o.atomic = pn == "increment" || pn == "decrement"
			if o.atomic && v != nil && v.obj != nil && v.obj.get("by") != nil { // increment("points", {by: 5})
				v = v.obj.get("by")
			}
			o.sets = append(o.sets, cond{field: a.text, v: v, op: pn})
			break
		}
		if len(args) == 1 && a != nil && a.lit && (pn == "increment" || pn == "decrement") {
			o.sets = append(o.sets, cond{field: a.text, op: pn})
			o.atomic = true
			break
		}
		// update(id, values), update({where}, values), update(values, {where})
		if vb.kind == opUpdate && len(args) >= 2 {
			if sec := args[1]; sec != nil && sec.obj != nil && sec.obj.get("where") != nil {
				o.conds = append(o.conds, objConds(sec, 0)...)
				args = args[:1]
			} else if a == nil || !a.whole {
				cc := *c
				cc.args, cc.named, cc.order = args[:1], nil, nil
				o.conds = append(o.conds, e.condsOf(&cc)...)
				args = args[1:]
			}
		} else if vb.kind == opUpdate && a != nil && a.obj != nil && a.obj.get("where") != nil {
			o.conds = append(o.conds, objConds(a, 0)...)
		}
		s, all := setsOf(args, c.named, c.order)
		if pn == "increment" || pn == "decrement" { // decrement({balance: 5}, {where: ...})
			for i := range s {
				s[i].op = pn
			}
		}
		o.sets = append(o.sets, s...)
		if all != nil {
			o.all = all
		}
	case hWhereSet:
		if len(c.args) > 0 {
			cc := *c
			cc.args, cc.named, cc.order = c.args[:1], nil, nil
			o.conds = append(o.conds, e.condsOf(&cc)...)
			rest := c.args[1:]
			if a := c.args[0]; len(rest) == 0 && a != nil && a.obj != nil && a.obj.get("data") != nil { // updateMany({where, data})
				rest = []*val{{obj: &object{fields: map[string]*val{"data": a.obj.get("data")}, order: []string{"data"}}, line: a.line}}
			}
			s, all := setsOf(rest, c.named, c.order)
			o.sets = append(o.sets, s...)
			o.all = all
		}
	}
	for _, s := range o.sets {
		if s.op == "$inc" || s.op == "increment" || s.op == "decrement" {
			o.atomic = true
		}
	}
	return recordOf(o, line)
}

func argAt(a []*val, i int) *val {
	if i < len(a) {
		return a[i]
	}
	return nil
}

func (e *ev) drop(o *dataOp) {
	if n := len(e.ops); n > 0 && e.ops[n-1] == o {
		e.ops = e.ops[:n-1]
	}
}

// store handles save(record) and save(values).
func (e *ev) store(c *callSite, model string) *val {
	a := c.args[0]
	if a != nil && a.op != nil && a.field == "" {
		return e.keepRecord(a, c)
	}
	o := e.newOp(opCreate, model, c.line(), c.text())
	o.sets, o.all = setsOf(c.args, c.named, c.order)
	if a != nil && a.whole && a.typ != "" && e.p.modelName(e.p.class(a.typ, e.file)) != "" {
		// save(entity) with an id in the body changes that record.
		o.all, o.entity = a, true
	}
	return recordOf(o, c.line())
}

// keepRecord stores a record that was made or loaded before.
func (e *ev) keepRecord(rec *val, c *callSite) *val {
	o := rec.op
	switch {
	case o.fresh:
		o.fresh = false
		o.facts, o.line = e.facts, c.line()
		o.tx, o.lock = o.tx || e.tx > 0, o.lock || e.lk > 0
		if !e.quiet {
			e.ops = append(e.ops, o)
		}
	case !o.write():
		e.changeOf(o, c.line(), c.text()).dirty = false
	default:
		o.dirty = false
	}
	return rec
}

// settleRecords: a commit, or a function that takes the record and stores it.
func (e *ev) settleRecords(c *callSite) {
	n := plain(strings.TrimSuffix(c.name, "Async"))
	switch n {
	case "commit", "flush", "savechanges", "saveall", "complete", "saveandflush":
		for _, o := range e.ops {
			o.dirty = false
		}
		return
	}
	if !hasAny(n, "save", "update", "store", "persist", "put", "write", "commit", "sync", "patch", "edit") {
		return
	}
	if r := c.recv; r != nil && r.id == idTrusted && r.op == nil { // request.user.save()
		for _, o := range e.ops {
			if o.base != nil && o.base.owned && userResource(o.res) {
				o.dirty = false
			}
		}
	}
	for _, a := range c.args {
		if a == nil || a.op == nil || a.field != "" {
			continue
		}
		for _, o := range e.ops {
			if o == a.op || o.base == a.op {
				o.dirty = false
			}
		}
	}
}

// storesItself: records are written back without being asked, as in JPA.
func storesItself(l lang) bool { return l == java || l == kt || l == cs }

// changeOf is the update that belongs to a loaded record.
func (e *ev) changeOf(o *dataOp, line int32, via string) *dataOp {
	for i := len(e.ops) - 1; i >= 0; i-- {
		if u := e.ops[i]; u.base == o && u.kind == opUpdate {
			return u
		}
	}
	u := e.newOp(opUpdate, o.res, line, via)
	u.base = o
	u.dirty = via == "" && !storesItself(e.file.lang)
	return u
}

// write notes that a field of a record gets a new value.
func (e *ev) write(rec *val, field string, v *val, line int32) {
	o := rec.op
	if o == nil || rec.col {
		return
	}
	target := o
	if !o.fresh && o.kind != opCreate {
		target = e.changeOf(o, line, "")
	}
	if v != nil && v.whole && field == "" {
		target.all = v
		return
	}
	if len(target.sets) < 60 {
		target.sets = append(target.sets, cond{field: field, v: v})
	}
}

// Methods that keep a record what it is.
var sameRecord = set("tojson toobject todict dict modeldump tostring tomap fresh refresh data val unwrap orelsethrow orelse orelseget getorthrow unwraporelse then catch finally map ifpresent flatmap ispresent isempty present blank let also apply takeif takeunless orthrow ifpresentorelse tap presence foreach each reduce some every includes keys entries mappings serialize json authorize authorizeforuser")
var narrows = set("where andwhere filter filterby eq match wherein and orwhere whereor or equalto startat having whereeq exclude neq gt lt gte lte in is like ilike contains wherehas find firstwhere whereid not rewhere")
var binds = set("setparameter bindparam bindvalue setstring setint setlong setobject addwithvalue bind input")
var runs = set("execute executequery executeupdate run all get getresult getresultlist getsingleresult fetchall")

// recordCall is a method on a query or a loaded record.
func (e *ev) recordCall(c *callSite) (*val, bool) {
	recv, name := c.recv, c.name
	o := recv.op
	pn := strings.TrimSuffix(plain(name), "async")
	line := c.line()
	if e.file.lang == rb {
		switch name {
		case "build", "new", "first_or_initialize", "find_or_initialize_by": // story.comments.build
			if recv.field != "" && !e.isRelation(recv) {
				break
			}
			res, conds := o.res, o.conds
			if recv.field != "" {
				res = resource(lastPart(recv.field))
				conds = []cond{{field: singular(plain(o.res)) + "_id", v: &val{op: o, field: "id"}}}
			}
			n := e.newOp(opCreate, res, line, c.text())
			e.drop(n)
			n.fresh = true
			n.conds = append(n.conds, conds...)
			n.sets, n.all = setsOf(c.args, c.named, c.order)
			return recordOf(n, line), true
		case "merge":
			return recv, true
		case "with_lock":
			if recv.field == "" && len(c.callbacks()) > 0 { // order.with_lock do ... end
				o.lock = true
				return e.unknown(c), true
			}
		}
	}
	if recv.field != "" {
		// A list that belongs to a record: user.orders.find(...).
		vb, ok := verbOf(name)
		if !ok || !e.isRelation(recv) {
			return nil, false
		}
		child := e.newOp(opList, resource(lastPart(recv.field)), line, c.text())
		child.conds = append(child.conds, cond{field: singular(plain(o.res)) + "_id", v: &val{op: o, field: "id"}})
		c.model = child.res
		if vb.how == hChain || vb.how == hNone {
			return recordOf(child, line), true
		}
		return e.runVerb(c, vb, child, child.res), true
	}
	c.model = o.res
	switch {
	case sameRecord[pn]:
		return nil, false
	case pn == "assign" && len(c.args) > 0 && e.file.lang == js: // wrap(user).assign(data)
		return e.mergeInto(recv, c.args, line), true
	case pn == "wherebelongsto":
		o.conds = append(o.conds, cond{field: "user", v: argAt(c.args, 0)})
		return recv, true
	case narrows[pn]:
		cs := e.condsOf(c)
		for i := range cs {
			switch pn {
			case "neq", "exclude", "not":
				cs[i].op = "not"
			case "gt", "gte", "lt", "lte", "like", "ilike":
				cs[i].op = pn
			}
		}
		o.conds = append(o.conds, cs...)
		if pn == "find" || pn == "firstwhere" {
			o.kind = opRead
		}
		return recv, true
	case binds[pn] && len(c.args) >= 2:
		if a := c.args[0]; pn == "bindparam" && a != nil && a.lit && !strings.HasPrefix(a.text, ":") {
			e.bindAll(o, c.args[1:]) // mysqli: bind_param("ii", $a, $b)
		} else {
			e.bindNamed(o, a, c.args[len(c.args)-1])
		}
		return recv, true
	case runs[pn] && o.sql:
		o.facts = e.facts
		o.tx, o.lock = o.tx || e.tx > 0, o.lock || e.lk > 0
		if len(c.args) > 0 {
			e.bindAll(o, c.args)
		}
		return recv, true
	case pn == "scan" || pn == "structscan" || pn == "decode":
		// rows.Scan(&a, &b): the variables now hold fields of the record.
		for i, a := range c.argx {
			if a == nil || a.op != xUn || a.name != "&" || a.x == nil {
				continue
			}
			if a.x.op == xMember && a.x.x != nil && a.x.x.op == xIdent { // Scan(&o.ID, &o.Total): the variable is the record
				if old := e.ident(a.x.x, c.s); old == nil || old.op != o {
					e.assign(a.x.x, &val{op: o, line: line}, c.s, false)
				}
				continue
			}
			if a.x.op == xIdent {
				f := ""
				if len(c.argx) > 1 || pn == "scan" && o.sql {
					f = a.x.name
					if len(o.cols) == len(c.argx) && o.cols[i] != "" {
						f = o.cols[i]
					}
				}
				e.assign(a.x, &val{op: o, field: f, line: line}, c.s, false)
			}
		}
		return &val{err: true, neg: o.found()}, true
	}
	vb, ok := verbOf(name)
	if !ok {
		if k, fs := derivedName(name); k != 0 && len(fs) > 0 {
			for i, f := range fs {
				if i < len(c.args) {
					o.conds = append(o.conds, cond{field: f, v: c.args[i]})
				}
			}
			return recv, true
		}
		return nil, false
	}
	if vb.how == hChain {
		o.lock = o.lock || hasAny(pn, "lock", "forupdate")
		o.tx = o.tx || o.lock
		return recv, true
	}
	if o.fresh && (vb.how == hNone || vb.kind == opCreate && len(c.args) == 0) {
		return e.keepRecord(recv, c), true
	}
	has := len(c.args)+len(c.order) > 0
	switch vb.kind {
	case opRead, opList:
		if vb.kind == opRead && !o.write() {
			o.kind = opRead
		}
		if a := argAt(c.args, 0); pn == "get" && o.kind == opRead && len(o.conds) > 0 && a != nil && a.lit && len(c.args) <= 2 {
			return &val{op: o, field: a.text, line: line}, true // row.get("name")
		}
		switch pn {
		case "all", "select", "value", "pluck", "count", "sum", "max", "min", "aggregate", "take", "query":
		default:
			if has {
				o.conds = append(o.conds, e.condsOf(c)...)
			}
		}
		return recv, true
	case opUpdate, opDelete:
		if o.fresh && vb.how == hSet { // fill()
			s, all := setsOf(c.args, c.named, c.order)
			o.sets = append(o.sets, s...)
			if all != nil {
				o.all = all
			}
			return recv, true
		}
		if vb.how == hNone {
			o.dirty = false
			if !o.write() {
				u := e.changeOf(o, line, c.text())
				u.dirty = false
				if len(c.args) > 0 {
					s, all := setsOf(c.args, c.named, c.order)
					u.sets = append(u.sets, s...)
					if all != nil {
						u.all = all
					}
				}
			}
			return recv, true
		}
		u := o
		if o.kind == opRead || o.kind == opList && len(o.conds) > 0 {
			u = e.newOp(vb.kind, o.res, line, c.text())
			u.base = o
		}
		if vb.kind == opDelete {
			u.kind, u.facts, u.line = opDelete, e.facts, line
			if has {
				u.conds = append(u.conds, e.condsOf(c)...)
			}
			return recv, true
		}
		return e.runVerb(c, vb, u, o.res), true
	case opCreate:
		if o.kind == opList && len(o.conds) == 0 {
			return e.runVerb(c, vb, o, o.res), true
		}
		n := e.newOp(opCreate, o.res, line, c.text())
		n.conds = append(n.conds, o.conds...) // user.orders.create(...)
		return e.runVerb(c, vb, n, o.res), true
	}
	return recv, true
}

// isRelation: user.orders is a list of other records, user.name is not.
func (e *ev) isRelation(v *val) bool {
	f := lastPart(v.field)
	r := resource(f)
	if r == "" || v.col {
		return false
	}
	if len(e.p.classes[camel(r)]) > 0 || e.p.models[r] != nil {
		return true
	}
	return len(f) > 3 && r != strings.Join(words(f), " ")
}

func camel(r string) string {
	var b strings.Builder
	for _, w := range strings.Fields(r) {
		b.WriteString(strings.ToUpper(w[:1]) + w[1:])
	}
	return b.String()
}
