// Copyright 2026 Codefreex. Licensed under the Apache License, Version 2.0.

package flow

import (
	"sort"
	"strconv"
	"strings"
)

// Hidden helper calls the Rust parser writes into the tree; lib_rs.go
// gives them their meaning.
const (
	rsFnNew   = "\x00rsnew"  // rsFnNew("T", "field", value, ...): a struct value
	rsFnDrop  = "\x00drop"   // arguments are evaluated, nothing comes out
	rsFnBool  = "\x00bool"   // a yes or no answer
	rsFnSafe  = "\x00safe"   // a query whose text is checked when the code is built
	rsFnMacro = "\x00macro"  // a macro the model does not know: what goes in comes out
	rsBlkT    = "\x00blk"    // marks an eSwitch that holds a block used as a value
	rsUnknown = "\x00either" // a condition that can go both ways
)

type rsParser struct {
	t       []tok
	bol     []bool
	p       int
	depth   int
	f       *file
	imp     map[string]string
	noLit   int
	crate   string
	mod     []string
	self    string
	tmp     *int
	classes map[string]*class
	impls   *[]*rsImpl
	mods    map[string][]string
	turbo   string
	gen     map[string]string
}

type rsImpl struct {
	typ, trait string
	fns        []*fn
}

// rsTy is a parsed type: a path with its generic arguments, a tuple or a
// slice. References, lifetimes and bounds are dropped.
type rsTy struct {
	name  string
	args  []*rsTy
	tuple bool
	slice bool
}

func (t *rsTy) last() string {
	if t == nil {
		return ""
	}
	if i := strings.LastIndex(t.name, "::"); i >= 0 {
		return t.name[i+2:]
	}
	return t.name
}

func (t *rsTy) String() string {
	var sb strings.Builder
	t.write(&sb, 0)
	return sb.String()
}

func (t *rsTy) write(sb *strings.Builder, d int) {
	if t == nil || d > 12 {
		return
	}
	list := func(open, shut string) {
		sb.WriteString(open)
		for i, a := range t.args {
			if i > 0 {
				sb.WriteByte(',')
			}
			a.write(sb, d+1)
		}
		sb.WriteString(shut)
	}
	switch {
	case t.tuple:
		list("(", ")")
	case t.slice:
		list("[", "]")
	default:
		sb.WriteString(t.name)
		if len(t.args) > 0 {
			list("<", ">")
		}
	}
}

// rsParseTy reads back a type written by rsTy.String.
func rsParseTy(s string) *rsTy {
	i := 0
	var one func(d int) *rsTy
	one = func(d int) *rsTy {
		t := &rsTy{}
		if i >= len(s) || d > 12 {
			return t
		}
		args := func(shut byte) {
			for i < len(s) && s[i] != shut {
				t.args = append(t.args, one(d+1))
				if i < len(s) && s[i] == ',' {
					i++
				}
			}
			i++
		}
		switch s[i] {
		case '(':
			i++
			t.tuple = true
			args(')')
			return t
		case '[':
			i++
			t.slice = true
			args(']')
			return t
		}
		start := i
		for i < len(s) && strings.IndexByte("<>,()[]", s[i]) < 0 {
			i++
		}
		t.name = s[start:i]
		if i < len(s) && s[i] == '<' {
			i++
			args('>')
		}
		return t
	}
	return one(0)
}

func (r *rsParser) enter() {
	r.depth++
	if r.depth > maxParseDepth {
		panic(parseFail{})
	}
}
func (r *rsParser) leave()    { r.depth-- }
func (r *rsParser) cur() *tok { return &r.t[r.p] }
func (r *rsParser) at(k int) *tok {
	if r.p+k >= len(r.t) {
		return &r.t[len(r.t)-1]
	}
	return &r.t[r.p+k]
}
func (r *rsParser) next() *tok {
	t := &r.t[r.p]
	if r.p < len(r.t)-1 {
		r.p++
	}
	return t
}
func (r *rsParser) is(s string) bool {
	c := r.cur()
	return (c.K == tOp || c.K == tIdent) && c.S == s
}
func (r *rsParser) accept(s string) bool {
	if r.is(s) {
		r.next()
		return true
	}
	return false
}
func (r *rsParser) want(s string) {
	if !r.accept(s) {
		panic(parseFail{})
	}
}
func (r *rsParser) eof() bool { return r.cur().K == tEOF }

// identAny reads any name, keywords such as self and crate included.
func (r *rsParser) identAny() string {
	c := r.next()
	if c.K != tIdent || strings.HasPrefix(c.S, "'") {
		panic(parseFail{})
	}
	return c.S
}

func (r *rsParser) lifetime() bool {
	c := r.cur()
	return c.K == tIdent && strings.HasPrefix(c.S, "'")
}

func (r *rsParser) try(f func()) bool {
	p, d, lit, tb := r.p, r.depth, r.noLit, r.turbo
	if guard(f) {
		return true
	}
	r.p, r.depth, r.noLit, r.turbo = p, d, lit, tb
	return false
}

func (r *rsParser) lastLine() int {
	if r.p > 0 {
		return r.t[r.p-1].Line
	}
	return r.cur().Line
}

func (r *rsParser) temp() string {
	*r.tmp++
	return "\x00t" + strconv.Itoa(*r.tmp)
}

func (r *rsParser) withLit(f func()) {
	n := r.noLit
	r.noLit = 0
	defer func() { r.noLit = n }()
	f()
}

func (r *rsParser) header(f func()) {
	r.noLit++
	defer func() { r.noLit-- }()
	f()
}

var rsItemStarts = map[string]bool{"fn": true, "pub": true, "struct": true, "enum": true, "impl": true, "trait": true, "mod": true, "use": true,
	"const": true, "static": true, "type": true, "async": true, "unsafe": true, "extern": true, "macro_rules": true, "union": true}

// topStart reports an item keyword in the first column: where a function
// whose braces do not close is cut off.
func (r *rsParser) topStart() bool {
	if !r.bol[r.p] {
		return false
	}
	c := r.cur()
	return c.K == tIdent && rsItemStarts[c.S] || c.K == tOp && c.S == "#"
}

// matching returns the index of the bracket that closes the one at i.
func (r *rsParser) matching(i int) int {
	depth := 0
	for k := i; k < len(r.t); k++ {
		c := r.t[k]
		if c.K == tEOF {
			break
		}
		if c.K != tOp {
			continue
		}
		switch c.S {
		case "(", "[", "{":
			depth++
		case ")", "]", "}":
			depth--
			if depth == 0 {
				return k
			}
		}
	}
	panic(parseFail{})
}

func (r *rsParser) skipGroup() {
	c := r.cur()
	if c.K != tOp || (c.S != "(" && c.S != "[" && c.S != "{") {
		panic(parseFail{})
	}
	r.p = r.matching(r.p) + 1
}

// sub makes a parser for the tokens of a macro's argument group.
func (r *rsParser) sub(ts []tok, line int) *rsParser {
	t := make([]tok, len(ts), len(ts)+1)
	copy(t, ts)
	t = append(t, tok{K: tEOF, Line: line})
	n := *r
	n.t, n.bol, n.p, n.noLit, n.turbo = t, make([]bool, len(t)), 0, 0, ""
	return &n
}

// ---------------------------------------------------------------- modules

// rsSkipPath: integration tests, benches and examples are not the program.
func rsSkipPath(p string) bool {
	for _, d := range []string{"tests/", "benches/", "examples/"} {
		if strings.HasPrefix(p, d) || strings.Contains(p, "/"+d) {
			return true
		}
	}
	return false
}

func rsIdentOf(s string) string {
	return strings.NewReplacer("-", "_", ".", "_").Replace(s)
}

// rsModOf names a file by its crate and its module path: in a crate whose
// code is under "src", "src/db/users.rs" and "src/db/users/mod.rs" are the
// module db::users, and "src/lib.rs" or "src/main.rs" the crate's root. The
// crate is named by the folder that holds "src".
func rsModOf(p string) (string, []string) {
	p = strings.TrimSuffix(p, ".rs")
	parts := strings.Split(p, "/")
	crate := "crate"
	idx := -1
	for i := len(parts) - 2; i >= 0; i-- {
		if parts[i] == "src" {
			idx = i
			break
		}
	}
	segs := parts
	if idx >= 0 {
		if idx > 0 {
			crate = rsIdentOf(parts[idx-1])
		}
		segs = parts[idx+1:]
	}
	segs = append([]string(nil), segs...)
	for i := range segs {
		segs[i] = rsIdentOf(segs[i])
	}
	switch last := segs[len(segs)-1]; {
	case last == "mod":
		segs = segs[:len(segs)-1]
	case len(segs) == 1 && (last == "lib" || last == "main"):
		segs = nil
	}
	return crate, segs
}

// rsModKey is the name the engine knows a module by.
func rsModKey(crate string, segs []string) string {
	if len(segs) == 0 {
		return "rs:" + crate
	}
	return "rs:" + crate + "/" + strings.Join(segs, "/")
}

// rsModules: a file's module, the modules written inline in it, and the
// names of functions it hands to a router (so other files can tell).
func rsModules(f *file) []string {
	crate, segs := rsModOf(f.Path)
	out := []string{rsModKey(crate, segs)}
	var extra []string
	for k, v := range f.Imports {
		if strings.HasPrefix(k, "\x00k:") || strings.HasPrefix(k, "\x00h:") {
			extra = append(extra, v)
		}
	}
	sort.Strings(extra)
	return append(out, extra...)
}

// projRoot splits a path that names this project's code into the module
// it starts from and the rest.
func (r *rsParser) projRoot(segs []string) ([]string, []string, bool) {
	if len(segs) == 0 {
		return nil, nil, false
	}
	switch segs[0] {
	case "crate":
		return nil, segs[1:], true
	case "self":
		if len(segs) == 1 {
			return nil, nil, false
		}
		return r.mod, segs[1:], true
	case "super":
		n := 0
		for n < len(segs) && segs[n] == "super" {
			n++
		}
		base := r.mod[:max(0, len(r.mod)-n)]
		return append([]string(nil), base...), segs[n:], true
	}
	if m, ok := r.mods[segs[0]]; ok {
		return m, segs[1:], true
	}
	return nil, nil, false
}

// usePath gives the import of a "use" path: a project item as
// "rs:crate/module.item", a library item as "a.b.c".
func (r *rsParser) usePath(segs []string) string {
	base, rest, ok := r.projRoot(segs)
	if !ok {
		if v, found := r.imp[segs[0]]; found && strings.HasPrefix(v, "rs:") && len(segs) > 1 {
			return v + "." + strings.Join(segs[1:], ".")
		}
		return strings.Join(segs, ".")
	}
	if len(rest) == 0 {
		return rsModKey(r.crate, base)
	}
	k := rsModKey(r.crate, append(append([]string(nil), base...), rest[:len(rest)-1]...))
	return k + "." + rest[len(rest)-1]
}

// --------------------------------------------------------------- the file

func parseRs(path, src string) *file {
	if rsSkipPath(path) {
		return nil
	}
	toks, bol := lexRs(src)
	f := &file{Path: path, Lang: "rust", Imports: map[string]string{}}
	crate, segs := rsModOf(path)
	n := 0
	var impls []*rsImpl
	r := &rsParser{t: toks, bol: bol, f: f, imp: f.Imports, crate: crate, mod: segs, tmp: &n, classes: map[string]*class{},
		impls: &impls, mods: map[string][]string{}, gen: map[string]string{}}
	f.Top = append(f.Top, r.items(true)...)
	r.finish()
	return f
}

func (r *rsParser) items(top bool) []*stmt {
	var out []*stmt
	for !r.eof() && (top || !r.is("}")) {
		start := r.p
		if !r.try(func() { out = append(out, r.item()...) }) {
			r.p = start
			r.skipItem()
		}
		if r.p == start {
			r.next()
		}
	}
	return out
}

// skipItem moves past an item that could not be read.
func (r *rsParser) skipItem() {
	depth := 0
	start := r.p
	for c := r.cur(); c.K != tEOF; c = r.cur() {
		if r.p > start && depth == 0 && r.topStart() {
			return
		}
		if c.K == tOp {
			switch c.S {
			case "(", "[", "{":
				depth++
			case ")", "]", "}":
				if depth == 0 {
					return
				}
				depth--
				if depth == 0 && c.S == "}" {
					r.next()
					r.accept(";")
					return
				}
			case ";":
				if depth == 0 {
					r.next()
					return
				}
			}
		}
		r.next()
	}
}

// attrs reads outer and inner attributes. A route attribute keeps its
// string arguments; skip is set for test-only code.
func (r *rsParser) attrs() (anns []annotation, skip bool) {
	for r.is("#") {
		r.next()
		inner := r.accept("!")
		if !r.is("[") {
			panic(parseFail{})
		}
		open := r.p
		end := r.matching(open)
		body := r.t[open+1 : end]
		r.p = end + 1
		name := ""
		for i := 0; i < len(body); i++ {
			if body[i].K != tIdent {
				break
			}
			name = body[i].S
			if i+1 < len(body) && body[i+1].S == "::" {
				i++
				continue
			}
			break
		}
		a := annotation{Name: name}
		for _, t := range body {
			if t.K == tStr {
				a.Args = append(a.Args, &expr{K: eStr, S: t.S, Line: t.Line})
			}
		}
		switch name {
		case "test", "bench":
			skip = true
		case "cfg":
			test, not := false, false
			for _, t := range body {
				test = test || t.K == tIdent && t.S == "test"
				not = not || t.K == tIdent && t.S == "not"
			}
			skip = skip || test && !not
		}
		if !inner {
			anns = append(anns, a)
		}
	}
	return
}

func (r *rsParser) vis() bool {
	if r.accept("pub") {
		if r.is("(") {
			r.skipGroup()
		}
		return true
	}
	if r.is("crate") && r.at(1).K == tIdent && rsItemStarts[r.at(1).S] {
		r.next()
		return true
	}
	return false
}

// item reads one item. Functions and constants come back as statements
// for the caller's list; types, impls and modules go to the file.
func (r *rsParser) item() []*stmt {
	if r.accept(";") {
		return nil
	}
	anns, skip := r.attrs()
	pub := r.vis()
	c := r.cur()
	if c.K != tIdent {
		panic(parseFail{})
	}
	// Qualifiers of a function or impl.
	for {
		switch {
		case r.is("const") && (r.at(1).S == "fn" || r.at(1).S == "async" || r.at(1).S == "unsafe" || r.at(1).S == "extern"):
			r.next()
			continue
		case (r.is("async") || r.is("unsafe") || r.is("default")) && r.at(1).K == tIdent &&
			(r.at(1).S == "fn" || r.at(1).S == "impl" || r.at(1).S == "trait" || r.at(1).S == "unsafe" || r.at(1).S == "extern" || r.at(1).S == "async"):
			r.next()
			continue
		case r.is("extern") && r.at(1).K == tStr && (r.at(2).S == "fn" || r.at(2).S == "unsafe"):
			r.next()
			r.next()
			continue
		}
		break
	}
	c = r.cur()
	switch c.S {
	case "fn":
		f := r.fnItem(anns, pub)
		if skip || f == nil {
			return nil
		}
		return []*stmt{{K: sDef, Fn: f, Line: f.Line}}
	case "use":
		r.next()
		if skip {
			for !r.is(";") && !r.eof() {
				r.next()
			}
		} else {
			r.useTree(nil)
		}
		r.want(";")
	case "struct", "union":
		if c.S == "union" && r.at(1).K != tIdent {
			panic(parseFail{})
		}
		r.structItem(anns, pub, skip)
	case "enum":
		r.enumItem(anns, pub, skip)
	case "impl":
		r.implItem(skip)
	case "trait", "auto":
		r.traitItem(anns, pub, skip)
	case "mod":
		return r.modItem(skip)
	case "const", "static":
		return r.constItem(skip)
	case "type":
		for !r.is(";") && !r.eof() {
			r.next()
		}
		r.want(";")
	case "extern":
		r.next()
		if r.accept("crate") {
			for !r.is(";") && !r.eof() {
				r.next()
			}
			r.want(";")
			break
		}
		if r.cur().K == tStr {
			r.next()
		}
		r.skipGroup()
	default:
		if r.at(1).S == "!" {
			return r.itemMacro(skip)
		}
		panic(parseFail{})
	}
	return nil
}

func (r *rsParser) itemMacro(skip bool) []*stmt {
	name := r.identAny()
	for r.accept("::") {
		name = r.identAny()
	}
	r.want("!")
	if name == "macro_rules" {
		r.identAny()
	}
	if r.cur().K == tIdent {
		r.next()
	}
	open := r.p
	if !r.is("(") && !r.is("[") && !r.is("{") {
		panic(parseFail{})
	}
	end := r.matching(open)
	body := r.t[open+1 : end]
	r.p = end + 1
	r.accept(";")
	if skip || name != "lazy_static" {
		return nil
	}
	// lazy_static! { static ref NAME: T = value; ... }
	s := r.sub(body, r.t[open].Line)
	var out []*stmt
	for !s.eof() {
		start := s.p
		if !s.try(func() {
			s.attrs()
			s.vis()
			line := s.cur().Line
			s.want("static")
			s.accept("ref")
			name := s.identAny()
			s.want(":")
			t := s.typeExpr()
			s.want("=")
			v := s.expr()
			s.accept(";")
			out = append(out, &stmt{K: sVar, Name: name, T: s.tyName(t), E: v, Line: line})
		}) {
			s.p = start
			s.skipItem()
		}
		if s.p == start {
			s.next()
		}
	}
	return out
}

func (r *rsParser) modItem(skip bool) []*stmt {
	r.want("mod")
	name := r.identAny()
	path := append(append([]string(nil), r.mod...), name)
	if r.accept(";") {
		if !skip {
			r.mods[name] = path
			k := rsModKey(r.crate, path)
			r.imp[name] = k
			r.imp[k] = k
		}
		return nil
	}
	if skip {
		r.skipGroup()
		return nil
	}
	r.mods[name] = path
	k := rsModKey(r.crate, path)
	r.imp[name] = k
	r.imp[k] = k
	r.imp["\x00k:"+k] = k
	r.want("{")
	old, oldMods := r.mod, r.mods
	r.mod = path
	r.mods = map[string][]string{}
	for n, m := range oldMods {
		r.mods[n] = m
	}
	out := r.items(false)
	r.mod, r.mods = old, oldMods
	r.want("}")
	return out
}

func (r *rsParser) constItem(skip bool) []*stmt {
	line := r.next().Line // const or static
	r.accept("mut")
	name := r.identAny()
	var t *rsTy
	if r.accept(":") {
		t = r.typeExpr()
	}
	var v *expr
	if r.accept("=") {
		v = r.expr()
	}
	r.want(";")
	if skip || name == "_" {
		return nil
	}
	return r.declare(name, t, v, line)
}

// declare writes "let name: t = v" as statements.
func (r *rsParser) declare(name string, t *rsTy, v *expr, line int) []*stmt {
	tn := ""
	if t != nil {
		tn = r.tyName(t)
	}
	wrap := func(x *expr) *expr {
		if t != nil && rsNumericTy(t) {
			return &expr{K: eCast, T: rsCastName(t), X: x, Line: x.Line}
		}
		return x
	}
	if v == nil {
		return []*stmt{{K: sVar, Name: name, T: tn, Line: line}}
	}
	if rsIsBlk(v) {
		out := []*stmt{{K: sVar, Name: name, T: tn, Line: line}}
		return append(out, rsLower(v, func(x *expr, ln int) []*stmt {
			return []*stmt{{K: sExpr, E: &expr{K: eAssign, S: "=", X: &expr{K: eName, S: name, Line: ln}, Y: wrap(x), Line: ln}, Line: ln}}
		})...)
	}
	return []*stmt{{K: sVar, Name: name, T: tn, E: wrap(v), Line: line}}
}

func (r *rsParser) useTree(prefix []string) {
	r.accept("::")
	if r.is("{") {
		r.next()
		for !r.is("}") && !r.eof() {
			r.useTree(prefix)
			if !r.accept(",") {
				break
			}
		}
		r.want("}")
		return
	}
	if r.accept("*") {
		r.glob(prefix)
		return
	}
	segs := append([]string(nil), prefix...)
	for {
		segs = append(segs, r.identAny())
		if !r.accept("::") {
			break
		}
		if r.is("{") {
			r.useTree(segs)
			return
		}
		if r.accept("*") {
			r.glob(segs)
			return
		}
	}
	alias := segs[len(segs)-1]
	if r.accept("as") {
		alias = r.identAny()
	}
	if segs[len(segs)-1] == "self" {
		segs = segs[:len(segs)-1]
		if len(segs) == 0 {
			return
		}
		if alias == "self" {
			alias = segs[len(segs)-1]
		}
	}
	if alias == "_" || alias == "self" {
		return
	}
	r.imp[alias] = r.usePath(segs)
}

func (r *rsParser) glob(segs []string) {
	if len(segs) == 0 {
		return
	}
	v := r.usePath(append(append([]string(nil), segs...), "*"))
	r.imp["\x00glob:"+strings.TrimSuffix(v, ".*")] = "\x00glob"
}

// ------------------------------------------------------------------ types

func (r *rsParser) typeExpr() *rsTy {
	r.enter()
	defer r.leave()
	c := r.cur()
	if c.K == tOp {
		switch c.S {
		case "&", "&&", "*":
			r.next()
			if c.S == "*" && !r.accept("const") {
				r.accept("mut")
			}
			if r.lifetime() {
				r.next()
			}
			r.accept("mut")
			return r.typeExpr()
		case "(":
			r.next()
			t := &rsTy{tuple: true}
			trailing := false
			for !r.is(")") && !r.eof() {
				t.args = append(t.args, r.typeExpr())
				trailing = false
				if !r.accept(",") {
					break
				}
				trailing = true
			}
			r.want(")")
			if len(t.args) == 1 && !trailing {
				return t.args[0]
			}
			return t
		case "[":
			r.next()
			el := r.typeExpr()
			if r.accept(";") {
				for !r.is("]") && !r.eof() {
					if r.is("(") || r.is("[") || r.is("{") {
						r.skipGroup()
						continue
					}
					r.next()
				}
			}
			r.want("]")
			return &rsTy{slice: true, args: []*rsTy{el}}
		case "!":
			r.next()
			return &rsTy{name: "!"}
		case "<":
			r.next()
			t := r.typeExpr()
			if r.accept("as") {
				r.typeExpr()
			}
			r.closeAngle()
			for r.accept("::") {
				t = &rsTy{name: r.identAny()}
				if r.is("<") {
					t.args = r.typeArgs()
				}
			}
			return t
		case "::":
			return r.typePath()
		case "?":
			r.next()
			return r.typeExpr()
		}
		panic(parseFail{})
	}
	if c.K != tIdent {
		panic(parseFail{})
	}
	if r.lifetime() {
		r.next()
		return &rsTy{name: "'"}
	}
	switch c.S {
	case "dyn", "impl":
		r.next()
		return r.bounds()
	case "fn", "unsafe", "extern":
		r.accept("unsafe")
		if r.accept("extern") && r.cur().K == tStr {
			r.next()
		}
		r.want("fn")
		r.skipGroup()
		if r.accept("->") {
			r.typeExpr()
		}
		return &rsTy{name: "fn"}
	case "for":
		r.next()
		r.skipAngle()
		return r.typeExpr()
	}
	return r.typePath()
}

func (r *rsParser) typePath() *rsTy {
	t := &rsTy{}
	r.accept("::")
	var segs []string
	for {
		segs = append(segs, r.identAny())
		if r.is("<") || r.is("::") && r.at(1).S == "<" {
			r.accept("::")
			t.args = r.typeArgs()
		} else if r.is("(") {
			switch segs[len(segs)-1] {
			case "Fn", "FnMut", "FnOnce":
				r.skipGroup()
				if r.accept("->") {
					r.typeExpr()
				}
			}
		}
		if r.is("::") && r.at(1).K == tIdent {
			r.next()
			continue
		}
		break
	}
	t.name = strings.Join(segs, "::")
	return t
}

// closeAngle reads the ">" that ends a generic list.
func (r *rsParser) closeAngle() {
	if r.accept(">") {
		return
	}
	panic(parseFail{})
}

func (r *rsParser) typeArgs() []*rsTy {
	r.want("<")
	var out []*rsTy
	for !r.is(">") && !r.eof() {
		c := r.cur()
		switch {
		case r.lifetime():
			r.next()
		case c.K == tIdent && (r.at(1).S == "=" || r.at(1).S == ":") && r.at(2).S != ":":
			r.next()
			if r.next().S == ":" {
				r.bounds()
			} else {
				r.typeExpr()
			}
		case c.K == tNum || c.K == tStr || c.K == tChar || c.K == tOp && c.S == "-":
			r.next()
			if c.S == "-" {
				r.next()
			}
		case c.K == tOp && c.S == "{":
			r.skipGroup()
		default:
			out = append(out, r.typeExpr())
		}
		if !r.accept(",") {
			break
		}
	}
	r.closeAngle()
	return out
}

func (r *rsParser) skipAngle() {
	if !r.is("<") {
		return
	}
	depth := 0
	for c := r.cur(); c.K != tEOF; c = r.cur() {
		switch {
		case c.K == tOp && c.S == "<":
			depth++
		case c.K == tOp && c.S == "<<":
			depth += 2
		case c.K == tOp && c.S == ">":
			depth--
			if depth <= 0 {
				r.next()
				return
			}
		case c.K == tOp && (c.S == "(" || c.S == "[" || c.S == "{"):
			r.skipGroup()
			continue
		case c.K == tOp && (c.S == ";" || c.S == ")" || c.S == "]" || c.S == "}"):
			panic(parseFail{})
		}
		r.next()
	}
	panic(parseFail{})
}

// bounds reads "A + B + 'a" and returns the first trait.
func (r *rsParser) bounds() *rsTy {
	var first *rsTy
	for {
		paren := r.accept("(")
		r.accept("?")
		r.accept("~")
		r.accept("const")
		var t *rsTy
		if r.lifetime() {
			r.next()
		} else if r.is("for") {
			r.next()
			r.skipAngle()
			t = r.typePath()
		} else {
			t = r.typePath()
		}
		if paren {
			r.want(")")
		}
		if first == nil && t != nil {
			first = t
		}
		if !r.accept("+") {
			break
		}
	}
	if first == nil {
		first = &rsTy{name: "'"}
	}
	return first
}

// generics reads "<'a, T: Bound, const N: usize>" and returns each type
// parameter's first bound.
func (r *rsParser) generics() map[string]string {
	out := map[string]string{}
	r.want("<")
	for !r.is(">") && !r.eof() {
		r.attrs()
		switch {
		case r.lifetime():
			r.next()
			if r.accept(":") {
				for r.lifetime() || r.is("+") {
					r.next()
				}
			}
		case r.is("const"):
			r.next()
			r.identAny()
			r.want(":")
			r.typeExpr()
			if r.accept("=") {
				if r.is("{") {
					r.skipGroup()
				} else {
					r.next()
				}
			}
		default:
			name := r.identAny()
			if r.accept(":") && !r.is(",") && !r.is(">") {
				if b := r.bounds(); b != nil && b.name != "'" {
					out[name] = b.name
				}
			}
			if r.accept("=") {
				r.typeExpr()
			}
		}
		if !r.accept(",") {
			break
		}
	}
	r.closeAngle()
	return out
}

func (r *rsParser) whereClause() {
	if !r.accept("where") {
		return
	}
	for !r.is("{") && !r.is(";") && !r.eof() {
		if r.lifetime() {
			r.next()
			if r.accept(":") {
				for r.lifetime() || r.is("+") {
					r.next()
				}
			}
		} else {
			t := r.typeExpr()
			if r.accept(":") {
				b := r.bounds()
				if t != nil && !t.tuple && !t.slice && !strings.Contains(t.name, "::") && b.name != "'" {
					r.gen[t.name] = b.name
				}
			}
		}
		if !r.accept(",") {
			break
		}
	}
}

var rsWrappers = map[string]bool{"Box": true, "Arc": true, "Rc": true, "RefCell": true, "Cell": true, "Mutex": true, "RwLock": true, "Cow": true,
	"Option": true, "Result": true, "Data": true, "State": true, "Extension": true, "Pin": true, "MutexGuard": true, "RwLockReadGuard": true,
	"RwLockWriteGuard": true, "Ref": true, "RefMut": true, "Lazy": true, "OnceCell": true, "OnceLock": true, "LazyLock": true, "Weak": true,
	"ManuallyDrop": true, "Query": true, "Json": true, "Form": true, "Valid": true, "Garde": true, "WithRejection": true, "Inner": true}

var rsNumNames = map[string]string{"i8": "int", "i16": "int", "i32": "int", "i64": "int", "i128": "int", "isize": "int", "u8": "int", "u16": "int",
	"u32": "int", "u64": "int", "u128": "int", "usize": "int", "f32": "double", "f64": "double", "bool": "boolean",
	"NonZeroU32": "int", "NonZeroU64": "int", "NonZeroUsize": "int", "NonZeroI64": "int", "Uuid": "UUID"}

// rsNumericTy reports a type that holds no text: numbers, booleans and
// identifiers, also inside an Option, a Result or a collection.
func rsNumericTy(t *rsTy) bool {
	for d := 0; t != nil && d < 6; d++ {
		if t.tuple {
			return false
		}
		if t.slice {
			t = t.args[0]
			continue
		}
		l := t.last()
		if _, ok := rsNumNames[l]; ok {
			return true
		}
		switch l {
		case "Option", "Result", "Box", "Vec", "HashSet", "BTreeSet", "VecDeque":
			if len(t.args) > 0 {
				t = t.args[0]
				continue
			}
		}
		return false
	}
	return false
}

func rsCastName(t *rsTy) string {
	for d := 0; t != nil && d < 6; d++ {
		if t.slice || len(t.args) > 0 && !rsNumBase(t.last()) {
			if len(t.args) == 0 {
				break
			}
			t = t.args[0]
			continue
		}
		if n, ok := rsNumNames[t.last()]; ok {
			return n
		}
		break
	}
	return "int"
}

func rsNumBase(n string) bool { _, ok := rsNumNames[n]; return ok }

// tyName gives the type name the engine works with: wrappers removed,
// strings, numbers and collections by the engine's names, project types by
// their own name and library types as "crate.Type".
func (r *rsParser) tyName(t *rsTy) string {
	for d := 0; t != nil && d < 8; d++ {
		if t.tuple {
			return ""
		}
		if t.slice {
			return "List"
		}
		l := t.last()
		if b, ok := r.gen[t.name]; ok && len(t.args) == 0 {
			t = &rsTy{name: b}
			l = t.last()
		}
		if rsWrappers[l] && len(t.args) > 0 || l == "Path" && len(t.args) > 0 {
			t = t.args[0]
			continue
		}
		if n, ok := rsNumNames[l]; ok {
			return n
		}
		switch l {
		case "String", "str", "OsString", "OsStr", "CStr", "CString":
			return "String"
		case "char":
			return "char"
		case "Vec", "VecDeque", "LinkedList", "BinaryHeap", "SmallVec":
			return "List"
		case "HashSet", "BTreeSet", "IndexSet":
			return "Set"
		case "HashMap", "BTreeMap", "IndexMap", "DashMap":
			return "Map"
		case "PathBuf", "Path":
			return "Path"
		case "Self":
			return r.self
		case "", "_", "'", "!", "fn":
			return ""
		}
		segs := strings.Split(t.name, "::")
		if len(segs) == 1 {
			if v, ok := r.imp[l]; ok && !strings.HasPrefix(v, "rs:") && !strings.HasPrefix(v, "\x00") {
				return rsLibType(v)
			}
			return l
		}
		if _, _, ok := r.projRoot(segs); ok {
			return l
		}
		if v, ok := r.imp[segs[0]]; ok {
			if strings.HasPrefix(v, "rs:") {
				return l
			}
			return rsLibType(v + "." + l)
		}
		return segs[0] + "." + l
	}
	return ""
}

// rsLibType names a library type by its crate and its own name.
func rsLibType(full string) string {
	root := full
	if i := strings.IndexByte(full, '.'); i >= 0 {
		root = full[:i]
	}
	if root == full {
		return full
	}
	return root + "." + simple(full)
}

// ------------------------------------------------------------- functions

func (r *rsParser) fnItem(anns []annotation, pub bool) *fn {
	line := r.cur().Line
	r.want("fn")
	name := r.identAny()
	f := &fn{Name: name, File: r.f, Line: line, Public: pub, Ann: anns}
	old := r.gen
	r.gen = map[string]string{}
	for k, v := range old {
		r.gen[k] = v
	}
	defer func() { r.gen = old }()
	if r.is("<") {
		for k, v := range r.generics() {
			r.gen[k] = v
		}
	}
	r.want("(")
	pro, self := r.fnParams(f)
	r.want(")")
	if r.accept("->") {
		f.Ret = r.tyName(r.typeExpr())
	}
	r.whereClause()
	f.Static = !self
	if r.is("{") {
		ss, tail := r.block()
		body := append(pro, ss...)
		if tail != nil {
			body = append(body, rsLower(tail, rsRet)...)
		}
		f.Body = body
	} else {
		r.want(";")
	}
	f.End = r.lastLine()
	return f
}

// fnParams reads a parameter list. A parameter written as a pattern
// ("Query(q): Query<Params>") gets a hidden name; the statements that bind
// the pattern's names come back to start the body.
func (r *rsParser) fnParams(f *fn) ([]*stmt, bool) {
	var pro []*stmt
	self := false
	for i := 0; !r.is(")") && !r.eof(); i++ {
		r.attrs()
		k := 0
		if r.at(k).S == "&" {
			k++
			if t := r.at(k); t.K == tIdent && strings.HasPrefix(t.S, "'") {
				k++
			}
		}
		if r.at(k).S == "mut" {
			k++
		}
		if i == 0 && r.at(k).K == tIdent && r.at(k).S == "self" {
			r.p += k + 1
			if r.accept(":") {
				r.typeExpr()
			}
			f.Params = append(f.Params, param{Name: "self"})
			self = true
			if !r.accept(",") {
				break
			}
			continue
		}
		line := r.cur().Line
		pat := r.pattern(false)
		var t *rsTy
		if r.accept(":") {
			t = r.typeExpr()
		}
		p, more := r.param(pat, t, i, line)
		f.Params = append(f.Params, p)
		pro = append(pro, more...)
		if !r.accept(",") {
			break
		}
	}
	return pro, self
}

// param makes one parameter from its pattern and type.
func (r *rsParser) param(pat *rsPat, t *rsTy, i, line int) (param, []*stmt) {
	p := param{}
	if t != nil {
		p.T = r.tyName(t)
		p.Ann = []string{"\x00ty:" + t.String(), "\x00nm:" + strings.Join(pat.names(nil), ",")}
	}
	if pat.k == 'n' && pat.at == nil {
		p.Name = pat.name
		if t != nil && rsNumericTy(t) {
			return p, []*stmt{{K: sVar, Name: p.Name, E: &expr{K: eCast, T: rsCastName(t), X: &expr{K: eName, S: p.Name, Line: line}, Line: line}, Line: line}}
		}
		return p, nil
	}
	p.Name = "\x00p" + strconv.Itoa(i)
	return p, r.bind(pat, &expr{K: eName, S: p.Name, Line: line}, t, line)
}

// ------------------------------------------------------- types and impls

func (r *rsParser) addClass(c *class) {
	if _, dup := r.classes[c.Name]; !dup {
		r.classes[c.Name] = c
	}
	r.f.Classes = append(r.f.Classes, c)
}

func (r *rsParser) structItem(anns []annotation, pub, skip bool) {
	r.next()
	name := r.identAny()
	old := r.gen
	r.gen = map[string]string{}
	for k, v := range old {
		r.gen[k] = v
	}
	defer func() { r.gen = old }()
	if r.is("<") {
		for k, v := range r.generics() {
			r.gen[k] = v
		}
	}
	c := &class{Name: name, File: r.f, Fields: map[string]*field{}, Public: pub, Ann: anns}
	r.whereClause()
	switch {
	case r.accept(";"):
	case r.is("("):
		r.next()
		for i := 0; !r.is(")") && !r.eof(); i++ {
			r.attrs()
			r.vis()
			line := r.cur().Line
			t := r.typeExpr()
			n := strconv.Itoa(i)
			c.Fields[n] = &field{Name: n, T: r.tyName(t), Line: line}
			if !r.accept(",") {
				break
			}
		}
		r.want(")")
		r.whereClause()
		r.accept(";")
	default:
		r.want("{")
		for !r.is("}") && !r.eof() {
			r.attrs()
			r.vis()
			line := r.cur().Line
			n := r.identAny()
			r.want(":")
			t := r.typeExpr()
			c.Fields[n] = &field{Name: n, T: r.tyName(t), Line: line}
			if !r.accept(",") {
				break
			}
		}
		r.want("}")
	}
	if !skip {
		r.addClass(c)
	}
}

func (r *rsParser) enumItem(anns []annotation, pub, skip bool) {
	r.want("enum")
	name := r.identAny()
	if r.is("<") {
		r.generics()
	}
	r.whereClause()
	r.skipGroup()
	if !skip {
		r.addClass(&class{Name: name, File: r.f, Fields: map[string]*field{}, Public: pub, Ann: anns})
	}
}

func (r *rsParser) traitItem(anns []annotation, pub, skip bool) {
	r.accept("unsafe")
	r.accept("auto")
	r.want("trait")
	name := r.identAny()
	c := &class{Name: name, File: r.f, Fields: map[string]*field{}, Public: pub, Ann: anns, Iface: true}
	old := r.gen
	r.gen = map[string]string{}
	for k, v := range old {
		r.gen[k] = v
	}
	oldSelf := r.self
	r.self = name
	defer func() { r.gen, r.self = old, oldSelf }()
	if r.is("<") {
		for k, v := range r.generics() {
			r.gen[k] = v
		}
	}
	if r.accept(":") {
		for !r.is("{") && !r.is("where") && !r.is(";") && !r.eof() {
			if r.lifetime() {
				r.next()
			} else {
				r.accept("?")
				if t := r.typePath(); t != nil {
					c.Ifaces = append(c.Ifaces, t.last())
				}
			}
			if !r.accept("+") {
				break
			}
		}
	}
	if r.accept("=") { // a trait alias
		for !r.is(";") && !r.eof() {
			r.next()
		}
		r.want(";")
		return
	}
	r.whereClause()
	r.want("{")
	for !r.is("}") && !r.eof() {
		start := r.p
		if !r.try(func() {
			if r.accept(";") {
				return
			}
			anns, sk := r.attrs()
			r.vis()
			for r.is("async") || r.is("unsafe") || r.is("const") && r.at(1).S == "fn" || r.is("extern") && r.at(1).K == tStr {
				if r.next().S == "extern" {
					r.next()
				}
			}
			switch {
			case r.is("fn"):
				f := r.fnItem(anns, true)
				if !sk && len(f.Body) > 0 {
					f.Cls = c
					c.Fns = append(c.Fns, f)
				}
			case r.at(1).S == "!":
				r.itemMacro(true)
			default:
				for !r.is(";") && !r.eof() {
					if r.is("{") || r.is("(") || r.is("[") {
						r.skipGroup()
						continue
					}
					r.next()
				}
				r.want(";")
			}
		}) {
			r.p = start
			r.skipItem()
		}
		if r.p == start {
			r.next()
		}
	}
	r.want("}")
	if !skip {
		r.addClass(c)
	}
}

func (r *rsParser) implItem(skip bool) {
	r.accept("unsafe")
	r.want("impl")
	old := r.gen
	r.gen = map[string]string{}
	for k, v := range old {
		r.gen[k] = v
	}
	oldSelf := r.self
	defer func() { r.gen, r.self = old, oldSelf }()
	if r.is("<") {
		for k, v := range r.generics() {
			r.gen[k] = v
		}
	}
	r.accept("const")
	r.accept("!")
	t1 := r.typeExpr()
	typ, trait := t1, ""
	if r.accept("for") {
		trait = t1.last()
		typ = r.typeExpr()
	}
	r.whereClause()
	name := ""
	if typ != nil && !typ.tuple && !typ.slice {
		name = typ.last()
	}
	r.self = name
	im := &rsImpl{typ: name, trait: trait}
	r.want("{")
	for !r.is("}") && !r.eof() {
		start := r.p
		if !r.try(func() {
			if r.accept(";") {
				return
			}
			anns, sk := r.attrs()
			pub := r.vis()
			for r.is("async") || r.is("unsafe") || r.is("default") && r.at(1).K == tIdent || r.is("const") && r.at(1).S == "fn" || r.is("extern") && r.at(1).K == tStr {
				if r.next().S == "extern" {
					r.next()
				}
			}
			switch {
			case r.is("fn"):
				f := r.fnItem(anns, pub)
				if f.Ret == "Self" {
					f.Ret = name
				}
				if !sk {
					im.fns = append(im.fns, f)
				}
			case r.at(1).S == "!":
				r.itemMacro(true)
			default:
				for !r.is(";") && !r.eof() {
					if r.is("{") || r.is("(") || r.is("[") {
						r.skipGroup()
						continue
					}
					r.next()
				}
				r.want(";")
			}
		}) {
			r.p = start
			r.skipItem()
		}
		if r.p == start {
			r.next()
		}
	}
	r.want("}")
	if !skip && name != "" {
		*r.impls = append(*r.impls, im)
	}
}

// finish gives each impl's methods to the type's class (a class of their
// own when the type is declared in another file), rewrites pattern checks
// and records the functions handed to a router.
func (r *rsParser) finish() {
	partial := map[string]*class{}
	for _, im := range *r.impls {
		c := r.classes[im.typ]
		if c == nil || c.Iface {
			if c = partial[im.typ]; c == nil {
				c = &class{Name: im.typ, File: r.f, Fields: map[string]*field{}}
				partial[im.typ] = c
				r.f.Classes = append(r.f.Classes, c)
			}
		}
		if im.trait != "" {
			has := false
			for _, i := range c.Ifaces {
				has = has || i == im.trait
			}
			if !has {
				c.Ifaces = append(c.Ifaces, im.trait)
			}
		}
		for _, f := range im.fns {
			f.Cls = c
			c.Fns = append(c.Fns, f)
		}
	}
	r.rewrite()
}

// rsRegexOf finds the pattern of a Regex::new("...") inside an expression.
func rsRegexOf(x *expr) string {
	found := ""
	var walk func(x *expr, d int)
	walk = func(x *expr, d int) {
		if x == nil || found != "" || d > 16 {
			return
		}
		if x.K == eCall && x.S == "new" && len(x.L) >= 1 && x.L[0].K == eStr && x.X != nil && simple(dotted(x.X)) == "Regex" {
			found = x.L[0].S
			return
		}
		walk(x.X, d+1)
		walk(x.Y, d+1)
		for _, a := range x.L {
			walk(a, d+1)
		}
		if x.Fn != nil {
			for _, s := range x.Fn.Body {
				walk(s.E, d+1)
			}
		}
	}
	walk(x, 0)
	return found
}

var rsRouteCalls = map[string]bool{"get": true, "post": true, "put": true, "delete": true, "patch": true, "head": true, "options": true, "any": true, "trace": true}

func (r *rsParser) rewrite() {
	regs := map[string]string{}
	for _, s := range r.f.Top {
		if s.K == sVar && s.E != nil {
			if p := rsRegexOf(s.E); p != "" {
				regs[s.Name] = p
			}
		}
	}
	mark := func(a *expr) {
		switch {
		case a == nil:
		case a.K == eName:
			r.imp["\x00h:"+a.S] = "rsx:h:" + a.S
		case a.K == eField:
			r.imp["\x00h:"+a.S] = "rsx:h:" + a.S
		}
	}
	routing := func(x *expr) bool {
		if x == nil {
			return true
		}
		switch x.K {
		case eCall:
			return rsRouteCalls[x.S] || x.S == "on" || x.S == "route" || x.S == "method" || x.S == "resource" || x.S == "to"
		case eName, eField:
			n := simple(dotted(x))
			return n == "routing" || n == "web" || n == "axum" || n == "actix_web"
		}
		return false
	}
	fix := func(local map[string]string) func(x *expr) {
		return func(x *expr) {
			if x.K != eCall {
				return
			}
			switch {
			case rsRouteCalls[x.S] && len(x.L) == 1 && routing(x.X):
				mark(x.L[0])
			case (x.S == "to" || x.S == "to_async") && len(x.L) == 1 && x.X != nil && x.X.K == eCall:
				mark(x.L[0])
			case x.S == "on" && len(x.L) == 2 && routing(x.X):
				mark(x.L[1])
			case x.S == "fallback" && len(x.L) == 1:
				mark(x.L[0])
			}
			if x.S != "is_match" || len(x.L) != 1 || x.X == nil {
				return
			}
			p := ""
			if x.X.K == eName {
				if p = local[x.X.S]; p == "" {
					p = regs[x.X.S]
				}
			} else if x.X.K == eCall && x.X.S == "new" && len(x.X.L) == 1 && x.X.L[0].K == eStr && simple(dotted(x.X.X)) == "Regex" {
				p = x.X.L[0].S
			}
			if p != "" {
				*x = expr{K: eCall, Line: x.Line, X: x.L[0], S: "matches", L: []*expr{{K: eStr, S: p, Line: x.Line}}}
			}
		}
	}
	body := func(ss []*stmt) {
		local := map[string]string{}
		walkStmts(ss, func(*expr) {}, func(s *stmt) {
			if s.K == sVar && s.E != nil {
				if p := rsRegexOf(s.E); p != "" {
					local[s.Name] = p
				}
			}
		})
		walkStmts(ss, fix(local), nil)
	}
	body(r.f.Top)
	for _, s := range r.f.Top {
		if s.K == sDef {
			body(s.Fn.Body)
		}
	}
	for _, c := range r.f.Classes {
		for _, f := range c.Fns {
			body(f.Body)
		}
	}
}

// ---------------------------------------------------------------- blocks

func rsIsBlk(x *expr) bool { return x != nil && x.K == eSwitch && x.T == rsBlkT && x.St != nil }

func rsBlkBody(x *expr) []*stmt { return x.St.Cases[0].Body }

// rsMkBlk wraps statements as a value: a switch with one default arm, whose
// sYield statements give the value.
func rsMkBlk(body []*stmt, line int) *expr {
	return &expr{K: eSwitch, T: rsBlkT, Line: line, St: &stmt{K: sSwitch, Line: line, Cases: []*arm{{Body: body}}}}
}

// rsYield gives a block its value v.
func rsYield(v *expr) []*stmt {
	if v == nil {
		return nil
	}
	if rsIsBlk(v) {
		return rsBlkBody(v)
	}
	return []*stmt{{K: sYield, E: v, Line: v.Line}}
}

func rsRet(v *expr, line int) []*stmt { return []*stmt{{K: sReturn, E: v, Line: line}} }

func rsDiscard(v *expr, line int) []*stmt {
	if v == nil {
		return nil
	}
	switch v.K {
	case eName, eStr, eNum, eBool, eNull, eChar:
		return nil
	}
	return []*stmt{{K: sExpr, E: v, Line: line}}
}

// rsLower writes the statements of a block used as a value, with mk doing
// what is done with the value.
func rsLower(x *expr, mk func(v *expr, line int) []*stmt) []*stmt {
	if !rsIsBlk(x) {
		return mk(x, x.Line)
	}
	return rsReplace(rsBlkBody(x), mk, 0)
}

func rsReplace(ss []*stmt, mk func(v *expr, line int) []*stmt, d int) []*stmt {
	if d > 64 {
		return ss
	}
	out := make([]*stmt, 0, len(ss))
	for _, s := range ss {
		switch s.K {
		case sYield:
			out = append(out, mk(s.E, s.Line)...)
		case sIf:
			n := *s
			n.Body, n.Else = rsReplace(s.Body, mk, d+1), rsReplace(s.Else, mk, d+1)
			out = append(out, &n)
		case sBlock:
			n := *s
			n.Body = rsReplace(s.Body, mk, d+1)
			out = append(out, &n)
		case sSwitch:
			n := *s
			n.Cases = make([]*arm, len(s.Cases))
			for i, a := range s.Cases {
				b := *a
				b.Body = rsReplace(a.Body, mk, d+1)
				n.Cases[i] = &b
			}
			out = append(out, &n)
		default:
			out = append(out, s)
		}
	}
	return out
}

// block reads "{ ... }": its statements and the value of its last
// expression when that has no ";".
func (r *rsParser) block() ([]*stmt, *expr) {
	r.enter()
	defer r.leave()
	r.want("{")
	var out []*stmt
	var tail *expr
	r.withLit(func() {
		for !r.is("}") && !r.eof() && !r.topStart() {
			start := r.p
			if tail != nil {
				// A value followed by more statements was not the last.
				out = append(out, rsLower(tail, rsDiscard)...)
				tail = nil
			}
			if !r.try(func() { tail = r.stmt(&out) }) {
				r.p = start
				r.skipStmt()
			}
			if r.p == start {
				r.next()
			}
		}
	})
	r.accept("}")
	return out, tail
}

// skipStmt moves past a statement that could not be read.
func (r *rsParser) skipStmt() {
	depth := 0
	for c := r.cur(); c.K != tEOF && !r.topStart(); c = r.cur() {
		if c.K == tOp {
			switch c.S {
			case "(", "[", "{":
				depth++
			case ")", "]", "}":
				if depth == 0 {
					return
				}
				depth--
				if depth == 0 && c.S == "}" && r.at(1).S != "." && r.at(1).S != "?" && r.at(1).S != ")" {
					r.next()
					r.accept(";")
					return
				}
			case ";":
				if depth == 0 {
					r.next()
					return
				}
			}
		}
		r.next()
	}
}

var rsAssignOps = map[string]bool{"=": true, "+=": true, "-=": true, "*=": true, "/=": true, "%=": true, "^=": true, "&=": true, "|=": true, "<<=": true, ">>=": true}

// blockLikeStart reports an expression that ends a statement without ";".
func (r *rsParser) blockLikeStart() bool {
	c := r.cur()
	if c.K == tOp {
		return c.S == "{"
	}
	if c.K != tIdent {
		return false
	}
	if strings.HasPrefix(c.S, "'") {
		return r.at(1).S == ":"
	}
	switch c.S {
	case "if", "match", "loop", "while", "for":
		return true
	case "unsafe":
		return r.at(1).S == "{"
	}
	return false
}

// stmt reads one statement into out; a last expression without ";" comes
// back as the block's value.
func (r *rsParser) stmt(out *[]*stmt) *expr {
	r.enter()
	defer r.leave()
	if r.accept(";") {
		return nil
	}
	if r.is("#") {
		if _, skip := r.attrs(); skip {
			var drop []*stmt
			r.stmt(&drop)
			return nil
		}
	}
	c := r.cur()
	line := c.Line
	if c.K == tIdent {
		switch {
		case c.S == "let":
			*out = append(*out, r.letStmt()...)
			return nil
		case c.S == "fn" || c.S == "struct" || c.S == "enum" || c.S == "use" || c.S == "impl" || c.S == "trait" || c.S == "mod" || c.S == "type" ||
			c.S == "static" || c.S == "pub" || c.S == "extern" || c.S == "macro_rules" ||
			c.S == "const" && r.at(1).S != "{" ||
			(c.S == "async" || c.S == "unsafe") && (r.at(1).S == "fn" || r.at(1).S == "impl" || r.at(1).S == "trait"):
			*out = append(*out, r.item()...)
			return nil
		}
	}
	if r.blockLikeStart() {
		x := r.operand()
		if r.is("}") {
			return x
		}
		if !r.is(".") && !r.is("?") {
			r.accept(";")
			*out = append(*out, rsLower(x, rsDiscard)...)
			return nil
		}
		x = r.postfixMore(x)
		return r.exprRest(out, x, line)
	}
	x := r.expr()
	return r.exprRest(out, x, line)
}

// postfixMore continues an expression that began with a block.
func (r *rsParser) postfixMore(x *expr) *expr {
	x = r.postfix(x)
	return x
}

func (r *rsParser) exprRest(out *[]*stmt, x *expr, line int) *expr {
	if c := r.cur(); c.K == tOp && rsAssignOps[c.S] {
		op := r.next().S
		y := r.expr()
		if !r.accept(";") && !r.is("}") {
			panic(parseFail{})
		}
		if op == "=" {
			*out = append(*out, rsLower(y, func(v *expr, ln int) []*stmt {
				return []*stmt{{K: sExpr, E: &expr{K: eAssign, S: "=", X: x, Y: v, Line: ln}, Line: ln}}
			})...)
		} else {
			*out = append(*out, &stmt{K: sExpr, E: &expr{K: eAssign, S: op, X: x, Y: y, Line: line}, Line: line})
		}
		return nil
	}
	if r.accept(";") {
		*out = append(*out, rsLower(x, rsDiscard)...)
		return nil
	}
	if r.is("}") {
		return x
	}
	if r.p > 0 && r.t[r.p-1].S == "}" {
		*out = append(*out, rsLower(x, rsDiscard)...)
		return nil
	}
	panic(parseFail{})
}

func (r *rsParser) letStmt() []*stmt {
	line := r.next().Line
	pat := r.pattern(false)
	var t *rsTy
	if r.accept(":") {
		t = r.typeExpr()
	}
	var init *expr
	var els []*stmt
	if r.accept("=") {
		init = r.expr()
		if r.accept("else") {
			ss, tail := r.block()
			els = append(ss, rsLower2(tail, rsDiscard)...)
		}
	}
	if !r.accept(";") && !r.is("}") {
		panic(parseFail{})
	}
	if pat.k == 'n' && pat.at == nil && els == nil {
		return r.declare(pat.name, t, init, line)
	}
	if pat.k == '_' && els == nil {
		if init == nil {
			return nil
		}
		return rsLower(init, rsDiscard)
	}
	tmp := r.temp()
	out := r.declare(tmp, nil, init, line)
	if els != nil {
		out = append(out, &stmt{K: sIf, E: &expr{K: eName, S: rsUnknown, Line: line}, Body: els, Line: line})
	}
	return append(out, r.bind(pat, &expr{K: eName, S: tmp, Line: line}, t, line)...)
}

func rsLower2(x *expr, mk func(v *expr, line int) []*stmt) []*stmt {
	if x == nil {
		return nil
	}
	return rsLower(x, mk)
}

// --------------------------------------------------------------- patterns

// rsPat is a pattern: 'n' a name (at: a sub-pattern after @), '_' anything,
// '.' the rest, 'l' a literal (eBad when not one value), 't' a tuple,
// 'a' a slice, 's' a tuple struct or variant, 'r' a struct with keys, 'p' a
// constant path, 'o' alternatives.
type rsPat struct {
	k    byte
	name string
	lit  *expr
	subs []*rsPat
	keys []string
	at   *rsPat
}

func (p *rsPat) names(out []string) []string {
	if p == nil || len(out) > 16 {
		return out
	}
	if p.k == 'n' {
		out = append(out, p.name)
	}
	if p.at != nil {
		out = p.at.names(out)
	}
	for _, s := range p.subs {
		out = s.names(out)
	}
	return out
}

func (r *rsParser) patEnd() bool {
	c := r.cur()
	if c.K == tEOF {
		return true
	}
	if c.K == tIdent {
		return c.S == "if" || c.S == "in"
	}
	switch c.S {
	case ")", "]", "}", ",", "|", "=>", "=", ":":
		return true
	}
	return false
}

func (r *rsParser) pattern(alt bool) *rsPat {
	r.accept("|")
	p := r.patternOne()
	if alt && r.is("|") {
		o := &rsPat{k: 'o', subs: []*rsPat{p}}
		for r.accept("|") {
			o.subs = append(o.subs, r.patternOne())
		}
		return o
	}
	return p
}

func (r *rsParser) patternOne() *rsPat {
	r.enter()
	defer r.leave()
	c := r.cur()
	bad := &rsPat{k: 'l', lit: &expr{K: eBad, Line: c.Line}}
	litOrRange := func(x *expr) *rsPat {
		if r.is("..=") || r.is("...") || r.is("..") {
			r.next()
			if !r.patEnd() {
				r.patternOne()
			}
			return bad
		}
		return &rsPat{k: 'l', lit: x}
	}
	switch c.K {
	case tOp:
		switch c.S {
		case "&", "&&":
			r.next()
			r.accept("mut")
			return r.patternOne()
		case "(", "[":
			shut := ")"
			k := byte('t')
			if c.S == "[" {
				shut, k = "]", 'a'
			}
			r.next()
			p := &rsPat{k: k}
			trailing := false
			for !r.is(shut) && !r.eof() {
				p.subs = append(p.subs, r.pattern(true))
				trailing = false
				if !r.accept(",") {
					break
				}
				trailing = true
			}
			r.want(shut)
			if k == 't' && len(p.subs) == 1 && !trailing {
				return p.subs[0]
			}
			return p
		case "..":
			r.next()
			return &rsPat{k: '.'}
		case "..=":
			r.next()
			r.patternOne()
			return bad
		case "-":
			r.next()
			n := r.next()
			if n.K != tNum {
				panic(parseFail{})
			}
			x := rsNum(n.S, n.Line)
			x.I = -x.I
			return litOrRange(x)
		}
		panic(parseFail{})
	case tStr:
		r.next()
		return litOrRange(&expr{K: eStr, S: c.S, Line: c.Line})
	case tChar:
		r.next()
		return litOrRange(&expr{K: eChar, S: c.S, Line: c.Line})
	case tNum:
		r.next()
		return litOrRange(rsNum(c.S, c.Line))
	case tIdent:
		switch c.S {
		case "_":
			r.next()
			return &rsPat{k: '_'}
		case "ref":
			r.next()
			r.accept("mut")
			return r.patternOne()
		case "mut", "box":
			r.next()
			return r.patternOne()
		case "true", "false":
			r.next()
			x := &expr{K: eBool, Line: c.Line}
			if c.S == "true" {
				x.I = 1
			}
			return &rsPat{k: 'l', lit: x}
		}
		if strings.HasPrefix(c.S, "'") {
			panic(parseFail{})
		}
		var segs []string
		if r.is("<") {
			r.skipAngle()
			segs = append(segs, "_")
		} else {
			r.accept("::")
			segs = append(segs, r.identAny())
		}
		for r.is("::") {
			r.next()
			if r.is("<") {
				r.typeArgs()
				continue
			}
			segs = append(segs, r.identAny())
		}
		switch {
		case r.is("("):
			r.next()
			p := &rsPat{k: 's', name: strings.Join(segs, "::")}
			for !r.is(")") && !r.eof() {
				p.subs = append(p.subs, r.pattern(true))
				if !r.accept(",") {
					break
				}
			}
			r.want(")")
			return p
		case r.is("{"):
			r.next()
			p := &rsPat{k: 'r', name: strings.Join(segs, "::")}
			for !r.is("}") && !r.eof() {
				r.attrs()
				if r.accept("..") {
					break
				}
				r.accept("box")
				byRef := r.accept("ref")
				r.accept("mut")
				n := r.next()
				if n.K != tIdent && n.K != tNum {
					panic(parseFail{})
				}
				if !byRef && r.accept(":") {
					p.keys = append(p.keys, n.S)
					p.subs = append(p.subs, r.pattern(true))
				} else {
					p.keys = append(p.keys, n.S)
					p.subs = append(p.subs, &rsPat{k: 'n', name: n.S})
				}
				if !r.accept(",") {
					break
				}
			}
			r.want("}")
			return p
		case len(segs) == 1 && r.is("@"):
			r.next()
			return &rsPat{k: 'n', name: segs[0], at: r.pattern(false)}
		case r.is("..=") || r.is("...") || r.is(".."):
			return litOrRange(nil)
		case len(segs) == 1 && segs[0] != "" && !(segs[0][0] >= 'A' && segs[0][0] <= 'Z'):
			return &rsPat{k: 'n', name: segs[0]}
		}
		return &rsPat{k: 'p', name: strings.Join(segs, "::")}
	}
	panic(parseFail{})
}

// bind writes the statements that give a pattern's names their values
// from src. A wrapper with one field ("Some(x)", "Query(q)") is its value.
func (r *rsParser) bind(p *rsPat, src *expr, t *rsTy, line int) []*stmt {
	if p == nil {
		return nil
	}
	num := func(i int64) *expr { return &expr{K: eNum, I: i, Line: line} }
	switch p.k {
	case 'n':
		v := src
		if t != nil && rsNumericTy(t) {
			v = &expr{K: eCast, T: rsCastName(t), X: src, Line: line}
		}
		out := []*stmt{{K: sVar, Name: p.name, E: v, Line: line}}
		if t != nil {
			out[0].T = r.tyName(t)
		}
		if p.at != nil {
			out = append(out, r.bind(p.at, &expr{K: eName, S: p.name, Line: line}, t, line)...)
		}
		return out
	case 't', 'a':
		var out []*stmt
		rest := -1
		for i, s := range p.subs {
			if s.k == '.' || s.k == 'n' && s.at != nil && s.at.k == '.' {
				rest = i
			}
		}
		for i, s := range p.subs {
			if s.k == '.' {
				continue
			}
			idx := int64(i)
			if rest >= 0 && i > rest {
				idx = int64(i - len(p.subs))
			}
			var et *rsTy
			switch {
			case t != nil && t.tuple && rest < 0 && i < len(t.args):
				et = t.args[i]
			case t != nil && t.slice && len(t.args) > 0:
				et = t.args[0]
			}
			if i == rest {
				out = append(out, &stmt{K: sVar, Name: s.name, E: src, Line: line})
				continue
			}
			out = append(out, r.bind(s, &expr{K: eIndex, X: src, Y: num(idx), Line: line}, et, line)...)
		}
		return out
	case 's':
		inner := t
		if t != nil && !t.tuple && !t.slice && len(t.args) > 0 {
			inner = t.args[0]
		}
		if len(p.subs) == 1 {
			return r.bind(p.subs[0], src, inner, line)
		}
		var out []*stmt
		for i, s := range p.subs {
			var et *rsTy
			if inner != nil && inner.tuple && i < len(inner.args) {
				et = inner.args[i]
			}
			out = append(out, r.bind(s, &expr{K: eIndex, X: src, Y: num(int64(i)), Line: line}, et, line)...)
		}
		return out
	case 'r':
		var out []*stmt
		for i, k := range p.keys {
			out = append(out, r.bind(p.subs[i], &expr{K: eField, X: src, S: k, Line: line}, nil, line)...)
		}
		return out
	case 'o':
		return r.bind(p.subs[0], src, t, line)
	}
	return nil
}

// rsArmMatch gives the values a match arm compares with: nil for an arm
// that takes anything, eBad when the pattern is no single value.
func rsArmMatch(p *rsPat) []*expr {
	switch p.k {
	case 'l':
		if p.lit == nil {
			return []*expr{{K: eBad}}
		}
		return []*expr{p.lit}
	case 'o':
		var out []*expr
		for _, s := range p.subs {
			m := rsArmMatch(s)
			if m == nil {
				return nil
			}
			out = append(out, m...)
		}
		return out
	case '_':
		return nil
	case 'n':
		if p.at != nil {
			return rsArmMatch(p.at)
		}
		return nil
	}
	return []*expr{{K: eBad}}
}

// ------------------------------------------------------------ expressions

func (r *rsParser) expr() *expr {
	r.enter()
	defer r.leave()
	return r.rangeExpr()
}

// exprEnd reports a token after which no expression follows.
func (r *rsParser) exprEnd() bool {
	c := r.cur()
	if c.K == tEOF {
		return true
	}
	if c.K == tOp {
		switch c.S {
		case ")", "]", "}", ",", ";", "=>":
			return true
		case "{":
			return r.noLit > 0
		}
		return rsAssignOps[c.S]
	}
	return c.K == tIdent && (c.S == "else" || c.S == "as")
}

func (r *rsParser) rangeExpr() *expr {
	line := r.cur().Line
	zero := func() *expr { return &expr{K: eNum, I: 0, Line: line} }
	if r.is("..") || r.is("..=") {
		r.next()
		if r.exprEnd() {
			return &expr{K: eBin, S: "..", X: zero(), Y: zero(), Line: line}
		}
		return &expr{K: eBin, S: "..", X: zero(), Y: r.binary(1), Line: line}
	}
	x := r.binary(1)
	if r.is("..") || r.is("..=") {
		r.next()
		if r.exprEnd() {
			return &expr{K: eBin, S: "..", X: x, Y: zero(), Line: line}
		}
		return &expr{K: eBin, S: "..", X: x, Y: r.binary(1), Line: line}
	}
	return x
}

var rsPrec = map[string]int{"||": 1, "&&": 2, "==": 3, "!=": 3, "<": 3, ">": 3, "<=": 3, ">=": 3, "|": 4, "^": 5, "&": 6, "<<": 7, ">>": 7,
	"+": 8, "-": 8, "*": 9, "/": 9, "%": 9}

// binOp reads the operator at the cursor: its text, how many tokens it
// takes and its precedence ("as" is 10).
func (r *rsParser) binOp() (string, int, int) {
	c := r.cur()
	if c.K == tIdent {
		if c.S == "as" {
			return "as", 1, 10
		}
		return "", 0, 0
	}
	if c.K != tOp {
		return "", 0, 0
	}
	s, n := c.S, 1
	if s == ">" {
		if nx := r.at(1); nx.K == tOp && nx.Glued {
			switch nx.S {
			case ">":
				if r.at(2).S == "=" && r.at(2).Glued {
					return "", 0, 0 // ">>=" is an assignment
				}
				s, n = ">>", 2
			case "=":
				s, n = ">=", 2
			case "==", ">=", ">>=":
				return "", 0, 0
			}
		}
	}
	p, ok := rsPrec[s]
	if !ok {
		return "", 0, 0
	}
	return s, n, p
}

func (r *rsParser) binary(least int) *expr {
	r.enter()
	defer r.leave()
	x := r.unary()
	for links := 0; ; links++ {
		if links > maxChain {
			panic(parseFail{})
		}
		op, n, pr := r.binOp()
		if op == "" || pr < least {
			return x
		}
		line := r.cur().Line
		for i := 0; i < n; i++ {
			r.next()
		}
		if op == "as" {
			t := r.typeExpr()
			tn := r.tyName(t)
			if rsNumericTy(t) {
				tn = rsCastName(t)
			}
			x = &expr{K: eCast, X: x, T: tn, Line: line}
			continue
		}
		y := r.binary(pr + 1)
		x = &expr{K: eBin, S: op, X: x, Y: y, Line: x.Line}
	}
}

func (r *rsParser) unary() *expr {
	r.enter()
	defer r.leave()
	c := r.cur()
	if c.K == tOp {
		switch c.S {
		case "-", "!":
			r.next()
			return &expr{K: eUnary, S: c.S, X: r.unary(), Line: c.Line}
		case "*":
			r.next()
			return r.unary()
		case "&", "&&":
			r.next()
			if r.is("raw") && (r.at(1).S == "const" || r.at(1).S == "mut") {
				r.next()
				r.next()
			}
			r.accept("mut")
			return r.unary()
		}
	}
	return r.postfix(r.operand())
}

func (r *rsParser) operand() *expr {
	r.enter()
	defer r.leave()
	c := r.cur()
	line := c.Line
	switch c.K {
	case tStr:
		r.next()
		return &expr{K: eStr, S: c.S, Line: line}
	case tChar:
		r.next()
		return &expr{K: eChar, S: c.S, Line: line}
	case tNum:
		r.next()
		return rsNum(c.S, line)
	case tOp:
		switch c.S {
		case "(":
			return r.parenExpr()
		case "[":
			return r.arrayExpr()
		case "|", "||":
			return r.closure()
		case "{":
			return r.blockExpr()
		case "<", "::":
			return r.pathExpr()
		}
	case tIdent:
		if strings.HasPrefix(c.S, "'") { // a label
			r.next()
			r.want(":")
			if r.is("{") {
				return r.blockExpr()
			}
			return r.loopExpr()
		}
		switch c.S {
		case "true", "false":
			r.next()
			x := &expr{K: eBool, Line: line}
			if c.S == "true" {
				x.I = 1
			}
			return x
		case "if":
			return r.ifExpr()
		case "match":
			return r.matchExpr()
		case "loop", "while", "for":
			return r.loopExpr()
		case "unsafe", "const":
			r.next()
			return r.blockExpr()
		case "async", "gen":
			if c.S == "gen" && r.at(1).S != "{" && r.at(1).S != "move" {
				break
			}
			r.next()
			r.accept("move")
			if r.is("|") || r.is("||") {
				return r.closure()
			}
			return r.blockExpr()
		case "move", "static":
			if c.S == "static" {
				r.next()
			}
			return r.closure()
		case "return":
			r.next()
			var x *expr
			if !r.exprEnd() {
				x = r.expr()
			}
			if x == nil {
				return rsMkBlk([]*stmt{{K: sReturn, Line: line}}, line)
			}
			return rsMkBlk(rsLower(x, rsRet), line)
		case "break", "continue":
			r.next()
			if r.lifetime() {
				r.next()
			}
			var body []*stmt
			if c.S == "break" && !r.exprEnd() {
				body = rsLower(r.expr(), rsDiscard)
			}
			k := sBreak
			if c.S == "continue" {
				k = sContinue
			}
			return rsMkBlk(append(body, &stmt{K: k, Line: line}), line)
		case "let":
			panic(parseFail{})
		}
		if rsKeywords[c.S] {
			panic(parseFail{})
		}
		return r.pathExpr()
	}
	panic(parseFail{})
}

func (r *rsParser) parenExpr() *expr {
	line := r.next().Line
	var xs []*expr
	trailing := false
	r.withLit(func() {
		for !r.is(")") && !r.eof() {
			xs = append(xs, r.expr())
			trailing = false
			if !r.accept(",") {
				break
			}
			trailing = true
		}
	})
	r.want(")")
	if len(xs) == 1 && !trailing {
		return xs[0]
	}
	return &expr{K: eList, L: xs, Line: line}
}

func (r *rsParser) arrayExpr() *expr {
	line := r.next().Line
	var xs []*expr
	r.withLit(func() {
		for !r.is("]") && !r.eof() {
			xs = append(xs, r.expr())
			if r.accept(";") {
				r.expr()
				break
			}
			if !r.accept(",") {
				break
			}
		}
	})
	r.want("]")
	return &expr{K: eList, L: xs, Line: line}
}

func (r *rsParser) blockExpr() *expr {
	line := r.cur().Line
	ss, tail := r.block()
	return rsMkBlk(append(ss, rsYield(tail)...), line)
}

func (r *rsParser) closure() *expr {
	line := r.cur().Line
	r.accept("move")
	f := &fn{Name: "<lambda>", File: r.f, Line: line, Static: true}
	var pro []*stmt
	if !r.accept("||") {
		r.want("|")
		for i := 0; !r.is("|") && !r.eof(); i++ {
			r.attrs()
			pl := r.cur().Line
			pat := r.patternOne()
			var t *rsTy
			if r.accept(":") {
				t = r.typeExpr()
			}
			p, more := r.param(pat, t, i, pl)
			f.Params = append(f.Params, p)
			pro = append(pro, more...)
			if !r.accept(",") {
				break
			}
		}
		r.want("|")
	}
	if r.accept("->") {
		r.typeExpr()
	}
	var body *expr
	r.withLit(func() { body = r.expr() })
	f.Body = append(pro, rsLower(body, rsRet)...)
	f.End = r.lastLine()
	return &expr{K: eLambda, Fn: f, Line: line}
}

func (r *rsParser) cond() *expr {
	var x *expr
	r.header(func() { x = r.expr() })
	return x
}

func (r *rsParser) ifExpr() *expr {
	line := r.next().Line
	var pre, body []*stmt
	var cond *expr
	if r.accept("let") {
		pat := r.pattern(true)
		r.want("=")
		var scrut *expr
		r.header(func() { scrut = r.binary(3) })
		tmp := r.temp()
		pre = r.declare(tmp, nil, scrut, line)
		binds := r.bind(pat, &expr{K: eName, S: tmp, Line: line}, nil, line)
		cond = &expr{K: eName, S: rsUnknown, Line: line}
		if r.accept("&&") {
			// A let chain: its names are bound before the rest is checked.
			pre = append(pre, binds...)
			binds = nil
			cond = r.cond()
		}
		ss, tail := r.block()
		body = append(append(binds, ss...), rsYield(tail)...)
	} else {
		cond = r.cond()
		ss, tail := r.block()
		body = append(ss, rsYield(tail)...)
	}
	s := &stmt{K: sIf, E: cond, Body: body, Line: line}
	if r.accept("else") {
		if r.is("if") {
			s.Else = rsBlkBody(r.ifExpr())
		} else {
			ss, tail := r.block()
			s.Else = append(ss, rsYield(tail)...)
		}
	}
	return rsMkBlk(append(pre, s), line)
}

func (r *rsParser) matchExpr() *expr {
	line := r.next().Line
	scrut := r.cond()
	tmp := r.temp()
	src := &expr{K: eName, S: tmp, Line: line}
	r.want("{")
	var arms []*arm
	r.withLit(func() {
		for !r.is("}") && !r.eof() {
			start := r.p
			if !r.try(func() {
				r.attrs()
				al := r.cur().Line
				pat := r.pattern(true)
				var guard *expr
				if r.accept("if") {
					guard = r.expr()
				}
				r.want("=>")
				var val *expr
				if r.blockLikeStart() {
					// A block ends the arm: what follows is the next pattern.
					val = r.operand()
					r.accept(",")
				} else {
					val = r.expr()
					if !r.accept(",") && !r.is("}") {
						panic(parseFail{})
					}
				}
				body := r.bind(pat, src, nil, al)
				vs := rsYield(val)
				if guard != nil {
					body = append(body, &stmt{K: sIf, E: guard, Body: vs, Line: al})
				} else {
					body = append(body, vs...)
				}
				arms = append(arms, &arm{Match: rsArmMatch(pat), Body: body})
			}) {
				r.p = start
				r.skipArm()
			}
			if r.p == start {
				r.next()
			}
		}
	})
	r.want("}")
	out := r.declare(tmp, nil, scrut, line)
	out = append(out, &stmt{K: sSwitch, E: src, Cases: arms, Line: line})
	return rsMkBlk(out, line)
}

func (r *rsParser) skipArm() {
	depth := 0
	for c := r.cur(); c.K != tEOF; c = r.cur() {
		if c.K == tOp {
			switch c.S {
			case "(", "[", "{":
				depth++
			case ")", "]", "}":
				if depth == 0 {
					return
				}
				depth--
			case ",":
				if depth == 0 {
					r.next()
					return
				}
			}
		}
		r.next()
	}
}

func (r *rsParser) loopExpr() *expr {
	c := r.next()
	line := c.Line
	s := &stmt{K: sLoop, Line: line}
	body := func() []*stmt {
		ss, tail := r.block()
		return append(ss, rsLower2(tail, rsDiscard)...)
	}
	switch c.S {
	case "loop":
		s.Body = body()
	case "while":
		if r.accept("let") {
			pat := r.pattern(true)
			r.want("=")
			var scrut *expr
			r.header(func() { scrut = r.binary(3) })
			tmp := r.temp()
			pre := r.declare(tmp, nil, scrut, line)
			pre = append(pre, r.bind(pat, &expr{K: eName, S: tmp, Line: line}, nil, line)...)
			s.E = &expr{K: eName, S: rsUnknown, Line: line}
			if r.accept("&&") {
				pre = append(pre, &stmt{K: sIf, E: &expr{K: eUnary, S: "!", X: r.cond(), Line: line}, Body: []*stmt{{K: sBreak, Line: line}}, Line: line})
			}
			s.Body = append(pre, body()...)
		} else {
			s.E = r.cond()
			s.Body = body()
		}
	case "for":
		pat := r.pattern(true)
		r.want("in")
		it := r.cond()
		e := &stmt{K: sEach, E: it, Line: line}
		if pat.k == 'n' && pat.at == nil {
			e.Name = pat.name
			e.Body = body()
		} else {
			e.Name = r.temp()
			e.Body = append(r.bind(pat, &expr{K: eName, S: e.Name, Line: line}, nil, line), body()...)
		}
		return rsMkBlk([]*stmt{e}, line)
	default:
		panic(parseFail{})
	}
	return rsMkBlk([]*stmt{s}, line)
}

// structLit reports a struct literal after a path: "Name {" followed by a
// field, "..", or "}".
func (r *rsParser) structLit(last string) bool {
	if r.noLit > 0 || !r.is("{") || last == "" || !(last[0] >= 'A' && last[0] <= 'Z') {
		return false
	}
	a, b := r.at(1), r.at(2)
	switch {
	case a.K == tOp && (a.S == "}" || a.S == ".." || a.S == "#"):
		return true
	case (a.K == tIdent && !strings.HasPrefix(a.S, "'") || a.K == tNum) && b.K == tOp && (b.S == ":" || b.S == "," || b.S == "}"):
		return true
	}
	return false
}

// pathExpr reads a path ("a::b::c", "Vec::<u8>::new", "<T as Tr>::f"),
// a macro call, or a struct literal.
func (r *rsParser) pathExpr() *expr {
	line := r.cur().Line
	var segs []string
	turbo := ""
	if r.is("<") {
		r.next()
		t := r.typeExpr()
		if r.accept("as") {
			r.typeExpr()
		}
		r.closeAngle()
		segs = append(segs, t.last())
	} else {
		r.accept("::")
		segs = append(segs, r.identAny())
	}
	for r.is("::") {
		if r.at(1).S == "<" {
			r.next()
			if args := r.typeArgs(); len(args) > 0 {
				turbo = r.tyName(args[0])
			}
			continue
		}
		if r.at(1).K != tIdent {
			break
		}
		r.next()
		segs = append(segs, r.identAny())
	}
	if r.is("!") && (r.at(1).S == "(" || r.at(1).S == "[" || r.at(1).S == "{") {
		return r.macro(segs, line)
	}
	for i, s := range segs {
		if s == "Self" && r.self != "" {
			segs[i] = r.self
		}
	}
	if r.structLit(segs[len(segs)-1]) {
		return r.structExpr(segs[len(segs)-1], line)
	}
	r.turbo = turbo
	return r.pathValue(segs, line)
}

// pathValue writes a path as names and fields. A path into this project's
// modules starts with the module's engine name ("rs:crate/db/users"); the
// part from the first capitalised segment on (a type or a constant) is
// fields of it.
func (r *rsParser) pathValue(segs []string, line int) *expr {
	if base, rest, ok := r.projRoot(segs); ok && len(rest) > 0 {
		u := len(rest) - 1
		for i, s := range rest {
			if s != "" && s[0] >= 'A' && s[0] <= 'Z' {
				u = i
				break
			}
		}
		k := rsModKey(r.crate, append(append([]string(nil), base...), rest[:u]...))
		r.imp[k] = k
		x := &expr{K: eName, S: k, Line: line}
		for _, s := range rest[u:] {
			x = &expr{K: eField, X: x, S: s, Line: line}
		}
		return x
	}
	x := &expr{K: eName, S: segs[0], Line: line}
	for _, s := range segs[1:] {
		x = &expr{K: eField, X: x, S: s, Line: line}
	}
	return x
}

func (r *rsParser) structExpr(typ string, line int) *expr {
	r.want("{")
	call := &expr{K: eCall, S: rsFnNew, L: []*expr{{K: eStr, S: typ, Line: line}}, Line: line}
	r.withLit(func() {
		for !r.is("}") && !r.eof() {
			r.attrs()
			if r.accept("..") {
				if !r.is("}") {
					call.L = append(call.L, &expr{K: eStr, S: "\x00rest", Line: line}, r.expr())
				}
				break
			}
			n := r.next()
			if n.K != tIdent && n.K != tNum {
				panic(parseFail{})
			}
			v := &expr{K: eName, S: n.S, Line: n.Line}
			if r.accept(":") {
				v = r.expr()
			}
			call.L = append(call.L, &expr{K: eStr, S: n.S, Line: n.Line}, v)
			if !r.accept(",") {
				break
			}
		}
	})
	r.want("}")
	return call
}

func (r *rsParser) args() []*expr {
	r.want("(")
	var args []*expr
	r.withLit(func() {
		for !r.is(")") && !r.eof() {
			args = append(args, r.expr())
			if !r.accept(",") {
				break
			}
		}
	})
	r.want(")")
	return args
}

// rsSame are methods whose result is their receiver for data flow.
var rsSame = map[string]bool{"clone": true, "to_owned": true, "to_string": true, "as_str": true, "as_ref": true, "as_mut": true, "borrow": true,
	"borrow_mut": true, "deref": true, "deref_mut": true, "into": true, "as_bytes": true, "to_vec": true, "as_slice": true, "into_owned": true,
	"unwrap": true, "unwrap_unchecked": true, "unwrap_or_default": true, "as_deref": true, "as_deref_mut": true, "iter": true, "into_iter": true,
	"iter_mut": true, "lock": true, "to_str": true, "to_string_lossy": true, "display": true, "into_inner": true, "get_ref": true, "into_string": true,
	"copied": true, "cloned": true, "as_os_str": true, "to_path_buf": true, "into_boxed_str": true, "into_bytes": true, "by_ref": true,
	"to_os_string": true, "into_os_string": true, "as_path": true, "into_path_buf": true, "unwrap_or_else_default": true}

// rsRename gives Rust methods the names the engine's checks know.
var rsRename = map[string]string{"starts_with": "startsWith", "ends_with": "endsWith", "contains_key": "containsKey", "to_lowercase": "toLowerCase",
	"to_ascii_lowercase": "toLowerCase", "to_uppercase": "toUpperCase", "to_ascii_uppercase": "toUpperCase", "eq_ignore_ascii_case": "equalsIgnoreCase",
	"is_empty": "isEmpty", "trim_start": "trim", "trim_end": "trim", "len": "length"}

var rsCharChecks = map[string]bool{"is_alphanumeric": true, "is_ascii_alphanumeric": true, "is_ascii_digit": true, "is_numeric": true,
	"is_alphabetic": true, "is_ascii_alphabetic": true, "is_ascii_hexdigit": true, "is_ascii_lowercase": true, "is_ascii_uppercase": true, "is_digit": true}

// rsCharCheck reports a predicate that lets through only letters, digits,
// "_" and "-".
func rsCharCheck(x *expr) bool {
	switch x.K {
	case eName, eField:
		return rsCharChecks[x.S]
	case eLambda:
		if len(x.Fn.Body) != 1 || x.Fn.Body[0].K != sReturn || len(x.Fn.Params) != 1 {
			return false
		}
		var ok func(e *expr, d int) bool
		ok = func(e *expr, d int) bool {
			if e == nil || d > 12 {
				return false
			}
			switch e.K {
			case eBin:
				switch e.S {
				case "||":
					return ok(e.X, d+1) && ok(e.Y, d+1)
				case "==":
					y := e.Y
					if y.K != eChar {
						y = e.X
					}
					return y.K == eChar && (y.S == "_" || y.S == "-")
				}
			case eCall:
				return rsCharChecks[e.S]
			}
			return false
		}
		return ok(x.Fn.Body[0].E, 0)
	}
	return false
}

// method builds a method call.
func (r *rsParser) method(x *expr, name string, args []*expr, turbo string, line int) *expr {
	if len(args) == 0 && rsSame[name] || name == "expect" && len(args) == 1 {
		return x
	}
	if name == "all" && len(args) == 1 && x.K == eCall && x.S == "chars" && len(x.L) == 0 && x.X != nil && rsCharCheck(args[0]) {
		return &expr{K: eCall, X: x.X, S: "isalnum", Line: line}
	}
	if n, ok := rsRename[name]; ok {
		name = n
	}
	return &expr{K: eCall, X: x, S: name, L: args, T: turbo, Line: line}
}

func (r *rsParser) call(fx *expr, args []*expr, line int, turbo string) *expr {
	c := &expr{K: eCall, L: args, Line: line, T: turbo}
	switch fx.K {
	case eName:
		c.S = fx.S
	case eField:
		c.X, c.S = fx.X, fx.S
	default:
		c.X = fx
	}
	return c
}

func (r *rsParser) postfix(x *expr) *expr {
	turbo := r.turbo
	r.turbo = ""
	for links := 0; ; links++ {
		if links > maxChain {
			panic(parseFail{})
		}
		c := r.cur()
		if c.K != tOp {
			return x
		}
		switch c.S {
		case "?":
			r.next()
		case ".":
			r.next()
			n := r.next()
			switch {
			case n.K == tNum:
				x = &expr{K: eIndex, X: x, Y: rsNum(n.S, n.Line), Line: n.Line}
			case n.K == tIdent && n.S == "await":
			case n.K == tIdent && !strings.HasPrefix(n.S, "'"):
				mt := ""
				if r.is("::") && r.at(1).S == "<" {
					r.next()
					if args := r.typeArgs(); len(args) > 0 {
						mt = r.tyName(args[0])
					}
				}
				if r.is("(") {
					x = r.method(x, n.S, r.args(), mt, n.Line)
				} else {
					x = &expr{K: eField, X: x, S: n.S, Line: n.Line}
				}
			default:
				panic(parseFail{})
			}
		case "(":
			line := x.Line
			args := r.args()
			x = r.call(x, args, line, turbo)
		case "[":
			r.next()
			var y *expr
			r.withLit(func() { y = r.expr() })
			r.want("]")
			x = &expr{K: eIndex, X: x, Y: y, Line: c.Line}
		default:
			return x
		}
		turbo = ""
	}
}

// ----------------------------------------------------------------- macros

var rsDropMacros = map[string]bool{"print": true, "println": true, "eprint": true, "eprintln": true, "info": true, "debug": true, "warn": true,
	"error": true, "trace": true, "log": true, "event": true, "assert": true, "assert_eq": true, "assert_ne": true, "debug_assert": true,
	"debug_assert_eq": true, "debug_assert_ne": true, "info_span": true, "debug_span": true, "error_span": true, "warn_span": true,
	"trace_span": true, "span": true, "instrument": true, "join": true, "try_join": true, "select": true, "pin": true, "pin_mut": true}

var rsStopMacros = map[string]bool{"panic": true, "unreachable": true, "todo": true, "unimplemented": true, "bail": true}

var rsQuietMacros = map[string]bool{"html": true, "rsx": true, "view": true, "include_str": true, "include_bytes": true, "env": true,
	"option_env": true, "stringify": true, "file": true, "line": true, "column": true, "module_path": true, "cfg": true, "thread_local": true,
	"lazy_static": true, "macro_rules": true, "include": true, "compile_error": true, "concat_idents": true, "global_asm": true, "asm": true}

func (r *rsParser) macro(segs []string, line int) *expr {
	name := segs[len(segs)-1]
	r.want("!")
	open := r.p
	end := r.matching(open)
	body := r.t[open+1 : end]
	r.p = end + 1
	s := r.sub(body, line)
	var out *expr
	if !s.try(func() { out = s.macroBody(name, segs, line) }) || out == nil {
		return &expr{K: eCall, S: rsFnDrop, Line: line}
	}
	return out
}

// macroArg is one argument of a format-like macro.
type rsMacroArg struct {
	name string
	x    *expr
}

// looseArgs reads a macro's comma-separated arguments: "name = value",
// "target: value" and tracing's "%x" and "?x" are all read as their value.
func (r *rsParser) looseArgs() []rsMacroArg {
	var out []rsMacroArg
	for !r.eof() {
		a := rsMacroArg{}
		c := r.cur()
		if c.K == tIdent && !strings.HasPrefix(c.S, "'") && (r.at(1).S == "=" || r.at(1).S == ":") && r.at(2).S != "=" {
			if r.at(1).S == "=" {
				a.name = c.S
			}
			r.next()
			r.next()
		}
		for c.K == tIdent && r.at(1).S == "." && r.at(2).K == tIdent && r.at(3).S == "=" {
			// tracing fields such as "user.id = x"
			r.p += 4
			c = r.cur()
		}
		r.accept("%")
		r.accept("?")
		a.x = r.expr()
		out = append(out, a)
		if !r.accept(",") {
			break
		}
	}
	if !r.eof() {
		panic(parseFail{})
	}
	return out
}

func rsExprs(as []rsMacroArg) []*expr {
	out := make([]*expr, 0, len(as))
	for _, a := range as {
		out = append(out, a.x)
	}
	return out
}

// rsFormatOf builds the text a format string and its arguments make.
func rsFormatOf(as []rsMacroArg, line int) *expr {
	var pos []*expr
	named := map[string]*expr{}
	fi := -1
	for i, a := range as {
		if a.name != "" {
			named[a.name] = a.x
			continue
		}
		if fi < 0 {
			fi = i
			continue
		}
		pos = append(pos, a.x)
	}
	if fi < 0 {
		return &expr{K: eStr, S: "", Line: line}
	}
	f := as[fi].x
	if f.K != eStr {
		all := append([]*expr{f}, pos...)
		for _, v := range named {
			all = append(all, v)
		}
		return &expr{K: eFormat, L: all, Line: line}
	}
	return rsFormat(f.S, pos, named, line)
}

// rsFormat writes a format string ("{} {0} {name} {x:?}") as the engine's
// format expression: literal parts and the values in their holes.
func rsFormat(s string, pos []*expr, named map[string]*expr, line int) *expr {
	var parts []*expr
	var lit strings.Builder
	flush := func() {
		if lit.Len() > 0 {
			parts = append(parts, &expr{K: eStr, S: lit.String(), Line: line})
			lit.Reset()
		}
	}
	next := 0
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '{' {
			if i+1 < len(s) && s[i+1] == '{' {
				lit.WriteByte('{')
				i++
				continue
			}
			j := strings.IndexByte(s[i:], '}')
			if j < 0 {
				lit.WriteString(s[i:])
				break
			}
			spec := s[i+1 : i+j]
			i += j
			arg := spec
			if k := strings.IndexByte(spec, ':'); k >= 0 {
				arg = spec[:k]
				if strings.Contains(spec[k:], ".*") {
					next++ // the precision is taken from the arguments
				}
			}
			arg = strings.TrimSpace(arg)
			var a *expr
			switch {
			case arg == "":
				if next < len(pos) {
					a = pos[next]
				}
				next++
			case arg[0] >= '0' && arg[0] <= '9':
				if n, err := strconv.Atoi(arg); err == nil && n < len(pos) {
					a = pos[n]
				}
			default:
				if v, ok := named[arg]; ok {
					a = v
				} else {
					a = &expr{K: eName, S: arg, Line: line}
				}
			}
			flush()
			if a != nil {
				parts = append(parts, a)
			}
			continue
		}
		if ch == '}' && i+1 < len(s) && s[i+1] == '}' {
			i++
		}
		lit.WriteByte(ch)
	}
	flush()
	switch {
	case len(parts) == 0:
		return &expr{K: eStr, S: "", Line: line}
	case len(parts) == 1 && parts[0].K == eStr:
		return parts[0]
	}
	return &expr{K: eFormat, L: parts, Line: line}
}

func (r *rsParser) macroBody(name string, segs []string, line int) *expr {
	sqlxQuery := strings.HasPrefix(name, "query") && (segs[0] == "sqlx" || strings.HasPrefix(r.imp[name], "sqlx."))
	switch {
	case sqlxQuery:
		return &expr{K: eCall, S: rsFnSafe, L: rsExprs(r.looseArgs()), Line: line}
	case name == "format" || name == "format_args" || name == "anyhow" || name == "eyre" || name == "format_err":
		return rsFormatOf(r.looseArgs(), line)
	case name == "write" || name == "writeln":
		as := r.looseArgs()
		if len(as) == 0 {
			return nil
		}
		return &expr{K: eCall, X: as[0].x, S: "write_fmt", L: []*expr{rsFormatOf(as[1:], line)}, Line: line}
	case name == "dbg":
		as := r.looseArgs()
		if len(as) == 1 {
			return as[0].x
		}
		return &expr{K: eCall, S: rsFnDrop, L: rsExprs(as), Line: line}
	case rsDropMacros[name]:
		as := r.looseArgs()
		var xs []*expr
		for _, a := range as {
			xs = append(xs, a.x)
		}
		return &expr{K: eCall, S: rsFnDrop, L: xs, Line: line}
	case rsStopMacros[name]:
		var v *expr
		if !r.eof() {
			v = rsFormatOf(r.looseArgs(), line)
		}
		return rsMkBlk([]*stmt{{K: sThrow, E: v, Line: line}}, line)
	case name == "vec":
		var xs []*expr
		for !r.eof() {
			xs = append(xs, r.expr())
			if r.accept(";") {
				r.expr()
				break
			}
			if !r.accept(",") {
				break
			}
		}
		if !r.eof() {
			panic(parseFail{})
		}
		return &expr{K: eList, L: xs, Line: line}
	case name == "json":
		if r.eof() {
			return &expr{K: eNull, Line: line}
		}
		return r.jsonVal()
	case name == "matches":
		x := r.expr()
		return &expr{K: eCall, S: rsFnBool, L: []*expr{x}, Line: line}
	case name == "concat":
		return &expr{K: eFormat, L: rsExprs(r.looseArgs()), Line: line}
	case name == "params" || name == "named_params":
		var xs []*expr
		for _, a := range r.looseArgs() {
			xs = append(xs, a.x)
		}
		return &expr{K: eList, L: xs, Line: line}
	case rsQuietMacros[name]:
		return &expr{K: eCall, S: rsFnDrop, Line: line}
	}
	return &expr{K: eCall, S: rsFnMacro, L: rsExprs(r.looseArgs()), Line: line}
}

// jsonVal reads a value of serde_json's json! macro.
func (r *rsParser) jsonVal() *expr {
	r.enter()
	defer r.leave()
	line := r.cur().Line
	switch {
	case r.is("{"):
		r.next()
		d := &expr{K: eDict, Line: line}
		for !r.is("}") && !r.eof() {
			var k *expr
			switch c := r.cur(); {
			case c.K == tStr:
				r.next()
				k = &expr{K: eStr, S: c.S, Line: c.Line}
			case c.K == tIdent && r.at(1).S == ":":
				r.next()
				k = &expr{K: eStr, S: c.S, Line: c.Line}
			default:
				k = r.binary(1)
			}
			r.want(":")
			d.L = append(d.L, k, r.jsonVal())
			if !r.accept(",") {
				break
			}
		}
		r.want("}")
		return d
	case r.is("["):
		r.next()
		l := &expr{K: eList, Line: line}
		for !r.is("]") && !r.eof() {
			l.L = append(l.L, r.jsonVal())
			if !r.accept(",") {
				break
			}
		}
		r.want("]")
		return l
	case r.is("null"):
		r.next()
		return &expr{K: eNull, Line: line}
	}
	var x *expr
	r.withLit(func() { x = r.expr() })
	return x
}
