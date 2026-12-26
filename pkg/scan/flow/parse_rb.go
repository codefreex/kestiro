// Copyright 2026 Codefreex. Licensed under the Apache License, Version 2.0.

package flow

import (
	"path"
	"strings"
)

// Annotations the Ruby parser leaves on a class.
const (
	rbSuperAnn = "\x00super" // the parent class as written ("ActionController.Base")
	rbPathAnn  = "\x00path"  // the full name of a class written "A::B"
)

// rbScope holds the local variables of a method, block or file. A block
// sees the variables of the code around it; a method does not.
type rbScope struct {
	vars map[string]bool
	up   *rbScope
}

func (s *rbScope) has(n string) bool {
	for ; s != nil; s = s.up {
		if s.vars[n] {
			return true
		}
	}
	return false
}

// rbBefore is a before_action of a controller.
type rbBefore struct {
	names        []string
	only, except map[string]bool
}

type rbParser struct {
	t       []rbTok
	p       int
	depth   int
	f       *file
	sc      *rbScope
	cls     *class
	static  bool // class << self, module_function
	priv    bool // after a bare private or protected
	loop    int  // loops open in the current method or block
	inBlock bool // next and break leave the block
	noDo    int  // a do here belongs to an enclosing call or loop
	def     *fn  // the method being read
	top     *[]*stmt
	sub     int
	ivars   *bool // the class being read writes instance variables
	befores *[]rbBefore
	skipped *int // statements that did not parse
}

func (y *rbParser) enter() {
	y.depth++
	if y.depth > maxParseDepth {
		panic(parseFail{})
	}
}
func (y *rbParser) leave()      { y.depth-- }
func (y *rbParser) cur() *rbTok { return &y.t[y.p] }
func (y *rbParser) at(k int) *rbTok {
	if y.p+k >= len(y.t) {
		return &y.t[len(y.t)-1]
	}
	return &y.t[y.p+k]
}
func (y *rbParser) next() *rbTok {
	t := &y.t[y.p]
	if y.p < len(y.t)-1 {
		y.p++
	}
	return t
}
func (y *rbParser) op(s string) bool { c := y.cur(); return c.K == rbOp && c.S == s }
func (y *rbParser) kw(s string) bool { c := y.cur(); return c.K == rbIdent && c.S == s }
func (y *rbParser) acceptOp(s string) bool {
	if y.op(s) {
		y.next()
		return true
	}
	return false
}
func (y *rbParser) acceptKw(s string) bool {
	if y.kw(s) {
		y.next()
		return true
	}
	return false
}
func (y *rbParser) wantOp(s string) {
	if !y.acceptOp(s) {
		panic(parseFail{})
	}
}
func (y *rbParser) wantKw(s string) {
	if !y.acceptKw(s) {
		panic(parseFail{})
	}
}
func (y *rbParser) nl() {
	for y.cur().K == rbNL {
		y.next()
	}
}
func (y *rbParser) try(f func()) bool {
	p, d, n, l, b := y.p, y.depth, y.noDo, y.loop, y.inBlock
	if guard(f) {
		return true
	}
	y.p, y.depth, y.noDo, y.loop, y.inBlock = p, d, n, l, b
	return false
}
func (y *rbParser) local(n string) bool { return y.sc.has(n) }

func parseRuby(path, src string) *file {
	f, _ := parseRubyCount(path, src)
	return f
}

// parseRubyCount also returns how many statements were skipped.
func parseRubyCount(path, src string) (*file, int) {
	f := &file{Path: path, Lang: "ruby", Imports: map[string]string{}}
	var top []*stmt
	skipped := 0
	y := &rbParser{t: lexRb(src, 1), f: f, sc: &rbScope{vars: map[string]bool{}}, top: &top, skipped: &skipped}
	body := y.stmts()
	f.Top = append(top, body...)
	return f, skipped
}

func (y *rbParser) skip() {
	if y.skipped != nil {
		*y.skipped++
	}
	y.skipStmt()
}

// atStop: a token no statement starts with, which ends a list of them.
func (y *rbParser) atStop() bool {
	c := y.cur()
	switch c.K {
	case rbEOF:
		return true
	case rbIdent:
		switch c.S {
		case "end", "else", "elsif", "when", "in", "rescue", "ensure", "then":
			return true
		}
	case rbOp:
		return c.S == "}" || c.S == ")" || c.S == "]"
	}
	return false
}

func (y *rbParser) boundary() bool {
	c := y.cur()
	return c.K == rbNL || c.K == rbEOF || y.atStop()
}

// stmts reads statements up to a token that ends the list. A statement that
// does not parse is skipped whole, with the blocks it opens.
func (y *rbParser) stmts() []*stmt {
	var out []*stmt
	for n := 0; ; n++ {
		y.nl()
		if y.atStop() {
			return out
		}
		start := y.p
		var got []*stmt
		ok := y.try(func() {
			got = y.stmt()
			if !y.boundary() {
				panic(parseFail{})
			}
		})
		if ok {
			out = append(out, got...)
		} else {
			y.p = start
			y.skip()
		}
		if y.p == start {
			y.next()
		}
	}
}

// prevValue reports whether the token before the current one ends a value.
func (y *rbParser) prevValue() bool {
	if y.p == 0 {
		return false
	}
	t := &y.t[y.p-1]
	switch t.K {
	case rbIdent:
		return !rbExprKw[t.S]
	case rbConst, rbIVar, rbCVar, rbGVar, rbNum, rbStr, rbXStr, rbRegex, rbSym, rbWords:
		return true
	case rbOp:
		return t.S == ")" || t.S == "]" || t.S == "}"
	}
	return false
}

func (y *rbParser) afterDot() bool {
	if y.p == 0 {
		return false
	}
	t := &y.t[y.p-1]
	return t.K == rbOp && (t.S == "." || t.S == "&." || t.S == "::")
}

// skipStmt moves past a statement that did not parse, counting the blocks
// it opens so that their "end" is not taken for the end of an outer one.
func (y *rbParser) skipStmt() {
	depth := 0
	loopDo := false
	for {
		c := y.cur()
		switch c.K {
		case rbEOF:
			return
		case rbNL:
			if depth <= 0 {
				y.next()
				return
			}
			loopDo = false
		case rbIdent:
			if y.afterDot() {
				break
			}
			switch c.S {
			case "def", "class", "module", "begin", "case":
				depth++
			case "do":
				if loopDo {
					loopDo = false
				} else {
					depth++
				}
			case "if", "unless", "while", "until", "for":
				if !y.prevValue() {
					depth++
					loopDo = c.S == "while" || c.S == "until" || c.S == "for"
				}
			case "end":
				if depth == 0 {
					return
				}
				depth--
			}
		case rbOp:
			switch c.S {
			case "{", "(", "[":
				depth++
			case "}", ")", "]":
				if depth == 0 {
					return
				}
				depth--
			}
		}
		y.next()
	}
}

func (y *rbParser) stmt() []*stmt {
	y.enter()
	defer y.leave()
	c := y.cur()
	if c.K == rbIdent && !y.local(c.S) {
		switch c.S {
		case "def":
			y.placeDef(y.defn())
			return nil
		case "class":
			y.class()
			return nil
		case "module":
			y.module()
			return nil
		case "alias":
			y.next()
			nw, old := rbAliasName(y.next()), rbAliasName(y.next())
			y.alias(nw, old)
			return nil
		case "undef":
			for !y.boundary() {
				y.next()
			}
			return nil
		case "BEGIN", "END":
			if y.at(1).K == rbOp && y.at(1).S == "{" {
				y.next()
				y.next()
				body := y.stmts()
				y.nl()
				y.wantOp("}")
				return body
			}
		}
	}
	s := y.core()
	return []*stmt{y.modifiers(s)}
}

func rbAliasName(t *rbTok) string {
	if t.K == rbGVar {
		return "$" + t.S
	}
	return t.S
}

// placeDef puts a method in its class, or a top-level function among the
// file's top-level statements, where every file can call it.
func (y *rbParser) placeDef(f *fn) {
	if y.cls != nil {
		f.Cls = y.cls
		f.Ctor = f.Name == "initialize" && !f.Static
		y.cls.Fns = append(y.cls.Fns, f)
		return
	}
	f.Cls = nil
	*y.top = append(*y.top, &stmt{K: sDef, Fn: f, Line: f.Line})
}

func (y *rbParser) alias(nw, old string) {
	if y.cls != nil {
		for _, f := range y.cls.Fns {
			if f.Name == old {
				g := *f
				g.Name = nw
				y.cls.Fns = append(y.cls.Fns, &g)
				return
			}
		}
		return
	}
	for _, s := range *y.top {
		if s.K == sDef && s.Fn.Name == old {
			g := *s.Fn
			g.Name = nw
			*y.top = append(*y.top, &stmt{K: sDef, Fn: &g, Line: s.Line})
			return
		}
	}
}

func (y *rbParser) modifiers(s *stmt) *stmt {
	for n := 0; n < 64; n++ {
		c := y.cur()
		if c.K != rbIdent {
			return s
		}
		line := c.Line
		switch c.S {
		case "if", "unless":
			y.next()
			cond := y.exprAndOr()
			if c.S == "unless" {
				cond = rbNot(cond)
			}
			s = &stmt{K: sIf, Line: line, E: cond, Body: []*stmt{s}}
		case "while", "until":
			y.next()
			cond := y.exprAndOr()
			if c.S == "until" {
				cond = rbNot(cond)
			}
			s = &stmt{K: sLoop, Line: line, E: cond, Body: []*stmt{s}, DoWhile: s.K == sBlock && s.Name == "\x00begin"}
		case "rescue":
			y.next()
			r := y.core()
			s = &stmt{K: sTry, Line: line, Body: []*stmt{s}, Cases: []*arm{{Body: []*stmt{r}}}}
		default:
			return s
		}
	}
	return s
}

// endOfValue: nothing follows that a return or a break could hand back.
func (y *rbParser) endOfValue() bool {
	c := y.cur()
	switch c.K {
	case rbNL, rbEOF:
		return true
	case rbIdent:
		switch c.S {
		case "if", "unless", "while", "until", "rescue", "and", "or", "then", "do", "end", "else", "elsif", "when", "in", "ensure":
			return true
		}
	case rbOp:
		switch c.S {
		case "}", ")", "]", ",", "=>", "?", ":":
			return true
		}
	}
	return false
}

func (y *rbParser) valueList() *expr {
	x := y.expr()
	if !y.op(",") {
		return x
	}
	l := &expr{K: eList, T: "List", L: []*expr{x}, Line: x.Line}
	for y.acceptOp(",") {
		y.nl()
		y.acceptOp("*")
		l.L = append(l.L, y.expr())
	}
	return l
}

func (y *rbParser) core() *stmt {
	c := y.cur()
	line := c.Line
	if c.K == rbIdent && !y.local(c.S) {
		switch c.S {
		case "if", "unless":
			y.next()
			return y.ifRest(c.S == "unless", line)
		case "while", "until":
			y.next()
			return y.whileRest(c.S == "until", line)
		case "for":
			y.next()
			return y.forRest(line)
		case "case":
			y.next()
			return y.caseRest(line)
		case "begin":
			y.next()
			body := y.body()
			y.wantKw("end")
			s := &stmt{K: sBlock, Name: "\x00begin", Line: line, Body: body}
			if y.op(".") || y.op("&.") {
				return &stmt{K: sExpr, E: y.postfix(rbValue(s, line)), Line: line}
			}
			return s
		case "return":
			y.next()
			var v *expr
			if !y.endOfValue() {
				v = y.valueList()
			}
			return &stmt{K: sReturn, E: v, Line: line}
		case "break", "next":
			y.next()
			var v *expr
			if !y.endOfValue() {
				v = y.valueList()
			}
			switch {
			case y.loop > 0 && c.S == "break":
				return &stmt{K: sBreak, Line: line}
			case y.loop > 0:
				return &stmt{K: sContinue, Line: line}
			case y.inBlock:
				return &stmt{K: sReturn, E: v, Line: line}
			}
			return &stmt{K: sBlock, Line: line}
		case "redo", "retry":
			y.next()
			return &stmt{K: sBlock, Line: line}
		case "raise", "fail":
			y.next()
			x := &expr{K: eCall, S: "raise", Line: line}
			y.args(x)
			var v *expr
			switch len(x.L) {
			case 0:
			case 1:
				v = x.L[0]
			default:
				v = &expr{K: eList, L: x.L, Line: line}
			}
			return &stmt{K: sThrow, E: v, Line: line}
		}
	}
	if s := y.massign(); s != nil {
		return s
	}
	x := y.exprAndOr()
	if s := rbEachLoop(x); s != nil {
		return s
	}
	if x.K == eCall && x.X == nil && len(x.L) > 0 && x.L[0].K == eStr {
		switch x.S {
		case "require", "require_relative", "load", "require_dependency":
			spec := x.L[0].S
			if x.S == "require_relative" && !strings.HasPrefix(spec, ".") {
				spec = "./" + spec
			}
			y.f.Imports["require:"+x.L[0].S] = relModule(y.f.Path, spec)
		}
	}
	return &stmt{K: sExpr, E: x, Line: line}
}

func (y *rbParser) ifRest(neg bool, line int) *stmt {
	cond := y.exprAndOr()
	if neg {
		cond = rbNot(cond)
	}
	y.acceptKw("then")
	s := &stmt{K: sIf, E: cond, Body: y.stmts(), Line: line}
	last := s
	for !neg && y.kw("elsif") {
		l := y.next().Line
		c := y.exprAndOr()
		y.acceptKw("then")
		n := &stmt{K: sIf, E: c, Body: y.stmts(), Line: l}
		last.Else = []*stmt{n}
		last = n
	}
	if y.acceptKw("else") {
		last.Else = y.stmts()
	}
	y.wantKw("end")
	return s
}

func (y *rbParser) whileRest(neg bool, line int) *stmt {
	y.noDo++
	cond := y.exprAndOr()
	y.noDo--
	if neg {
		cond = rbNot(cond)
	}
	y.acceptKw("do")
	y.loop++
	body := y.stmts()
	y.loop--
	y.wantKw("end")
	return &stmt{K: sLoop, E: cond, Body: body, Line: line}
}

func (y *rbParser) forRest(line int) *stmt {
	s := &stmt{K: sEach, Line: line}
	var names []*expr
	for {
		n := y.next()
		if n.K != rbIdent {
			panic(parseFail{})
		}
		y.sc.vars[n.S] = true
		names = append(names, &expr{K: eName, S: n.S, Line: n.Line})
		if !y.acceptOp(",") {
			break
		}
	}
	if len(names) == 1 {
		s.Name = names[0].S
	} else {
		s.X = &expr{K: eList, L: names, Line: line}
	}
	y.wantKw("in")
	y.noDo++
	s.E = y.exprAndOr()
	y.noDo--
	y.acceptKw("do")
	y.loop++
	s.Body = y.stmts()
	y.loop--
	y.wantKw("end")
	return s
}

func (y *rbParser) caseRest(line int) *stmt {
	var subj *expr
	if y.cur().K != rbNL {
		subj = y.exprAndOr()
	}
	y.nl()
	var arms []*arm
	for {
		if y.acceptKw("when") {
			a := &arm{}
			for {
				splat := y.acceptOp("*")
				m := y.ternary()
				if splat || m.T == "re" || m.K == eBin && m.S == ".." {
					m = &expr{K: eBad, Line: m.Line}
				}
				a.Match = append(a.Match, m)
				if !y.acceptOp(",") {
					break
				}
				y.nl()
			}
			y.acceptKw("then")
			a.Body = y.stmts()
			arms = append(arms, a)
			continue
		}
		if y.acceptKw("in") {
			a := &arm{Match: []*expr{{K: eBad, Line: line}}}
			a.Capture = y.pattern()
			y.acceptKw("then")
			a.Body = y.stmts()
			arms = append(arms, a)
			continue
		}
		if y.acceptKw("else") {
			arms = append(arms, &arm{Body: y.stmts()})
		}
		break
	}
	y.wantKw("end")
	if subj != nil {
		return &stmt{K: sSwitch, E: subj, Cases: arms, Line: line}
	}
	// case with no subject: a chain of ifs.
	var head, last *stmt
	for _, a := range arms {
		if a.Match == nil {
			if last == nil {
				return &stmt{K: sBlock, Body: a.Body, Line: line}
			}
			last.Else = a.Body
			break
		}
		cond := a.Match[0]
		for _, m := range a.Match[1:] {
			cond = &expr{K: eBin, S: "||", X: cond, Y: m, Line: m.Line}
		}
		n := &stmt{K: sIf, E: cond, Body: a.Body, Line: cond.Line}
		if last == nil {
			head = n
		} else {
			last.Else = []*stmt{n}
		}
		last = n
	}
	if head == nil {
		return &stmt{K: sBlock, Line: line}
	}
	return head
}

// pattern skips a pattern of "case ... in", declaring the names it binds.
// A pattern that is one name binds the whole value to it.
func (y *rbParser) pattern() string {
	if c := y.cur(); c.K == rbIdent && !rbExprKw[c.S] && (y.at(1).K == rbNL || y.at(1).K == rbIdent && (y.at(1).S == "then" || y.at(1).S == "if")) {
		y.next()
		y.sc.vars[c.S] = true
		y.skipGuard()
		return c.S
	}
	depth := 0
	for {
		c := y.cur()
		if c.K == rbEOF || depth == 0 && (c.K == rbNL || c.K == rbIdent && (c.S == "then" || c.S == "if" || c.S == "unless")) {
			break
		}
		switch {
		case c.K == rbOp && (c.S == "(" || c.S == "[" || c.S == "{"):
			depth++
		case c.K == rbOp && (c.S == ")" || c.S == "]" || c.S == "}"):
			depth--
		case c.K == rbIdent && !rbExprKw[c.S] && !rbValueKw[c.S] && !y.afterDot():
			y.sc.vars[c.S] = true
		case c.K == rbLabel && (y.at(1).S == "," || y.at(1).S == "}" || y.at(1).K == rbNL):
			y.sc.vars[c.S] = true
		}
		y.next()
	}
	y.skipGuard()
	return ""
}

func (y *rbParser) skipGuard() {
	if y.kw("if") || y.kw("unless") {
		y.next()
		y.exprAndOr()
	}
}

// massign reads "a, b = x" and "a, b = 1, 2".
func (y *rbParser) massign() *stmt {
	comma := false
	depth := 0
	for k := 0; k < 400; k++ {
		t := y.at(k)
		if t.K == rbEOF || t.K == rbNL && depth == 0 {
			return nil
		}
		if t.K == rbIdent && depth == 0 && (t.S == "if" || t.S == "unless" || t.S == "do" || t.S == "while" || t.S == "until" || t.S == "and" || t.S == "or") {
			return nil
		}
		if t.K != rbOp {
			continue
		}
		switch t.S {
		case "(", "[", "{":
			depth++
		case ")", "]", "}":
			depth--
		case ",":
			if depth == 0 {
				comma = true
			}
		case "=":
			if depth == 0 {
				if !comma {
					return nil
				}
				k = 400
			}
		}
	}
	if !comma {
		return nil
	}
	var s *stmt
	start := y.p
	if !y.try(func() { s = y.massignRest() }) {
		y.p = start
		return nil
	}
	return s
}

func (y *rbParser) massignRest() *stmt {
	line := y.cur().Line
	var targets []*expr
	for {
		y.acceptOp("*")
		var t *expr
		if y.acceptOp("(") {
			var in []*expr
			for !y.op(")") {
				y.acceptOp("*")
				x := y.target(y.postfix(y.primary()))
				if x == nil {
					panic(parseFail{})
				}
				in = append(in, x)
				if !y.acceptOp(",") {
					break
				}
			}
			y.wantOp(")")
			t = &expr{K: eList, L: in, Line: line}
		} else {
			t = y.target(y.postfix(y.primary()))
		}
		if t == nil {
			panic(parseFail{})
		}
		targets = append(targets, t)
		if !y.acceptOp(",") || y.op("=") {
			break
		}
	}
	y.wantOp("=")
	for _, t := range targets {
		y.declare(t)
	}
	y.nl()
	var rhs []*expr
	for {
		y.acceptOp("*")
		rhs = append(rhs, y.expr())
		if !y.acceptOp(",") {
			break
		}
		y.nl()
	}
	v := rhs[0]
	if len(rhs) > 1 {
		v = &expr{K: eList, T: "List", L: rhs, Line: line}
	}
	return &stmt{K: sExpr, Line: line, E: &expr{K: eAssign, S: "=", X: &expr{K: eList, L: targets, Line: line}, Y: v, Line: line}}
}

// target turns an expression into something that can be assigned to: a new
// local, an attribute ("obj.name = v" writes the attribute), an index.
func (y *rbParser) target(x *expr) *expr {
	switch x.K {
	case eName:
		if x.S == "this" || x.S == "&" {
			return nil
		}
		return x
	case eField, eIndex:
		return x
	case eCall:
		if x.I == 0 && len(x.L) == 0 && x.S != "" && !strings.HasSuffix(x.S, "?") && !strings.HasPrefix(x.S, "\x00") {
			if x.X == nil {
				if !rbLowerName(x.S) {
					return nil
				}
				return &expr{K: eName, S: x.S, Line: x.Line}
			}
			return &expr{K: eField, X: x.X, S: x.S, Line: x.Line}
		}
	}
	return nil
}

func rbLowerName(s string) bool {
	return s != "" && (s[0] == '_' || s[0] >= 'a' && s[0] <= 'z' || s[0] >= 0x80)
}

func (y *rbParser) declare(t *expr) {
	switch t.K {
	case eName:
		if rbLowerName(t.S) {
			y.sc.vars[t.S] = true
		}
	case eField:
		if t.X != nil && t.X.K == eName && t.X.S == "this" && y.ivars != nil {
			*y.ivars = true
		}
	case eList:
		for _, x := range t.L {
			y.declare(x)
		}
	}
}

func rbNot(x *expr) *expr { return &expr{K: eUnary, S: "!", X: x, Line: x.Line} }

func rbThis(line int) *expr { return &expr{K: eName, S: "this", Line: line} }

func rbAddArg(x *expr, kw string, v *expr) {
	for len(x.Kw) < len(x.L) {
		x.Kw = append(x.Kw, "")
	}
	x.L = append(x.L, v)
	x.Kw = append(x.Kw, kw)
}

// rbValue makes a statement usable as a value ("x = if a then b else c
// end"): the statement runs as the only arm of a switch, and its last
// expressions are the switch's value.
func rbValue(s *stmt, line int) *expr {
	body := []*stmt{s}
	rbTail(body, true)
	sw := &stmt{K: sSwitch, Line: line, E: &expr{K: eNull, Line: line}, Cases: []*arm{{Body: body}}}
	return &expr{K: eSwitch, St: sw, Line: line}
}

// rbTail makes the last expression of a body its value: Ruby methods and
// blocks return it.
func rbTail(ss []*stmt, yield bool) {
	if len(ss) == 0 {
		return
	}
	i := len(ss) - 1
	switch s := ss[i]; s.K {
	case sExpr:
		k := sReturn
		if yield {
			k = sYield
		}
		ss[i] = &stmt{K: k, E: s.E, Line: s.Line}
	case sIf:
		rbTail(s.Body, yield)
		rbTail(s.Else, yield)
	case sSwitch:
		for _, a := range s.Cases {
			rbTail(a.Body, yield)
		}
	case sTry:
		rbTail(s.Body, yield)
		for _, a := range s.Cases {
			rbTail(a.Body, yield)
		}
	case sBlock:
		rbTail(s.Body, yield)
	}
}

// ------------------------------------------------------------ expressions

func (y *rbParser) exprAndOr() *expr {
	y.enter()
	defer y.leave()
	x := y.exprNot()
	for links := 0; ; links++ {
		if links > maxChain {
			panic(parseFail{})
		}
		op := ""
		if y.kw("and") {
			op = "&&"
		} else if y.kw("or") {
			op = "||"
		} else {
			return x
		}
		y.next()
		y.nl()
		x = &expr{K: eBin, S: op, X: x, Y: y.exprNot(), Line: x.Line}
	}
}

func (y *rbParser) exprNot() *expr {
	if y.kw("not") {
		line := y.next().Line
		return &expr{K: eUnary, S: "!", X: y.exprNot(), Line: line}
	}
	return y.expr()
}

func (y *rbParser) expr() *expr {
	y.enter()
	defer y.leave()
	x := y.ternary()
	c := y.cur()
	if c.K != rbOp {
		return x
	}
	switch c.S {
	case "=", "+=", "-=", "*=", "/=", "%=", "**=", "|=", "&=", "^=", "<<=", ">>=", "||=", "&&=":
	default:
		return x
	}
	t := y.target(x)
	if t == nil {
		return x
	}
	op := c.S
	y.next()
	y.nl()
	y.declare(t)
	r := y.expr()
	switch op {
	case "=":
		return &expr{K: eAssign, S: "=", X: t, Y: r, Line: x.Line}
	case "||=", "&&=":
		return &expr{K: eAssign, S: "=", X: t, Y: &expr{K: eBin, S: op[:2], X: t, Y: r, Line: x.Line}, Line: x.Line}
	case "<<=":
		op = "+="
	}
	return &expr{K: eAssign, S: op, X: t, Y: r, Line: x.Line}
}

func (y *rbParser) ternary() *expr {
	y.enter()
	defer y.leave()
	x := y.rng()
	if !y.op("?") {
		return x
	}
	line := y.next().Line
	y.nl()
	var a *expr
	if c := y.cur(); c.K == rbLabel { // "c ? a: b" reads "a:" as a label
		y.next()
		a = y.nameExpr(c.S, c.Line)
	} else {
		a = y.ternary()
		y.nl()
		if c := y.cur(); c.K == rbSym && !y.acceptOp(":") { // "c ? a :b"
			y.next()
			return &expr{K: eCond, X: x, Y: a, Z: y.postfix(y.nameExpr(c.S, c.Line)), Line: line}
		} else if !y.acceptOp(":") {
			panic(parseFail{})
		}
	}
	y.nl()
	return &expr{K: eCond, X: x, Y: a, Z: y.ternary(), Line: line}
}

func (y *rbParser) nameExpr(name string, line int) *expr {
	if y.local(name) {
		return &expr{K: eName, S: name, Line: line}
	}
	return &expr{K: eCall, S: name, Line: line}
}

func (y *rbParser) rng() *expr {
	x := y.binary(1)
	if y.op("..") || y.op("...") {
		line := y.next().Line
		var r *expr
		if y.endOfValue() {
			r = &expr{K: eNull, Line: line}
		} else {
			r = y.binary(1)
		}
		return &expr{K: eBin, S: "..", X: x, Y: r, Line: line}
	}
	return x
}

var rbPrec = map[string]int{"||": 1, "&&": 2, "<=>": 4, "==": 4, "===": 4, "!=": 4, "=~": 4, "!~": 4, "<": 5, "<=": 5, ">": 5, ">=": 5,
	"|": 6, "^": 6, "&": 7, "<<": 8, ">>": 8, "+": 9, "-": 9, "*": 10, "/": 10, "%": 10, "**": 12}

func (y *rbParser) binary(least int) *expr {
	y.enter()
	defer y.leave()
	x := y.unary()
	for links := 0; ; links++ {
		if links > maxChain {
			panic(parseFail{})
		}
		c := y.cur()
		if c.K != rbOp {
			return x
		}
		pr, ok := rbPrec[c.S]
		if !ok || pr < least {
			return x
		}
		op := c.S
		y.next()
		y.nl()
		r := pr + 1
		if op == "**" {
			r = pr
		}
		x = rbBin(op, x, y.binary(r), c.Line)
	}
}

func rbBin(op string, a, b *expr, line int) *expr {
	switch op {
	case "===":
		op = "=="
	case "=~":
		return rbMatch(a, b, line)
	case "!~":
		return rbNot(rbMatch(a, b, line))
	case "<<":
		// s << x appends: text joins, a list gains an item.
		if a.K == eAssign && a.S == "+=" {
			return &expr{K: eAssign, S: "+=", X: a.X, Y: &expr{K: eBin, S: "+", X: a.Y, Y: b, Line: line}, Line: line}
		}
		if a.K == eName && a.S != "this" || a.K == eField || a.K == eIndex {
			return &expr{K: eAssign, S: "+=", X: a, Y: b, Line: line}
		}
		return &expr{K: eCall, X: a, S: "<<", L: []*expr{b}, Kw: []string{""}, I: 1, Line: line}
	}
	return &expr{K: eBin, S: op, X: a, Y: b, Line: line}
}

// rbMatch writes "x =~ /re/" and "/re/ =~ x" as x.match(re), which the
// evaluator knows as a check.
func rbMatch(a, b *expr, line int) *expr {
	if a.T == "re" && b.T != "re" {
		a, b = b, a
	}
	return rbFix(&expr{K: eCall, X: a, S: "match", L: []*expr{b}, Kw: []string{""}, I: 1, Line: line})
}

func (y *rbParser) unary() *expr {
	y.enter()
	defer y.leave()
	c := y.cur()
	line := c.Line
	if c.K == rbOp {
		switch c.S {
		case "!":
			y.next()
			return &expr{K: eUnary, S: "!", X: y.unary(), Line: line}
		case "-":
			y.next()
			if n := y.cur(); n.K == rbNum && !n.Sp {
				y.next()
				return y.postfix(numExpr("-"+n.S, line))
			}
			return &expr{K: eUnary, S: "-", X: y.unary(), Line: line}
		case "+", "*", "**", "&":
			y.next()
			return y.unary()
		case "~":
			y.next()
			return &expr{K: eUnary, S: "~", X: y.unary(), Line: line}
		case "..", "...":
			y.next()
			return &expr{K: eBin, S: "..", X: &expr{K: eNull, Line: line}, Y: y.binary(1), Line: line}
		}
	}
	if c.K == rbIdent && !y.local(c.S) {
		switch c.S {
		case "not":
			y.next()
			return &expr{K: eUnary, S: "!", X: y.unary(), Line: line}
		case "defined?":
			y.next()
			var a *expr
			if y.op("(") {
				y.next()
				y.nl()
				a = y.exprAndOr()
				y.nl()
				y.wantOp(")")
			} else {
				a = y.unary()
			}
			return &expr{K: eCall, S: "defined?", L: []*expr{a}, Kw: []string{""}, I: 1, Line: line}
		}
	}
	return y.postfix(y.primary())
}

func (y *rbParser) primary() *expr {
	y.enter()
	defer y.leave()
	c := y.next()
	line := c.Line
	switch c.K {
	case rbNum:
		return numExpr(strings.TrimRight(c.S, "ri"), line)
	case rbStr:
		parts := append([]rbPart(nil), c.Parts...)
		for y.cur().K == rbStr {
			parts = append(parts, y.next().Parts...)
		}
		return y.strExpr(parts, line)
	case rbXStr:
		return &expr{K: eCall, S: "\x00sh", L: []*expr{y.strExpr(c.Parts, line)}, Kw: []string{""}, I: 1, Line: line}
	case rbRegex:
		x := y.strExpr(c.Parts, line)
		if x.K == eStr {
			x = &expr{K: eStr, S: x.S, Line: line}
		}
		x.T = "re"
		return x
	case rbSym:
		if c.Parts != nil {
			x := y.strExpr(c.Parts, line)
			if x.K == eStr {
				x.T = "sym"
			}
			return x
		}
		return &expr{K: eStr, S: c.S, T: "sym", Line: line}
	case rbWords:
		l := &expr{K: eList, T: "List", Line: line}
		for _, w := range c.Words {
			l.L = append(l.L, &expr{K: eStr, S: w, Line: line})
		}
		return l
	case rbIVar:
		return &expr{K: eField, X: rbThis(line), S: c.S, Line: line}
	case rbCVar:
		return &expr{K: eField, X: rbThis(line), S: "@" + c.S, Line: line}
	case rbGVar:
		return &expr{K: eName, S: "$" + c.S, Line: line}
	case rbConst:
		if y.op("(") && !y.cur().Sp { // Integer(x), URI(x)
			x := &expr{K: eCall, S: c.S, Line: line}
			y.args(x)
			return x
		}
		return &expr{K: eName, S: c.S, Line: line}
	case rbIdent:
		return y.identExpr(c)
	case rbOp:
		switch c.S {
		case "(":
			y.nl()
			if y.acceptOp(")") {
				return &expr{K: eNull, Line: line}
			}
			save := y.noDo
			y.noDo = 0
			ss := y.stmts()
			y.noDo = save
			y.nl()
			y.wantOp(")")
			if len(ss) == 1 && ss[0].K == sExpr {
				return ss[0].E
			}
			if len(ss) == 0 {
				return &expr{K: eNull, Line: line}
			}
			return rbValue(&stmt{K: sBlock, Body: ss, Line: line}, line)
		case "[":
			return y.arrayLit(line)
		case "{":
			return y.hashLit(line)
		case "->":
			return y.lambdaLit(line)
		case "::":
			if n := y.next(); n.K == rbConst {
				return &expr{K: eName, S: n.S, Line: n.Line}
			}
		}
	}
	panic(parseFail{})
}

func (y *rbParser) identExpr(c *rbTok) *expr {
	line := c.Line
	name := c.S
	if y.local(name) && !(y.op("(") && !y.cur().Sp) {
		return &expr{K: eName, S: name, Line: line}
	}
	switch name {
	case "nil":
		return &expr{K: eNull, Line: line}
	case "true", "false":
		x := &expr{K: eBool, Line: line}
		if name == "true" {
			x.I = 1
		}
		return x
	case "self":
		return rbThis(line)
	case "__FILE__":
		return &expr{K: eStr, S: y.f.Path, Line: line}
	case "__dir__":
		return &expr{K: eStr, S: path.Dir(y.f.Path), Line: line}
	case "__method__":
		x := &expr{K: eStr, T: "sym", Line: line}
		if y.def != nil {
			x.S = y.def.Name
		}
		return x
	case "__LINE__":
		return &expr{K: eNum, I: int64(line), Line: line}
	case "if", "unless", "while", "until", "case", "for", "begin":
		y.p--
		return rbValue(y.core(), line)
	case "def":
		y.p--
		f := y.defn()
		y.placeDef(f)
		return &expr{K: eStr, S: f.Name, T: "sym", Line: line}
	case "lambda", "proc":
		if y.op("{") || y.kw("do") && y.noDo == 0 {
			return y.block(false)
		}
	case "yield":
		x := &expr{K: eCall, X: &expr{K: eName, S: "&", Line: line}, Line: line, I: 1}
		y.args(x)
		return x
	case "super":
		x := &expr{K: eCall, S: "\x00super", Line: line, I: 1}
		if !y.args(x) && y.def != nil {
			// A bare super passes the method's own arguments on.
			for _, p := range y.def.Params {
				if p.Name != "&" && p.Name != "*" && p.Name != "**" && p.Name != "..." {
					rbAddArg(x, "", &expr{K: eName, S: p.Name, Line: line})
				}
			}
		}
		return x
	case "return", "break", "next", "redo", "retry":
		if !y.endOfValue() {
			return y.expr()
		}
		return &expr{K: eNull, Line: line}
	case "then", "end", "else", "elsif", "when", "do", "and", "or", "rescue", "ensure", "in", "class", "module", "alias", "undef", "not":
		panic(parseFail{})
	}
	x := &expr{K: eCall, S: name, Line: line}
	y.args(x)
	return x
}

// args reads the arguments of a call, in parentheses or not.
func (y *rbParser) args(x *expr) bool {
	c := y.cur()
	if c.K == rbOp && c.S == "(" && !c.Sp {
		y.next()
		y.argList(x, ")")
		y.nl()
		y.wantOp(")")
		x.I = 1
		return true
	}
	if y.cmdArgStart() {
		y.noDo++
		defer func() { y.noDo-- }()
		y.argList(x, "")
		x.I = 1
		return true
	}
	return false
}

// cmdArgStart: after a method name and a space, a token that starts an
// argument ("puts x", "render json: x", "foo -1", "foo *args").
func (y *rbParser) cmdArgStart() bool {
	c := y.cur()
	if !c.Sp {
		return false
	}
	switch c.K {
	case rbIdent:
		switch c.S {
		case "if", "unless", "while", "until", "and", "or", "then", "do", "end", "else", "elsif", "when", "in", "rescue", "ensure":
			return false
		}
		return true
	case rbConst, rbIVar, rbCVar, rbGVar, rbNum, rbStr, rbXStr, rbRegex, rbSym, rbWords, rbLabel:
		return true
	case rbOp:
		n := y.at(1)
		switch c.S {
		case "[", "->", "(":
			return true
		case "-", "*", "&", "**", "::", "!", "~":
			return !n.Sp && n.K != rbNL && n.K != rbEOF
		}
	}
	return false
}

func (y *rbParser) argValue() *expr { return y.expr() }

func (y *rbParser) argList(x *expr, end string) {
	save := y.noDo
	if end != "" {
		y.noDo = 0
	}
	defer func() { y.noDo = save }()
	var hash *expr
	closed := func() bool { return end != "" && y.op(end) }
	for {
		if end != "" {
			y.nl()
			if closed() {
				return
			}
		}
		c := y.cur()
		line := c.Line
		switch {
		case c.K == rbLabel:
			y.next()
			var v *expr
			if y.op(",") || closed() || y.cur().K == rbNL || end == "" && y.endOfValue() {
				v = y.nameExpr(c.S, line) // f(x:) passes x
			} else {
				y.nl()
				v = y.argValue()
			}
			rbAddArg(x, c.S, v)
		case c.K == rbOp && (c.S == "*" || c.S == "**"):
			y.next()
			if !y.op(",") && !closed() && !y.endOfValue() {
				kw := ""
				if c.S == "**" {
					kw = "**"
				}
				rbAddArg(x, kw, y.argValue())
			}
		case c.K == rbOp && c.S == "&":
			y.next()
			if y.op(",") || closed() || y.endOfValue() {
				rbAddArg(x, "&", &expr{K: eName, S: "&", Line: line})
			} else {
				rbAddArg(x, "&", y.argValue())
			}
		case c.K == rbOp && c.S == "...":
			y.next()
		default:
			v := y.argValue()
			if y.acceptOp("=>") {
				y.nl()
				w := y.argValue()
				if v.K == eStr && v.S != "" {
					rbAddArg(x, v.S, w)
				} else {
					if hash == nil {
						hash = &expr{K: eDict, Line: line}
						rbAddArg(x, "", hash)
					}
					hash.L = append(hash.L, v, w)
				}
			} else {
				rbAddArg(x, "", v)
			}
		}
		if !y.acceptOp(",") {
			return
		}
		y.nl()
	}
}

func (y *rbParser) postfix(x *expr) *expr {
	for links := 0; ; links++ {
		if links > maxChain {
			panic(parseFail{})
		}
		c := y.cur()
		switch {
		case c.K == rbOp && (c.S == "." || c.S == "&."):
			y.next()
			y.nl()
			n := y.next()
			name := ""
			switch n.K {
			case rbIdent, rbConst:
				name = n.S
			case rbOp:
				if n.S == "(" { // f.(x)
					y.p--
					name = "call"
				} else {
					name = n.S
				}
			default:
				panic(parseFail{})
			}
			call := &expr{K: eCall, X: x, S: rbMethodName(name), Line: n.Line}
			y.args(call)
			x = rbFix(call)
		case c.K == rbOp && c.S == "::":
			y.next()
			n := y.next()
			if n.K == rbConst && !(y.op("(") && !y.cur().Sp) {
				x = &expr{K: eField, X: x, S: n.S, Line: n.Line}
				continue
			}
			if n.K != rbIdent && n.K != rbConst {
				panic(parseFail{})
			}
			call := &expr{K: eCall, X: x, S: rbMethodName(n.S), Line: n.Line}
			y.args(call)
			x = rbFix(call)
		case c.K == rbOp && c.S == "[":
			y.next()
			save := y.noDo
			y.noDo = 0
			y.nl()
			ix := &expr{K: eIndex, X: x, Line: c.Line}
			if y.op("]") {
				ix.Y = &expr{K: eNull, Line: c.Line}
			} else {
				ix.Y = y.argValue()
				for y.acceptOp(",") {
					y.nl()
					y.argValue()
				}
			}
			y.nl()
			y.noDo = save
			y.wantOp("]")
			x = ix
		case c.K == rbOp && c.S == "{" && x.K == eCall, c.K == rbIdent && c.S == "do" && y.noDo == 0 && x.K == eCall:
			rbAddArg(x, "&", y.block(x.X != nil && rbEachNames[x.S] && len(x.L) == 0))
			x.I = 1
		default:
			return x
		}
	}
}

// rbMethodName maps Ruby method names onto the names the evaluator knows
// checks by.
func rbMethodName(n string) string {
	switch n {
	case "include?", "member?":
		return "contains"
	case "start_with?":
		return "startswith"
	case "end_with?":
		return "endswith"
	case "match?":
		return "match"
	case "key?", "has_key?":
		return "containsKey"
	case "eql?", "equal?":
		return "equals"
	}
	return n
}

// rbFix rewrites checks into the evaluator's shapes: "x.in?(list)" is
// list.contains(x), and a pattern match reads its pattern as anchored only
// when it really is.
func rbFix(x *expr) *expr {
	switch x.S {
	case "in?":
		if len(x.L) == 1 && x.X != nil {
			return &expr{K: eCall, X: x.L[0], S: "contains", L: []*expr{x.X}, Kw: []string{""}, I: 1, Line: x.Line}
		}
	case "match":
		if x.X != nil && x.X.T == "re" && len(x.L) == 1 && x.L[0].T != "re" {
			x = &expr{K: eCall, X: x.L[0], S: "match", L: []*expr{x.X}, Kw: []string{""}, I: 1, Line: x.Line}
		}
		if len(x.L) == 1 && x.L[0].K == eStr && x.L[0].T == "re" {
			p := *x.L[0]
			p.S = rbAnchored(p.S)
			x.L = []*expr{&p}
		}
	}
	return x
}

// rbAnchored gives the pattern a check is judged by. Only \A...\z holds the
// whole text; ^ and $ hold one line of it, and an unanchored pattern holds
// nothing, so those are marked so that no check trusts them.
func rbAnchored(p string) string {
	if strings.HasPrefix(p, `\A`) && (strings.HasSuffix(p, `\z`) || strings.HasSuffix(p, `\Z`)) && len(p) >= 4 {
		return "^" + p[2:len(p)-2] + "$"
	}
	return "(?m)" + p
}

// rbEachNames are iterations whose block, at statement level, is read as
// the body of a loop: then what it assigns stays assigned after it.
var rbEachNames = map[string]bool{"each": true, "each_with_index": true, "each_pair": true, "each_value": true, "each_key": true, "each_line": true,
	"each_char": true, "reverse_each": true, "find_each": true, "times": true, "each_entry": true, "each_index": true}

// rbEachBlock names a block read as a loop body.
const rbEachBlock = "\x00each"

// block reads { |x| ... } or do |x| ... end as a closure. A block of an
// iteration (loop) keeps next and break as loop statements.
func (y *rbParser) block(loop bool) *expr {
	open := y.next()
	brace := open.S == "{"
	f := &fn{Name: "<lambda>", File: y.f, Line: open.Line, Public: true}
	sc, outer, inBlock, noDo := y.sc, y.loop, y.inBlock, y.noDo
	defer func() { y.sc, y.loop, y.inBlock, y.noDo = sc, outer, inBlock, noDo }()
	y.sc = &rbScope{vars: map[string]bool{}, up: sc}
	y.loop, y.inBlock, y.noDo = 0, true, 0
	if loop {
		y.loop, f.Name = 1, rbEachBlock
	}
	y.nl()
	if y.acceptOp("||") {
	} else if y.acceptOp("|") {
		f.Params = y.blockParams()
	}
	if len(f.Params) == 0 {
		f.Params = []param{{Name: "_1"}}
		y.sc.vars["_1"] = true
	}
	var body []*stmt
	if brace {
		body = y.stmts()
		y.nl()
		y.wantOp("}")
	} else {
		body = y.body()
		y.wantKw("end")
	}
	if !loop {
		rbTail(body, false)
	}
	f.Body = body
	f.End = y.t[max(0, y.p-1)].Line
	return &expr{K: eLambda, Fn: f, Line: open.Line}
}

// rbEachLoop turns "list.each do |x| ... end" written as a statement into
// a loop over the list.
func rbEachLoop(x *expr) *stmt {
	if x.K != eCall || x.X == nil || !rbEachNames[x.S] || len(x.L) != 1 || len(x.Kw) != 1 || x.Kw[0] != "&" || x.L[0].K != eLambda || x.L[0].Fn.Name != rbEachBlock {
		return nil
	}
	f := x.L[0].Fn
	s := &stmt{K: sEach, Line: x.Line, E: x.X, Body: f.Body}
	if len(f.Params) == 1 {
		s.Name = f.Params[0].Name
	} else {
		l := &expr{K: eList, Line: x.Line}
		for _, p := range f.Params {
			l.L = append(l.L, &expr{K: eName, S: p.Name, Line: x.Line})
		}
		s.X = l
	}
	return s
}

func (y *rbParser) blockParams() []param {
	var ps []param
	for !y.op("|") {
		c := y.cur()
		name := ""
		switch {
		case c.K == rbNL: // ";" starts the block's own locals
			for !y.op("|") && y.cur().K != rbEOF {
				y.next()
			}
			continue
		case c.K == rbOp && (c.S == "*" || c.S == "**" || c.S == "&"):
			y.next()
			if y.cur().K == rbIdent {
				name = y.next().S
			}
		case c.K == rbOp && c.S == "(":
			y.next()
			for !y.op(")") {
				y.acceptOp("*")
				if n := y.next(); n.K == rbIdent {
					y.sc.vars[n.S] = true
					ps = append(ps, param{Name: n.S})
				} else {
					panic(parseFail{})
				}
				if !y.acceptOp(",") {
					break
				}
			}
			y.wantOp(")")
		case c.K == rbLabel:
			y.next()
			name = c.S
			if !y.op(",") && !y.op("|") {
				y.unary()
			}
		case c.K == rbIdent:
			y.next()
			name = c.S
			if y.acceptOp("=") {
				y.unary()
			}
		default:
			panic(parseFail{})
		}
		if name != "" {
			y.sc.vars[name] = true
			ps = append(ps, param{Name: name})
		}
		if !y.acceptOp(",") {
			break
		}
	}
	y.wantOp("|")
	return ps
}

// body reads statements up to "end", with rescue, else and ensure.
func (y *rbParser) body() []*stmt {
	line := y.cur().Line
	main := y.stmts()
	var arms []*arm
	var ens []*stmt
	try := false
	for y.kw("rescue") {
		try = true
		y.next()
		a := &arm{}
		for !y.op("=>") && !y.kw("then") && !y.boundary() {
			y.ternary()
			if !y.acceptOp(",") {
				break
			}
			y.nl()
		}
		if y.acceptOp("=>") {
			if n := y.next(); n.K == rbIdent {
				a.Capture = n.S
				y.sc.vars[n.S] = true
			}
		}
		y.acceptKw("then")
		a.Body = y.stmts()
		arms = append(arms, a)
	}
	if y.acceptKw("else") {
		main = append(main, y.stmts()...)
	}
	if y.acceptKw("ensure") {
		try = true
		ens = y.stmts()
	}
	if !try {
		return main
	}
	return []*stmt{{K: sTry, Line: line, Body: main, Cases: arms, Else: ens}}
}

func (y *rbParser) defn() *fn {
	line := y.next().Line
	static := y.static
	n := y.next()
	if y.op(".") && (n.K == rbIdent || n.K == rbConst) {
		static = n.S == "self" || n.K == rbConst
		y.next()
		n = y.next()
	}
	name := ""
	switch n.K {
	case rbIdent, rbConst:
		name = n.S
		if y.op("=") && !y.cur().Sp && (y.at(1).S == "(" || y.at(1).K == rbIdent) {
			y.next()
			name += "="
		}
	case rbLabel:
		name = n.S
	case rbOp:
		name = n.S
		switch n.S {
		case "[":
			y.wantOp("]")
			name = "[]"
			if y.op("=") && !y.cur().Sp {
				y.next()
				name = "[]="
			}
		case "+", "-", "!", "~":
			if y.op("@") && !y.cur().Sp {
				y.next()
				name += "@"
			}
		}
	default:
		panic(parseFail{})
	}
	f := &fn{Name: name, Line: line, File: y.f, Cls: y.cls, Static: static, Public: !y.priv}
	sc, def, loop, inBlock, noDo := y.sc, y.def, y.loop, y.inBlock, y.noDo
	defer func() { y.sc, y.def, y.loop, y.inBlock, y.noDo = sc, def, loop, inBlock, noDo }()
	y.sc = &rbScope{vars: map[string]bool{}}
	y.def, y.loop, y.inBlock, y.noDo = f, 0, false, 0
	var pre []*stmt
	blk := false
	if y.acceptOp("(") {
		f.Params, pre, blk = y.params(")")
		y.nl()
		y.wantOp(")")
	} else if y.cur().K != rbNL && !y.op("=") {
		f.Params, pre, blk = y.params("")
	}
	if y.acceptOp("=") { // def name(args) = expr
		y.nl()
		x := y.exprAndOr()
		f.Body = append(pre, &stmt{K: sReturn, E: x, Line: x.Line})
	} else {
		body := y.body()
		y.wantKw("end")
		rbTail(body, false)
		f.Body = append(pre, body...)
	}
	f.End = y.t[max(0, y.p-1)].Line
	if !blk {
		f.Params = append(f.Params, param{Name: "&"})
	}
	return f
}

// params reads a method's parameters. The block parameter is named "&",
// which is where a call puts its block; "&blk" also names it blk.
func (y *rbParser) params(end string) (ps []param, pre []*stmt, blk bool) {
	for {
		if end != "" {
			y.nl()
			if y.op(end) {
				return
			}
		} else if y.cur().K == rbNL {
			return
		}
		c := y.cur()
		p := param{}
		switch {
		case c.K == rbOp && c.S == "*":
			y.next()
			p.Rest, p.Name = true, "*"
			if y.cur().K == rbIdent {
				p.Name = y.next().S
			}
		case c.K == rbOp && c.S == "**":
			y.next()
			p.Name = "**"
			if y.cur().K == rbIdent {
				p.Name = y.next().S
				if p.Name == "nil" {
					p.Name = "**"
				}
			}
		case c.K == rbOp && c.S == "&":
			y.next()
			p.Name, blk = "&", true
			if y.cur().K == rbIdent {
				n := y.next()
				y.sc.vars[n.S] = true
				pre = append(pre, &stmt{K: sVar, Name: n.S, E: &expr{K: eName, S: "&", Line: n.Line}, Line: n.Line})
			}
		case c.K == rbOp && c.S == "...":
			y.next()
			p.Rest, p.Name = true, "..."
		case c.K == rbOp && c.S == "(":
			y.next()
			for !y.op(")") {
				y.acceptOp("*")
				if n := y.next(); n.K == rbIdent {
					y.sc.vars[n.S] = true
					ps = append(ps, param{Name: n.S})
				} else {
					panic(parseFail{})
				}
				if !y.acceptOp(",") {
					break
				}
			}
			y.wantOp(")")
			if !y.acceptOp(",") {
				return
			}
			continue
		case c.K == rbLabel:
			y.next()
			p.Name = c.S
			if !y.op(",") && !(end != "" && y.op(end)) && y.cur().K != rbNL {
				p.Def = y.ternary()
			}
		case c.K == rbIdent:
			y.next()
			p.Name = c.S
			if y.acceptOp("=") {
				p.Def = y.ternary()
			}
		default:
			panic(parseFail{})
		}
		if rbLowerName(p.Name) {
			y.sc.vars[p.Name] = true
		}
		ps = append(ps, p)
		if !y.acceptOp(",") {
			return
		}
	}
}

func (y *rbParser) constPath() []string {
	var out []string
	y.acceptOp("::")
	for {
		n := y.next()
		if n.K != rbConst {
			panic(parseFail{})
		}
		out = append(out, n.S)
		if !y.acceptOp("::") {
			return out
		}
	}
}

// rbTypeName is the dotted name of a parent class expression; for
// "Struct.new(...)" it is Struct.
func rbTypeName(x *expr) string {
	for x != nil && x.K == eCall {
		x = x.X
	}
	return dotted(x)
}

func (y *rbParser) class() {
	line := y.next().Line
	if y.acceptOp("<<") {
		y.expr()
		static := y.static
		y.static = true
		defer func() { y.static = static }()
		y.classBody(y.cls, line)
		y.wantKw("end")
		return
	}
	names := y.constPath()
	super := ""
	if y.acceptOp("<") {
		super = rbTypeName(y.expr())
	}
	y.typeDef(names, super, line)
}

func (y *rbParser) module() {
	line := y.next().Line
	y.typeDef(y.constPath(), "", line)
}

func (y *rbParser) typeDef(names []string, super string, line int) {
	c := &class{Name: names[len(names)-1], Fields: map[string]*field{}, File: y.f, Public: true, Super: simple(super), Outer: y.cls}
	if super != "" {
		c.Ann = append(c.Ann, annotation{Name: rbSuperAnn, Args: []*expr{{K: eStr, S: super}}})
	}
	if len(names) > 1 {
		c.Ann = append(c.Ann, annotation{Name: rbPathAnn, Args: []*expr{{K: eStr, S: strings.Join(names, ".")}}})
	}
	cls, static, priv, sc, def, loop, inBlock, noDo, ivars, befores := y.cls, y.static, y.priv, y.sc, y.def, y.loop, y.inBlock, y.noDo, y.ivars, y.befores
	defer func() {
		y.cls, y.static, y.priv, y.sc, y.def, y.loop, y.inBlock, y.noDo, y.ivars, y.befores = cls, static, priv, sc, def, loop, inBlock, noDo, ivars, befores
	}()
	writes := false
	var bs []rbBefore
	y.cls, y.static, y.priv, y.sc, y.def, y.loop, y.inBlock, y.noDo = c, false, false, &rbScope{vars: map[string]bool{}}, nil, 0, false, 0
	y.ivars, y.befores = &writes, &bs
	y.classBody(c, line)
	y.wantKw("end")
	for _, f := range c.Fns {
		if f.Static || f.Name == "<body>" {
			continue
		}
		var pre []*stmt
		if writes {
			// Instance variables live in an object, so that what one method
			// sets the next one reads.
			pre = append(pre, &stmt{K: sExpr, Line: f.Line, E: &expr{K: eAssign, S: "=", X: &expr{K: eField, X: rbThis(f.Line), S: "\x00", Line: f.Line}, Y: &expr{K: eNull, Line: f.Line}, Line: f.Line}})
		}
		for _, b := range bs {
			if !f.Public || f.Ctor || len(b.only) > 0 && !b.only[f.Name] || b.except[f.Name] {
				continue
			}
			for _, n := range b.names {
				pre = append(pre, &stmt{K: sExpr, Line: f.Line, E: &expr{K: eCall, S: n, Line: f.Line}})
			}
		}
		if len(pre) > 0 {
			f.Body = append(pre, f.Body...)
		}
	}
	if c.Outer != nil {
		c.Outer.Inner = append(c.Outer.Inner, c)
	} else {
		y.f.Classes = append(y.f.Classes, c)
	}
}

// classBody reads a class or module body. Methods go into the class;
// declarations change it; other statements run as the class's "<body>".
func (y *rbParser) classBody(c *class, line int) {
	var body []*stmt
	for {
		y.nl()
		if y.atStop() {
			break
		}
		start := y.p
		var got []*stmt
		ok := y.try(func() {
			got = y.stmt()
			if !y.boundary() {
				panic(parseFail{})
			}
		})
		if !ok {
			y.p = start
			y.skip()
			if y.p == start {
				y.next()
			}
			continue
		}
		for _, s := range got {
			if c == nil || !y.classStmt(c, s) {
				body = append(body, s)
			}
		}
	}
	if len(body) == 0 {
		return
	}
	if c == nil {
		*y.top = append(*y.top, body...)
		return
	}
	c.Fns = append(c.Fns, &fn{Name: "<body>", Cls: c, File: y.f, Line: line, End: y.cur().Line, Body: body, Public: true})
}

func rbSymArgs(x *expr) []string {
	var out []string
	for _, a := range x.L {
		switch {
		case a.K == eStr:
			out = append(out, a.S)
		case a.K == eList:
			for _, b := range a.L {
				if b.K == eStr {
					out = append(out, b.S)
				}
			}
		}
	}
	return out
}

func rbKwNames(x *expr, kw string) map[string]bool {
	for i, a := range x.L {
		if i < len(x.Kw) && x.Kw[i] == kw {
			m := map[string]bool{}
			if a.K == eStr {
				m[a.S] = true
			}
			for _, b := range a.L {
				if b.K == eStr {
					m[b.S] = true
				}
			}
			return m
		}
	}
	return nil
}

// classStmt applies a declaration in a class body and reports whether it
// was one.
func (y *rbParser) classStmt(c *class, s *stmt) bool {
	if s.K != sExpr || s.E == nil {
		return false
	}
	x := s.E
	if x.K == eAssign && x.S == "=" && x.X.K == eName && x.X.S != "" && x.X.S[0] >= 'A' && x.X.S[0] <= 'Z' {
		c.Fields[x.X.S] = &field{Name: x.X.S, Init: x.Y, Static: true, Final: true, Line: s.Line}
		*y.top = append(*y.top, s) // constants are read by name from anywhere
		return true
	}
	if x.K != eCall || x.X != nil {
		return false
	}
	pos := func() []*expr {
		var out []*expr
		for i, a := range x.L {
			if i >= len(x.Kw) || x.Kw[i] == "" {
				out = append(out, a)
			}
		}
		return out
	}
	switch x.S {
	case "attr_accessor", "attr_reader", "attr_writer", "attr", "cattr_accessor", "mattr_accessor", "cattr_reader", "mattr_reader", "class_attribute":
		for _, n := range rbSymArgs(x) {
			c.Fields[n] = &field{Name: n, Line: s.Line}
		}
		return true
	case "include", "extend", "prepend":
		for _, a := range x.L {
			if n := simple(dotted(a)); n != "" {
				c.Ifaces = append(c.Ifaces, n)
			}
		}
		return true
	case "private", "protected", "public", "module_function", "private_class_method", "public_class_method", "private_constant", "public_constant":
		names := rbSymArgs(x)
		if len(x.L) == 0 {
			switch x.S {
			case "private", "protected":
				y.priv = true
			case "public":
				y.priv = false
			case "module_function":
				y.static = true
			}
			return true
		}
		for _, n := range names {
			for _, f := range c.Fns {
				if f.Name != n {
					continue
				}
				switch x.S {
				case "module_function":
					f.Static = true
				case "public", "public_class_method":
					f.Public = true
				case "private", "protected", "private_class_method":
					f.Public = false
				}
			}
		}
		return true
	case "alias_method":
		if n := rbSymArgs(x); len(n) == 2 {
			y.alias(n[0], n[1])
		}
		return true
	case "scope", "define_method", "define_singleton_method":
		ps := pos()
		var name string
		var body *fn
		for i, a := range x.L {
			if a.K == eStr && name == "" && (i >= len(x.Kw) || x.Kw[i] == "") {
				name = a.S
			}
			if a.K == eLambda {
				body = a.Fn
			}
		}
		if name == "" || body == nil || len(ps) == 0 {
			return false
		}
		g := *body
		g.Name, g.Cls, g.Public = name, c, true
		g.Static = x.S != "define_method" || y.static
		c.Fns = append(c.Fns, &g)
		return true
	case "before_action", "before_filter", "prepend_before_action", "append_before_action":
		b := rbBefore{only: rbKwNames(x, "only"), except: rbKwNames(x, "except")}
		for i, a := range x.L {
			if a.K == eStr && (i >= len(x.Kw) || x.Kw[i] == "") {
				b.names = append(b.names, a.S)
			}
		}
		if y.befores != nil && len(b.names) > 0 {
			*y.befores = append(*y.befores, b)
		}
		return true
	}
	return false
}

// ------------------------------------------------------------- literals

func (y *rbParser) strExpr(parts []rbPart, line int) *expr {
	var out []*expr
	for _, p := range parts {
		if !p.code {
			if p.s != "" {
				out = append(out, &expr{K: eStr, S: p.s, Line: p.line})
			}
			continue
		}
		if x := y.subExpr(p.s, p.line); x != nil {
			out = append(out, x)
		}
	}
	switch {
	case len(out) == 0:
		return &expr{K: eStr, Line: line}
	case len(out) == 1 && out[0].K == eStr:
		return out[0]
	}
	return &expr{K: eFormat, L: out, Line: line}
}

// subExpr parses the code of an interpolation with the variables in scope.
func (y *rbParser) subExpr(src string, line int) *expr {
	if y.sub > 6 || strings.TrimSpace(src) == "" {
		return nil
	}
	s := &rbParser{t: lexRb(src, line), f: y.f, sc: y.sc, cls: y.cls, static: y.static, def: y.def, top: y.top, sub: y.sub + 1,
		depth: y.depth, ivars: y.ivars, befores: y.befores, inBlock: y.inBlock, skipped: y.skipped}
	var ss []*stmt
	if !guard(func() { ss = s.stmts() }) || len(ss) == 0 {
		return nil
	}
	if len(ss) == 1 && ss[0].K == sExpr {
		return ss[0].E
	}
	return rbValue(&stmt{K: sBlock, Body: ss, Line: line}, line)
}

func (y *rbParser) arrayLit(line int) *expr {
	l := &expr{K: eList, T: "List", Line: line}
	save := y.noDo
	y.noDo = 0
	defer func() { y.noDo = save }()
	var hash *expr
	for {
		y.nl()
		if y.op("]") {
			break
		}
		if c := y.cur(); c.K == rbLabel {
			y.next()
			if hash == nil {
				hash = &expr{K: eDict, Line: line}
				l.L = append(l.L, hash)
			}
			hash.L = append(hash.L, &expr{K: eStr, S: c.S, Line: c.Line}, y.argValue())
		} else {
			y.acceptOp("*")
			v := y.argValue()
			if y.acceptOp("=>") {
				if hash == nil {
					hash = &expr{K: eDict, Line: line}
					l.L = append(l.L, hash)
				}
				hash.L = append(hash.L, v, y.argValue())
			} else {
				l.L = append(l.L, v)
			}
		}
		y.nl()
		if !y.acceptOp(",") {
			break
		}
	}
	y.nl()
	y.wantOp("]")
	return l
}

func (y *rbParser) hashLit(line int) *expr {
	d := &expr{K: eDict, Line: line}
	save := y.noDo
	y.noDo = 0
	defer func() { y.noDo = save }()
	for {
		y.nl()
		if y.op("}") {
			break
		}
		c := y.cur()
		var k, v *expr
		switch {
		case c.K == rbLabel:
			y.next()
			k = &expr{K: eStr, S: c.S, T: "sym", Line: c.Line}
			y.nl()
			if y.op(",") || y.op("}") {
				v = y.nameExpr(c.S, c.Line)
			} else {
				v = y.argValue()
			}
		case c.K == rbOp && c.S == "**":
			y.next()
			k, v = &expr{K: eBad, Line: c.Line}, y.argValue()
		default:
			k = y.argValue()
			y.nl()
			if !y.acceptOp("=>") && !y.acceptOp(":") {
				panic(parseFail{})
			}
			y.nl()
			v = y.argValue()
		}
		d.L = append(d.L, k, v)
		y.nl()
		if !y.acceptOp(",") {
			break
		}
	}
	y.nl()
	y.wantOp("}")
	return d
}

// lambdaLit reads ->(x) { ... } and -> x do ... end.
func (y *rbParser) lambdaLit(line int) *expr {
	f := &fn{Name: "<lambda>", File: y.f, Line: line, Public: true}
	sc, loop, inBlock, noDo := y.sc, y.loop, y.inBlock, y.noDo
	defer func() { y.sc, y.loop, y.inBlock, y.noDo = sc, loop, inBlock, noDo }()
	y.sc = &rbScope{vars: map[string]bool{}, up: sc}
	y.loop, y.inBlock, y.noDo = 0, true, 0
	var pre []*stmt
	if y.acceptOp("(") {
		f.Params, pre, _ = y.params(")")
		y.nl()
		y.wantOp(")")
	} else {
		for y.cur().K == rbIdent && !y.kw("do") {
			n := y.next()
			y.sc.vars[n.S] = true
			f.Params = append(f.Params, param{Name: n.S})
			if !y.acceptOp(",") {
				break
			}
		}
	}
	var body []*stmt
	if y.acceptOp("{") {
		body = y.stmts()
		y.nl()
		y.wantOp("}")
	} else {
		y.wantKw("do")
		body = y.body()
		y.wantKw("end")
	}
	rbTail(body, false)
	f.Body = append(pre, body...)
	f.End = y.t[max(0, y.p-1)].Line
	return &expr{K: eLambda, Fn: f, Line: line}
}
