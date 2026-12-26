// Copyright 2026 Codefreex. Licensed under the Apache License, Version 2.0.

package flow

import "strings"

type pyParser struct {
	t     []tok
	p     int
	depth int
	f     *file
}

func (y *pyParser) enter() {
	y.depth++
	if y.depth > maxParseDepth {
		panic(parseFail{})
	}
}
func (y *pyParser) leave()    { y.depth-- }
func (y *pyParser) cur() *tok { return &y.t[y.p] }
func (y *pyParser) at(k int) *tok {
	if y.p+k >= len(y.t) {
		return &y.t[len(y.t)-1]
	}
	return &y.t[y.p+k]
}
func (y *pyParser) next() *tok {
	t := &y.t[y.p]
	if y.p < len(y.t)-1 {
		y.p++
	}
	return t
}
func (y *pyParser) is(s string) bool {
	c := y.cur()
	return (c.K == tOp || c.K == tIdent) && c.S == s
}
func (y *pyParser) accept(s string) bool {
	if y.is(s) {
		y.next()
		return true
	}
	return false
}
func (y *pyParser) want(s string) {
	if !y.accept(s) {
		panic(parseFail{})
	}
}
func (y *pyParser) try(f func()) bool {
	p, d := y.p, y.depth
	if guard(f) {
		return true
	}
	y.p, y.depth = p, d
	return false
}

func parsePy(path, src string) *file {
	f := &file{Path: path, Lang: "python", Imports: map[string]string{}}
	y := &pyParser{t: lexPy(src, 1, 0), f: f}
	f.Top = y.stmts(func() bool { return false })
	return f
}

// parsePyExpr parses one expression (a format string field), or nil.
func parsePyExpr(src string, line, depth int) (e *expr) {
	y := &pyParser{t: lexPy("("+src+")", line, depth), f: &file{Lang: "python", Imports: map[string]string{}}}
	guard(func() { e = y.exprList() })
	return e
}

func (y *pyParser) stmts(end func() bool) []*stmt {
	var out []*stmt
	for y.cur().K != tEOF && !end() {
		start := y.p
		if !y.try(func() { out = append(out, y.stmt()...) }) {
			y.skipLine()
		}
		if y.p == start {
			y.next()
		}
	}
	return out
}

// skipLine moves past a line that could not be parsed; its indented block,
// if any, is still read.
func (y *pyParser) skipLine() {
	for y.cur().K != tEOF {
		if y.next().K == tNewline {
			return
		}
	}
}

func (y *pyParser) block() []*stmt {
	y.enter()
	defer y.leave()
	y.want(":")
	if y.cur().K != tNewline {
		return y.simpleLine()
	}
	y.next()
	if y.cur().K != tIndent {
		panic(parseFail{})
	}
	y.next()
	out := y.stmts(func() bool { return y.cur().K == tDedent })
	if y.cur().K == tDedent {
		y.next()
	}
	return out
}

func (y *pyParser) simpleLine() []*stmt {
	var out []*stmt
	for {
		if s := y.simple(); s != nil {
			out = append(out, s)
		}
		if !y.accept(";") || y.cur().K == tNewline {
			break
		}
	}
	if y.cur().K != tNewline && y.cur().K != tEOF && y.cur().K != tDedent {
		panic(parseFail{})
	}
	if y.cur().K == tNewline {
		y.next()
	}
	return out
}

func (y *pyParser) stmt() []*stmt {
	y.enter()
	defer y.leave()
	c := y.cur()
	if c.K == tNewline || c.K == tIndent || c.K == tDedent {
		y.next()
		return nil
	}
	s := &stmt{Line: c.Line}
	one := func() []*stmt { return []*stmt{s} }
	if y.is("@") {
		var as []annotation
		for y.accept("@") {
			e := y.expr()
			a := annotation{Name: dotted(e)}
			if e.K == eCall {
				a.Name, a.Args = dotted(e.X), e.L
				if e.X == nil {
					a.Name = e.S
				} else if a.Name != "" {
					a.Name += "." + e.S
				}
			}
			as = append(as, a)
			if y.cur().K == tNewline {
				y.next()
			}
		}
		out := y.stmt()
		for _, d := range out {
			if d.K == sDef && d.Fn != nil {
				d.Fn.Ann = append(d.Fn.Ann, as...)
			}
		}
		return out
	}
	if c.K == tIdent {
		switch c.S {
		case "async":
			y.next()
			return y.stmt()
		case "def":
			s.K, s.Fn = sDef, y.def(nil)
			return one()
		case "class":
			y.class()
			return nil
		case "if":
			y.next()
			y.ifRest(s)
			return one()
		case "while":
			y.next()
			s.K, s.E = sLoop, y.namedExpr()
			s.Body = y.block()
			if y.accept("else") {
				return []*stmt{s, {K: sBlock, Line: s.Line, Body: y.block()}}
			}
			return one()
		case "for":
			y.next()
			s.K = sEach
			y.target(s)
			y.want("in")
			s.E = y.exprList()
			s.Body = y.block()
			if y.accept("else") {
				return []*stmt{s, {K: sBlock, Line: s.Line, Body: y.block()}}
			}
			return one()
		case "try":
			y.next()
			s.K = sTry
			s.Body = y.block()
			for y.accept("except") {
				y.accept("*")
				a := &arm{}
				if !y.is(":") {
					y.exprList()
					if y.accept("as") {
						a.Capture = y.next().S
					}
				}
				a.Body = y.block()
				s.Cases = append(s.Cases, a)
			}
			if y.accept("else") {
				s.Body = append(s.Body, y.block()...)
			}
			if y.accept("finally") {
				s.Else = y.block()
			}
			return one()
		case "with":
			y.next()
			paren := false
			start := y.p
			if y.is("(") && y.try(func() {
				y.next()
				y.withItems(s, ")")
				y.want(")")
				if !y.is(":") {
					panic(parseFail{})
				}
			}) {
				paren = true
			}
			if !paren {
				y.p, s.Init = start, nil
				y.withItems(s, ":")
			}
			s.K = sBlock
			s.Body = append(s.Init, y.block()...)
			s.Init = nil
			return one()
		case "match":
			var m []*stmt
			if y.try(func() { m = []*stmt{y.match(s)} }) {
				return m
			}
			*s = stmt{Line: c.Line}
		}
	}
	return y.simpleLine()
}

func (y *pyParser) withItems(s *stmt, end string) {
	for !y.is(end) {
		line := y.cur().Line
		e := y.expr()
		if y.accept("as") {
			t := y.postfix(y.atom())
			s.Init = append(s.Init, &stmt{K: sExpr, Line: line, E: &expr{K: eAssign, S: "=", X: t, Y: &expr{K: eCall, S: "\x00enter", L: []*expr{e}, Line: line}, Line: line}})
		} else {
			s.Init = append(s.Init, &stmt{K: sExpr, Line: line, E: e})
		}
		if !y.accept(",") {
			break
		}
	}
}

func (y *pyParser) target(s *stmt) {
	var ts []*expr
	for {
		y.accept("*")
		ts = append(ts, y.postfix(y.atom()))
		if !y.accept(",") || y.is("in") {
			break
		}
	}
	if len(ts) == 1 && ts[0].K == eName {
		s.Name = ts[0].S
	} else if len(ts) == 1 {
		s.X = ts[0]
	} else {
		s.X = &expr{K: eList, L: ts, Line: s.Line}
	}
}

func (y *pyParser) ifRest(s *stmt) {
	s.K, s.E = sIf, y.namedExpr()
	s.Body = y.block()
	if y.is("elif") {
		y.enter()
		defer y.leave()
		e := &stmt{Line: y.next().Line}
		y.ifRest(e)
		s.Else = []*stmt{e}
	} else if y.accept("else") {
		s.Else = y.block()
	}
}

func (y *pyParser) match(s *stmt) *stmt {
	y.next()
	s.K, s.E = sSwitch, y.exprList()
	y.want(":")
	if y.next().K != tNewline || y.next().K != tIndent {
		panic(parseFail{})
	}
	for y.is("case") {
		y.next()
		a := &arm{}
		for {
			if c := y.cur(); c.K == tIdent && c.S != "None" && c.S != "True" && c.S != "False" && (y.at(1).S == ":" || y.at(1).S == "if") {
				if y.next(); c.S != "_" {
					a.Capture = c.S
				}
				a.Match = nil
			} else {
				a.Match = append(a.Match, y.unary())
			}
			if !y.accept("|") {
				break
			}
		}
		if y.accept("if") {
			y.expr()
			a.Match = append(a.Match, &expr{K: eBad})
		}
		a.Body = y.block()
		s.Cases = append(s.Cases, a)
	}
	if y.cur().K != tDedent {
		panic(parseFail{})
	}
	y.next()
	return s
}

func (y *pyParser) def(c *class) *fn {
	line := y.next().Line
	f := &fn{Name: y.next().S, Line: line, Cls: c, File: y.f, Public: true}
	if y.is("[") {
		y.atom()
	}
	y.want("(")
	f.Params = y.defParams(")")
	y.want(")")
	if y.accept("->") {
		f.Ret = simple(dotted(y.expr()))
	}
	f.Body = y.block()
	last := y.p - 1
	for last > 0 && y.t[last].K == tDedent {
		last--
	}
	f.End = y.t[max(0, last)].Line
	return f
}

func (y *pyParser) defParams(end string) []param {
	var out []param
	for !y.is(end) {
		if y.accept("/") {
			y.accept(",")
			continue
		}
		p := param{}
		if y.accept("*") || y.accept("**") {
			p.Rest = true
			if y.accept(",") {
				continue
			}
		}
		if y.cur().K != tIdent {
			panic(parseFail{})
		}
		p.Name = y.next().S
		if end != ":" && y.accept(":") {
			t := y.expr()
			p.T = simple(dotted(t))
			if t.K == eIndex {
				p.T = simple(dotted(t.X))
				for _, a := range append([]*expr{t.Y}, t.Y.L...) {
					if a.K == eCall && a.X == nil {
						p.Ann = append(p.Ann, a.S) // Annotated[str, Query()]
					}
				}
			}
		}
		if y.accept("=") {
			p.Def = y.expr()
			if p.Def.K == eCall && p.Def.X == nil {
				p.Ann = append(p.Ann, p.Def.S)
			}
		}
		out = append(out, p)
		if !y.accept(",") {
			break
		}
	}
	return out
}

func (y *pyParser) class() {
	y.next()
	c := &class{Name: y.next().S, Fields: map[string]*field{}, File: y.f, Public: true}
	if y.is("[") {
		y.atom()
	}
	if y.accept("(") {
		for !y.is(")") {
			if y.at(1).S == "=" {
				y.next()
				y.next()
			}
			n := simple(dotted(y.expr()))
			if c.Super == "" {
				c.Super = n
			}
			c.Ifaces = append(c.Ifaces, n)
			if !y.accept(",") {
				break
			}
		}
		y.want(")")
	}
	y.f.Classes = append(y.f.Classes, c)
	outer := len(y.f.Classes)
	for _, s := range y.block() {
		switch {
		case s.K == sDef:
			s.Fn.Cls = c
			for _, a := range s.Fn.Ann {
				s.Fn.Static = s.Fn.Static || a.Name == "staticmethod"
			}
			s.Fn.Ctor = s.Fn.Name == "__init__"
			c.Fns = append(c.Fns, s.Fn)
		case s.K == sExpr && s.E.K == eAssign && s.E.X.K == eName:
			c.Fields[s.E.X.S] = &field{Name: s.E.X.S, Init: s.E.Y, Static: true, Line: s.Line}
		}
	}
	for _, in := range y.f.Classes[outer:] {
		in.Outer = c
	}
}

func dotted(e *expr) string {
	if e == nil {
		return ""
	}
	switch e.K {
	case eName:
		return e.S
	case eField:
		if b := dotted(e.X); b != "" {
			return b + "." + e.S
		}
	case eStr:
		return e.S // a quoted type
	}
	return ""
}

func simple(s string) string {
	if i := strings.LastIndexByte(s, '.'); i >= 0 {
		return s[i+1:]
	}
	return s
}

var pyAug = map[string]bool{"+=": true, "-=": true, "*=": true, "/=": true, "//=": true, "%=": true, "**=": true, ">>=": true, "<<=": true, "&=": true, "|=": true, "^=": true, "@=": true}

func (y *pyParser) simple() *stmt {
	c := y.cur()
	s := &stmt{Line: c.Line}
	if c.K == tIdent {
		switch c.S {
		case "pass", "global", "nonlocal", "del", "type":
			if c.S != "type" || y.at(1).K == tIdent && y.at(2).S == "=" {
				for y.cur().K != tNewline && !y.is(";") && y.cur().K != tEOF {
					y.next()
				}
				return nil
			}
		case "break", "continue":
			y.next()
			s.K = sBreak
			if c.S == "continue" {
				s.K = sContinue
			}
			return s
		case "return", "raise":
			y.next()
			s.K = sReturn
			if c.S == "raise" {
				s.K = sThrow
			}
			if y.cur().K != tNewline && !y.is(";") {
				s.E = y.exprList()
				if y.accept("from") {
					y.expr()
				}
			}
			return s
		case "assert":
			y.next()
			y.exprList()
			return nil
		case "import":
			y.next()
			for {
				n := y.dottedName()
				if y.accept("as") {
					y.f.Imports[y.next().S] = n
				} else if i := strings.IndexByte(n, '.'); i > 0 {
					y.f.Imports[n[:i]] = n[:i]
				} else {
					y.f.Imports[n] = n
				}
				if !y.accept(",") {
					return nil
				}
			}
		case "from":
			y.next()
			base := ""
			for y.accept(".") || y.accept("...") {
			}
			if !y.is("import") {
				base = y.dottedName()
			}
			y.want("import")
			p := y.accept("(")
			for y.cur().K == tIdent {
				n := y.next().S
				full := strings.TrimPrefix(base+"."+n, ".")
				if y.accept("as") {
					n = y.next().S
				}
				y.f.Imports[n] = full
				if !y.accept(",") {
					break
				}
			}
			if p {
				y.want(")")
			} else {
				y.accept("*")
			}
			return nil
		}
	}
	x := y.exprList()
	s.E = x
	if y.accept(":") { // annotated assignment
		y.expr()
		if !y.accept("=") {
			return nil
		}
		s.E = &expr{K: eAssign, S: "=", X: x, Y: y.exprList(), Line: x.Line}
		return s
	}
	if o := y.cur(); o.K == tOp && pyAug[o.S] {
		y.next()
		s.E = &expr{K: eAssign, S: o.S, X: x, Y: y.exprList(), Line: x.Line}
		return s
	}
	if !y.is("=") {
		return s
	}
	targets := []*expr{x}
	for y.accept("=") {
		targets = append(targets, y.exprList())
	}
	v := targets[len(targets)-1]
	for i := len(targets) - 2; i >= 0; i-- {
		v = &expr{K: eAssign, S: "=", X: targets[i], Y: v, Line: x.Line}
	}
	s.E = v
	return s
}

func (y *pyParser) dottedName() string {
	n := y.next().S
	for y.accept(".") {
		n += "." + y.next().S
	}
	return n
}

// ------------------------------------------------------------ expressions

func (y *pyParser) exprList() *expr {
	line := y.cur().Line
	x := y.starExpr()
	if !y.is(",") {
		return x
	}
	l := &expr{K: eList, T: "tuple", L: []*expr{x}, Line: line}
	for y.accept(",") {
		c := y.cur()
		if c.K == tNewline || c.K == tEOF || c.K == tOp && (c.S == ")" || c.S == "=" || c.S == "]" || c.S == ":" || c.S == "}") {
			break
		}
		l.L = append(l.L, y.starExpr())
	}
	return l
}

func (y *pyParser) starExpr() *expr {
	y.accept("*")
	return y.namedExpr()
}

func (y *pyParser) namedExpr() *expr {
	x := y.expr()
	if x.K == eName && y.accept(":=") {
		return &expr{K: eAssign, S: "=", X: x, Y: y.expr(), Line: x.Line}
	}
	return x
}

func (y *pyParser) expr() *expr {
	y.enter()
	defer y.leave()
	c := y.cur()
	if c.K == tIdent && c.S == "lambda" {
		y.next()
		f := &fn{Name: "<lambda>", File: y.f, Line: c.Line, Params: y.defParams(":")}
		y.want(":")
		e := y.expr()
		f.Body = []*stmt{{K: sReturn, E: e, Line: e.Line}}
		return &expr{K: eLambda, Fn: f, Line: c.Line}
	}
	if c.K == tIdent && c.S == "yield" {
		y.next()
		y.accept("from")
		if t := y.cur(); t.K == tNewline || t.S == ")" {
			return &expr{K: eNull, Line: c.Line}
		}
		return y.exprList()
	}
	x := y.binary(1)
	if y.is("if") {
		y.next()
		cond := y.binary(1)
		if !y.accept("else") {
			panic(parseFail{})
		}
		return &expr{K: eCond, X: cond, Y: x, Z: y.expr(), Line: x.Line}
	}
	return x
}

var pyPrec = map[string]int{"or": 1, "and": 2, "in": 4, "not in": 4, "is": 4, "is not": 4, "==": 4, "!=": 4, "<": 4, ">": 4, "<=": 4, ">=": 4,
	"|": 5, "^": 6, "&": 7, "<<": 8, ">>": 8, "+": 9, "-": 9, "*": 10, "/": 10, "//": 10, "%": 10, "@": 10, "**": 12}

func (y *pyParser) binary(least int) *expr {
	y.enter()
	defer y.leave()
	var x *expr
	if c := y.cur(); c.K == tIdent && c.S == "not" {
		y.next()
		x = &expr{K: eUnary, S: "!", X: y.binary(3), Line: c.Line}
	} else {
		x = y.unary()
	}
	for links := 0; ; links++ {
		if links > maxChain {
			panic(parseFail{})
		}
		c := y.cur()
		if c.K != tOp && c.K != tIdent {
			return x
		}
		op, n := c.S, 1
		if op == "not" && y.at(1).S == "in" || op == "is" && y.at(1).S == "not" {
			op, n = op+" "+y.at(1).S, 2
		}
		pr, ok := pyPrec[op]
		if !ok || pr < least || c.K == tIdent && pr > 4 {
			return x
		}
		for ; n > 0; n-- {
			y.next()
		}
		r := pr + 1
		if op == "**" {
			r = pr
		}
		x = &expr{K: eBin, S: op, X: x, Y: y.binary(r), Line: x.Line}
	}
}

func (y *pyParser) unary() *expr {
	y.enter()
	defer y.leave()
	c := y.cur()
	if c.K == tOp && (c.S == "-" || c.S == "+" || c.S == "~") {
		y.next()
		return &expr{K: eUnary, S: c.S, X: y.unary(), Line: c.Line}
	}
	if c.K == tIdent && c.S == "await" {
		y.next()
		return y.unary()
	}
	return y.postfix(y.atom())
}

func (y *pyParser) postfix(x *expr) *expr {
	for links := 0; ; links++ {
		if links > maxChain {
			panic(parseFail{})
		}
		c := y.cur()
		if c.K != tOp {
			return x
		}
		switch c.S {
		case ".":
			y.next()
			n := y.next()
			if n.K != tIdent {
				panic(parseFail{})
			}
			x = &expr{K: eField, X: x, S: n.S, Line: n.Line}
		case "(":
			y.next()
			e := &expr{K: eCall, Line: x.Line}
			switch x.K {
			case eField:
				e.X, e.S = x.X, x.S
			case eName:
				e.S = x.S
			default:
				e.X = x
			}
			for !y.is(")") {
				kw := ""
				if y.cur().K == tIdent && y.at(1).K == tOp && y.at(1).S == "=" {
					kw = y.next().S
					y.next()
				} else if y.accept("**") {
					kw = "**"
				}
				a := y.starExpr()
				if y.is("for") || y.is("async") {
					a = y.comp(a, nil)
				}
				e.L, e.Kw = append(e.L, a), append(e.Kw, kw)
				if !y.accept(",") {
					break
				}
			}
			y.want(")")
			x = e
		case "[":
			y.next()
			e := &expr{K: eIndex, X: x, Line: c.Line}
			if !y.is(":") {
				e.Y = y.exprList()
			}
			if y.accept(":") {
				e.K = eSlice
				if !y.is("]") && !y.is(":") {
					e.Z = y.expr()
				}
				if y.accept(":") && !y.is("]") {
					y.expr()
					e.S = "step"
				}
			}
			y.want("]")
			x = e
		default:
			return x
		}
	}
}

// comp parses the "for x in y if z" tail of a comprehension.
func (y *pyParser) comp(elem, val *expr) *expr {
	y.enter()
	defer y.leave()
	y.accept("async")
	s := &stmt{K: sEach, Line: y.next().Line}
	y.target(s)
	y.want("in")
	s.E = y.binary(1)
	for y.accept("if") {
		s.Post = append(s.Post, &stmt{K: sExpr, Line: s.Line, E: y.binary(1)})
	}
	e := &expr{K: eComp, X: elem, Y: val, St: s, Line: elem.Line}
	if y.is("for") || y.is("async") {
		inner := y.comp(elem, val)
		s.Body = []*stmt{{K: sExpr, E: inner, Line: s.Line}}
		e.X = inner
	}
	return e
}

func (y *pyParser) atom() *expr {
	y.enter()
	defer y.leave()
	c := y.next()
	switch c.K {
	case tStr, tFStr:
		// Adjacent literals join.
		var parts []*expr
		add := func(t *tok) {
			if t.K == tStr {
				parts = append(parts, &expr{K: eStr, S: t.S, Line: t.Line})
			} else {
				parts = append(parts, t.Parts...)
			}
		}
		add(c)
		for y.cur().K == tStr || y.cur().K == tFStr {
			add(y.next())
		}
		if len(parts) == 1 && parts[0].K == eStr {
			return parts[0]
		}
		return &expr{K: eFormat, L: parts, Line: c.Line}
	case tNum:
		return numExpr(c.S, c.Line)
	case tIdent:
		switch c.S {
		case "True", "False":
			e := &expr{K: eBool, Line: c.Line}
			if c.S == "True" {
				e.I = 1
			}
			return e
		case "None":
			return &expr{K: eNull, Line: c.Line}
		case "if", "else", "elif", "for", "in", "while", "return", "import", "from", "as", "def", "class", "and", "or", "is", "with", "try", "except", "finally":
			panic(parseFail{})
		}
		return &expr{K: eName, S: c.S, Line: c.Line}
	case tOp:
		switch c.S {
		case "...":
			return &expr{K: eNull, Line: c.Line}
		case "(":
			if y.accept(")") {
				return &expr{K: eList, T: "tuple", Line: c.Line}
			}
			x := y.exprList()
			if y.is("for") || y.is("async") {
				x = y.comp(x, nil)
			}
			y.want(")")
			return x
		case "[":
			if y.accept("]") {
				return &expr{K: eList, Line: c.Line}
			}
			x := y.exprList()
			if y.is("for") || y.is("async") {
				x = y.comp(x, nil)
				y.want("]")
				return x
			}
			y.want("]")
			if x.K == eList && x.T == "tuple" && y.t[y.p-1].K == tOp {
				x.T = ""
				return x
			}
			return &expr{K: eList, L: []*expr{x}, Line: c.Line}
		case "{":
			return y.braces(c.Line)
		}
	}
	panic(parseFail{})
}

func (y *pyParser) braces(line int) *expr {
	d := &expr{K: eDict, Line: line}
	set := false
	for !y.is("}") {
		if y.accept("**") {
			d.L = append(d.L, &expr{K: eBad, Line: line}, y.expr())
		} else {
			k := y.starExpr()
			if y.accept(":") {
				v := y.expr()
				if y.is("for") || y.is("async") {
					x := y.comp(k, v)
					y.want("}")
					return x
				}
				d.L = append(d.L, k, v)
			} else {
				if y.is("for") || y.is("async") {
					x := y.comp(k, nil)
					y.want("}")
					return x
				}
				set = true
				d.L = append(d.L, k)
			}
		}
		if !y.accept(",") {
			break
		}
	}
	y.want("}")
	if set {
		d.K = eList
	}
	return d
}
