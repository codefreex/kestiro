// Copyright 2026 Codefreex. Licensed under the Apache License, Version 2.0.

package flow

import "strings"

type cParser struct {
	t []tok
	p int
	f *file
}

func parseC(path, src string) *file {
	f := &file{Path: path, Lang: "c", Imports: map[string]string{}}
	if strings.HasSuffix(path, ".cpp") || strings.HasSuffix(path, ".cc") || strings.HasSuffix(path, ".cxx") ||
		strings.HasSuffix(path, ".c++") || strings.HasSuffix(path, ".hpp") || strings.HasSuffix(path, ".hh") ||
		strings.HasSuffix(path, ".hxx") || strings.HasSuffix(path, ".ipp") {
		f.Lang = "cpp"
	}
	p := &cParser{t: lexC(src), f: f}
	guard(func() { p.file() })
	return f
}

func (p *cParser) cur() tok {
	if p.p < len(p.t) {
		return p.t[p.p]
	}
	return tok{K: tEOF}
}

func (p *cParser) at(n int) tok {
	if p.p+n < len(p.t) {
		return p.t[p.p+n]
	}
	return tok{K: tEOF}
}

func (p *cParser) next() tok {
	c := p.cur()
	if p.p < len(p.t) {
		p.p++
	}
	return c
}

func (p *cParser) is(s string) bool { return p.cur().S == s }

func (p *cParser) accept(s string) bool {
	if p.is(s) {
		p.next()
		return true
	}
	return false
}

func (p *cParser) file() {
	for p.cur().K != tEOF {
		if p.skipTypeDecl() {
			continue
		}
		if fn := p.function(); fn != nil {
			p.f.Fns = append(p.f.Fns, fn)
			p.f.Top = append(p.f.Top, &stmt{K: sDef, Fn: fn, Line: fn.Line})
			continue
		}
		p.next()
	}
}

func (p *cParser) skipTypeDecl() bool {
	if p.cur().K != tIdent {
		return false
	}
	switch p.cur().S {
	case "struct", "union", "enum", "class", "namespace", "typedef", "using", "template":
	default:
		return false
	}
	// A function can start with a type keyword in a return type; only skip
	// when this is a declaration, not "struct Foo *f()".
	save := p.p
	p.next()
	depth := 0
	for p.cur().K != tEOF {
		switch p.cur().S {
		case "{":
			depth++
		case "}":
			depth--
			if depth == 0 {
				p.next()
				p.accept(";")
				return true
			}
		case ";":
			if depth == 0 {
				p.next()
				return true
			}
		case "(":
			if depth == 0 {
				p.p = save
				return false
			}
		}
		p.next()
	}
	p.p = save
	return false
}

func (p *cParser) function() *fn {
	save := p.p
	start := p.cur().Line
	if !p.skipType() {
		p.p = save
		return nil
	}
	name := ""
	for p.cur().K == tIdent {
		name = p.cur().S
		p.next()
		if p.accept("::") {
			continue
		}
		break
	}
	if name == "" || !p.accept("(") {
		p.p = save
		return nil
	}
	params := p.params()
	if !p.accept(")") {
		p.p = save
		return nil
	}
	for p.is("const") || p.is("override") || p.is("noexcept") {
		p.next()
	}
	if !p.accept("{") {
		p.p = save
		return nil
	}
	body := p.block()
	return &fn{Name: name, Params: params, Body: body, Line: start, End: p.cur().Line, Public: true, File: p.f}
}

func (p *cParser) skipType() bool {
	n := 0
	for p.cur().K == tIdent || p.is("*") || p.is("&") || p.is("::") || p.is("<") || p.is(">") || p.is(",") {
		// The last name is the function or variable, not part of the type.
		if p.cur().K == tIdent {
			n1 := p.at(1).S
			if n1 == "(" || n1 == "=" || n1 == "[" || n1 == ";" || n1 == "," || n1 == ")" {
				break
			}
			if n1 == "::" && p.at(2).K == tIdent && p.at(3).S == "(" {
				break
			}
		}
		if p.is("<") {
			depth := 1
			p.next()
			for depth > 0 && p.cur().K != tEOF {
				if p.is("<") {
					depth++
				}
				if p.is(">") {
					depth--
				}
				p.next()
			}
			n++
			continue
		}
		p.next()
		n++
		if n > 24 {
			return false
		}
	}
	return n > 0
}

func (p *cParser) params() []param {
	var out []param
	if p.is(")") || p.is("void") && p.at(1).S == ")" {
		p.accept("void")
		return out
	}
	for p.cur().K != tEOF && !p.is(")") {
		p.skipType()
		name := ""
		if p.cur().K == tIdent {
			name = p.cur().S
			p.next()
		}
		for p.accept("[") {
			for p.cur().K != tEOF && !p.is("]") {
				p.next()
			}
			p.accept("]")
		}
		if name != "" {
			out = append(out, param{Name: name})
		}
		if !p.accept(",") {
			break
		}
	}
	return out
}

func (p *cParser) block() []*stmt {
	var out []*stmt
	for p.cur().K != tEOF && !p.is("}") {
		if s := p.stmt(); s != nil {
			out = append(out, s)
		} else {
			p.next()
		}
	}
	p.accept("}")
	return out
}

func (p *cParser) stmt() *stmt {
	line := p.cur().Line
	switch {
	case p.accept("{"):
		return &stmt{K: sBlock, Line: line, Body: p.block()}
	case p.accept("if"):
		p.accept("(")
		e := p.expr()
		p.accept(")")
		s := &stmt{K: sIf, Line: line, E: e, Body: p.one()}
		if p.accept("else") {
			s.Else = p.one()
		}
		return s
	case p.accept("while"):
		p.accept("(")
		e := p.expr()
		p.accept(")")
		return &stmt{K: sLoop, Line: line, E: e, Body: p.one()}
	case p.accept("for"):
		p.accept("(")
		var init []*stmt
		if !p.is(";") {
			init = []*stmt{{K: sExpr, Line: line, E: p.expr()}}
		}
		p.accept(";")
		var cond *expr
		if !p.is(";") {
			cond = p.expr()
		}
		p.accept(";")
		var post []*stmt
		if !p.is(")") {
			post = []*stmt{{K: sExpr, Line: line, E: p.expr()}}
		}
		p.accept(")")
		return &stmt{K: sLoop, Line: line, Init: init, E: cond, Post: post, Body: p.one()}
	case p.accept("return"):
		var e *expr
		if !p.is(";") && !p.is("}") {
			e = p.expr()
		}
		p.accept(";")
		return &stmt{K: sReturn, Line: line, E: e}
	case p.accept("break"):
		p.accept(";")
		return &stmt{K: sBreak, Line: line}
	case p.accept("continue"):
		p.accept(";")
		return &stmt{K: sContinue, Line: line}
	case p.looksDecl():
		p.skipType()
		name := ""
		if p.cur().K == tIdent {
			name = p.cur().S
			p.next()
		}
		for p.accept("[") {
			for p.cur().K != tEOF && !p.is("]") {
				p.next()
			}
			p.accept("]")
		}
		var e *expr
		if p.accept("=") {
			e = p.expr()
		}
		p.accept(";")
		return &stmt{K: sVar, Line: line, Name: name, E: e}
	default:
		e := p.expr()
		p.accept(";")
		if e == nil {
			return nil
		}
		return &stmt{K: sExpr, Line: line, E: e}
	}
}

func (p *cParser) one() []*stmt {
	if p.accept("{") {
		return p.block()
	}
	if s := p.stmt(); s != nil {
		return []*stmt{s}
	}
	return nil
}

func (p *cParser) looksDecl() bool {
	if p.cur().K != tIdent {
		return false
	}
	if cKeywords[p.cur().S] {
		switch p.cur().S {
		case "return", "if", "while", "for", "break", "continue", "else", "case", "default", "goto", "sizeof":
			return false
		}
		return true
	}
	// Type name then another name: "sqlite3 *db" or "FILE *f".
	return p.at(1).K == tIdent || p.at(1).S == "*" || p.at(1).S == "&"
}

func (p *cParser) expr() *expr { return p.assign() }

func (p *cParser) assign() *expr {
	x := p.binary(0)
	if p.is("=") || strings.HasSuffix(p.cur().S, "=") && p.cur().K == tOp && p.cur().S != "==" && p.cur().S != "!=" && p.cur().S != "<=" && p.cur().S != ">=" {
		op := p.next().S
		return &expr{K: eAssign, Line: x.Line, S: op, X: x, Y: p.assign()}
	}
	return x
}

var cPrec = map[string]int{"||": 1, "&&": 2, "|": 3, "^": 4, "&": 5, "==": 6, "!=": 6, "<": 7, ">": 7, "<=": 7, ">=": 7, "<<": 8, ">>": 8, "+": 9, "-": 9, "*": 10, "/": 10, "%": 10}

func (p *cParser) binary(min int) *expr {
	x := p.unary()
	for {
		op := p.cur().S
		pr, ok := cPrec[op]
		if !ok || pr < min || p.cur().K != tOp {
			return x
		}
		p.next()
		y := p.binary(pr + 1)
		x = &expr{K: eBin, Line: x.Line, S: op, X: x, Y: y}
	}
}

func (p *cParser) unary() *expr {
	if p.cur().K == tOp && (p.is("!") || p.is("-") || p.is("+") || p.is("*") || p.is("&") || p.is("++") || p.is("--")) {
		op := p.next()
		return &expr{K: eUnary, Line: op.Line, S: op.S, X: p.unary()}
	}
	if p.accept("sizeof") {
		if p.accept("(") {
			e := p.expr()
			p.accept(")")
			return e
		}
		return p.unary()
	}
	return p.postfix()
}

func (p *cParser) postfix() *expr {
	x := p.primary()
	for {
		switch {
		case p.accept("("):
			var args []*expr
			if !p.is(")") {
				args = append(args, p.expr())
				for p.accept(",") {
					args = append(args, p.expr())
				}
			}
			p.accept(")")
			name := ""
			if x != nil {
				name = x.S
			}
			x = &expr{K: eCall, Line: x.Line, S: name, X: recvOf(x), L: args}
		case p.accept("["):
			i := p.expr()
			p.accept("]")
			x = &expr{K: eIndex, Line: x.Line, X: x, Y: i}
		case p.accept(".") || p.accept("->"):
			name := p.next().S
			x = &expr{K: eField, Line: x.Line, S: name, X: x}
		case p.accept("::"):
			name := p.next().S
			x = &expr{K: eField, Line: x.Line, S: name, X: x}
		default:
			return x
		}
	}
}

func recvOf(x *expr) *expr {
	if x != nil && (x.K == eField || x.K == eName) {
		if x.K == eField {
			return x.X
		}
		return nil
	}
	return x
}

func (p *cParser) primary() *expr {
	c := p.next()
	switch c.K {
	case tIdent:
		return &expr{K: eName, Line: c.Line, S: c.S}
	case tStr:
		return &expr{K: eStr, Line: c.Line, S: c.S}
	case tChar:
		return &expr{K: eChar, Line: c.Line, S: c.S}
	case tNum:
		return &expr{K: eNum, Line: c.Line, S: c.S}
	case tOp:
		if c.S == "(" {
			e := p.expr()
			p.accept(")")
			return e
		}
	}
	return &expr{K: eBad, Line: c.Line}
}
