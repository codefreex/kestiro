// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package access

// Ruby: blocks end with "end", calls may leave out their brackets, and
// conditions may follow the statement they guard.

var rubyEnds = map[string]bool{"end": true, "else": true, "elsif": true, "when": true, "in": true, "rescue": true, "ensure": true}

// rubyBody reads statements up to a word that ends the block. until is ""
// at the top of the file.
func (p *parser) rubyBody(until string) []*stmt {
	var out []*stmt
	for !p.eof() {
		t := p.cur()
		if t.kind == tNewline || p.is(";") {
			p.i++
			continue
		}
		if until != "" {
			if until == "}" && p.is("}") {
				return out
			}
			if t.kind == tIdent && !t.v && rubyEnds[t.s] && !(t.s == "in" && until != "in") && !p.isAt(1, ":") {
				return out
			}
		}
		from := p.i
		if s := p.rubyStmt(); s != nil {
			out = append(out, s)
		}
		if p.i == from {
			p.i++
		}
	}
	return out
}

func (p *parser) rubyStmt() *stmt {
	p.step()
	if p.depth > 300 {
		p.i++
		return nil
	}
	p.depth++
	defer func() { p.depth-- }()
	s := p.rubySimple()
	// Modifiers: x if y, x unless y, x while y, x rescue y.
	for s != nil && !p.eof() {
		t := p.cur()
		if t.kind != tIdent || t.v {
			break
		}
		switch t.s {
		case "if", "unless":
			p.i++
			c := p.expr()
			if t.s == "unless" {
				c = &expr{op: xUn, name: "!", x: c, line: c.line}
			}
			s = &stmt{kind: sIf, x: c, body: []*stmt{s}, line: s.line}
			continue
		case "while", "until":
			p.i++
			s = &stmt{kind: sLoop, x: p.expr(), body: []*stmt{s}, line: s.line}
			continue
		case "rescue":
			p.i++
			alt := p.expr()
			s = &stmt{kind: sTry, body: []*stmt{s}, more: []*stmt{{kind: sBlock, body: []*stmt{{kind: sExpr, x: alt, line: s.line}}, line: s.line}}, line: s.line}
			continue
		}
		break
	}
	return s
}

func (p *parser) rubySimple() *stmt {
	t := p.cur()
	line := t.line
	if t.kind == tIdent && !t.v && !(p.isAt(1, "=") || p.isAt(1, ".") || p.isAt(1, ":") && !p.peek(1).sp) {
		switch t.s {
		case "class", "module":
			p.rubyClass()
			return nil
		case "def":
			return p.rubyDef()
		case "if", "unless", "elsif":
			p.i++
			save := p.noDo
			p.noDo = true
			c := p.expr()
			p.noDo = save
			p.takeWord("then")
			if t.s == "unless" {
				c = &expr{op: xUn, name: "!", x: c, line: line}
			}
			s := &stmt{kind: sIf, x: c, line: line}
			s.body = p.rubyBody("if")
			switch {
			case p.word("elsif"):
				if a := p.rubySimple(); a != nil {
					s.alt = []*stmt{a}
				}
				return s
			case p.takeWord("else"):
				s.alt = p.rubyBody("if")
			}
			p.takeWord("end")
			return s
		case "case":
			p.i++
			s := &stmt{kind: sSwitch, line: line}
			if p.cur().kind != tNewline {
				s.x = p.expr()
			}
			p.skipNL()
			for !p.eof() {
				p.skipNL()
				if p.takeWord("when") || p.takeWord("in") {
					c := &stmt{kind: sBlock, line: p.cur().line}
					c.x = p.bin(1)
					for p.take(",") {
						p.skipNL()
						c.x = p.mk(xBin, "||", c.x, p.bin(1))
					}
					p.takeWord("then")
					c.body = p.rubyBody("when")
					s.more = append(s.more, c)
					continue
				}
				if p.takeWord("else") {
					s.more = append(s.more, &stmt{kind: sBlock, line: p.cur().line, body: p.rubyBody("when")})
					continue
				}
				p.takeWord("end")
				break
			}
			return s
		case "while", "until", "for":
			p.i++
			s := &stmt{kind: sLoop, line: line}
			save := p.noDo
			p.noDo = true
			if t.s == "for" {
				s.vars = &expr{op: xIdent, name: p.next().s, line: line}
				for !p.eof() && !p.takeWord("in") && p.cur().kind != tNewline {
					p.i++
				}
			}
			s.x = p.expr()
			p.noDo = save
			p.takeWord("do")
			s.body = p.rubyBody("do")
			p.takeWord("end")
			return s
		case "begin":
			p.i++
			s := &stmt{kind: sTry, line: line}
			s.body = p.rubyBody("begin")
			p.rubyRescue(s)
			p.takeWord("end")
			return s
		case "return", "break", "next":
			p.i++
			k := sReturn
			if t.s == "break" {
				k = sBreak
			}
			s := &stmt{kind: k, line: line}
			if n := p.cur(); n.kind != tNewline && n.kind != tEOF && !(n.kind == tIdent && (n.s == "if" || n.s == "unless" || n.s == "end")) && !p.is("}") && !p.is(";") {
				s.x = p.bin(1)
				for p.take(",") {
					s.x = p.mk(xArr, "", nil, s.x, p.bin(1))
				}
			}
			return s
		case "raise":
			p.i++
			s := &stmt{kind: sThrow, line: line}
			if n := p.cur(); n.kind != tNewline && n.kind != tEOF && !(n.kind == tIdent && (n.s == "if" || n.s == "unless" || n.s == "end")) {
				s.x = p.expr()
				for p.take(",") {
					p.skipNL()
					p.argument()
				}
			}
			return s
		case "private", "protected", "public", "module_function":
			if n := p.peek(1); n.kind == tNewline || n.kind == tEOF {
				p.i++
				return &stmt{kind: sExpr, x: &expr{op: xIdent, name: "$" + t.s, line: line}, line: line}
			}
		case "end", "else", "then":
			p.i++
			return nil
		case "alias", "undef":
			for !p.eof() && p.cur().kind != tNewline {
				p.i++
			}
			return nil
		}
	}
	s := &stmt{kind: sExpr, line: line}
	s.x = p.expr()
	if p.is(",") && s.x.op != xCall { // a, b = 1, 2
		l := &expr{op: xArr, args: []*expr{s.x}, line: line}
		for p.take(",") {
			l.args = append(l.args, p.bin(3))
		}
		if p.take("=") {
			r := p.bin(1)
			if p.is(",") {
				r = &expr{op: xArr, args: []*expr{r}, line: line}
				for p.take(",") {
					r.args = append(r.args, p.bin(1))
				}
			}
			s.x = &expr{op: xAssign, name: "=", x: l, args: []*expr{r}, line: line}
		} else {
			s.x = l
		}
	}
	if n := p.cur(); n.kind != tNewline && n.kind != tEOF && !p.is(";") && !p.is("}") && n.kind != tIdent {
		// Something not understood: go to the end of the line.
		for !p.eof() && p.cur().kind != tNewline && !p.is("}") {
			if m := int(p.match[p.i]); m > p.i {
				p.i = m
			}
			p.i++
		}
	}
	return s
}

func (p *parser) rubyRescue(s *stmt) {
	for {
		switch {
		case p.word("rescue"):
			c := &stmt{kind: sBlock, line: p.cur().line}
			p.i++
			for !p.eof() && p.cur().kind != tNewline && !p.word("then") {
				if p.take("=>") {
					c.x = &expr{op: xIdent, name: p.cur().s, line: c.line}
				}
				p.i++
			}
			p.takeWord("then")
			c.body = p.rubyBody("begin")
			s.more = append(s.more, c)
			continue
		case p.word("else"):
			p.i++
			s.body = append(s.body, p.rubyBody("begin")...)
			continue
		case p.word("ensure"):
			p.i++
			s.alt = p.rubyBody("begin")
			continue
		}
		return
	}
}

func (p *parser) rubyDef() *stmt {
	line := p.cur().line
	p.takeWord("def")
	t := p.next()
	f := &fn{name: t.s, file: p.f, line: line, outer: p.fn}
	if p.take(".") { // def self.name
		f.name, f.static = p.next().s, true
	}
	if p.is("=") && p.isAt(1, "(") && !p.cur().sp { // def name=(v)
		p.i++
		f.name += "="
	}
	if p.is("(") {
		end := p.closeOf(p.i)
		p.i++
		f.params = p.rubyParams(end - 1)
		p.i = end
	} else if n := p.cur(); n.kind == tIdent && !n.nl {
		k := p.i
		for k < len(p.toks) && p.toks[k].kind != tNewline {
			k++
		}
		f.params = p.rubyParams(k)
	}
	save := p.fn
	p.fn = f
	if p.take("=") {
		x := p.expr()
		f.body = []*stmt{{kind: sReturn, x: x, line: line}}
	} else {
		body := p.rubyBody("def")
		if p.word("rescue") || p.word("ensure") || p.word("else") {
			s := &stmt{kind: sTry, body: body, line: line}
			p.rubyRescue(s)
			body = []*stmt{s}
		}
		p.takeWord("end")
		rubyReturn(body)
		f.body = body
	}
	p.fn = save
	f.end = p.peek(-1).line
	p.f.funcs = append(p.f.funcs, f)
	return &stmt{kind: sFunc, fn: f, line: line}
}

// rubyReturn makes the last expression of a method its value.
func rubyReturn(ss []*stmt) {
	if len(ss) == 0 {
		return
	}
	switch s := ss[len(ss)-1]; s.kind {
	case sExpr:
		s.kind = sReturn
	case sIf:
		rubyReturn(s.body)
		rubyReturn(s.alt)
	case sTry:
		rubyReturn(s.body)
	case sSwitch:
		for _, c := range s.more {
			rubyReturn(c.body)
		}
	}
}

func (p *parser) rubyParams(end int) []param {
	var out []param
	for p.i < end {
		from := p.i
		switch {
		case p.is(","), p.is("*"), p.is("**"), p.is("&"), p.is("|"), p.is(";"), p.cur().kind == tNewline:
			p.i++
		case p.is("("):
			p.i = p.closeOf(p.i)
		case p.cur().kind == tIdent:
			pr := param{name: p.next().s}
			if p.take(":") {
				if p.i < end && !p.is(",") {
					pr.def = p.bin(9)
				}
			} else if p.take("=") {
				pr.def = p.bin(9)
			}
			out = append(out, pr)
		default:
			p.i++
		}
		if p.i == from {
			p.i++
		}
	}
	return out
}

func (p *parser) rubyClass() {
	line := p.cur().line
	module := p.word("module")
	p.i++
	if p.is("<<") { // class << self
		for !p.eof() && p.cur().kind != tNewline {
			p.i++
		}
		p.rubyBody("class")
		p.takeWord("end")
		return
	}
	c := &class{file: p.f, line: line, iface: module}
	for p.cur().kind == tIdent || p.is("::") {
		if t := p.next(); t.kind == tIdent {
			c.name = t.s
			if n := p.cur(); !(n.kind == tOp && n.s == "::") {
				break
			}
		}
	}
	if p.take("<") {
		x := p.bin(8)
		b := lastName(dotted(x))
		if x.op == xIndex { // ActiveRecord::Migration[7.0]
			b = lastName(dotted(x.x))
		}
		c.bases = append(c.bases, b)
	}
	save := p.fn
	p.fn = nil
	body := p.rubyBody("class")
	p.takeWord("end")
	p.fn = save
	hidden := false
	for _, s := range body {
		switch {
		case s.kind == sFunc:
			s.fn.cls, s.fn.hidden = c, hidden
			c.funcs = append(c.funcs, s.fn)
		case s.x == nil:
		case s.kind == sExpr && s.x.op == xIdent && s.x.name == "$private", s.kind == sExpr && s.x.op == xIdent && s.x.name == "$protected":
			hidden = true
		case s.kind == sExpr && s.x.op == xIdent && s.x.name == "$public":
			hidden = false
		case s.kind == sExpr && s.x.op == xAssign && s.x.x != nil && s.x.x.op == xIdent:
			c.fields = append(c.fields, &field{name: s.x.x.name, init: s.x.args[0], line: s.line})
		case s.kind == sExpr:
			c.calls = append(c.calls, s.x)
			if _, n := callee(s.x); n == "include" || n == "extend" || n == "prepend" {
				for _, a := range s.x.args {
					c.bases = append(c.bases, lastName(dotted(a)))
				}
			}
		}
	}
	c.end = p.peek(-1).line
	p.f.classes = append(p.f.classes, c)
}

// rubyContinues: the next line starts with ".name", so the call goes on.
func (p *parser) rubyContinues() bool {
	k := p.i
	for k < len(p.toks) && p.toks[k].kind == tNewline {
		k++
	}
	if k >= len(p.toks) {
		return false
	}
	t := &p.toks[k]
	return t.kind == tOp && (t.s == "." || t.s == "&.")
}

var rubyStop = map[string]bool{"if": true, "unless": true, "while": true, "until": true, "and": true, "or": true, "then": true, "do": true, "end": true, "rescue": true, "in": true, "else": true,
	"elsif": true, "when": true, "ensure": true}

// rubyCommand reports whether arguments without brackets follow l.
func (p *parser) rubyCommand(l *expr) bool {
	if l.op != xIdent && l.op != xMember {
		return false
	}
	prev, t, n := p.peek(-1), p.cur(), p.peek(1)
	if prev.v || prev.kind != tIdent && prev.kind != tSym || !t.sp || t.nl || constWords[prev.s] != "" || prev.s == "self" {
		return false
	}
	switch t.kind {
	case tStr, tNum, tSym, tRegex:
		return true
	case tIdent:
		return t.v || !rubyStop[t.s]
	case tOp:
		switch t.s {
		case "[":
			return true
		case "::", "->":
			return true
		case "*", "&", "-", "**":
			return !n.sp
		case "!":
			return !n.sp && !(n.kind == tOp && n.s == "=")
		}
	}
	return false
}

// rubyArgs reads arguments without brackets.
func (p *parser) rubyArgs(l *expr) *expr {
	c := &expr{op: xCall, x: l, line: l.line}
	for !p.eof() {
		from := p.i
		c.args = append(c.args, p.argument())
		if !p.is(",") || p.i == from {
			break
		}
		p.i++
		p.skipNL()
	}
	return c
}

// rubyBlock adds "do |x| ... end" or "{ |x| ... }" to a call.
func (p *parser) rubyBlock(l *expr) *expr {
	if l.op != xCall {
		l = &expr{op: xCall, x: l, line: l.line}
	}
	line := p.cur().line
	brace := p.is("{")
	stop := "do"
	end := -1
	if brace {
		end, stop = p.closeOf(p.i), "}"
	}
	p.i++
	p.skipNL()
	f := &fn{file: p.f, line: line, lambda: true, outer: p.fn}
	if p.take("|") {
		k := p.i
		for k < len(p.toks) && !(p.toks[k].kind == tOp && p.toks[k].s == "|") {
			k++
		}
		f.params = p.rubyParams(k)
		p.i = k + 1
	} else if p.is("||") {
		p.i++
	}
	save, saveDo, saveObj := p.fn, p.noDo, p.noObj
	p.fn, p.noDo, p.noObj = f, false, false
	body := p.rubyBody(stop)
	if !brace && (p.word("rescue") || p.word("ensure")) {
		s := &stmt{kind: sTry, body: body, line: line}
		p.rubyRescue(s)
		body = []*stmt{s}
	}
	p.fn, p.noDo, p.noObj = save, saveDo, saveObj
	if brace {
		p.i = end
	} else {
		p.takeWord("end")
	}
	rubyReturn(body)
	f.body, f.end = body, p.peek(-1).line
	l.args = append(l.args, &expr{op: xLambda, fn: f, line: line})
	return l
}

// rubyLambda reads "->(x) { ... }".
func (p *parser) rubyLambda() *expr {
	line := p.cur().line
	p.i++
	var ps []param
	if p.is("(") {
		end := p.closeOf(p.i)
		p.i++
		ps = p.rubyParams(end - 1)
		p.i = end
	} else {
		for p.cur().kind == tIdent && !p.word("do") {
			ps = append(ps, param{name: p.next().s})
			p.take(",")
		}
	}
	if !p.is("{") && !p.word("do") {
		return &expr{op: xNone, line: line}
	}
	c := p.rubyBlock(&expr{op: xIdent, name: "lambda", line: line})
	l := c.args[len(c.args)-1]
	l.fn.params = ps
	return l
}
