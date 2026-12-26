// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package access

// Python: blocks follow the indentation tokens.

// pyBlock reads statements up to the end of the block, or of the file.
func (p *parser) pyBlock(top bool) []*stmt {
	var out []*stmt
	for !p.eof() {
		switch p.cur().kind {
		case tNewline:
			p.i++
			continue
		case tDedent:
			if top {
				p.i++
				continue
			}
			p.i++
			return out
		case tIndent:
			p.i++
			out = append(out, p.pyBlock(false)...)
			continue
		}
		from := p.i
		if s := p.pyStmt(); s != nil {
			out = append(out, s)
		}
		if p.i == from {
			p.i++
		}
	}
	return out
}

// pySuite reads ": ..." on one line or as an indented block.
func (p *parser) pySuite() []*stmt {
	for !p.eof() && !p.is(":") && p.cur().kind != tNewline {
		if m := int(p.match[p.i]); m > p.i {
			p.i = m
		}
		p.i++
	}
	p.take(":")
	if p.cur().kind != tNewline {
		var out []*stmt
		for !p.eof() && p.cur().kind != tNewline {
			from := p.i
			if s := p.pyStmt(); s != nil {
				out = append(out, s)
			}
			if p.peek(-1).kind == tNewline {
				return out
			}
			if p.i == from {
				p.i++
			}
		}
		p.i++
		return out
	}
	p.i++
	for p.cur().kind == tNewline {
		p.i++
	}
	if p.cur().kind != tIndent {
		return nil
	}
	p.i++
	return p.pyBlock(false)
}

// pyEnd steps over the rest of the line.
func (p *parser) pyEnd() {
	for !p.eof() {
		if p.take(";") {
			return
		}
		switch p.cur().kind {
		case tNewline:
			p.i++
			return
		case tDedent, tIndent:
			return
		}
		if m := int(p.match[p.i]); m > p.i {
			p.i = m
		}
		p.i++
	}
}

func (p *parser) pyStmt() *stmt {
	t := p.cur()
	line := t.line
	mk := func(k stmtKind) *stmt { return &stmt{kind: k, line: line} }
	if t.kind == tOp && t.s == "@" {
		var ds []*deco
		for p.is("@") {
			d := &deco{line: p.cur().line}
			p.i++
			x := p.bin(3)
			d.name = dotted(x)
			if x.op == xCall {
				d.name, d.args = dotted(x.x), x.args
			}
			ds = append(ds, d)
			p.pyEnd()
			for p.cur().kind == tNewline {
				p.i++
			}
		}
		p.takeWord("async")
		switch {
		case p.word("def"):
			return p.pyDef(ds)
		case p.word("class"):
			p.pyClass(ds)
			return nil
		}
		return nil
	}
	if t.kind == tIdent && !p.isAt(1, "=") && (!p.isAt(1, ".") || t.s == "from") {
		switch t.s {
		case "def":
			return p.pyDef(nil)
		case "class":
			if p.peek(1).kind == tIdent {
				p.pyClass(nil)
				return nil
			}
		case "async":
			p.i++
			return p.pyStmt()
		case "if", "elif":
			p.i++
			s := mk(sIf)
			s.x = p.bin(1)
			s.body = p.pySuite()
			for p.cur().kind == tNewline {
				p.i++
			}
			if p.word("elif") {
				if a := p.pyStmt(); a != nil {
					s.alt = []*stmt{a}
				}
			} else if p.word("else") {
				p.i++
				s.alt = p.pySuite()
			}
			return s
		case "for":
			p.i++
			s := mk(sLoop)
			v := p.bin(9)
			for p.take(",") {
				v = p.mk(xArr, "", nil, v, p.bin(9))
			}
			s.vars = v
			p.takeWord("in")
			s.x = p.pyTuple()
			s.body = p.pySuite()
			if p.takeWord("else") {
				s.alt = p.pySuite()
			}
			return s
		case "while":
			p.i++
			s := mk(sLoop)
			s.x = p.bin(1)
			s.body = p.pySuite()
			if p.takeWord("else") {
				s.alt = p.pySuite()
			}
			return s
		case "try":
			p.i++
			s := mk(sTry)
			s.body = p.pySuite()
			for {
				for p.cur().kind == tNewline {
					p.i++
				}
				switch {
				case p.word("except"):
					c := &stmt{kind: sBlock, line: p.cur().line}
					p.i++
					p.take("*")
					if !p.is(":") {
						p.pyTuple()
						if p.takeWord("as") {
							c.x = &expr{op: xIdent, name: p.next().s, line: c.line}
						}
					}
					c.body = p.pySuite()
					s.more = append(s.more, c)
					continue
				case p.word("else"):
					p.i++
					s.body = append(s.body, p.pySuite()...)
					continue
				case p.word("finally"):
					p.i++
					s.alt = p.pySuite()
				}
				return s
			}
		case "with":
			p.i++
			s := mk(sBlock)
			paren := p.is("(")
			if paren {
				// with (open(a) as f, open(b) as g):
				k := p.closeOf(p.i)
				paren = k < len(p.toks) && p.toks[k].s == ":"
				if paren {
					p.i++
				}
			}
			var all []*expr
			for {
				x := p.bin(2)
				if p.takeWord("as") {
					x = &expr{op: xAssign, name: "=", x: p.bin(9), args: []*expr{x}, line: line}
				}
				all = append(all, x)
				if !p.take(",") {
					break
				}
			}
			s.x = &expr{op: xArr, args: all, line: line}
			s.body = p.pySuite()
			return s
		case "return":
			p.i++
			s := mk(sReturn)
			if k := p.cur().kind; k != tNewline && k != tEOF && k != tDedent {
				s.x = p.pyTuple()
			}
			p.pyEnd()
			return s
		case "raise":
			p.i++
			s := mk(sThrow)
			if k := p.cur().kind; k != tNewline && k != tEOF && k != tDedent {
				s.x = p.bin(1)
			}
			p.pyEnd()
			return s
		case "assert":
			p.i++
			s := mk(sExpr)
			c := p.bin(1)
			if p.take(",") {
				p.bin(1)
			}
			s.x = &expr{op: xCall, x: &expr{op: xIdent, name: "$assert", line: line}, args: []*expr{c}, line: line}
			p.pyEnd()
			return s
		case "break", "continue":
			p.i++
			p.pyEnd()
			return mk(sBreak)
		case "pass", "global", "nonlocal":
			p.pyEnd()
			return nil
		case "import":
			p.i++
			for p.cur().kind == tIdent {
				mod := p.next().s
				first := mod
				for p.take(".") {
					mod += "." + p.next().s
				}
				if p.takeWord("as") {
					first = p.next().s
					p.f.imports[first] = imp{mod, ""}
				} else {
					p.f.imports[first] = imp{first, ""}
					if mod != first {
						p.f.imports["$"+mod] = imp{mod, ""}
					}
				}
				if !p.take(",") {
					break
				}
			}
			p.pyEnd()
			return nil
		case "from":
			p.i++
			mod := ""
			for p.is(".") || p.is("...") || p.is("..") {
				mod += p.next().s
			}
			for p.cur().kind == tIdent && p.cur().s != "import" {
				mod += p.next().s
				if p.take(".") {
					mod += "."
				}
			}
			if p.cur().s == "import" { // "from . import x": the word stands behind a dot
				p.i++
			}
			for !p.eof() && p.cur().kind != tNewline {
				n := p.next()
				if n.kind == tOp && n.s == "*" {
					p.f.imports["$all:"+mod] = imp{mod, "*"}
				}
				if n.kind != tIdent {
					continue
				}
				local := n.s
				if p.takeWord("as") {
					local = p.next().s
				}
				p.f.imports[local] = imp{mod, n.s}
			}
			p.pyEnd()
			return nil
		case "del":
			p.i++
			s := mk(sExpr)
			s.x = &expr{op: xUn, name: "delete", x: p.pyTuple(), line: line}
			p.pyEnd()
			return s
		case "match":
			if n := p.peek(1); n.kind == tIdent || n.kind == tOp && n.s == "(" {
				return p.pyMatch(line)
			}
		}
	}
	s := mk(sExpr)
	s.x = p.pyTuple()
	if p.take(":") { // x: int = 1
		typ := p.bin(3)
		s.x = &expr{op: xTyped, name: dotted(typ), x: s.x, line: line}
	}
	l := s.x
	for t := p.cur(); t.kind == tOp && assignOps[t.s] && t.s != ":="; t = p.cur() {
		p.i++
		r := p.pyTuple()
		if l.op == xTyped {
			l = &expr{op: xAssign, name: t.s, x: l.x, args: []*expr{{op: xTyped, name: l.name, x: r, line: line}}, line: line}
		} else if l.op == xAssign { // a = b = c
			l = &expr{op: xArr, line: line, args: []*expr{
				{op: xAssign, name: "=", x: l.args[0], args: []*expr{r}, line: line},
				{op: xAssign, name: "=", x: l.x, args: []*expr{r}, line: line}}}
		} else {
			l = &expr{op: xAssign, name: t.s, x: l, args: []*expr{r}, line: line}
		}
	}
	s.x = l
	p.pyEnd()
	return s
}

// pyMatch reads match statements as a switch.
func (p *parser) pyMatch(line int32) *stmt {
	p.i++
	s := &stmt{kind: sSwitch, line: line}
	s.x = p.pyTuple()
	p.take(":")
	for p.cur().kind == tNewline {
		p.i++
	}
	if p.cur().kind != tIndent {
		return s
	}
	p.i++
	for !p.eof() {
		if p.cur().kind == tNewline {
			p.i++
			continue
		}
		if p.cur().kind == tDedent {
			p.i++
			break
		}
		c := &stmt{kind: sBlock, line: p.cur().line}
		if p.takeWord("case") {
			if !p.word("_") {
				c.x = p.bin(3)
			}
		}
		from := p.i
		c.body = p.pySuite()
		s.more = append(s.more, c)
		if p.i == from {
			p.i++
		}
	}
	return s
}

func (p *parser) pyTuple() *expr {
	e := p.bin(1)
	if p.word("for") {
		return p.comprehension(e)
	}
	if !p.is(",") {
		return e
	}
	out := &expr{op: xArr, args: []*expr{e}, line: e.line}
	for p.take(",") {
		k := p.cur()
		if k.kind == tNewline || k.kind == tOp && (k.s == "=" || k.s == ")" || k.s == "]" || k.s == ":") {
			break
		}
		out.args = append(out.args, p.bin(1))
	}
	return out
}

func (p *parser) pyParams() []param {
	end := p.closeOf(p.i)
	p.i++
	var out []param
	for p.i < end-1 {
		from := p.i
		if p.take(",") || p.take("/") {
			continue
		}
		if p.take("*") || p.take("**") {
			if p.is(",") {
				continue
			}
		}
		if p.cur().kind == tIdent {
			pr := param{name: p.next().s}
			if p.take(":") {
				a := p.bin(3)
				pr.typ = typeText(a)
				// Annotated[User, Depends(get_user)]
				if a.op == xIndex {
					walk(a, func(e *expr) bool {
						if e.op == xCall && pr.def == nil {
							pr.def = e
						}
						return true
					})
				}
			}
			if p.take("=") {
				d := p.bin(1)
				if pr.def == nil || d.op == xCall {
					pr.def = d
				}
			}
			out = append(out, pr)
		}
		if p.i == from {
			p.i++
		}
	}
	p.i = end
	return out
}

// typeText names an annotation: Order, List<Order>.
func typeText(a *expr) string {
	switch a.op {
	case xIndex:
		inner := a.args[0]
		if inner.op == xArr && len(inner.args) > 0 {
			inner = inner.args[0]
		}
		n := lastName(dotted(a.x))
		if n == "Annotated" || n == "Optional" {
			return typeText(inner)
		}
		return n + "<" + typeText(inner) + ">"
	case xBin:
		return typeText(a.x)
	case xStr:
		return a.name
	}
	return lastName(dotted(a))
}

func (p *parser) pyLambdaParams() []param {
	var out []param
	for !p.eof() && !p.is(":") {
		t := p.next()
		if t.kind == tIdent {
			out = append(out, param{name: t.s})
			if p.take("=") {
				p.bin(3)
			}
		}
	}
	p.take(":")
	return out
}

func (p *parser) pyDef(ds []*deco) *stmt {
	line := p.cur().line
	p.takeWord("def")
	f := &fn{name: p.next().s, file: p.f, decos: ds, line: line, outer: p.fn}
	if p.is("[") {
		p.i = p.closeOf(p.i)
	}
	if p.is("(") {
		f.params = p.pyParams()
	}
	if p.take("->") {
		f.ret = typeText(p.bin(3))
	}
	save := p.fn
	p.fn = f
	f.body = p.pySuite()
	p.fn = save
	f.end = p.lastLine()
	p.f.funcs = append(p.f.funcs, f)
	return &stmt{kind: sFunc, fn: f, line: line}
}

// lastLine is the line of the last real token before the current one.
func (p *parser) lastLine() int32 {
	for k := p.i - 1; k >= 0; k-- {
		if t := &p.toks[k]; t.kind != tNewline && t.kind != tDedent && t.kind != tIndent {
			return t.line
		}
	}
	return 0
}

func (p *parser) pyClass(ds []*deco) {
	c := &class{decos: ds, file: p.f, line: p.cur().line}
	p.takeWord("class")
	c.name = p.next().s
	if p.is("[") {
		p.i = p.closeOf(p.i)
	}
	if p.is("(") {
		for _, a := range p.args() {
			switch {
			case a.op == xNamed:
				c.fields = append(c.fields, &field{name: "$" + a.name, init: a.args[0], line: c.line})
			case a.op == xIndex:
				c.bases = append(c.bases, typeText(a))
			default:
				c.bases = append(c.bases, lastName(dotted(a)))
			}
		}
	}
	save, from := p.fn, len(p.f.classes)
	p.fn = nil
	body := p.pySuite()
	p.fn = save
	c.inner = append(c.inner, p.f.classes[from:]...)
	p.pyClassBody(c, body)
	c.end = p.lastLine()
	p.f.classes = append(p.f.classes, c)
}

func (p *parser) pyClassBody(c *class, body []*stmt) {
	for _, s := range body {
		switch s.kind {
		case sFunc:
			s.fn.cls = c
			c.funcs = append(c.funcs, s.fn)
			for _, d := range s.fn.decos {
				if d.name == "staticmethod" {
					s.fn.static = true
				}
			}
			if s.fn.name == "__init__" {
				for _, a := range s.fn.params {
					if a.typ != "" {
						c.fields = append(c.fields, &field{name: a.name, typ: a.typ, line: s.line})
					}
				}
			}
		case sExpr:
			x := s.x
			if x == nil {
				continue
			}
			if x.op == xTyped {
				if x.x != nil && x.x.op == xIdent {
					c.fields = append(c.fields, &field{name: x.x.name, typ: x.name, line: s.line})
				}
				continue
			}
			if x.op == xAssign && x.x != nil && x.x.op == xIdent {
				fl := &field{name: x.x.name, init: x.args[0], line: s.line}
				if v := x.args[0]; v.op == xTyped {
					fl.typ, fl.init = v.name, v.x
				}
				c.fields = append(c.fields, fl)
				continue
			}
			if x.op == xCall {
				c.calls = append(c.calls, x)
			}
		case sIf, sTry, sBlock:
			p.pyClassBody(c, s.body)
			p.pyClassBody(c, s.alt)
		}
	}
}
