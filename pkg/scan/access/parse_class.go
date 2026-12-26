// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package access

// declaration reads modifiers and then a class, function or member at the
// statement level. ds are annotations already read.
func (p *parser) declaration(ds []*deco) *stmt {
	mods := map[string]bool{}
	for {
		t := p.cur()
		switch {
		case p.is("@") && p.lang != php:
			ds = append(ds, p.annotation())
			continue
		case p.is("[") && p.lang == cs && p.isAttribute():
			ds = append(ds, p.csAttributes()...)
			continue
		case p.is("#") && p.isAt(1, "["):
			p.i++
			ds = append(ds, p.csAttributes()...)
			continue
		case t.kind == tIdent && !t.v && t.s == "enum" && p.peek(1).kind == tIdent && p.peek(1).s != "class":
			s := p.enum()
			if s != nil && mods["export"] {
				p.f.exports[s.x.x.name] = s.x.x
			}
			return s
		case t.kind == tIdent && !t.v && modifiers[t.s] && p.peek(1).kind == tIdent && !(t.s == "default" && p.lang == js):
			mods[t.s] = true
			p.i++
			continue
		case mods["export"] && p.lang == js && p.word("default"): // @Injectable() export default class
			mods["default"] = true
			p.i++
			continue
		case t.kind == tIdent && t.s == "export":
			p.i++
			p.takeWord("default")
			s := p.declaration(ds)
			return s
		}
		break
	}
	t := p.cur()
	line := t.line
	switch t.s {
	case "class", "interface", "trait", "struct", "record", "object", "enum":
		if t.kind == tIdent && !t.v {
			p.i++
			if t.s == "record" && (p.word("class") || p.word("struct")) || t.s == "enum" && p.word("class") {
				p.i++
			}
			c := p.class(ds, line)
			if c != nil {
				c.iface = t.s == "interface"
				if p.lang == js && mods["export"] {
					n := c.name
					if mods["default"] {
						n = "default"
					}
					p.f.exports[n] = &expr{op: xIdent, name: c.name, line: line}
				}
			}
			return nil
		}
	case "function":
		if s, ok := p.keyword(t); ok {
			if s != nil && s.fn != nil {
				s.fn.decos = ds
			}
			return s
		}
	case "fun":
		if p.lang == kt {
			return p.ktFun(ds)
		}
	case "typealias":
		p.endStmt()
		return nil
	}
	if p.lang == cs || p.lang == java || p.lang == kt {
		// A member outside a class (C# local function, JShell style code).
		if s := p.typedLocal(); s != nil {
			return s
		}
	}
	return p.exprStmt()
}

func (p *parser) ktFun(ds []*deco) *stmt {
	line := p.cur().line
	p.takeWord("fun")
	if p.is("<") {
		if e := p.angles(p.i); e > 0 {
			p.i = e
		}
	}
	name := ""
	for p.cur().kind == tIdent {
		name = p.next().s
		if p.is("<") {
			if e := p.angles(p.i); e > 0 {
				p.i = e
			}
		}
		p.take("?")
		if !p.take(".") {
			break
		}
	}
	f := p.function(name, line)
	f.decos = ds
	p.keep(f)
	return &stmt{kind: sFunc, fn: f, line: line}
}

// class reads from the class name on.
func (p *parser) class(ds []*deco, line int32) *class {
	c := &class{decos: ds, file: p.f, line: line}
	if p.cur().kind == tIdent && p.cur().s != "extends" {
		c.name = p.next().s
	}
	if p.is("<") {
		if e := p.angles(p.i); e > 0 {
			p.i = e
		}
	}
	for p.lang == kt && (p.cur().kind == tIdent && (p.cur().s == "constructor" || modifiers[p.cur().s]) || p.is("@")) {
		if p.is("@") {
			p.annotation()
			continue
		}
		p.i++
	}
	if p.is("(") && (p.lang == cs || p.lang == java || p.lang == kt) {
		for _, a := range p.params() {
			c.fields = append(c.fields, &field{name: a.name, typ: a.typ, decos: a.decos, line: line})
		}
	}
	for !p.eof() && !p.is("{") && !p.is(";") && !(p.lang == kt && p.cur().nl && !p.is(":")) {
		t := p.cur()
		switch {
		case t.kind == tIdent && (t.s == "extends" || t.s == "implements" || t.s == "with" || t.s == "permits"):
			p.i++
		case t.kind == tIdent && t.s == "where":
			for !p.eof() && !p.is("{") {
				p.i++
			}
		case t.kind == tIdent:
			name := ""
			for p.cur().kind == tIdent {
				name = p.next().s
				if !p.take(".") {
					break
				}
			}
			if p.is("<") {
				if e := p.angles(p.i); e > 0 {
					// Repository<Order, Long>: keep the first type.
					name += "<" + p.peek(1).s + ">"
					p.i = e
				}
			}
			c.bases = append(c.bases, name)
			if p.is("(") {
				// extends mixin(Base), Kotlin Base(args)
				for _, a := range p.args() {
					if a.op == xIdent && p.lang == js {
						c.bases = append(c.bases, a.name)
					}
				}
			}
		default:
			p.i++
		}
	}
	if !p.is("{") {
		p.take(";")
		c.end = p.peek(-1).line
		p.f.classes = append(p.f.classes, c)
		return c
	}
	p.classBody(c)
	p.f.classes = append(p.f.classes, c)
	return c
}

func (p *parser) classBody(c *class) {
	end := p.closeOf(p.i)
	p.i++
	saveFn := p.fn
	p.fn = nil
	for p.i < end-1 {
		from := p.i
		p.classMember(c, end-1)
		if p.i == from {
			p.i++
		}
	}
	p.i = end
	p.fn = saveFn
	c.end = p.peek(-1).line
	for _, f := range c.funcs {
		f.cls = c
	}
}

func (p *parser) addMethod(c *class, f *fn, ds []*deco, mods map[string]bool) {
	f.decos, f.cls = ds, c
	f.static = mods["static"]
	f.hidden = mods["private"] || mods["protected"]
	c.funcs = append(c.funcs, f)
	p.f.funcs = append(p.f.funcs, f)
	// Constructor parameters with a modifier are fields.
	if f.name == "constructor" || f.name == "__construct" || f.name == c.name {
		for _, a := range f.params {
			fl := &field{name: a.name, typ: a.typ, decos: a.decos, line: f.line}
			for _, d := range a.decos {
				if d.name != "" && d.name[0] == '$' {
					c.fields = append(c.fields, fl)
					fl = nil
					break
				}
			}
			if fl != nil && a.typ != "" {
				// this.x = x in the body: remember the type.
				walkStmts(f.body, false, func(e *expr) bool {
					if fl != nil && e.op == xAssign && len(e.args) > 0 && e.args[0] != nil && e.args[0].op == xIdent && e.args[0].name == a.name {
						if n := lastName(dotted(e.x)); n != "" {
							c.fields = append(c.fields, &field{name: n, typ: a.typ, line: f.line})
							fl = nil
						}
					}
					return true
				})
			}
		}
	}
}

func (p *parser) classMember(c *class, end int) {
	var ds []*deco
	mods := map[string]bool{}
	for p.i < end {
		t := p.cur()
		switch {
		case p.is(";") || p.is(","):
			p.i++
			return
		case p.is("@"):
			ds = append(ds, p.annotation())
			continue
		case p.is("[") && p.lang == cs:
			ds = append(ds, p.csAttributes()...)
			continue
		case p.is("#") && p.isAt(1, "["):
			p.i++
			ds = append(ds, p.csAttributes()...)
			continue
		case p.is("*"):
			p.i++
			continue
		case t.kind == tIdent && !t.v && t.s == "enum" && p.peek(1).kind == tIdent && p.peek(1).s != "class" && (p.isAt(2, "{") || p.isAt(2, ":") || p.peek(2).s == "implements"):
			p.enum()
			return
		case t.kind == tIdent && !t.v && (modifiers[t.s] || p.lang == js && (t.s == "get" || t.s == "set")) && !(p.isAt(1, "(") || p.isAt(1, "=") || p.isAt(1, ";") || p.isAt(1, ":")):
			mods[t.s] = true
			p.i++
			continue
		}
		break
	}
	if p.i >= end {
		return
	}
	t := p.cur()
	line := t.line
	if t.kind == tOp && t.s == "{" { // static or init block
		f := &fn{name: "$init", file: p.f, line: line}
		p.fn = f
		f.body = p.block()
		p.fn = nil
		c.funcs = append(c.funcs, f)
		return
	}
	if t.kind == tIdent && !t.v {
		switch t.s {
		case "class", "interface", "enum", "struct", "record", "trait", "object":
			if p.peek(1).kind == tIdent || t.s == "object" && p.lang == kt {
				p.i++
				if p.word("class") || p.word("struct") {
					p.i++
				}
				n := p.class(ds, line)
				if mods["companion"] && n != nil {
					for _, f := range n.funcs {
						f.static = true
						c.funcs = append(c.funcs, f)
					}
				}
				return
			}
		case "use":
			if p.lang == php {
				p.i++
				for !p.eof() && !p.is(";") && !p.is("{") {
					if x := p.next(); x.kind == tIdent {
						c.bases = append(c.bases, x.s)
					}
				}
				if p.is("{") {
					p.i = p.closeOf(p.i)
				}
				return
			}
		case "case":
			if p.lang == php {
				p.endStmt()
				return
			}
		case "function":
			if p.lang == php {
				p.i++
				p.take("&")
				name := p.next().s
				p.addMethod(c, p.function(name, line), ds, mods)
				return
			}
		case "fun":
			if p.lang == kt {
				if s := p.ktFun(ds); s != nil && s.fn != nil {
					// ktFun recorded it already.
					s.fn.cls, s.fn.hidden = c, mods["private"] || mods["protected"]
					c.funcs = append(c.funcs, s.fn)
				}
				return
			}
		case "val", "var":
			if p.lang == kt {
				p.i++
				s := p.varStmt(line, false)
				if a := s.x; a != nil && a.op == xAssign {
					fl := &field{name: a.x.name, decos: ds, line: line, init: a.args[0]}
					if v := a.args[0]; v.op == xTyped {
						fl.typ, fl.init = v.name, v.x
					}
					c.fields = append(c.fields, fl)
				}
				for (p.word("get") || p.word("set")) && p.isAt(1, "(") {
					p.i++
					p.function("", line)
				}
				return
			}
		case "init":
			if p.lang == kt && p.isAt(1, "{") {
				p.i++
				p.block()
				return
			}
		case "constructor":
			if p.lang == kt {
				p.i++
				p.function(c.name, line)
				return
			}
		}
	}
	switch p.lang {
	case js:
		p.jsMember(c, ds, mods, line, end)
	case php:
		p.phpField(c, ds, line, end)
	default:
		p.typedMember(c, ds, mods, line, end)
	}
}

func (p *parser) jsMember(c *class, ds []*deco, mods map[string]bool, line int32, end int) {
	t := p.cur()
	if t.kind == tOp && t.s == "[" { // [computed]
		p.i = p.closeOf(p.i)
		if p.is("(") {
			p.function("", line)
		}
		return
	}
	if t.kind != tIdent && t.kind != tStr && t.kind != tNum {
		return
	}
	p.i++
	p.take("?")
	p.take("!")
	if p.is("(") || p.is("<") {
		f := p.function(t.s, line)
		if f.body == nil && f.name != "constructor" && p.lang == js && f.end == line && !c.iface {
			// An overload without a body.
			if len(f.params) == 0 && f.body == nil {
				c.funcs = append(c.funcs, f)
				f.decos = ds
				return
			}
		}
		p.addMethod(c, f, ds, mods)
		return
	}
	fl := &field{name: t.s, decos: ds, line: line}
	if p.take(":") {
		fl.typ = p.declType()
	}
	if p.take("=") {
		fl.init = p.expr()
		if fl.init.op == xLambda && fl.init.fn != nil {
			fl.init.fn.name = t.s
			fl.init.fn.cls = c
			fl.init.fn.decos = ds
			c.funcs = append(c.funcs, fl.init.fn)
			p.keep(fl.init.fn)
		} else {
			p.nameWrapped(t.s, fl.init)
			for _, a := range fl.init.args {
				if a != nil && a.op == xLambda && a.fn != nil && a.fn.name == t.s {
					a.fn.cls = c
					c.funcs = append(c.funcs, a.fn)
				}
			}
		}
	}
	c.fields = append(c.fields, fl)
	if p.i < end {
		p.take(";")
	}
}

func (p *parser) phpField(c *class, ds []*deco, line int32, end int) {
	typ := ""
	for p.i < end && !p.is(";") {
		t := p.cur()
		if t.kind == tIdent && (t.v || p.isAt(1, "=")) {
			p.i++
			fl := &field{name: t.s, typ: typ, decos: ds, line: line}
			if p.take("=") {
				fl.init = p.bin(1)
			}
			if p.is("{") {
				p.i = p.closeOf(p.i)
				c.fields = append(c.fields, fl)
				return
			}
			c.fields = append(c.fields, fl)
			if !p.take(",") {
				break
			}
			continue
		}
		if t.kind == tIdent {
			typ = t.s
		}
		p.i++
	}
	p.take(";")
}

// typedMember reads methods, constructors, properties and fields of Java
// and C#.
func (p *parser) typedMember(c *class, ds []*deco, mods map[string]bool, line int32, end int) {
	typ, name := "", ""
	for p.i < end {
		t := p.cur()
		if t.kind == tIdent {
			if name != "" {
				typ += name
			}
			name = t.s
			p.i++
			if t.s == "operator" {
				p.endStmt()
				return
			}
			continue
		}
		if t.kind != tOp {
			p.i++
			continue
		}
		switch t.s {
		case "<":
			e := p.angles(p.i)
			if e < 0 {
				p.i++
				continue
			}
			typ += name
			name = ""
			for ; p.i < e; p.i++ {
				typ += p.cur().s
			}
			continue
		case "[":
			if p.lang == cs && name == "this" {
				p.i = p.closeOf(p.i)
				continue
			}
			typ += name + "[]"
			name = ""
			p.i = p.closeOf(p.i)
			continue
		case "?", ".":
			p.i++
			if t.s == "." {
				typ += name + "."
				name = ""
			}
			continue
		case "(":
			f := p.function(name, line)
			f.ret = typ
			p.addMethod(c, f, ds, mods)
			return
		case "=":
			fl := &field{name: name, typ: typ, decos: ds, line: line}
			p.i++
			fl.init = p.bin(1)
			if fl.init.op == xLambda && fl.init.fn != nil {
				fl.init.fn.name = name
				p.keep(fl.init.fn)
			}
			c.fields = append(c.fields, fl)
			for p.take(",") {
				if n := p.cur(); n.kind == tIdent {
					p.i++
					c.fields = append(c.fields, &field{name: n.s, typ: typ, decos: ds, line: line})
					if p.take("=") {
						p.bin(1)
					}
				}
			}
			p.take(";")
			return
		case ";", ",":
			p.i++
			if name != "" && (typ != "" || t.s == ";") {
				c.fields = append(c.fields, &field{name: name, typ: typ, decos: ds, line: line})
			}
			if t.s == "," && typ != "" {
				name = ""
				continue
			}
			return
		case "{": // a C# property, or an enum constant with a body
			body := p.closeOf(p.i)
			fl := &field{name: name, typ: typ, decos: ds, line: line}
			if p.lang == cs {
				for k := p.i + 1; k < body-1; k++ {
					if x := &p.toks[k]; x.kind == tIdent && x.s == "get" && (p.toks[k+1].s == "=>" || p.toks[k+1].s == "{") {
						p.i = k + 1
						if p.take("=>") {
							fl.init = p.expr()
						} else {
							fl.init = p.stmtExpr(&stmt{kind: sBlock, line: line, body: p.block()}, line)
						}
						break
					}
				}
			}
			p.i = body
			if p.is("=") {
				p.i++
				fl.init = p.bin(1)
				p.take(";")
			}
			c.fields = append(c.fields, fl)
			return
		case "=>":
			p.i++
			c.fields = append(c.fields, &field{name: name, typ: typ, decos: ds, line: line, init: p.expr()})
			p.take(";")
			return
		}
		p.i++
	}
}

// ktLambda reads "{ a, b -> body }".
func (p *parser) ktLambda() *expr {
	line := p.cur().line
	end := p.closeOf(p.i)
	f := &fn{file: p.f, line: line, lambda: true, outer: p.fn}
	arrow := -1
	for k := p.i + 1; k < end-1; k++ {
		t := &p.toks[k]
		if t.kind == tOp && t.s == "->" {
			arrow = k
			break
		}
		if t.nl && k > p.i+1 || t.kind == tOp && (t.s == "{" || t.s == ";" || t.s == "=") {
			break
		}
	}
	if arrow > 0 {
		for k := p.i + 1; k < arrow; k++ {
			if t := &p.toks[k]; t.kind == tIdent && (k == p.i+1 || p.toks[k-1].s == "," || p.toks[k-1].s == "(") {
				f.params = append(f.params, param{name: t.s})
			}
		}
		p.i = arrow // block() steps over the current token
	} else {
		f.params = []param{{name: "it"}}
	}
	save := p.fn
	p.fn = f
	p.i++
	for p.i < end-1 {
		from := p.i
		if s := p.stmt(); s != nil {
			f.body = append(f.body, s)
		}
		if p.i == from {
			p.i++
		}
	}
	p.i = end
	p.fn = save
	// The last expression is the value.
	if n := len(f.body); n > 0 && f.body[n-1].kind == sExpr {
		f.body[n-1].kind = sReturn
	}
	f.end = p.peek(-1).line
	return &expr{op: xLambda, fn: f, line: line}
}

// ktTrailing adds a trailing lambda to a call.
func (p *parser) ktTrailing(call *expr) {
	for p.is("{") && !p.cur().nl && !p.noObj {
		call.args = append(call.args, p.ktLambda())
	}
}
