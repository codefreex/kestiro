// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package access

// enum reads a list of named values: enum OrderStatus { Pending, Paid }. What a
// record is set to, and what a check compares with, is often written this way.
// The current word is "enum".
func (p *parser) enum() *stmt {
	line := p.next().line
	c := &class{file: p.f, line: line}
	if p.cur().kind == tIdent {
		c.name = p.next().s
	}
	for !p.eof() && !p.is("{") && !p.is(";") {
		p.i++ // : string, implements HasLabel
	}
	if !p.is("{") {
		return nil
	}
	end := p.closeOf(p.i)
	p.i++
	all := &expr{op: xObj, line: line}
	for p.i < end-1 {
		from := p.i
		p.enumValue(c, all, end-1)
		if p.is(";") && p.lang == java {
			p.i++
			for p.i < end-1 { // fields and methods after the values
				at := p.i
				p.classMember(c, end-1)
				if p.i == at {
					p.i++
				}
			}
		}
		if p.i == from {
			p.i++
		}
	}
	p.i = end
	c.end = p.peek(-1).line
	if c.name == "" {
		return nil
	}
	if p.lang == js {
		return &stmt{kind: sExpr, line: line, x: &expr{op: xAssign, name: "=", line: line, x: &expr{op: xIdent, name: c.name, line: line}, args: []*expr{all}}}
	}
	p.f.enums = append(p.f.enums, c)
	return nil
}

func (p *parser) enumValue(c *class, all *expr, end int) {
	for p.is("@") {
		p.annotation()
	}
	for p.is("[") && p.lang == cs || p.is("#") && p.isAt(1, "[") {
		if p.is("#") {
			p.i++
		}
		p.csAttributes()
	}
	t := p.cur()
	if p.lang == php {
		if t.kind != tIdent || t.s != "case" {
			p.classMember(c, end)
			return
		}
		p.i++
		t = p.cur()
	}
	if t.kind != tIdent && t.kind != tStr {
		return
	}
	p.i++
	v := &expr{op: xStr, name: t.s, line: t.line}
	if p.is("(") {
		p.i = p.closeOf(p.i)
	}
	if p.take("=") {
		if x := p.bin(1); x != nil && x.op == xStr {
			v = x
		}
	}
	if p.is("{") {
		p.i = p.closeOf(p.i)
	}
	c.fields = append(c.fields, &field{name: t.s, init: v, line: t.line})
	all.args = append(all.args, &expr{op: xPair, name: t.s, line: t.line, args: []*expr{v}})
	if !p.take(",") && p.lang == php {
		p.take(";")
	}
}

// enum finds the list of values with this name.
func (p *project) enum(name string, from *file) *class {
	var best *class
	score := -1
	for _, c := range p.enums[typeBase(name)] {
		if from != nil && c.file.lang != from.lang {
			continue
		}
		n := 0
		if from != nil {
			n = common(c.file.path, from.path)
		}
		if n > score {
			best, score = c, n
		}
	}
	return best
}
