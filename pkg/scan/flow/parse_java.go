// Copyright 2026 Codefreex. Licensed under the Apache License, Version 2.0.

package flow

import "strings"

// javaParser is a tolerant recursive-descent parser for the parts of Java
// that move data. It backtracks where Java needs it (types, casts, lambdas)
// and skips to the next statement when it meets something it does not know.
type javaParser struct {
	t     []tok
	p     int
	depth int
	f     *file
}

func (j *javaParser) enter() {
	j.depth++
	if j.depth > maxParseDepth {
		panic(parseFail{})
	}
}
func (j *javaParser) leave() { j.depth-- }

func (j *javaParser) cur() *tok { return &j.t[j.p] }
func (j *javaParser) at(k int) *tok {
	if j.p+k >= len(j.t) {
		return &j.t[len(j.t)-1]
	}
	return &j.t[j.p+k]
}
func (j *javaParser) next() *tok {
	t := &j.t[j.p]
	if j.p < len(j.t)-1 {
		j.p++
	}
	return t
}
func (j *javaParser) isOp(s string) bool { c := j.cur(); return c.K == tOp && c.S == s }
func (j *javaParser) isKw(s string) bool { c := j.cur(); return c.K == tIdent && c.S == s }
func (j *javaParser) accept(s string) bool {
	c := j.cur()
	if (c.K == tOp || c.K == tIdent) && c.S == s {
		j.next()
		return true
	}
	return false
}
func (j *javaParser) want(s string) {
	if !j.accept(s) {
		panic(parseFail{})
	}
}

// try runs f and rewinds when it fails.
func (j *javaParser) try(f func()) bool {
	p, d := j.p, j.depth
	if guard(f) {
		return true
	}
	j.p, j.depth = p, d
	return false
}

func parseJava(path, src string) *file {
	f := &file{Path: path, Lang: "java", Imports: map[string]string{}}
	j := &javaParser{t: lexJava(src), f: f}
	for j.cur().K != tEOF {
		switch {
		case j.isKw("package"):
			j.skipPast(";")
		case j.isKw("import"):
			j.next()
			j.accept("static")
			var parts []string
			for j.cur().K == tIdent || j.isOp(".") || j.isOp("*") {
				if t := j.next(); t.S != "." {
					parts = append(parts, t.S)
				}
			}
			if n := len(parts); n > 0 {
				f.Imports[parts[n-1]] = strings.Join(parts, ".")
			}
			j.accept(";")
		default:
			start := j.p
			ok := j.try(func() { f.Classes = append(f.Classes, j.typeDecl(nil)) })
			if !ok || j.p == start {
				j.p = start
				j.next()
			}
		}
	}
	return f
}

func (j *javaParser) skipPast(s string) {
	for j.cur().K != tEOF {
		if j.next().S == s {
			return
		}
	}
}

// skipGroup moves past a balanced group whose opening token is current.
func (j *javaParser) skipGroup(open, shut string) {
	d := 0
	for j.cur().K != tEOF {
		t := j.next()
		if t.K != tOp {
			continue
		}
		if t.S == open {
			d++
		} else if t.S == shut {
			d--
			if d <= 0 {
				return
			}
		}
	}
}

func (j *javaParser) annotations() []annotation {
	var out []annotation
	for j.isOp("@") && j.at(1).K == tIdent && j.at(1).S != "interface" {
		j.next()
		name := j.next().S
		for j.isOp(".") {
			j.next()
			name = j.next().S
		}
		a := annotation{Name: name}
		if j.isOp("(") {
			if !j.try(func() {
				j.next()
				for !j.isOp(")") {
					if j.cur().K == tIdent && j.at(1).K == tOp && j.at(1).S == "=" {
						j.next()
						j.next()
					}
					if j.isOp("{") {
						a.Args = append(a.Args, j.arrayInit())
					} else if j.isOp("@") {
						j.annotations()
					} else {
						a.Args = append(a.Args, j.expr())
					}
					if !j.accept(",") {
						break
					}
				}
				j.want(")")
			}) {
				j.skipGroup("(", ")")
			}
		}
		out = append(out, a)
	}
	return out
}

var javaModifiers = map[string]bool{"public": true, "private": true, "protected": true, "static": true, "final": true, "abstract": true,
	"synchronized": true, "native": true, "strictfp": true, "transient": true, "volatile": true, "default": true, "sealed": true}

type mods struct {
	ann                   []annotation
	static, final, public bool
}

func (j *javaParser) modifiers() mods {
	var m mods
	for {
		if as := j.annotations(); len(as) > 0 {
			m.ann = append(m.ann, as...)
			continue
		}
		c := j.cur()
		if c.K != tIdent || !javaModifiers[c.S] {
			return m
		}
		after := j.at(1).S
		if c.S == "default" && (after == ":" || after == "->") || c.S == "synchronized" && after == "(" {
			return m // a switch arm and a statement, not modifiers
		}
		switch c.S {
		case "static":
			m.static = true
		case "final":
			m.final = true
		case "public":
			m.public = true
		}
		j.next()
	}
}

var javaNotType = map[string]bool{"new": true, "return": true, "throw": true, "if": true, "else": true, "for": true, "while": true, "do": true,
	"switch": true, "case": true, "try": true, "catch": true, "finally": true, "instanceof": true, "this": true, "super": true, "null": true,
	"true": true, "false": true, "assert": true, "break": true, "continue": true}

// typeName reads a type and returns its simple name; arrays end in "[]".
func (j *javaParser) typeName() string {
	j.annotations()
	if j.cur().K != tIdent {
		panic(parseFail{})
	}
	name := j.next().S
	if javaNotType[name] {
		panic(parseFail{})
	}
	for {
		if j.isOp("<") {
			j.typeArgs()
			continue
		}
		if j.isOp(".") && j.at(1).K == tIdent && j.at(1).S != "class" {
			j.next()
			name = j.next().S
			continue
		}
		break
	}
	for j.isOp("[") && j.at(1).S == "]" {
		j.next()
		j.next()
		name += "[]"
	}
	return name
}

func (j *javaParser) typeArgs() {
	j.enter()
	defer j.leave()
	j.want("<")
	for !j.isOp(">") {
		if j.accept("?") {
			if j.accept("extends") || j.accept("super") {
				j.typeName()
			}
		} else {
			j.typeName()
			if j.accept("extends") {
				j.typeName()
			}
			for j.accept("&") {
				j.typeName()
			}
		}
		if !j.accept(",") {
			break
		}
	}
	j.want(">")
}

func (j *javaParser) typeDecl(outer *class) *class {
	j.enter()
	defer j.leave()
	return j.typeDeclAfter(j.modifiers(), outer)
}

func (j *javaParser) typeDeclAfter(m mods, outer *class) *class {
	c := &class{Ann: m.ann, Fields: map[string]*field{}, Outer: outer, File: j.f, Public: m.public}
	enum, record := false, false
	switch {
	case j.accept("class"):
	case j.accept("interface"):
		c.Iface = true
	case j.accept("enum"):
		enum = true
	case j.isKw("record") && j.at(1).K == tIdent:
		j.next()
		record = true
	case j.isOp("@") && j.at(1).S == "interface":
		j.next()
		j.next()
		c.Iface = true
	default:
		panic(parseFail{})
	}
	c.Name = j.next().S
	if j.isOp("<") {
		j.typeArgs()
	}
	if record && j.isOp("(") {
		for _, p := range j.params() {
			c.Fields[p.Name] = &field{Name: p.Name, T: p.T}
		}
	}
	for !j.isOp("{") && j.cur().K != tEOF {
		switch {
		case j.accept("extends"):
			c.Super = j.typeName()
			for j.accept(",") {
				c.Ifaces = append(c.Ifaces, j.typeName())
			}
			if c.Iface {
				c.Ifaces = append(c.Ifaces, c.Super)
			}
		case j.accept("implements"), j.accept("permits"):
			c.Ifaces = append(c.Ifaces, j.typeName())
			for j.accept(",") {
				c.Ifaces = append(c.Ifaces, j.typeName())
			}
		default:
			j.next()
		}
	}
	j.classBody(c, enum)
	return c
}

func (j *javaParser) classBody(c *class, enum bool) {
	j.want("{")
	if enum {
		for j.cur().K != tEOF && !j.isOp(";") && !j.isOp("}") {
			j.annotations()
			if j.cur().K == tIdent {
				n := j.next()
				c.Fields[n.S] = &field{Name: n.S, T: c.Name, Static: true, Final: true, Line: n.Line}
			}
			if j.isOp("(") {
				j.skipGroup("(", ")")
			}
			if j.isOp("{") {
				j.skipGroup("{", "}")
			}
			if !j.accept(",") {
				break
			}
		}
		j.accept(";")
	}
	for j.cur().K != tEOF && !j.isOp("}") {
		start := j.p
		if j.accept(";") {
			continue
		}
		if !j.try(func() { j.member(c) }) {
			j.skipMember()
		}
		if j.p == start {
			j.next()
		}
	}
	j.accept("}")
}

// skipMember moves past a member that could not be parsed.
func (j *javaParser) skipMember() {
	for j.cur().K != tEOF {
		switch {
		case j.isOp("{"):
			j.skipGroup("{", "}")
			return
		case j.isOp("("):
			j.skipGroup("(", ")")
		case j.isOp("}"):
			return
		default:
			if j.next().S == ";" {
				return
			}
		}
	}
}

func (j *javaParser) member(c *class) {
	j.enter()
	defer j.leave()
	m := j.modifiers()
	line := j.cur().Line
	if j.isOp("{") {
		b := j.block()
		c.Fns = append(c.Fns, &fn{Name: "<init>", Body: b, Cls: c, File: j.f, Line: line, End: j.t[j.p-1].Line, Static: m.static})
		return
	}
	cur := j.cur()
	isRecord := cur.S == "record" && j.at(1).K == tIdent && (j.at(2).S == "(" || j.at(2).S == "<")
	if cur.K == tIdent && (cur.S == "class" || cur.S == "interface" || cur.S == "enum" || isRecord) || j.isOp("@") {
		c.Inner = append(c.Inner, j.typeDeclAfter(m, c))
		return
	}
	if j.isOp("<") {
		j.typeArgs()
	}
	f := &fn{Ann: m.ann, Static: m.static, Public: m.public || c.Iface, Cls: c, File: j.f, Line: line}
	if cur = j.cur(); cur.K == tIdent && cur.S == c.Name && (j.at(1).S == "(" || j.at(1).S == "{") {
		j.next()
		f.Name, f.Ctor = c.Name, true
		if j.isOp("(") {
			f.Params = j.params()
		}
	} else {
		t := j.typeName()
		if j.cur().K != tIdent {
			panic(parseFail{})
		}
		name := j.next()
		if !j.isOp("(") {
			j.fieldRest(c, m, t, name)
			return
		}
		f.Name, f.Ret = name.S, t
		f.Params = j.params()
		for j.accept("[") {
			j.want("]")
			f.Ret += "[]"
		}
	}
	if j.accept("throws") {
		j.typeName()
		for j.accept(",") {
			j.typeName()
		}
	}
	if j.isOp("{") {
		f.Body = j.block()
	} else {
		j.skipPast(";")
	}
	f.End = j.t[j.p-1].Line
	c.Fns = append(c.Fns, f)
}

func (j *javaParser) fieldRest(c *class, m mods, t string, name *tok) {
	for {
		ft := t
		for j.accept("[") {
			j.want("]")
			ft += "[]"
		}
		f := &field{Name: name.S, T: ft, Static: m.static, Final: m.final, Line: name.Line, Ann: m.ann}
		if j.accept("=") {
			f.Init = j.initializer()
		}
		c.Fields[f.Name] = f
		if !j.accept(",") {
			break
		}
		name = j.next()
	}
	j.want(";")
}

func (j *javaParser) initializer() *expr {
	if j.isOp("{") {
		return j.arrayInit()
	}
	return j.expr()
}

func (j *javaParser) arrayInit() *expr {
	j.enter()
	defer j.leave()
	e := &expr{K: eList, Line: j.cur().Line}
	j.want("{")
	for !j.isOp("}") {
		if j.isOp("@") {
			j.annotations()
		} else {
			e.L = append(e.L, j.initializer())
		}
		if !j.accept(",") {
			break
		}
	}
	j.want("}")
	return e
}

func (j *javaParser) params() []param {
	var out []param
	j.want("(")
	for !j.isOp(")") {
		m := j.modifiers()
		p := param{T: j.typeName()}
		for _, a := range m.ann {
			p.Ann = append(p.Ann, a.Name)
		}
		if j.accept("...") {
			p.Rest = true
			p.T += "[]"
		}
		if j.cur().K != tIdent {
			panic(parseFail{})
		}
		p.Name = j.next().S
		for j.accept("[") {
			j.want("]")
			p.T += "[]"
		}
		if p.Name != "this" { // a receiver parameter is not an argument
			out = append(out, p)
		}
		if !j.accept(",") {
			break
		}
	}
	j.want(")")
	return out
}

func (j *javaParser) block() []*stmt {
	j.enter()
	defer j.leave()
	j.want("{")
	out := j.stmtsUntil(func() bool { return j.isOp("}") })
	j.accept("}")
	return out
}

func (j *javaParser) stmtsUntil(end func() bool) []*stmt {
	var out []*stmt
	for j.cur().K != tEOF && !end() {
		start := j.p
		if !j.try(func() {
			if s := j.stmt(); s != nil {
				out = append(out, s)
			}
		}) {
			j.skipMember()
		}
		if j.p == start {
			j.next()
		}
	}
	return out
}

func (j *javaParser) body() []*stmt {
	if j.isOp("{") {
		return j.block()
	}
	if s := j.stmt(); s != nil {
		return []*stmt{s}
	}
	return nil
}

func (j *javaParser) stmt() *stmt {
	j.enter()
	defer j.leave()
	c := j.cur()
	s := &stmt{Line: c.Line}
	if j.isOp("{") {
		s.K, s.Body = sBlock, j.block()
		return s
	}
	if j.accept(";") {
		return nil
	}
	if c.K == tIdent {
		if j.at(1).K == tOp && j.at(1).S == ":" && !javaNotType[c.S] && c.S != "default" {
			j.next() // a label
			j.next()
			return j.stmt()
		}
		switch c.S {
		case "if":
			j.next()
			j.want("(")
			s.K, s.E = sIf, j.expr()
			j.want(")")
			s.Body = j.body()
			if j.accept("else") {
				s.Else = j.body()
			}
			return s
		case "while":
			j.next()
			j.want("(")
			s.K, s.E = sLoop, j.expr()
			j.want(")")
			s.Body = j.body()
			return s
		case "do":
			j.next()
			s.K, s.DoWhile = sLoop, true
			s.Body = j.body()
			j.want("while")
			j.want("(")
			s.E = j.expr()
			j.want(")")
			j.accept(";")
			return s
		case "for":
			return j.forStmt(s)
		case "switch":
			j.next()
			j.switchRest(s)
			return s
		case "try":
			return j.tryStmt(s)
		case "return", "throw":
			j.next()
			s.K = sReturn
			if c.S == "throw" {
				s.K = sThrow
			}
			if !j.isOp(";") {
				s.E = j.expr()
			}
			j.want(";")
			return s
		case "break", "continue":
			j.next()
			s.K = sBreak
			if c.S == "continue" {
				s.K = sContinue
			}
			if j.cur().K == tIdent {
				j.next()
			}
			j.want(";")
			return s
		case "yield":
			if a := j.at(1).S; a != "=" && a != "." && a != "(" {
				j.next()
				s.K, s.E = sYield, j.expr()
				j.want(";")
				return s
			}
		case "synchronized":
			if j.at(1).S == "(" {
				j.next()
				j.next()
				j.expr()
				j.want(")")
				s.K, s.Body = sBlock, j.block()
				return s
			}
		case "assert":
			j.skipPast(";")
			return nil
		}
	}
	var decl *stmt
	if j.try(func() { decl = j.localVar(true) }) {
		return decl
	}
	s.K, s.E = sExpr, j.expr()
	if !j.isOp("}") {
		j.want(";")
	}
	return s
}

// localVar parses "T a = x, b;" (a block when it declares several) or a
// local class.
func (j *javaParser) localVar(semi bool) *stmt {
	line := j.cur().Line
	m := j.modifiers()
	if j.isKw("class") || j.isKw("interface") || j.isKw("enum") {
		j.f.Classes = append(j.f.Classes, j.typeDeclAfter(m, nil))
		return &stmt{K: sBlock, Line: line}
	}
	t := j.typeName()
	if j.cur().K != tIdent || j.isKw("instanceof") {
		panic(parseFail{})
	}
	var out []*stmt
	for {
		n := j.next()
		if n.K != tIdent {
			panic(parseFail{})
		}
		vt := t
		for j.accept("[") {
			j.want("]")
			vt += "[]"
		}
		v := &stmt{K: sVar, Line: n.Line, Name: n.S, T: vt}
		if j.accept("=") {
			v.E = j.initializer()
		}
		out = append(out, v)
		if !j.accept(",") {
			break
		}
	}
	if semi {
		j.want(";")
	} else if !j.isOp(";") {
		panic(parseFail{})
	}
	if len(out) == 1 {
		return out[0]
	}
	return &stmt{K: sBlock, Line: line, Body: out}
}

func (j *javaParser) forStmt(s *stmt) *stmt {
	j.next()
	j.want("(")
	if j.try(func() {
		j.modifiers()
		s.T = j.typeName()
		s.Name = j.next().S
		j.want(":")
		s.E = j.expr()
		j.want(")")
	}) {
		s.K = sEach
		s.Body = j.body()
		return s
	}
	s.K, s.T, s.Name, s.E = sLoop, "", "", nil
	exprs := func(end string) []*stmt {
		var out []*stmt
		for !j.isOp(end) {
			line := j.cur().Line
			out = append(out, &stmt{K: sExpr, Line: line, E: j.expr()})
			if !j.accept(",") {
				break
			}
		}
		return out
	}
	if !j.isOp(";") {
		var d *stmt
		if j.try(func() { d = j.localVar(false) }) {
			s.Init = []*stmt{d}
		} else {
			s.Init = exprs(";")
		}
	}
	j.want(";")
	if !j.isOp(";") {
		s.E = j.expr()
	}
	j.want(";")
	s.Post = exprs(")")
	j.want(")")
	s.Body = j.body()
	return s
}

func (j *javaParser) switchRest(s *stmt) {
	j.want("(")
	s.K, s.E = sSwitch, j.expr()
	j.want(")")
	j.want("{")
	for j.cur().K != tEOF && !j.isOp("}") {
		a := &arm{}
		if !j.accept("default") {
			j.want("case")
			for {
				if j.accept("default") {
				} else if j.cur().K == tIdent && j.at(1).K == tIdent && j.at(1).S != "when" {
					j.next()
					a.Capture = j.next().S
					a.Match = append(a.Match, &expr{K: eBad})
				} else {
					a.Match = append(a.Match, j.ternary())
				}
				if !j.accept(",") {
					break
				}
			}
			if j.accept("when") {
				j.expr()
			}
		}
		if j.accept("->") {
			line := j.cur().Line
			switch {
			case j.isOp("{"):
				a.Body = j.block()
			case j.isKw("throw"):
				a.Body = []*stmt{j.stmt()}
			default:
				a.Body = []*stmt{{K: sYield, Line: line, E: j.expr()}}
				j.accept(";")
			}
		} else {
			j.want(":")
			a.Falls = true
			a.Body = j.stmtsUntil(func() bool {
				return j.isOp("}") || j.isKw("case") || j.isKw("default") && (j.at(1).S == ":" || j.at(1).S == "->")
			})
		}
		s.Cases = append(s.Cases, a)
	}
	j.want("}")
}

func (j *javaParser) tryStmt(s *stmt) *stmt {
	j.next()
	s.K = sTry
	if j.accept("(") {
		for !j.isOp(")") {
			line := j.cur().Line
			var d *stmt
			if !j.try(func() {
				j.modifiers()
				t := j.typeName()
				n := j.next()
				if n.K != tIdent {
					panic(parseFail{})
				}
				j.want("=")
				d = &stmt{K: sVar, Line: n.Line, Name: n.S, T: t, E: j.expr()}
			}) {
				d = &stmt{K: sExpr, Line: line, E: j.expr()}
			}
			s.Init = append(s.Init, d)
			if !j.accept(";") {
				break
			}
		}
		j.want(")")
	}
	s.Body = j.block()
	for j.accept("catch") {
		j.want("(")
		j.modifiers()
		j.typeName()
		for j.accept("|") {
			j.typeName()
		}
		a := &arm{Capture: j.next().S}
		j.want(")")
		a.Body = j.block()
		s.Cases = append(s.Cases, a)
	}
	if j.accept("finally") {
		s.Else = j.block()
	}
	return s
}

// ------------------------------------------------------------ expressions

var javaAssign = map[string]bool{"=": true, "+=": true, "-=": true, "*=": true, "/=": true, "%=": true, "&=": true, "|=": true, "^=": true, "<<=": true}

var javaPrec = map[string]int{"||": 1, "&&": 2, "|": 3, "^": 4, "&": 5, "==": 6, "!=": 6, "<": 7, ">": 7, "<=": 7, ">=": 7, "instanceof": 7,
	"<<": 8, ">>": 8, ">>>": 8, "+": 9, "-": 9, "*": 10, "/": 10, "%": 10}

func (j *javaParser) expr() *expr {
	j.enter()
	defer j.leave()
	if l := j.lambda(); l != nil {
		return l
	}
	x := j.ternary()
	if c := j.cur(); c.K == tOp && javaAssign[c.S] {
		j.next()
		return &expr{K: eAssign, S: c.S, X: x, Y: j.initializer(), Line: x.Line}
	}
	return x
}

func (j *javaParser) lambda() *expr {
	c := j.cur()
	var ps []param
	switch {
	case c.K == tIdent && j.at(1).K == tOp && j.at(1).S == "->":
		ps = []param{{Name: c.S}}
		j.next()
	case c.K == tOp && c.S == "(":
		d, k := 0, 0
		for ; ; k++ {
			t := j.at(k)
			if t.K == tEOF || k > 200 {
				return nil
			}
			if t.K != tOp {
				continue
			}
			if t.S == "(" {
				d++
			} else if t.S == ")" {
				if d--; d == 0 {
					break
				}
			}
		}
		if n := j.at(k + 1); n.K != tOp || n.S != "->" {
			return nil
		}
		if !j.try(func() { ps = j.params() }) {
			j.next()
			for !j.isOp(")") {
				ps = append(ps, param{Name: j.next().S})
				if !j.accept(",") {
					break
				}
			}
			j.want(")")
		}
	default:
		return nil
	}
	j.want("->")
	f := &fn{Name: "<lambda>", Params: ps, File: j.f, Line: c.Line}
	if j.isOp("{") {
		f.Body = j.block()
	} else {
		e := j.expr()
		f.Body = []*stmt{{K: sReturn, E: e, Line: e.Line}}
	}
	return &expr{K: eLambda, Fn: f, Line: c.Line}
}

func (j *javaParser) ternary() *expr {
	x := j.binary(1)
	if !j.accept("?") {
		return x
	}
	y := j.expr()
	j.want(":")
	z := j.lambda()
	if z == nil {
		z = j.ternary()
	}
	return &expr{K: eCond, X: x, Y: y, Z: z, Line: x.Line}
}

// binOp returns the operator at the cursor and how many tokens it spans
// (">" is always lexed alone, because it also closes type arguments).
func (j *javaParser) binOp() (string, int) {
	c := j.cur()
	if c.K == tIdent && c.S == "instanceof" {
		return c.S, 1
	}
	if c.K != tOp {
		return "", 0
	}
	if c.S == ">" {
		op, n := ">", 1
		for n < 3 && j.at(n).K == tOp && j.at(n).Glued && j.at(n).S == ">" {
			op += ">"
			n++
		}
		return op, n
	}
	return c.S, 1
}

func (j *javaParser) binary(least int) *expr {
	j.enter()
	defer j.leave()
	x := j.unary()
	for links := 0; ; links++ {
		if links > maxChain {
			panic(parseFail{})
		}
		op, n := j.binOp()
		pr, ok := javaPrec[op]
		if !ok || pr < least {
			return x
		}
		for ; n > 0; n-- {
			j.next()
		}
		if op == "instanceof" {
			j.accept("final")
			e := &expr{K: eIs, X: x, T: j.typeName(), Line: x.Line}
			if c := j.cur(); c.K == tIdent && !javaNotType[c.S] {
				e.S = j.next().S
			} else if j.isOp("(") {
				j.skipGroup("(", ")")
			}
			x = e
			continue
		}
		x = &expr{K: eBin, S: op, X: x, Y: j.binary(pr + 1), Line: x.Line}
	}
}

var javaPrims = map[string]bool{"int": true, "long": true, "short": true, "byte": true, "char": true, "boolean": true, "float": true, "double": true}

func (j *javaParser) unary() *expr {
	j.enter()
	defer j.leave()
	c := j.cur()
	if c.K == tOp {
		switch c.S {
		case "!", "-", "+", "~", "++", "--":
			j.next()
			return &expr{K: eUnary, S: c.S, X: j.unary(), Line: c.Line}
		case "(":
			var e *expr
			if j.try(func() { e = j.cast() }) {
				return e
			}
		}
	}
	return j.postfix(j.primary())
}

func (j *javaParser) cast() *expr {
	line := j.next().Line
	t := j.typeName()
	for j.accept("&") {
		j.typeName()
	}
	j.want(")")
	n := j.cur()
	ok := false
	switch n.K {
	case tStr, tChar, tNum:
		ok = true
	case tIdent:
		ok = n.S != "instanceof"
	case tOp:
		ok = n.S == "(" || n.S == "!" || n.S == "~" || javaPrims[t] && (n.S == "-" || n.S == "+")
	}
	if !ok {
		panic(parseFail{})
	}
	x := j.lambda()
	if x == nil {
		x = j.unary()
	}
	return &expr{K: eCast, T: t, X: x, Line: line}
}

func (j *javaParser) args() []*expr {
	var out []*expr
	j.want("(")
	for !j.isOp(")") {
		out = append(out, j.expr())
		if !j.accept(",") {
			break
		}
	}
	j.want(")")
	return out
}

func (j *javaParser) primary() *expr {
	c := j.next()
	e := &expr{Line: c.Line, S: c.S}
	switch c.K {
	case tStr:
		e.K = eStr
		return e
	case tChar:
		e.K = eChar
		return e
	case tNum:
		return numExpr(c.S, c.Line)
	case tOp:
		if c.S != "(" {
			panic(parseFail{})
		}
		x := j.expr()
		j.want(")")
		return x
	case tIdent:
		switch c.S {
		case "true", "false":
			e.K = eBool
			if c.S == "true" {
				e.I = 1
			}
			return e
		case "null":
			e.K = eNull
			return e
		case "new":
			return j.newExpr(c.Line)
		case "switch":
			st := &stmt{Line: c.Line}
			j.switchRest(st)
			return &expr{K: eSwitch, St: st, Line: c.Line}
		}
		if javaNotType[c.S] && c.S != "this" && c.S != "super" {
			panic(parseFail{})
		}
		if j.isOp("(") {
			return &expr{K: eCall, S: c.S, L: j.args(), Line: c.Line}
		}
		for j.isOp("[") && j.at(1).S == "]" { // int[].class
			j.next()
			j.next()
		}
		e.K = eName
		return e
	}
	panic(parseFail{})
}

func (j *javaParser) newExpr(line int) *expr {
	j.annotations()
	name := j.next().S
	for j.isOp("<") || j.isOp(".") {
		switch {
		case j.accept("."):
			name = j.next().S
		case j.at(1).S == ">":
			j.next()
			j.next()
		default:
			j.typeArgs()
		}
	}
	if j.isOp("[") {
		for j.accept("[") {
			if !j.isOp("]") {
				j.expr()
			}
			j.want("]")
			name += "[]"
		}
		if j.isOp("{") {
			l := j.arrayInit()
			l.T = name
			return l
		}
		return &expr{K: eList, T: name, Line: line, S: "sized"}
	}
	e := &expr{K: eNew, T: name, Line: line, L: j.args()}
	if j.isOp("{") {
		c := &class{Name: name + "$anon", Super: name, Ifaces: []string{name}, Fields: map[string]*field{}, File: j.f}
		j.classBody(c, false)
		e.Cls = c
	}
	return e
}

func (j *javaParser) postfix(x *expr) *expr {
	for links := 0; ; links++ {
		if links > maxChain {
			panic(parseFail{})
		}
		c := j.cur()
		if c.K != tOp {
			return x
		}
		switch c.S {
		case ".":
			j.next()
			if j.isOp("<") {
				j.typeArgs()
			}
			if j.accept("new") {
				x = j.newExpr(c.Line)
				continue
			}
			n := j.next()
			if n.K != tIdent {
				panic(parseFail{})
			}
			if j.isOp("(") {
				x = &expr{K: eCall, X: x, S: n.S, L: j.args(), Line: n.Line}
			} else {
				x = &expr{K: eField, X: x, S: n.S, Line: n.Line}
			}
		case "[":
			j.next()
			y := j.expr()
			j.want("]")
			x = &expr{K: eIndex, X: x, Y: y, Line: c.Line}
		case "++", "--":
			j.next()
			x = &expr{K: eUnary, S: c.S, X: x, Line: c.Line}
		case "::":
			j.next()
			n := j.next().S
			arg := &expr{K: eName, S: "\x00a", Line: c.Line}
			call := &expr{K: eCall, X: x, S: n, L: []*expr{arg}, Line: c.Line}
			x = &expr{K: eLambda, Line: c.Line, Fn: &fn{Name: "<ref>", File: j.f, Line: c.Line,
				Params: []param{{Name: "\x00a"}}, Body: []*stmt{{K: sReturn, Line: c.Line, E: call}}}}
		default:
			return x
		}
	}
}
