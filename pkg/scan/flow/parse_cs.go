// Copyright 2026 Codefreex. Licensed under the Apache License, Version 2.0.

package flow

import (
	"sort"
	"strconv"
	"strings"
)

// csParser is a tolerant recursive-descent parser for the parts of C# that
// move data. It backtracks where C# needs it (types, casts, lambdas,
// declarations) and skips to the next statement or member when it meets
// something it does not know.
//
// A few shapes are rewritten so that the shared evaluator can follow them:
//   - method names start with a lower-case letter, in declarations and
//     calls alike, so that the evaluator's knowledge of collections,
//     builders and checks ("add", "contains", "toString") applies;
//   - a call with no receiver inside a class is a call on "this", so that
//     helpers of a framework base class reach the library model;
//   - "new T(...) { A = x }" is a call of the pseudo class "\x00new" whose
//     extra arguments are the initializers, named in Kw;
//   - top-level statements form the method "<main>" of a class "Program".
type csParser struct {
	t      []tok
	p      int
	depth  int
	f      *file
	yields bool // the function being read uses "yield return"
}

func (p *csParser) enter() {
	p.depth++
	if p.depth > maxParseDepth {
		panic(parseFail{})
	}
}
func (p *csParser) leave() { p.depth-- }

func (p *csParser) cur() *tok { return &p.t[p.p] }
func (p *csParser) at(k int) *tok {
	if p.p+k >= len(p.t) {
		return &p.t[len(p.t)-1]
	}
	return &p.t[p.p+k]
}
func (p *csParser) next() *tok {
	t := &p.t[p.p]
	if p.p < len(p.t)-1 {
		p.p++
	}
	return t
}
func (p *csParser) isOp(s string) bool { c := p.cur(); return c.K == tOp && c.S == s }
func (p *csParser) isKw(s string) bool { c := p.cur(); return c.K == tIdent && c.S == s }
func (p *csParser) accept(s string) bool {
	c := p.cur()
	if (c.K == tOp || c.K == tIdent) && c.S == s {
		p.next()
		return true
	}
	return false
}
func (p *csParser) want(s string) {
	if !p.accept(s) {
		panic(parseFail{})
	}
}

func (p *csParser) try(f func()) bool {
	at, d := p.p, p.depth
	if guard(f) {
		return true
	}
	p.p, p.depth = at, d
	return false
}

func (p *csParser) skipPast(s string) {
	for p.cur().K != tEOF {
		if t := p.next(); t.K == tOp && t.S == s {
			return
		}
	}
}

func (p *csParser) skipGroup(open, shut string) {
	d := 0
	for p.cur().K != tEOF {
		t := p.next()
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

// skipMember moves past a member or statement that could not be parsed.
func (p *csParser) skipMember() {
	for p.cur().K != tEOF {
		switch {
		case p.isOp("{"):
			p.skipGroup("{", "}")
			return
		case p.isOp("("):
			p.skipGroup("(", ")")
		case p.isOp("["):
			p.skipGroup("[", "]")
		case p.isOp("}"):
			return
		default:
			if t := p.next(); t.K == tOp && t.S == ";" {
				return
			}
		}
	}
}

func (p *csParser) line() int { return p.cur().Line }
func (p *csParser) prevLine() int {
	if p.p > 0 {
		return p.t[p.p-1].Line
	}
	return p.cur().Line
}

// csLower starts a method name with a lower-case letter.
func csLower(s string) string {
	if s != "" && s[0] >= 'A' && s[0] <= 'Z' {
		return string(s[0]+'a'-'A') + s[1:]
	}
	return s
}

// csType maps C# type names onto the names the shared evaluator knows:
// numbers and other values that cannot carry text, strings and the common
// collections.
func csType(n string) string {
	switch n {
	case "string", "String":
		return "String"
	case "bool", "Boolean":
		return "boolean"
	case "int", "Int32", "uint", "UInt32", "short", "Int16", "ushort", "UInt16", "byte", "Byte", "sbyte", "SByte", "nint", "nuint":
		return "int"
	case "long", "Int64", "ulong", "UInt64":
		return "long"
	case "float", "Single":
		return "float"
	case "double", "Double":
		return "double"
	case "decimal", "Decimal":
		return "BigDecimal"
	case "char", "Char":
		return "char"
	case "object", "Object", "dynamic":
		return "Object"
	case "Guid":
		return "UUID"
	case "DateTime", "DateTimeOffset", "DateOnly", "TimeOnly", "TimeSpan":
		return "long"
	case "List", "IList", "IEnumerable", "ICollection", "IReadOnlyList", "IReadOnlyCollection", "ImmutableList", "ImmutableArray", "Collection", "IQueryable", "IAsyncEnumerable", "IOrderedEnumerable", "LinkedList", "Queue", "Stack":
		return "List"
	case "HashSet", "ISet", "IReadOnlySet", "SortedSet", "ImmutableHashSet", "FrozenSet":
		return "Set"
	case "Dictionary", "IDictionary", "IReadOnlyDictionary", "ConcurrentDictionary", "SortedDictionary", "ImmutableDictionary", "FrozenDictionary", "Hashtable", "SortedList":
		return "Map"
	}
	return n
}

func csIfaceName(n string) bool { return len(n) > 1 && n[0] == 'I' && n[1] >= 'A' && n[1] <= 'Z' }

// ------------------------------------------------------------------ files

func parseCS(path, src string) *file {
	f := &file{Path: path, Lang: "csharp", Imports: map[string]string{}}
	p := &csParser{t: lexCS(src, 1), f: f}
	main := &fn{Name: "<main>", Static: true, Public: true, File: f}
	var hoisted []*fn
	for p.cur().K != tEOF {
		p.decls(main, &hoisted)
		if p.isOp("}") {
			p.next() // an unbalanced brace
		}
	}
	if len(main.Body) > 0 || len(hoisted) > 0 {
		var prog *class
		for _, c := range f.Classes {
			if c.Name == "Program" {
				prog = c
			}
		}
		if prog == nil {
			prog = &class{Name: "Program", Fields: map[string]*field{}, File: f, Public: true}
			f.Classes = append(f.Classes, prog)
		}
		for _, h := range hoisted {
			h.Cls, h.Static = prog, true
			prog.Fns = append(prog.Fns, h)
		}
		if len(main.Body) > 0 {
			main.Cls = prog
			main.Line = main.Body[0].Line
			prog.Fns = append(prog.Fns, main)
		}
	}
	csFinish(f)
	return f
}

// decls reads namespace members up to the end of the file or of the
// enclosing namespace block.
func (p *csParser) decls(main *fn, hoisted *[]*fn) {
	for p.cur().K != tEOF && !p.isOp("}") {
		start := p.p
		switch {
		case p.accept(";"):
			continue
		case p.isKw("global") && p.at(1).S == "using":
			p.next()
			p.usingDirective()
		case p.isKw("using") && p.usingIsDirective():
			p.usingDirective()
		case p.isKw("namespace"):
			p.next()
			for p.cur().K == tIdent || p.isOp(".") {
				p.next()
			}
			if p.accept("{") {
				p.decls(main, hoisted)
				p.accept("}")
			} else {
				p.accept(";")
			}
		case p.isKw("extern") && p.at(1).S == "alias":
			p.skipPast(";")
		case p.isOp("[") && p.at(2).S == ":" && (p.at(1).S == "assembly" || p.at(1).S == "module"):
			p.skipGroup("[", "]")
		default:
			var c *class
			if p.try(func() { c = p.typeDecl(nil) }) {
				if c != nil {
					p.f.Classes = append(p.f.Classes, c)
				}
			} else {
				p.p = start
				p.topStmt(main, hoisted)
			}
		}
		if p.p == start {
			p.next()
		}
	}
	if main.End < p.prevLine() && len(main.Body) > 0 {
		main.End = p.prevLine()
	}
}

func (p *csParser) topStmt(main *fn, hoisted *[]*fn) {
	start := p.p
	var s *stmt
	if !p.try(func() { s = p.stmt() }) {
		p.p = start
		p.skipMember()
		return
	}
	if s == nil {
		return
	}
	if s.K == sDef {
		*hoisted = append(*hoisted, s.Fn)
		return
	}
	main.Body = append(main.Body, s)
	main.End = p.prevLine()
}

// usingIsDirective tells "using X.Y;" and "using A = X;" from the using
// statement and declaration.
func (p *csParser) usingIsDirective() bool {
	a, b := p.at(1), p.at(2)
	switch {
	case a.K == tOp && a.S == "(":
		return false
	case a.K == tIdent && (a.S == "var" || a.S == "await"):
		return false
	case a.K == tIdent && a.S == "static":
		return true
	case a.K == tIdent && b.K == tIdent:
		return false
	}
	return a.K == tIdent
}

func (p *csParser) usingDirective() {
	p.want("using")
	static := p.accept("static")
	var parts []string
	read := func() {
		for p.cur().K == tIdent || p.isOp(".") || p.isOp("::") {
			if t := p.next(); t.K == tIdent {
				parts = append(parts, t.S)
			}
		}
		if p.isOp("<") {
			p.skipGroup("<", ">")
		}
	}
	read()
	if p.accept("=") {
		alias := ""
		if len(parts) > 0 {
			alias = parts[len(parts)-1]
		}
		parts = nil
		read()
		if alias != "" && len(parts) > 0 {
			p.f.Imports[alias] = strings.Join(parts, ".")
		}
	} else if n := len(parts); n > 0 {
		full := strings.Join(parts, ".")
		if static {
			p.f.Imports["\x00static\x00"+parts[n-1]] = full
		} else {
			p.f.Imports[parts[n-1]] = full
		}
	}
	p.skipPast(";")
}

// ------------------------------------------------------------- modifiers

type csMods struct {
	ann                   []annotation
	static, final, public bool
}

var csMemberMods = map[string]bool{"public": true, "private": true, "protected": true, "internal": true, "static": true, "readonly": true, "const": true,
	"virtual": true, "override": true, "abstract": true, "sealed": true, "async": true, "extern": true, "unsafe": true, "new": true, "partial": true,
	"volatile": true, "required": true, "file": true, "fixed": true, "ref": true}

var csLocalMods = map[string]bool{"static": true, "async": true, "unsafe": true, "extern": true, "const": true}

func (p *csParser) modifiers(member bool) csMods {
	var m csMods
	set := csLocalMods
	if member {
		set = csMemberMods
	}
	for {
		if member && p.isOp("[") {
			m.ann = append(m.ann, p.attributes()...)
			continue
		}
		c := p.cur()
		if c.K != tIdent || !set[c.S] {
			return m
		}
		if n := p.at(1); n.K == tOp && n.S != "<" && n.S != "[" && n.S != "?" && !(c.S == "ref" || c.S == "new") {
			return m // a name, not a modifier ("file.Delete()")
		}
		if c.S == "new" && member && p.at(1).S == "(" {
			return m
		}
		switch c.S {
		case "static":
			m.static = true
		case "readonly", "const":
			m.final = true
		case "public":
			m.public = true
		}
		p.next()
	}
}

// attributes reads one bracketed attribute section.
func (p *csParser) attributes() []annotation {
	var out []annotation
	start := p.p
	if !p.try(func() {
		p.want("[")
		if p.cur().K == tIdent && p.at(1).K == tOp && p.at(1).S == ":" {
			p.next()
			p.next()
		}
		for !p.isOp("]") {
			if p.cur().K != tIdent {
				panic(parseFail{})
			}
			name := p.next().S
			for p.isOp(".") || p.isOp("::") {
				p.next()
				name = p.next().S
			}
			if p.isOp("<") {
				p.skipGroup("<", ">")
			}
			if len(name) > len("Attribute") && strings.HasSuffix(name, "Attribute") {
				name = strings.TrimSuffix(name, "Attribute")
			}
			a := annotation{Name: name}
			if p.isOp("(") {
				if !p.try(func() {
					p.next()
					for !p.isOp(")") {
						if p.cur().K == tIdent && p.at(1).K == tOp && (p.at(1).S == "=" || p.at(1).S == ":") {
							p.next()
							p.next()
						}
						a.Args = append(a.Args, p.expr())
						if !p.accept(",") {
							break
						}
					}
					p.want(")")
				}) {
					p.skipGroup("(", ")")
				}
			}
			out = append(out, a)
			if !p.accept(",") {
				break
			}
		}
		p.want("]")
	}) {
		p.p = start
		p.skipGroup("[", "]")
	}
	return out
}

// ------------------------------------------------------------------ types

var csNotType = map[string]bool{"new": true, "return": true, "throw": true, "if": true, "else": true, "for": true, "foreach": true, "while": true, "do": true,
	"switch": true, "case": true, "try": true, "catch": true, "finally": true, "this": true, "base": true, "null": true, "true": true, "false": true,
	"typeof": true, "sizeof": true, "nameof": true, "default": true, "checked": true, "unchecked": true, "is": true, "as": true, "in": true, "out": true,
	"break": true, "continue": true, "goto": true, "lock": true, "using": true, "operator": true, "stackalloc": true, "await": true, "yield": true,
	"class": true, "struct": true, "interface": true, "enum": true, "namespace": true, "when": true, "and": true, "or": true, "not": true, "with": true,
	"select": true, "where": true, "from": true}

// typeRaw reads a type and returns its simple name as written; arrays end
// in "[]". Nullable marks are dropped unless noNull is set, which leaves a
// "?" for a conditional expression.
func (p *csParser) typeRaw(noNull bool) string {
	if p.isOp("(") { // a tuple type
		p.skipGroup("(", ")")
		name := "Tuple"
		for p.isOp("?") && !noNull || p.isOp("[") && (p.at(1).S == "]" || p.at(1).S == ",") {
			if p.accept("?") {
				continue
			}
			p.skipGroup("[", "]")
			name += "[]"
		}
		return name
	}
	if p.cur().K != tIdent {
		panic(parseFail{})
	}
	if p.isKw("global") && p.at(1).S == "::" {
		p.next()
		p.next()
	}
	name := p.next().S
	if csNotType[name] && name != "var" {
		panic(parseFail{})
	}
	for {
		if p.isOp("<") {
			p.typeArgs()
			continue
		}
		if (p.isOp(".") || p.isOp("::")) && p.at(1).K == tIdent {
			p.next()
			name = p.next().S
			continue
		}
		break
	}
	for {
		switch {
		case p.isOp("?") && !noNull:
			p.next()
		case p.isOp("[") && (p.at(1).S == "]" || p.at(1).S == ","):
			p.skipGroup("[", "]")
			name += "[]"
		case p.isOp("*") && p.at(1).K != tIdent:
			p.next()
		default:
			return name
		}
	}
}

// typeName reads a type and returns the name the evaluator uses for it.
func (p *csParser) typeName() string { return csNormType(p.typeRaw(false)) }

func csNormType(raw string) string {
	arr := ""
	for strings.HasSuffix(raw, "[]") {
		raw, arr = strings.TrimSuffix(raw, "[]"), arr+"[]"
	}
	return csType(raw) + arr
}

// typeArgs reads "<...>". Task<T>, ValueTask<T> and Nullable<T> are
// written by the caller as their inner type.
func (p *csParser) typeArgs() {
	p.enter()
	defer p.leave()
	p.want("<")
	for !p.isOp(">") {
		if p.isOp(",") {
			p.next()
			continue
		}
		p.accept("in")
		p.accept("out")
		p.typeRaw(false)
		if !p.accept(",") {
			break
		}
	}
	p.want(">")
}

// retType reads a return type: Task<T> and ValueTask<T> become T.
func (p *csParser) retType() string {
	if p.cur().K == tIdent && (p.cur().S == "Task" || p.cur().S == "ValueTask" || p.cur().S == "Nullable") && p.at(1).S == "<" {
		save := p.p
		p.next()
		p.next()
		var inner string
		if p.try(func() {
			inner = p.typeName()
			p.want(">")
			if p.isOp("?") || p.isOp("[") {
				panic(parseFail{})
			}
		}) {
			return inner
		}
		p.p = save
	}
	return p.typeName()
}

// typeParams skips "<T, U>" after a declared name.
func (p *csParser) typeParams() { p.skipGroup("<", ">") }

// ---------------------------------------------------------------- classes

func (p *csParser) typeDecl(outer *class) *class {
	p.enter()
	defer p.leave()
	return p.typeDeclAfter(p.modifiers(true), outer)
}

func (p *csParser) typeDeclAfter(m csMods, outer *class) *class {
	kind := ""
	switch {
	case p.isKw("class"), p.isKw("struct"), p.isKw("interface"), p.isKw("enum"):
		kind = p.next().S
	case p.isKw("record") && p.at(1).K == tIdent:
		p.next()
		kind = "record"
		if (p.isKw("struct") || p.isKw("class")) && p.at(1).K == tIdent {
			if p.next().S == "struct" {
				kind = "struct"
			}
		}
	case p.isKw("delegate"):
		p.skipPast(";")
		return nil
	default:
		panic(parseFail{})
	}
	if p.cur().K != tIdent {
		panic(parseFail{})
	}
	name := p.next()
	c := &class{Name: name.S, Ann: m.ann, Fields: map[string]*field{}, Outer: outer, File: p.f, Public: m.public, Iface: kind == "interface"}
	if p.isOp("<") {
		p.typeParams()
	}
	var primary []param
	pline := p.line()
	if p.isOp("(") {
		primary = p.params()
	}
	if p.accept(":") {
		first := true
		for {
			n := p.typeRaw(false)
			if p.isOp("(") {
				p.skipGroup("(", ")")
			}
			if first && (kind == "class" || kind == "record") && !csIfaceName(n) {
				c.Super = n
			} else {
				c.Ifaces = append(c.Ifaces, n)
			}
			first = false
			if !p.accept(",") {
				break
			}
		}
	}
	for p.isKw("where") {
		for p.cur().K != tEOF && !p.isOp("{") && !p.isOp(";") {
			p.next()
		}
	}
	switch {
	case kind == "enum":
		c.Super = "Enum"
		p.enumBody(c)
	case p.accept(";"):
	default:
		p.classBody(c)
	}
	if len(primary) > 0 {
		ctor := &fn{Name: c.Name, Ctor: true, Params: primary, Public: true, Cls: c, File: p.f, Line: pline, End: pline}
		for _, pr := range primary {
			if c.Fields[pr.Name] == nil {
				fd := &field{Name: pr.Name, T: pr.T, Line: pline}
				for _, a := range pr.Ann {
					fd.Ann = append(fd.Ann, annotation{Name: a})
				}
				c.Fields[pr.Name] = fd
			}
			ctor.Body = append(ctor.Body, &stmt{K: sExpr, Line: pline, E: &expr{K: eAssign, S: "=", Line: pline,
				X: &expr{K: eField, X: &expr{K: eName, S: "this", Line: pline}, S: pr.Name, Line: pline},
				Y: &expr{K: eName, S: pr.Name, Line: pline}}})
		}
		c.Fns = append(c.Fns, ctor)
	}
	return c
}

func (p *csParser) enumBody(c *class) {
	p.want("{")
	for p.cur().K != tEOF && !p.isOp("}") {
		for p.isOp("[") {
			p.attributes()
		}
		if p.cur().K == tIdent {
			n := p.next()
			c.Fields[n.S] = &field{Name: n.S, T: c.Name, Static: true, Final: true, Line: n.Line}
		}
		if p.accept("=") {
			for p.cur().K != tEOF && !p.isOp(",") && !p.isOp("}") {
				if p.isOp("(") {
					p.skipGroup("(", ")")
					continue
				}
				p.next()
			}
		}
		if !p.accept(",") {
			break
		}
	}
	p.accept("}")
}

func (p *csParser) classBody(c *class) {
	p.want("{")
	for p.cur().K != tEOF && !p.isOp("}") {
		start := p.p
		if p.accept(";") {
			continue
		}
		if !p.try(func() { p.member(c) }) {
			p.p = start
			p.skipMember()
		}
		if p.p == start {
			p.next()
		}
	}
	p.accept("}")
}

func (p *csParser) member(c *class) {
	p.enter()
	defer p.leave()
	m := p.modifiers(true)
	line := p.line()
	cur := p.cur()
	if cur.K == tIdent {
		switch cur.S {
		case "class", "struct", "interface", "enum", "delegate":
			if in := p.typeDeclAfter(m, c); in != nil {
				c.Inner = append(c.Inner, in)
			}
			return
		case "record":
			if p.at(1).K == tIdent {
				if in := p.typeDeclAfter(m, c); in != nil {
					c.Inner = append(c.Inner, in)
				}
				return
			}
		case "event", "implicit", "explicit":
			p.skipMember()
			return
		}
	}
	if p.isOp("~") { // a finalizer
		p.skipMember()
		return
	}
	f := &fn{Ann: m.ann, Static: m.static, Public: m.public || c.Iface, Cls: c, File: p.f, Line: line}
	if cur.K == tIdent && cur.S == c.Name && p.at(1).S == "(" {
		p.next()
		f.Name, f.Ctor = c.Name, true
		f.Params = p.params()
		var init *expr
		if p.accept(":") {
			k := p.next().S
			name := "super"
			if k == "this" {
				name = "this"
			}
			init = &expr{K: eCall, S: name, L: p.args(), Line: line}
		}
		f.Body = p.fnBody(f)
		if init != nil {
			f.Body = append([]*stmt{{K: sExpr, E: init, Line: line}}, f.Body...)
		}
		f.End = p.prevLine()
		c.Fns = append(c.Fns, f)
		return
	}
	t := p.retType()
	if p.isKw("operator") {
		p.skipMember()
		return
	}
	if p.isKw("this") && p.at(1).S == "[" { // an indexer
		p.next()
		p.skipGroup("[", "]")
		p.skipProperty()
		return
	}
	if p.cur().K != tIdent {
		panic(parseFail{})
	}
	name := p.next().S
	for p.isOp(".") && p.at(1).K == tIdent { // an explicit interface member
		p.next()
		name = p.next().S
	}
	if p.isOp("<") {
		p.typeParams()
	}
	switch {
	case p.isOp("("):
		f.Name, f.Ret = csLower(name), t
		f.Params = p.params()
		f.Body = p.fnBody(f)
		f.End = p.prevLine()
		c.Fns = append(c.Fns, f)
	case p.isOp("{"):
		start := p.p
		p.skipGroup("{", "}")
		final := true
		for k := start; k < p.p; k++ {
			if s := p.t[k]; s.K == tIdent && (s.S == "set" || s.S == "init") {
				final = false
			}
		}
		fd := &field{Name: name, T: t, Static: m.static, Final: final, Line: line, Ann: m.ann}
		if p.accept("=") {
			fd.Init = p.initExpr(t)
			p.accept(";")
		}
		c.Fields[name] = fd
	case p.accept("=>"): // a computed property
		p.expr()
		p.want(";")
	default:
		p.fieldRest(c, m, t, name, line)
	}
}

// skipProperty moves past the accessors (and initializer) of a property.
func (p *csParser) skipProperty() {
	if p.accept("=>") {
		p.skipPast(";")
		return
	}
	if p.isOp("{") {
		p.skipGroup("{", "}")
	}
	if p.accept("=") {
		p.skipPast(";")
	}
}

func (p *csParser) fieldRest(c *class, m csMods, t, name string, line int) {
	for {
		fd := &field{Name: name, T: t, Static: m.static, Final: m.final, Line: line, Ann: m.ann}
		if p.accept("=") {
			fd.Init = p.initExpr(t)
			// A fixed list of constants is a collection the code checks
			// values against.
			if fd.Final && fd.Init.K == eList && strings.HasSuffix(t, "[]") && csConstList(fd.Init) {
				fd.T = "List"
			}
		}
		c.Fields[name] = fd
		if !p.accept(",") {
			break
		}
		n := p.next()
		if n.K != tIdent {
			panic(parseFail{})
		}
		name, line = n.S, n.Line
	}
	p.want(";")
}

func csConstList(x *expr) bool {
	for _, e := range x.L {
		switch e.K {
		case eStr, eNum, eChar, eBool:
		default:
			return false
		}
	}
	return true
}

// initExpr reads the value of a declaration of type t: an array
// initializer, a target-typed "new(...)" or an expression.
func (p *csParser) initExpr(t string) *expr {
	if p.isOp("{") {
		return p.arrayInit()
	}
	if p.isKw("new") && p.at(1).S == "(" {
		line := p.next().Line
		return p.postfix(p.newRest(line, strings.TrimSuffix(t, "[]")))
	}
	p.accept("ref")
	return p.expr()
}

func (p *csParser) arrayInit() *expr {
	p.enter()
	defer p.leave()
	e := &expr{K: eList, Line: p.line()}
	p.want("{")
	for !p.isOp("}") {
		e.L = append(e.L, p.initExpr(""))
		if !p.accept(",") {
			break
		}
	}
	p.want("}")
	return e
}

func (p *csParser) params() []param {
	var out []param
	p.want("(")
	for !p.isOp(")") {
		var pr param
	mods:
		for {
			switch {
			case p.isOp("["):
				for _, a := range p.attributes() {
					pr.Ann = append(pr.Ann, a.Name)
				}
			case p.isKw("this") && p.at(1).K == tIdent:
				p.next()
				pr.Ann = append(pr.Ann, "this")
			case p.isKw("out") && p.at(1).K == tIdent:
				p.next()
				pr.Ann = append(pr.Ann, "out")
			case p.isKw("params") && p.at(1).K == tIdent:
				p.next()
				pr.Rest = true
			case (p.isKw("ref") || p.isKw("in") || p.isKw("scoped") || p.isKw("readonly")) && p.at(1).K == tIdent:
				p.next()
			default:
				break mods
			}
		}
		pr.T = p.typeName()
		if p.cur().K != tIdent {
			panic(parseFail{})
		}
		pr.Name = p.next().S
		if p.accept("=") {
			pr.Def = p.expr()
		}
		out = append(out, pr)
		if !p.accept(",") {
			break
		}
	}
	p.want(")")
	return out
}

// fnBody reads the body of a method, constructor or local function.
func (p *csParser) fnBody(f *fn) []*stmt {
	for p.isKw("where") {
		for p.cur().K != tEOF && !p.isOp("{") && !p.isOp("=>") && !p.isOp(";") {
			p.next()
		}
	}
	saved := p.yields
	p.yields = false
	defer func() { p.yields = saved }()
	var body []*stmt
	switch {
	case p.isOp("{"):
		body = p.block()
	case p.accept("=>"):
		e := p.expr()
		p.want(";")
		k := sReturn
		if f.Ret == "void" || f.Ctor {
			k = sExpr
		}
		body = []*stmt{{K: k, E: e, Line: e.Line}}
	default:
		p.skipPast(";")
		return nil
	}
	if p.yields {
		yr := &expr{K: eName, S: "\x00yr", Line: f.Line}
		body = append([]*stmt{{K: sVar, Name: "\x00yr", Line: f.Line, E: &expr{K: eList, Line: f.Line}}}, body...)
		body = append(body, &stmt{K: sReturn, E: yr, Line: p.prevLine()})
	}
	return body
}

// ------------------------------------------------------------- statements

func (p *csParser) block() []*stmt {
	p.enter()
	defer p.leave()
	p.want("{")
	out := p.stmtsUntil(func() bool { return p.isOp("}") })
	p.accept("}")
	return out
}

func (p *csParser) stmtsUntil(end func() bool) []*stmt {
	var out []*stmt
	for p.cur().K != tEOF && !end() {
		start := p.p
		if !p.try(func() {
			if s := p.stmt(); s != nil {
				out = append(out, s)
			}
		}) {
			p.p = start
			p.skipMember()
		}
		if p.p == start {
			p.next()
		}
	}
	return out
}

func (p *csParser) body() []*stmt {
	if p.isOp("{") {
		return p.block()
	}
	if s := p.stmt(); s != nil {
		return []*stmt{s}
	}
	return nil
}

func (p *csParser) stmt() *stmt {
	p.enter()
	defer p.leave()
	c := p.cur()
	s := &stmt{Line: c.Line}
	if p.isOp("{") {
		s.K, s.Body = sBlock, p.block()
		return s
	}
	if p.accept(";") {
		return nil
	}
	if c.K == tIdent {
		if n := p.at(1); n.K == tOp && n.S == ":" && !csNotType[c.S] && c.S != "default" {
			p.next() // a label
			p.next()
			if p.isOp("}") {
				return nil
			}
			return p.stmt()
		}
		switch c.S {
		case "if":
			return p.ifStmt(s)
		case "while":
			p.next()
			p.want("(")
			s.K, s.E = sLoop, p.expr()
			p.want(")")
			s.Body = p.body()
			return s
		case "do":
			p.next()
			s.K, s.DoWhile = sLoop, true
			s.Body = p.body()
			p.want("while")
			p.want("(")
			s.E = p.expr()
			p.want(")")
			p.accept(";")
			return s
		case "for":
			return p.forStmt(s)
		case "foreach":
			return p.foreachStmt(s)
		case "switch":
			if p.at(1).S == "(" {
				p.next()
				p.switchStmt(s)
				return s
			}
		case "try":
			return p.tryStmt(s)
		case "return", "throw":
			p.next()
			s.K = sReturn
			if c.S == "throw" {
				s.K = sThrow
			}
			if !p.isOp(";") {
				s.E = p.expr()
			}
			p.want(";")
			return s
		case "break", "continue":
			p.next()
			s.K = sBreak
			if c.S == "continue" {
				s.K = sContinue
			}
			p.want(";")
			return s
		case "goto":
			p.skipPast(";")
			return nil
		case "yield":
			if a := p.at(1).S; a == "return" || a == "break" {
				p.next()
				p.next()
				p.yields = true
				yr := &expr{K: eName, S: "\x00yr", Line: c.Line}
				if a == "break" {
					p.want(";")
					return &stmt{K: sReturn, E: yr, Line: c.Line}
				}
				x := p.expr()
				p.want(";")
				return &stmt{K: sExpr, Line: c.Line, E: &expr{K: eCall, X: yr, S: "add", L: []*expr{x}, Line: c.Line}}
			}
		case "lock", "fixed":
			if p.at(1).S == "(" {
				p.next()
				p.want("(")
				var lead []*stmt
				if c.S == "lock" {
					x := p.expr()
					lead = append(lead, &stmt{K: sExpr, E: x, Line: c.Line})
				}
				for !p.isOp(")") && p.cur().K != tEOF {
					if p.isOp("(") {
						p.skipGroup("(", ")")
						continue
					}
					p.next()
				}
				p.want(")")
				s.K, s.Body = sBlock, append(lead, p.body()...)
				return s
			}
		case "checked", "unchecked", "unsafe":
			if p.at(1).S == "{" {
				p.next()
				s.K, s.Body = sBlock, p.block()
				return s
			}
		case "using":
			if p.at(1).S == "(" {
				p.next()
				p.next()
				var res *stmt
				if !p.try(func() { res = p.localVar(false, ")") }) {
					res = &stmt{K: sExpr, E: p.expr(), Line: c.Line}
				}
				p.want(")")
				s.K, s.Body = sBlock, append([]*stmt{res}, p.body()...)
				return s
			}
			p.next() // "using var x = ...;" declares x
		case "await":
			if a := p.at(1).S; a == "using" || a == "foreach" {
				p.next()
				return p.stmt()
			}
		}
	}
	var d *stmt
	if p.try(func() { d = p.localFunc() }) {
		return d
	}
	if p.try(func() { d = p.localVar(true, ";") }) {
		return d
	}
	s.K, s.E = sExpr, p.expr()
	if !p.isOp("}") {
		p.want(";")
	}
	return s
}

func (p *csParser) ifStmt(s *stmt) *stmt {
	p.next()
	p.want("(")
	s.K, s.E = sIf, p.expr()
	p.want(")")
	s.Body = p.body()
	if p.accept("else") {
		s.Else = p.body()
	}
	// A URL the framework found to be local cannot send the browser to
	// another site: mark it so on the branch where the check held.
	pos, neg := csLocalChecks(s.E)
	if len(pos) > 0 {
		s.Body = append(csMarkLocal(pos, s.Line), s.Body...)
	}
	if len(neg) > 0 {
		s.Else = append(csMarkLocal(neg, s.Line), s.Else...)
		if csExits(s.Body) {
			return &stmt{K: sBlock, Line: s.Line, Body: append([]*stmt{s}, csMarkLocal(neg, s.Line)...)}
		}
	}
	return s
}

// csLocalChecks returns the variables a condition proves to be local URLs
// when it holds (pos) and when it fails (neg).
func csLocalChecks(x *expr) (pos, neg []string) {
	if x == nil {
		return nil, nil
	}
	switch x.K {
	case eCall:
		if x.S == "isLocalUrl" && len(x.L) == 1 && x.L[0].K == eName {
			return []string{x.L[0].S}, nil
		}
	case eUnary:
		if x.S == "!" {
			p, n := csLocalChecks(x.X)
			return n, p
		}
	case eBin:
		switch x.S {
		case "&&":
			a, _ := csLocalChecks(x.X)
			b, _ := csLocalChecks(x.Y)
			return append(a, b...), nil
		case "||":
			_, a := csLocalChecks(x.X)
			_, b := csLocalChecks(x.Y)
			return nil, append(a, b...)
		case "==", "!=":
			if x.Y.K == eBool {
				p, n := csLocalChecks(x.X)
				if (x.Y.I != 0) == (x.S == "==") {
					return p, n
				}
				return n, p
			}
		}
	}
	return nil, nil
}

func csMarkLocal(names []string, line int) []*stmt {
	var out []*stmt
	for _, n := range names {
		out = append(out, &stmt{K: sExpr, Line: line, E: &expr{K: eAssign, S: "=", Line: line, X: &expr{K: eName, S: n, Line: line},
			Y: &expr{K: eCall, X: &expr{K: eName, S: "\x00local", Line: line}, S: "mark", L: []*expr{{K: eName, S: n, Line: line}}, Line: line}}})
	}
	return out
}

// csExits reports a body that never runs on past its end.
func csExits(ss []*stmt) bool {
	if len(ss) == 0 {
		return false
	}
	switch s := ss[len(ss)-1]; s.K {
	case sReturn, sThrow, sBreak, sContinue:
		return true
	case sBlock:
		return csExits(s.Body)
	case sIf:
		return csExits(s.Body) && csExits(s.Else)
	}
	return false
}

func (p *csParser) forStmt(s *stmt) *stmt {
	p.next()
	p.want("(")
	s.K = sLoop
	if !p.isOp(";") {
		var d *stmt
		if p.try(func() { d = p.localVar(false, ";") }) {
			s.Init = []*stmt{d}
		} else {
			s.Init = p.exprStmts(";")
		}
	}
	p.want(";")
	if !p.isOp(";") {
		s.E = p.expr()
	}
	p.want(";")
	s.Post = p.exprStmts(")")
	p.want(")")
	s.Body = p.body()
	return s
}

func (p *csParser) exprStmts(end string) []*stmt {
	var out []*stmt
	for !p.isOp(end) && p.cur().K != tEOF {
		line := p.line()
		out = append(out, &stmt{K: sExpr, Line: line, E: p.expr()})
		if !p.accept(",") {
			break
		}
	}
	return out
}

func (p *csParser) foreachStmt(s *stmt) *stmt {
	p.next()
	p.want("(")
	s.K = sEach
	p.accept("ref")
	p.accept("readonly")
	switch {
	case p.isKw("var") && p.at(1).S == "(":
		p.next()
		s.X = p.tupleNames()
	case p.isOp("("):
		s.X = p.tupleNames()
	default:
		s.T = p.typeName()
		if p.cur().K != tIdent {
			panic(parseFail{})
		}
		s.Name = p.next().S
	}
	p.want("in")
	s.E = p.expr()
	p.want(")")
	s.Body = p.body()
	return s
}

// tupleNames reads "(a, var b, string c, (d, e))" as a list of names.
func (p *csParser) tupleNames() *expr {
	p.enter()
	defer p.leave()
	l := &expr{K: eList, Line: p.line()}
	p.want("(")
	for !p.isOp(")") {
		if p.isOp("(") {
			l.L = append(l.L, p.tupleNames())
		} else {
			if p.at(1).K == tIdent || p.at(1).S == "<" || p.at(1).S == "?" || p.at(1).S == "[" {
				p.typeRaw(false)
			}
			n := p.next()
			if n.K != tIdent {
				panic(parseFail{})
			}
			l.L = append(l.L, &expr{K: eName, S: n.S, Line: n.Line})
		}
		if !p.accept(",") {
			break
		}
	}
	p.want(")")
	return l
}

func (p *csParser) switchStmt(s *stmt) {
	p.want("(")
	s.K, s.E = sSwitch, p.expr()
	p.want(")")
	p.want("{")
	for p.cur().K != tEOF && !p.isOp("}") {
		a := &arm{Falls: true}
		if p.isKw("default") && p.at(1).S == ":" {
			p.next()
			p.next()
		} else {
			p.want("case")
			pt := p.pattern()
			if !pt.any {
				a.Match = pt.ms
			}
			a.Capture = pt.capture
			if p.accept("when") {
				p.expr()
			}
			p.want(":")
		}
		a.Body = p.stmtsUntil(func() bool {
			return p.isOp("}") || p.isKw("case") || p.isKw("default") && p.at(1).S == ":"
		})
		s.Cases = append(s.Cases, a)
	}
	p.want("}")
}

func (p *csParser) tryStmt(s *stmt) *stmt {
	p.next()
	s.K = sTry
	s.Body = p.block()
	for p.accept("catch") {
		a := &arm{}
		if p.accept("(") {
			p.typeRaw(false)
			if p.cur().K == tIdent {
				a.Capture = p.next().S
			}
			p.want(")")
		}
		if p.accept("when") {
			p.want("(")
			p.expr()
			p.want(")")
		}
		a.Body = p.block()
		s.Cases = append(s.Cases, a)
	}
	if p.accept("finally") {
		s.Else = p.block()
	}
	return s
}

// localFunc reads a function declared inside a body.
func (p *csParser) localFunc() *stmt {
	line := p.line()
	for p.isOp("[") {
		p.attributes()
	}
	m := p.modifiers(false)
	t := p.retType()
	if p.cur().K != tIdent {
		panic(parseFail{})
	}
	name := p.next().S
	if p.isOp("<") {
		p.typeParams()
	}
	if !p.isOp("(") {
		panic(parseFail{})
	}
	f := &fn{Name: csLower(name), Ret: t, File: p.f, Line: line, Static: m.static}
	f.Params = p.params()
	if !p.isOp("{") && !p.isOp("=>") && !p.isKw("where") {
		panic(parseFail{})
	}
	f.Body = p.fnBody(f)
	f.End = p.prevLine()
	return &stmt{K: sDef, Fn: f, Line: line}
}

// localVar reads "T a = x, b;" (a block when it declares several), the
// deconstructions "var (a, b) = x;" and "(int a, int b) = x;", and stops
// at end.
func (p *csParser) localVar(semi bool, end string) *stmt {
	line := p.line()
	p.modifiers(false)
	p.accept("ref")
	p.accept("readonly")
	var out []*stmt
	tuple := func(target *expr) {
		p.want("=")
		v := p.expr()
		tmp := "\x00t" + strconv.Itoa(line)
		out = append(out, &stmt{K: sVar, Name: tmp, Line: line, E: v})
		for i, n := range target.L {
			if n.K == eName && n.S != "_" {
				out = append(out, &stmt{K: sVar, Name: n.S, Line: line, E: &expr{K: eIndex, X: &expr{K: eName, S: tmp, Line: line}, Y: &expr{K: eNum, I: int64(i), Line: line}, Line: line}})
			}
		}
	}
	switch {
	case p.isKw("var") && p.at(1).S == "(":
		p.next()
		tuple(p.tupleNames())
	case p.isOp("("):
		// Only a tuple that declares a typed or "var" name is a declaration.
		k, d, typed := 0, 0, false
		for ; k < 400; k++ {
			t := p.at(k)
			if t.K == tEOF {
				break
			}
			if t.K == tOp && t.S == "(" {
				d++
			} else if t.K == tOp && t.S == ")" {
				if d--; d == 0 {
					break
				}
			} else if t.K == tIdent && p.at(k+1).K == tIdent {
				typed = true
			}
		}
		if !typed || p.at(k+1).S != "=" {
			panic(parseFail{})
		}
		tuple(p.tupleNames())
	default:
		t := p.typeName()
		for {
			n := p.next()
			if n.K != tIdent || csNotType[n.S] {
				panic(parseFail{})
			}
			if a := p.cur(); a.K != tOp || a.S != "=" && a.S != ";" && a.S != "," && a.S != end {
				panic(parseFail{})
			}
			v := &stmt{K: sVar, Line: n.Line, Name: n.S, T: t}
			if p.accept("=") {
				v.E = p.initExpr(t)
			}
			out = append(out, v)
			if !p.accept(",") {
				break
			}
		}
	}
	if semi {
		p.want(";")
	} else if !p.isOp(end) {
		panic(parseFail{})
	}
	if len(out) == 1 {
		return out[0]
	}
	return &stmt{K: sBlock, Line: line, Body: out}
}

// --------------------------------------------------------------- patterns

// csPat is what a pattern matches: constants (ms), anything (any), a type
// (typ), and the name it binds (capture). ms holds an eBad when the
// pattern can match values that are not known.
type csPat struct {
	ms      []*expr
	any     bool
	capture string
	typ     string
}

func (p *csParser) pattern() csPat {
	p.enter()
	defer p.leave()
	out := p.patternAnd()
	for p.accept("or") {
		b := p.patternAnd()
		out.ms = append(out.ms, b.ms...)
		out.any = out.any || b.any
		out.capture, out.typ = "", ""
	}
	return out
}

func (p *csParser) patternAnd() csPat {
	out := p.patternOne()
	for p.accept("and") {
		p.patternOne()
		out = csPat{ms: []*expr{{K: eBad}}}
	}
	return out
}

func (p *csParser) patternOne() csPat {
	bad := csPat{ms: []*expr{{K: eBad}}}
	c := p.cur()
	switch {
	case p.accept("not"):
		p.patternOne()
		return bad
	case c.K == tOp && (c.S == "<" || c.S == ">" || c.S == "<=" || c.S == ">="):
		p.next()
		p.unary()
		return bad
	case c.K == tOp && c.S == "(":
		start := p.p
		var in csPat
		if p.try(func() {
			p.next()
			in = p.pattern()
			p.want(")")
		}) {
			return in
		}
		p.p = start
		p.skipGroup("(", ")")
		return p.patternTail(bad)
	case c.K == tOp && (c.S == "{" || c.S == "["):
		if c.S == "{" {
			p.skipGroup("{", "}")
		} else {
			p.skipGroup("[", "]")
		}
		return p.patternTail(bad)
	case c.K == tIdent && c.S == "_":
		p.next()
		return csPat{any: true}
	case c.K == tIdent && c.S == "var":
		p.next()
		if p.isOp("(") {
			p.skipGroup("(", ")")
			return bad
		}
		return csPat{any: true, capture: p.next().S}
	case c.K == tIdent && c.S == "null":
		p.next()
		return csPat{ms: []*expr{{K: eNull, Line: c.Line}}}
	case c.K == tIdent && c.S != "true" && c.S != "false" && c.S != "default":
		start := p.p
		var t string
		var dotted *expr
		if p.try(func() {
			first := p.cur()
			dotted = &expr{K: eName, S: first.S, Line: first.Line}
			k := p.p
			t = p.typeRaw(true)
			// Rebuild the name as an expression for a constant ("Color.Red").
			for i := k + 1; i < p.p; i++ {
				if p.t[i].K == tIdent && p.t[i-1].S == "." {
					dotted = &expr{K: eField, X: dotted, S: p.t[i].S, Line: first.Line}
				}
			}
		}) {
			out := csPat{typ: csNormType(t), ms: []*expr{dotted}}
			if p.isOp("{") || p.isOp("(") {
				return p.patternTail(csPat{ms: []*expr{{K: eBad}}, typ: out.typ})
			}
			if n := p.cur(); n.K == tIdent && !csNotType[n.S] {
				p.next()
				return csPat{ms: []*expr{{K: eBad}}, typ: out.typ, capture: n.S}
			}
			return out
		}
		p.p = start
	}
	x := p.unary()
	return csPat{ms: []*expr{x}}
}

// patternTail reads what may follow a property or positional pattern: more
// of it and the name it binds.
func (p *csParser) patternTail(pt csPat) csPat {
	if p.isOp("(") {
		p.skipGroup("(", ")")
	}
	if p.isOp("{") {
		p.skipGroup("{", "}")
	}
	if n := p.cur(); n.K == tIdent && !csNotType[n.S] {
		p.next()
		pt.capture = n.S
	}
	return pt
}

// ------------------------------------------------------------ expressions

var csAssign = map[string]bool{"=": true, "+=": true, "-=": true, "*=": true, "/=": true, "%=": true, "&=": true, "|=": true, "^=": true, "<<=": true, ">>=": true, "??=": true}

var csPrec = map[string]int{"??": 1, "||": 2, "&&": 3, "|": 4, "^": 5, "&": 6, "==": 7, "!=": 7, "<": 8, ">": 8, "<=": 8, ">=": 8, "is": 8, "as": 8,
	"<<": 9, ">>": 9, "+": 10, "-": 10, "*": 11, "/": 11, "%": 11, "..": 12}

func (p *csParser) expr() *expr {
	p.enter()
	defer p.leave()
	if l := p.lambda(); l != nil {
		return l
	}
	if q := p.query(); q != nil {
		return q
	}
	x := p.ternary()
	c := p.cur()
	op := c.S
	if c.K == tOp && op == ">" && p.at(1).Glued && p.at(1).S == ">=" {
		p.next()
		op = ">>="
	}
	if c.K == tOp && csAssign[op] {
		p.next()
		p.accept("ref")
		var y *expr
		if p.isOp("{") {
			y = p.arrayInit()
		} else {
			y = p.expr()
		}
		if op == "??=" {
			return &expr{K: eAssign, S: "=", X: x, Y: &expr{K: eBin, S: "??", X: x, Y: y, Line: x.Line}, Line: x.Line}
		}
		return &expr{K: eAssign, S: op, X: x, Y: y, Line: x.Line}
	}
	return x
}

// lambda reads "x => ...", "(a, b) => ...", "async (T a) => ..." and
// "delegate (T a) { ... }".
func (p *csParser) lambda() *expr {
	k := 0
	for k < 2 && p.at(k).K == tIdent && (p.at(k).S == "async" || p.at(k).S == "static") && (p.at(k+1).K == tIdent || p.at(k+1).S == "(") {
		k++
	}
	c := p.at(k)
	line := c.Line
	var ps []param
	switch {
	case c.K == tIdent && c.S == "delegate" && (p.at(k+1).S == "(" || p.at(k+1).S == "{"):
		for i := 0; i <= k; i++ {
			p.next()
		}
		if p.isOp("(") {
			ps = p.params()
		}
		f := &fn{Name: "<lambda>", Params: ps, File: p.f, Line: line}
		f.Body = p.block()
		f.End = p.prevLine()
		return &expr{K: eLambda, Fn: f, Line: line}
	case c.K == tIdent && p.at(k+1).K == tOp && p.at(k+1).S == "=>":
		for i := 0; i < k; i++ {
			p.next()
		}
		ps = []param{{Name: p.next().S}}
	case c.K == tOp && c.S == "(":
		d, m := 0, k
		for ; ; m++ {
			t := p.at(m)
			if t.K == tEOF || m-k > 400 {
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
		if n := p.at(m + 1); n.K != tOp || n.S != "=>" {
			return nil
		}
		for i := 0; i < k; i++ {
			p.next()
		}
		if !p.try(func() { ps = p.params() }) {
			p.want("(")
			for !p.isOp(")") {
				p.accept("ref")
				p.accept("out")
				p.accept("in")
				ps = append(ps, param{Name: p.next().S})
				if !p.accept(",") {
					break
				}
			}
			p.want(")")
		}
	default:
		return nil
	}
	p.want("=>")
	f := &fn{Name: "<lambda>", Params: ps, File: p.f, Line: line}
	if p.isOp("{") {
		saved := p.yields
		f.Body = p.block()
		p.yields = saved
	} else {
		e := p.expr()
		f.Body = []*stmt{{K: sReturn, E: e, Line: e.Line}}
	}
	f.End = p.prevLine()
	return &expr{K: eLambda, Fn: f, Line: line}
}

// query reads a LINQ query expression loosely: its value is a list whose
// items come from the select (or group) clause, run over the source.
func (p *csParser) query() *expr {
	if !p.isKw("from") {
		return nil
	}
	typed := false
	switch {
	case p.at(1).K == tIdent && p.at(2).S == "in":
	case p.at(1).K == tIdent && p.at(2).K == tIdent && p.at(3).S == "in":
		typed = true
	default:
		return nil
	}
	line := p.next().Line
	if typed {
		p.next()
	}
	name := p.next().S
	p.want("in")
	src := p.ternary()
	any := func(x *expr) *expr {
		return &expr{K: eIndex, X: x, Y: &expr{K: eName, S: "\x00any", Line: line}, Line: line}
	}
	bind := func(n string, v *expr) *stmt {
		return &stmt{K: sExpr, Line: v.Line, E: &expr{K: eAssign, S: "=", X: &expr{K: eName, S: n, Line: v.Line}, Y: v, Line: v.Line}}
	}
	var post []*stmt
	var sel *expr
	for {
		switch {
		case p.accept("where"):
			x := p.expr()
			post = append(post, &stmt{K: sExpr, E: x, Line: x.Line})
			continue
		case p.accept("let"):
			n := p.next().S
			p.want("=")
			post = append(post, bind(n, p.expr()))
			continue
		case p.isKw("from") || p.isKw("join"):
			join := p.next().S == "join"
			if p.cur().K == tIdent && p.at(1).K == tIdent && p.at(1).S != "in" {
				p.typeRaw(false)
			}
			n := p.next().S
			p.want("in")
			post = append(post, bind(n, any(p.ternary())))
			if join {
				p.want("on")
				p.ternary()
				p.want("equals")
				p.ternary()
				if p.accept("into") {
					g := p.next().S
					post = append(post, bind(g, &expr{K: eName, S: n, Line: line}))
				}
			}
			continue
		case p.accept("orderby"):
			for {
				p.ternary()
				p.accept("ascending")
				p.accept("descending")
				if !p.accept(",") {
					break
				}
			}
			continue
		case p.accept("select"):
			sel = p.expr()
		case p.accept("group"):
			sel = p.ternary()
			p.want("by")
			p.ternary()
		}
		if sel != nil && p.accept("into") {
			n := p.next().S
			post = append(post, bind(n, sel))
			sel = nil
			continue
		}
		break
	}
	if sel == nil {
		sel = &expr{K: eName, S: name, Line: line}
	}
	return &expr{K: eComp, X: sel, Line: line, St: &stmt{K: sEach, Name: name, E: src, Post: post, Line: line}}
}

func (p *csParser) ternary() *expr {
	x := p.binary(1)
	if !p.isOp("?") {
		return x
	}
	p.next()
	y := p.expr()
	p.want(":")
	z := p.lambda()
	if z == nil {
		z = p.ternary()
	}
	return &expr{K: eCond, X: x, Y: y, Z: z, Line: x.Line}
}

func (p *csParser) binOp() (string, int) {
	c := p.cur()
	if c.K == tIdent && (c.S == "is" || c.S == "as") {
		return c.S, 1
	}
	if c.K != tOp {
		return "", 0
	}
	if c.S == ">" {
		if n := p.at(1); n.K == tOp && n.Glued && n.S == ">" {
			return ">>", 2
		}
	}
	return c.S, 1
}

func (p *csParser) binary(least int) *expr {
	p.enter()
	defer p.leave()
	x := p.switchLevel()
	for links := 0; ; links++ {
		if links > maxChain {
			panic(parseFail{})
		}
		op, n := p.binOp()
		pr, ok := csPrec[op]
		if !ok || pr < least {
			return x
		}
		if op == ">>" && p.at(2).K == tOp && p.at(2).S == "=" && p.at(2).Glued {
			return x // ">>=" is an assignment
		}
		for ; n > 0; n-- {
			p.next()
		}
		switch op {
		case "is":
			pt := p.pattern()
			switch {
			case pt.capture != "":
				x = &expr{K: eIs, X: x, T: pt.typ, S: pt.capture, Line: x.Line}
			case len(pt.ms) == 1 && !pt.any && csLiteral(pt.ms[0]):
				x = &expr{K: eBin, S: "==", X: x, Y: pt.ms[0], Line: x.Line}
			default:
				x = &expr{K: eIs, X: x, T: pt.typ, Line: x.Line}
			}
			continue
		case "as":
			x = &expr{K: eCast, X: x, T: p.typeName(), Line: x.Line}
			continue
		case "??":
			x = &expr{K: eBin, S: op, X: x, Y: p.binary(pr), Line: x.Line}
			continue
		}
		x = &expr{K: eBin, S: op, X: x, Y: p.binary(pr + 1), Line: x.Line}
	}
}

func csLiteral(x *expr) bool {
	switch x.K {
	case eStr, eNum, eChar, eBool, eNull:
		return true
	}
	return false
}

// switchLevel reads a unary expression and the "switch { ... }" and
// "with { ... }" that may follow it.
func (p *csParser) switchLevel() *expr {
	x := p.unary()
	for {
		switch {
		case p.isKw("switch") && p.at(1).S == "{":
			p.next()
			x = p.switchExpr(x)
		case p.isKw("with") && p.at(1).S == "{":
			line := p.next().Line
			vals, kws := p.inits(false)
			x = &expr{K: eCall, X: &expr{K: eName, S: "\x00with", Line: line}, S: "with", L: append([]*expr{x}, vals...), Kw: append([]string{""}, kws...), Line: line}
		default:
			return x
		}
	}
}

func (p *csParser) switchExpr(x *expr) *expr {
	st := &stmt{K: sSwitch, E: x, Line: x.Line}
	p.want("{")
	for !p.isOp("}") && p.cur().K != tEOF {
		pt := p.pattern()
		a := &arm{Capture: pt.capture}
		if !pt.any {
			a.Match = pt.ms
		}
		if p.accept("when") {
			p.expr()
		}
		p.want("=>")
		line := p.line()
		if p.accept("throw") {
			a.Body = []*stmt{{K: sThrow, E: p.expr(), Line: line}}
		} else {
			a.Body = []*stmt{{K: sYield, E: p.expr(), Line: line}}
		}
		st.Cases = append(st.Cases, a)
		if !p.accept(",") {
			break
		}
	}
	p.want("}")
	return &expr{K: eSwitch, St: st, Line: x.Line}
}

var csPrims = map[string]bool{"int": true, "long": true, "short": true, "byte": true, "char": true, "bool": true, "float": true, "double": true,
	"decimal": true, "uint": true, "ulong": true, "ushort": true, "sbyte": true, "nint": true, "nuint": true}

func (p *csParser) unary() *expr {
	p.enter()
	defer p.leave()
	c := p.cur()
	if c.K == tOp {
		switch c.S {
		case "!", "-", "+", "~", "++", "--":
			p.next()
			return &expr{K: eUnary, S: c.S, X: p.unary(), Line: c.Line}
		case "^", "&", "*":
			p.next()
			return p.unary()
		case "..": // a range open at its start
			p.next()
			if p.isOp("]") || p.isOp(",") || p.isOp(")") {
				return &expr{K: eNum, I: 0, Line: c.Line}
			}
			return p.unary()
		case "(":
			var e *expr
			if p.try(func() { e = p.cast() }) {
				return e
			}
		}
	}
	if c.K == tIdent {
		switch c.S {
		case "await":
			if n := p.at(1); n.K != tEOF && !(n.K == tOp && strings.Contains(";),=.]}?:", n.S)) {
				p.next()
				return p.unary()
			}
		case "throw":
			p.next()
			p.expr()
			return &expr{K: eNull, Line: c.Line}
		}
	}
	return p.postfix(p.primary())
}

func (p *csParser) cast() *expr {
	line := p.next().Line
	raw := p.typeRaw(false)
	p.want(")")
	n := p.cur()
	ok := false
	switch n.K {
	case tStr, tChar, tNum, tFStr:
		ok = true
	case tIdent:
		ok = !csNotType[n.S] || n.S == "new" || n.S == "this" || n.S == "base" || n.S == "typeof" || n.S == "default" || n.S == "nameof" || n.S == "await" || n.S == "true" || n.S == "false" || n.S == "null"
	case tOp:
		ok = n.S == "(" || n.S == "!" || n.S == "~" || n.S == "@" || csPrims[raw] && (n.S == "-" || n.S == "+")
	}
	if !ok {
		panic(parseFail{})
	}
	x := p.lambda()
	if x == nil {
		x = p.unary()
	}
	return &expr{K: eCast, T: csNormType(raw), X: x, Line: line}
}

// args reads call arguments. "ref" and "in" are dropped; "out x" is kept
// as a unary "out" whose T is the declared type ("var") when it declares
// the variable, because the library model writes the call's result there.
func (p *csParser) args() []*expr {
	var out []*expr
	p.want("(")
	for !p.isOp(")") {
		if p.cur().K == tIdent && p.at(1).K == tOp && p.at(1).S == ":" {
			p.next() // a named argument
			p.next()
		}
		var x *expr
		switch {
		case p.isKw("out"):
			line := p.next().Line
			x = &expr{K: eUnary, S: "out", Line: line}
			var t, name string
			if p.try(func() {
				t = p.typeName()
				if p.cur().K != tIdent {
					panic(parseFail{})
				}
				name = p.next().S
			}) {
				x.T, x.X = t, &expr{K: eName, S: name, Line: line}
			} else {
				x.X = p.ternary()
			}
		case (p.isKw("ref") || p.isKw("in")) && p.at(1).K == tIdent:
			p.next()
			x = p.expr()
		default:
			x = p.expr()
		}
		out = append(out, x)
		if !p.accept(",") {
			break
		}
	}
	p.want(")")
	return out
}

func (p *csParser) primary() *expr {
	c := p.next()
	e := &expr{Line: c.Line, S: c.S}
	switch c.K {
	case tStr:
		e.K = eStr
		return e
	case tFStr:
		return p.format(c)
	case tChar:
		e.K = eChar
		return e
	case tNum:
		return csNum(c.S, c.Line)
	case tOp:
		switch c.S {
		case "(":
			var items []*expr
			for {
				if p.cur().K == tIdent && p.at(1).K == tOp && p.at(1).S == ":" {
					p.next()
					p.next()
				}
				items = append(items, p.expr())
				if !p.accept(",") {
					break
				}
			}
			p.want(")")
			if len(items) == 1 {
				return items[0]
			}
			return &expr{K: eList, L: items, Line: c.Line}
		case "[": // a collection expression
			l := &expr{K: eList, Line: c.Line}
			for !p.isOp("]") {
				p.accept("..")
				l.L = append(l.L, p.expr())
				if !p.accept(",") {
					break
				}
			}
			p.want("]")
			return l
		}
		panic(parseFail{})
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
		case "default":
			if p.isOp("(") {
				p.skipGroup("(", ")")
			}
			e.K = eNull
			return e
		case "new":
			return p.newRest(c.Line, "")
		case "this":
			e.K = eName
			return e
		case "base":
			e.K, e.S = eName, "super"
			return e
		case "typeof":
			p.skipGroup("(", ")")
			e.K, e.S = eName, "\x00typeof"
			return e
		case "sizeof":
			p.skipGroup("(", ")")
			return &expr{K: eNum, I: 4, Line: c.Line}
		case "nameof":
			start := p.p
			p.skipGroup("(", ")")
			name := ""
			for k := p.p - 1; k > start; k-- {
				if p.t[k].K == tIdent {
					name = p.t[k].S
					break
				}
			}
			e.K, e.S = eStr, name
			return e
		case "checked", "unchecked":
			if p.accept("(") {
				x := p.expr()
				p.want(")")
				return x
			}
		case "stackalloc":
			p.typeRaw(false)
			if p.isOp("[") {
				p.skipGroup("[", "]")
			}
			if p.isOp("{") {
				return p.arrayInit()
			}
			return &expr{K: eList, S: "sized", Line: c.Line}
		}
		if csNotType[c.S] && c.S != "from" && c.S != "select" && c.S != "where" && c.S != "with" && c.S != "when" && c.S != "and" && c.S != "or" && c.S != "not" && c.S != "await" && c.S != "yield" {
			panic(parseFail{})
		}
		if p.isOp("<") {
			at := p.p
			if !p.try(func() {
				p.typeArgs()
				if !p.isOp("(") && !p.isOp(".") {
					panic(parseFail{})
				}
			}) {
				p.p = at
			}
		}
		if p.isOp("(") {
			return &expr{K: eCall, S: csLower(c.S), T: c.S, L: p.args(), Line: c.Line}
		}
		e.K = eName
		return e
	}
	panic(parseFail{})
}

// format builds an interpolated string from its parts, reading the code of
// each hole.
func (p *csParser) format(t *tok) *expr {
	e := &expr{K: eFormat, Line: t.Line}
	for _, part := range t.Parts {
		if part.K != eBad {
			e.L = append(e.L, part)
			continue
		}
		q := &csParser{t: lexCS(part.S, part.Line), f: p.f, depth: p.depth + 2}
		var x *expr
		if !guard(func() { x = q.expr() }) || x == nil {
			x = &expr{K: eBad, Line: part.Line}
		}
		e.L = append(e.L, x)
	}
	if len(e.L) == 0 {
		return &expr{K: eStr, Line: t.Line}
	}
	return e
}

func csNum(s string, line int) *expr {
	t := strings.ReplaceAll(s, "_", "")
	low := strings.ToLower(t)
	if strings.HasPrefix(low, "0x") || strings.HasPrefix(low, "0b") {
		t = strings.TrimRight(t, "uUlL")
	} else {
		if strings.ContainsAny(t, ".eE") || strings.ContainsAny(t[len(t)-1:], "fFdDmM") {
			return &expr{K: eNum, S: s, Line: line}
		}
		t = strings.TrimRight(t, "uUlL")
	}
	if n, err := strconv.ParseInt(t, 0, 64); err == nil {
		return &expr{K: eNum, I: n, Line: line}
	}
	return &expr{K: eNum, S: s, Line: line}
}

// newRest reads what follows "new": a type (or target, for "new()"),
// arguments, array sizes and initializers.
func (p *csParser) newRest(line int, target string) *expr {
	name := target
	switch {
	case p.isOp("{"): // an anonymous object
		vals, kws := p.inits(true)
		return csNewCall("", nil, vals, kws, line)
	case p.isOp("["): // new[] { ... }
		p.skipGroup("[", "]")
		if p.isOp("{") {
			return p.arrayInit()
		}
		return &expr{K: eList, S: "sized", Line: line}
	case p.isOp("("):
	default:
		raw := p.typeRaw(false)
		name = raw
		if strings.HasSuffix(raw, "[]") || p.isOp("[") {
			for p.isOp("[") {
				p.skipGroup("[", "]")
			}
			t := csNormType(strings.TrimSuffix(raw, "[]")) + "[]"
			if p.isOp("{") {
				l := p.arrayInit()
				l.T = t
				return l
			}
			return &expr{K: eList, S: "sized", T: t, Line: line}
		}
	}
	var args []*expr
	if p.isOp("(") {
		args = p.args()
	}
	var vals []*expr
	var kws []string
	if p.isOp("{") {
		vals, kws = p.inits(false)
	}
	return csNewCall(name, args, vals, kws, line)
}

func csNewCall(name string, args, vals []*expr, kws []string, line int) *expr {
	x := &expr{K: eCall, X: &expr{K: eName, S: "\x00new", Line: line}, S: name, T: name, L: append(args, vals...), Line: line}
	if len(vals) > 0 {
		x.Kw = append(make([]string, len(args)), kws...)
	}
	return x
}

// inits reads an object or collection initializer. Each value is named:
// "\x00i:Name" for a member, "\x00a" for an item added, "\x00k" for an
// indexed entry (a list of key and value).
func (p *csParser) inits(anon bool) ([]*expr, []string) {
	p.enter()
	defer p.leave()
	var vals []*expr
	var kws []string
	p.want("{")
	for !p.isOp("}") && p.cur().K != tEOF {
		switch {
		case p.cur().K == tIdent && p.at(1).K == tOp && p.at(1).S == "=":
			n := p.next().S
			p.next()
			var v *expr
			if p.isOp("{") {
				line := p.line()
				vs, ks := p.inits(false)
				v = csNewCall("", nil, vs, ks, line)
			} else {
				v = p.expr()
			}
			vals, kws = append(vals, v), append(kws, "\x00i:"+n)
		case p.isOp("["):
			line := p.next().Line
			k := p.expr()
			p.want("]")
			p.want("=")
			v := p.expr()
			vals, kws = append(vals, &expr{K: eList, L: []*expr{k, v}, Line: line}), append(kws, "\x00k")
		case p.isOp("{"):
			l := p.arrayInit()
			vals, kws = append(vals, l), append(kws, "\x00a")
		default:
			v := p.expr()
			k := "\x00a"
			if anon && (v.K == eName || v.K == eField) {
				k = "\x00i:" + v.S
			}
			vals, kws = append(vals, v), append(kws, k)
		}
		if !p.accept(",") {
			break
		}
	}
	p.want("}")
	return vals, kws
}

func (p *csParser) postfix(x *expr) *expr {
	for links := 0; ; links++ {
		if links > maxChain {
			panic(parseFail{})
		}
		c := p.cur()
		if c.K != tOp {
			return x
		}
		switch c.S {
		case ".", "?.", "->":
			p.next()
			n := p.next()
			if n.K != tIdent {
				panic(parseFail{})
			}
			if p.isOp("<") {
				at := p.p
				if !p.try(func() {
					p.typeArgs()
					if !p.isOp("(") {
						panic(parseFail{})
					}
				}) {
					p.p = at
				}
			}
			if p.isOp("(") {
				x = csRewriteCall(&expr{K: eCall, X: x, S: csLower(n.S), T: n.S, L: p.args(), Line: n.Line})
			} else {
				x = &expr{K: eField, X: x, S: n.S, Line: n.Line}
			}
		case "[":
			p.next()
			y := p.expr()
			for p.accept(",") {
				p.expr()
			}
			p.want("]")
			x = &expr{K: eIndex, X: x, Y: y, Line: c.Line}
		case "?":
			if n := p.at(1); c.Glued && n.K == tOp && n.S == "[" && n.Glued {
				p.next()
				continue
			}
			return x
		case "(":
			x = &expr{K: eCall, X: x, S: "", L: p.args(), Line: c.Line}
		case "++", "--":
			p.next()
			x = &expr{K: eUnary, S: c.S, X: x, Line: c.Line}
		case "!":
			if c.Glued {
				p.next() // the null-forgiving mark
				continue
			}
			return x
		default:
			return x
		}
	}
}

// csRewriteCall writes Regex.IsMatch(input, pattern) with the pattern
// first, in the form the evaluator checks branch conditions by.
func csRewriteCall(x *expr) *expr {
	if x.S == "isMatch" && len(x.L) >= 2 && x.X != nil && (x.X.K == eName && x.X.S == "Regex" || x.X.K == eField && x.X.S == "Regex") {
		x.S = "fullmatch"
		x.L = append([]*expr{x.L[1], x.L[0]}, x.L[2:]...)
	}
	return x
}

// ------------------------------------------------------------- finishing

var csBindAnn = map[string]bool{"BindProperty": true, "FromQuery": true, "FromRoute": true, "FromForm": true, "FromBody": true, "FromHeader": true}

// csFinish rewrites calls without a receiver as calls on "this", lists the
// extension methods of the file as top-level functions, and gives the
// handlers of a page or controller the properties the framework binds
// from the request.
func csFinish(f *file) {
	var visit func(c *class)
	visit = func(c *class) {
		bound := map[string]*field{}
		for _, fd := range c.Fields {
			for _, a := range fd.Ann {
				if csBindAnn[a.Name] && !fd.Static {
					bound[fd.Name] = fd
				}
			}
		}
		for _, fn := range c.Fns {
			csBareCalls(fn.Body, c)
			if fn.Static && len(fn.Params) > 0 && len(fn.Body) > 0 && csHas(fn.Params[0].Ann, "this") {
				f.Top = append(f.Top, &stmt{K: sDef, Fn: fn, Line: fn.Line})
			}
			if len(bound) > 0 && fn.Public && !fn.Static && !fn.Ctor && len(fn.Body) > 0 {
				csBind(fn, bound)
			}
		}
		for _, in := range c.Inner {
			visit(in)
		}
	}
	for _, c := range f.Classes {
		visit(c)
	}
}

func csHas(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

func csBareCalls(body []*stmt, c *class) {
	walkStmts(body, func(x *expr) {
		if x.K != eCall || x.X != nil || x.S == "" || x.S == "this" || x.S == "super" {
			return
		}
		for _, m := range c.Fns {
			if m.Name == x.S && !m.Ctor {
				x.X = &expr{K: eName, S: "this", Line: x.Line}
				return
			}
		}
		for o := c.Outer; o != nil; o = o.Outer {
			for _, m := range o.Fns {
				if m.Name == x.S && !m.Ctor {
					return // found by the evaluator in the enclosing class
				}
			}
		}
		x.X = &expr{K: eName, S: "this", Line: x.Line}
	}, func(s *stmt) {
		if s.K == sDef {
			csBareCalls(s.Fn.Body, c)
		}
	})
}

// csBind starts a handler with its bound properties read from the request,
// and reads "this.P" as P there.
func csBind(f *fn, bound map[string]*field) {
	names := make([]string, 0, len(bound))
	for n := range bound {
		names = append(names, n)
	}
	sort.Strings(names)
	var lead []*stmt
	for _, n := range names {
		fd := bound[n]
		lead = append(lead, &stmt{K: sVar, Name: n, T: fd.T, Line: fd.Line, E: &expr{K: eCall, X: &expr{K: eName, S: "\x00bind", Line: fd.Line}, S: "bind",
			L: []*expr{{K: eStr, S: n, Line: fd.Line}, {K: eStr, S: fd.T, Line: fd.Line}}, Line: fd.Line}})
	}
	walkStmts(f.Body, func(x *expr) {
		if x.K == eField && x.X != nil && x.X.K == eName && x.X.S == "this" && bound[x.S] != nil {
			x.K, x.X = eName, nil
		}
	}, nil)
	f.Body = append(lead, f.Body...)
}
