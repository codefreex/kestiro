// Copyright 2026 Codefreex. Licensed under the Apache License, Version 2.0.

package flow

import (
	"strconv"
	"strings"
)

// phpParser is a tolerant recursive-descent parser for PHP. What it does
// not understand is skipped to the end of the statement or member.
type phpParser struct {
	t      []tok
	p      int
	depth  int
	f      *file
	cls    *class            // class being read, for self:: and parent::
	alias  map[string]string // short name in this file -> class short name
	traits map[*class][]string
	pairs  []int // index of the closing bracket of each opening one, or 0
	tmp    int
	nested int // > 0 inside a function body or block
	hoist  []*stmt
}

func (y *phpParser) enter() {
	y.depth++
	if y.depth > maxParseDepth {
		panic(parseFail{})
	}
}
func (y *phpParser) leave()    { y.depth-- }
func (y *phpParser) cur() *tok { return &y.t[y.p] }
func (y *phpParser) at(k int) *tok {
	if y.p+k >= len(y.t) {
		return &y.t[len(y.t)-1]
	}
	return &y.t[y.p+k]
}
func (y *phpParser) next() *tok {
	t := &y.t[y.p]
	if y.p < len(y.t)-1 {
		y.p++
	}
	return t
}

// is matches an operator exactly and a keyword in any case.
func (y *phpParser) is(s string) bool { return phpIs(y.cur(), s) }

func phpIs(c *tok, s string) bool {
	switch c.K {
	case tOp:
		return c.S == s
	case tIdent:
		return len(c.S) == len(s) && strings.EqualFold(c.S, s)
	}
	return false
}

func (y *phpParser) isAny(ss ...string) bool {
	for _, s := range ss {
		if y.is(s) {
			return true
		}
	}
	return false
}
func (y *phpParser) accept(s string) bool {
	if y.is(s) {
		y.next()
		return true
	}
	return false
}
func (y *phpParser) want(s string) {
	if !y.accept(s) {
		panic(parseFail{})
	}
}
func (y *phpParser) try(f func()) bool {
	p, d, n, h := y.p, y.depth, y.nested, len(y.hoist)
	if guard(f) {
		return true
	}
	y.p, y.depth, y.nested, y.hoist = p, d, n, y.hoist[:h]
	return false
}

func isVarTok(t *tok) bool { return t.K == tIdent && strings.HasPrefix(t.S, "$") }

// phpShort is the last part of a namespaced name.
func phpShort(s string) string {
	if i := strings.LastIndexByte(s, '\\'); i >= 0 {
		return s[i+1:]
	}
	return s
}

func parsePHP(path, src string) *file {
	f := &file{Path: path, Lang: "php", Imports: map[string]string{}}
	y := &phpParser{t: lexPHP(src, 1, 0, false), f: f, alias: map[string]string{}, traits: map[*class][]string{}}
	y.pairs = phpMatch(y.t)
	var code, defs []*stmt
	for _, s := range y.stmts(func() bool { return false }) {
		if s.K == sDef {
			defs = append(defs, s)
		} else {
			code = append(code, s)
		}
	}
	defs = append(defs, y.hoist...)
	if len(code) > 1 {
		// One block, so looking a function up by name stays cheap in long
		// templates.
		code = []*stmt{{K: sBlock, Line: code[0].Line, Body: code}}
	}
	if len(defs) > 0 {
		// Named functions do not see the script's variables and exist
		// before it runs: they are found by name, never run as statements.
		code = append(code, &stmt{K: sReturn, Line: defs[0].Line})
	}
	f.Top = append(code, defs...)
	y.useTraits()
	return f
}

// phpParseExpr parses one expression (a part of a string), or nil.
func phpParseExpr(src string, line, depth int) (x *expr) {
	y := &phpParser{t: lexPHP(src, line, depth, true), f: &file{Lang: "php", Imports: map[string]string{}}, alias: map[string]string{}, traits: map[*class][]string{}}
	y.pairs = phpMatch(y.t)
	if !guard(func() { x = y.expr() }) {
		return nil
	}
	return x
}

func (y *phpParser) stmts(end func() bool) []*stmt {
	var out []*stmt
	for y.cur().K != tEOF && !end() {
		start := y.p
		if !y.try(func() { out = append(out, y.stmt()...) }) {
			y.skipStmt()
		}
		if y.p == start {
			y.next()
		}
	}
	return out
}

// phpMatch pairs brackets: match[i] is the index of the token that closes
// the bracket at i, or 0 when it is never closed.
func phpMatch(t []tok) []int {
	m := make([]int, len(t))
	var stack []int
	for i := range t {
		if t[i].K != tOp {
			continue
		}
		switch t[i].S {
		case "(", "[", "{", "#[":
			stack = append(stack, i)
		case ")", "]", "}":
			if n := len(stack); n > 0 {
				open := t[stack[n-1]].S
				if open == "(" && t[i].S == ")" || (open == "[" || open == "#[") && t[i].S == "]" || open == "{" && t[i].S == "}" {
					m[stack[n-1]] = i
					stack = stack[:n-1]
				}
			}
		}
	}
	return m
}

// skipStmt moves past a statement that could not be read: to the next ";"
// outside brackets, past a braced block, or up to the "}" that closes the
// enclosing block. A bracket that is never closed is stepped over, so one
// broken line does not hide the rest of the file.
func (y *phpParser) skipStmt() {
	for y.cur().K != tEOF {
		t := y.cur()
		if t.K == tOp {
			switch t.S {
			case "{", "(", "[", "#[":
				if m := y.pairs[y.p]; m > y.p {
					y.p = m
					y.next()
					if t.S == "{" {
						return
					}
					continue
				}
			case "}":
				return
			case ";":
				y.next()
				return
			}
		}
		y.next()
	}
}

func (y *phpParser) endStmt() {
	if y.accept(";") || y.is("}") || y.cur().K == tEOF {
		return
	}
	panic(parseFail{})
}

func (y *phpParser) block() []*stmt {
	y.enter()
	defer y.leave()
	y.want("{")
	y.nested++
	out := y.stmts(func() bool { return y.is("}") })
	y.nested--
	y.want("}")
	return out
}

// body is the body of a control statement: one statement or a block.
func (y *phpParser) body() []*stmt {
	if y.is("{") {
		return y.block()
	}
	y.nested++
	defer func() { y.nested-- }()
	return y.stmt()
}

// altBody reads "...: stmts end;" of the alternative syntax.
func (y *phpParser) altBody(end string) []*stmt {
	y.nested++
	out := y.stmts(func() bool { return y.is(end) })
	y.nested--
	y.want(end)
	y.endStmt()
	return out
}

var phpReserved = map[string]bool{"if": true, "else": true, "elseif": true, "while": true, "do": true, "for": true, "foreach": true, "switch": true, "case": true,
	"default": true, "return": true, "break": true, "continue": true, "function": true, "class": true, "new": true, "echo": true, "print": true, "try": true,
	"catch": true, "finally": true, "throw": true, "endif": true, "endwhile": true, "endfor": true, "endforeach": true, "endswitch": true, "parent": true, "self": true, "static": true}

func (y *phpParser) stmt() []*stmt {
	y.enter()
	defer y.leave()
	c := y.cur()
	line := c.Line
	one := func(s *stmt) []*stmt { return []*stmt{s} }
	if c.K == tOp {
		switch c.S {
		case ";":
			y.next()
			return nil
		case "{":
			return one(&stmt{K: sBlock, Line: line, Body: y.block()})
		case "#[":
			ann := y.attributes()
			return y.declAfter(ann)
		}
	}
	if c.K == tIdent && !isVarTok(c) {
		kw := strings.ToLower(c.S)
		switch kw {
		case "if":
			return one(y.ifStmt())
		case "while":
			y.next()
			s := &stmt{K: sLoop, Line: line, E: y.paren()}
			if y.accept(":") {
				s.Body = y.altBody("endwhile")
			} else {
				s.Body = y.body()
			}
			return one(s)
		case "do":
			y.next()
			s := &stmt{K: sLoop, Line: line, DoWhile: true}
			s.Body = y.body()
			y.want("while")
			s.E = y.paren()
			y.endStmt()
			return one(s)
		case "for":
			return one(y.forStmt())
		case "foreach":
			return y.foreachStmt()
		case "switch":
			return one(y.switchStmt())
		case "try":
			return one(y.tryStmt())
		case "return":
			y.next()
			s := &stmt{K: sReturn, Line: line}
			if !y.is(";") && !y.is("}") && y.cur().K != tEOF {
				s.E = y.expr()
			}
			y.endStmt()
			return one(s)
		case "throw":
			y.next()
			s := &stmt{K: sThrow, Line: line, E: y.expr()}
			y.endStmt()
			return one(s)
		case "break", "continue":
			y.next()
			if y.cur().K == tNum {
				y.next()
			}
			y.endStmt()
			if kw == "continue" {
				return one(&stmt{K: sContinue, Line: line})
			}
			return one(&stmt{K: sBreak, Line: line})
		case "echo":
			y.next()
			call := &expr{K: eCall, S: "echo", Line: line}
			for {
				call.L = append(call.L, y.expr())
				if !y.accept(",") {
					break
				}
			}
			y.endStmt()
			return one(&stmt{K: sExpr, Line: line, E: call})
		case "global":
			y.next()
			var out []*stmt
			for isVarTok(y.cur()) {
				v := y.next()
				g := &expr{K: eCall, S: "\x00global", L: []*expr{{K: eStr, S: v.S, Line: v.Line}}, Line: v.Line}
				out = append(out, &stmt{K: sExpr, Line: v.Line, E: &expr{K: eAssign, S: "=", X: &expr{K: eName, S: v.S, Line: v.Line}, Y: g, Line: v.Line}})
				if !y.accept(",") {
					break
				}
			}
			y.endStmt()
			return out
		case "static":
			if isVarTok(y.at(1)) {
				y.next()
				var out []*stmt
				for isVarTok(y.cur()) {
					v := y.next()
					s := &stmt{K: sVar, Line: v.Line, Name: v.S}
					if y.accept("=") {
						s.E = y.expr()
					}
					out = append(out, s)
					if !y.accept(",") {
						break
					}
				}
				y.endStmt()
				return out
			}
		case "unset":
			if y.at(1).S == "(" {
				y.next()
				args, _ := y.args()
				y.endStmt()
				var out []*stmt
				for _, a := range args {
					if a.K == eName {
						out = append(out, &stmt{K: sExpr, Line: line, E: &expr{K: eAssign, S: "=", X: a, Y: &expr{K: eNull, Line: line}, Line: line}})
					}
				}
				return out
			}
		case "function":
			if n := y.at(1); n.K == tIdent && !isVarTok(n) || n.S == "&" && y.at(2).K == tIdent && y.at(2).S != "(" {
				return y.declAfter(nil)
			}
		case "abstract", "final", "class", "interface", "trait", "readonly":
			if kw != "class" || y.at(1).K == tIdent {
				if kw != "readonly" || y.at(1).K == tIdent && !isVarTok(y.at(1)) {
					return y.declAfter(nil)
				}
			}
		case "enum":
			if y.at(1).K == tIdent && (y.at(2).S == "{" || y.at(2).S == ":" || phpIs(y.at(2), "implements")) {
				return y.declAfter(nil)
			}
		case "namespace":
			if y.at(1).S != "\\" && y.at(1).S != "(" {
				y.next()
				if y.cur().K == tIdent {
					y.next()
				}
				if y.is("{") {
					y.next()
					out := y.stmts(func() bool { return y.is("}") })
					y.want("}")
					return out
				}
				y.endStmt()
				return nil
			}
		case "use":
			y.useDecl()
			return nil
		case "const":
			y.next()
			for y.cur().K == tIdent {
				y.next()
				y.want("=")
				y.expr()
				if !y.accept(",") {
					break
				}
			}
			y.endStmt()
			return nil
		case "declare":
			y.next()
			y.paren()
			if y.accept(":") {
				return y.altBody("enddeclare")
			}
			if y.is("{") {
				return y.block()
			}
			y.endStmt()
			return nil
		case "goto":
			y.next()
			y.next()
			y.endStmt()
			return nil
		case "__halt_compiler":
			y.p = len(y.t) - 1
			return nil
		}
		if y.at(1).K == tOp && y.at(1).S == ":" && !phpReserved[kw] {
			y.next() // a goto label
			y.next()
			return nil
		}
	}
	x := y.expr()
	y.endStmt()
	s := &stmt{K: sExpr, Line: line, E: x}
	if x.K == eCall && x.X == nil && x.S == "exit" {
		return []*stmt{s, {K: sThrow, Line: line}}
	}
	return one(s)
}

// declAfter reads a function or class declaration after its attributes.
func (y *phpParser) declAfter(ann []annotation) []*stmt {
	if y.is("function") && (y.at(1).K == tIdent && !isVarTok(y.at(1)) || y.at(1).S == "&" && y.at(2).K == tIdent) {
		f := y.function(nil, phpMods{ann: ann})
		s := &stmt{K: sDef, Line: f.Line, Fn: f}
		if y.nested > 0 {
			// Functions declared inside a block are global once that block
			// runs, as in "if (!function_exists('f')) { function f() {} }".
			y.hoist = append(y.hoist, s)
			return nil
		}
		return []*stmt{s}
	}
	m := y.modifiers()
	m.ann = append(ann, m.ann...)
	if y.isAny("class", "interface", "trait", "enum") {
		y.classDecl(m)
		return nil
	}
	if y.is("function") {
		return y.declAfter(m.ann)
	}
	// An attribute on a closure or something else: read it as a statement.
	return y.stmt()
}

func (y *phpParser) paren() *expr {
	y.want("(")
	x := y.expr()
	y.want(")")
	return x
}

func (y *phpParser) ifStmt() *stmt {
	y.enter()
	defer y.leave()
	s := &stmt{K: sIf, Line: y.next().Line} // "if" or "elseif"
	s.E = y.paren()
	if y.accept(":") {
		y.nested++
		s.Body = y.stmts(func() bool { return y.isAny("elseif", "else", "endif") })
		y.nested--
		switch {
		case y.is("elseif"):
			s.Else = []*stmt{y.ifStmt()}
		case y.accept("else"):
			if y.is("if") {
				s.Else = []*stmt{y.ifStmt()}
			} else {
				y.want(":")
				s.Else = y.altBody("endif")
			}
		default:
			y.want("endif")
			y.endStmt()
		}
		return s
	}
	s.Body = y.body()
	switch {
	case y.is("elseif"):
		s.Else = []*stmt{y.ifStmt()}
	case y.is("else"):
		y.next()
		if y.is("if") {
			s.Else = []*stmt{y.ifStmt()}
		} else {
			s.Else = y.body()
		}
	}
	return s
}

func (y *phpParser) exprs(end string) []*expr {
	var out []*expr
	for !y.is(end) {
		out = append(out, y.expr())
		if !y.accept(",") {
			break
		}
	}
	return out
}

func (y *phpParser) forStmt() *stmt {
	s := &stmt{K: sLoop, Line: y.next().Line}
	y.want("(")
	for _, x := range y.exprs(";") {
		s.Init = append(s.Init, &stmt{K: sExpr, Line: x.Line, E: x})
	}
	y.want(";")
	conds := y.exprs(";")
	for i, x := range conds {
		if i < len(conds)-1 {
			s.Init = append(s.Init, &stmt{K: sExpr, Line: x.Line, E: x})
		} else {
			s.E = x
		}
	}
	y.want(";")
	for _, x := range y.exprs(")") {
		s.Post = append(s.Post, &stmt{K: sExpr, Line: x.Line, E: x})
	}
	y.want(")")
	if y.accept(":") {
		s.Body = y.altBody("endfor")
	} else {
		s.Body = y.body()
	}
	return s
}

func (y *phpParser) foreachStmt() []*stmt {
	line := y.next().Line
	y.want("(")
	it := y.expr()
	y.want("as")
	v := y.foreachTarget()
	var key *expr
	if y.accept("=>") {
		key, v = v, y.foreachTarget()
	}
	y.want(")")
	var out []*stmt
	ref := it
	if it.K != eName && key != nil {
		name := "\x00it" + strconv.Itoa(y.tmp)
		y.tmp++
		out = append(out, &stmt{K: sVar, Line: line, Name: name, E: it})
		ref = &expr{K: eName, S: name, Line: line}
	}
	s := &stmt{K: sEach, Line: line, E: ref}
	if v.K == eName {
		s.Name = v.S
	} else {
		s.X = phpTarget(v)
	}
	if key != nil {
		k := &expr{K: eCall, S: "\x00key", L: []*expr{ref}, Line: line}
		s.Body = append(s.Body, &stmt{K: sExpr, Line: line, E: &expr{K: eAssign, S: "=", X: key, Y: k, Line: line}})
	}
	if y.accept(":") {
		s.Body = append(s.Body, y.altBody("endforeach")...)
	} else {
		s.Body = append(s.Body, y.body()...)
	}
	return append(out, s)
}

func (y *phpParser) foreachTarget() *expr {
	y.accept("&")
	if y.is("[") || y.is("list") {
		return y.atom()
	}
	return y.postfix(y.atom())
}

func (y *phpParser) switchStmt() *stmt {
	s := &stmt{K: sSwitch, Line: y.next().Line}
	s.E = y.paren()
	alt := false
	if y.accept(":") {
		alt = true
	} else {
		y.want("{")
	}
	end := "}"
	if alt {
		end = "endswitch"
	}
	y.nested++
	for y.cur().K != tEOF && !y.is(end) {
		a := &arm{}
		if y.accept("default") {
		} else {
			y.want("case")
			a.Match = []*expr{y.expr()}
		}
		if !y.accept(":") {
			y.want(";")
		}
		a.Body = y.stmts(func() bool { return y.isAny("case", "default", end) })
		if n := len(a.Body); n > 0 && a.Body[n-1].K == sBreak {
			a.Body = a.Body[:n-1]
		} else if n == 0 || a.Body[n-1].K != sReturn && a.Body[n-1].K != sThrow && a.Body[n-1].K != sContinue {
			a.Falls = true
		}
		s.Cases = append(s.Cases, a)
	}
	y.nested--
	y.want(end)
	if alt {
		y.endStmt()
	}
	return s
}

func (y *phpParser) tryStmt() *stmt {
	s := &stmt{K: sTry, Line: y.next().Line}
	s.Body = y.block()
	for y.accept("catch") {
		y.want("(")
		a := &arm{}
		for y.cur().K == tIdent && !isVarTok(y.cur()) {
			y.next()
			if !y.accept("|") {
				break
			}
		}
		if isVarTok(y.cur()) {
			a.Capture = y.next().S
		}
		y.want(")")
		a.Body = y.block()
		s.Cases = append(s.Cases, a)
	}
	if y.accept("finally") {
		s.Else = y.block()
	}
	return s
}

// useDecl reads "use A\B\C [as D], ...;" and the grouped form.
func (y *phpParser) useDecl() {
	y.next()
	kind := ""
	if y.is("function") || y.is("const") {
		kind = strings.ToLower(y.next().S)
	}
	add := func(full, alias string) {
		full = strings.TrimPrefix(full, "\\")
		if kind != "" || full == "" {
			return
		}
		real := phpShort(full)
		if alias == "" {
			alias = real
		}
		if alias != real {
			y.alias[alias] = real
		}
		y.f.Imports[real] = strings.ReplaceAll(full, "\\", ".")
	}
	for y.cur().K == tIdent {
		base := y.next().S
		if y.accept("\\") || y.is("{") {
			y.want("{")
			for y.cur().K == tIdent {
				if y.is("function") || y.is("const") {
					y.next()
				}
				n := y.next().S
				alias := ""
				if y.accept("as") {
					alias = y.next().S
				}
				add(base+"\\"+n, alias)
				if !y.accept(",") {
					break
				}
			}
			y.want("}")
		} else {
			alias := ""
			if y.accept("as") {
				alias = y.next().S
			}
			add(base, alias)
		}
		if !y.accept(",") {
			break
		}
	}
	y.endStmt()
}

// typeOf maps a written type or class name to the name the engine uses.
func (y *phpParser) typeOf(s string) string {
	short := phpShort(s)
	switch strings.ToLower(short) {
	case "int", "integer":
		return "int"
	case "float", "double":
		return "float"
	case "bool", "boolean", "false", "true":
		return "boolean"
	case "string":
		return "String"
	case "array", "iterable":
		return "array"
	case "mixed", "object", "callable", "void", "never", "null":
		return strings.ToLower(short)
	case "self", "static":
		if y.cls != nil {
			return y.cls.Name
		}
		return short
	case "parent":
		if y.cls != nil && y.cls.Super != "" {
			return y.cls.Super
		}
		return short
	}
	if a, ok := y.alias[short]; ok {
		return a
	}
	if strings.Contains(s, "\\") {
		if _, ok := y.f.Imports[short]; !ok {
			y.f.Imports[short] = strings.ReplaceAll(strings.TrimPrefix(s, "\\"), "\\", ".")
		}
	}
	return short
}

// typeName reads a declared type and returns its first non-null part.
func (y *phpParser) typeName() string {
	y.enter()
	defer y.leave()
	y.accept("?")
	first := ""
	for {
		var n string
		if y.accept("(") {
			n = y.typeName()
			y.want(")")
		} else {
			c := y.cur()
			if c.K != tIdent || isVarTok(c) {
				panic(parseFail{})
			}
			y.next()
			n = y.typeOf(c.S)
		}
		if first == "" || first == "null" {
			first = n
		}
		if y.is("&") && (isVarTok(y.at(1)) || y.at(1).S == "..." || y.at(1).S == "&") {
			break
		}
		if !y.accept("|") && !y.accept("&") {
			break
		}
	}
	return first
}

type phpMods struct {
	ann                                  []annotation
	static, private, protected, abstract bool
	promoted                             bool
}

func (y *phpParser) modifiers() phpMods {
	var m phpMods
	for {
		if y.is("#[") {
			m.ann = append(m.ann, y.attributes()...)
			continue
		}
		c := y.cur()
		if c.K != tIdent {
			return m
		}
		switch strings.ToLower(c.S) {
		case "public", "var", "readonly", "final":
			m.promoted = true
		case "private":
			m.private, m.promoted = true, true
		case "protected":
			m.protected, m.promoted = true, true
		case "static":
			if n := y.at(1); n.S == "::" || n.S == "(" {
				return m
			}
			m.static = true
		case "abstract":
			m.abstract = true
		default:
			return m
		}
		y.next()
	}
}

// attributes reads one or more "#[Name(args), ...]" groups.
func (y *phpParser) attributes() []annotation {
	var out []annotation
	for y.is("#[") {
		start := y.p
		ok := y.try(func() {
			y.next()
			for !y.is("]") {
				n := y.cur()
				if n.K != tIdent {
					panic(parseFail{})
				}
				y.next()
				a := annotation{Name: y.typeOf(n.S)}
				if y.is("(") {
					a.Args, _ = y.args()
				}
				out = append(out, a)
				if !y.accept(",") {
					break
				}
			}
			y.want("]")
		})
		if !ok {
			y.p = start
			d := 0
			for y.cur().K != tEOF {
				t := y.next()
				if t.S == "[" || t.S == "#[" {
					d++
				} else if t.S == "]" {
					if d--; d <= 0 {
						break
					}
				}
			}
		}
	}
	return out
}

func (y *phpParser) function(c *class, m phpMods) *fn {
	y.enter()
	defer y.leave()
	line := y.next().Line // "function"
	y.accept("&")
	name := y.next()
	if name.K != tIdent {
		panic(parseFail{})
	}
	f := &fn{Name: name.S, Line: line, Cls: c, File: y.f, Public: !m.private && !m.protected, Static: m.static, Ann: m.ann}
	y.want("(")
	var promoted []param
	f.Params, promoted = y.params()
	y.want(")")
	if y.accept(":") {
		f.Ret = y.typeName()
	}
	hasBody := y.is("{")
	if hasBody {
		y.nested++
		f.Body = y.block()
		y.nested--
	} else {
		y.endStmt()
	}
	f.End = y.t[max(0, y.p-1)].Line
	if c == nil {
		return f
	}
	f.Ctor = strings.EqualFold(f.Name, "__construct")
	if !hasBody {
		return f
	}
	var pro []*stmt
	if !f.Static {
		// The object this method works on, so its fields can be followed.
		pro = append(pro, &stmt{K: sExpr, Line: line, E: &expr{K: eAssign, S: "=", X: &expr{K: eName, S: "this", Line: line},
			Y: &expr{K: eCall, S: "\x00thisobj", Line: line}, Line: line}})
	}
	for _, p := range promoted {
		n := strings.TrimPrefix(p.Name, "$")
		if _, ok := c.Fields[n]; !ok {
			c.Fields[n] = &field{Name: n, T: p.T, Line: line}
		}
		pro = append(pro, &stmt{K: sExpr, Line: line, E: &expr{K: eAssign, S: "=", X: &expr{K: eField, X: &expr{K: eName, S: "this", Line: line}, S: n, Line: line},
			Y: &expr{K: eName, S: p.Name, Line: line}, Line: line}})
	}
	f.Body = append(pro, f.Body...)
	return f
}

// params reads a parameter list; promoted constructor parameters are also
// returned on their own.
func (y *phpParser) params() (out, promoted []param) {
	for !y.is(")") {
		m := y.modifiers()
		p := param{}
		for _, a := range m.ann {
			p.Ann = append(p.Ann, a.Name)
		}
		if c := y.cur(); !isVarTok(c) && c.S != "&" && c.S != "..." {
			p.T = y.typeName()
		}
		y.accept("&")
		p.Rest = y.accept("...")
		v := y.next()
		if !isVarTok(v) {
			panic(parseFail{})
		}
		p.Name = v.S
		if y.accept("=") {
			p.Def = y.expr()
		}
		if y.is("{") { // property hooks
			y.block()
		}
		out = append(out, p)
		if m.promoted {
			promoted = append(promoted, p)
		}
		if !y.accept(",") {
			break
		}
	}
	return out, promoted
}

func (y *phpParser) classDecl(m phpMods) {
	kw := strings.ToLower(y.next().S)
	n := y.next()
	if n.K != tIdent || isVarTok(n) {
		panic(parseFail{})
	}
	c := &class{Name: n.S, Fields: map[string]*field{}, File: y.f, Public: true, Ann: m.ann, Iface: kw == "interface"}
	if kw == "enum" && y.accept(":") {
		y.typeName()
	}
	y.f.Classes = append(y.f.Classes, c)
	y.classRest(c)
}

// classRest reads "extends ... implements ... { members }".
func (y *phpParser) classRest(c *class) {
	if y.accept("extends") {
		c.Super = y.typeOf(y.next().S)
		for y.accept(",") {
			c.Ifaces = append(c.Ifaces, y.typeOf(y.next().S))
		}
		if c.Iface {
			c.Ifaces = append(c.Ifaces, c.Super)
		}
	}
	if y.accept("implements") {
		for y.cur().K == tIdent {
			c.Ifaces = append(c.Ifaces, y.typeOf(y.next().S))
			if !y.accept(",") {
				break
			}
		}
	}
	prev, prevN := y.cls, y.nested
	y.cls, y.nested = c, 0
	defer func() { y.cls, y.nested = prev, prevN }()
	y.want("{")
	for y.cur().K != tEOF && !y.is("}") {
		start := y.p
		if !y.try(func() { y.member(c) }) {
			y.skipStmt()
		}
		if y.p == start {
			y.next()
		}
	}
	y.want("}")
	y.fieldTypes(c)
}

func (y *phpParser) member(c *class) {
	y.enter()
	defer y.leave()
	if y.accept(";") {
		return
	}
	m := y.modifiers()
	line := y.cur().Line
	switch {
	case y.is("use"):
		y.next()
		for y.cur().K == tIdent {
			t := y.typeOf(y.next().S)
			y.traits[c] = append(y.traits[c], t)
			c.Ifaces = append(c.Ifaces, t)
			if !y.accept(",") {
				break
			}
		}
		if y.is("{") {
			y.skipGroup()
			return
		}
		y.endStmt()
	case y.is("case"):
		y.next()
		n := y.next().S
		fd := &field{Name: n, T: c.Name, Static: true, Final: true, Line: line}
		if y.accept("=") {
			fd.Init = y.expr()
		}
		c.Fields[n] = fd
		y.endStmt()
	case y.is("const"):
		y.next()
		if y.at(1).K == tIdent && y.at(1).S != "=" {
			y.typeName()
		}
		for y.cur().K == tIdent {
			n := y.next().S
			y.want("=")
			c.Fields[n] = &field{Name: n, Init: y.expr(), Static: true, Final: true, Line: line}
			if !y.accept(",") {
				break
			}
		}
		y.endStmt()
	case y.is("function"):
		f := y.function(c, m)
		c.Fns = append(c.Fns, f)
	default:
		t := ""
		if !isVarTok(y.cur()) {
			t = y.typeName()
		}
		for isVarTok(y.cur()) {
			n := strings.TrimPrefix(y.next().S, "$")
			fd := &field{Name: n, T: t, Static: m.static, Line: line, Ann: m.ann}
			if y.accept("=") {
				fd.Init = y.expr()
			}
			c.Fields[n] = fd
			if y.is("{") { // property hooks
				y.skipGroup()
				return
			}
			if !y.accept(",") {
				break
			}
		}
		y.endStmt()
	}
}

func (y *phpParser) skipGroup() {
	d := 0
	for y.cur().K != tEOF {
		t := y.next()
		if t.K != tOp {
			continue
		}
		if t.S == "{" {
			d++
		} else if t.S == "}" {
			if d--; d <= 0 {
				return
			}
		}
	}
}

// fieldTypes learns the types of fields the constructor fills:
// "$this->repo = new Repo()" or "$this->repo = $repo" for a typed $repo.
func (y *phpParser) fieldTypes(c *class) {
	for _, f := range c.Fns {
		if !f.Ctor {
			continue
		}
		types := map[string]string{}
		for _, p := range f.Params {
			types[p.Name] = p.T
		}
		for _, s := range f.Body {
			if s.K != sExpr || s.E.K != eAssign || s.E.S != "=" || s.E.X.K != eField || s.E.X.X.K != eName || s.E.X.X.S != "this" {
				continue
			}
			t := ""
			switch v := s.E.Y; {
			case v.K == eCall && v.S == "\x00new" && v.X != nil && v.X.K == eName && !strings.HasPrefix(v.X.S, "$"):
				t = v.X.S
			case v.K == eName:
				t = types[v.S]
			}
			if t == "" {
				continue
			}
			if fd := c.Fields[s.E.X.S]; fd == nil {
				c.Fields[s.E.X.S] = &field{Name: s.E.X.S, T: t, Line: s.Line}
			} else if fd.T == "" {
				fd.T = t
			}
		}
	}
}

// useTraits copies the methods of traits declared in the same file into the
// classes that use them; traits in other files are looked up when called.
func (y *phpParser) useTraits() {
	for c, ts := range y.traits {
		for _, tn := range ts {
			for _, t := range y.f.Classes {
				if t.Name != tn || t == c {
					continue
				}
				for _, m := range t.Fns {
					have := false
					for _, o := range c.Fns {
						have = have || o.Name == m.Name
					}
					if !have {
						cp := *m
						cp.Cls = c
						c.Fns = append(c.Fns, &cp)
					}
				}
			}
		}
	}
}

// ------------------------------------------------------------ expressions

func (y *phpParser) expr() *expr {
	y.enter()
	defer y.leave()
	return y.binary(1)
}

var phpPrec = map[string]int{"or": 1, "xor": 2, "and": 3, "??": 6, "||": 7, "&&": 8, "|": 9, "^": 10, "&": 11,
	"==": 12, "!=": 12, "===": 12, "!==": 12, "<>": 12, "<=>": 12, "<": 13, "<=": 13, ">": 13, ">=": 13,
	".": 14, "<<": 15, ">>": 15, "+": 16, "-": 16, "*": 17, "/": 17, "%": 17, "instanceof": 18, "**": 20}

const phpTernary = 5

func (y *phpParser) binary(least int) *expr {
	y.enter()
	defer y.leave()
	x := y.unary()
	for links := 0; ; links++ {
		if links > maxChain {
			panic(parseFail{})
		}
		c := y.cur()
		if c.K != tOp && (c.K != tIdent || isVarTok(c)) {
			return x
		}
		op := c.S
		if c.K == tIdent {
			op = strings.ToLower(op)
			if op != "or" && op != "xor" && op != "and" && op != "instanceof" {
				return x
			}
		}
		if op == "?" {
			if phpTernary < least {
				return x
			}
			y.next()
			if y.accept(":") {
				x = &expr{K: eCond, X: x, Y: x, Z: y.binary(phpTernary + 1), Line: x.Line}
				continue
			}
			m := y.binary(phpTernary)
			y.want(":")
			x = &expr{K: eCond, X: x, Y: m, Z: y.binary(phpTernary + 1), Line: x.Line}
			continue
		}
		pr, ok := phpPrec[op]
		if !ok || pr < least {
			return x
		}
		y.next()
		if op == "instanceof" {
			t := ""
			if n := y.cur(); n.K == tIdent && !isVarTok(n) {
				t = y.typeOf(y.next().S)
			} else {
				y.unary()
			}
			x = &expr{K: eIs, X: x, T: t, Line: x.Line}
			continue
		}
		r := pr + 1
		if op == "??" || op == "**" {
			r = pr
		}
		x = phpBin(op, x, y.binary(r))
	}
}

// phpBin writes a PHP operator as the engine's: "." joins text, "==="
// compares, arithmetic never keeps text.
func phpBin(op string, a, b *expr) *expr {
	switch op {
	case ".":
		op = "+"
	case "===":
		op = "=="
	case "!==", "<>":
		op = "!="
	case "and":
		op = "&&"
	case "or", "??":
		op = "||"
	case "+", "-", "*", "/", "%", "**", "<<", ">>", "&", "|", "^":
		// Arithmetic gives a number whatever text goes in.
		return &expr{K: eCast, T: "int", X: &expr{K: eBin, S: op, X: a, Y: b, Line: a.Line}, Line: a.Line}
	}
	if op == "==" || op == "!=" {
		// strpos($path, $base) === 0 is a prefix check.
		for _, p := range [][2]*expr{{a, b}, {b, a}} {
			if c := p[0]; c.K == eCall && c.X == nil && strings.EqualFold(c.S, "strpos") && len(c.L) == 2 && p[1].K == eNum && p[1].S == "" && p[1].I == 0 {
				s := &expr{K: eCall, X: c.L[0], S: "startsWith", L: []*expr{c.L[1]}, Line: c.Line}
				if op == "!=" {
					return &expr{K: eUnary, S: "!", X: s, Line: c.Line}
				}
				return s
			}
		}
	}
	return &expr{K: eBin, S: op, X: a, Y: b, Line: a.Line}
}

var phpCasts = map[string]string{"int": "int", "integer": "int", "bool": "boolean", "boolean": "boolean", "float": "float", "double": "float", "real": "float",
	"string": "String", "binary": "String", "array": "array", "object": "object", "unset": "null"}

var phpAssignOps = map[string]string{"=": "", ".=": ".", "+=": "+", "-=": "-", "*=": "*", "/=": "/", "%=": "%", "**=": "**", "<<=": "<<", ">>=": ">>",
	"&=": "&", "|=": "|", "^=": "^", "??=": "||"}

func (y *phpParser) unary() *expr {
	y.enter()
	defer y.leave()
	c := y.cur()
	line := c.Line
	if c.K == tOp {
		switch c.S {
		case "!":
			y.next()
			return &expr{K: eUnary, S: "!", X: y.unary(), Line: line}
		case "-", "~":
			y.next()
			return &expr{K: eUnary, S: c.S, X: y.unary(), Line: line}
		case "+", "@", "&":
			y.next()
			return y.unary()
		case "++", "--":
			y.next()
			return &expr{K: eUnary, S: c.S, X: y.unary(), Line: line}
		case "(":
			if t, ok := phpCasts[strings.ToLower(y.at(1).S)]; ok && y.at(1).K == tIdent && y.at(2).S == ")" {
				y.next()
				y.next()
				y.next()
				return &expr{K: eCast, T: t, X: y.unary(), Line: line}
			}
		}
	}
	if c.K == tIdent && !isVarTok(c) {
		switch strings.ToLower(c.S) {
		case "new":
			y.next()
			return y.assignTail(y.postfix(y.newExpr(line)))
		case "clone":
			y.next()
			return y.unary()
		case "print":
			y.next()
			return &expr{K: eCall, S: "print", L: []*expr{y.binary(phpTernary)}, Line: line}
		case "yield":
			y.next()
			y.accept("from")
			if y.isAny(";", ")", ",", "]") {
				return &expr{K: eNull, Line: line}
			}
			v := y.binary(phpTernary)
			if y.accept("=>") {
				v = y.binary(phpTernary)
			}
			return v
		case "throw":
			y.next()
			return y.binary(phpTernary)
		case "include", "require", "include_once", "require_once":
			y.next()
			return &expr{K: eCall, S: strings.ToLower(c.S), L: []*expr{y.binary(phpTernary)}, Line: line}
		case "exit", "die":
			y.next()
			call := &expr{K: eCall, S: "exit", Line: line}
			if y.is("(") {
				call.L, _ = y.args()
			}
			return call
		}
	}
	return y.assignTail(y.postfix(y.atom()))
}

// assignTail reads "= value" after a target.
func (y *phpParser) assignTail(x *expr) *expr {
	c := y.cur()
	if c.K != tOp {
		return x
	}
	op, ok := phpAssignOps[c.S]
	if !ok || !phpLvalue(x) {
		return x
	}
	y.next()
	if c.S == "=" {
		y.accept("&")
	}
	v := y.binary(phpTernary)
	switch c.S {
	case "=":
		return &expr{K: eAssign, S: "=", X: phpTarget(x), Y: v, Line: x.Line}
	case ".=":
		return &expr{K: eAssign, S: "+=", X: x, Y: v, Line: x.Line}
	}
	if op == "||" {
		return &expr{K: eAssign, S: "=", X: x, Y: &expr{K: eBin, S: op, X: x, Y: v, Line: x.Line}, Line: x.Line}
	}
	return &expr{K: eAssign, S: "=", X: x, Y: phpBin(op, x, v), Line: x.Line}
}

func phpLvalue(x *expr) bool {
	switch x.K {
	case eName:
		return strings.HasPrefix(x.S, "$") || x.S == "this"
	case eField, eIndex, eList, eDict:
		return true
	}
	return false
}

// phpTarget turns an array literal used as a target into a list of targets.
func phpTarget(x *expr) *expr {
	switch x.K {
	case eDict:
		l := &expr{K: eList, Line: x.Line}
		for i := 1; i < len(x.L); i += 2 {
			l.L = append(l.L, phpTarget(x.L[i]))
		}
		return l
	case eList:
		l := &expr{K: eList, Line: x.Line}
		for _, e := range x.L {
			l.L = append(l.L, phpTarget(e))
		}
		return l
	}
	return x
}

func (y *phpParser) postfix(x *expr) *expr {
	for links := 0; ; links++ {
		if links > maxChain {
			panic(parseFail{})
		}
		c := y.cur()
		if c.K != tOp {
			return x
		}
		switch c.S {
		case "[":
			y.next()
			if y.accept("]") {
				x = &expr{K: eIndex, X: x, Line: c.Line}
				continue
			}
			i := y.expr()
			y.want("]")
			x = &expr{K: eIndex, X: x, Y: i, Line: c.Line}
		case "{":
			if !c.Glued || x.K != eName || !strings.HasPrefix(x.S, "$") {
				return x
			}
			y.next() // an old string offset: $s{0}
			i := y.expr()
			y.want("}")
			x = &expr{K: eIndex, X: x, Y: i, Line: c.Line}
		case "->", "?->":
			y.next()
			n := y.next()
			var name *expr
			switch {
			case n.K == tIdent && !isVarTok(n):
			case isVarTok(n):
				name = phpVar(n.S, n.Line)
			case n.S == "{":
				name = y.expr()
				y.want("}")
			default:
				panic(parseFail{})
			}
			if y.is("(") {
				args, kw := y.args()
				if name == nil {
					x = &expr{K: eCall, X: x, S: n.S, L: args, Kw: kw, Line: n.Line}
				} else {
					x = &expr{K: eCall, S: "\x00dyncall", L: append([]*expr{name, x}, args...), Line: n.Line}
				}
				continue
			}
			if name == nil {
				x = &expr{K: eField, X: x, S: n.S, Line: n.Line}
			} else {
				x = &expr{K: eIndex, X: x, Y: name, Line: n.Line}
			}
		case "::":
			y.next()
			n := y.next()
			switch {
			case n.K == tIdent && strings.EqualFold(n.S, "class") && !y.is("("):
				x = &expr{K: eStr, S: y.className(x), Line: n.Line}
			case isVarTok(n):
				if y.is("(") {
					args, _ := y.args()
					x = &expr{K: eCall, S: "\x00dyncall", L: append([]*expr{phpVar(n.S, n.Line), y.classRef(x)}, args...), Line: n.Line}
				} else {
					x = &expr{K: eField, X: y.classRef(x), S: n.S[1:], Line: n.Line}
				}
			case n.K == tIdent:
				if y.is("(") {
					args, kw := y.args()
					x = &expr{K: eCall, X: y.callRecv(x), S: n.S, L: args, Kw: kw, Line: n.Line}
				} else {
					x = &expr{K: eField, X: y.classRef(x), S: n.S, Line: n.Line}
				}
			case n.S == "{":
				y.expr()
				y.want("}")
				x = &expr{K: eName, S: "$\x00", Line: n.Line}
			default:
				panic(parseFail{})
			}
		case "(":
			args, kw := y.args()
			if x.K == eName && !strings.HasPrefix(x.S, "$") && x.S != "this" {
				x = y.namedCall(x.S, x.Line, args, kw)
			} else {
				x = &expr{K: eCall, X: x, L: args, Kw: kw, Line: x.Line}
			}
		case "++", "--":
			y.next()
			x = &expr{K: eUnary, S: c.S, X: x, Line: c.Line}
		default:
			return x
		}
	}
}

// className is the name "X::class" stands for.
func (y *phpParser) className(x *expr) string {
	if x.K == eName {
		return y.typeOf(x.S)
	}
	return ""
}

// callRecv is the receiver of "X::m()": the object for self, static and
// parent, a variable's value, or the class name.
func (y *phpParser) callRecv(x *expr) *expr {
	if x.K != eName {
		return x
	}
	switch strings.ToLower(x.S) {
	case "self", "static":
		return &expr{K: eName, S: "this", Line: x.Line}
	case "parent":
		if y.cls != nil && y.cls.Super != "" {
			return &expr{K: eCast, T: y.cls.Super, X: &expr{K: eName, S: "this", Line: x.Line}, Line: x.Line}
		}
		return &expr{K: eName, S: "this", Line: x.Line}
	}
	if strings.HasPrefix(x.S, "$") || x.S == "this" {
		return x
	}
	return &expr{K: eName, S: y.typeOf(x.S), Line: x.Line}
}

// classRef is the base of "X::CONST" and "X::$prop": a value whose type is
// the class, so the engine reads the declared field.
func (y *phpParser) classRef(x *expr) *expr {
	r := y.callRecv(x)
	if r.K == eName && r.S != "this" && !strings.HasPrefix(r.S, "$") {
		return &expr{K: eCast, T: r.S, X: &expr{K: eNull, Line: x.Line}, Line: x.Line}
	}
	return r
}

// namedCall writes a call of a named function. A few checks are written as
// the method calls the engine's branch narrowing knows.
func (y *phpParser) namedCall(name string, line int, args []*expr, kw []string) *expr {
	short := phpShort(name)
	ns := &expr{K: eName, S: phpNS, Line: line}
	switch low := strings.ToLower(short); low {
	case "str_starts_with":
		if len(args) == 2 {
			return &expr{K: eCall, X: args[0], S: "startsWith", L: args[1:], Line: line}
		}
	case "in_array":
		if len(args) >= 2 {
			return &expr{K: eCall, X: args[1], S: "contains", L: args[:1], Line: line}
		}
	case "array_key_exists", "key_exists":
		if len(args) == 2 {
			return &expr{K: eCall, X: args[1], S: "containsKey", L: args[:1], Line: line}
		}
	case "is_numeric", "ctype_digit", "is_int", "is_integer", "is_float", "is_long", "ctype_xdigit", "is_bool":
		if len(args) == 1 {
			return &expr{K: eCall, X: ns, S: "isNumeric", L: args, Line: line}
		}
	case "ctype_alnum", "ctype_alpha", "ctype_lower", "ctype_upper":
		if len(args) == 1 {
			return &expr{K: eCall, X: ns, S: "isAlphanumeric", L: args, Line: line}
		}
	case "preg_match":
		if len(args) == 2 {
			p := args[0]
			if p.K == eStr {
				p = &expr{K: eStr, S: phpRegex(p.S), Line: p.Line}
			}
			return &expr{K: eCall, X: args[1], S: "matches", L: []*expr{p}, Line: line}
		}
	}
	return &expr{K: eCall, S: short, L: args, Kw: kw, Line: line}
}

// phpRegex is the pattern of a PCRE literal without its delimiters. With the
// m flag "$" matches at every line end, so the pattern is kept as written
// and the engine does not trust it.
func phpRegex(s string) string {
	s = strings.TrimSpace(s)
	if len(s) < 2 {
		return s
	}
	open := s[0]
	if isDigit(open) || phpNameStart(open) || open == '\\' {
		return s
	}
	shut := open
	switch open {
	case '(':
		shut = ')'
	case '{':
		shut = '}'
	case '[':
		shut = ']'
	case '<':
		shut = '>'
	}
	end := strings.LastIndexByte(s, shut)
	if end <= 0 {
		return s
	}
	if strings.ContainsAny(s[end+1:], "mx") {
		return s
	}
	return s[1:end]
}

// args reads "(a, b, name: c, ...$d)".
func (y *phpParser) args() ([]*expr, []string) {
	y.enter()
	defer y.leave()
	y.want("(")
	var out []*expr
	var kw []string
	named := false
	for !y.is(")") {
		k := ""
		if c := y.cur(); c.K == tIdent && !isVarTok(c) && y.at(1).K == tOp && y.at(1).S == ":" {
			k = "$" + c.S
			named = true
			y.next()
			y.next()
		}
		if y.accept("...") {
			if y.is(")") { // first-class callable syntax: f(...)
				break
			}
		}
		out = append(out, y.expr())
		kw = append(kw, k)
		if !y.accept(",") {
			break
		}
	}
	y.want(")")
	if !named {
		kw = nil
	}
	return out, kw
}

func (y *phpParser) newExpr(line int) *expr {
	if y.is("class") {
		y.next()
		var args []*expr
		var kw []string
		if y.is("(") {
			args, kw = y.args()
		}
		c := &class{Name: "class@anonymous:" + y.f.Path + ":" + strconv.Itoa(line), Fields: map[string]*field{}, File: y.f}
		y.f.Classes = append(y.f.Classes, c)
		y.classRest(c)
		return &expr{K: eNew, T: c.Name, Cls: c, L: args, Kw: kw, Line: line}
	}
	if y.is("#[") {
		y.attributes()
	}
	var recv *expr
	c := y.cur()
	switch {
	case isVarTok(c):
		y.next()
		recv = phpVar(c.S, c.Line)
		for links := 0; links < maxChain; links++ {
			if (y.is("->") || y.is("?->")) && y.at(1).K == tIdent && !isVarTok(y.at(1)) {
				y.next()
				n := y.next()
				recv = &expr{K: eField, X: recv, S: n.S, Line: n.Line}
			} else if y.is("::") && isVarTok(y.at(1)) {
				y.next()
				n := y.next()
				recv = &expr{K: eField, X: y.classRef(recv), S: n.S[1:], Line: n.Line}
			} else if y.is("[") {
				y.next()
				i := y.expr()
				y.want("]")
				recv = &expr{K: eIndex, X: recv, Y: i, Line: c.Line}
			} else {
				break
			}
		}
	case c.K == tIdent:
		y.next()
		recv = &expr{K: eName, S: y.typeOf(c.S), Line: c.Line}
	case c.S == "(":
		recv = y.paren()
	default:
		panic(parseFail{})
	}
	call := &expr{K: eCall, X: recv, S: "\x00new", Line: line}
	if y.is("(") {
		call.L, call.Kw = y.args()
	}
	return call
}

func (y *phpParser) atom() *expr {
	y.enter()
	defer y.leave()
	c := y.next()
	switch c.K {
	case tStr:
		return &expr{K: eStr, S: c.S, Line: c.Line}
	case tFStr:
		f := &expr{K: eFormat, L: c.Parts, Line: c.Line}
		if c.S == phpTick {
			return &expr{K: eCall, S: "shell_exec", L: []*expr{f}, Line: c.Line}
		}
		if len(c.Parts) == 1 && c.Parts[0].K == eStr {
			return c.Parts[0]
		}
		return f
	case tNum:
		return numExpr(strings.ReplaceAll(c.S, "_", ""), c.Line)
	case tIdent:
		if isVarTok(c) {
			return phpVar(c.S, c.Line)
		}
		switch strings.ToLower(c.S) {
		case "true":
			return &expr{K: eBool, I: 1, Line: c.Line}
		case "false":
			return &expr{K: eBool, Line: c.Line}
		case "null":
			return &expr{K: eNull, Line: c.Line}
		case "array":
			if y.is("(") {
				y.next()
				return y.arrayLit(")", c.Line)
			}
		case "list":
			if y.is("(") {
				y.next()
				l := y.arrayLit(")", c.Line)
				return phpTarget(l)
			}
		case "isset", "empty":
			if y.is("(") {
				args, _ := y.args()
				return &expr{K: eCall, S: strings.ToLower(c.S), L: args, Line: c.Line}
			}
		case "function", "fn":
			return y.closure(c)
		case "static":
			if y.is("function") || y.is("fn") {
				return y.closure(y.next())
			}
		case "new":
			return y.newExpr(c.Line)
		case "match":
			if y.is("(") {
				return y.match(c.Line)
			}
		case "__line__":
			return &expr{K: eNum, I: int64(c.Line), Line: c.Line}
		case "if", "else", "elseif", "while", "for", "foreach", "return", "echo", "class", "switch", "case", "default", "try", "catch", "endif", "endforeach", "endwhile", "endfor":
			panic(parseFail{})
		}
		return &expr{K: eName, S: c.S, Line: c.Line}
	case tOp:
		switch c.S {
		case "(":
			x := y.expr()
			y.want(")")
			return x
		case "[":
			return y.arrayLit("]", c.Line)
		case "&":
			return y.unary()
		case "$":
			if y.is("{") {
				y.next()
				y.expr()
				y.want("}")
			} else {
				y.atom()
			}
			return &expr{K: eName, S: "$\x00", Line: c.Line}
		case "#[":
			y.p--
			y.attributes()
			return y.atom()
		}
	}
	panic(parseFail{})
}

// arrayLit reads array items up to close: a list without keys, a map
// otherwise (items without a key get the next number).
func (y *phpParser) arrayLit(close string, line int) *expr {
	var keys, vals []*expr
	keyed := false
	for !y.is(close) {
		if y.is(",") {
			y.next()
			keys, vals = append(keys, nil), append(vals, &expr{K: eNull, Line: line})
			continue
		}
		var k *expr
		if y.accept("...") {
			k = &expr{K: eBad, Line: line}
			keyed = true
		}
		y.accept("&")
		v := y.expr()
		if k == nil && y.accept("=>") {
			k = v
			y.accept("&")
			v = y.expr()
			keyed = true
		}
		keys, vals = append(keys, k), append(vals, v)
		if !y.accept(",") {
			break
		}
	}
	y.want(close)
	if len(vals) == 0 {
		return &expr{K: eDict, Line: line}
	}
	if !keyed {
		return &expr{K: eList, L: vals, Line: line}
	}
	d := &expr{K: eDict, Line: line}
	var n int64
	for i, v := range vals {
		k := keys[i]
		switch {
		case k == nil:
			k = &expr{K: eNum, I: n, Line: v.Line}
			n++
		case k.K == eNum && k.S == "":
			n = k.I + 1
		}
		d.L = append(d.L, k, v)
	}
	return d
}

func (y *phpParser) closure(kw *tok) *expr {
	y.enter()
	defer y.leave()
	f := &fn{Name: "<lambda>", File: y.f, Line: kw.Line, Public: true}
	arrow := strings.EqualFold(kw.S, "fn")
	y.accept("&")
	y.want("(")
	f.Params, _ = y.params()
	y.want(")")
	if !arrow && y.accept("use") {
		y.want("(")
		for !y.is(")") {
			y.accept("&")
			if !isVarTok(y.next()) {
				panic(parseFail{})
			}
			if !y.accept(",") {
				break
			}
		}
		y.want(")")
	}
	if y.accept(":") {
		f.Ret = y.typeName()
	}
	if arrow {
		y.want("=>")
		v := y.binary(phpTernary)
		f.Body = []*stmt{{K: sReturn, E: v, Line: v.Line}}
	} else {
		y.nested++
		f.Body = y.block()
		y.nested--
	}
	f.End = y.t[max(0, y.p-1)].Line
	return &expr{K: eLambda, Fn: f, Line: kw.Line}
}

// match is "match (x) { a, b => v, default => w }": a switch whose arms
// give its value.
func (y *phpParser) match(line int) *expr {
	s := &stmt{K: sSwitch, Line: line, E: y.paren()}
	y.want("{")
	for !y.is("}") {
		a := &arm{}
		if !y.accept("default") {
			for {
				a.Match = append(a.Match, y.expr())
				if !y.accept(",") || y.is("=>") {
					break
				}
			}
		}
		y.want("=>")
		v := y.expr()
		a.Body = []*stmt{{K: sYield, E: v, Line: v.Line}}
		s.Cases = append(s.Cases, a)
		if !y.accept(",") {
			break
		}
	}
	y.want("}")
	return &expr{K: eSwitch, St: s, Line: line}
}
