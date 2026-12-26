// Copyright 2026 Codefreex. Licensed under the Apache License, Version 2.0.

package flow

import (
	"path"
	"strconv"
	"strings"
)

// jsParser reads JavaScript and TypeScript, JSX included, into the shared
// tree. Type annotations are read and dropped except for the class names a
// call can be resolved through; decorators are kept.
type jsParser struct {
	sh      *jsShared
	lx      *jsLex
	t       []jtok
	p       int
	depth   int
	nest    int // parsers inside template holes and JSX
	fnDepth int
	fwd     []jsFwd
	newExp  []jsFwd
	props   []param // parameter properties of the last parameter list
}

// jsFwd is an exported name that stands for another function.
type jsFwd struct {
	name string
	x    *expr
	line int
}

func newJSParser(sh *jsShared, from, to, depth int) *jsParser {
	return &jsParser{sh: sh, lx: &jsLex{sh: sh, i: from, end: to, depth: depth}, nest: depth}
}

func (y *jsParser) fill(k int) {
	for len(y.t) <= k {
		n := len(y.t)
		var prev *jtok
		if n > 0 {
			if y.t[n-1].K == tEOF {
				return
			}
			prev = &y.t[n-1]
		}
		y.t = append(y.t, y.lx.next(prev))
	}
}

func (y *jsParser) at(k int) *jtok {
	i := y.p + k
	y.fill(i)
	if i >= len(y.t) {
		i = len(y.t) - 1
	}
	return &y.t[i]
}

func (y *jsParser) cur() *jtok { return y.at(0) }

func (y *jsParser) next() *jtok {
	t := y.cur()
	if t.K != tEOF {
		y.p++
	}
	return t
}

func (y *jsParser) enter() {
	y.depth++
	y.sh.work++
	if y.depth > maxParseDepth || y.sh.work > jsMaxWork {
		panic(parseFail{})
	}
}

func (y *jsParser) leave() { y.depth-- }

func (y *jsParser) is(s string) bool {
	c := y.cur()
	return (c.K == tOp || c.K == tIdent) && c.S == s
}

func (y *jsParser) isAt(k int, s string) bool {
	c := y.at(k)
	return (c.K == tOp || c.K == tIdent) && c.S == s
}

func (y *jsParser) accept(s string) bool {
	if y.is(s) {
		y.next()
		return true
	}
	return false
}

func (y *jsParser) want(s string) {
	if !y.accept(s) {
		panic(parseFail{})
	}
}

func (y *jsParser) try(f func()) bool {
	p, d := y.p, y.depth
	if guard(f) {
		return true
	}
	y.p, y.depth = p, d
	return false
}

// semi ends a statement: a semicolon, or a place where one is inserted.
func (y *jsParser) semi() {
	if y.accept(";") {
		return
	}
	c := y.cur()
	if c.K == tEOF || c.NL || c.K == tOp && c.S == "}" {
		return
	}
	panic(parseFail{})
}

func (y *jsParser) tmp() string {
	y.sh.tmp++
	return "\x00t" + strconv.Itoa(y.sh.tmp)
}

// ------------------------------------------------------------------- file

func parseJS(p, src string) *file {
	low := strings.ToLower(p)
	for _, x := range []string{".d.ts", ".d.mts", ".d.cts"} {
		if strings.HasSuffix(low, x) {
			return nil // declarations only: no code runs
		}
	}
	ext := path.Ext(low)
	f := &file{Path: p, Lang: "javascript", Imports: map[string]string{}}
	sh := &jsShared{src: src, f: f, noArrow: map[int]bool{}}
	sh.ts = ext == ".ts" || ext == ".tsx" || ext == ".mts" || ext == ".cts"
	sh.jsx = ext != ".ts" && ext != ".mts" && ext != ".cts"
	for i := 0; i < len(src); i++ {
		if src[i] == '\n' {
			sh.nl = append(sh.nl, i)
		}
	}
	y := newJSParser(sh, 0, len(src), 0)
	guard(func() { f.Top = y.stmts("") })
	y.finish(f)
	return f
}

// finish turns module-level function values and exports into functions
// other files can call by name.
func (y *jsParser) finish(f *file) {
	top := map[string]*fn{}
	server := false
	for i, s := range f.Top {
		if i < 3 && s.K == sExpr && s.E != nil && s.E.K == eStr && s.E.S == "use server" {
			server = true
		}
		if s.K == sVar && s.E != nil && s.E.K == eLambda && !strings.HasPrefix(s.Name, "\x00") {
			s.K, s.Fn, s.E = sDef, s.E.Fn, nil
			s.Fn.Name = s.Name
		}
		if s.K == sDef {
			top[s.Fn.Name] = s.Fn
		}
	}
	for _, w := range y.fwd {
		var target *fn
		if w.x.K == eName {
			target = top[w.x.S]
			if target == nil && f.Imports[w.x.S] == "" {
				continue
			}
		}
		if w.name == "default" && target != nil {
			target.Ann = append(target.Ann, annotation{Name: "\x00default"})
		}
		if top[w.name] != nil {
			continue
		}
		g := jsForwarder(f, w.name, w.x, target, w.line)
		f.Top = append(f.Top, &stmt{K: sDef, Fn: g, Line: w.line})
		top[w.name] = g
	}
	for _, w := range y.newExp {
		for _, c := range f.Classes {
			if c.Name != w.x.S {
				continue
			}
			for _, m := range c.Fns {
				if m.Ctor || m.Static || len(m.Body) == 0 || top[m.Name] != nil {
					continue
				}
				x := &expr{K: eField, X: &expr{K: eCall, S: c.Name, T: "new", Line: w.line}, S: m.Name, Line: w.line}
				g := jsForwarder(f, m.Name, x, m, w.line)
				f.Top = append(f.Top, &stmt{K: sDef, Fn: g, Line: w.line})
				top[m.Name] = g
			}
		}
	}
	if server {
		for _, s := range f.Top {
			if s.K == sDef && !hasAnn(s.Fn.Ann, "\x00alias") {
				s.Fn.Ann = append(s.Fn.Ann, annotation{Name: "\x00action"})
			}
		}
	}
}

// jsForwarder makes a function that passes its arguments on to x.
func jsForwarder(f *file, name string, x *expr, target *fn, line int) *fn {
	g := &fn{Name: name, File: f, Line: line, End: line - 1, Public: true, Ann: []annotation{{Name: "\x00alias"}}}
	if target != nil {
		for _, p := range target.Params {
			g.Params = append(g.Params, param{Name: p.Name, T: p.T, Rest: p.Rest})
		}
	} else {
		for i := 0; i < 4; i++ {
			g.Params = append(g.Params, param{Name: "\x00a" + strconv.Itoa(i)})
		}
	}
	var args []*expr
	for _, p := range g.Params {
		args = append(args, &expr{K: eName, S: p.Name, Line: line})
	}
	g.Body = []*stmt{{K: sReturn, E: jsCallOf(x, args, line), Line: line}}
	return g
}

// jsCallOf builds the call x(args) in the tree's call shapes.
func jsCallOf(x *expr, args []*expr, line int) *expr {
	c := &expr{K: eCall, L: args, Line: line}
	switch x.K {
	case eField:
		c.X, c.S = x.X, x.S
	case eName:
		c.S = x.S
	default:
		c.X = x
	}
	return c
}

// ------------------------------------------------------------- statements

func (y *jsParser) stmts(end string) []*stmt {
	var out []*stmt
	for {
		c := y.cur()
		if c.K == tEOF || end != "" && c.K == tOp && c.S == end {
			break
		}
		start := y.p
		if !y.try(func() { out = append(out, y.stmt()...) }) {
			y.skipStmt()
		}
		if y.p == start {
			y.next()
		}
	}
	return jsHoist(out)
}

// jsHoist puts function declarations first: they can be called before the
// line that declares them.
func jsHoist(ss []*stmt) []*stmt {
	n := 0
	for _, s := range ss {
		if s.K == sDef {
			n++
		}
	}
	if n == 0 || n == len(ss) {
		return ss
	}
	out := make([]*stmt, 0, len(ss))
	for _, s := range ss {
		if s.K == sDef {
			out = append(out, s)
		}
	}
	for _, s := range ss {
		if s.K != sDef {
			out = append(out, s)
		}
	}
	return out
}

// skipStmt moves past a statement that could not be read.
func (y *jsParser) skipStmt() {
	d := 0
	for first := true; ; first = false {
		c := y.cur()
		if c.K == tEOF {
			return
		}
		if d == 0 && !first && (c.NL || c.K == tOp && c.S == "}") {
			return
		}
		// Brackets that never close must not swallow the rest of the file: a
		// declaration at the start of a line starts over.
		if !first && c.NL && c.K == tIdent && jsDeclStart[c.S] {
			return
		}
		y.next()
		if c.K != tOp {
			continue
		}
		switch c.S {
		case "(", "[", "{":
			d++
		case ")", "]", "}":
			if d > 0 {
				d--
			}
		case ";":
			if d == 0 {
				return
			}
		}
	}
}

var jsDeclStart = map[string]bool{"const": true, "let": true, "var": true, "function": true, "class": true, "import": true, "export": true}

// block reads a statement used as a body and returns its statements.
func (y *jsParser) body1() []*stmt {
	ss := y.stmt()
	if len(ss) == 1 && ss[0].K == sBlock {
		return ss[0].Body
	}
	return ss
}

func (y *jsParser) braceBlock() []*stmt {
	y.want("{")
	b := y.stmts("}")
	y.want("}")
	return b
}

var jsReserved = map[string]bool{"if": true, "else": true, "for": true, "while": true, "do": true, "return": true, "var": true, "const": true, "function": true,
	"class": true, "switch": true, "case": true, "default": true, "break": true, "continue": true, "try": true, "catch": true, "finally": true, "throw": true,
	"new": true, "delete": true, "typeof": true, "instanceof": true, "in": true, "void": true, "with": true, "export": true, "import": true, "extends": true,
	"debugger": true, "enum": true}

func (y *jsParser) stmt() []*stmt {
	y.enter()
	defer y.leave()
	c := y.cur()
	line := c.Line
	one := func(s *stmt) []*stmt { s.Line = line; return []*stmt{s} }
	if c.K == tOp {
		switch c.S {
		case ";":
			y.next()
			return nil
		case "{":
			return one(&stmt{K: sBlock, Body: y.braceBlock()})
		case "@":
			anns := y.decorators()
			return y.declAfterDecorators(anns, line)
		}
	}
	if c.K == tIdent {
		n := y.at(1)
		switch c.S {
		case "var", "const", "let":
			if c.S == "const" && n.K == tIdent && n.S == "enum" {
				y.next()
				y.skipEnum()
				return nil
			}
			if c.S == "let" && !(n.K == tIdent || n.S == "[" || n.S == "{") {
				break
			}
			y.next()
			ss := y.varDecl()
			y.semi()
			return ss
		case "function":
			return y.funcDecl(nil)
		case "async":
			if n.K == tIdent && n.S == "function" && !n.NL {
				y.next()
				return y.funcDecl(nil)
			}
		case "class":
			y.classDecl(nil)
			return nil
		case "abstract":
			if n.K == tIdent && n.S == "class" {
				y.next()
				y.classDecl(nil)
				return nil
			}
		case "if":
			y.next()
			s := &stmt{K: sIf, E: y.paren()}
			s.Body = y.body1()
			if y.accept("else") {
				s.Else = y.body1()
			}
			return one(s)
		case "while":
			y.next()
			s := &stmt{K: sLoop, E: y.paren()}
			s.Body = y.body1()
			return one(s)
		case "do":
			y.next()
			s := &stmt{K: sLoop, DoWhile: true}
			s.Body = y.body1()
			y.want("while")
			s.E = y.paren()
			y.accept(";")
			return one(s)
		case "for":
			return one(y.forStmt())
		case "return", "throw":
			y.next()
			s := &stmt{K: sReturn}
			if c.S == "throw" {
				s.K = sThrow
			}
			if t := y.cur(); !(t.K == tEOF || t.NL || t.K == tOp && (t.S == ";" || t.S == "}")) {
				s.E = y.expr()
			}
			y.semi()
			return one(s)
		case "break", "continue":
			y.next()
			if t := y.cur(); t.K == tIdent && !t.NL {
				y.next()
			}
			y.semi()
			if c.S == "break" {
				return one(&stmt{K: sBreak})
			}
			return one(&stmt{K: sContinue})
		case "try":
			return one(y.tryStmt())
		case "switch":
			return one(y.switchStmt())
		case "debugger":
			y.next()
			y.semi()
			return nil
		case "with":
			y.next()
			y.paren()
			return y.body1()
		case "import":
			if n.S != "(" && n.S != "." {
				return y.importDecl()
			}
		case "export":
			return y.exportDecl()
		case "interface":
			if n.K == tIdent && !n.NL {
				y.next()
				y.skipInterface()
				return nil
			}
		case "type":
			if n.K == tIdent && !n.NL && (y.isAt(2, "=") || y.isAt(2, "<")) {
				y.next()
				y.next()
				y.typeParams()
				y.want("=")
				y.typ()
				y.semi()
				return nil
			}
		case "enum":
			if n.K == tIdent {
				y.skipEnum()
				return nil
			}
		case "namespace", "module":
			if n.K == tIdent && !n.NL {
				y.next()
				for y.cur().K == tIdent {
					y.next()
					if !y.accept(".") {
						break
					}
				}
				return y.braceBlock()
			}
			if c.S == "module" && n.K == tStr {
				y.next()
				y.next()
				y.skipBraces()
				return nil
			}
		case "declare":
			if n.K == tIdent && !n.NL {
				y.next()
				y.skipDeclare()
				return nil
			}
		}
		if n.K == tOp && n.S == ":" && !jsReserved[c.S] && c.S != "yield" && c.S != "await" {
			y.next()
			y.next()
			return y.stmt() // a label
		}
	}
	x := y.expr()
	y.semi()
	return y.exprStmt(x, line)
}

func (y *jsParser) paren() *expr {
	y.want("(")
	x := y.expr()
	y.want(")")
	return x
}

func (y *jsParser) exprStmt(x *expr, line int) []*stmt {
	if x.K == eAssign && x.S == "=" && y.fnDepth == 0 && y.nest == 0 {
		if n := dotted(x.X); n == "module.exports" || n == "exports" {
			return y.exportValue("default", x.Y, line, true)
		}
		if x.X.K == eField {
			if n := dotted(x.X.X); n == "module.exports" || n == "exports" {
				return y.exportValue(x.X.S, x.Y, line, false)
			}
		}
	}
	return []*stmt{{K: sExpr, E: x, Line: line}}
}

// exportValue records what an exported name stands for.
func (y *jsParser) exportValue(name string, x *expr, line int, whole bool) []*stmt {
	for x.K == eAssign && x.S == "=" { // module.exports = exports = ...
		x = x.Y
	}
	keep := []*stmt{{K: sVar, Name: name, E: x, Line: line}}
	switch {
	case x.K == eLambda:
		x.Fn.Name = name
		if name == "default" {
			x.Fn.Ann = append(x.Fn.Ann, annotation{Name: "\x00default"})
		}
		return []*stmt{{K: sDef, Fn: x.Fn, Line: line}}
	case x.K == eDict && whole:
		var out []*stmt
		for i := 0; i+1 < len(x.L); i += 2 {
			if k := x.L[i]; k.K == eStr && k.S != "" {
				out = append(out, y.exportValue(k.S, x.L[i+1], line, false)...)
			}
		}
		return append(out, keep...)
	case x.K == eName:
		if x.S == name {
			return nil
		}
		y.fwd = append(y.fwd, jsFwd{name, x, line})
	case x.K == eField:
		y.fwd = append(y.fwd, jsFwd{name, x, line})
	case x.K == eCall && x.T == "new" && x.X == nil:
		y.newExp = append(y.newExp, jsFwd{name, x, line})
	case x.K == eCall && x.S != "require":
		// A wrapped handler: asyncHandler(async (req, res) => ...).
		for _, a := range x.L {
			if a.K == eLambda {
				return y.exportValue(name, a, line, false)
			}
		}
		for _, a := range x.L {
			if a.K == eName {
				y.fwd = append(y.fwd, jsFwd{name, a, line})
				break
			}
		}
	}
	return keep
}

// decorators reads "@a.b(args)" lines.
func (y *jsParser) decorators() []annotation {
	var out []annotation
	for y.accept("@") {
		n := y.next()
		if n.K != tIdent {
			panic(parseFail{})
		}
		name := n.S
		for y.accept(".") {
			name = y.next().S
		}
		a := annotation{Name: name}
		if y.is("(") {
			a.Args = y.args()
		}
		out = append(out, a)
	}
	return out
}

func (y *jsParser) declAfterDecorators(anns []annotation, line int) []*stmt {
	y.accept("export")
	y.accept("default")
	y.accept("abstract")
	if !y.is("class") {
		panic(parseFail{})
	}
	y.classDecl(anns)
	return nil
}

func (y *jsParser) funcDecl(anns []annotation) []*stmt {
	f := y.function()
	if f == nil || f.Name == "" {
		return nil
	}
	f.Ann = append(f.Ann, anns...)
	return []*stmt{{K: sDef, Fn: f, Line: f.Line}}
}

// function reads "function [*] [name] (params) [: type] { body }"; nil for
// an overload signature without a body.
func (y *jsParser) function() *fn {
	line := y.next().Line
	y.accept("*")
	f := &fn{File: y.sh.f, Line: line, Public: true, Name: "<lambda>"}
	if c := y.cur(); c.K == tIdent && !y.is("(") {
		f.Name = y.next().S
	}
	y.typeParams()
	y.params(f)
	if y.accept(":") {
		f.Ret = jsKeepType(y.typ())
	}
	if !y.is("{") {
		y.semi()
		return nil
	}
	y.fnBody(f)
	return f
}

// fnBody reads a braced function body, with the statements that unpack
// destructured parameters first.
func (y *jsParser) fnBody(f *fn) {
	y.fnDepth++
	defer func() { y.fnDepth-- }()
	y.want("{")
	b := y.stmts("}")
	f.End = y.cur().Line
	y.want("}")
	if len(b) > 0 && b[0].K == sExpr && b[0].E != nil && b[0].E.K == eStr && b[0].E.S == "use server" {
		f.Ann = append(f.Ann, annotation{Name: "\x00action"})
	}
	f.Body = append(f.Body, b...)
}

// jsPat is a binding pattern: a name, or an object or array of patterns.
type jsPat struct {
	name  string
	props []jsProp
	elems []*jsPat // nil element: a hole
	arr   bool
	def   *expr
	line  int
}

type jsProp struct {
	key  string
	comp *expr
	val  *jsPat
	rest bool
}

func (y *jsParser) pattern() *jsPat {
	y.enter()
	defer y.leave()
	c := y.next()
	p := &jsPat{line: c.Line}
	switch {
	case c.K == tIdent:
		p.name = c.S
	case c.K == tOp && c.S == "{":
		for !y.is("}") {
			if y.accept("...") {
				p.props = append(p.props, jsProp{val: y.pattern(), rest: true})
			} else {
				k := y.next()
				pr := jsProp{key: k.S}
				switch {
				case k.K == tOp && k.S == "[":
					pr.comp = y.assign()
					y.want("]")
				case k.K != tIdent && k.K != tStr && k.K != tNum:
					panic(parseFail{})
				}
				if y.accept(":") {
					pr.val = y.pattern()
				} else {
					pr.val = &jsPat{name: k.S, line: k.Line}
				}
				if y.accept("=") {
					pr.val.def = y.assign()
				}
				p.props = append(p.props, pr)
			}
			if !y.accept(",") {
				break
			}
		}
		y.want("}")
	case c.K == tOp && c.S == "[":
		p.arr = true
		for !y.is("]") {
			if y.is(",") {
				y.next()
				p.elems = append(p.elems, nil)
				continue
			}
			y.accept("...")
			e := y.pattern()
			if y.accept("=") {
				e.def = y.assign()
			}
			p.elems = append(p.elems, e)
			if !y.accept(",") {
				break
			}
		}
		y.want("]")
	default:
		panic(parseFail{})
	}
	return p
}

// unpack writes one declaration per name of a pattern, reading from src.
func (y *jsParser) unpack(p *jsPat, src *expr, t string) []*stmt {
	if p == nil {
		return nil
	}
	if p.def != nil {
		src = &expr{K: eBin, S: "||", X: src, Y: p.def, Line: p.line}
	}
	if p.name != "" {
		return []*stmt{{K: sVar, Name: p.name, T: t, E: src, Line: p.line}}
	}
	var out []*stmt
	if src.K != eName {
		n := y.tmp()
		out = append(out, &stmt{K: sVar, Name: n, E: src, Line: p.line})
		src = &expr{K: eName, S: n, Line: p.line}
	}
	for _, pr := range p.props {
		var part *expr
		switch {
		case pr.rest:
			part = src
		case pr.comp != nil:
			part = &expr{K: eIndex, X: src, Y: pr.comp, Line: p.line}
		default:
			part = &expr{K: eField, X: src, S: pr.key, Line: p.line}
		}
		out = append(out, y.unpack(pr.val, part, "")...)
	}
	for i, e := range p.elems {
		out = append(out, y.unpack(e, &expr{K: eIndex, X: src, Y: &expr{K: eNum, I: int64(i), Line: p.line}, Line: p.line}, "")...)
	}
	return out
}

// varDecl reads the declarations after var, let or const.
func (y *jsParser) varDecl() []*stmt {
	var out []*stmt
	for {
		line := y.cur().Line
		p := y.pattern()
		y.accept("!")
		t := ""
		if y.accept(":") {
			t = jsKeepType(y.typ())
		}
		var init *expr
		if y.accept("=") {
			init = y.assign()
		}
		if p.name != "" {
			out = append(out, &stmt{K: sVar, Name: p.name, T: t, E: init, Line: line})
			if init != nil && init.K == eCall && init.S == "require" && init.X == nil && y.fnDepth == 0 && len(init.L) == 1 && init.L[0].K == eStr {
				y.sh.f.Imports[p.name] = y.modName(init.L[0].S)
			}
		} else if init != nil {
			if init.K == eCall && init.S == "require" && init.X == nil && y.fnDepth == 0 && len(init.L) == 1 && init.L[0].K == eStr {
				m := y.modName(init.L[0].S)
				for _, pr := range p.props {
					if !pr.rest && pr.comp == nil && pr.val != nil && pr.val.name != "" {
						y.sh.f.Imports[pr.val.name] = m + "." + pr.key
					}
				}
			}
			out = append(out, y.unpack(p, init, "")...)
		}
		if !y.accept(",") {
			return out
		}
	}
}

func (y *jsParser) forStmt() *stmt {
	y.next()
	y.accept("await")
	y.want("(")
	s := &stmt{K: sLoop}
	var target *jsPat
	var lhs *expr
	decl := false
	if c := y.cur(); c.K == tIdent && (c.S == "var" || c.S == "const" || c.S == "let" && (y.at(1).K == tIdent || y.isAt(1, "[") || y.isAt(1, "{"))) {
		decl = true
		y.next()
		st := y.p
		if !y.try(func() {
			target = y.pattern()
			if y.accept(":") {
				y.typ()
			}
			if !y.is("of") && !y.is("in") {
				panic(parseFail{})
			}
		}) {
			y.p = st
			target = nil
			s.Init = y.varDecl()
		}
	} else if !y.is(";") {
		st := y.p
		if !y.try(func() {
			lhs = y.postfix(y.primary())
			if !y.is("of") && !y.is("in") {
				panic(parseFail{})
			}
		}) {
			y.p = st
			lhs = nil
			s.Init = []*stmt{{K: sExpr, E: y.expr(), Line: s.Line}}
		}
	}
	if target != nil || lhs != nil {
		y.next() // of / in
		s.K, s.E = sEach, y.assign()
		y.want(")")
		body := y.body1()
		switch {
		case target != nil && target.name != "":
			s.Name = target.name
		case target != nil:
			n := y.tmp()
			s.Name = n
			body = append(y.unpack(target, &expr{K: eName, S: n}, ""), body...)
		case lhs.K == eName:
			s.Name = lhs.S
		default:
			s.X = lhs
		}
		s.Body = body
		_ = decl
		return s
	}
	y.want(";")
	if !y.is(";") {
		s.E = y.expr()
	}
	y.want(";")
	if !y.is(")") {
		s.Post = []*stmt{{K: sExpr, E: y.expr()}}
	}
	y.want(")")
	s.Body = y.body1()
	return s
}

func (y *jsParser) tryStmt() *stmt {
	y.next()
	s := &stmt{K: sTry, Body: y.braceBlock()}
	if y.accept("catch") {
		a := &arm{}
		if y.accept("(") {
			if c := y.cur(); c.K == tIdent {
				a.Capture = c.S
			}
			y.pattern()
			if y.accept(":") {
				y.typ()
			}
			y.want(")")
		}
		a.Body = y.braceBlock()
		s.Cases = append(s.Cases, a)
	}
	if y.accept("finally") {
		s.Else = y.braceBlock()
	}
	return s
}

// switchStmt reads a switch. An arm that does not end in break, return or
// throw runs on into the next one; a closing break is dropped, since the
// evaluator gives no break target to a switch of a dynamic language.
func (y *jsParser) switchStmt() *stmt {
	y.next()
	s := &stmt{K: sSwitch, E: y.paren()}
	y.want("{")
	for !y.is("}") && y.cur().K != tEOF {
		a := &arm{}
		if y.accept("default") {
			y.want(":")
		} else {
			y.want("case")
			a.Match = append(a.Match, y.expr())
			y.want(":")
		}
		for !y.is("case") && !y.is("default") && !y.is("}") && y.cur().K != tEOF {
			start := y.p
			if !y.try(func() { a.Body = append(a.Body, y.stmt()...) }) {
				y.skipStmt()
			}
			if y.p == start {
				y.next()
			}
		}
		a.Falls = true
		if n := len(a.Body); n > 0 {
			switch a.Body[n-1].K {
			case sBreak:
				a.Body = a.Body[:n-1]
				a.Falls = false
			case sReturn, sThrow, sContinue:
				a.Falls = false
			}
		}
		s.Cases = append(s.Cases, a)
	}
	y.want("}")
	return s
}

// ------------------------------------------------------------------ modules

// modName is the module name an import names: a project path for relative
// imports, the package name otherwise.
func (y *jsParser) modName(spec string) string { return jsModName(y.sh.f.Path, spec) }

func jsModName(from, spec string) string {
	spec = strings.TrimPrefix(spec, "node:")
	for _, a := range []string{"@/", "~/", "#/"} {
		if strings.HasPrefix(spec, a) {
			return jsTrimExt(spec[len(a):])
		}
	}
	if spec == "." || spec == ".." {
		spec += "/index"
	}
	if strings.HasPrefix(spec, "./") || strings.HasPrefix(spec, "../") {
		return jsTrimExt(path.Join(path.Dir(from), spec))
	}
	return spec
}

func jsRelative(spec string) bool {
	return strings.HasPrefix(spec, ".") || strings.HasPrefix(spec, "@/") || strings.HasPrefix(spec, "~/") || strings.HasPrefix(spec, "#/")
}

// jsTrimExt drops a JavaScript file extension, and only that: the module
// "./users.service" keeps its ".service".
func jsTrimExt(p string) string {
	switch path.Ext(p) {
	case ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts":
		return strings.TrimSuffix(p, path.Ext(p))
	}
	return p
}

func (y *jsParser) loadStmt(m string, line int) *stmt {
	return &stmt{K: sExpr, E: &expr{K: eCall, S: "\x00import", L: []*expr{{K: eStr, S: m, Line: line}}, Line: line}, Line: line}
}

func (y *jsParser) importDecl() []*stmt {
	line := y.next().Line
	imp := y.sh.f.Imports
	if c := y.cur(); c.K == tStr {
		y.next()
		y.semi()
		return nil
	}
	if y.is("type") && (y.at(1).K == tIdent && y.at(1).S != "from" || y.isAt(1, "{") || y.isAt(1, "*")) {
		for !y.is(";") && y.cur().K != tEOF && !(y.cur().NL && y.p > 0 && y.t[y.p-1].K == tStr) {
			y.next()
		}
		y.accept(";")
		return nil
	}
	var def, ns string
	var named [][2]string
	if c := y.cur(); c.K == tIdent && c.S != "from" || c.K == tIdent && y.isAt(1, "from") && y.at(2).K == tStr {
		def = y.next().S
		if y.accept("=") { // import x = require('m')
			x := y.assign()
			y.semi()
			if x.K == eCall && x.S == "require" && len(x.L) == 1 && x.L[0].K == eStr {
				imp[def] = y.modName(x.L[0].S)
				return []*stmt{y.loadStmt(imp[def], line)}
			}
			return nil
		}
		y.accept(",")
	}
	if y.accept("*") {
		y.want("as")
		ns = y.next().S
	} else if y.accept("{") {
		for !y.is("}") {
			y.accept("type")
			n := y.next().S
			local := n
			if y.accept("as") {
				local = y.next().S
			}
			named = append(named, [2]string{n, local})
			if !y.accept(",") {
				break
			}
		}
		y.want("}")
	}
	y.want("from")
	spec := y.next()
	if spec.K != tStr {
		panic(parseFail{})
	}
	if y.is("with") || y.is("assert") {
		y.next()
		y.skipBraces()
	}
	y.semi()
	m := y.modName(spec.S)
	rel := jsRelative(spec.S)
	if def != "" {
		if rel {
			imp[def] = m + ".default"
		} else {
			imp[def] = m
		}
	}
	if ns != "" {
		imp[ns] = m
	}
	for _, n := range named {
		if n[0] == "default" && rel {
			imp[n[1]] = m + ".default"
		} else if n[0] == "default" {
			imp[n[1]] = m
		} else {
			imp[n[1]] = m + "." + n[0]
		}
	}
	if rel {
		return []*stmt{y.loadStmt(m, line)}
	}
	return nil
}

func (y *jsParser) exportDecl() []*stmt {
	line := y.next().Line
	c := y.cur()
	switch {
	case c.K == tIdent && c.S == "default":
		y.next()
		n := y.cur()
		switch {
		case n.K == tIdent && (n.S == "function" || n.S == "async" && y.isAt(1, "function")):
			y.accept("async")
			f := y.function()
			if f == nil {
				return nil
			}
			f.Ann = append(f.Ann, annotation{Name: "\x00default"})
			if f.Name == "<lambda>" {
				f.Name = "default"
				return []*stmt{{K: sDef, Fn: f, Line: line}}
			}
			y.fwd = append(y.fwd, jsFwd{"default", &expr{K: eName, S: f.Name, Line: line}, line})
			return []*stmt{{K: sDef, Fn: f, Line: line}}
		case n.K == tIdent && (n.S == "class" || n.S == "abstract"):
			y.accept("abstract")
			y.classDecl(nil)
			return nil
		case n.K == tOp && n.S == "@":
			anns := y.decorators()
			return y.declAfterDecorators(anns, line)
		case n.K == tIdent && n.S == "interface":
			y.next()
			y.skipInterface()
			return nil
		}
		x := y.assign()
		y.semi()
		return y.exportValue("default", x, line, true)
	case c.K == tOp && c.S == "=": // export = x
		y.next()
		x := y.assign()
		y.semi()
		return y.exportValue("default", x, line, true)
	case c.K == tOp && c.S == "*":
		y.next()
		if y.accept("as") {
			y.next()
		}
		y.want("from")
		spec := y.next()
		y.semi()
		if spec.K == tStr && jsRelative(spec.S) {
			return []*stmt{y.loadStmt(y.modName(spec.S), line)}
		}
		return nil
	case c.K == tOp && c.S == "{" || c.K == tIdent && c.S == "type" && y.isAt(1, "{"):
		y.accept("type")
		y.next()
		var names [][2]string
		for !y.is("}") {
			y.accept("type")
			n := y.next().S
			out := n
			if y.accept("as") {
				out = y.next().S
			}
			names = append(names, [2]string{n, out})
			if !y.accept(",") {
				break
			}
		}
		y.want("}")
		var out []*stmt
		if y.accept("from") {
			spec := y.next()
			y.semi()
			if spec.K != tStr {
				return nil
			}
			m := y.modName(spec.S)
			for _, n := range names {
				full := m + "." + n[0]
				if n[0] == "default" && jsRelative(spec.S) {
					full = m + ".default"
				}
				local := "\x00re" + n[1]
				y.sh.f.Imports[local] = full
				y.fwd = append(y.fwd, jsFwd{n[1], &expr{K: eName, S: local, Line: line}, line})
			}
			return out
		}
		y.semi()
		for _, n := range names {
			if n[0] != n[1] {
				out = append(out, y.exportValue(n[1], &expr{K: eName, S: n[0], Line: line}, line, false)...)
			}
		}
		return out
	case c.K == tIdent && c.S == "as": // export as namespace X
		y.next()
		y.next()
		y.next()
		y.semi()
		return nil
	case c.K == tIdent && c.S == "import":
		y.next()
		y.next()
		y.want("=")
		y.assign()
		y.semi()
		return nil
	}
	return y.stmt()
}

// --------------------------------------------------------- skipping types

func (y *jsParser) skipBraces() {
	y.want("{")
	d := 1
	for d > 0 {
		c := y.next()
		if c.K == tEOF {
			panic(parseFail{})
		}
		if c.K == tOp {
			switch c.S {
			case "{":
				d++
			case "}":
				d--
			}
		}
	}
}

// skipBalanced moves past one bracketed group starting at the current
// token.
func (y *jsParser) skipBalanced() {
	d := 0
	for {
		c := y.next()
		if c.K == tEOF {
			panic(parseFail{})
		}
		if c.K != tOp {
			continue
		}
		switch c.S {
		case "(", "[", "{":
			d++
		case ")", "]", "}":
			d--
		}
		if d <= 0 {
			return
		}
	}
}

func (y *jsParser) skipEnum() {
	for !y.is("{") {
		if y.next().K == tEOF {
			panic(parseFail{})
		}
	}
	y.skipBraces()
}

func (y *jsParser) skipInterface() {
	y.next() // name
	y.typeParams()
	if y.accept("extends") {
		for {
			y.typ()
			if !y.accept(",") {
				break
			}
		}
	}
	y.skipBraces()
}

// skipDeclare moves past an ambient declaration.
func (y *jsParser) skipDeclare() {
	d := 0
	for first := true; ; first = false {
		c := y.cur()
		if c.K == tEOF {
			return
		}
		if d == 0 && !first && c.NL {
			return
		}
		y.next()
		if c.K != tOp {
			continue
		}
		switch c.S {
		case "(", "[", "{":
			d++
		case ")", "]":
			d--
		case "}":
			d--
			if d == 0 {
				y.accept(";")
				return
			}
		case ";":
			if d == 0 {
				return
			}
		}
	}
}

// typeParams skips "<T extends X = Y, ...>" after a declared name.
func (y *jsParser) typeParams() {
	if !y.is("<") {
		return
	}
	y.next()
	for !y.is(">") {
		y.accept("const")
		y.accept("in")
		y.accept("out")
		if y.next().K != tIdent {
			panic(parseFail{})
		}
		if y.accept("extends") {
			y.typ()
		}
		if y.accept("=") {
			y.typ()
		}
		if !y.accept(",") {
			break
		}
	}
	y.want(">")
}

// typeArgs skips "<A, B>" after a type or call name.
func (y *jsParser) typeArgs() {
	y.want("<")
	for !y.is(">") {
		y.typ()
		if !y.accept(",") {
			break
		}
	}
	y.want(">")
}

// typ reads a type and returns the simple name it is headed by.
func (y *jsParser) typ() string {
	y.enter()
	defer y.leave()
	n := y.typeUnion()
	if y.is("extends") && !y.cur().NL {
		y.next()
		y.typeUnion()
		if y.accept("?") {
			y.typ()
			y.want(":")
			y.typ()
		}
	}
	return n
}

func (y *jsParser) typeUnion() string {
	y.accept("|")
	y.accept("&")
	name := y.typePostfix()
	for y.is("|") || y.is("&") {
		y.next()
		if n := y.typePostfix(); name == "" || name == "null" || name == "undefined" {
			name = n
		}
	}
	return name
}

func (y *jsParser) typePostfix() string {
	name := y.typePrimary()
	for y.is("[") && !y.cur().NL {
		if y.isAt(1, "]") {
			y.next()
			y.next()
			name = "Array"
			continue
		}
		y.skipBalanced()
	}
	return name
}

func (y *jsParser) typePrimary() string {
	y.enter()
	defer y.leave()
	c := y.cur()
	switch c.K {
	case tIdent:
		switch c.S {
		case "keyof", "unique", "readonly", "infer", "asserts":
			y.next()
			if c.S == "asserts" && y.cur().K == tIdent && y.isAt(1, "is") {
				y.next()
				y.next()
			}
			return y.typePrimary()
		case "typeof":
			y.next()
			y.next()
			for y.accept(".") {
				y.next()
			}
			return ""
		case "new", "abstract":
			y.next()
			y.accept("new")
			y.typeParams()
			y.skipBalanced()
			y.want("=>")
			y.typ()
			return ""
		case "import":
			y.next()
			y.skipBalanced()
			name := ""
			for y.accept(".") {
				name = y.next().S
			}
			if y.is("<") {
				y.typeArgs()
			}
			return name
		}
		name := y.next().S
		for y.is(".") {
			y.next()
			name = y.next().S
		}
		if y.is("<") {
			y.typeArgs()
		}
		if y.is("is") && !y.cur().NL {
			y.next()
			y.typ()
			return "boolean"
		}
		return name
	case tStr, tNum, jTemplate:
		y.next()
		return ""
	case tOp:
		switch c.S {
		case "-":
			y.next()
			y.next()
			return ""
		case "{", "[":
			y.skipBalanced()
			return ""
		case "(":
			y.skipBalanced()
			if y.accept("=>") {
				y.typ()
				return "Function"
			}
			return ""
		case "<":
			y.typeParams()
			y.skipBalanced()
			y.want("=>")
			y.typ()
			return "Function"
		}
	}
	panic(parseFail{})
}

// jsKeepType keeps the type names a value can be resolved through: class
// names, not primitives or generic wrappers.
func jsKeepType(n string) string {
	if n == "" || n[0] < 'A' || n[0] > 'Z' {
		return ""
	}
	switch n {
	case "String", "Number", "Boolean", "Object", "Array", "Promise", "Record", "Partial", "Readonly", "Pick", "Omit", "Map", "Set", "Function", "Date", "Required", "Awaited",
		"ReturnType", "Parameters", "NonNullable", "Exclude", "Extract", "Buffer", "Uint8Array", "Error", "RegExp", "Symbol", "BigInt", "Observable":
		return ""
	}
	return n
}

// -------------------------------------------------------- classes, params

var jsParamMods = map[string]bool{"public": true, "private": true, "protected": true, "readonly": true, "override": true}

// params reads a parameter list. Destructured parameters get a hidden name
// and statements that unpack it at the start of the body; parameter
// properties ("constructor(private users: UsersService)") are kept in
// y.props.
func (y *jsParser) params(f *fn) {
	y.want("(")
	var pro []*stmt
	var props []param
	for !y.is(")") {
		var anns []string
		for y.is("@") {
			for _, a := range y.decorators() {
				anns = append(anns, a.Name)
				for _, x := range a.Args {
					if x.K == eName || x.K == eCall && x.T == "new" && x.X == nil {
						anns = append(anns, x.S)
					}
				}
			}
		}
		prop := false
		for c := y.cur(); c.K == tIdent && jsParamMods[c.S] && (y.at(1).K == tIdent || y.isAt(1, "{") || y.isAt(1, "[")); c = y.cur() {
			prop = true
			y.next()
		}
		p := param{Ann: anns}
		p.Rest = y.accept("...")
		line := y.cur().Line
		pat := y.pattern()
		y.accept("?")
		if y.accept(":") {
			p.T = jsKeepType(y.typ())
		}
		if y.accept("=") {
			p.Def = y.assign()
		}
		if pat.name != "" {
			p.Name = pat.name
		} else {
			p.Name = "\x00p" + strconv.Itoa(len(f.Params))
			pro = append(pro, y.unpack(pat, &expr{K: eName, S: p.Name, Line: line}, "")...)
		}
		if p.Name != "this" {
			f.Params = append(f.Params, p)
			if prop {
				props = append(props, p)
			}
		}
		if !y.accept(",") {
			break
		}
	}
	y.want(")")
	y.props = props
	f.Body = append(pro, f.Body...)
}

func (y *jsParser) classDecl(anns []annotation) *class {
	y.next() // class
	c := &class{Name: "<class>", Fields: map[string]*field{}, File: y.sh.f, Public: true, Ann: anns}
	if t := y.cur(); t.K == tIdent && t.S != "extends" && t.S != "implements" {
		c.Name = y.next().S
	}
	y.typeParams()
	if y.accept("extends") {
		x := y.postfix(y.primary())
		if y.is("<") {
			y.typeArgs()
		}
		c.Super = simple(dotted(x))
	}
	if y.accept("implements") {
		for {
			if n := y.typ(); n != "" {
				c.Ifaces = append(c.Ifaces, n)
			}
			if !y.accept(",") {
				break
			}
		}
	}
	y.sh.f.Classes = append(y.sh.f.Classes, c)
	y.want("{")
	for !y.is("}") && y.cur().K != tEOF {
		start := y.p
		if !y.try(func() { y.member(c) }) {
			y.skipStmt()
		}
		if y.p == start {
			y.next()
		}
	}
	y.want("}")
	return c
}

func (y *jsParser) member(c *class) {
	if y.accept(";") {
		return
	}
	anns := y.decorators()
	static, private := false, false
mods:
	for {
		t, n := y.cur(), y.at(1)
		if t.K != tIdent || n.K == tOp && (n.S == "(" || n.S == "=" || n.S == ";" || n.S == ":" || n.S == "?" || n.S == "!" || n.S == "<" || n.S == "}") {
			break
		}
		switch t.S {
		case "static":
			static = true
		case "private", "protected":
			private = true
		case "public", "readonly", "abstract", "override", "declare", "async", "accessor", "get", "set":
		default:
			break mods
		}
		y.next()
	}
	if static && y.is("{") {
		y.fnDepth++
		y.braceBlock()
		y.fnDepth--
		return
	}
	y.accept("*")
	k := y.cur()
	name := k.S
	switch {
	case k.K == tIdent || k.K == tStr || k.K == tNum:
		y.next()
	case k.K == tOp && k.S == "[":
		y.skipBalanced()
		name = ""
	default:
		panic(parseFail{})
	}
	y.accept("?")
	y.accept("!")
	if y.is("(") || y.is("<") {
		f := &fn{Name: name, File: y.sh.f, Line: k.Line, Public: !private && !strings.HasPrefix(name, "#"), Static: static, Cls: c, Ann: anns}
		y.typeParams()
		y.params(f)
		props := y.props
		if y.accept(":") {
			f.Ret = jsKeepType(y.typ())
		}
		if !y.is("{") {
			y.semi() // an overload or abstract method
			return
		}
		y.fnBody(f)
		if name == "constructor" {
			f.Ctor = true
			var set []*stmt
			for _, p := range props {
				c.Fields[p.Name] = &field{Name: p.Name, T: p.T, Line: k.Line}
				set = append(set, &stmt{K: sExpr, Line: k.Line, E: &expr{K: eAssign, S: "=", Line: k.Line,
					X: &expr{K: eField, X: &expr{K: eName, S: "this", Line: k.Line}, S: p.Name, Line: k.Line}, Y: &expr{K: eName, S: p.Name, Line: k.Line}}})
			}
			f.Body = append(set, f.Body...)
		}
		if name != "" {
			c.Fns = append(c.Fns, f)
		}
		return
	}
	fd := &field{Name: name, Static: static, Line: k.Line, Ann: anns}
	if y.accept(":") {
		fd.T = jsKeepType(y.typ())
	}
	if y.accept("=") {
		y.fnDepth++
		fd.Init = y.assign()
		y.fnDepth--
	}
	y.semi()
	if fd.Init != nil && fd.Init.K == eLambda && name != "" { // handler = async (req, res) => {...}
		f := fd.Init.Fn
		f.Name, f.Cls, f.Static, f.Public = name, c, static, !private
		f.Ann = append(f.Ann, anns...)
		c.Fns = append(c.Fns, f)
		return
	}
	if fd.T == "" && fd.Init != nil && fd.Init.K == eCall && fd.Init.T == "new" && fd.Init.X == nil {
		fd.T = jsKeepType(fd.Init.S)
	}
	if name != "" {
		c.Fields[name] = fd
	}
}

// ------------------------------------------------------------ expressions

func (y *jsParser) expr() *expr {
	x := y.assign()
	if !y.is(",") {
		return x
	}
	l := []*expr{x}
	for y.accept(",") {
		l = append(l, y.assign())
	}
	return &expr{K: eCall, S: "\x00seq", L: l, Line: x.Line}
}

var jsAssignOps = map[string]bool{"=": true, "+=": true, "-=": true, "*=": true, "/=": true, "%=": true, "**=": true, "<<=": true, ">>=": true, ">>>=": true,
	"&=": true, "|=": true, "^=": true, "&&=": true, "||=": true, "??=": true}

// peekOp returns the operator at the current token; ">" tokens that touch
// are joined into shifts, since the lexer keeps them apart for generics.
func (y *jsParser) peekOp() (string, int) {
	c := y.cur()
	if c.K == tIdent {
		return c.S, 1
	}
	if c.K != tOp {
		return "", 0
	}
	if c.S == ">" {
		if n1 := y.at(1); n1.K == tOp && n1.Pos == c.End {
			switch n1.S {
			case ">":
				if n2 := y.at(2); n2.K == tOp && n2.Pos == n1.End {
					switch n2.S {
					case ">":
						return ">>>", 3
					case ">=":
						return ">>>=", 3
					}
				}
				return ">>", 2
			case ">=":
				return ">>=", 2
			}
		}
	}
	return c.S, 1
}

func (y *jsParser) assign() *expr {
	y.enter()
	defer y.leave()
	if x := y.arrow(); x != nil {
		return x
	}
	c := y.cur()
	if c.K == tIdent && c.S == "yield" && y.fnDepth > 0 {
		y.next()
		y.accept("*")
		if t := y.cur(); t.NL || t.K == tEOF || t.K == tOp && strings.Contains(")]};,:", t.S) {
			return &expr{K: eNull, Line: c.Line}
		}
		return y.assign()
	}
	x := y.cond()
	op, n := y.peekOp()
	if !jsAssignOps[op] || y.cur().K != tOp {
		return x
	}
	for ; n > 0; n-- {
		y.next()
	}
	r := y.assign()
	switch {
	case x.K == eDict && op == "=": // ({ a, b: c } = obj)
		var to, from []*expr
		for i := 0; i+1 < len(x.L); i += 2 {
			if k := x.L[i]; k.K == eStr {
				to = append(to, x.L[i+1])
				from = append(from, &expr{K: eField, X: r, S: k.S, Line: r.Line})
			}
		}
		return &expr{K: eAssign, S: "=", X: &expr{K: eList, L: to, Line: x.Line}, Y: &expr{K: eList, T: "List", L: from, Line: r.Line}, Line: x.Line}
	case op == "&&=":
		return &expr{K: eAssign, S: "=", X: x, Y: &expr{K: eBin, S: "&&", X: x, Y: r, Line: x.Line}, Line: x.Line}
	case op == "||=" || op == "??=":
		return &expr{K: eAssign, S: "=", X: x, Y: &expr{K: eBin, S: "||", X: x, Y: r, Line: x.Line}, Line: x.Line}
	}
	return &expr{K: eAssign, S: op, X: x, Y: r, Line: x.Line}
}

func (y *jsParser) cond() *expr {
	x := y.binary(0)
	if y.is("?") && y.cur().K == tOp {
		y.next()
		a := y.assign()
		y.want(":")
		b := y.assign()
		return &expr{K: eCond, X: x, Y: a, Z: b, Line: x.Line}
	}
	return x
}

var jsPrec = map[string]int{"??": 1, "||": 2, "&&": 3, "|": 4, "^": 5, "&": 6, "==": 7, "!=": 7, "===": 7, "!==": 7, "<": 8, ">": 8, "<=": 8, ">=": 8,
	"instanceof": 8, "in": 8, "as": 8, "satisfies": 8, "<<": 9, ">>": 9, ">>>": 9, "+": 10, "-": 10, "*": 11, "/": 11, "%": 11, "**": 12}

func (y *jsParser) binary(least int) *expr {
	y.enter()
	defer y.leave()
	x := y.unary()
	for links := 0; ; links++ {
		if links > maxChain {
			panic(parseFail{})
		}
		op, n := y.peekOp()
		c := y.cur()
		if c.K == tIdent && !(op == "instanceof" || op == "in" || (op == "as" || op == "satisfies") && y.sh.ts && !c.NL) {
			return x
		}
		pr, ok := jsPrec[op]
		if !ok || pr < least || n == 0 {
			return x
		}
		for ; n > 0; n-- {
			y.next()
		}
		switch op {
		case "as", "satisfies":
			if !y.accept("const") {
				y.typ()
			}
			continue
		case "instanceof":
			r := y.binary(pr + 1)
			x = &expr{K: eIs, X: x, T: simple(dotted(r)), Line: x.Line}
			continue
		}
		r := pr + 1
		if op == "**" {
			r = pr
		}
		rhs := y.binary(r)
		switch op {
		case "===":
			op = "=="
		case "!==":
			op = "!="
		case "??":
			op = "||"
		}
		x = &expr{K: eBin, S: op, X: x, Y: rhs, Line: x.Line}
	}
}

func (y *jsParser) unary() *expr {
	y.enter()
	defer y.leave()
	c := y.cur()
	switch c.K {
	case tOp:
		switch c.S {
		case "!", "-", "+", "~", "++", "--":
			y.next()
			return &expr{K: eUnary, S: c.S, X: y.unary(), Line: c.Line}
		case "<":
			if y.sh.ts && !y.sh.jsx { // <T>value
				y.typeArgs()
				return y.unary()
			}
		}
	case tIdent:
		switch c.S {
		case "typeof", "void", "delete":
			y.next()
			return &expr{K: eUnary, S: c.S, X: y.unary(), Line: c.Line}
		case "await":
			if n := y.at(1); !(n.K == tOp && strings.Contains(")]};,:=", n.S)) {
				y.next()
				return y.unary()
			}
		}
	}
	x := y.postfix(y.primary())
	if t := y.cur(); t.K == tOp && (t.S == "++" || t.S == "--") && !t.NL {
		y.next()
		x = &expr{K: eUnary, S: t.S, X: x, Line: x.Line}
	}
	return x
}

func jsTemplateExpr(t *jtok) *expr {
	switch {
	case len(t.Parts) == 0:
		return &expr{K: eStr, Line: t.Line}
	case len(t.Parts) == 1 && t.Parts[0].K == eStr:
		return t.Parts[0]
	}
	return &expr{K: eFormat, L: t.Parts, Line: t.Line}
}

func (y *jsParser) postfix(x *expr) *expr {
	for links := 0; ; links++ {
		if links > maxChain {
			panic(parseFail{})
		}
		c := y.cur()
		switch {
		case c.K == jTemplate: // a tagged template
			y.next()
			x = jsCallOf(x, []*expr{jsTemplateExpr(c)}, x.Line)
			x.T = "tagged"
		case c.K != tOp:
			return x
		case c.S == "." || c.S == "?.":
			y.next()
			if c.S == "?." && y.is("(") {
				x = y.call(x, y.args())
				continue
			}
			if c.S == "?." && y.is("[") {
				y.next()
				k := y.expr()
				y.want("]")
				x = &expr{K: eIndex, X: x, Y: k, Line: c.Line}
				continue
			}
			n := y.next()
			if n.K != tIdent {
				panic(parseFail{})
			}
			x = &expr{K: eField, X: x, S: n.S, Line: n.Line}
		case c.S == "[":
			y.next()
			k := y.expr()
			y.want("]")
			x = &expr{K: eIndex, X: x, Y: k, Line: c.Line}
		case c.S == "(":
			x = y.call(x, y.args())
		case c.S == "!" && y.sh.ts && !c.NL:
			y.next()
		case c.S == "<" && y.sh.ts:
			st := y.p
			if !y.try(func() {
				y.typeArgs()
				if !y.is("(") && y.cur().K != jTemplate {
					panic(parseFail{})
				}
			}) {
				y.p = st
				return x
			}
		default:
			return x
		}
	}
}

// call builds a call, writing a few checks the way the evaluator knows
// them: a regular expression's test as "matches", includes and has as
// "contains", a global regular expression replace as "replaceAll".
func (y *jsParser) call(x *expr, args []*expr) *expr {
	c := jsCallOf(x, args, x.Line)
	if c.X == nil || c.S == "" {
		return c
	}
	switch c.S {
	case "test":
		if c.X.K == eStr && c.X.T == "regex" && len(args) == 1 {
			return &expr{K: eCall, X: args[0], S: "matches", L: []*expr{{K: eStr, S: c.X.S, Line: c.Line}}, Line: c.Line}
		}
	case "includes", "has":
		if len(args) == 1 {
			c.S = "contains"
		}
	case "replace":
		if len(args) == 2 && args[0].K == eStr && args[0].T == "regex" && args[0].I&1 != 0 {
			c.S = "replaceAll"
		}
	case "isInt", "isUUID", "isMongoId", "isInteger", "isSafeInteger", "isHexadecimal", "isDecimal", "isFloat", "isBoolean", "isPort":
		c.S = "isNumeric"
	}
	return c
}

func (y *jsParser) args() []*expr {
	y.want("(")
	var out []*expr
	for !y.is(")") {
		y.accept("...")
		out = append(out, y.assign())
		if !y.accept(",") {
			break
		}
	}
	y.want(")")
	return out
}

func (y *jsParser) primary() *expr {
	y.enter()
	defer y.leave()
	c := y.next()
	line := c.Line
	switch c.K {
	case tStr:
		return &expr{K: eStr, S: c.S, Line: line}
	case jTemplate:
		return jsTemplateExpr(c)
	case tNum:
		return numExpr(c.S, line)
	case jRegex:
		x := &expr{K: eStr, S: c.S, T: "regex", Line: line}
		if strings.Contains(c.F, "g") {
			x.I = 1
		}
		return x
	case jJSX:
		return c.X
	case tIdent:
		switch c.S {
		case "true", "false":
			x := &expr{K: eBool, Line: line}
			if c.S == "true" {
				x.I = 1
			}
			return x
		case "null", "undefined":
			return &expr{K: eNull, Line: line}
		case "this", "super":
			return &expr{K: eName, S: c.S, Line: line}
		case "function":
			y.p--
			if f := y.function(); f != nil {
				return &expr{K: eLambda, Fn: f, Line: line}
			}
			panic(parseFail{})
		case "async":
			if y.is("function") && !y.cur().NL {
				if f := y.function(); f != nil {
					return &expr{K: eLambda, Fn: f, Line: line}
				}
				panic(parseFail{})
			}
		case "class":
			y.p--
			return &expr{K: eName, S: y.classDecl(nil).Name, Line: line}
		case "new":
			return y.newExpr(c)
		case "import":
			if y.is("(") {
				return &expr{K: eCall, S: "require", L: y.args(), Line: line}
			}
			if y.accept(".") {
				y.next()
				return &expr{K: eName, S: "import.meta", Line: line}
			}
		}
		if jsReserved[c.S] {
			panic(parseFail{})
		}
		return &expr{K: eName, S: c.S, Line: line}
	case tOp:
		switch c.S {
		case "(":
			x := y.expr()
			y.want(")")
			return x
		case "[":
			x := &expr{K: eList, T: "List", Line: line}
			for !y.is("]") {
				if y.is(",") {
					y.next()
					x.L = append(x.L, &expr{K: eNull, Line: line})
					continue
				}
				y.accept("...")
				x.L = append(x.L, y.assign())
				if !y.accept(",") {
					break
				}
			}
			y.want("]")
			return x
		case "{":
			return y.object(line)
		case "<":
			if y.sh.jsx {
				return y.jsx(y.p - 1)
			}
			y.p--
			y.typeArgs()
			return y.unary()
		case "@":
			y.p--
			anns := y.decorators()
			if y.is("class") {
				return &expr{K: eName, S: y.classDecl(anns).Name, Line: line}
			}
		case "#":
			n := y.next()
			return &expr{K: eName, S: "#" + n.S, Line: line}
		}
	}
	panic(parseFail{})
}

func (y *jsParser) newExpr(c *jtok) *expr {
	if y.accept(".") {
		y.next()
		return &expr{K: eName, S: "new.target", Line: c.Line}
	}
	var callee *expr
	if y.is("new") {
		callee = y.newExpr(y.next())
	} else {
		callee = y.primary()
	}
	for links := 0; links < maxChain; links++ {
		if y.accept(".") {
			n := y.next()
			if n.K != tIdent {
				panic(parseFail{})
			}
			callee = &expr{K: eField, X: callee, S: n.S, Line: n.Line}
		} else if y.is("[") {
			y.next()
			k := y.expr()
			y.want("]")
			callee = &expr{K: eIndex, X: callee, Y: k, Line: c.Line}
		} else {
			break
		}
	}
	if y.sh.ts && y.is("<") {
		st := y.p
		if !y.try(func() { y.typeArgs() }) {
			y.p = st
		}
	}
	var args []*expr
	if y.is("(") {
		args = y.args()
	}
	x := jsCallOf(callee, args, c.Line)
	x.T = "new"
	return x
}

func (y *jsParser) object(line int) *expr {
	d := &expr{K: eDict, Line: line}
	for !y.is("}") {
		if y.accept("...") {
			d.L = append(d.L, &expr{K: eBad, Line: line}, y.assign())
		} else {
			for {
				t, n := y.cur(), y.at(1)
				if t.K == tIdent && (t.S == "async" || t.S == "get" || t.S == "set") && !(n.K == tOp && (n.S == "," || n.S == ":" || n.S == "(" || n.S == "}" || n.S == "=" || n.S == "<")) {
					y.next()
					continue
				}
				break
			}
			y.accept("*")
			k := y.next()
			var key *expr
			switch {
			case k.K == tIdent || k.K == tStr || k.K == tNum:
				key = &expr{K: eStr, S: k.S, Line: k.Line}
			case k.K == tOp && k.S == "[":
				key = y.assign()
				y.want("]")
			default:
				panic(parseFail{})
			}
			var v *expr
			switch {
			case y.is("(") || y.is("<"):
				name := k.S
				if key.K != eStr {
					name = "<lambda>"
				}
				f := &fn{Name: name, File: y.sh.f, Line: k.Line, Public: true}
				y.typeParams()
				y.params(f)
				if y.accept(":") {
					y.typ()
				}
				y.fnBody(f)
				v = &expr{K: eLambda, Fn: f, Line: k.Line}
			case y.accept(":"):
				v = y.assign()
			default:
				if k.K != tIdent {
					panic(parseFail{})
				}
				v = &expr{K: eName, S: k.S, Line: k.Line}
				if y.accept("=") {
					y.assign()
				}
			}
			d.L = append(d.L, key, v)
		}
		if !y.accept(",") {
			break
		}
	}
	y.want("}")
	return d
}

// arrow reads an arrow function, or returns nil (and reads nothing) when
// none starts here.
func (y *jsParser) arrow() *expr {
	c := y.cur()
	k := 0
	if c.K == tIdent && c.S == "async" && !y.at(1).NL && (y.at(1).K == tIdent && y.isAt(2, "=>") || y.isAt(1, "(") || y.isAt(1, "<")) {
		k = 1
	}
	c0 := y.at(k)
	if c0.K == tIdent && !jsReserved[c0.S] && y.isAt(k+1, "=>") && !y.at(k+1).NL {
		y.p += k
		name := y.next()
		y.next()
		f := &fn{Name: "<lambda>", File: y.sh.f, Line: name.Line, Public: true, Params: []param{{Name: name.S}}}
		y.arrowBody(f)
		return &expr{K: eLambda, Fn: f, Line: f.Line}
	}
	if !(c0.K == tOp && (c0.S == "(" || c0.S == "<" && y.sh.ts)) || y.sh.noArrow[c0.Pos] {
		return nil
	}
	start := y.p
	var f *fn
	if !y.try(func() {
		y.p += k
		f = &fn{Name: "<lambda>", File: y.sh.f, Line: c0.Line, Public: true}
		y.typeParams()
		y.params(f)
		if y.accept(":") {
			f.Ret = jsKeepType(y.typ())
		}
		if !y.is("=>") || y.cur().NL {
			panic(parseFail{})
		}
		y.next()
	}) {
		y.sh.noArrow[c0.Pos] = true
		y.p = start
		return nil
	}
	y.arrowBody(f)
	return &expr{K: eLambda, Fn: f, Line: f.Line}
}

func (y *jsParser) arrowBody(f *fn) {
	if y.is("{") {
		y.fnBody(f)
		return
	}
	y.fnDepth++
	x := y.assign()
	y.fnDepth--
	f.Body = append(f.Body, &stmt{K: sReturn, E: x, Line: x.Line})
	f.End = y.t[max(0, y.p-1)].Line
}

// ---------------------------------------------------------------------- JSX

// jsx reads a JSX element in one piece from the source text and keeps it as
// one token, so a parser that backtracks does not read it again. What the
// element holds in braces is parsed; its text and tags are not code.
func (y *jsParser) jsx(k int) *expr {
	start := y.t[k].Pos
	var xs []*expr
	end := 0
	if !guard(func() { xs, end = y.jsxElem(start, 0) }) {
		panic(parseFail{})
	}
	x := &expr{K: eList, T: "jsx", L: xs, Line: y.t[k].Line}
	nl := y.t[k].NL
	y.t = append(y.t[:k], jtok{K: jJSX, X: x, Line: x.Line, Pos: start, End: end, NL: nl})
	y.p = k + 1
	y.lx.i = end
	return x
}

func jsxSpace(src string, i, n int) int {
	for i < n && (src[i] == ' ' || src[i] == '\t' || src[i] == '\n' || src[i] == '\r') {
		i++
	}
	return i
}

func (y *jsParser) jsxElem(i, depth int) ([]*expr, int) {
	src, n := y.sh.src, y.lx.end
	y.sh.work += 4
	if depth > 200 || y.sh.work > jsMaxWork {
		panic(parseFail{})
	}
	i = jsxSpace(src, i+1, n)
	if i < n && src[i] == '>' {
		return y.jsxKids(i+1, depth)
	}
	j := i
	for j < n && (isIdentPart(src[j]) || src[j] == '.' || src[j] == ':' || src[j] == '-') {
		j++
	}
	if j == i {
		panic(parseFail{})
	}
	i = jsxSpace(src, j, n)
	if i < n && src[i] == '<' { // type arguments of a generic component
		d := 0
		for ; i < n; i++ {
			if src[i] == '<' {
				d++
			} else if src[i] == '>' {
				if d--; d == 0 {
					i++
					break
				}
			}
		}
	}
	var xs []*expr
	for {
		i = jsxSpace(src, i, n)
		if i >= n {
			panic(parseFail{})
		}
		switch {
		case src[i] == '/' && i+1 < n && src[i+1] == '>':
			return xs, i + 2
		case src[i] == '>':
			ks, e := y.jsxKids(i+1, depth)
			return append(xs, ks...), e
		case src[i] == '{':
			x, e := y.jsxBrace(i)
			if x != nil {
				xs = append(xs, x)
			}
			i = e
		default:
			j := i
			for j < n && (isIdentPart(src[j]) || src[j] == '-' || src[j] == ':') {
				j++
			}
			if j == i {
				panic(parseFail{})
			}
			attr := src[i:j]
			i = jsxSpace(src, j, n)
			if i >= n || src[i] != '=' {
				continue
			}
			i = jsxSpace(src, i+1, n)
			if i >= n {
				panic(parseFail{})
			}
			switch src[i] {
			case '"', '\'':
				k := strings.IndexByte(src[i+1:n], src[i])
				if k < 0 {
					panic(parseFail{})
				}
				i += k + 2
			case '{':
				x, e := y.jsxBrace(i)
				if x != nil {
					if attr == "dangerouslySetInnerHTML" {
						x = &expr{K: eCall, S: "\x00innerHTML", L: []*expr{x}, Line: x.Line}
					}
					xs = append(xs, x)
				}
				i = e
			case '<':
				ks, e := y.jsxElem(i, depth+1)
				xs = append(xs, ks...)
				i = e
			default:
				panic(parseFail{})
			}
		}
	}
}

func (y *jsParser) jsxKids(i, depth int) ([]*expr, int) {
	src, n := y.sh.src, y.lx.end
	var xs []*expr
	for i < n {
		switch src[i] {
		case '<':
			if j := jsxSpace(src, i+1, n); j < n && src[j] == '/' {
				k := strings.IndexByte(src[j:n], '>')
				if k < 0 {
					panic(parseFail{})
				}
				return xs, j + k + 1
			}
			ks, e := y.jsxElem(i, depth+1)
			xs = append(xs, ks...)
			i = e
		case '{':
			x, e := y.jsxBrace(i)
			if x != nil {
				xs = append(xs, x)
			}
			i = e
		default:
			i++
		}
	}
	panic(parseFail{})
}

// jsxBrace parses the expression in a JSX brace with a parser of its own,
// which may read more JSX inside it.
func (y *jsParser) jsxBrace(i int) (*expr, int) {
	if y.nest > 30 {
		panic(parseFail{})
	}
	sub := newJSParser(y.sh, i+1, y.lx.end, y.nest+1)
	sub.fnDepth = y.fnDepth
	var x *expr
	if !guard(func() {
		if sub.is("}") {
			return
		}
		sub.accept("...")
		x = sub.assign()
	}) || !sub.is("}") {
		panic(parseFail{})
	}
	return x, sub.cur().End
}
