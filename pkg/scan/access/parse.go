// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package access

import (
	"path"
	"regexp"
	"strings"
)

// maxFileBytes bounds one source file. Larger files are almost always
// generated.
const maxFileBytes = 1 << 20

func langOf(name string) lang {
	switch strings.ToLower(path.Ext(name)) {
	case ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts":
		return js
	case ".py":
		return py
	case ".php", ".phtml", ".inc":
		return php
	case ".java":
		return java
	case ".cs":
		return cs
	case ".kt", ".kts":
		return kt
	case ".go":
		return golang
	case ".rb", ".rake", ".ru":
		return rb
	}
	return noLang
}

// phpModelUse: use App\Models\Order. Inside the code only the last part of
// the name is kept.
var phpModelUse = regexp.MustCompile(`(?m)^\s*use\s+(?:\w+\\)*(?:Models?|Entity|Entities)\\(\w+)\s*;`)

// oddSpaces look like a space in an editor. JavaScript reads them as one, and
// in the other languages they come from copied text.
var oddSpaces = strings.NewReplacer("\u00a0", " ", "\u202f", " ", "\u3000", " ", "\ufeff", " ")

// parseFile reads one source file. It returns nil for a language or size it
// does not read.
func parseFile(name, text string) *file {
	f, _ := readFile(name, text)
	return f
}

// readFile is parseFile, and says whether the file was given up.
func readFile(name, text string) (f *file, failed bool) {
	l := langOf(name)
	if l == noLang || len(text) > maxFileBytes {
		return nil, false
	}
	f = &file{path: name, dir: path.Dir(name), lang: l, imports: map[string]imp{}, exports: map[string]*expr{}}
	defer func() {
		// One odd file must not stop the scan of a project.
		if r := recover(); r != nil {
			f, failed = nil, true
		}
	}()
	text = strings.TrimPrefix(text, "\ufeff")
	text = oddSpaces.Replace(text)
	if l == golang {
		if !parseGo(f, text) {
			return nil, false
		}
		return f, false
	}
	if l == php {
		for _, m := range phpModelUse.FindAllStringSubmatch(text, 200) {
			if f.stored == nil {
				f.stored = map[string]bool{}
			}
			f.stored[m[1]] = true
		}
	}
	lx := lex(text, l)
	f.docs, f.html = lx.docs, lx.html
	p := newParser(lx, f)
	switch l {
	case py:
		f.top = p.pyBlock(true)
	case rb:
		f.top = p.rubyBody("")
	default:
		for !p.eof() {
			from := p.i
			if s := p.stmt(); s != nil {
				f.top = append(f.top, s)
			}
			if p.i == from {
				p.i++
			}
		}
	}
	f.directives = directivesOf(f.top)
	return f, false
}

func directivesOf(ss []*stmt) []string {
	var out []string
	for _, s := range ss {
		if s.kind != sExpr || s.x == nil || s.x.op != xStr {
			break
		}
		out = append(out, s.x.name)
	}
	return out
}

var modifiers = map[string]bool{"public": true, "private": true, "protected": true, "internal": true, "static": true, "final": true, "abstract": true, "async": true, "override": true,
	"virtual": true, "readonly": true, "sealed": true, "partial": true, "extern": true, "unsafe": true, "volatile": true, "transient": true, "synchronized": true, "native": true,
	"default": true, "open": true, "suspend": true, "inline": true, "lateinit": true, "data": true, "inner": true, "operator": true, "infix": true, "tailrec": true, "required": true,
	"new": true, "declare": true, "export": true, "accessor": true, "var": true, "const": true, "strictfp": true, "companion": true, "vararg": true, "noinline": true, "crossinline": true, "scoped": true, "enum": true, "annotation": true, "value": true, "sealed_": true}

// block reads "{ ... }".
func (p *parser) block() []*stmt {
	if !p.is("{") {
		if s := p.stmt(); s != nil {
			return []*stmt{s}
		}
		return nil
	}
	end := p.closeOf(p.i)
	p.i++
	saveObj, saveIn := p.noObj, p.noIn
	p.noObj, p.noIn = false, false
	var out []*stmt
	for p.i < end-1 {
		from := p.i
		if s := p.stmt(); s != nil {
			out = append(out, s)
		}
		if p.i == from {
			p.i++
		}
	}
	p.i = end
	p.noObj, p.noIn = saveObj, saveIn
	return out
}

// function reads "(params): type { body }" of a named function.
func (p *parser) function(name string, line int32) *fn {
	f := &fn{name: name, file: p.f, line: line, outer: p.fn}
	if p.is("<") {
		if e := p.angles(p.i); e > 0 {
			p.i = e
		}
	}
	if p.is("(") {
		f.params = p.params()
	}
	p.signatureTail(f)
	return f
}

// signatureTail reads what follows the parameters: a return type, PHP's use
// list, throws, a constructor initialiser, and the body.
func (p *parser) signatureTail(f *fn) {
	for !p.eof() && !p.is("{") && !p.is(";") && !p.is("=>") && !p.is("=") && !p.is("}") {
		switch {
		case p.is(":"):
			p.i++
			if p.lang == js && p.is("{") { // an object type
				p.i = p.closeOf(p.i)
				continue
			}
			if p.lang == cs && (p.word("base") || p.word("this")) {
				p.i++
				p.args()
				continue
			}
			f.ret = p.typeName()
		case p.is("("), p.is("["), p.is("{"):
			p.i = p.closeOf(p.i)
		default:
			if p.lang == kt && p.cur().nl {
				goto body
			}
			p.i++
		}
	}
body:
	save := p.fn
	p.fn = f
	switch {
	case p.is("{"):
		f.body = p.block()
	case p.is("=>") || p.is("=") && p.lang == kt:
		p.i++
		x := p.expr()
		f.body = []*stmt{{kind: sReturn, x: x, line: x.line}}
		p.take(";")
	default:
		if p.lang != kt {
			p.take(";")
		}
	}
	p.fn = save
	f.directives = directivesOf(f.body)
	f.end = p.peek(-1).line
}

// params reads a parameter list in parentheses.
func (p *parser) params() []param {
	end := p.closeOf(p.i)
	p.i++
	var out []param
	for p.i < end-1 {
		from := p.i
		if p.take(",") {
			continue
		}
		out = append(out, p.param(end-1))
		if p.i == from {
			p.i++
		}
	}
	p.i = end
	return out
}

func (p *parser) param(end int) param {
	var pr param
	// Find where this parameter ends and its default starts.
	stop, eq, angle := end, -1, 0
	for k := p.i; k < end; k++ {
		t := &p.toks[k]
		if t.kind != tOp {
			continue
		}
		if m := int(p.match[k]); m > k && t.s != ")" {
			k = m
			continue
		}
		if t.s == "<" && eq < 0 {
			angle++
		} else if t.s == ">" && eq < 0 && angle > 0 {
			angle--
		} else if t.s == "=" && eq < 0 {
			eq = k
		} else if t.s == "," && angle == 0 {
			stop = k
			break
		}
	}
	names := stop
	if eq >= 0 && eq < stop {
		names = eq
	}
	for p.i < names {
		t := p.cur()
		switch {
		case p.is("@"):
			pr.decos = append(pr.decos, p.annotation())
			continue
		case p.is("[") && p.lang == cs:
			pr.decos = append(pr.decos, p.csAttributes()...)
			continue
		case p.is("#") && p.isAt(1, "["):
			p.i++
			pr.decos = append(pr.decos, p.csAttributes()...)
			continue
		case (p.is("{") || p.is("[")) && p.lang == js && pr.name == "" && pr.pat == nil:
			if p.is("{") {
				pr.pat = p.object()
			} else {
				pr.pat = p.array()
			}
			continue
		case t.kind == tIdent && modifiers[t.s] && !t.v && p.i+1 < names && !p.isAt(1, ":") && !p.isAt(1, "?"):
			if p.lang == js || p.lang == php || p.lang == kt {
				pr.decos = append(pr.decos, &deco{name: "$" + t.s, line: t.line})
			}
		case t.kind == tIdent && p.lang == kt && pr.name == "" && (t.s == "val" || t.s == "var" || t.s == "vararg") && p.peek(1).kind == tIdent: // class Ask(private val model: Model)
		case t.kind == tIdent && (p.lang == js || p.lang == kt):
			if pr.name == "" {
				pr.name = t.s
			} else {
				pr.typ += t.s
			}
		case t.kind == tIdent && p.lang == php:
			if t.v {
				pr.name = t.s
			} else {
				pr.typ = t.s
			}
		case t.kind == tIdent: // Java, C#: the last word is the name
			if pr.name != "" {
				pr.typ += pr.name
			}
			pr.name = t.s
		case t.kind == tOp && (t.s == "<" || t.s == ">" || t.s == "," || t.s == "." || t.s == "["):
			if p.lang == js && pr.typ == "" {
				break
			}
			if (p.lang == java || p.lang == cs) && pr.name != "" {
				pr.typ += pr.name
				pr.name = ""
			}
			pr.typ += t.s
		case t.kind == tOp && t.s == "{" && p.lang == js: // an inline object type
			p.i = p.closeOf(p.i)
			continue
		}
		p.i++
	}
	if eq >= 0 && eq < stop {
		p.i = eq + 1
		pr.def = p.bin(1)
	}
	p.i = stop
	return pr
}

// csAttributes reads "[A(x), B]".
func (p *parser) csAttributes() []*deco {
	end := p.closeOf(p.i)
	p.i++
	var out []*deco
	for p.i < end-1 {
		if p.cur().kind != tIdent {
			p.i++
			continue
		}
		if p.isAt(1, ":") { // [assembly: X]
			p.i += 2
			continue
		}
		d := &deco{line: p.cur().line}
		for p.cur().kind == tIdent {
			d.name = p.next().s
			if !p.take(".") {
				break
			}
		}
		if p.is("<") {
			if e := p.angles(p.i); e > 0 {
				p.i = e
			}
		}
		if p.is("(") {
			d.args = p.args()
		}
		out = append(out, d)
	}
	p.i = end
	return out
}

func (p *parser) mkStmt(k stmtKind, line int32) *stmt { return &stmt{kind: k, line: line} }

// endStmt steps over ";" and over tokens the expression parser left behind
// on the same line.
func (p *parser) endStmt() {
	for !p.eof() {
		if p.take(";") {
			return
		}
		t := p.cur()
		if t.nl || p.is("}") || p.is(")") || p.is("]") || t.kind == tHTML {
			return
		}
		if m := int(p.match[p.i]); m > p.i {
			p.i = m
		}
		p.i++
	}
}

func (p *parser) stmt() *stmt {
	p.step()
	if p.depth > 300 {
		p.i++
		return nil
	}
	p.depth++
	defer func() { p.depth-- }()
	t := p.cur()
	line := t.line
	if t.kind == tHTML {
		p.i++
		return nil
	}
	if t.kind == tOp {
		switch t.s {
		case ";", "}", ")", "]":
			p.i++
			return nil
		case "{":
			s := p.mkStmt(sBlock, line)
			s.body = p.block()
			return s
		case "@":
			if p.lang == php {
				break
			}
			var ds []*deco
			for p.is("@") {
				ds = append(ds, p.annotation())
			}
			return p.declaration(ds)
		case "[":
			if p.lang == cs && p.isAttribute() {
				return p.declaration(p.csAttributes())
			}
		case "#":
			if p.lang == php && p.isAt(1, "[") {
				p.i++
				ds := p.csAttributes()
				for p.is("#") && p.isAt(1, "[") {
					p.i++
					ds = append(ds, p.csAttributes()...)
				}
				return p.declaration(ds)
			}
		}
	}
	if t.kind == tIdent && !t.v && t.s != "default" && p.lang != kt && p.isAt(1, ":") { // outer: for (...)
		p.i += 2
		return p.stmt()
	}
	if t.kind == tIdent && !t.v && !p.isAt(1, ".") && !(p.isAt(1, "=") && t.s != "default") {
		if s, ok := p.keyword(t); ok {
			return s
		}
	}
	return p.exprStmt()
}

func (p *parser) exprStmt() *stmt {
	line := p.cur().line
	if p.lang == java || p.lang == cs {
		if s := p.typedLocal(); s != nil {
			return s
		}
	}
	s := p.mkStmt(sExpr, line)
	s.x = p.expr()
	for p.take(",") { // a = 1, b = 2
		s.x = p.mk(xArr, "", nil, s.x, p.expr())
	}
	p.endStmt()
	return s
}

// typedLocal reads "Type name = value;" in Java and C#. It returns nil when
// the statement is something else.
func (p *parser) typedLocal() *stmt {
	k := p.i
	for k < len(p.toks) && p.toks[k].kind == tIdent && (p.toks[k].s == "final" || p.toks[k].s == "const" || p.toks[k].s == "static" || p.toks[k].s == "readonly") {
		k++
	}
	if k >= len(p.toks) || p.toks[k].kind != tIdent {
		return nil
	}
	start := k
	for {
		k++
		if k+1 >= len(p.toks) {
			return nil
		}
		if p.toks[k].kind == tOp && p.toks[k].s == "." && p.toks[k+1].kind == tIdent {
			k++
			continue
		}
		break
	}
	if p.toks[k].kind == tOp && p.toks[k].s == "<" {
		if k = p.angles(k); k < 0 {
			return nil
		}
	}
	for p.toks[k].kind == tOp && p.toks[k].s == "[" && p.toks[k+1].s == "]" {
		k += 2
	}
	if p.toks[k].kind == tOp && p.toks[k].s == "?" && p.lang == cs {
		k++
	}
	if p.lang == cs && p.toks[start].s == "var" && p.toks[k].kind == tOp && p.toks[k].s == "(" && !p.toks[k].nl { // var (a, b) = ...
		p.i = k
		s := p.mkStmt(sExpr, p.cur().line)
		s.x = p.expr()
		p.endStmt()
		return s
	}
	if k+1 >= len(p.toks) || p.toks[k].kind != tIdent || k == start || binWord[p.toks[k].s] || notValue[p.toks[start].s] {
		return nil
	}
	n := p.toks[k+1]
	if n.kind != tOp {
		return nil
	}
	var typ strings.Builder
	for j := start; j < k; j++ {
		typ.WriteString(p.toks[j].s)
	}
	switch n.s {
	case "=", ";", ",":
		p.i = k
		s := p.mkStmt(sExpr, p.cur().line)
		for {
			id := &expr{op: xIdent, name: p.next().s, line: s.line}
			var v *expr
			if p.take("=") {
				v = p.bin(1)
			} else {
				v = &expr{op: xNone, line: s.line}
			}
			if typ.String() != "var" {
				v = &expr{op: xTyped, name: typ.String(), x: v, line: s.line}
			}
			a := &expr{op: xAssign, name: "=", x: id, args: []*expr{v}, line: s.line}
			if s.x == nil {
				s.x = a
			} else {
				s.x = &expr{op: xArr, args: []*expr{s.x, a}, line: s.line}
			}
			if !p.take(",") || p.cur().kind != tIdent {
				break
			}
		}
		p.endStmt()
		return s
	case "(": // a local function
		if p.lang != cs {
			return nil
		}
		if c := p.closeOf(k + 1); c < len(p.toks) && (p.toks[c].s == "{" || p.toks[c].s == "=>") {
			p.i = k + 1
			f := p.function(p.toks[k].s, p.toks[k].line)
			p.keep(f)
			return &stmt{kind: sFunc, fn: f, line: f.line}
		}
	}
	return nil
}

// phpColon reads the statements of "if (x): ... endif;".
func (p *parser) phpColon(ends ...string) []*stmt {
	var out []*stmt
	for !p.eof() {
		t := p.cur()
		if t.kind == tIdent && !t.v {
			for _, e := range ends {
				if strings.EqualFold(t.s, e) {
					return out
				}
			}
		}
		from := p.i
		if s := p.stmt(); s != nil {
			out = append(out, s)
		}
		if p.i == from {
			p.i++
		}
	}
	return out
}

func (p *parser) ifStmt(line int32) *stmt {
	s := p.mkStmt(sIf, line)
	if p.is("(") {
		s.x = p.parenExpr()
	}
	if p.lang == php && p.take(":") {
		s.body = p.phpColon("elseif", "else", "endif")
		switch {
		case p.takeWord("elseif"):
			s.alt = []*stmt{p.ifStmt(p.cur().line)}
		case p.takeWord("else"):
			if p.takeWord("if") {
				s.alt = []*stmt{p.ifStmt(p.cur().line)}
				return s
			}
			p.take(":")
			s.alt = p.phpColon("endif")
			p.takeWord("endif")
			p.take(";")
		default:
			p.takeWord("endif")
			p.take(";")
		}
		return s
	}
	s.body = p.block()
	p.take(";")
	if p.lang == php && p.takeWord("elseif") {
		s.alt = []*stmt{p.ifStmt(p.cur().line)}
		return s
	}
	if p.takeWord("else") {
		s.alt = p.block()
	}
	return s
}

// keyword reads statements that start with a reserved word.
func (p *parser) keyword(t *token) (*stmt, bool) {
	line := t.line
	n := p.peek(1)
	call := n.kind == tOp && n.s == "("
	switch strings.ToLower(t.s) {
	case "if":
		if !call {
			break
		}
		p.i++
		return p.ifStmt(line), true
	case "for", "foreach", "while":
		if !call && !(n.kind == tIdent && n.s == "await") {
			break
		}
		p.i++
		p.takeWord("await")
		s := p.mkStmt(sLoop, line)
		p.loopHead(s)
		if p.lang == php && p.take(":") {
			s.body = p.phpColon("endfor", "endforeach", "endwhile")
			p.i++
			p.take(";")
			return s, true
		}
		s.body = p.block()
		return s, true
	case "await": // await using var tx = ..., await foreach (...)
		if p.lang == cs && n.kind == tIdent && (n.s == "using" || n.s == "foreach") {
			p.i++
			return p.keyword(p.cur())
		}
	case "do":
		p.i++
		s := p.mkStmt(sLoop, line)
		s.body = p.block()
		if p.takeWord("while") {
			s.x = p.parenExpr()
		}
		p.take(";")
		return s, true
	case "return":
		p.i++
		s := p.mkStmt(sReturn, line)
		if !p.is(";") && !p.is("}") && !(p.cur().nl && p.lang != php && p.lang != java && p.lang != cs) {
			s.x = p.expr()
		}
		p.endStmt()
		return s, true
	case "throw":
		p.i++
		s := p.mkStmt(sThrow, line)
		if !p.is(";") {
			s.x = p.expr()
		}
		p.endStmt()
		return s, true
	case "break", "continue", "goto":
		p.i++
		s := p.mkStmt(sBreak, line)
		p.endStmt()
		return s, true
	case "try":
		if n.kind != tOp || n.s != "{" && n.s != "(" {
			break
		}
		p.i++
		s := p.mkStmt(sTry, line)
		if p.is("(") { // try (resource)
			s.x = p.parenExprs()
		}
		s.body = p.block()
		for p.takeWord("catch") {
			c := p.mkStmt(sBlock, p.cur().line)
			if p.is("(") {
				c.x = p.catchHead()
			}
			if p.takeWord("when") {
				p.parenExpr()
			}
			c.body = p.block()
			s.more = append(s.more, c)
		}
		if p.takeWord("finally") {
			s.alt = p.block()
		}
		return s, true
	case "switch":
		if !call {
			break
		}
		p.i++
		return p.switchStmt(line), true
	case "using", "lock", "synchronized", "fixed", "unchecked":
		if p.lang == php || p.lang == js || !call {
			if t.s == "using" && p.lang == cs {
				p.i++
				if p.word("var") || p.peek(1).kind == tIdent {
					return p.stmt(), true
				}
				p.endStmt()
				return nil, true
			}
			break
		}
		p.i++
		s := p.mkStmt(sBlock, line)
		s.x = p.parenExprs()
		s.body = p.block()
		return s, true
	case "import":
		if p.lang == js && (call || n.kind == tOp && n.s == ".") {
			break
		}
		p.importStmt()
		return nil, true
	case "use":
		if p.lang == php {
			p.phpUse()
			return nil, true
		}
	case "package", "namespace":
		if p.lang == js && !(n.kind == tIdent && p.isAt(2, "{")) {
			break
		}
		p.i++
		var b strings.Builder
		for p.cur().kind == tIdent || p.is(".") || p.is("\\") {
			b.WriteString(p.next().s)
		}
		p.f.pkg = b.String()
		if p.is("{") {
			s := p.mkStmt(sBlock, line)
			s.body = p.block()
			return s, true
		}
		p.take(";")
		return nil, true
	case "export":
		if p.lang != js {
			break
		}
		p.i++
		return p.export(line), true
	case "const", "let", "var", "val":
		if p.lang == java || p.lang == cs {
			break
		}
		if p.lang == php && t.s != "const" || p.lang == js && t.s == "val" || n.kind == tOp && n.s != "{" && n.s != "[" && n.s != "(" {
			break
		}
		if p.lang == js && t.s == "const" && n.kind == tIdent && n.s == "enum" {
			p.i++
			return p.enum(), true
		}
		p.i++
		return p.varStmt(line, false), true
	case "function":
		if p.lang != js && p.lang != php || call {
			break
		}
		p.i++
		p.take("*")
		p.take("&")
		if p.cur().kind != tIdent {
			break
		}
		name := p.next().s
		f := p.function(name, line)
		p.keep(f)
		return &stmt{kind: sFunc, fn: f, line: line}, true
	case "async":
		if p.lang == js && n.kind == tIdent && n.s == "function" {
			p.i++
			return p.keyword(p.cur())
		}
	case "fun":
		if p.lang == kt {
			return p.ktFun(nil), true
		}
	case "class", "interface", "trait", "enum", "struct", "record", "object", "abstract", "final", "public", "private", "protected", "internal", "static", "sealed", "partial", "data", "open", "declare", "readonly", "companion", "annotation", "suspend", "override", "inline", "typealias":
		if n.kind != tIdent && !(t.s == "companion" || t.s == "class") {
			break
		}
		if p.lang == php && t.s == "static" && n.v {
			// static $x = ...;
			p.i++
			return p.exprStmt(), true
		}
		return p.declaration(nil), true
	case "type":
		if p.lang == js && n.kind == tIdent && (p.isAt(2, "=") || p.isAt(2, "<")) {
			p.skipType()
			return nil, true
		}
	case "global":
		if p.lang == php {
			p.endStmt()
			return nil, true
		}
	case "echo", "print":
		if p.lang == php {
			p.i++
			s := p.mkStmt(sEcho, line)
			s.x = p.expr()
			for p.take(",") {
				s.x = p.mk(xArr, "", nil, s.x, p.expr())
			}
			p.endStmt()
			return s, true
		}
	case "case", "default":
		// A stray label: handled by switchStmt.
		if n.kind == tOp && n.s == ":" && t.s == "default" {
			p.i += 2
			return nil, true
		}
	}
	return nil, false
}

// parenExprs reads "(a; b)" or "(Type x = y)" and returns the values.
func (p *parser) parenExprs() *expr {
	end := p.closeOf(p.i)
	p.i++
	out := &expr{op: xArr, line: p.cur().line}
	for p.i < end-1 {
		from := p.i
		if p.lang == java || p.lang == cs {
			if s := p.typedLocal(); s != nil {
				out.args = append(out.args, s.x)
				if p.i > end-1 {
					break
				}
				continue
			}
		}
		out.args = append(out.args, p.expr())
		p.take(";")
		p.take(",")
		if p.i == from {
			p.i++
		}
	}
	p.i = end
	if len(out.args) == 1 {
		return out.args[0]
	}
	return out
}

func (p *parser) catchHead() *expr {
	end := p.closeOf(p.i)
	var name string
	for k := p.i + 1; k < end-1; k++ {
		if p.toks[k].kind == tIdent {
			name = p.toks[k].s
			if p.lang == js || p.lang == kt {
				break
			}
		}
	}
	p.i = end
	if name == "" {
		return nil
	}
	return &expr{op: xIdent, name: name, line: p.cur().line}
}

func (p *parser) loopHead(s *stmt) {
	if !p.is("(") {
		return
	}
	end := p.closeOf(p.i)
	p.i++
	save := p.noIn
	p.noIn = true
	switch p.lang {
	case php:
		s.x = p.expr()
		if p.takeWord("as") {
			s.vars = p.bin(1)
			if p.take("=>") {
				s.keys, s.vars = s.vars, p.bin(1)
			}
		}
	default:
		// for (const x of xs), for (Type x : xs), for (var x in xs), for (x in xs)
		k, sep := p.i, -1
		for ; k < end-1; k++ {
			t := &p.toks[k]
			if m := int(p.match[k]); m > k {
				k = m
				continue
			}
			if t.kind == tIdent && (t.s == "of" || t.s == "in") && k > p.i || t.kind == tOp && t.s == ":" && p.lang == java {
				sep = k
				break
			}
			if t.kind == tOp && t.s == ";" {
				break
			}
		}
		if sep > 0 {
			switch {
			case p.toks[sep-1].kind == tIdent:
				s.vars = &expr{op: xIdent, name: p.toks[sep-1].s, line: s.line}
			case p.toks[sep-1].kind == tOp && p.match[sep-1] >= 0:
				p.i = int(p.match[sep-1])
				if p.is("{") {
					s.vars = p.object()
				} else {
					s.vars = p.array()
				}
			}
			p.i = sep + 1
			p.noIn = save
			s.x = p.expr()
		} else {
			out := &expr{op: xArr, line: s.line}
			for p.i < end-1 {
				from := p.i
				if p.takeWord("let") || p.takeWord("var") || p.takeWord("const") {
					v := p.varStmt(s.line, true)
					out.args = append(out.args, v.x)
				} else if ls := (*stmt)(nil); p.lang == java || p.lang == cs {
					if ls = p.typedLocal(); ls != nil {
						out.args = append(out.args, ls.x)
					} else if !p.take(";") {
						out.args = append(out.args, p.expr())
					}
				} else if !p.take(";") {
					out.args = append(out.args, p.expr())
				}
				p.take(",")
				if p.i == from {
					p.i++
				}
			}
			s.x = out
		}
	}
	p.noIn = save
	p.i = end
}

func (p *parser) switchStmt(line int32) *stmt {
	s := p.mkStmt(sSwitch, line)
	s.x = p.parenExpr()
	if !p.is("{") {
		if p.lang == php && p.take(":") {
			s.body = p.phpColon("endswitch")
			p.takeWord("endswitch")
			p.take(";")
		}
		return s
	}
	end := p.closeOf(p.i)
	p.i++
	var cur *stmt
	for p.i < end-1 {
		from := p.i
		if p.word("case") || p.word("default") {
			def := p.word("default")
			p.i++
			c := p.mkStmt(sBlock, p.cur().line)
			if !def {
				save := p.noObj
				p.noObj = true
				c.x = p.bin(3)
				for p.take(",") {
					c.x = p.mk(xBin, "||", c.x, p.bin(3))
				}
				p.noObj = save
				if p.takeWord("when") {
					p.bin(3)
				}
			}
			arrow := p.is("->") || p.is("=>")
			if !p.take(":") && !p.take("->") && !p.take("=>") {
				p.take(";")
			}
			if cur != nil && len(cur.body) == 0 && !arrow && c.x != nil && cur.x != nil {
				c.x = p.mk(xBin, "||", cur.x, c.x) // case a: case b:
				s.more = s.more[:len(s.more)-1]
			}
			s.more = append(s.more, c)
			cur = c
			if arrow {
				c.body = p.block()
				p.take(";")
			}
			continue
		}
		if x := p.stmt(); x != nil {
			if cur != nil {
				cur.body = append(cur.body, x)
			} else {
				s.body = append(s.body, x)
			}
		}
		if p.i == from {
			p.i++
		}
	}
	p.i = end
	return s
}

// varStmt reads the declarators after const, let, var and val.
func (p *parser) varStmt(line int32, inFor bool) *stmt {
	s := p.mkStmt(sExpr, line)
	var all []*expr
	for {
		var target *expr
		switch {
		case p.is("{"):
			target = p.object()
		case p.is("["):
			target = p.array()
		case p.is("("): // Kotlin: val (a, b) = ...
			target = p.array()
			target.op = xArr
		default:
			t := p.next()
			target = &expr{op: xIdent, name: t.s, line: t.line}
			for p.lang == kt && p.take(".") { // extension property
				target.name = p.next().s
			}
		}
		p.take("!")
		typ := ""
		if p.take(":") {
			typ = p.declType()
		}
		var v *expr
		if p.take("=") || p.lang == kt && p.takeWord("by") {
			v = p.bin(1)
		} else {
			v = &expr{op: xNone, line: line}
		}
		if v.op == xLambda && target.op == xIdent && v.fn != nil {
			if v.fn.name == "" {
				v.fn.name = target.name
			}
			p.keep(v.fn)
		} else if target.op == xIdent {
			p.nameWrapped(target.name, v)
		}
		if typ != "" {
			v = &expr{op: xTyped, name: typ, x: v, line: line}
		}
		all = append(all, &expr{op: xAssign, name: "=", x: target, args: []*expr{v}, line: line})
		if !p.is(",") || p.lang == kt {
			break
		}
		p.i++
	}
	if len(all) == 1 {
		s.x = all[0]
	} else {
		s.x = &expr{op: xArr, args: all, line: line}
	}
	if !inFor {
		p.endStmt()
	}
	return s
}

// nameWrapped names a handler that is wrapped in a helper:
// const show = asyncHandler(async (req, res) => {...}).
func (p *parser) nameWrapped(name string, v *expr) {
	for d := 0; v != nil && v.op == xCall && d < 3; d++ {
		var next *expr
		for _, a := range v.args {
			if a == nil {
				continue
			}
			if a.op == xLambda && a.fn != nil {
				if a.fn.name == "" {
					a.fn.name = name
					p.keep(a.fn)
				}
				return
			}
			if a.op == xCall {
				next = a
			}
		}
		v = next
	}
}

// declType reads a type annotation up to "=", "," or the end of the
// statement.
func (p *parser) declType() string {
	var b strings.Builder
	for !p.eof() {
		t := p.cur()
		if t.kind == tOp {
			switch t.s {
			case "=", ";", ",", ")", "}", "]":
				return b.String()
			case "(", "[", "{":
				p.i = p.closeOf(p.i)
				continue
			case "<":
				if e := p.angles(p.i); e > 0 {
					for ; p.i < e; p.i++ {
						b.WriteString(p.cur().s)
					}
					continue
				}
			}
		}
		if t.nl && b.Len() > 0 && !(t.kind == tOp && (t.s == "|" || t.s == "&")) && (t.kind != tOp || t.s == "@") { // the next field may start with a decorator
			return b.String()
		}
		if t.kind == tIdent || t.kind == tOp && (t.s == "." || t.s == "|") {
			b.WriteString(t.s)
		}
		p.i++
	}
	return b.String()
}

func (p *parser) skipType() {
	for !p.eof() {
		t := p.cur()
		if p.take(";") {
			return
		}
		if m := int(p.match[p.i]); m > p.i {
			p.i = m + 1
			if n := p.cur(); n.nl && !(n.kind == tOp && (n.s == "|" || n.s == "&")) {
				return
			}
			continue
		}
		p.i++
		if n := p.cur(); n.nl && (n.kind == tIdent || n.kind == tOp && n.s == "@") && !(t.kind == tOp && (t.s == "|" || t.s == "&" || t.s == "=")) {
			return
		}
	}
}

// importStmt reads imports of JavaScript, Java and Kotlin.
func (p *parser) importStmt() {
	p.i++
	if p.lang != js {
		p.takeWord("static")
		var parts []string
		for p.cur().kind == tIdent || p.is(".") || p.is("*") {
			if t := p.next(); t.kind == tIdent {
				parts = append(parts, t.s)
				if t = p.cur(); t.nl {
					break
				}
			}
		}
		if n := len(parts); n > 0 {
			p.f.imports[parts[n-1]] = imp{strings.Join(parts, "."), parts[n-1]}
		}
		p.take(";")
		return
	}
	if p.word("type") && !p.isAt(1, ",") && p.peek(1).s != "from" {
		p.i++
	}
	type one struct{ local, name string }
	var names []one
	for !p.eof() && p.cur().kind != tStr && !p.is(";") {
		t := p.cur()
		switch {
		case t.kind == tIdent && t.s == "from":
			p.i++
		case t.kind == tIdent:
			names = append(names, one{t.s, "default"})
			p.i++
		case p.is("*"):
			p.i++
			p.takeWord("as")
			names = append(names, one{p.next().s, ""})
		case p.is("{"):
			end := p.closeOf(p.i)
			for p.i++; p.i < end-1; {
				n := p.next()
				if n.kind != tIdent && n.kind != tStr || n.s == "type" && p.cur().kind == tIdent {
					continue
				}
				o := one{n.s, n.s}
				if p.takeWord("as") {
					o.local = p.next().s
				}
				names = append(names, o)
			}
			p.i = end
		default:
			p.i++
		}
	}
	if p.cur().kind == tStr {
		mod := p.next().s
		for _, n := range names {
			p.f.imports[n.local] = imp{mod, n.name}
		}
		if len(names) == 0 {
			p.f.imports["$"+mod] = imp{mod, ""}
		}
	}
	p.endStmt()
}

func (p *parser) phpUse() {
	p.i++
	if p.word("function") || p.word("const") {
		p.i++
	}
	for !p.eof() && !p.is(";") {
		if p.is("{") || p.is(",") || p.is("}") || p.is("\\") {
			p.i++
			continue
		}
		t := p.next()
		if t.kind != tIdent {
			continue
		}
		local := t.s
		if p.takeWord("as") {
			local = p.next().s
		}
		p.f.imports[local] = imp{t.s, t.s}
	}
	p.take(";")
}

// export reads what follows "export".
func (p *parser) export(line int32) *stmt {
	switch {
	case p.is("{"):
		end := p.closeOf(p.i)
		p.i++
		type pair struct{ from, to string }
		var ps []pair
		for p.i < end-1 {
			t := p.next()
			if t.kind != tIdent {
				continue
			}
			to := t.s
			if p.takeWord("as") {
				to = p.next().s
			}
			ps = append(ps, pair{t.s, to})
		}
		p.i = end
		mod := ""
		if p.takeWord("from") && p.cur().kind == tStr {
			mod = p.next().s
		}
		for _, x := range ps {
			if mod != "" {
				local := "$re:" + x.to
				p.f.imports[local] = imp{mod, x.from}
				p.f.exports[x.to] = &expr{op: xIdent, name: local, line: line}
			} else {
				p.f.exports[x.to] = &expr{op: xIdent, name: x.from, line: line}
			}
		}
		p.endStmt()
		return nil
	case p.take("*"):
		if p.takeWord("as") {
			p.i++
		}
		if p.takeWord("from") && p.cur().kind == tStr {
			mod := p.next().s
			p.f.imports["$all:"+mod] = imp{mod, "*"}
		}
		p.endStmt()
		return nil
	case p.takeWord("default"), p.is("="):
		if p.take("=") {
			// export = x
		}
		if (p.word("class") || p.word("abstract")) && !p.isAt(1, "(") {
			s := p.declaration(nil)
			if n := len(p.f.classes); n > 0 {
				p.f.exports["default"] = &expr{op: xIdent, name: p.f.classes[n-1].name, line: line}
			}
			return s
		}
		x := p.expr()
		if x.op == xLambda && x.fn != nil {
			if x.fn.name == "" {
				x.fn.name = "default"
				p.keep(x.fn)
			}
			x.fn.exported = true
		} else {
			p.nameWrapped("default", x)
		}
		p.f.exports["default"] = x
		p.endStmt()
		return &stmt{kind: sExpr, x: x, line: line}
	case p.is("@"):
		return p.stmt()
	}
	before := len(p.f.classes)
	s := p.stmt()
	if len(p.f.classes) > before {
		n := p.f.classes[len(p.f.classes)-1].name
		p.f.exports[n] = &expr{op: xIdent, name: n, line: line}
	}
	if s == nil {
		return nil
	}
	mark := func(a *expr) {
		if a.op != xAssign {
			return
		}
		add := func(n string) { p.f.exports[n] = &expr{op: xIdent, name: n, line: line} }
		switch a.x.op {
		case xIdent:
			add(a.x.name)
			walk(a.args[0], func(e *expr) bool {
				if e.op == xLambda && e.fn != nil && e.fn.name == a.x.name {
					e.fn.exported = true
				}
				return true
			})
		case xObj:
			for _, m := range a.x.args {
				if m.op == xPair && len(m.args) > 0 && m.args[0].op == xIdent {
					add(m.args[0].name)
				}
			}
		}
	}
	switch {
	case s.kind == sFunc:
		s.fn.exported = true
		p.f.exports[s.fn.name] = &expr{op: xIdent, name: s.fn.name, line: line}
	case s.kind == sExpr && s.x != nil && s.x.op == xArr:
		for _, a := range s.x.args {
			mark(a)
		}
	case s.kind == sExpr && s.x != nil:
		mark(s.x)
	}
	return s
}
