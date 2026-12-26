// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package access

import "strings"

// parser reads tokens into the shared tree. It never fails: what it does
// not understand it steps over.
type parser struct {
	toks  []token
	match []int32 // index of the bracket that closes (or opens) this one
	i     int
	lang  lang
	f     *file
	fn    *fn
	depth int
	noDo  bool // Ruby: "do" belongs to the loop, not to a call
	noObj bool // "{" starts a block, not an object (Kotlin, C# switch)
	noIn  bool // JavaScript: "for (x in y)"
	ghost int  // > 0 while reading code inside a string: functions are not kept
	left  *int // how many statements and values may still be read
}

// step counts what is read. Broken or hostile code can make the parser read the
// same place again and again, so after far more steps than any real file takes
// it gives the file up (see readFile).
func (p *parser) step() {
	if *p.left--; *p.left < 0 {
		panic("too tangled")
	}
}

func newParser(lx *lexer, f *file) *parser {
	// The end is there twice, so that a bracket nobody closes reaches up to
	// the first one and closeOf still points behind it.
	toks := append(lx.toks, lx.toks[len(lx.toks)-1])
	left := 8*len(toks) + 10000 // real files take one step per token at most
	p := &parser{toks: toks, lang: lx.lang, f: f, match: make([]int32, len(toks)), left: &left}
	var open []int32
	for i := range p.toks {
		p.match[i] = -1
		if p.toks[i].kind != tOp {
			continue
		}
		switch p.toks[i].s {
		case "(", "[", "{":
			open = append(open, int32(i))
		case ")", "]", "}":
			want := map[string]string{")": "(", "]": "[", "}": "{"}[p.toks[i].s]
			for k := len(open) - 1; k >= 0 && k >= len(open)-4; k-- {
				if p.toks[open[k]].s == want {
					p.match[i], p.match[open[k]] = open[k], int32(i)
					open = open[:k]
					break
				}
			}
		}
	}
	return p
}

func (p *parser) cur() *token  { return p.peek(0) }
func (p *parser) next() *token { t := p.cur(); p.i++; return t }
func (p *parser) peek(n int) *token {
	if k := p.i + n; k >= 0 && k < len(p.toks) {
		return &p.toks[k]
	}
	return &p.toks[len(p.toks)-1]
}
func (p *parser) eof() bool          { return p.i >= len(p.toks)-2 }
func (p *parser) is(s string) bool   { t := p.cur(); return t.kind == tOp && t.s == s }
func (p *parser) word(s string) bool { t := p.cur(); return t.kind == tIdent && !t.v && t.s == s }
func (p *parser) isAt(n int, s string) bool {
	t := p.peek(n)
	return t.kind == tOp && t.s == s
}
func (p *parser) take(s string) bool {
	if p.is(s) {
		p.i++
		return true
	}
	return false
}
func (p *parser) takeWord(s string) bool {
	if p.word(s) {
		p.i++
		return true
	}
	return false
}
func (p *parser) skipNL() {
	for p.cur().kind == tNewline {
		p.i++
	}
}

// closeOf is the token after the bracket that closes the one at i.
func (p *parser) closeOf(i int) int {
	if i < len(p.match) && int(p.match[i]) > i {
		return int(p.match[i]) + 1
	}
	return len(p.toks) - 1
}

// binary operators and how tightly they bind.
var binPrec = map[string]int{
	"??": 3, "?:": 3, "||": 4, "or": 4, "xor": 4, "&&": 5, "and": 5,
	"==": 7, "!=": 7, "===": 7, "!==": 7, "<=>": 7, "=~": 7, "!~": 7, "<": 7, ">": 7, "<=": 7, ">=": 7, "in": 7, "is": 7, "instanceof": 7, "not": 7, "notin": 7,
	"|": 8, "^": 8, "&": 8, "..": 8, "...": 8, "until": 8, "<<": 9, "+": 9, "-": 9, ".": 9, "*": 10, "/": 10, "%": 10, "//": 10, "**": 11, "@": 10,
}

var assignOps = map[string]bool{"=": true, "+=": true, "-=": true, "*=": true, "/=": true, ".=": true, "%=": true, "??=": true, "||=": true, "&&=": true, "|=": true, "&=": true, "^=": true, ":=": true, "**=": true, "<<=": true}

func (p *parser) mk(o op, name string, x *expr, args ...*expr) *expr {
	e := &expr{op: o, name: name, x: x, args: args, line: p.cur().line}
	if x != nil {
		e.line = x.line
	}
	return e
}

func (p *parser) expr() *expr { return p.bin(0) }

// bin reads an expression whose operators bind at least as tightly as min.
func (p *parser) bin(min int) *expr {
	p.step()
	if p.depth > 300 {
		p.i++
		return &expr{op: xNone}
	}
	p.depth++
	defer func() { p.depth-- }()
	l := p.unary()
	for n := 0; ; n++ {
		if n == maxChain {
			l = &expr{op: xNone, line: l.line} // generated text: forget what came before
			n = 0
		}
		t := p.cur()
		if t.kind == tNewline && p.lang == rb && p.rubyContinues() {
			l = p.postfix(l)
			continue
		}
		if t.kind == tNewline || t.kind == tEOF {
			return l
		}
		if t.kind == tOp && assignOps[t.s] {
			if min > 1 && !(l.op == xIdent || l.op == xMember || l.op == xIndex || l.op == xUn) || p.lang == py && t.s != ":=" {
				return l
			}
			p.i++
			p.skipNL()
			r := p.bin(1)
			if p.lang == rb && p.is(",") && t.s == "=" && min == 0 && len(p.f.path) > 0 && l.op == xArr {
				var more []*expr
				for p.take(",") {
					more = append(more, p.bin(1))
				}
				r = p.mk(xArr, "", nil, append([]*expr{r}, more...)...)
			}
			l = p.mk(xAssign, t.s, l, r)
			continue
		}
		if t.kind == tOp && t.s == "?" && p.lang != py {
			if min > 2 {
				return l
			}
			p.i++
			p.skipNL()
			save := p.noIn
			p.noIn = false
			a := p.bin(1)
			p.noIn = save
			p.skipNL()
			if !p.take(":") && !p.is(":") {
				// Not a ternary after all (an optional type mark).
				l = p.mk(xCond, "", l, a, &expr{op: xNone})
				continue
			}
			p.skipNL()
			b := p.bin(1)
			l = p.mk(xCond, "", l, a, b)
			continue
		}
		o, n := p.binOp()
		if o == "" {
			if p.lang == py && min <= 2 && p.word("if") && t.kind == tIdent {
				p.i++
				c := p.bin(3)
				var alt *expr
				if p.takeWord("else") {
					alt = p.bin(2)
				}
				if alt == nil {
					// "x for x in y if c" is read by the comprehension.
					return l
				}
				l = p.mk(xCond, "", c, l, alt)
				continue
			}
			return l
		}
		prec := binPrec[o]
		if prec < min {
			return l
		}
		p.i += n
		p.skipNL()
		switch o {
		case "is", "instanceof":
			if p.lang != py {
				l = p.typeTest(l, o)
				continue
			}
			if p.takeWord("not") {
				o = "!="
			} else {
				o = "=="
			}
		case "not", "notin":
			o = "notin"
		case "<=>":
			if p.lang == php || p.lang == rb {
				o = "-"
			}
		}
		if t.nl && p.lang == js && o == "<" {
			return l
		}
		r := p.bin(prec + 1)
		l = p.mk(xBin, o, l, r)
	}
}

// binOp returns the binary operator at the current token and how many
// tokens it takes.
func (p *parser) binOp() (string, int) {
	t := p.cur()
	switch t.kind {
	case tIdent:
		if t.v {
			return "", 0
		}
		switch t.s {
		case "in":
			if (p.lang == js || p.lang == cs) && p.noIn {
				return "", 0
			}
			if p.lang == php || p.lang == rb || p.lang == java {
				return "", 0
			}
			return "in", 1
		case "is":
			if p.lang == py || p.lang == cs || p.lang == kt {
				return "is", 1
			}
		case "instanceof":
			return "instanceof", 1
		case "and", "or":
			if p.lang == py || p.lang == php || p.lang == rb || p.lang == cs {
				return t.s, 1
			}
		case "not":
			if n := p.peek(1); p.lang == py && n.kind == tIdent && n.s == "in" {
				return "notin", 2
			}
		case "until":
			if p.lang == kt {
				return "until", 1
			}
		}
	case tOp:
		switch t.s {
		case ".":
			if p.lang == php {
				return ".", 1
			}
			return "", 0
		case "!":
			// Kotlin "!in" and "!is".
			if n := p.peek(1); p.lang == kt && n.kind == tIdent && !n.sp && (n.s == "in" || n.s == "is") {
				if n.s == "in" {
					return "notin", 2
				}
				return "is", 2
			}
			return "", 0
		case "@":
			if p.lang != py {
				return "", 0
			}
		}
		if _, ok := binPrec[t.s]; ok {
			return t.s, 1
		}
	}
	return "", 0
}

// typeTest reads the type after "is" and "instanceof".
func (p *parser) typeTest(l *expr, o string) *expr {
	if p.lang == cs || p.lang == kt {
		if p.takeWord("not") {
			o = "isnot"
		}
		if p.word("null") {
			p.i++
			n := &expr{op: xConst, name: "null", line: l.line}
			if o == "isnot" {
				return p.mk(xBin, "!=", l, n)
			}
			return p.mk(xBin, "==", l, n)
		}
		if p.is("{") {
			p.i = p.closeOf(p.i)
			if t := p.cur(); t.kind == tIdent && !t.nl && t.s != "and" && t.s != "or" && t.s != "when" { // x is { } order
				p.i++
				if o == "is" {
					return p.mk(xAssign, "=", &expr{op: xIdent, name: t.s, line: t.line}, l)
				}
			}
			return p.mk(xBin, "!=", l, &expr{op: xConst, name: "null", line: l.line})
		}
		if k := p.cur().kind; k == tStr || k == tNum || k == tIdent && (p.cur().s == "true" || p.cur().s == "false") {
			r := p.bin(9)
			for p.takeWord("or") {
				r = p.mk(xBin, "||", r, p.bin(9))
			}
			return p.mk(xBin, "==", l, r)
		}
	}
	typ := p.typeName()
	if p.lang == js && o == "instanceof" {
		return p.mk(xBin, o, l, &expr{op: xIdent, name: lastName(typ), line: l.line})
	}
	e := p.mk(xTyped, typ, l)
	// C# and Java patterns bind a name: "x is Order o".
	if t := p.cur(); (p.lang == cs || p.lang == java) && t.kind == tIdent && !t.nl && t.s != "and" && t.s != "or" && t.s != "when" {
		p.i++
		return p.mk(xAssign, "=", &expr{op: xIdent, name: t.s, line: t.line}, e)
	}
	return e
}

// typeName reads a type such as List<Order>[]? and returns its text.
func (p *parser) typeName() string {
	var b strings.Builder
	for {
		t := p.cur()
		if t.kind == tStr {
			p.i++
			break
		}
		if p.is("(") || p.is("{") {
			p.i = p.closeOf(p.i)
			break
		}
		if t.kind != tIdent {
			break
		}
		b.WriteString(t.s)
		p.i++
		if p.is("<") {
			end := p.angles(p.i)
			if end < 0 {
				break
			}
			for ; p.i < end; p.i++ {
				b.WriteString(p.cur().s)
			}
		}
		for p.is("[") && p.isAt(1, "]") {
			p.i += 2
			b.WriteString("[]")
		}
		if p.is("?") && p.lang != js && (p.isAt(1, ")") || p.isAt(1, ",") || p.isAt(1, ";") || p.isAt(1, "=") || p.isAt(1, "{") || p.peek(1).kind == tIdent && p.lang != cs) {
			p.i++
		}
		if !p.is(".") && !p.is("|") && !p.is("&") || p.lang == php && p.is(".") {
			break
		}
		if p.isAt(1, "class") {
			break
		}
		b.WriteString(p.next().s)
	}
	return b.String()
}

// angles returns the index after the ">" that closes the "<" at i, or -1
// when this is not a list of types.
func (p *parser) angles(i int) int {
	d := 0
	for k := i; k < len(p.toks) && k < i+80; k++ {
		t := &p.toks[k]
		switch t.kind {
		case tIdent, tStr, tNum:
			continue
		case tNewline:
			return -1
		case tOp:
			switch t.s {
			case "<":
				d++
			case ">":
				if d--; d == 0 {
					return k + 1
				}
			case ">=":
				return -1
			case ",", ".", "?", "|", "&", ":", "*", "=>", ";", "@", "=", "..", "-":
			case "(", "[", "{":
				if m := int(p.match[k]); m > k {
					k = m
				}
			default:
				return -1
			}
		default:
			return -1
		}
	}
	return -1
}

func (p *parser) unary() *expr {
	t := p.cur()
	p.step()
	if t.kind == tOp {
		switch t.s {
		case "!", "-", "+", "~", "&", "*", "++", "--", "@", "...", "**", "..", "^":
			if t.s == "@" && p.lang != php {
				p.annotation()
				return p.unary()
			}
			p.i++
			if t.s == "..." || (t.s == "*" || t.s == "**" || t.s == "..") && p.lang != php {
				return p.mk(xSpread, "", p.unary())
			}
			x := p.unary()
			if t.s == "@" || t.s == "+" {
				return x
			}
			if t.s == "&" && p.lang == rb && x.op == xStr {
				// "&:name" calls that method on each item.
				return x
			}
			return &expr{op: xUn, name: t.s, x: x, line: t.line}
		}
	}
	if t.kind == tIdent && !t.v {
		switch t.s {
		case "not":
			if p.lang == py || p.lang == rb {
				p.i++
				return &expr{op: xUn, name: "!", x: p.bin(6), line: t.line}
			}
		case "await":
			if p.lang == js || p.lang == py || p.lang == cs {
				p.i++
				if p.word("using") || p.word("foreach") {
					return p.unary()
				}
				return &expr{op: xUn, name: "await", x: p.unary(), line: t.line}
			}
		case "typeof", "void", "delete", "defined?", "clone", "yield", "print", "ref", "out", "checked", "unset", "sizeof", "nameof":
			if n := p.peek(1); n.kind == tOp && (n.s == "." || n.s == "=" || n.s == "," || n.s == ")" || n.s == ":" || n.s == ";" || n.s == "(" && t.s != "typeof" && t.s != "print" && t.s != "yield" && t.s != "delete") {
				break
			}
			if (t.s == "ref" || t.s == "out") && p.lang != cs || t.s == "clone" && p.lang != php || t.s == "delete" && p.lang != js || t.s == "print" && p.lang != php || t.s == "checked" {
				break
			}
			p.i++
			if t.s == "yield" && (p.cur().nl || p.cur().kind == tNewline || p.is(")") || p.is("]")) {
				return &expr{op: xNone, line: t.line}
			}
			if t.s == "yield" {
				p.takeWord("from")
				p.takeWord("return")
			}
			if t.s == "out" && (p.word("var") || p.peek(1).kind == tIdent) {
				p.i++
			}
			return &expr{op: xUn, name: t.s, x: p.unary(), line: t.line}
		case "return", "continue", "break":
			if p.lang == kt { // val user = users.find(id) ?: return notFound()
				p.i++
				if p.take("@") {
					p.i++
				}
				x := &expr{op: xCall, x: &expr{op: xIdent, name: "$" + t.s, line: t.line}, line: t.line}
				if t.s == "return" && !p.cur().nl && !p.is(";") && !p.is("}") && !p.is(")") && !p.is(",") {
					x.args = []*expr{p.expr()}
				}
				return x
			}
		case "throw":
			if p.lang == js || p.lang == php || p.lang == cs || p.lang == kt {
				p.i++
				return &expr{op: xCall, x: &expr{op: xIdent, name: "$throw", line: t.line}, args: []*expr{p.expr()}, line: t.line}
			}
		}
	}
	return p.postfix(p.primary())
}

// annotation steps over @Name(...) and returns it.
func (p *parser) annotation() *deco {
	d := &deco{line: p.cur().line}
	p.take("@")
	for p.cur().kind == tIdent {
		d.name = p.next().s
		if p.is(":") && p.lang == kt && p.peek(1).kind == tIdent && !p.peek(1).sp {
			p.i++ // @field:NotNull
			continue
		}
		if !p.take(".") {
			break
		}
	}
	if p.is("(") && (!p.cur().nl || p.lang == js) {
		d.args = p.args()
	}
	return d
}

// args reads "( a, b, name: c )".
func (p *parser) args() []*expr {
	open := p.i
	end := p.closeOf(open) - 1
	p.i++
	save, saveDo, saveObj := p.noIn, p.noDo, p.noObj
	p.noIn, p.noDo, p.noObj = false, false, false
	var out []*expr
	for p.i < end {
		from := p.i
		p.skipNL()
		if p.i >= end {
			break
		}
		if p.take(",") || p.take(";") {
			continue
		}
		out = append(out, p.argument())
		if p.i == from {
			p.i++
		}
		if p.i < end && !p.is(",") {
			// Something the parser does not know: go to the next comma.
			for p.i < end && !p.is(",") {
				if m := int(p.match[p.i]); m > p.i {
					p.i = m
				}
				p.i++
			}
		}
	}
	p.i = end
	if p.is(")") || p.is("]") {
		p.i++
	}
	p.noIn, p.noDo, p.noObj = save, saveDo, saveObj
	return out
}

func (p *parser) argument() *expr {
	t := p.cur()
	n := p.peek(1)
	named := t.kind == tIdent && !t.v && n.kind == tOp
	switch p.lang {
	case py, kt:
		if named && n.s == "=" {
			p.i += 2
			return p.mk(xNamed, t.s, nil, p.bin(1))
		}
	case php, cs:
		if named && n.s == ":" {
			p.i += 2
			return p.mk(xNamed, t.s, nil, p.bin(1))
		}
	case java:
		if named && n.s == "=" { // annotation members
			p.i += 2
			return p.mk(xNamed, t.s, nil, p.bin(1))
		}
	case rb:
		if (named || t.kind == tStr && n.kind == tOp) && n.s == ":" && !n.sp {
			p.i += 2
			p.skipNL()
			if p.is(",") || p.is(")") || p.is("]") {
				return p.mk(xNamed, t.s, nil, &expr{op: xIdent, name: t.s, line: t.line})
			}
			return p.mk(xNamed, t.s, nil, p.bin(1))
		}
	}
	if p.lang == cs && t.kind == tIdent && (t.s == "ref" || t.s == "out" || t.s == "in") && n.kind == tIdent {
		p.i++
		if p.peek(1).kind == tIdent {
			p.i++
		}
	}
	if p.lang == cs && named && n.s == "=" { // [Authorize(Roles = "x")]
		p.i += 2
		return p.mk(xNamed, t.s, nil, p.bin(1))
	}
	e := p.bin(1)
	switch {
	case p.lang == php && p.is("=>"), p.lang == rb && p.is("=>"):
		p.i++
		p.skipNL()
		v := p.bin(1)
		pr := p.mk(xPair, "", e, v)
		if s, ok := e.str(); ok {
			pr.name = s
		} else if e.op == xNum {
			pr.name = e.name
		}
		if p.lang == rb {
			pr.op = xNamed
		}
		return pr
	case p.lang == py && p.word("for"), p.lang == py && p.word("async") && p.peek(1).s == "for":
		return p.comprehension(e)
	}
	return e
}

func (p *parser) comprehension(el *expr) *expr {
	p.takeWord("async")
	out := p.mk(xFor, "", el)
	for p.word("for") || p.word("if") || p.word("async") {
		p.takeWord("async")
		if p.takeWord("if") {
			out.args = append(out.args, p.bin(3))
			continue
		}
		p.i++
		v := p.bin(9)
		for p.take(",") {
			v = p.mk(xArr, "", nil, v, p.bin(9))
		}
		p.takeWord("in")
		it := p.bin(3)
		out.args = append(out.args, p.mk(xNamed, dotted(v), v, it))
	}
	return out
}

func (p *parser) primary() *expr {
	t := p.cur()
	switch t.kind {
	case tStr:
		p.i++
		e := &expr{op: xStr, name: t.s, line: t.line}
		for _, h := range t.holes {
			e.args = append(e.args, p.inner(h))
		}
		// "a" "b" is one string in Python.
		for p.lang == py && p.cur().kind == tStr {
			n := p.next()
			e.name += n.s
			for _, h := range n.holes {
				e.args = append(e.args, p.inner(h))
			}
		}
		return e
	case tSym:
		p.i++
		return &expr{op: xStr, name: t.s, line: t.line}
	case tNum:
		p.i++
		return &expr{op: xNum, name: t.s, line: t.line}
	case tRegex:
		p.i++
		return &expr{op: xStr, name: t.s, line: t.line}
	case tIdent:
		return p.identifier()
	case tOp:
		switch t.s {
		case "(":
			return p.paren()
		case "[":
			if p.lang == cs && p.isAttribute() {
				p.i = p.closeOf(p.i)
				return p.unary()
			}
			return p.array()
		case "{":
			switch p.lang {
			case kt:
				return p.ktLambda()
			case java:
				p.i++
				e := p.mk(xArr, "", nil)
				p.list("}", &e.args)
				return e
			}
			return p.object()
		case "<":
			if p.lang == js {
				if end := p.angles(p.i); end > 0 && end < len(p.toks) {
					// <T>(a: T) => ..., <any>value
					if n := &p.toks[end]; n.kind == tOp && n.s == "(" && p.isArrow(end) || strings.HasSuffix(p.f.path, "ts") && (n.kind == tIdent || n.kind == tOp && (n.s == "(" || n.s == "{" || n.s == "[")) {
						p.i = end
						return p.unary()
					}
				}
				if e := p.markup(); e != nil {
					return e
				}
			}
		case "#":
			if p.lang == php && p.isAt(1, "[") {
				p.i = p.closeOf(p.i + 1)
				return p.unary()
			}
		case "->":
			if p.lang == rb {
				return p.rubyLambda()
			}
		case "::":
			p.i++
			return p.primary()
		case ";", ")", "]", "}", ",":
			return &expr{op: xNone, line: t.line}
		}
	}
	if t.kind == tOp {
		p.i++
	}
	return &expr{op: xNone, line: t.line}
}

// inner parses the code inside a string.
func (p *parser) inner(h hole) *expr {
	if h.src == "" || len(h.src) > 4000 {
		return &expr{op: xNone, line: h.line}
	}
	src := h.src
	l := p.lang
	lx := &lexer{src: src, lang: l, line: h.line, docs: map[int32]string{}, indent: []int{0}}
	lx.run()
	lx.add(tEOF, "")
	q := newParser(lx, p.f)
	q.fn, q.depth, q.left = p.fn, p.depth+10, p.left
	e := q.expr()
	return e
}

func (p *parser) list(end string, out *[]*expr) {
	for !p.eof() && !p.is(end) {
		from := p.i
		p.skipNL()
		if p.take(",") || p.is(end) {
			continue
		}
		*out = append(*out, p.argument())
		if p.i == from {
			p.i++
		}
	}
	p.take(end)
}

func (p *parser) array() *expr {
	t := p.cur()
	end := p.closeOf(p.i)
	p.i++
	saveIn, saveDo, saveObj := p.noIn, p.noDo, p.noObj
	p.noIn, p.noDo, p.noObj = false, false, false
	e := &expr{op: xArr, line: t.line}
	for p.i < end-1 {
		from := p.i
		p.skipNL()
		if p.i >= end-1 {
			break
		}
		if p.take(",") {
			continue
		}
		e.args = append(e.args, p.argument())
		if p.i == from {
			p.i++
		}
	}
	p.i = end
	p.noIn, p.noDo, p.noObj = saveIn, saveDo, saveObj
	return e
}

// object reads { a: 1, b, ...c, d() {}, "e": 2 } and Python's {a: 1}.
func (p *parser) object() *expr {
	t := p.cur()
	end := p.closeOf(p.i)
	p.i++
	saveIn, saveDo, saveObj := p.noIn, p.noDo, p.noObj
	p.noIn, p.noDo, p.noObj = false, false, false
	e := &expr{op: xObj, line: t.line}
	for p.i < end-1 {
		from := p.i
		p.skipNL()
		if p.i >= end-1 {
			break
		}
		if p.take(",") || p.take(";") {
			continue
		}
		e.args = append(e.args, p.member())
		if p.i == from {
			p.i++
		}
	}
	p.i = end
	p.noIn, p.noDo, p.noObj = saveIn, saveDo, saveObj
	return e
}

func (p *parser) member() *expr {
	t := p.cur()
	if p.is("...") || p.is("**") {
		p.i++
		return p.mk(xSpread, "", p.bin(1))
	}
	if p.lang == js {
		// Methods: name(a) {}, async name() {}, get name() {}, *name() {}.
		k := 0
		for {
			x := p.peek(k)
			if x.kind == tIdent && (x.s == "async" || x.s == "get" || x.s == "set") && (p.peek(k+1).kind == tIdent || p.peek(k+1).kind == tStr || p.isAt(k+1, "*") || p.isAt(k+1, "[")) {
				k++
				continue
			}
			if x.kind == tOp && x.s == "*" {
				k++
				continue
			}
			break
		}
		x := p.peek(k)
		if (x.kind == tIdent || x.kind == tStr) && (p.isAt(k+1, "(") || p.isAt(k+1, "<")) {
			p.i += k + 1
			f := p.function(x.s, x.line)
			f.lambda = true
			p.keep(f)
			return &expr{op: xPair, name: x.s, line: x.line, args: []*expr{{op: xLambda, fn: f, line: x.line}}}
		}
		if t.kind == tIdent && (p.isAt(1, ",") || p.isAt(1, "}")) {
			p.i++
			return &expr{op: xPair, name: t.s, line: t.line, args: []*expr{{op: xIdent, name: t.s, line: t.line}}}
		}
		if t.kind == tIdent && p.isAt(1, "=") { // { a = 1 } in a pattern
			p.i += 2
			d := p.bin(1)
			return &expr{op: xPair, name: t.s, line: t.line, args: []*expr{{op: xIdent, name: t.s, line: t.line}, d}}
		}
	}
	if (t.kind == tIdent && !t.v || t.kind == tStr && len(t.holes) == 0 || t.kind == tNum || t.kind == tSym) && p.isAt(1, ":") {
		p.i += 2
		p.skipNL()
		if p.lang == rb && (p.is(",") || p.is("}")) {
			return &expr{op: xPair, name: t.s, line: t.line, args: []*expr{{op: xIdent, name: t.s, line: t.line}}}
		}
		v := p.bin(1)
		e := &expr{op: xPair, name: t.s, line: t.line, args: []*expr{v}}
		if v.op == xLambda && v.fn.name == "" {
			v.fn.name = t.s
			p.keep(v.fn)
		}
		if p.lang == py && t.kind == tIdent {
			e.name, e.x = "", &expr{op: xIdent, name: t.s, line: t.line}
			if p.word("for") {
				return p.comprehension(e)
			}
		}
		return e
	}
	k := p.bin(1)
	if p.take(":") || p.take("=>") {
		p.skipNL()
		v := p.bin(1)
		e := p.mk(xPair, "", k, v)
		if k.op == xArr && len(k.args) == 1 { // [computed]: v
			e.x = k.args[0]
		}
		if s, ok := e.x.str(); ok && len(e.x.args) == 0 {
			e.name = s
		}
		if p.word("for") && p.lang == py {
			return p.comprehension(e)
		}
		return e
	}
	if p.lang == cs && k.op == xAssign && k.x.op == xIdent { // new X { A = 1 }
		return &expr{op: xPair, name: k.x.name, line: k.line, args: k.args}
	}
	if p.lang == py && p.word("for") {
		return p.comprehension(k)
	}
	return k
}

// keep records a function so that calls to its name find it.
func (p *parser) keep(f *fn) {
	if f == nil || f.name == "" {
		return
	}
	for i := len(p.f.funcs) - 1; i >= 0 && i >= len(p.f.funcs)-3; i-- {
		if p.f.funcs[i] == f {
			return
		}
	}
	p.f.funcs = append(p.f.funcs, f)
}

var constWords = map[string]string{"true": "true", "false": "false", "null": "null", "nil": "null", "None": "null", "True": "true", "False": "false", "undefined": "null", "TRUE": "true", "FALSE": "false", "NULL": "null", "nullptr": "null"}

func (p *parser) identifier() *expr {
	t := p.next()
	id := &expr{op: xIdent, name: t.s, line: t.line}
	if t.v {
		if p.lang == rb { // @order is a field of the object
			return &expr{op: xMember, x: &expr{op: xIdent, name: "this", line: t.line}, name: t.s, line: t.line}
		}
		return id
	}
	if c, ok := constWords[t.s]; ok {
		return &expr{op: xConst, name: c, line: t.line}
	}
	// name => body, name -> body
	if p.lang == js && p.is("=>") || p.lang == cs && p.is("=>") || p.lang == java && p.is("->") {
		return p.arrow([]param{{name: t.s}}, t.line)
	}
	switch t.s {
	case "async":
		if p.lang == js || p.lang == cs {
			if p.word("function") || p.is("(") && p.isArrow(p.i) || p.cur().kind == tIdent && (p.isAt(1, "=>")) || p.is("<") {
				return p.primary()
			}
		}
	case "function":
		if p.lang == js || p.lang == php {
			name := ""
			p.take("*")
			p.take("&")
			if p.cur().kind == tIdent {
				name = p.next().s
			}
			f := p.function(name, t.line)
			f.lambda = true
			p.keep(f)
			return &expr{op: xLambda, fn: f, line: t.line}
		}
	case "fn":
		if p.lang == php && p.is("(") {
			ps := p.params()
			if p.take(":") {
				p.typeName()
			}
			return p.arrow(ps, t.line)
		}
	case "static":
		if p.lang == php && (p.word("function") || p.word("fn")) {
			return p.primary()
		}
	case "delegate":
		if p.lang == cs && (p.is("(") || p.is("{")) {
			f := p.function("", t.line)
			f.lambda = true
			return &expr{op: xLambda, fn: f, line: t.line}
		}
	case "lambda":
		if p.lang == py {
			ps := p.pyLambdaParams()
			body := p.bin(1)
			return &expr{op: xLambda, line: t.line, fn: &fn{file: p.f, params: ps, line: t.line, end: p.cur().line, lambda: true, outer: p.fn,
				body: []*stmt{{kind: sReturn, x: body, line: t.line}}}}
		}
	case "new":
		return p.newExpr(t)
	case "class":
		if p.lang == js && (p.is("{") || p.cur().kind == tIdent) {
			c := p.class(nil, t.line)
			if c != nil {
				return &expr{op: xIdent, name: c.name, line: t.line}
			}
			return id
		}
	case "if", "unless", "case", "begin", "while", "def", "do":
		if p.lang == rb {
			p.i--
			s := p.rubyStmt()
			return p.stmtExpr(s, t.line)
		}
		if p.lang == kt && t.s == "if" {
			return p.ktIf(t.line)
		}
	case "when", "switch", "match":
		if p.lang == kt && t.s == "when" || p.lang == java && t.s == "switch" && p.is("(") || p.lang == php && t.s == "match" && p.is("(") {
			return p.whenExpr(t.line)
		}
	case "try":
		if p.lang == kt {
			p.i--
			return p.stmtExpr(p.stmt(), t.line)
		}
	case "object":
		if p.lang == kt && (p.is(":") || p.is("{")) {
			for !p.eof() && !p.is("{") {
				p.i++
			}
			p.i = p.closeOf(p.i)
			return &expr{op: xNone, line: t.line}
		}
	case "exit", "die":
		if p.lang == php {
			e := &expr{op: xCall, x: id, line: t.line}
			if p.is("(") {
				e.args = p.args()
			}
			return e
		}
	case "array", "Array", "ARRAY":
		if p.lang == php && p.is("(") { // array('a' => 1), the older way to write ['a' => 1]
			return p.array()
		}
	case "include", "include_once", "require", "require_once", "echo":
		if p.lang == php {
			e := &expr{op: xCall, x: id, line: t.line}
			for {
				e.args = append(e.args, p.bin(1))
				if t.s != "echo" || !p.take(",") {
					break
				}
			}
			return e
		}
	case "from", "select":
		// C# query syntax: from o in db.Orders where o.Id == id select o
		if p.lang == cs && t.s == "from" && p.cur().kind == tIdent && (p.peek(1).s == "in" || p.peek(2).s == "in") {
			return p.linq(t.line)
		}
	}
	return id
}

// stmtExpr turns a statement used as a value into a function called on the
// spot, so its conditions are still seen.
func (p *parser) stmtExpr(s *stmt, line int32) *expr {
	if s == nil {
		return &expr{op: xNone, line: line}
	}
	if s.kind == sExpr && s.x != nil {
		return s.x
	}
	f := &fn{file: p.f, line: line, end: p.cur().line, lambda: true, outer: p.fn, body: []*stmt{s}}
	return &expr{op: xCall, line: line, name: "$inline", x: &expr{op: xLambda, fn: f, line: line}}
}

func (p *parser) ktIf(line int32) *expr {
	c := p.parenExpr()
	a := p.ktBranch()
	var b *expr
	if p.takeWord("else") {
		b = p.ktBranch()
	} else {
		b = &expr{op: xNone, line: line}
	}
	return &expr{op: xCond, x: c, args: []*expr{a, b}, line: line}
}

func (p *parser) ktBranch() *expr {
	line := p.cur().line
	if p.is("{") {
		return p.stmtExpr(&stmt{kind: sBlock, line: line, body: p.block()}, line)
	}
	if p.word("return") {
		return p.stmtExpr(p.stmt(), line)
	}
	return p.bin(1)
}

func (p *parser) parenExpr() *expr {
	if !p.is("(") {
		return p.bin(1)
	}
	end := p.closeOf(p.i)
	p.i++
	saveIn, saveObj := p.noIn, p.noObj
	p.noIn, p.noObj = false, false
	e := p.expr()
	for p.i < end-1 && (p.take(",") || p.take(";")) {
		e = p.mk(xArr, "", nil, e, p.expr())
	}
	p.i = end
	p.noIn, p.noObj = saveIn, saveObj
	return e
}

// whenExpr reads Kotlin's when, Java's and PHP's match as nested choices.
func (p *parser) whenExpr(line int32) *expr {
	var subj *expr
	if p.is("(") {
		subj = p.parenExpr()
	}
	if !p.is("{") {
		return &expr{op: xNone, line: line}
	}
	end := p.closeOf(p.i)
	p.i++
	var conds, vals []*expr
	for p.i < end-1 {
		from := p.i
		var c *expr
		p.takeWord("case")
		if p.takeWord("else") || p.takeWord("default") {
			c = &expr{op: xConst, name: "true", line: line}
		} else {
			for p.i < end-1 && !p.is("->") && !p.is("=>") && !p.is(":") {
				var one *expr
				if t := p.cur(); t.kind == tIdent && p.isAt(1, "->") { // case B -> ...: not a lambda
					one = &expr{op: xIdent, name: t.s, line: t.line}
					p.i++
				} else {
					one = p.bin(3)
				}
				if p.lang == java && p.cur().kind == tIdent && p.isAt(1, "->") { // case Closed c ->
					p.i++
				}
				if subj != nil {
					one = p.mk(xBin, "==", subj, one)
				}
				if c == nil {
					c = one
				} else {
					c = p.mk(xBin, "||", c, one)
				}
				if !p.take(",") {
					break
				}
			}
		}
		if p.take("->") || p.take("=>") || p.take(":") {
			conds = append(conds, c)
			vals = append(vals, p.ktBranch())
		}
		p.take(",")
		p.take(";")
		if p.i == from {
			p.i++
		}
	}
	p.i = end
	out := &expr{op: xNone, line: line}
	for i := len(conds) - 1; i >= 0; i-- {
		out = &expr{op: xCond, x: conds[i], args: []*expr{vals[i], out}, line: line}
	}
	return out
}

func (p *parser) linq(line int32) *expr {
	if p.peek(2).s == "in" {
		p.i++
	}
	name := p.next().s
	p.takeWord("in")
	src := p.bin(1)
	out := src
	for {
		t := p.cur()
		if t.kind != tIdent {
			return out
		}
		switch t.s {
		case "where":
			p.i++
			c := p.bin(1)
			f := &fn{file: p.f, params: []param{{name: name}}, line: t.line, end: t.line, lambda: true, outer: p.fn, body: []*stmt{{kind: sReturn, x: c, line: t.line}}}
			out = &expr{op: xCall, line: line, x: &expr{op: xMember, x: out, name: "Where", line: line}, args: []*expr{{op: xLambda, fn: f, line: t.line}}}
		case "select", "orderby", "group", "into", "on", "equals", "by", "ascending", "descending", "let":
			p.i++
			if t.s != "ascending" && t.s != "descending" {
				p.bin(1)
			}
		case "join", "from":
			p.i++
			p.next()
			p.takeWord("in")
			p.bin(1)
		default:
			return out
		}
	}
}

func (p *parser) newExpr(t *token) *expr {
	if p.lang == js && p.is(".") { // new.target
		return &expr{op: xIdent, name: "new", line: t.line}
	}
	if p.lang == php && p.word("class") {
		p.i++
		if p.is("(") {
			p.args()
		}
		p.class(nil, t.line)
		return &expr{op: xNone, line: t.line}
	}
	if p.lang == cs && (p.is("(") || p.is("{") || p.is("[")) {
		e := &expr{op: xNew, line: t.line, x: &expr{op: xIdent, name: "", line: t.line}}
		if p.is("[") {
			p.i = p.closeOf(p.i)
		}
		if p.is("(") {
			e.args = p.args()
		}
		if p.is("{") {
			e.args = append(e.args, p.object())
		}
		return e
	}
	var x *expr
	if p.is("(") {
		x = p.parenExpr()
	} else {
		x = &expr{op: xIdent, name: p.cur().s, line: t.line}
		p.i++
		for p.is(".") || p.is("::") || p.is("->") {
			p.i++
			x = &expr{op: xMember, x: x, name: p.next().s, line: t.line}
		}
	}
	if p.is("<") {
		if end := p.angles(p.i); end > 0 {
			p.i = end
		}
	}
	e := &expr{op: xNew, x: x, line: t.line}
	for p.is("[") && p.lang != js {
		p.i = p.closeOf(p.i)
	}
	if p.is("(") {
		e.args = p.args()
	}
	if p.is("{") && p.lang == cs && !p.noObj {
		e.args = append(e.args, p.object())
	} else if p.is("{") && p.lang == java {
		c := &class{name: "", bases: []string{lastName(dotted(x))}, file: p.f, line: t.line}
		p.classBody(c)
		if len(c.funcs) == 1 { // an anonymous class with one method acts as a function
			e.args = append(e.args, &expr{op: xLambda, fn: c.funcs[0], line: t.line})
		}
	}
	return e
}

func lastName(s string) string {
	if i := strings.LastIndexByte(s, '.'); i >= 0 {
		return s[i+1:]
	}
	return s
}

// isArrow reports whether the "(" at i starts the parameters of an arrow
// function.
func (p *parser) isArrow(i int) bool {
	k := p.closeOf(i)
	if k >= len(p.toks) {
		return false
	}
	t := &p.toks[k]
	if t.kind != tOp {
		return false
	}
	switch p.lang {
	case js:
		if t.s == "=>" {
			return true
		}
		if t.s != ":" {
			return false
		}
		// (a: A): B => ...
		for n := k + 1; n < len(p.toks) && n < k+40; n++ {
			x := &p.toks[n]
			if x.kind == tOp {
				switch x.s {
				case "=>":
					return true
				case ",", ";", ")", "}", "]", "?", "=", "&&", "||", "??", "==", "===", "+":
					return false
				case "(", "[", "{":
					if m := int(p.match[n]); m > n {
						n = m
					}
				}
			}
		}
	case cs:
		return t.s == "=>"
	case java:
		return t.s == "->"
	}
	return false
}

func (p *parser) arrow(ps []param, line int32) *expr {
	if !p.take("=>") {
		p.take("->")
	}
	f := &fn{file: p.f, params: ps, line: line, lambda: true, arrow: true, outer: p.fn}
	save := p.fn
	p.fn = f
	if p.is("{") && !(p.lang == php) {
		f.body = p.block()
		f.directives = directivesOf(f.body)
	} else {
		x := p.bin(1)
		f.body = []*stmt{{kind: sReturn, x: x, line: x.line}}
	}
	p.fn = save
	f.end = p.peek(-1).line
	return &expr{op: xLambda, fn: f, line: line}
}

func (p *parser) paren() *expr {
	t := p.cur()
	if p.isArrow(p.i) {
		ps := p.params()
		if p.take(":") {
			for !p.eof() && !p.is("=>") {
				if m := int(p.match[p.i]); m > p.i {
					p.i = m
				}
				p.i++
			}
		}
		return p.arrow(ps, t.line)
	}
	end := p.closeOf(p.i)
	// Casts: (int) $x, (Order) row, (string)value.
	if n := end - p.i; p.lang != js && p.lang != py && p.lang != rb && p.lang != kt && n >= 3 && n <= 12 && end < len(p.toks) {
		all := true
		for k := p.i + 1; k < end-1; k++ {
			x := &p.toks[k]
			if x.v || x.kind != tIdent && !(x.kind == tOp && (x.s == "." || x.s == "<" || x.s == ">" || x.s == "?" || x.s == "," || x.s == "[" || x.s == "]")) {
				all = false
			}
		}
		nx := &p.toks[end]
		starts := nx.kind == tIdent && !binWord[nx.s] || nx.kind == tStr || nx.kind == tNum || nx.kind == tOp && (nx.s == "(" || nx.s == "@" && p.lang == php || nx.s == "[" && p.lang == php)
		if all && starts && !(p.lang == php && n == 3 && !phpCasts[strings.ToLower(p.toks[p.i+1].s)]) {
			p.i++
			typ := p.typeName()
			p.i = end
			x := p.unary()
			return &expr{op: xTyped, name: typ, x: x, line: t.line}
		}
	}
	p.i++
	saveIn, saveDo, saveObj := p.noIn, p.noDo, p.noObj
	p.noIn, p.noDo, p.noObj = false, false, false
	defer func() { p.noIn, p.noDo, p.noObj = saveIn, saveDo, saveObj }()
	p.skipNL()
	if p.i >= end-1 {
		p.i = end
		return &expr{op: xArr, line: t.line}
	}
	e := p.argument()
	tuple := false
	for p.i < end-1 {
		from := p.i
		if p.take(",") || p.take(";") {
			if p.i < end-1 {
				if !tuple {
					e = &expr{op: xArr, args: []*expr{e}, line: t.line}
				}
				e.args = append(e.args, p.argument())
			}
			tuple = true
			if e.op != xArr {
				e = &expr{op: xArr, args: []*expr{e}, line: t.line}
			}
			continue
		}
		if p.cur().kind == tNewline {
			p.i++
			continue
		}
		if p.lang == js && (p.word("as") || p.word("satisfies")) {
			p.i++
			p.typeName()
		}
		if p.i == from {
			p.i++
		}
	}
	p.i = end
	return e
}

var binWord = map[string]bool{"instanceof": true, "and": true, "or": true, "xor": true, "is": true, "as": true, "in": true, "if": true, "else": true, "for": true, "when": true}
var phpCasts = map[string]bool{"int": true, "integer": true, "string": true, "bool": true, "boolean": true, "float": true, "double": true, "array": true, "object": true}

// maxChain bounds a chain of operators or calls. Only generated text has
// longer ones, and the tree of a chain is as deep as the chain is long.
const maxChain = 1000

// postfix reads members, calls and indexes after a value.
func (p *parser) postfix(l *expr) *expr {
	last := -1
	for n := 0; ; n++ {
		if p.i == last {
			return l // nothing was read
		}
		if last = p.i; n == maxChain {
			l = &expr{op: xNone, line: l.line}
			n = 0
		}
		t := p.cur()
		if t.kind == tNewline {
			if p.lang == rb && p.rubyContinues() {
				p.skipNL()
				continue
			}
			return l
		}
		if t.kind == tStr && p.lang == js && !t.nl && (l.op == xIdent || l.op == xMember || l.op == xCall) && !t.sp {
			// A tagged template: sql`...`.
			s := p.primary()
			l = &expr{op: xCall, name: "$tag", x: l, args: []*expr{s}, line: l.line}
			continue
		}
		if t.kind == tIdent && !t.v {
			switch t.s {
			case "as", "satisfies":
				if p.lang == js || p.lang == cs || p.lang == kt {
					if p.lang == js && t.nl {
						return l
					}
					p.i++
					p.take("?")
					l = &expr{op: xTyped, name: p.typeName(), x: l, line: l.line}
					for p.lang == js && (p.take("|") || p.take("&")) {
						p.typeName()
					}
					continue
				}
			case "with":
				if p.lang == cs && p.isAt(1, "{") {
					p.i++
					l = &expr{op: xCall, name: "$with", x: &expr{op: xIdent, name: "$with", line: l.line}, args: []*expr{l, p.object()}, line: l.line}
					continue
				}
			case "do":
				if p.lang == rb && !p.noDo && (l.op == xCall || l.op == xIdent || l.op == xMember) {
					l = p.rubyBlock(l)
					continue
				}
			}
			if p.lang == rb && p.rubyCommand(l) {
				l = p.rubyArgs(l)
				continue
			}
			return l
		}
		if p.lang == rb && p.rubyCommand(l) {
			l = p.rubyArgs(l)
			continue
		}
		if t.kind != tOp {
			return l
		}
		switch t.s {
		case ".", "?.", "&.", "?->", "->", "::", "!!":
			if t.s == "." && p.lang == php || t.s == "->" && (p.lang == java || p.lang == kt || p.lang == cs) {
				return l
			}
			if t.s == "->" && p.lang == rb {
				return l
			}
			p.i++
			if t.s == "!!" {
				continue
			}
			p.skipNL()
			n := p.cur()
			switch {
			case n.kind == tIdent || n.kind == tSym:
				p.i++
				l = &expr{op: xMember, x: l, name: n.s, line: n.line, opt: t.s == "?." || t.s == "&." || t.s == "?->"}
				if n.v && t.s == "::" { // Foo::$bar
					continue
				}
				if n.v { // $x->$name
					l = &expr{op: xIndex, x: l.x, args: []*expr{{op: xIdent, name: n.s, line: n.line}}, line: n.line}
				}
			case n.kind == tOp && (n.s == "(" || n.s == "["):
				continue // a?.(b), a?.[b]
			case n.kind == tOp && n.s == "{" && p.lang == php:
				p.i++
				k := p.expr()
				p.take("}")
				l = &expr{op: xIndex, x: l, args: []*expr{k}, line: n.line}
			case n.kind == tOp && n.s == "<":
				if end := p.angles(p.i); end > 0 {
					p.i = end
				} else {
					return l
				}
			default:
				return l
			}
		case "(":
			if t.nl && p.lang != js && p.lang != php && p.lang != cs && p.lang != java || p.lang == kt && t.nl {
				return l
			}
			if p.lang == js && t.nl && l.op != xMember && l.op != xIdent {
				return l
			}
			if p.lang == rb && t.sp && l.op != xIdent && l.op != xMember {
				return l
			}
			as := p.args()
			for p.lang == js && l.op == xTyped && l.x != nil { // (jws.verify as Check)(token)
				l = l.x
			}
			l = &expr{op: xCall, x: l, args: as, line: l.line}
			if p.lang == kt {
				p.ktTrailing(l)
			}
		case "[":
			if t.nl && p.lang != php && p.lang != cs && p.lang != java || p.lang == rb && t.sp {
				return l
			}
			end := p.closeOf(p.i)
			p.i++
			var k *expr
			var more []*expr
			if p.is("]") {
				k = &expr{op: xNone, line: t.line}
			} else {
				save := p.noIn
				p.noIn = false
				k = p.argument()
				for p.i < end-1 && (p.take(":") || p.take(",")) { // slices
					if p.i < end-1 && !p.is(":") {
						more = append(more, p.argument())
					}
				}
				p.noIn = save
			}
			p.i = end
			l = &expr{op: xIndex, x: l, args: append([]*expr{k}, more...), line: l.line}
		case "?":
			if p.lang == cs && p.isAt(1, "[") && !p.peek(1).sp && !t.sp {
				p.i++
				continue
			}
			return l
		case "!":
			// TypeScript and C# "not null" mark.
			if n := p.peek(1); (p.lang == js || p.lang == cs) && !t.sp && !t.nl && !(n.kind == tOp && n.s == "=" && !n.sp) {
				p.i++
				continue
			}
			return l
		case "++", "--":
			if t.nl {
				return l
			}
			p.i++
			l = &expr{op: xAssign, name: t.s[:1] + "=", x: l, args: []*expr{{op: xNum, name: "1", line: t.line}}, line: l.line}
		case "<":
			if (p.lang == js || p.lang == java || p.lang == cs || p.lang == kt) && (l.op == xIdent || l.op == xMember) && (!t.sp || p.lang == java) {
				end := p.angles(p.i)
				if end > 0 && end < len(p.toks) && p.toks[end].kind == tOp && (p.toks[end].s == "(" || p.toks[end].s == "::" || p.toks[end].s == "." && p.lang != js) {
					typ := p.peek(1).s
					p.i = end
					if p.is("(") {
						l = &expr{op: xCall, name: typ, x: l, args: p.args(), line: l.line}
						if p.lang == kt {
							p.ktTrailing(l)
						}
					}
					continue
				}
			}
			return l
		case "{":
			switch {
			case p.lang == kt && !t.nl && !p.noObj && (l.op == xIdent || l.op == xMember):
				l = &expr{op: xCall, x: l, line: l.line}
				p.ktTrailing(l)
			case p.lang == rb && !p.noObj && (l.op == xCall || l.op == xIdent || l.op == xMember) && t.sp:
				l = p.rubyBlock(l)
			default:
				return l
			}
		default:
			return l
		}
	}
}

func (p *parser) isAttribute() bool {
	// [FromBody] x: an attribute before a parameter or lambda.
	k := p.closeOf(p.i)
	if k >= len(p.toks) {
		return false
	}
	t := &p.toks[k]
	return t.kind == tIdent && !binWord[t.s] || t.kind == tOp && (t.s == "(" || t.s == "[") && p.toks[k-1].s == "]" && p.toks[p.i+1].kind == tIdent && (t.sp || t.nl)
}

// markup steps over JSX and keeps the values inside braces.
func (p *parser) markup() *expr {
	n := p.peek(1)
	if n.kind != tIdent && !(n.kind == tOp && n.s == ">") {
		return nil
	}
	out := &expr{op: xMarkup, line: p.cur().line}
	depth := 0
	for !p.eof() {
		t := p.cur()
		if t.kind != tOp {
			p.i++
			continue
		}
		switch t.s {
		case "<":
			if p.isAt(1, "/") {
				depth--
				for !p.eof() && !p.is(">") {
					p.i++
				}
				p.i++
				if depth <= 0 {
					return out
				}
				continue
			}
			if x := p.peek(1); x.kind != tIdent && !(x.kind == tOp && x.s == ">") {
				p.i++
				continue
			}
			// The opening tag with its properties.
			depth++
			p.i++
			name := p.cur().s
			for !p.eof() && !p.is(">") {
				if p.is("/") && p.isAt(1, ">") {
					depth--
					p.i++
					break
				}
				if p.is("=") && p.isAt(1, "{") {
					prop := p.peek(-1).s
					p.i++
					v := p.brace()
					out.args = append(out.args, &expr{op: xNamed, name: name + "." + prop, args: []*expr{v}, line: v.line})
					continue
				}
				if p.is("{") {
					out.args = append(out.args, p.brace())
					continue
				}
				if p.is("<") {
					if e := p.angles(p.i); e > 0 {
						p.i = e
						continue
					}
				}
				p.i++
			}
			p.i++
			if depth <= 0 {
				return out
			}
		case "{":
			out.args = append(out.args, p.brace())
		default:
			p.i++
		}
	}
	return out
}

// brace reads { value } in markup.
func (p *parser) brace() *expr {
	end := p.closeOf(p.i)
	p.i++
	e := &expr{op: xNone, line: p.cur().line}
	if p.i < end-1 {
		p.take("...")
		e = p.expr()
	}
	p.i = end
	return e
}
