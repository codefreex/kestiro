// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package access

import (
	"strings"
	"unicode/utf8"
)

type tokKind uint8

const (
	tEOF tokKind = iota
	tIdent
	tStr
	tNum
	tOp
	tRegex
	tHTML    // PHP text outside <?php ?>
	tNewline // Python and Ruby
	tIndent
	tDedent
	tSym // Ruby :symbol
)

type token struct {
	kind  tokKind
	nl    bool // a line break comes before it
	sp    bool // white space comes before it
	v     bool // PHP $name or Ruby @name
	line  int32
	s     string
	holes []hole
}

// hole is code inside a string: ${x}, #{x}, {x}.
type hole struct {
	src  string
	line int32
}

// holeMark stands for one hole in the text of a string.
const holeMark = "\x01"

type lexer struct {
	src  string
	lang lang
	pos  int
	line int32
	toks []token
	docs map[int32]string
	html bool

	nl, sp bool
	stack  []byte // open brackets
	indent []int  // Python
	here   []heredoc
}

type heredoc struct {
	tok    int // index of the token to fill
	id     string
	interp bool
}

func isIDStart(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
}
func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isID(c byte) bool    { return isIDStart(c) || isDigit(c) }

// ops, longest first.
var ops = []string{"<=>", "===", "!==", "**=", "...", "?->", "??=", "||=", "&&=", "<<=", "->", "=>", "?.", "&.", "::", "??", "||", "&&", "==", "!=", "<=", ">=", "+=", "-=", "*=", "/=", ".=", "%=", "|=", "&=", "^=", "++", "--", ":=", "..", "!!", "?:", "=~", "!~", "**", "<<", "//"}

func lex(src string, l lang) *lexer {
	lx := &lexer{src: src, lang: l, line: 1, docs: map[int32]string{}, toks: make([]token, 0, len(src)/5+8), indent: []int{0}}
	if l == php {
		lx.phpText()
	}
	if l == py {
		lx.pyIndent()
	}
	lx.run()
	if l == py {
		lx.pyNewline()
		for len(lx.indent) > 1 {
			lx.indent = lx.indent[:len(lx.indent)-1]
			lx.add(tDedent, "")
		}
	}
	if l == rb {
		lx.add(tNewline, "")
	}
	lx.add(tEOF, "")
	return lx
}

func (lx *lexer) add(k tokKind, s string) *token {
	lx.toks = append(lx.toks, token{kind: k, s: s, line: lx.line, nl: lx.nl, sp: lx.sp})
	lx.nl, lx.sp = false, false
	return &lx.toks[len(lx.toks)-1]
}

func (lx *lexer) at(i int) byte {
	if i += lx.pos; i < len(lx.src) && i >= 0 {
		return lx.src[i]
	}
	return 0
}

func (lx *lexer) has(s string) bool { return strings.HasPrefix(lx.src[lx.pos:], s) }

func (lx *lexer) last() token {
	if n := len(lx.toks); n > 0 {
		return lx.toks[n-1]
	}
	return token{}
}

// phpText reads up to the next "<?php" or "<?=".
func (lx *lexer) phpText() {
	rest := lx.src[lx.pos:]
	i := strings.Index(rest, "<?")
	if i < 0 {
		i = len(rest)
	}
	if strings.TrimSpace(rest[:i]) != "" {
		lx.html = true
		lx.add(tHTML, "")
	}
	lx.line += int32(strings.Count(rest[:i], "\n"))
	lx.pos += i
	switch {
	case lx.pos >= len(lx.src):
		return
	case lx.has("<?php"):
		lx.pos += 5
	case lx.has("<?="):
		lx.pos += 3
		lx.nl = true
		lx.add(tIdent, "echo")
	default:
		lx.pos += 2
	}
	lx.nl = true
}

// notValue are words after which a value starts, not an operator.
var notValue = map[string]bool{"return": true, "typeof": true, "case": true, "in": true, "of": true, "delete": true, "void": true, "throw": true, "new": true, "else": true,
	"do": true, "await": true, "yield": true, "and": true, "or": true, "not": true, "if": true, "unless": true, "when": true, "while": true, "until": true, "then": true}

// valueEnd reports whether the last token ends a value, so that "/" divides
// and "<" compares.
func (lx *lexer) valueEnd() bool {
	t := lx.last()
	switch t.kind {
	case tIdent:
		return !notValue[t.s]
	case tStr, tNum, tRegex, tSym:
		return true
	case tOp:
		return t.s == ")" || t.s == "]" || t.s == "}"
	}
	return false
}

func (lx *lexer) run() {
	for lx.pos < len(lx.src) {
		c := lx.src[lx.pos]
		switch {
		case c == '\n':
			lx.pos++
			lx.newline()
			continue
		case c == ' ' || c == '\t' || c == '\r' || c == '\f' || c == '\v':
			lx.pos++
			lx.sp = true
			continue
		case c == '\\' && (lx.lang == py || lx.lang == rb) && (lx.at(1) == '\n' || lx.at(1) == '\r' && lx.at(2) == '\n'):
			for lx.src[lx.pos] != '\n' {
				lx.pos++
			}
			lx.pos++
			lx.line++
			continue
		}
		if lx.comment() {
			continue
		}
		if lx.lang == php && lx.has("?>") {
			lx.pos += 2
			lx.add(tOp, ";")
			lx.phpText()
			continue
		}
		if lx.str() {
			continue
		}
		if isDigit(c) || c == '.' && isDigit(lx.at(1)) && !lx.valueEnd() {
			i := lx.pos
			for lx.pos < len(lx.src) && (isID(lx.src[lx.pos]) || lx.src[lx.pos] == '.' && isDigit(lx.at(1))) {
				lx.pos++
			}
			lx.add(tNum, lx.src[i:lx.pos])
			continue
		}
		if isIDStart(c) || c == '$' && lx.lang != py || c == '#' && lx.lang == js && isIDStart(lx.at(1)) || c == '@' && lx.lang == rb && (isIDStart(lx.at(1)) || lx.at(1) == '@') || c == '\\' && lx.lang == php && isIDStart(lx.at(1)) {
			lx.ident()
			continue
		}
		lx.operator()
	}
}

func (lx *lexer) ident() {
	i := lx.pos
	first := lx.src[i]
	lx.pos++
	for lx.pos < len(lx.src) && (isID(lx.src[lx.pos]) || lx.src[lx.pos] == '$' && lx.lang != php || lx.src[lx.pos] == '@' && lx.lang == rb && lx.pos == i+1) {
		lx.pos++
	}
	if lx.lang == php && first != '$' {
		// Namespaced names keep only the last part.
		for lx.at(0) == '\\' && isIDStart(lx.at(1)) {
			lx.pos++
			i = lx.pos
			for lx.pos < len(lx.src) && isID(lx.src[lx.pos]) {
				lx.pos++
			}
		}
	}
	if lx.lang == rb && (lx.at(0) == '?' || lx.at(0) == '!') && lx.at(1) != '=' && first != '@' {
		lx.pos++
	}
	s := lx.src[i:lx.pos]
	s = strings.TrimLeft(s, "@$\\#")
	if s == "" {
		s = "$"
	}
	if first == '$' && lx.lang == js && s != "$" && lx.at(0) == ':' && len(lx.toks) > 0 { // { $inc: { credits: -5 } }
		if t := lx.toks[len(lx.toks)-1]; t.kind == tOp && (t.s == "{" || t.s == ",") {
			s = "$" + s
		}
	}
	lx.add(tIdent, s).v = first == '$' && lx.lang == php || first == '@'
}

// opFix gives an operator that only some languages have its meaning in the
// others: the shorter operator it starts with.
func (lx *lexer) opFix(o, rest string) string {
	short := func(ok bool) string {
		if ok {
			return o
		}
		return o[:1]
	}
	switch o {
	case "//":
		return short(lx.lang == py)
	case "?:":
		return short(lx.lang == kt || lx.lang == php)
	case "?.":
		// "a ?.5 : b" is a ternary.
		return short((lx.lang == js || lx.lang == cs || lx.lang == kt) && !(len(rest) > 2 && isDigit(rest[2])))
	case "&.":
		return short(lx.lang == rb)
	case "!!":
		return short(lx.lang == kt && lx.valueEnd())
	case ":=":
		return short(lx.lang == py)
	case "::":
		return short(lx.lang != js && lx.lang != py && lx.lang != cs)
	case "->":
		return short(lx.lang != js)
	case ".=":
		return short(lx.lang == php)
	case "..", "...":
		if lx.lang == php && o == ".." {
			return "."
		}
	case "<<", "<<=":
		return short(lx.lang == rb)
	case "=~", "!~":
		return short(lx.lang == rb)
	case "??", "??=":
		return short(lx.lang == js || lx.lang == cs || lx.lang == php)
	}
	return o
}

func (lx *lexer) operator() {
	rest := lx.src[lx.pos:]
	if lx.lang == rb && rest[0] == ':' && len(rest) > 1 && isIDStart(rest[1]) && !(lx.valueEnd() && !lx.sp && !lx.nl) {
		n := 1
		for n < len(rest) && isID(rest[n]) {
			n++
		}
		if n < len(rest) && (rest[n] == '?' || rest[n] == '!') {
			n++
		}
		lx.add(tSym, rest[1:n])
		lx.pos += n
		return
	}
	if rest[0] == '/' && (lx.lang == js && !lx.valueEnd() || lx.lang == rb && lx.rubyRegex()) {
		if n := regexLen(rest); n > 0 {
			lx.add(tRegex, rest[:n])
			lx.pos += n
			return
		}
	}
	if rest[0] >= 0x80 {
		_, n := utf8.DecodeRuneInString(rest)
		lx.pos += n
		return
	}
	o := rest[:1]
	for _, cand := range ops {
		if strings.HasPrefix(rest, cand) {
			o = lx.opFix(cand, rest)
			break
		}
	}
	switch o {
	case "(", "[", "{":
		lx.stack = append(lx.stack, o[0])
	case ")", "]", "}":
		if n := len(lx.stack); n > 0 {
			lx.stack = lx.stack[:n-1]
		}
	}
	lx.add(tOp, o)
	lx.pos += len(o)
}

func (lx *lexer) rubyRegex() bool {
	if !lx.valueEnd() {
		return true
	}
	// "split /x/": a method name, a space before and none after.
	return lx.last().kind == tIdent && lx.sp && lx.at(1) != ' ' && lx.at(1) != '='
}

func regexLen(s string) int {
	class := false
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\n':
			return 0
		case '\\':
			i++
		case '[':
			class = true
		case ']':
			class = false
		case '/':
			if !class {
				i++
				for i < len(s) && isID(s[i]) {
					i++
				}
				return i
			}
		}
	}
	return 0
}

// lineComment skips to the end of the line.
func (lx *lexer) lineComment() bool {
	for lx.pos < len(lx.src) && lx.src[lx.pos] != '\n' && !(lx.lang == php && lx.has("?>")) {
		lx.pos++
	}
	return true
}

// comment skips one comment. Doc comments are kept, because older PHP code
// declares routes in them.
func (lx *lexer) comment() bool {
	c := lx.src[lx.pos]
	switch {
	case c == '#' && (lx.lang == py || lx.lang == rb), c == '#' && lx.lang == php && lx.at(1) != '[':
		return lx.lineComment()
	case c == '#' && lx.lang == cs && (lx.nl || len(lx.toks) == 0):
		return lx.lineComment()
	case c == '=' && lx.lang == rb && lx.has("=begin") && (lx.pos == 0 || lx.src[lx.pos-1] == '\n'):
		i := strings.Index(lx.src[lx.pos:], "\n=end")
		if i < 0 {
			i = len(lx.src)
		}
		lx.skip(i + 5)
		return true
	case c != '/' || lx.lang == py || lx.lang == rb:
		return false
	case lx.at(1) == '/':
		return lx.lineComment()
	case lx.at(1) == '*':
		n := len(lx.src) - lx.pos
		if i := strings.Index(lx.src[lx.pos+2:], "*/"); i >= 0 {
			n = i + 4
		}
		text := lx.src[lx.pos : lx.pos+n]
		lx.skip(n)
		if strings.HasPrefix(text, "/**") && strings.Contains(text, "@") {
			lx.docs[lx.line] = text
		}
		lx.sp = true
		return true
	}
	return false
}

// skip moves n bytes on and counts the lines.
func (lx *lexer) skip(n int) {
	n = min(n, len(lx.src)-lx.pos)
	if k := strings.Count(lx.src[lx.pos:lx.pos+n], "\n"); k > 0 {
		lx.line += int32(k)
		lx.nl = true
	}
	lx.pos += n
}

func (lx *lexer) newline() {
	switch lx.lang {
	case py:
		if len(lx.stack) == 0 {
			lx.pyNewline()
			lx.line++
			lx.pyIndent()
			return
		}
	case rb, php:
		if len(lx.here) > 0 {
			lx.line++
			lx.heredocs()
			lx.line--
		}
		if n := len(lx.stack); lx.lang == rb && (n == 0 || lx.stack[n-1] == '{') {
			lx.add(tNewline, "")
		}
	}
	lx.line++
	lx.nl = true
}

func (lx *lexer) pyNewline() {
	if k := lx.last().kind; k != tNewline && k != tIndent && k != tDedent && k != tEOF {
		lx.add(tNewline, "")
	}
}

// pyIndent reads the white space of a new line.
func (lx *lexer) pyIndent() {
	for {
		w, i := 0, lx.pos
	space:
		for ; i < len(lx.src); i++ {
			switch lx.src[i] {
			case ' ':
				w++
			case '\t':
				w += 8 - w%8
			case '\r', '\f':
			default:
				break space
			}
		}
		if i >= len(lx.src) {
			lx.pos = i
			return
		}
		if lx.src[i] == '\n' {
			lx.pos = i + 1
			lx.line++
			continue
		}
		if lx.src[i] == '#' {
			for i < len(lx.src) && lx.src[i] != '\n' {
				i++
			}
			if lx.pos = i; i < len(lx.src) {
				lx.pos++
				lx.line++
			}
			continue
		}
		lx.pos, lx.nl = i, true
		if w > lx.indent[len(lx.indent)-1] {
			lx.indent = append(lx.indent, w)
			lx.add(tIndent, "")
		}
		for w < lx.indent[len(lx.indent)-1] {
			lx.indent = lx.indent[:len(lx.indent)-1]
			lx.add(tDedent, "")
		}
		lx.nl = true
		return
	}
}

// str reads a string literal of any kind.
func (lx *lexer) str() bool {
	c := lx.src[lx.pos]
	switch lx.lang {
	case js:
		if c == '"' || c == '\'' || c == '`' {
			lx.quoted(c, c == '`', c == '`')
			return true
		}
	case php:
		if c == '"' || c == '\'' {
			lx.quoted(c, c == '"', true)
			return true
		}
		if lx.has("<<<") {
			return lx.startHeredoc(3)
		}
	case java, kt:
		if lx.has(`"""`) {
			lx.triple(`"""`, lx.lang == kt)
			return true
		}
		if c == '"' || c == '\'' {
			lx.quoted(c, lx.lang == kt && c == '"', false)
			return true
		}
	case cs:
		interp, verb, n := false, false, 0
		for n < 2 && (lx.at(n) == '$' || lx.at(n) == '@') {
			interp = interp || lx.at(n) == '$'
			verb = verb || lx.at(n) == '@'
			n++
		}
		if lx.at(n) == '"' {
			lx.pos += n
			switch {
			case lx.has(`"""`):
				lx.triple(`"""`, interp)
			case verb:
				lx.verbatim(interp)
			default:
				lx.quoted('"', interp, false)
			}
			return true
		}
		if c == '\'' {
			lx.quoted(c, false, false)
			return true
		}
	case py:
		n, interp := 0, false
		for n < 3 && lx.at(n) != 0 && strings.IndexByte("rRbBfFuUtT", lx.at(n)) >= 0 {
			interp = interp || strings.IndexByte("fFtT", lx.at(n)) >= 0
			n++
		}
		if q := lx.at(n); q == '"' || q == '\'' {
			lx.pos += n
			if t := strings.Repeat(string(q), 3); lx.has(t) {
				lx.triple(t, interp)
			} else {
				lx.quoted(q, interp, false)
			}
			return true
		}
	case rb:
		tight := lx.valueEnd() && !lx.sp && !lx.nl // "a%b", "a<<B", "a ? b:c"
		switch {
		case c == '"' || c == '\'' || c == '`':
			lx.quoted(c, c == '"', true)
			return true
		case c == ':' && lx.at(1) == '"' && !tight:
			lx.pos++
			lx.quoted('"', true, true)
			lx.toks[len(lx.toks)-1].kind = tSym
			return true
		case c == '%' && !tight && (!lx.valueEnd() || lx.at(1) != ' '):
			return lx.percent()
		case lx.has("<<~") || lx.has("<<-") || lx.has("<<") && lx.at(2) >= 'A' && lx.at(2) <= 'Z' && !tight:
			return lx.startHeredoc(2)
		}
	}
	return false
}

func (lx *lexer) startHeredoc(n int) bool {
	i := lx.pos + n
	for i < len(lx.src) && (lx.src[i] == ' ' || lx.src[i] == '~' || lx.src[i] == '-') {
		i++
	}
	interp := true
	var q byte
	if i < len(lx.src) && (lx.src[i] == '\'' || lx.src[i] == '"') {
		q, interp = lx.src[i], lx.src[i] == '"'
		i++
	}
	j := i
	for j < len(lx.src) && isID(lx.src[j]) {
		j++
	}
	if j == i {
		return false
	}
	lx.add(tStr, "")
	lx.here = append(lx.here, heredoc{tok: len(lx.toks) - 1, id: lx.src[i:j], interp: interp})
	if q != 0 {
		j++
	}
	lx.pos = min(j, len(lx.src))
	return true
}

// strBuf collects the text and the holes of one string.
type strBuf struct {
	b     strings.Builder
	holes []hole
}

// hole adds the code at the current position, if there is some.
func (lx *lexer) hole(sb *strBuf) bool {
	n, src := lx.holeAt()
	if n == 0 {
		return false
	}
	sb.b.WriteString(holeMark)
	sb.holes = append(sb.holes, hole{src, lx.line})
	lx.line += int32(strings.Count(lx.src[lx.pos:lx.pos+n], "\n"))
	lx.pos += n
	return true
}

func (lx *lexer) addStr(sb *strBuf, line int32) {
	t := lx.add(tStr, sb.b.String())
	t.line, t.holes = line, sb.holes
}

// quoted reads a string that ends at the quote q. A string that may not
// span lines and is not closed ends with its line.
func (lx *lexer) quoted(q byte, interp, multi bool) {
	start := lx.line
	var sb strBuf
	for lx.pos++; lx.pos < len(lx.src); {
		c := lx.src[lx.pos]
		if c == '\\' && lx.pos+1 < len(lx.src) {
			sb.b.WriteString(lx.src[lx.pos : lx.pos+2])
			if lx.src[lx.pos+1] == '\n' {
				lx.line++
			}
			lx.pos += 2
			continue
		}
		if c == q {
			lx.pos++
			break
		}
		if c == '\n' {
			if !multi {
				break
			}
			lx.line++
		}
		if interp && lx.hole(&sb) {
			continue
		}
		sb.b.WriteByte(c)
		lx.pos++
	}
	lx.addStr(&sb, start)
}

// verbatim reads C# @"..." strings, where "" is a quote.
func (lx *lexer) verbatim(interp bool) {
	start := lx.line
	var sb strBuf
	for lx.pos++; lx.pos < len(lx.src); {
		c := lx.src[lx.pos]
		if c == '"' {
			if lx.at(1) != '"' {
				lx.pos++
				break
			}
			lx.pos++
		}
		if c == '\n' {
			lx.line++
		}
		if interp && lx.hole(&sb) {
			continue
		}
		sb.b.WriteByte(c)
		lx.pos++
	}
	lx.addStr(&sb, start)
}

func (lx *lexer) triple(q string, interp bool) {
	start := lx.line
	var sb strBuf
	for lx.pos += 3; lx.pos < len(lx.src) && !lx.has(q); {
		c := lx.src[lx.pos]
		if c == '\\' && lx.pos+1 < len(lx.src) {
			sb.b.WriteString(lx.src[lx.pos : lx.pos+2])
			if lx.src[lx.pos+1] == '\n' {
				lx.line++
			}
			lx.pos += 2
			continue
		}
		if interp && lx.hole(&sb) {
			continue
		}
		if c == '\n' {
			lx.line++
		}
		sb.b.WriteByte(c)
		lx.pos++
	}
	lx.pos = min(lx.pos+3, len(lx.src))
	lx.addStr(&sb, start)
}

// holeAt reports code inside a string at the current position: how many
// bytes it takes and its source.
func (lx *lexer) holeAt() (int, string) {
	s := lx.src[lx.pos:]
	name := func(from int) int {
		n := from
		for n < len(s) && isID(s[n]) {
			n++
		}
		return n
	}
	switch lx.lang {
	case js, kt, rb:
		mark := "${"
		if lx.lang == rb {
			mark = "#{"
		}
		if strings.HasPrefix(s, mark) {
			if n := closing(s[1:]); n > 0 {
				return n + 1, s[2:n]
			}
		}
		if lx.lang == kt && len(s) > 1 && s[0] == '$' && isIDStart(s[1]) {
			n := name(1)
			return n, s[1:n]
		}
	case cs, py:
		if s[0] != '{' || strings.HasPrefix(s, "{{") {
			return 0, ""
		}
		if lx.pos > 0 && lx.src[lx.pos-1] == '{' {
			return 0, "" // the second brace of {{
		}
		if n := closing(s); n > 0 {
			return n, formatHole(s[1 : n-1])
		}
	case php:
		if strings.HasPrefix(s, "{$") {
			if n := closing(s); n > 0 {
				return n, s[1 : n-1]
			}
		}
		if len(s) < 2 || s[0] != '$' || !isIDStart(s[1]) {
			return 0, ""
		}
		n := name(1)
		switch {
		case n < len(s) && s[n] == '[':
			if j := strings.IndexByte(s[n:], ']'); j > 0 && j < 80 {
				k := strings.Trim(s[n+1:n+j], `'"`)
				if k != "" && k[0] != '$' && !isDigit(k[0]) {
					k = "'" + k + "'"
				}
				return n + j + 1, s[:n] + "[" + k + "]"
			}
		case strings.HasPrefix(s[n:], "->") && n+2 < len(s) && isIDStart(s[n+2]):
			n = name(n + 2)
		}
		return n, s[:n]
	}
	return 0, ""
}

// formatHole drops the format part of {x:>10} and {x!r}.
func formatHole(s string) string {
	d := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(', '[', '{':
			d++
		case ')', ']', '}':
			d--
		case '\'', '"':
			if j := strings.IndexByte(s[i+1:], s[i]); j >= 0 {
				i += j + 1
			}
		case ':':
			if d == 0 {
				return s[:i]
			}
		case '!':
			if d == 0 && i+1 < len(s) && s[i+1] != '=' {
				return s[:i]
			}
		case '=':
			if d == 0 && i == len(s)-1 {
				return s[:i]
			}
		}
	}
	return s
}

// closing returns the length of the bracketed text at the start of s.
func closing(s string) int {
	d := 0
	for i := 0; i < len(s) && i < 20000; i++ {
		switch s[i] {
		case '\\':
			i++
		case '(', '[', '{':
			d++
		case ')', ']', '}':
			d--
			if d == 0 {
				return i + 1
			}
		case '\'', '"', '`':
			q, j := s[i], i+1
			for j < len(s) && s[j] != q && s[j] != '\n' {
				if s[j] == '\\' {
					j++
				}
				j++
			}
			if j < len(s) && s[j] == q {
				i = j
			}
		}
	}
	return 0
}

// percent reads Ruby's %w[], %i[], %q(), %Q() and %().
func (lx *lexer) percent() bool {
	i, kind := lx.pos+1, byte('Q')
	if i < len(lx.src) && strings.IndexByte("wWiIqQ", lx.src[i]) >= 0 {
		kind = lx.src[i]
		i++
	}
	if i >= len(lx.src) {
		return false
	}
	open := lx.src[i]
	end, ok := map[byte]byte{'(': ')', '[': ']', '{': '}', '|': '|', '!': '!', '/': '/', '<': '>'}[open]
	if !ok {
		return false
	}
	d, j := 1, i+1
	for ; j < len(lx.src); j++ {
		if lx.src[j] == end {
			if d--; d == 0 {
				break
			}
		} else if lx.src[j] == open {
			d++
		}
	}
	if j >= len(lx.src) {
		return false
	}
	body := lx.src[i+1 : j]
	switch kind {
	case 'w', 'W', 'i', 'I':
		k := tStr
		if kind == 'i' || kind == 'I' {
			k = tSym
		}
		lx.add(tOp, "[")
		for n, w := range strings.Fields(body) {
			if n > 0 {
				lx.add(tOp, ",")
			}
			lx.add(k, w)
		}
		lx.add(tOp, "]")
	default:
		lx.add(tStr, body)
	}
	lx.line += int32(strings.Count(body, "\n"))
	lx.pos = j + 1
	return true
}

// heredocs reads the bodies that start on the line after the current one.
func (lx *lexer) heredocs() {
	for _, h := range lx.here {
		var sb strBuf
		for lx.pos < len(lx.src) {
			end := len(lx.src)
			if n := strings.IndexByte(lx.src[lx.pos:], '\n'); n >= 0 {
				end = lx.pos + n
			}
			l := lx.src[lx.pos:end]
			t := strings.TrimSpace(l)
			if t == h.id || lx.lang == php && strings.HasPrefix(t, h.id) && !isID(t[len(h.id)]) {
				// The closing name; PHP code may follow it.
				if lx.lang == php {
					lx.pos += strings.Index(l, h.id) + len(h.id)
				} else {
					lx.pos = min(end+1, len(lx.src))
					lx.line++
				}
				break
			}
			for lx.pos < end {
				if h.interp && lx.hole(&sb) {
					end = max(end, lx.pos)
					continue
				}
				sb.b.WriteByte(lx.src[lx.pos])
				lx.pos++
			}
			sb.b.WriteByte('\n')
			lx.pos = min(end+1, len(lx.src))
			lx.line++
		}
		lx.toks[h.tok].s, lx.toks[h.tok].holes = sb.b.String(), sb.holes
	}
	lx.here = nil
}
