// Copyright 2026 Codefreex. Licensed under the Apache License, Version 2.0.

package flow

import (
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Token kinds that only JavaScript has.
const (
	jRegex    tokKind = 40 + iota // S: the pattern, F: the flags
	jTemplate                     // Parts: literal parts and holes
	jJSX                          // X: a JSX element read in one piece
)

// jtok is one JavaScript token. JavaScript is lexed on demand, because a
// slash may start a regular expression or divide, and JSX text is not made
// of tokens at all.
type jtok struct {
	K     tokKind
	S     string
	F     string
	Line  int
	Pos   int // byte offset of the first character
	End   int // byte offset after the last character
	NL    bool
	Parts []*expr
	X     *expr
}

// jsShared is what every parser of one file shares, including the small
// parsers that read template holes and JSX expressions.
type jsShared struct {
	src     string
	nl      []int // offsets of line breaks
	f       *file
	ts, jsx bool
	work    int
	tmp     int
	noArrow map[int]bool // offsets where an arrow function did not fit
}

func (s *jsShared) lineAt(pos int) int { return sort.SearchInts(s.nl, pos) + 1 }

// jsMaxWork bounds the parsing work of one file: backtracking on hostile
// input must stay cheap.
const jsMaxWork = 4_000_000

type jsLex struct {
	sh    *jsShared
	i     int
	end   int // the text to read ends here
	depth int // template holes inside template holes
	scan  bool
}

var jsOps = []string{"...", "===", "!==", "**=", "<<=", "&&=", "||=", "??=", "=>", "==", "!=", "<=", ">=", "&&", "||", "??", "?.",
	"++", "--", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "**", "<<"}

// space skips blanks and comments and reports whether a line ended.
func (l *jsLex) space() bool {
	src := l.sh.src
	nl := false
	for l.i < l.end {
		c := src[l.i]
		switch {
		case c == '\n':
			nl = true
			l.i++
		case c == ' ' || c == '\t' || c == '\r' || c == '\f' || c == '\v':
			l.i++
		case c == 0xEF && strings.HasPrefix(src[l.i:l.end], "\uFEFF"):
			l.i += 3
		case c == 0xC2 && l.i+1 < l.end && src[l.i+1] == 0xA0:
			l.i += 2
		case c == 0xE2 && (strings.HasPrefix(src[l.i:l.end], "\u2028") || strings.HasPrefix(src[l.i:l.end], "\u2029")):
			nl = true
			l.i += 3
		case c == '/' && l.i+1 < l.end && src[l.i+1] == '/', c == '#' && l.i == 0 && l.i+1 < l.end && src[1] == '!',
			c == '<' && strings.HasPrefix(src[l.i:l.end], "<!--"):
			for l.i < l.end && src[l.i] != '\n' {
				l.i++
			}
		case c == '/' && l.i+1 < l.end && src[l.i+1] == '*':
			k := strings.Index(src[l.i+2:l.end], "*/")
			if k < 0 {
				l.i = l.end
				break
			}
			if strings.IndexByte(src[l.i:l.i+2+k], '\n') >= 0 {
				nl = true
			}
			l.i += k + 4
		default:
			return nl
		}
	}
	return nl
}

func jsRegexOK(p *jtok) bool {
	if p == nil {
		return true
	}
	switch p.K {
	case tNum, tStr, jRegex, jTemplate, jJSX:
		return false
	case tIdent:
		switch p.S {
		case "return", "typeof", "instanceof", "in", "of", "new", "delete", "void", "throw", "case", "do", "else", "yield", "await", "extends":
			return true
		}
		return false
	case tOp:
		switch p.S {
		case ")", "]", "}", "++", "--":
			return false
		}
	}
	return true
}

func (l *jsLex) next(prev *jtok) jtok {
	nl := l.space()
	src := l.sh.src
	if l.i >= l.end {
		return jtok{K: tEOF, Pos: l.end, End: l.end, Line: l.sh.lineAt(l.end), NL: true}
	}
	start := l.i
	t := jtok{Pos: start, NL: nl, Line: l.sh.lineAt(start)}
	c := src[start]
	switch {
	case c == '`':
		t.K = jTemplate
		t.Parts, l.i = l.template(start)
	case c == '"' || c == '\'':
		var sb strings.Builder
		i := start + 1
		for i < l.end && src[i] != c && src[i] != '\n' {
			if src[i] == '\\' {
				i = l.escape(&sb, i)
				continue
			}
			sb.WriteByte(src[i])
			i++
		}
		if i < l.end && src[i] == c {
			i++
		}
		t.K, t.S, l.i = tStr, sb.String(), i
	case isIdentStart(c) || c == '#' && start+1 < l.end && isIdentStart(src[start+1]):
		i := start + 1
		for i < l.end && isIdentPart(src[i]) {
			i++
		}
		t.K, t.S, l.i = tIdent, src[start:i], i
	case isDigit(c) || c == '.' && start+1 < l.end && isDigit(src[start+1]):
		l.i = l.number(start)
		t.K, t.S = tNum, src[start:l.i]
	case c == '/' && jsRegexOK(prev) && l.regex(&t):
	default:
		op := string(rune(c))
		if c >= 0x80 {
			_, n := utf8.DecodeRuneInString(src[start:l.end])
			op = src[start : start+max(n, 1)]
		}
		for _, o := range jsOps {
			if strings.HasPrefix(src[start:l.end], o) {
				op = o
				break
			}
		}
		if op == "?." && start+2 < l.end && isDigit(src[start+2]) {
			op = "?"
		}
		t.K, t.S, l.i = tOp, op, start+len(op)
	}
	t.End = l.i
	return t
}

func (l *jsLex) number(i int) int {
	src := l.sh.src
	if src[i] == '0' && i+1 < l.end && strings.IndexByte("xXoObB", src[i+1]) >= 0 {
		i += 2
		for i < l.end && isIdentPart(src[i]) {
			i++
		}
		return i
	}
	digits := func() {
		for i < l.end && (isDigit(src[i]) || src[i] == '_') {
			i++
		}
	}
	digits()
	if i < l.end && src[i] == '.' {
		i++
		digits()
	}
	if i < l.end && (src[i] == 'e' || src[i] == 'E') {
		j := i + 1
		if j < l.end && (src[j] == '+' || src[j] == '-') {
			j++
		}
		if j < l.end && isDigit(src[j]) {
			i = j
			digits()
		}
	}
	if i < l.end && src[i] == 'n' {
		i++
	}
	return i
}

// regex reads a regular expression literal; false when the slash cannot
// start one (a line ends first).
func (l *jsLex) regex(t *jtok) bool {
	src := l.sh.src
	j, class := t.Pos+1, false
	for j < l.end && src[j] != '\n' {
		switch {
		case src[j] == '\\':
			j++
		case src[j] == '[':
			class = true
		case src[j] == ']':
			class = false
		case src[j] == '/' && !class:
			body := src[t.Pos+1 : j]
			j++
			k := j
			for j < l.end && isIdentPart(src[j]) {
				j++
			}
			t.K, t.S, t.F, l.i = jRegex, body, src[k:j], j
			return true
		}
		j++
	}
	return false
}

// escape decodes the escape sequence at i and returns the offset after it.
func (l *jsLex) escape(sb *strings.Builder, i int) int {
	src := l.sh.src
	i++
	if i >= l.end {
		return i
	}
	hex := func(from, n int) (rune, int, bool) {
		if from+n > l.end {
			return 0, from, false
		}
		v, err := strconv.ParseUint(src[from:from+n], 16, 32)
		if err != nil {
			return 0, from, false
		}
		return rune(v), from + n, true
	}
	switch c := src[i]; c {
	case '\n':
		return i + 1
	case '\r':
		if i+1 < l.end && src[i+1] == '\n' {
			return i + 2
		}
		return i + 1
	case 'n':
		sb.WriteByte('\n')
	case 't':
		sb.WriteByte('\t')
	case 'r':
		sb.WriteByte('\r')
	case 'b':
		sb.WriteByte('\b')
	case 'f':
		sb.WriteByte('\f')
	case 'v':
		sb.WriteByte('\v')
	case '0':
		sb.WriteByte(0)
	case 'x':
		if r, n, ok := hex(i+1, 2); ok {
			sb.WriteRune(r)
			return n
		}
		sb.WriteByte(c)
	case 'u':
		if i+1 < l.end && src[i+1] == '{' {
			if k := strings.IndexByte(src[i+2:l.end], '}'); k > 0 && k <= 6 {
				if r, _, ok := hex(i+2, k); ok {
					sb.WriteRune(r)
					return i + 3 + k
				}
			}
		} else if r, n, ok := hex(i+1, 4); ok {
			sb.WriteRune(r)
			return n
		}
		sb.WriteByte(c)
	default:
		sb.WriteByte(c)
	}
	return i + 1
}

// template reads a template literal from its opening backquote: literal
// parts as strings, holes as parsed expressions.
func (l *jsLex) template(start int) ([]*expr, int) {
	src := l.sh.src
	var parts []*expr
	var sb strings.Builder
	litStart := start + 1
	flush := func() {
		if sb.Len() > 0 {
			parts = append(parts, &expr{K: eStr, S: sb.String(), Line: l.sh.lineAt(litStart)})
			sb.Reset()
		}
	}
	for i := start + 1; i < l.end; {
		c := src[i]
		switch {
		case c == '`':
			flush()
			return parts, i + 1
		case c == '\\':
			i = l.escape(&sb, i)
		case c == '$' && i+1 < l.end && src[i+1] == '{':
			flush()
			end := l.holeEnd(i + 2)
			if !l.scan {
				parts = append(parts, l.sh.hole(i+2, end, l.depth+1))
			}
			i = end + 1
			litStart = i
		default:
			sb.WriteByte(c)
			i++
		}
	}
	flush()
	return parts, l.end
}

// holeEnd finds the brace that closes a template hole.
func (l *jsLex) holeEnd(from int) int {
	src := l.sh.src
	if l.depth > 100 {
		d := 0
		for i := from; i < l.end; i++ {
			switch src[i] {
			case '{':
				d++
			case '}':
				if d == 0 {
					return i
				}
				d--
			}
		}
		return l.end
	}
	s := &jsLex{sh: l.sh, i: from, end: l.end, depth: l.depth + 1, scan: true}
	d := 0
	var prev *jtok
	for {
		t := s.next(prev)
		if t.K == tEOF {
			return l.end
		}
		if t.K == tOp {
			switch t.S {
			case "{":
				d++
			case "}":
				if d == 0 {
					return t.Pos
				}
				d--
			}
		}
		prev = &t
	}
}

// hole parses the expression of a template hole.
func (sh *jsShared) hole(from, to, depth int) *expr {
	line := sh.lineAt(from)
	if depth > 8 || to <= from {
		return &expr{K: eBad, Line: line}
	}
	y := newJSParser(sh, from, to, depth)
	var x *expr
	if !guard(func() { x = y.expr() }) || x == nil {
		return &expr{K: eBad, Line: line}
	}
	return x
}
