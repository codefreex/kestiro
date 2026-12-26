// Copyright 2026 Codefreex. Licensed under the Apache License, Version 2.0.

package flow

import "strings"

type rbKind uint8

const (
	rbEOF   rbKind = iota
	rbNL           // end of a statement: a line break or ";"
	rbIdent        // a local or a method name, keywords included
	rbConst        // a capitalised name
	rbIVar         // @name (S is the name)
	rbCVar         // @@name
	rbGVar         // $name
	rbNum          //
	rbStr          // a string; Parts holds its text and interpolations
	rbXStr         // a command in backticks or %x()
	rbRegex        // a regular expression
	rbSym          // :name, or :"..." with Parts
	rbWords        // %w[] or %i[]
	rbLabel        // name: in a hash or a call
	rbOp           //
)

// rbPart is a piece of a string literal: text, or the source of an
// interpolated expression.
type rbPart struct {
	code bool
	s    string
	line int
}

type rbTok struct {
	K     rbKind
	S     string
	Line  int
	Sp    bool // space or a line break before the token
	Parts []rbPart
	Words []string
}

type rbHeredoc struct {
	at                 int // token index
	id                 string
	squiggly, dash, in bool
}

type rbLexer struct {
	src   string
	i     int
	line  int
	out   []rbTok
	depth int // open ( and [
	pend  []rbHeredoc
	sp    bool
}

// rbOps are Ruby's operators, longest first where one is a prefix of another.
var rbOps = []string{"**=", "<=>", "===", "...", "<<=", ">>=", "&&=", "||=", "&.", "**", "==", "!=", ">=", "<=", "&&", "||", "<<", ">>",
	"=~", "!~", "+=", "-=", "*=", "/=", "%=", "|=", "&=", "^=", "::", "..", "->", "=>"}

// rbContinues are operators after which a line break does not end the
// statement.
var rbContinues = map[string]bool{",": true, ".": true, "&.": true, "(": true, "[": true, "{": true, "+": true, "-": true, "*": true, "/": true,
	"%": true, "**": true, "==": true, "!=": true, "===": true, "=~": true, "!~": true, "<": true, ">": true, "<=": true, ">=": true, "<=>": true,
	"&&": true, "||": true, "<<": true, ">>": true, "=": true, "+=": true, "-=": true, "*=": true, "/=": true, "||=": true, "&&=": true, "|=": true,
	"&=": true, "<<=": true, ">>=": true, "%=": true, "**=": true, "?": true, ":": true, "=>": true, "->": true, "::": true, "^": true}

// rbExprKw are keywords after which an expression starts.
var rbExprKw = map[string]bool{"if": true, "unless": true, "while": true, "until": true, "and": true, "or": true, "not": true, "return": true,
	"when": true, "in": true, "then": true, "do": true, "else": true, "elsif": true, "case": true, "begin": true, "rescue": true, "ensure": true,
	"yield": true, "break": true, "next": true, "puts": true, "print": true, "raise": true}

// rbValueKw are keywords that are values.
var rbValueKw = map[string]bool{"end": true, "self": true, "nil": true, "true": true, "false": true, "__FILE__": true, "__LINE__": true, "__method__": true}

// lexRb splits Ruby source into tokens. Heredoc bodies and interpolated
// code are kept as text in the token; the parser reads them.
func lexRb(src string, line int) []rbTok {
	l := &rbLexer{src: src, line: line}
	l.run()
	return l.out
}

func (l *rbLexer) add(t rbTok) {
	t.Sp = l.sp
	if t.Line == 0 {
		t.Line = l.line
	}
	l.sp = false
	l.out = append(l.out, t)
}

func (l *rbLexer) last() *rbTok {
	if len(l.out) == 0 {
		return nil
	}
	return &l.out[len(l.out)-1]
}

// valueEnded reports whether the last token ends a value, so that an
// operator that follows is a binary one.
func (l *rbLexer) valueEnded() bool {
	t := l.last()
	if t == nil {
		return false
	}
	switch t.K {
	case rbIdent:
		return !rbExprKw[t.S]
	case rbConst, rbIVar, rbCVar, rbGVar, rbNum, rbStr, rbXStr, rbRegex, rbSym, rbWords:
		return true
	case rbOp:
		return t.S == ")" || t.S == "]" || t.S == "}"
	}
	return false
}

// identLike: the last token is a name that may be a method called with
// arguments and no parentheses ("puts /x/", "foo %w[a]").
func (l *rbLexer) identLike() bool {
	t := l.last()
	return t != nil && t.K == rbIdent && !rbExprKw[t.S] && !rbValueKw[t.S]
}

// startsArg: a space before and none after, after a method name: the
// operator starts an argument.
func (l *rbLexer) startsArg() bool {
	if !l.sp || !l.identLike() || l.i+1 >= len(l.src) {
		return false
	}
	n := l.src[l.i+1]
	return n != ' ' && n != '\t' && n != '\n' && n != '\r' && n != '='
}

func (l *rbLexer) run() {
	bol := true
	for l.i < len(l.src) {
		c := l.src[l.i]
		if bol {
			bol = false
			if strings.HasPrefix(l.src[l.i:], "=begin") && (l.i+6 == len(l.src) || rbSpace(l.src[l.i+6])) {
				l.skipDoc()
				bol = true
				continue
			}
			if strings.HasPrefix(l.src[l.i:], "__END__") && (l.i+7 == len(l.src) || l.src[l.i+7] == '\n' || l.src[l.i+7] == '\r') {
				break
			}
		}
		switch {
		case c == '\n':
			l.newline()
			bol = true
		case c == ' ' || c == '\t' || c == '\r' || c == '\f' || c == '\v':
			l.i++
			l.sp = true
		case c == '\\' && l.i+1 < len(l.src) && (l.src[l.i+1] == '\n' || l.src[l.i+1] == '\r'):
			l.i++
			for l.i < len(l.src) && l.src[l.i] != '\n' {
				l.i++
			}
			if l.i < len(l.src) {
				l.i++
				l.line++
			}
			l.sp = true
		case c == '#':
			for l.i < len(l.src) && l.src[l.i] != '\n' {
				l.i++
			}
		case c == ';':
			l.i++
			if t := l.last(); t != nil && t.K != rbNL {
				l.add(rbTok{K: rbNL})
			}
			l.sp = true
		default:
			l.token()
		}
	}
	if t := l.last(); t != nil && t.K != rbNL {
		l.add(rbTok{K: rbNL})
	}
	l.add(rbTok{K: rbEOF})
}

func rbSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }

// skipDoc skips an =begin ... =end comment.
func (l *rbLexer) skipDoc() {
	for l.i < len(l.src) {
		e := strings.IndexByte(l.src[l.i:], '\n')
		lineText := l.src[l.i:]
		if e >= 0 {
			lineText = l.src[l.i : l.i+e]
		}
		done := strings.HasPrefix(lineText, "=end")
		if e < 0 {
			l.i = len(l.src)
		} else {
			l.i += e + 1
			l.line++
		}
		if done {
			return
		}
	}
}

func (l *rbLexer) newline() {
	l.i++
	l.line++
	if len(l.pend) > 0 {
		l.heredocs()
	}
	l.sp = true
	t := l.last()
	if l.depth > 0 || t == nil || t.K == rbNL {
		return
	}
	if t.K == rbOp && rbContinues[t.S] || t.K == rbIdent && (t.S == "and" || t.S == "or" || t.S == "not") {
		return
	}
	if l.leadingDot() {
		return
	}
	l.out = append(l.out, rbTok{K: rbNL, Line: l.line - 1})
}

// leadingDot: the next line with code starts with ".name" or "&.name", which
// continues the statement before it.
func (l *rbLexer) leadingDot() bool {
	j := l.i
	for j < len(l.src) {
		c := l.src[j]
		switch {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			j++
		case c == '#':
			for j < len(l.src) && l.src[j] != '\n' {
				j++
			}
		case c == '.':
			return j+1 < len(l.src) && l.src[j+1] != '.'
		case c == '&':
			return j+1 < len(l.src) && l.src[j+1] == '.'
		default:
			return false
		}
	}
	return false
}

// heredocs reads the bodies of heredocs started on the line just ended.
func (l *rbLexer) heredocs() {
	for _, h := range l.pend {
		start := l.line
		var lines []string
		for l.i < len(l.src) {
			e := strings.IndexByte(l.src[l.i:], '\n')
			text := l.src[l.i:]
			if e >= 0 {
				text = l.src[l.i : l.i+e]
				l.i += e + 1
			} else {
				l.i = len(l.src)
			}
			l.line++
			check := strings.TrimRight(text, "\r")
			if h.squiggly || h.dash {
				check = strings.TrimLeft(check, " \t")
			}
			if check == h.id {
				break
			}
			lines = append(lines, strings.TrimRight(text, "\r"))
		}
		if h.squiggly {
			lines = rbDedent(lines)
		}
		body := strings.Join(lines, "\n")
		if len(lines) > 0 {
			body += "\n"
		}
		var parts []rbPart
		if h.in {
			parts = rbInterp(body, start)
		} else {
			parts = []rbPart{{s: body, line: start}}
		}
		if h.at < len(l.out) {
			l.out[h.at].Parts = parts
		}
	}
	l.pend = nil
}

// rbDedent removes the indentation that every non-blank line shares.
func rbDedent(lines []string) []string {
	least := -1
	for _, s := range lines {
		if strings.TrimSpace(s) == "" {
			continue
		}
		n := len(s) - len(strings.TrimLeft(s, " \t"))
		if least < 0 || n < least {
			least = n
		}
	}
	if least <= 0 {
		return lines
	}
	out := make([]string, len(lines))
	for i, s := range lines {
		if len(s) >= least {
			out[i] = s[least:]
		} else {
			out[i] = strings.TrimLeft(s, " \t")
		}
	}
	return out
}

func (l *rbLexer) token() {
	c := l.src[l.i]
	start := l.i
	switch {
	case isIdentStart(c) && c != '$':
		l.ident()
	case isDigit(c):
		for l.i < len(l.src) {
			d := l.src[l.i]
			if isIdentPart(d) && d != '$' || d == '.' && l.i+1 < len(l.src) && isDigit(l.src[l.i+1]) ||
				(d == '+' || d == '-') && (l.src[l.i-1] == 'e' || l.src[l.i-1] == 'E') && !strings.HasPrefix(l.src[start:], "0x") {
				l.i++
				continue
			}
			break
		}
		l.add(rbTok{K: rbNum, S: l.src[start:l.i]})
	case c == '@':
		k := rbIVar
		l.i++
		if l.i < len(l.src) && l.src[l.i] == '@' {
			k = rbCVar
			l.i++
		}
		n := l.i
		for l.i < len(l.src) && isIdentPart(l.src[l.i]) && l.src[l.i] != '$' {
			l.i++
		}
		if n == l.i {
			l.add(rbTok{K: rbOp, S: "@"})
			return
		}
		l.add(rbTok{K: k, S: l.src[n:l.i]})
	case c == '$':
		l.i++
		n := l.i
		if l.i < len(l.src) && (isIdentStart(l.src[l.i]) || isDigit(l.src[l.i])) {
			for l.i < len(l.src) && isIdentPart(l.src[l.i]) && l.src[l.i] != '$' {
				l.i++
			}
		} else if l.i < len(l.src) {
			l.i++
		}
		l.add(rbTok{K: rbGVar, S: l.src[n:l.i]})
	case c == '"' || c == '`':
		line := l.line
		l.i++
		parts := l.scanStr(0, c, true, false)
		k := rbStr
		if c == '`' {
			k = rbXStr
		}
		l.addStr(rbTok{K: k, Parts: parts, Line: line})
	case c == '\'':
		line := l.line
		l.i++
		parts := l.scanStr(0, '\'', false, false)
		l.addStr(rbTok{K: rbStr, Parts: parts, Line: line})
	case c == ':':
		l.colon()
	case c == '%' && (!l.valueEnded() || l.startsArg()) && l.percent():
	case c == '/' && (!l.valueEnded() || l.startsArg()):
		line := l.line
		l.i++
		parts := l.scanStr(0, '/', true, true)
		l.flags()
		l.add(rbTok{K: rbRegex, Parts: parts, Line: line})
	case c == '?' && !l.valueEnded() && l.i+1 < len(l.src) && !rbSpace(l.src[l.i+1]) &&
		(l.i+2 >= len(l.src) || !isIdentPart(l.src[l.i+2]) || l.src[l.i+1] == '\\'):
		l.i++
		ch := string(l.src[l.i])
		if l.src[l.i] == '\\' && l.i+1 < len(l.src) {
			l.i++
			ch = string(unescape(l.src[l.i]))
		}
		l.i++
		l.add(rbTok{K: rbStr, Parts: []rbPart{{s: ch, line: l.line}}})
	case c == '<' && l.heredocStart():
	default:
		op := string(c)
		for _, o := range rbOps {
			if strings.HasPrefix(l.src[l.i:], o) {
				op = o
				break
			}
		}
		l.i += len(op)
		switch op {
		case "(", "[":
			l.depth++
		case ")", "]":
			if l.depth > 0 {
				l.depth--
			}
		}
		l.add(rbTok{K: rbOp, S: op})
	}
}

// addStr adds a string, or a label when it is "text": inside a hash.
func (l *rbLexer) addStr(t rbTok) {
	if t.K == rbStr && l.i+1 < len(l.src) && l.src[l.i] == ':' && l.src[l.i+1] != ':' && rbSpace(l.src[l.i+1]) && len(t.Parts) == 1 && !t.Parts[0].code {
		l.i++
		l.add(rbTok{K: rbLabel, S: t.Parts[0].s, Line: t.Line})
		return
	}
	l.add(t)
}

func (l *rbLexer) ident() {
	start := l.i
	for l.i < len(l.src) && isIdentPart(l.src[l.i]) && l.src[l.i] != '$' {
		l.i++
	}
	name := l.src[start:l.i]
	upper := name[0] >= 'A' && name[0] <= 'Z'
	// A method name may end in ? or !, unless that starts != or ?: ...
	if !upper && l.i < len(l.src) && (l.src[l.i] == '?' || l.src[l.i] == '!') {
		n := byte(0)
		if l.i+1 < len(l.src) {
			n = l.src[l.i+1]
		}
		if n != '=' || l.i+2 < len(l.src) && (l.src[l.i+2] == '=' || l.src[l.i+2] == '~') {
			if !(l.src[l.i] == '?' && n == ':' && l.i+2 < len(l.src) && l.src[l.i+2] != ':') {
				l.i++
				name = l.src[start:l.i]
			}
		}
	}
	// name: is a label, unless it is name::Const.
	if l.i+1 < len(l.src) && l.src[l.i] == ':' && l.src[l.i+1] != ':' {
		if t := l.last(); t == nil || !(t.K == rbOp && (t.S == "?" || t.S == "." || t.S == "&.")) {
			l.i++
			l.add(rbTok{K: rbLabel, S: name})
			return
		}
	}
	if l.i == len(l.src)-1 && l.src[l.i] == ':' {
		l.i++
		l.add(rbTok{K: rbLabel, S: name})
		return
	}
	k := rbIdent
	if upper {
		k = rbConst
	}
	l.add(rbTok{K: k, S: name})
}

func (l *rbLexer) colon() {
	if strings.HasPrefix(l.src[l.i:], "::") {
		l.i += 2
		l.add(rbTok{K: rbOp, S: "::"})
		return
	}
	symbolic := !l.valueEnded() || l.sp
	if l.i+1 < len(l.src) && symbolic {
		n := l.src[l.i+1]
		switch {
		case n == '"' || n == '\'':
			line := l.line
			l.i += 2
			parts := l.scanStr(0, n, n == '"', false)
			l.add(rbTok{K: rbSym, Parts: parts, Line: line})
			return
		case isIdentStart(n) || n == '@':
			l.i++
			s := l.i
			for l.i < len(l.src) && l.i < s+2 && (l.src[l.i] == '@' || l.src[l.i] == '$') {
				l.i++
			}
			for l.i < len(l.src) && isIdentPart(l.src[l.i]) && l.src[l.i] != '$' {
				l.i++
			}
			if l.i < len(l.src) {
				ch, m := l.src[l.i], byte(0)
				if l.i+1 < len(l.src) {
					m = l.src[l.i+1]
				}
				if (ch == '?' || ch == '!') && m != '=' || ch == '=' && m != '=' && m != '>' && m != '~' {
					l.i++
				}
			}
			l.add(rbTok{K: rbSym, S: strings.TrimLeft(l.src[s:l.i], "@$")})
			return
		}
		for _, o := range []string{"[]=", "[]", "<=>", "===", "==", "=~", "!=", "!~", "**", "+@", "-@", "<<", ">>", "<=", ">=", "+", "-", "*", "/", "%", "<", ">", "!", "&", "|", "^", "~"} {
			if strings.HasPrefix(l.src[l.i+1:], o) {
				l.i += 1 + len(o)
				l.add(rbTok{K: rbSym, S: o})
				return
			}
		}
	}
	l.i++
	l.add(rbTok{K: rbOp, S: ":"})
}

// percent reads %w[], %i[], %q(), %Q(), %(), %x(), %r{} and %s().
func (l *rbLexer) percent() bool {
	j := l.i + 1
	if j >= len(l.src) {
		return false
	}
	kind := byte('Q')
	if strings.IndexByte("qQwWiIrsx", l.src[j]) >= 0 && j+1 < len(l.src) && !isIdentPart(l.src[j+1]) && !rbSpace(l.src[j+1]) {
		kind = l.src[j]
		j++
	}
	if j >= len(l.src) {
		return false
	}
	open := l.src[j]
	if isIdentPart(open) || rbSpace(open) || open == '=' && kind == 'Q' {
		return false
	}
	close := open
	switch open {
	case '(':
		close = ')'
	case '[':
		close = ']'
	case '{':
		close = '}'
	case '<':
		close = '>'
	}
	if open == close {
		open = 0
	}
	line := l.line
	l.i = j + 1
	switch kind {
	case 'w', 'W', 'i', 'I':
		parts := l.scanStr(open, close, false, false)
		var words []string
		for _, p := range parts {
			words = append(words, strings.Fields(p.s)...)
		}
		l.add(rbTok{K: rbWords, Words: words, Line: line})
	case 'q':
		l.add(rbTok{K: rbStr, Parts: l.scanStr(open, close, false, false), Line: line})
	case 'Q':
		l.add(rbTok{K: rbStr, Parts: l.scanStr(open, close, true, false), Line: line})
	case 's':
		l.add(rbTok{K: rbSym, Parts: l.scanStr(open, close, false, false), Line: line})
	case 'x':
		l.add(rbTok{K: rbXStr, Parts: l.scanStr(open, close, true, false), Line: line})
	case 'r':
		parts := l.scanStr(open, close, true, true)
		l.flags()
		l.add(rbTok{K: rbRegex, Parts: parts, Line: line})
	}
	return true
}

func (l *rbLexer) flags() {
	for l.i < len(l.src) && strings.IndexByte("imxounse", l.src[l.i]) >= 0 {
		l.i++
	}
}

// heredocStart reads <<~ID, <<-ID or <<ID and queues the body.
func (l *rbLexer) heredocStart() bool {
	s := l.src[l.i:]
	if !strings.HasPrefix(s, "<<") || len(s) < 3 {
		return false
	}
	j := 2
	squiggly, dash := s[2] == '~', s[2] == '-'
	if squiggly || dash {
		j++
		if l.valueEnded() && !l.sp {
			return false
		}
	} else if l.valueEnded() && !l.startsArg() || !(s[j] >= 'A' && s[j] <= 'Z' || s[j] == '_' || s[j] == '"' || s[j] == '\'' || s[j] == '`') {
		return false
	}
	if j >= len(s) {
		return false
	}
	in := true
	id := ""
	switch q := s[j]; {
	case q == '"' || q == '\'' || q == '`':
		e := strings.IndexByte(s[j+1:], q)
		if e < 0 {
			return false
		}
		id = s[j+1 : j+1+e]
		in = q != '\''
		j += e + 2
	case isIdentStart(q) && q != '$':
		k := j
		for k < len(s) && isIdentPart(s[k]) && s[k] != '$' {
			k++
		}
		id = s[j:k]
		j = k
	default:
		return false
	}
	if id == "" || strings.ContainsAny(id, "\n") {
		return false
	}
	line := l.line
	l.i += j
	l.add(rbTok{K: rbStr, Line: line})
	l.pend = append(l.pend, rbHeredoc{at: len(l.out) - 1, id: id, squiggly: squiggly, dash: dash, in: in})
	return true
}

// scanStr reads a string body up to its closing delimiter. open is the
// opening bracket for delimiters that nest, else 0. In a regular expression
// escapes are kept as written.
func (l *rbLexer) scanStr(open, close byte, interp, regex bool) []rbPart {
	var parts []rbPart
	var sb strings.Builder
	line := l.line
	depth := 0
	flush := func() {
		if sb.Len() > 0 {
			parts = append(parts, rbPart{s: sb.String(), line: line})
			sb.Reset()
		}
	}
	for l.i < len(l.src) {
		c := l.src[l.i]
		switch {
		case c == '\\' && l.i+1 < len(l.src):
			n := l.src[l.i+1]
			l.i += 2
			if n == '\n' {
				l.line++
				if !interp {
					sb.WriteString("\\\n")
				}
				continue
			}
			switch {
			case regex:
				if n == close && close == '/' {
					sb.WriteByte(n)
				} else {
					sb.WriteByte('\\')
					sb.WriteByte(n)
				}
			case interp:
				sb.WriteByte(unescape(n))
			case n == close || n == '\\' || open != 0 && n == open:
				sb.WriteByte(n)
			default:
				sb.WriteByte('\\')
				sb.WriteByte(n)
			}
		case open != 0 && c == open:
			depth++
			sb.WriteByte(c)
			l.i++
		case c == close:
			l.i++
			if depth > 0 {
				depth--
				sb.WriteByte(c)
				continue
			}
			flush()
			return parts
		case interp && c == '#' && l.i+1 < len(l.src) && l.src[l.i+1] == '{':
			flush()
			end := rbSkipCode(l.src, l.i+2)
			code := l.src[l.i+2 : end]
			parts = append(parts, rbPart{code: true, s: code, line: l.line})
			l.line += strings.Count(code, "\n")
			l.i = min(end+1, len(l.src))
			line = l.line
		case interp && c == '#' && l.i+1 < len(l.src) && (l.src[l.i+1] == '@' || l.src[l.i+1] == '$') && l.i+2 < len(l.src) && (isIdentStart(l.src[l.i+2]) || l.src[l.i+2] == '@'):
			flush()
			k := l.i + 2
			for k < len(l.src) && (isIdentPart(l.src[k]) || l.src[k] == '@') && l.src[k] != '$' {
				k++
			}
			parts = append(parts, rbPart{code: true, s: l.src[l.i+1 : k], line: l.line})
			l.i = k
		default:
			if c == '\n' {
				l.line++
			}
			sb.WriteByte(c)
			l.i++
		}
	}
	flush()
	return parts
}

// rbInterp splits heredoc text into literal text and #{} code.
func rbInterp(s string, line int) []rbPart {
	var parts []rbPart
	var sb strings.Builder
	at := line
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\' && i+1 < len(s):
			i++
			if s[i] == '\n' {
				line++
				continue
			}
			sb.WriteByte(unescape(s[i]))
		case c == '#' && i+1 < len(s) && s[i+1] == '{':
			if sb.Len() > 0 {
				parts = append(parts, rbPart{s: sb.String(), line: at})
				sb.Reset()
			}
			end := rbSkipCode(s, i+2)
			code := s[i+2 : end]
			parts = append(parts, rbPart{code: true, s: code, line: line})
			line += strings.Count(code, "\n")
			i = end
			at = line
		default:
			if c == '\n' {
				line++
			}
			sb.WriteByte(c)
		}
	}
	if sb.Len() > 0 {
		parts = append(parts, rbPart{s: sb.String(), line: at})
	}
	return parts
}

// rbSkipCode returns the index of the "}" that closes interpolated code
// starting at i, quoted strings inside included.
func rbSkipCode(s string, i int) int {
	depth := 1
	for ; i < len(s); i++ {
		switch c := s[i]; c {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i
			}
		case '"', '\'', '`':
			for i++; i < len(s) && s[i] != c; i++ {
				if s[i] == '\\' {
					i++
				} else if c != '\'' && s[i] == '#' && i+1 < len(s) && s[i+1] == '{' {
					i = rbSkipCode(s, i+2)
				}
			}
		}
	}
	return len(s)
}
