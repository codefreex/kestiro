// Copyright 2026 Codefreex. Licensed under the Apache License, Version 2.0.

package flow

import "strings"

// csOps are the C# operators of more than one character, longest first.
// ">>" is lexed as two ">" so that it can also close two type argument
// lists; the parser joins them when they are glued.
var csOps = []string{"??=", ">>=", "<<=", "??", "?.", "=>", "::", "++", "--", "&&", "||", "==", "!=", "<=", ">=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<", "->", ".."}

// lexCS splits C# source into tokens. Preprocessor lines are skipped. An
// interpolated string becomes one tFStr token whose Parts are the literal
// text (eStr) and the code of each hole as text (eBad), which the parser
// reads with the file it belongs to.
func lexCS(src string, line0 int) []tok {
	var out []tok
	line, i, last := line0, 0, -1
	bol := true // only blanks since the line began
	add := func(t tok, start, end int) {
		t.Glued = start == last
		out = append(out, t)
		last = end
		bol = false
	}
	for i < len(src) {
		c := src[i]
		switch {
		case c == '\n':
			line++
			i++
			bol = true
		case c == ' ' || c == '\t' || c == '\r' || c == '\f' || c == '\v':
			i++
		case c == '#' && bol:
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case strings.HasPrefix(src[i:], "//"):
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case strings.HasPrefix(src[i:], "/*"):
			end := strings.Index(src[i+2:], "*/")
			if end < 0 {
				return append(out, tok{K: tEOF, Line: line})
			}
			line += strings.Count(src[i:i+2+end], "\n")
			i += end + 4
		case c == '$' || c == '@' && i+1 < len(src) && (src[i+1] == '"' || src[i+1] == '$'):
			j, dollars, verbatim := i, 0, false
			for j < len(src) && (src[j] == '$' || src[j] == '@') {
				if src[j] == '$' {
					dollars++
				} else {
					verbatim = true
				}
				j++
			}
			if j >= len(src) || src[j] != '"' {
				add(tok{K: tOp, S: src[i:j], Line: line}, i, j)
				i = j
				continue
			}
			t, n, nl := csString(src[j:], dollars, verbatim, line)
			add(t, i, j+n)
			line += nl
			i = j + n
		case c == '"':
			t, n, nl := csString(src[i:], 0, false, line)
			add(t, i, i+n)
			line += nl
			i += n
		case c == '\'':
			start := i
			i++
			var sb strings.Builder
			for k := 0; i < len(src) && src[i] != '\'' && src[i] != '\n' && k < 12; k++ {
				if src[i] == '\\' && i+1 < len(src) {
					i++
					switch src[i] {
					case 'u', 'x', 'U':
						i++
						for i < len(src) && isHexDigit(src[i]) {
							i++
						}
						sb.WriteByte('?')
						continue
					}
					sb.WriteByte(unescape(src[i]))
				} else {
					sb.WriteByte(src[i])
				}
				i++
			}
			if i < len(src) && src[i] == '\'' {
				i++
			}
			add(tok{K: tChar, S: sb.String(), Line: line}, start, i)
		case c == '@' && i+1 < len(src) && isIdentStart(src[i+1]):
			start := i
			i++
			for i < len(src) && isIdentPart(src[i]) && src[i] != '$' {
				i++
			}
			add(tok{K: tIdent, S: src[start+1 : i], Line: line}, start, i)
		case isIdentStart(c):
			start := i
			for i < len(src) && isIdentPart(src[i]) && src[i] != '$' {
				i++
			}
			add(tok{K: tIdent, S: src[start:i], Line: line}, start, i)
		case isDigit(c) || c == '.' && i+1 < len(src) && isDigit(src[i+1]):
			start := i
			if c == '0' && i+1 < len(src) && strings.IndexByte("xXbB", src[i+1]) >= 0 {
				i += 2
				for i < len(src) && (isHexDigit(src[i]) || src[i] == '_') {
					i++
				}
			} else {
				for i < len(src) && (isDigit(src[i]) || src[i] == '_') {
					i++
				}
				if i+1 < len(src) && src[i] == '.' && isDigit(src[i+1]) {
					i++
					for i < len(src) && (isDigit(src[i]) || src[i] == '_') {
						i++
					}
				}
				if i < len(src) && (src[i] == 'e' || src[i] == 'E') {
					k := i + 1
					if k < len(src) && (src[k] == '+' || src[k] == '-') {
						k++
					}
					if k < len(src) && isDigit(src[k]) {
						i = k
						for i < len(src) && isDigit(src[i]) {
							i++
						}
					}
				}
			}
			for i < len(src) && strings.IndexByte("uUlLfFdDmM", src[i]) >= 0 {
				i++
			}
			add(tok{K: tNum, S: src[start:i], Line: line}, start, i)
		default:
			op := string(rune(c))
			for _, o := range csOps {
				if strings.HasPrefix(src[i:], o) {
					op = o
					break
				}
			}
			if op == "?." && i+2 < len(src) && isDigit(src[i+2]) {
				op = "?"
			}
			start := i
			i += len(op)
			add(tok{K: tOp, S: op, Line: line}, start, i)
		}
	}
	return append(out, tok{K: tEOF, Line: line})
}

func isHexDigit(c byte) bool {
	return isDigit(c) || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// csString reads a string literal that starts at the opening quote of s:
// regular, verbatim (@), raw ("""), and their interpolated ($) forms. It
// returns the token, how many bytes it used and how many lines it spans.
func csString(s string, dollars int, verbatim bool, line int) (tok, int, int) {
	q := 0
	for q < len(s) && s[q] == '"' {
		q++
	}
	if q >= 3 && !verbatim {
		return csRawString(s, q, dollars, line)
	}
	var parts []*expr
	var lit strings.Builder
	nl := 0
	litLine := line
	flush := func() {
		if lit.Len() > 0 {
			parts = append(parts, &expr{K: eStr, S: lit.String(), Line: litLine})
			lit.Reset()
		}
		litLine = line + nl
	}
	i := 1
	for i < len(s) {
		ch := s[i]
		if ch == '"' {
			if verbatim && i+1 < len(s) && s[i+1] == '"' {
				lit.WriteByte('"')
				i += 2
				continue
			}
			i++
			break
		}
		if ch == '\n' {
			if !verbatim {
				break // an unclosed string ends with its line
			}
			nl++
		}
		if ch == '\\' && !verbatim && i+1 < len(s) && s[i+1] != '\n' {
			lit.WriteByte(unescape(s[i+1]))
			i += 2
			continue
		}
		if dollars > 0 && ch == '{' {
			if i+1 < len(s) && s[i+1] == '{' {
				lit.WriteByte('{')
				i += 2
				continue
			}
			end := csHoleEnd(s, i+1)
			if end < 0 {
				lit.WriteByte(ch)
				i++
				continue
			}
			flush()
			parts = append(parts, &expr{K: eBad, S: csHoleCode(s[i+1 : end]), Line: line + nl})
			nl += strings.Count(s[i:end], "\n")
			litLine = line + nl
			i = end + 1
			continue
		}
		if dollars > 0 && ch == '}' && i+1 < len(s) && s[i+1] == '}' {
			lit.WriteByte('}')
			i += 2
			continue
		}
		lit.WriteByte(ch)
		i++
	}
	if dollars == 0 {
		return tok{K: tStr, S: lit.String(), Line: line}, i, nl
	}
	flush()
	return tok{K: tFStr, Parts: parts, Line: line}, i, nl
}

// csRawString reads a raw string literal opened by q quotes. A raw string
// that starts on its own line drops that line break and the indentation of
// its closing line.
func csRawString(s string, q, dollars, line int) (tok, int, int) {
	delim := strings.Repeat(`"`, q)
	end := strings.Index(s[q:], delim)
	n := len(s)
	body := s[q:]
	if end >= 0 {
		body = s[q : q+end]
		n = q + end + q
		for n < len(s) && s[n] == '"' {
			n++
		}
	}
	nl := strings.Count(s[:n], "\n")
	if k := strings.IndexByte(body, '\n'); k >= 0 && strings.TrimSpace(body[:k]) == "" {
		body = body[k+1:]
		if j := strings.LastIndexByte(body, '\n'); j >= 0 && strings.TrimSpace(body[j+1:]) == "" {
			indent := body[j+1:]
			body = body[:j]
			lines := strings.Split(body, "\n")
			for i, l := range lines {
				lines[i] = strings.TrimPrefix(strings.TrimSuffix(l, "\r"), indent)
			}
			body = strings.Join(lines, "\n")
		}
	}
	if dollars == 0 {
		return tok{K: tStr, S: body, Line: line}, n, nl
	}
	var parts []*expr
	var lit strings.Builder
	flush := func() {
		if lit.Len() > 0 {
			parts = append(parts, &expr{K: eStr, S: lit.String(), Line: line})
			lit.Reset()
		}
	}
	for i := 0; i < len(body); {
		if body[i] != '{' {
			lit.WriteByte(body[i])
			i++
			continue
		}
		k := 0
		for i+k < len(body) && body[i+k] == '{' {
			k++
		}
		if k < dollars {
			lit.WriteString(body[i : i+k])
			i += k
			continue
		}
		lit.WriteString(body[i : i+k-dollars])
		start := i + k
		stop := csHoleEnd(body, start)
		if stop < 0 {
			lit.WriteString(body[start:])
			break
		}
		flush()
		parts = append(parts, &expr{K: eBad, S: csHoleCode(body[start:stop]), Line: line + strings.Count(body[:start], "\n")})
		i = stop
		for c := 0; c < dollars && i < len(body) && body[i] == '}'; c++ {
			i++
		}
	}
	flush()
	return tok{K: tFStr, Parts: parts, Line: line}, n, nl
}

// csHoleEnd finds the "}" that closes a hole whose code starts at i, past
// nested brackets and string literals; -1 when there is none.
func csHoleEnd(s string, i int) int {
	d := 0
	for i < len(s) {
		switch c := s[i]; c {
		case '(', '[', '{':
			d++
		case ')', ']':
			d--
		case '}':
			if d == 0 {
				return i
			}
			d--
		case '"', '\'', '$', '@':
			if n := csSkipLiteral(s[i:]); n > 0 {
				i += n
				continue
			}
		}
		i++
	}
	return -1
}

// csSkipLiteral returns the length of the string or character literal at
// the start of s, or 0 when there is none.
func csSkipLiteral(s string) int {
	j, dollars, verbatim := 0, 0, false
	for j < len(s) && (s[j] == '$' || s[j] == '@') {
		if s[j] == '$' {
			dollars++
		} else {
			verbatim = true
		}
		j++
	}
	if j < len(s) && s[j] == '"' {
		_, n, _ := csString(s[j:], dollars, verbatim, 0)
		return j + n
	}
	if j == 0 && len(s) > 0 && s[0] == '\'' {
		for k := 1; k < len(s) && k < 12; k++ {
			if s[k] == '\\' {
				k++
				continue
			}
			if s[k] == '\'' || s[k] == '\n' {
				return k + 1
			}
		}
	}
	return 0
}

// csHoleCode cuts the alignment (",10") and format (":N2") from the code
// of an interpolation hole.
func csHoleCode(s string) string {
	d := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(', '[', '{':
			d++
		case ')', ']', '}':
			d--
		case '"', '\'', '$', '@':
			if n := csSkipLiteral(s[i:]); n > 0 {
				i += n - 1
			}
		case ',', ':':
			if d == 0 && !(s[i] == ':' && i+1 < len(s) && s[i+1] == ':') && !(s[i] == ':' && i > 0 && s[i-1] == ':') {
				return s[:i]
			}
		}
	}
	return s
}
