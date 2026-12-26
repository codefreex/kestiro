// Copyright 2026 Codefreex. Licensed under the Apache License, Version 2.0.

package flow

import "strings"

var pyOps = []string{"**=", "//=", ">>=", "<<=", "...", "->", ":=", "==", "!=", "<=", ">=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "@=", "**", "//", "<<", ">>"}

// lexPy splits Python source into tokens with indentation tokens. Format
// strings are parsed in place; depth bounds how deep they nest.
func lexPy(src string, firstLine, depth int) []tok {
	var out []tok
	line, i, nest := firstLine, 0, 0
	indents := []int{0}
	bol := true
	last := -1
	for i < len(src) {
		if bol && nest == 0 {
			col, k := 0, i
			for k < len(src) && (src[k] == ' ' || src[k] == '\t' || src[k] == '\f') {
				if src[k] == '\t' {
					col += 8 - col%8
				} else {
					col++
				}
				k++
			}
			if k >= len(src) {
				break
			}
			if src[k] == '\n' || src[k] == '\r' || src[k] == '#' {
				for k < len(src) && src[k] != '\n' {
					k++
				}
				i = k + 1
				line++
				continue
			}
			i = k
			if col > indents[len(indents)-1] {
				indents = append(indents, col)
				out = append(out, tok{K: tIndent, Line: line})
			}
			for col < indents[len(indents)-1] {
				indents = indents[:len(indents)-1]
				out = append(out, tok{K: tDedent, Line: line})
			}
			bol = false
		}
		c := src[i]
		switch {
		case c == '\n':
			if nest == 0 {
				out = append(out, tok{K: tNewline, Line: line})
				bol = true
			}
			line++
			i++
		case c == ' ' || c == '\t' || c == '\r' || c == '\f':
			i++
		case c == '#':
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case c == '\\' && i+1 < len(src) && (src[i+1] == '\n' || src[i+1] == '\r'):
			for i < len(src) && src[i] != '\n' {
				i++
			}
			i++
			line++
		default:
			start := i
			if q, raw, isF := pyStrPrefix(src[i:]); q >= 0 {
				t, n, nl := lexPyString(src[i:], q, raw, isF, line, depth)
				t.Glued = start == last
				out = append(out, t)
				i += n
				line += nl
				last = i
				continue
			}
			t := tok{Line: line, Glued: start == last}
			switch {
			case isIdentStart(c) && c != '$':
				for i < len(src) && isIdentPart(src[i]) {
					i++
				}
				t.K, t.S = tIdent, src[start:i]
			case isDigit(c) || c == '.' && i+1 < len(src) && isDigit(src[i+1]):
				for i < len(src) && (isIdentPart(src[i]) || src[i] == '.') {
					i++
				}
				t.K, t.S = tNum, src[start:i]
			default:
				op := string(rune(c))
				for _, o := range pyOps {
					if strings.HasPrefix(src[i:], o) {
						op = o
						break
					}
				}
				switch op {
				case "(", "[", "{":
					nest++
				case ")", "]", "}":
					if nest > 0 {
						nest--
					}
				}
				i += len(op)
				t.K, t.S = tOp, op
			}
			out = append(out, t)
			last = i
		}
	}
	out = append(out, tok{K: tNewline, Line: line})
	for range indents[1:] {
		out = append(out, tok{K: tDedent, Line: line})
	}
	return append(out, tok{K: tEOF, Line: line})
}

// pyStrPrefix returns the offset of the opening quote when s starts a string
// literal (or -1), and whether it is raw or a format string.
func pyStrPrefix(s string) (quote int, raw, format bool) {
	for k := 0; k < len(s) && k < 3; k++ {
		switch s[k] {
		case '\'', '"':
			return k, raw, format
		case 'r', 'R':
			raw = true
		case 'f', 'F', 't', 'T':
			format = true
		case 'b', 'B', 'u', 'U':
		default:
			return -1, false, false
		}
	}
	return -1, false, false
}

// skipPyString returns the length of the string literal at the start of s.
func skipPyString(s string, q int, format bool) int {
	mark := s[q : q+1]
	if strings.HasPrefix(s[q:], strings.Repeat(mark, 3)) {
		mark = strings.Repeat(mark, 3)
	}
	for i := q + len(mark); i < len(s); i++ {
		switch {
		case s[i] == '\\':
			i++
		case strings.HasPrefix(s[i:], mark):
			return i + len(mark)
		case format && s[i] == '{':
			if i+1 < len(s) && s[i+1] == '{' {
				i++
				continue
			}
			i += skipPyBrace(s[i:]) - 1
		case s[i] == '\n' && len(mark) == 1:
			return i
		}
	}
	return len(s)
}

// skipPyBrace returns the length of a "{...}" field, strings included.
func skipPyBrace(s string) int {
	d := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '{', '(', '[':
			d++
		case '}', ')', ']':
			d--
			if d == 0 {
				return i + 1
			}
		case '\'', '"':
			k, f := i, false
			for k > 0 && i-k < 2 && strings.IndexByte("fFrRbBuU", s[k-1]) >= 0 {
				k--
				f = f || s[k] == 'f' || s[k] == 'F'
			}
			i += skipPyString(s[i:], 0, f) - 1
		}
	}
	return len(s)
}

func lexPyString(s string, q int, raw, format bool, line, depth int) (t tok, n, newlines int) {
	n = skipPyString(s, q, format)
	newlines = strings.Count(s[:n], "\n")
	ql := 1
	if strings.HasPrefix(s[q:], strings.Repeat(s[q:q+1], 3)) {
		ql = 3
	}
	body := s[min(q+ql, n):max(min(q+ql, n), n-ql)]
	t = tok{K: tStr, Line: line}
	if !format || depth > 4 {
		t.S = pyText(body, raw)
		return t, n, newlines
	}
	t.K = tFStr
	lit := 0
	flush := func(end int) {
		if end > lit {
			txt := strings.ReplaceAll(strings.ReplaceAll(body[lit:end], "{{", "{"), "}}", "}")
			t.Parts = append(t.Parts, &expr{K: eStr, S: pyText(txt, raw), Line: line + strings.Count(body[:lit], "\n")})
		}
	}
	for i := 0; i < len(body); i++ {
		if body[i] != '{' {
			continue
		}
		if i+1 < len(body) && body[i+1] == '{' {
			i++
			continue
		}
		flush(i)
		l := skipPyBrace(body[i:])
		inner := body[i+1 : max(i+1, i+l-1)]
		ln := line + strings.Count(body[:i], "\n")
		if e := parsePyExpr(fieldExpr(inner), ln, depth+1); e != nil {
			t.Parts = append(t.Parts, e)
		}
		i += l - 1
		lit = i + 1
	}
	flush(len(body))
	return t, n, newlines
}

// fieldExpr cuts a conversion ("!r"), a format spec (":>10") or a debug "="
// from the text of a replacement field.
func fieldExpr(s string) string {
	d := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(', '[', '{':
			d++
		case ')', ']', '}':
			d--
		case '\'', '"':
			i += skipPyString(s[i:], 0, true) - 1
		case ':':
			if d == 0 {
				return s[:i]
			}
		case '!':
			if d == 0 && i+1 < len(s) && s[i+1] != '=' {
				return s[:i]
			}
		case '=':
			if d == 0 && strings.TrimSpace(s[i+1:]) == "" && i > 0 && strings.IndexByte("=!<>", s[i-1]) < 0 {
				return s[:i]
			}
		}
	}
	return s
}

func pyText(s string, raw bool) string {
	if raw || !strings.Contains(s, `\`) {
		return s
	}
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			sb.WriteByte(s[i])
			continue
		}
		i++
		if s[i] == '\n' {
			continue
		}
		sb.WriteByte(unescape(s[i]))
	}
	return sb.String()
}
