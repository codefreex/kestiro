// Copyright 2026 Codefreex. Licensed under the Apache License, Version 2.0.

package flow

import "strings"

// ktTok is one Kotlin token. Kotlin ends statements at line breaks, so a
// token records whether a line break comes before it.
type ktTok struct {
	K     tokKind
	S     string
	Line  int
	NL    bool // a line break comes before this token
	Glued bool // no space between this token and the previous one
	Parts []ktPart
}

// ktPart is one piece of a string template: literal text, or the code of
// a "$name" or "${expr}" hole.
type ktPart struct {
	code bool
	s    string
	line int
}

var ktOps = []string{"===", "!==", "..<", "?.", "?:", "::", "->", "++", "--", "&&", "||", "==", "!=", "<=", ">=", "+=", "-=", "*=", "/=", "%=", "..", "!!"}

// maxKtNest bounds strings inside templates inside strings.
const maxKtNest = 48

func lexKt(src string, firstLine int) []ktTok {
	var out []ktTok
	line, i, last := firstLine, 0, -1
	nl := false
	if strings.HasPrefix(src, "#!") {
		for i < len(src) && src[i] != '\n' {
			i++
		}
	}
	add := func(k tokKind, s string, ln, start, end int, parts []ktPart) {
		out = append(out, ktTok{K: k, S: s, Line: ln, NL: nl, Glued: start == last, Parts: parts})
		last, nl = end, false
	}
	for i < len(src) {
		c := src[i]
		switch {
		case c == '\n':
			line++
			i++
			nl = true
		case c == ' ' || c == '\t' || c == '\r' || c == '\f' || c == 0xef && strings.HasPrefix(src[i:], "\ufeff"):
			if c == 0xef {
				i += 3
			} else {
				i++
			}
		case strings.HasPrefix(src[i:], "//"):
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case strings.HasPrefix(src[i:], "/*"):
			// Kotlin block comments nest.
			depth := 0
			for i < len(src) {
				if strings.HasPrefix(src[i:], "/*") {
					depth++
					i += 2
					continue
				}
				if strings.HasPrefix(src[i:], "*/") {
					depth--
					i += 2
					if depth == 0 {
						break
					}
					continue
				}
				if src[i] == '\n' {
					line++
					nl = true
				}
				i++
			}
		case c == '"':
			start, ln := i, line
			parts, end, lines := ktString(src, i, line, 0)
			i = end
			line += lines
			lit, ok := ktLiteral(parts)
			if ok {
				add(tStr, lit, ln, start, i, nil)
			} else {
				add(tFStr, "", ln, start, i, parts)
			}
		case c == '\'':
			start := i
			j := i + 1
			var sb strings.Builder
			for j < len(src) && src[j] != '\'' && src[j] != '\n' {
				if src[j] == '\\' && j+1 < len(src) {
					if src[j+1] == 'u' && j+5 < len(src) {
						sb.WriteByte('?')
						j += 6
						continue
					}
					sb.WriteByte(unescape(src[j+1]))
					j += 2
					continue
				}
				sb.WriteByte(src[j])
				j++
			}
			if j < len(src) && src[j] == '\'' {
				j++
			}
			i = j
			add(tChar, sb.String(), line, start, i, nil)
		case c == '`':
			start := i
			j := i + 1
			for j < len(src) && src[j] != '`' && src[j] != '\n' {
				j++
			}
			name := src[i+1 : j]
			if j < len(src) && src[j] == '`' {
				j++
			}
			i = j
			add(tIdent, name, line, start, i, nil)
		case isDigit(c) || c == '.' && i+1 < len(src) && isDigit(src[i+1]) && (i == 0 || src[i-1] != '.'):
			start := i
			i = ktNumberEnd(src, i)
			add(tNum, src[start:i], line, start, i, nil)
		case c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80:
			start := i
			for i < len(src) && (src[i] == '_' || isDigit(src[i]) || src[i] >= 'a' && src[i] <= 'z' || src[i] >= 'A' && src[i] <= 'Z' || src[i] >= 0x80) {
				i++
			}
			add(tIdent, src[start:i], line, start, i, nil)
		default:
			start := i
			op := string(c)
			for _, o := range ktOps {
				if strings.HasPrefix(src[i:], o) {
					op = o
					break
				}
			}
			i += len(op)
			add(tOp, op, line, start, i, nil)
		}
	}
	out = append(out, ktTok{K: tEOF, Line: line, NL: true})
	return out
}

func ktNumberEnd(src string, i int) int {
	if strings.HasPrefix(src[i:], "0x") || strings.HasPrefix(src[i:], "0X") || strings.HasPrefix(src[i:], "0b") || strings.HasPrefix(src[i:], "0B") {
		i += 2
		for i < len(src) && (isIdentPart(src[i]) && src[i] != '$') {
			i++
		}
		return i
	}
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
		j := i + 1
		if j < len(src) && (src[j] == '+' || src[j] == '-') {
			j++
		}
		if j < len(src) && isDigit(src[j]) {
			i = j
			for i < len(src) && isDigit(src[i]) {
				i++
			}
		}
	}
	for i < len(src) && strings.IndexByte("fFdDlLuU", src[i]) >= 0 {
		i++
	}
	return i
}

// ktLiteral joins the parts of a string without holes.
func ktLiteral(parts []ktPart) (string, bool) {
	var sb strings.Builder
	for _, p := range parts {
		if p.code {
			return "", false
		}
		sb.WriteString(p.s)
	}
	return sb.String(), true
}

// ktString reads a string literal starting at src[i] (a quote) and returns
// its parts, the index after it and the line breaks inside it.
func ktString(src string, i, line, nest int) ([]ktPart, int, int) {
	raw := strings.HasPrefix(src[i:], `"""`)
	if raw {
		i += 3
	} else {
		i++
	}
	var parts []ktPart
	var sb strings.Builder
	lines := 0
	flush := func() {
		if sb.Len() > 0 {
			parts = append(parts, ktPart{s: sb.String()})
			sb.Reset()
		}
	}
	for i < len(src) {
		c := src[i]
		switch {
		case raw && strings.HasPrefix(src[i:], `"""`):
			// Extra quotes before the closing three belong to the text.
			for i+3 < len(src) && src[i+3] == '"' {
				sb.WriteByte('"')
				i++
			}
			flush()
			return parts, i + 3, lines
		case !raw && c == '"':
			flush()
			return parts, i + 1, lines
		case !raw && c == '\n':
			flush()
			return parts, i, lines
		case !raw && c == '\\' && i+1 < len(src):
			if src[i+1] == 'u' && i+5 < len(src) {
				sb.WriteByte('?')
				i += 6
				continue
			}
			sb.WriteByte(unescape(src[i+1]))
			i += 2
		case c == '$' && i+1 < len(src) && src[i+1] == '{' && nest < maxKtNest:
			end := ktBraceEnd(src, i+1, nest+1)
			if end < 0 {
				sb.WriteString(src[i:])
				i = len(src)
				continue
			}
			flush()
			parts = append(parts, ktPart{code: true, s: src[i+2 : end-1], line: line + lines})
			lines += strings.Count(src[i:end], "\n")
			i = end
		case c == '$' && i+1 < len(src) && (src[i+1] == '_' || src[i+1] >= 'a' && src[i+1] <= 'z' || src[i+1] >= 'A' && src[i+1] <= 'Z'):
			j := i + 1
			for j < len(src) && (src[j] == '_' || isDigit(src[j]) || src[j] >= 'a' && src[j] <= 'z' || src[j] >= 'A' && src[j] <= 'Z') {
				j++
			}
			flush()
			parts = append(parts, ktPart{code: true, s: src[i+1 : j], line: line + lines})
			i = j
		default:
			if c == '\n' {
				lines++
			}
			sb.WriteByte(c)
			i++
		}
	}
	flush()
	return parts, i, lines
}

// ktBraceEnd returns the index after the brace that closes src[i], or -1.
func ktBraceEnd(src string, i, nest int) int {
	depth := 0
	for i < len(src) {
		c := src[i]
		switch {
		case c == '{':
			depth++
			i++
		case c == '}':
			depth--
			i++
			if depth == 0 {
				return i
			}
		case c == '"':
			if nest >= maxKtNest {
				return -1
			}
			_, end, _ := ktString(src, i, 0, nest+1)
			if end <= i {
				return -1
			}
			i = end
		case c == '\'':
			j := i + 1
			for j < len(src) && src[j] != '\'' && src[j] != '\n' {
				if src[j] == '\\' {
					j++
				}
				j++
			}
			i = j + 1
		case strings.HasPrefix(src[i:], "//"):
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case strings.HasPrefix(src[i:], "/*"):
			end := strings.Index(src[i+2:], "*/")
			if end < 0 {
				return -1
			}
			i += end + 4
		default:
			i++
		}
	}
	return -1
}
