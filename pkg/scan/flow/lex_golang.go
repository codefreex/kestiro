// Copyright 2026 Codefreex. Licensed under the Apache License, Version 2.0.

package flow

import (
	"strconv"
	"strings"
	"unicode/utf8"
)

var goOps = []string{"<<=", ">>=", "&^=", "...", "&&", "||", "<-", "++", "--", "==", "!=", "<=", ">=", ":=", "+=", "-=", "*=", "/=", "%=",
	"&=", "|=", "^=", "<<", ">>", "&^"}

// goKeywords are the words that are never names. Only break, continue,
// fallthrough and return end a statement at the end of a line.
var goKeywords = map[string]bool{"break": true, "case": true, "chan": true, "const": true, "continue": true, "default": true, "defer": true,
	"else": true, "fallthrough": true, "for": true, "func": true, "go": true, "goto": true, "if": true, "import": true, "interface": true,
	"map": true, "package": true, "range": true, "return": true, "select": true, "struct": true, "switch": true, "type": true, "var": true}

// lexGo splits Go source into tokens. Like the Go compiler it ends a line
// with ";" when the line's last token can end a statement. Go tokens use
// Glued to mark a token at the very start of a line (column one), where
// gofmt puts every top-level declaration; the parser resyncs there.
func lexGo(src string) []tok {
	out := make([]tok, 0, len(src)/4+1)
	line, i := 1, 0
	semi := false
	lineStart := true
	add := func(k tokKind, s string) {
		out = append(out, tok{K: k, S: s, Line: line, Glued: lineStart})
		lineStart = false
	}
	endLine := func() {
		if semi {
			out = append(out, tok{K: tOp, S: ";", Line: line})
			semi = false
		}
	}
	for i < len(src) {
		c := src[i]
		switch {
		case c == '\n':
			endLine()
			line++
			i++
			lineStart = true
		case c == ' ' || c == '\t' || c == '\r' || c == '\f' || c == '\v':
			i++
			lineStart = false
		case strings.HasPrefix(src[i:], "//"):
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case strings.HasPrefix(src[i:], "/*"):
			end := strings.Index(src[i+2:], "*/")
			if end < 0 {
				endLine()
				return append(out, tok{K: tEOF, Line: line})
			}
			body := src[i : i+2+end]
			if n := strings.Count(body, "\n"); n > 0 {
				endLine()
				line += n
			}
			i += end + 4
		case c == '`':
			i++
			start := i
			for i < len(src) && src[i] != '`' {
				i++
			}
			body := src[start:i]
			if i < len(src) {
				i++
			}
			add(tStr, strings.ReplaceAll(body, "\r", ""))
			line += strings.Count(body, "\n")
			semi = true
		case c == '"':
			s, n := goQuoted(src[i:], '"')
			add(tStr, s)
			i += n
			semi = true
		case c == '\'':
			s, n := goQuoted(src[i:], '\'')
			add(tChar, s)
			i += n
			semi = true
		case isIdentStart(c) && c != '$':
			start := i
			for i < len(src) && isIdentPart(src[i]) && src[i] != '$' {
				i++
			}
			w := src[start:i]
			add(tIdent, w)
			semi = !goKeywords[w] || w == "break" || w == "continue" || w == "fallthrough" || w == "return"
		case isDigit(c) || c == '.' && i+1 < len(src) && isDigit(src[i+1]):
			start := i
			hex := strings.HasPrefix(src[i:], "0x") || strings.HasPrefix(src[i:], "0X")
			for i < len(src) {
				d := src[i]
				if isIdentPart(d) && d != '$' || d == '.' {
					i++
					continue
				}
				if (d == '+' || d == '-') && i > start {
					p := src[i-1] | 0x20
					if !hex && p == 'e' || hex && p == 'p' {
						i++
						continue
					}
				}
				break
			}
			add(tNum, strings.TrimSuffix(src[start:i], "i"))
			semi = true
		default:
			op := string(rune(c))
			if c >= 0x80 {
				_, n := utf8.DecodeRuneInString(src[i:])
				op = src[i : i+n]
			}
			for _, o := range goOps {
				if strings.HasPrefix(src[i:], o) {
					op = o
					break
				}
			}
			add(tOp, op)
			i += len(op)
			semi = op == ")" || op == "]" || op == "}" || op == "++" || op == "--"
		}
	}
	endLine()
	return append(out, tok{K: tEOF, Line: line})
}

// goQuoted reads an interpreted string or rune literal starting at its
// quote and returns its text and length. An unterminated literal ends at
// the line's end.
func goQuoted(s string, q byte) (string, int) {
	var sb strings.Builder
	i := 1
	for i < len(s) && s[i] != q && s[i] != '\n' {
		if s[i] != '\\' || i+1 >= len(s) {
			sb.WriteByte(s[i])
			i++
			continue
		}
		i++
		switch d := s[i]; d {
		case 'a':
			sb.WriteByte(7)
		case 'b':
			sb.WriteByte(8)
		case 'f':
			sb.WriteByte(12)
		case 'n':
			sb.WriteByte('\n')
		case 'r':
			sb.WriteByte('\r')
		case 't':
			sb.WriteByte('\t')
		case 'v':
			sb.WriteByte(11)
		case 'x', 'u', 'U':
			n := map[byte]int{'x': 2, 'u': 4, 'U': 8}[d]
			if i+1+n <= len(s) {
				if v, err := strconv.ParseUint(s[i+1:i+1+n], 16, 32); err == nil {
					if d == 'x' {
						sb.WriteByte(byte(v))
					} else {
						sb.WriteRune(rune(v))
					}
					i += n
					break
				}
			}
			sb.WriteByte(d)
		case '0', '1', '2', '3', '4', '5', '6', '7':
			if i+3 <= len(s) {
				if v, err := strconv.ParseUint(s[i:i+3], 8, 8); err == nil {
					sb.WriteByte(byte(v))
					i += 2
					break
				}
			}
			sb.WriteByte(d)
		default:
			sb.WriteByte(d)
		}
		i++
	}
	if i < len(s) && s[i] == q {
		i++
	}
	return sb.String(), i
}
