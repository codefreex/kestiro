// Copyright 2026 Codefreex. Licensed under the Apache License, Version 2.0.

package flow

import (
	"strconv"
	"strings"
)

type tokKind uint8

const (
	tEOF tokKind = iota
	tIdent
	tNum
	tStr
	tChar
	tOp
	tNewline
	tIndent
	tDedent
	tFStr
)

type tok struct {
	K    tokKind
	S    string
	Line int
	// Glued: no space between this token and the previous one.
	Glued bool
	// Parts of a Python format string.
	Parts []*expr
}

func isIdentStart(c byte) bool {
	return c == '_' || c == '$' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isIdentPart(c byte) bool { return isIdentStart(c) || isDigit(c) }

var javaOps = []string{"...", "->", "::", "++", "--", "&&", "||", "==", "!=", "<<=", "<=", ">=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<"}

func lexJava(src string) []tok {
	var out []tok
	line, i, last := 1, 0, -1
	add := func(k tokKind, s string, ln, start, end int) {
		out = append(out, tok{K: k, S: s, Line: ln, Glued: start == last})
		last = end
	}
	for i < len(src) {
		c := src[i]
		switch {
		case c == '\n':
			line++
			i++
		case c == ' ' || c == '\t' || c == '\r' || c == '\f':
			i++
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
		case strings.HasPrefix(src[i:], `"""`):
			start, ln := i, line
			end := strings.Index(src[i+3:], `"""`)
			if end < 0 {
				return append(out, tok{K: tEOF, Line: line})
			}
			body := src[i+3 : i+3+end]
			line += strings.Count(body, "\n")
			i += end + 6
			add(tStr, strings.TrimLeft(body, " \t\r\n"), ln, start, i)
		case c == '"' || c == '\'':
			start := i
			i++
			var sb strings.Builder
			for i < len(src) && src[i] != c && src[i] != '\n' {
				if src[i] == '\\' && i+1 < len(src) {
					i++
					sb.WriteByte(unescape(src[i]))
				} else {
					sb.WriteByte(src[i])
				}
				i++
			}
			if i < len(src) && src[i] == c {
				i++
			}
			k := tStr
			if c == '\'' {
				k = tChar
			}
			add(k, sb.String(), line, start, i)
		case isIdentStart(c):
			start := i
			for i < len(src) && isIdentPart(src[i]) {
				i++
			}
			add(tIdent, src[start:i], line, start, i)
		case isDigit(c) || c == '.' && i+1 < len(src) && isDigit(src[i+1]):
			start := i
			for i < len(src) && (isIdentPart(src[i]) || src[i] == '.' && i+1 < len(src) && isDigit(src[i+1])) {
				i++
			}
			add(tNum, src[start:i], line, start, i)
		default:
			op := string(rune(c))
			for _, o := range javaOps {
				if strings.HasPrefix(src[i:], o) {
					op = o
					break
				}
			}
			start := i
			i += len(op)
			add(tOp, op, line, start, i)
		}
	}
	return append(out, tok{K: tEOF, Line: line})
}

func unescape(c byte) byte {
	switch c {
	case 'n':
		return '\n'
	case 't':
		return '\t'
	case 'r':
		return '\r'
	case '0':
		return 0
	}
	return c
}

func numExpr(s string, line int) *expr {
	t := strings.ReplaceAll(strings.TrimRight(s, "lL"), "_", "")
	if n, err := strconv.ParseInt(t, 0, 64); err == nil {
		return &expr{K: eNum, I: n, Line: line}
	}
	return &expr{K: eNum, S: s, Line: line}
}
