// Copyright 2026 Codefreex. Licensed under the Apache License, Version 2.0.

package flow

import "strings"

var cOps = []string{"<<=", ">>=", "...", "->", "++", "--", "==", "!=", "<=", ">=", "&&", "||",
	"<<", ">>", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "::"}

var cKeywords = map[string]bool{
	"auto": true, "break": true, "case": true, "char": true, "const": true, "continue": true,
	"default": true, "do": true, "double": true, "else": true, "enum": true, "extern": true,
	"float": true, "for": true, "goto": true, "if": true, "inline": true, "int": true,
	"long": true, "register": true, "restrict": true, "return": true, "short": true,
	"signed": true, "sizeof": true, "static": true, "struct": true, "switch": true,
	"typedef": true, "union": true, "unsigned": true, "void": true, "volatile": true,
	"while": true, "_Bool": true, "bool": true, "class": true, "namespace": true,
	"using": true, "template": true, "typename": true, "public": true, "private": true,
	"protected": true, "virtual": true, "new": true, "delete": true, "this": true,
	"true": true, "false": true, "nullptr": true, "operator": true,
}

// lexC splits C or C++ source into tokens. Preprocessor lines are dropped:
// the engine follows the code as written, not after macro expansion.
func lexC(src string) []tok {
	out := make([]tok, 0, len(src)/3+1)
	line, i := 1, 0
	add := func(k tokKind, s string) { out = append(out, tok{K: k, S: s, Line: line}) }
	for i < len(src) {
		c := src[i]
		switch {
		case c == '\n':
			line++
			i++
		case c == ' ' || c == '\t' || c == '\r' || c == '\f' || c == '\v':
			i++
		case c == '#' && (i == 0 || src[i-1] == '\n' || onlySpaceBefore(src, i)):
			for i < len(src) && src[i] != '\n' {
				if src[i] == '\\' && i+1 < len(src) && src[i+1] == '\n' {
					line++
					i += 2
					continue
				}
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
		case c == '"' || c == '\'':
			s, n, nl := cQuoted(src[i:], c)
			add(tStr, s)
			if c == '\'' {
				out[len(out)-1].K = tChar
			}
			line += nl
			i += n
		case isIdentStart(c) && c != '$':
			start := i
			i++
			for i < len(src) && (isIdentPart(src[i]) && src[i] != '$') {
				i++
			}
			add(tIdent, src[start:i])
		case c >= '0' && c <= '9':
			start := i
			i++
			for i < len(src) {
				d := src[i]
				if d >= '0' && d <= '9' || d >= 'a' && d <= 'f' || d >= 'A' && d <= 'F' || d == 'x' || d == 'X' || d == '.' || d == 'u' || d == 'U' || d == 'l' || d == 'L' {
					i++
					continue
				}
				break
			}
			add(tNum, src[start:i])
		default:
			op := ""
			for _, o := range cOps {
				if strings.HasPrefix(src[i:], o) {
					op = o
					break
				}
			}
			if op == "" {
				op = string(c)
			}
			add(tOp, op)
			i += len(op)
		}
	}
	return append(out, tok{K: tEOF, Line: line})
}

func onlySpaceBefore(src string, i int) bool {
	for j := i - 1; j >= 0 && src[j] != '\n'; j-- {
		if src[j] != ' ' && src[j] != '\t' && src[j] != '\r' {
			return false
		}
	}
	return true
}

func cQuoted(src string, q byte) (string, int, int) {
	i := 1
	nl := 0
	var b strings.Builder
	for i < len(src) {
		c := src[i]
		if c == '\\' && i+1 < len(src) {
			b.WriteByte(src[i+1])
			i += 2
			continue
		}
		if c == q {
			return b.String(), i + 1, nl
		}
		if c == '\n' {
			nl++
		}
		b.WriteByte(c)
		i++
	}
	return b.String(), i, nl
}
