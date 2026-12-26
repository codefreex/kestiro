// Copyright 2026 Codefreex. Licensed under the Apache License, Version 2.0.

package flow

import (
	"strconv"
	"strings"
	"unicode/utf8"
)

// rsOps are Rust's operators of more than one character, longest first.
// ">" is always its own token: the parser joins ">" ">" and ">" "=" when
// they touch, so that "Vec<Vec<u8>>" closes two generic lists.
var rsOps = []string{"<<=", ">>=", "...", "..=", "::", "->", "=>", "==", "!=", "<=", "&&", "||", "+=", "-=", "*=", "/=", "%=", "^=",
	"&=", "|=", "<<", ".."}

// rsKeywords are the words that are never plain names.
var rsKeywords = map[string]bool{"as": true, "break": true, "const": true, "continue": true, "else": true, "enum": true, "extern": true,
	"false": true, "fn": true, "for": true, "if": true, "impl": true, "in": true, "let": true, "loop": true, "match": true, "mod": true,
	"move": true, "mut": true, "pub": true, "ref": true, "return": true, "static": true, "struct": true, "trait": true, "true": true,
	"type": true, "unsafe": true, "use": true, "where": true, "while": true, "async": true, "await": true, "dyn": true}

// lexRs splits Rust source into tokens. Glued marks a token with no space
// before it; bol marks a token that starts its line in the first column,
// where rustfmt puts every top-level item, so the parser can resync there.
// A lifetime ('a) is a name token whose text starts with the quote.
func lexRs(src string) ([]tok, []bool) {
	out := make([]tok, 0, len(src)/4+1)
	bol := make([]bool, 0, len(src)/4+1)
	line, i := 1, 0
	glued := false
	lineStart := 0
	add := func(k tokKind, s string, ln, at int) {
		out = append(out, tok{K: k, S: s, Line: ln, Glued: glued})
		bol = append(bol, at == lineStart)
		glued = true
	}
	prevDot := func() bool {
		n := len(out)
		return n > 0 && out[n-1].K == tOp && out[n-1].S == "."
	}
	for i < len(src) {
		c := src[i]
		switch {
		case c == '\n':
			line++
			i++
			lineStart = i
			glued = false
		case c == ' ' || c == '\t' || c == '\r' || c == '\f' || c == '\v':
			i++
			glued = false
		case strings.HasPrefix(src[i:], "//"):
			for i < len(src) && src[i] != '\n' {
				i++
			}
			glued = false
		case strings.HasPrefix(src[i:], "/*"):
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
					lineStart = i + 1
				}
				i++
			}
			glued = false
		case c == '"':
			s, n, nl := rsQuoted(src[i:])
			add(tStr, s, line, i)
			i += n
			line += nl
		case (c == 'r' || c == 'b' || c == 'c') && rsStrPrefix(src[i:]) > 0:
			start := i
			p := rsStrPrefix(src[i:])
			i += p
			switch {
			case src[i] == '\'': // b'x'
				s, n := rsCharLit(src[i:])
				add(tChar, s, line, start)
				i += n
			case src[i] == '"' && !strings.ContainsRune(src[start:i], 'r'):
				s, n, nl := rsQuoted(src[i:])
				add(tStr, s, line, start)
				i += n
				line += nl
			default:
				s, n := rsRaw(src[i:])
				add(tStr, s, line, start)
				line += strings.Count(src[i:i+n], "\n")
				i += n
			}
		case c == 'r' && strings.HasPrefix(src[i:], "r#") && i+2 < len(src) && isIdentStart(src[i+2]) && src[i+2] != '$':
			start := i
			i += 2
			s := i
			for i < len(src) && isIdentPart(src[i]) && src[i] != '$' {
				i++
			}
			add(tIdent, src[s:i], line, start)
		case c == '\'':
			start := i
			if i+1 < len(src) && src[i+1] == '\\' {
				s, n := rsCharLit(src[i:])
				add(tChar, s, line, start)
				i += n
				break
			}
			r, n := utf8.DecodeRuneInString(src[i+1:])
			if i+1+n < len(src) && src[i+1+n] == '\'' && r != utf8.RuneError {
				add(tChar, string(r), line, start)
				i += 2 + n
				break
			}
			if i+1 < len(src) && isIdentStart(src[i+1]) && src[i+1] != '$' {
				j := i + 1
				for j < len(src) && isIdentPart(src[j]) && src[j] != '$' {
					j++
				}
				add(tIdent, src[i:j], line, start)
				i = j
				break
			}
			add(tOp, "'", line, start)
			i++
		case isIdentStart(c) && c != '$':
			start := i
			for i < len(src) && isIdentPart(src[i]) && src[i] != '$' {
				i++
			}
			add(tIdent, src[start:i], line, start)
		case isDigit(c):
			start := i
			if prevDot() {
				// A tuple field ("t.0.1"): digits only.
				for i < len(src) && isDigit(src[i]) {
					i++
				}
				add(tNum, src[start:i], line, start)
				break
			}
			i += rsNumLen(src[i:])
			add(tNum, src[start:i], line, start)
		default:
			op := string(rune(c))
			if c >= 0x80 {
				_, n := utf8.DecodeRuneInString(src[i:])
				op = src[i : i+n]
			}
			for _, o := range rsOps {
				if strings.HasPrefix(src[i:], o) {
					op = o
					break
				}
			}
			add(tOp, op, line, i)
			i += len(op)
		}
	}
	out = append(out, tok{K: tEOF, Line: line})
	bol = append(bol, false)
	return out, bol
}

// rsStrPrefix returns the length of a string prefix (r, b, br, c, cr,
// with raw hashes left in place) when a string or byte literal follows.
func rsStrPrefix(s string) int {
	n := 0
	for n < len(s) && n < 2 && (s[n] == 'r' || s[n] == 'b' || s[n] == 'c') {
		n++
	}
	if n == 0 || n >= len(s) {
		return 0
	}
	p := s[:n]
	switch p {
	case "r", "b", "c", "br", "cr":
	default:
		if n == 2 {
			// "bc", "rb": only the first letter can be a prefix.
			n, p = 1, s[:1]
		}
	}
	raw := strings.Contains(p, "r")
	switch {
	case s[n] == '"':
		return n
	case s[n] == '\'' && p == "b":
		return n
	case raw && s[n] == '#':
		j := n
		for j < len(s) && s[j] == '#' {
			j++
		}
		if j < len(s) && s[j] == '"' {
			return n
		}
	}
	return 0
}

// rsRaw reads a raw string starting at its hashes or quote.
func rsRaw(s string) (string, int) {
	h := 0
	for h < len(s) && s[h] == '#' {
		h++
	}
	if h >= len(s) || s[h] != '"' {
		return "", h
	}
	end := "\"" + strings.Repeat("#", h)
	body := s[h+1:]
	k := strings.Index(body, end)
	if k < 0 {
		return strings.ReplaceAll(body, "\r", ""), len(s)
	}
	return strings.ReplaceAll(body[:k], "\r", ""), h + 1 + k + len(end)
}

// rsQuoted reads a string literal from its quote: its text, its length and
// the line breaks inside it.
func rsQuoted(s string) (string, int, int) {
	var sb strings.Builder
	nl := 0
	i := 1
	for i < len(s) && s[i] != '"' {
		if s[i] == '\n' {
			nl++
		}
		if s[i] != '\\' || i+1 >= len(s) {
			if s[i] != '\r' {
				sb.WriteByte(s[i])
			}
			i++
			continue
		}
		i++
		d := s[i]
		switch d {
		case 'n':
			sb.WriteByte('\n')
		case 'r':
			sb.WriteByte('\r')
		case 't':
			sb.WriteByte('\t')
		case '0':
			sb.WriteByte(0)
		case 'x':
			if i+3 <= len(s) {
				if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
					sb.WriteByte(byte(v))
					i += 2
					break
				}
			}
			sb.WriteByte(d)
		case 'u':
			if i+1 < len(s) && s[i+1] == '{' {
				if k := strings.IndexByte(s[i:], '}'); k > 0 {
					if v, err := strconv.ParseUint(strings.ReplaceAll(s[i+2:i+k], "_", ""), 16, 32); err == nil {
						sb.WriteRune(rune(v))
					}
					i += k
					break
				}
			}
			sb.WriteByte(d)
		case '\n':
			// A line continuation: the break and the next line's indent go.
			nl++
			for i+1 < len(s) && (s[i+1] == ' ' || s[i+1] == '\t' || s[i+1] == '\n' || s[i+1] == '\r') {
				if s[i+1] == '\n' {
					nl++
				}
				i++
			}
		case '\r':
		default:
			sb.WriteByte(d)
		}
		i++
	}
	if i < len(s) {
		i++
	}
	return sb.String(), i, nl
}

// rsCharLit reads a character or byte literal from its quote.
func rsCharLit(s string) (string, int) {
	if len(s) < 2 {
		return "", len(s)
	}
	if s[1] != '\\' {
		r, n := utf8.DecodeRuneInString(s[1:])
		if 1+n < len(s) && s[1+n] == '\'' {
			return string(r), n + 2
		}
		return string(r), 1 + n
	}
	end := strings.IndexByte(s[2:], '\'')
	if end < 0 || end > 12 {
		return "", 2
	}
	body := s[2 : 2+end]
	if body == "" { // '\''
		if len(s) > 3 && s[3] == '\'' {
			return "'", 4
		}
		return "'", 3
	}
	txt, _, _ := rsQuoted("\"\\" + body + "\"")
	return txt, end + 3
}

// rsNumLen measures a number literal: digits, underscores, a fraction
// only when a digit follows the dot ("1..2" and "1.max(2)" stay apart), an
// exponent, and a type suffix.
func rsNumLen(s string) int {
	i := 0
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0o") || strings.HasPrefix(s, "0b") {
		i = 2
		for i < len(s) && (isIdentPart(s[i]) && s[i] != '$') {
			i++
		}
		return i
	}
	for i < len(s) && (isDigit(s[i]) || s[i] == '_') {
		i++
	}
	if i+1 < len(s) && s[i] == '.' && isDigit(s[i+1]) {
		i++
		for i < len(s) && (isDigit(s[i]) || s[i] == '_') {
			i++
		}
	} else if i+1 < len(s) && s[i] == '.' && s[i+1] != '.' && !isIdentStart(s[i+1]) {
		i++ // "1." is a float
	}
	if i < len(s) && (s[i] == 'e' || s[i] == 'E') {
		j := i + 1
		if j < len(s) && (s[j] == '+' || s[j] == '-') {
			j++
		}
		if j < len(s) && isDigit(s[j]) {
			i = j
			for i < len(s) && (isDigit(s[i]) || s[i] == '_') {
				i++
			}
		}
	}
	for i < len(s) && isIdentPart(s[i]) && s[i] != '$' {
		i++
	}
	return i
}

// rsNum makes a number literal: whole numbers keep their value.
func rsNum(s string, line int) *expr {
	t := strings.ReplaceAll(s, "_", "")
	for _, suf := range []string{"usize", "isize", "u128", "i128", "u64", "i64", "u32", "i32", "u16", "i16", "u8", "i8", "f64", "f32"} {
		if strings.HasSuffix(t, suf) && len(t) > len(suf) {
			if suf[0] == 'f' {
				return &expr{K: eNum, S: s, Line: line}
			}
			t = strings.TrimSuffix(t, suf)
			break
		}
	}
	base := 10
	switch {
	case strings.HasPrefix(t, "0x"):
		base, t = 16, t[2:]
	case strings.HasPrefix(t, "0o"):
		base, t = 8, t[2:]
	case strings.HasPrefix(t, "0b"):
		base, t = 2, t[2:]
	}
	if n, err := strconv.ParseInt(t, base, 64); err == nil {
		return &expr{K: eNum, I: n, Line: line}
	}
	return &expr{K: eNum, S: s, Line: line}
}
