// Copyright 2026 Codefreex. Licensed under the Apache License, Version 2.0.

package flow

import "strings"

var phpOps = []string{"<<=", ">>=", "**=", "...", "<=>", "===", "!==", "??=", "?->", "**", "++", "--", "->", "=>", "::", "==", "!=", "<>", "<=", ">=",
	"&&", "||", "??", "+=", "-=", "*=", "/=", ".=", "%=", "&=", "|=", "^=", "<<", ">>", "#["}

// phpTick marks a backtick string: a shell command.
const phpTick = "`"

// lexPHP splits a PHP file into tokens. Text outside the PHP tags becomes an
// echo of that text, and "?>" ends a statement. code starts inside PHP (a
// piece of an interpolated string); depth bounds how deep strings nest.
func lexPHP(src string, line, depth int, code bool) []tok {
	var out []tok
	i, last := 0, -1
	add := func(t tok, start, end int) {
		t.Glued = start == last
		out = append(out, t)
		last = end
	}
	inPHP := code
	for i < len(src) {
		if !inPHP {
			j := phpOpenTag(src, i)
			end := j
			if j < 0 {
				end = len(src)
			}
			if text := src[i:end]; strings.TrimSpace(text) != "" {
				out = append(out, tok{K: tIdent, S: "echo", Line: line}, tok{K: tStr, S: text, Line: line}, tok{K: tOp, S: ";", Line: line + strings.Count(text, "\n")})
			}
			line += strings.Count(src[i:end], "\n")
			if j < 0 {
				break
			}
			switch {
			case strings.HasPrefix(src[j:], "<?="):
				i = j + 3
				out = append(out, tok{K: tIdent, S: "echo", Line: line})
			case len(src) >= j+5 && strings.EqualFold(src[j:j+5], "<?php"):
				i = j + 5
			default:
				i = j + 2
			}
			inPHP = true
			continue
		}
		c := src[i]
		if c == '<' && strings.HasPrefix(src[i:], "<<<") {
			if t, n, ok := phpHeredoc(src[i:], line, depth); ok {
				add(t, i, i+n)
				line += strings.Count(src[i:i+n], "\n")
				i += n
				continue
			}
		}
		switch {
		case c == '\n':
			line++
			i++
		case c == ' ' || c == '\t' || c == '\r' || c == '\f' || c == '\v':
			i++
		case c == '?' && !code && i+1 < len(src) && src[i+1] == '>':
			out = append(out, tok{K: tOp, S: ";", Line: line})
			i += 2
			if strings.HasPrefix(src[i:], "\r\n") {
				i += 2
				line++
			} else if i < len(src) && src[i] == '\n' {
				i++
				line++
			}
			inPHP = false
		case c == '#' && !strings.HasPrefix(src[i:], "#["), c == '/' && strings.HasPrefix(src[i:], "//"):
			for i < len(src) && src[i] != '\n' && !(src[i] == '?' && i+1 < len(src) && src[i+1] == '>' && !code) {
				i++
			}
		case c == '/' && strings.HasPrefix(src[i:], "/*"):
			end := strings.Index(src[i+2:], "*/")
			if end < 0 {
				i = len(src)
				break
			}
			line += strings.Count(src[i:i+2+end], "\n")
			i += end + 4
		case c == '\'':
			s, n := phpSingle(src[i:])
			add(tok{K: tStr, S: s, Line: line}, i, i+n)
			line += strings.Count(src[i:i+n], "\n")
			i += n
		case c == '"' || c == '`':
			n := phpQuotedLen(src[i:], c)
			body := src[i+1 : max(i+1, n+i-1)]
			if n == len(src[i:]) && (n < 2 || src[i+n-1] != c) {
				body = src[i+1 : i+n]
			}
			t := phpInterp(body, line, depth)
			if c == '`' {
				if t.K == tStr {
					t.Parts = []*expr{{K: eStr, S: t.S, Line: line}}
				}
				t.K, t.S = tFStr, phpTick
			}
			add(t, i, i+n)
			line += strings.Count(src[i:i+n], "\n")
			i += n
		case c == '$' && i+1 < len(src) && phpNameStart(src[i+1]):
			start := i
			i++
			for i < len(src) && phpNamePart(src[i]) {
				i++
			}
			add(tok{K: tIdent, S: src[start:i], Line: line}, start, i)
		case phpNameStart(c) || c == '\\' && i+1 < len(src) && phpNameStart(src[i+1]):
			start := i
			for i < len(src) {
				if phpNamePart(src[i]) {
					i++
				} else if src[i] == '\\' && i+1 < len(src) && phpNameStart(src[i+1]) {
					i++
				} else {
					break
				}
			}
			add(tok{K: tIdent, S: src[start:i], Line: line}, start, i)
		case isDigit(c) || c == '.' && i+1 < len(src) && isDigit(src[i+1]):
			start := i
			hex := strings.HasPrefix(src[i:], "0x") || strings.HasPrefix(src[i:], "0X")
			for i < len(src) {
				d := src[i]
				switch {
				case phpNamePart(d):
					i++
				case d == '.' && i+1 < len(src) && isDigit(src[i+1]):
					i++
				case (d == '-' || d == '+') && !hex && (src[i-1] == 'e' || src[i-1] == 'E') && i+1 < len(src) && isDigit(src[i+1]):
					i++
				default:
					goto done
				}
			}
		done:
			add(tok{K: tNum, S: src[start:i], Line: line}, start, i)
		default:
			op := string(rune(c))
			for _, o := range phpOps {
				if strings.HasPrefix(src[i:], o) {
					op = o
					break
				}
			}
			if c >= 0x80 {
				op = src[i : i+1]
			}
			add(tok{K: tOp, S: op, Line: line}, i, i+len(op))
			i += len(op)
		}
	}
	return append(out, tok{K: tEOF, Line: line})
}

func phpNameStart(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
}
func phpNamePart(c byte) bool { return phpNameStart(c) || isDigit(c) }

// phpOpenTag finds the next "<?php", "<?=" or short "<?" tag from i, or -1.
func phpOpenTag(src string, i int) int {
	for i < len(src) {
		k := strings.Index(src[i:], "<?")
		if k < 0 {
			return -1
		}
		j := i + k
		r := src[j+2:]
		switch {
		case strings.HasPrefix(r, "="), len(r) == 0, r[0] == ' ' || r[0] == '\n' || r[0] == '\r' || r[0] == '\t':
			return j
		case len(r) >= 3 && strings.EqualFold(r[:3], "php") && (len(r) == 3 || r[3] == ' ' || r[3] == '\n' || r[3] == '\r' || r[3] == '\t'):
			return j
		}
		i = j + 2
	}
	return -1
}

// phpSingle reads a single-quoted string: only \' and \\ are escapes.
func phpSingle(s string) (string, int) {
	var sb strings.Builder
	i := 1
	for i < len(s) && s[i] != '\'' {
		if s[i] == '\\' && i+1 < len(s) && (s[i+1] == '\'' || s[i+1] == '\\') {
			sb.WriteByte(s[i+1])
			i += 2
			continue
		}
		sb.WriteByte(s[i])
		i++
	}
	if i < len(s) {
		i++
	}
	return sb.String(), i
}

// phpQuotedLen returns the length of the quoted text at the start of s.
func phpQuotedLen(s string, q byte) int {
	i := 1
	for i < len(s) && s[i] != q {
		if s[i] == '\\' {
			i++
		}
		i++
	}
	if i < len(s) {
		i++
	}
	return min(i, len(s))
}

// phpHeredoc reads "<<<ID ... ID" (interpolated) or "<<<'ID' ... ID" (plain).
// The closing marker may be indented; that indentation is taken off every
// line of the body.
func phpHeredoc(s string, line, depth int) (tok, int, bool) {
	i := 3
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	quote := byte(0)
	if i < len(s) && (s[i] == '\'' || s[i] == '"') {
		quote = s[i]
		i++
	}
	st := i
	for i < len(s) && phpNamePart(s[i]) {
		i++
	}
	id := s[st:i]
	if id == "" || isDigit(id[0]) {
		return tok{}, 0, false
	}
	if quote != 0 {
		if i >= len(s) || s[i] != quote {
			return tok{}, 0, false
		}
		i++
	}
	if i < len(s) && s[i] == '\r' {
		i++
	}
	if i >= len(s) || s[i] != '\n' {
		return tok{}, 0, false
	}
	i++
	bodyStart := i
	for pos := i; pos <= len(s); {
		eol := strings.IndexByte(s[pos:], '\n')
		lineEnd := len(s)
		if eol >= 0 {
			lineEnd = pos + eol
		}
		ln := s[pos:lineEnd]
		trim := strings.TrimLeft(ln, " \t")
		if strings.HasPrefix(trim, id) && (len(trim) == len(id) || !phpNamePart(trim[len(id)])) {
			indent := len(ln) - len(trim)
			body := ""
			if pos-1 > bodyStart {
				body = strings.TrimSuffix(s[bodyStart:pos-1], "\r")
			}
			if indent > 0 {
				lines := strings.Split(body, "\n")
				for k, l := range lines {
					n := 0
					for n < indent && n < len(l) && (l[n] == ' ' || l[n] == '\t') {
						n++
					}
					lines[k] = l[n:]
				}
				body = strings.Join(lines, "\n")
			}
			end := pos + indent + len(id)
			if quote == '\'' {
				return tok{K: tStr, S: body, Line: line}, end, true
			}
			t := phpInterp(body, line+1, depth)
			t.Line = line
			return t, end, true
		}
		if eol < 0 {
			break
		}
		pos = lineEnd + 1
	}
	return tok{}, 0, false
}

// phpInterp reads the body of a double-quoted string or heredoc: escapes,
// "$x", "$a[k]", "$o->p", "{$expr}" and "${x}". Text without variables is a
// plain string token; otherwise the parts are kept in order.
func phpInterp(body string, line, depth int) tok {
	t := tok{K: tStr, Line: line}
	var parts []*expr
	var sb strings.Builder
	ln := line
	lit := func() {
		if sb.Len() > 0 {
			parts = append(parts, &expr{K: eStr, S: sb.String(), Line: ln})
			sb.Reset()
		}
	}
	hole := false
	deep := depth > 4
	for i := 0; i < len(body); i++ {
		ch := body[i]
		switch {
		case ch == '\n':
			sb.WriteByte(ch)
			ln++
		case ch == '\\' && i+1 < len(body):
			i++
			switch e := body[i]; e {
			case 'n':
				sb.WriteByte('\n')
			case 't':
				sb.WriteByte('\t')
			case 'r':
				sb.WriteByte('\r')
			case 'v':
				sb.WriteByte('\v')
			case 'f':
				sb.WriteByte('\f')
			case 'e':
				sb.WriteByte(27)
			case '0':
				sb.WriteByte(0)
			case '\\', '$', '"', '`':
				sb.WriteByte(e)
			default:
				sb.WriteByte('\\')
				sb.WriteByte(e)
				if e == '\n' {
					ln++
				}
			}
		case ch == '$' && !deep && i+1 < len(body) && phpNameStart(body[i+1]):
			lit()
			j := i + 1
			for j < len(body) && phpNamePart(body[j]) {
				j++
			}
			x := phpVar(body[i:j], ln)
			if j < len(body) && body[j] == '[' {
				if k := strings.IndexByte(body[j:], ']'); k > 0 {
					key := body[j+1 : j+k]
					var kx *expr
					switch {
					case strings.HasPrefix(key, "$"):
						kx = phpVar(key, ln)
					case key != "" && (isDigit(key[0]) || key[0] == '-' && len(key) > 1):
						kx = numExpr(key, ln)
					default:
						kx = &expr{K: eStr, S: strings.Trim(key, "'\""), Line: ln}
					}
					x = &expr{K: eIndex, X: x, Y: kx, Line: ln}
					j += k + 1
				}
			} else if strings.HasPrefix(body[j:], "->") && j+2 < len(body) && phpNameStart(body[j+2]) {
				k := j + 2
				for k < len(body) && phpNamePart(body[k]) {
					k++
				}
				x = &expr{K: eField, X: x, S: body[j+2 : k], Line: ln}
				j = k
			}
			parts = append(parts, x)
			hole = true
			i = j - 1
		case ch == '{' && !deep && i+1 < len(body) && body[i+1] == '$', ch == '$' && !deep && i+1 < len(body) && body[i+1] == '{':
			open := i
			if ch == '$' {
				open = i + 1
			}
			end := phpBraceEnd(body, open)
			if end < 0 {
				sb.WriteByte(ch)
				continue
			}
			lit()
			src := body[open+1 : end]
			if ch == '$' {
				src = "$" + src
			}
			x := phpParseExpr(src, ln, depth+1)
			if x == nil {
				x = &expr{K: eName, S: "$\x00", Line: ln}
			}
			parts = append(parts, x)
			hole = true
			ln += strings.Count(body[i:end], "\n")
			i = end
		default:
			sb.WriteByte(ch)
		}
	}
	lit()
	if !hole {
		if len(parts) == 1 {
			t.S = parts[0].S
		}
		return t
	}
	t.K, t.Parts = tFStr, parts
	return t
}

// phpBraceEnd returns the index of the "}" that closes the "{" at open.
func phpBraceEnd(s string, open int) int {
	d := 0
	for i := open; i < len(s); i++ {
		switch s[i] {
		case '{':
			d++
		case '}':
			d--
			if d == 0 {
				return i
			}
		case '\'', '"':
			q := s[i]
			for i++; i < len(s) && s[i] != q; i++ {
				if s[i] == '\\' {
					i++
				}
			}
		}
	}
	return -1
}

// phpSuperglobals are PHP's own arrays; they are written as fields of a
// hidden name so the language hooks see every read of them.
var phpSuperglobals = map[string]bool{"$_GET": true, "$_POST": true, "$_REQUEST": true, "$_COOKIE": true, "$_FILES": true, "$_SERVER": true,
	"$_ENV": true, "$_SESSION": true, "$GLOBALS": true}

// phpVar is the tree for a variable read.
func phpVar(name string, line int) *expr {
	if name == "$this" {
		return &expr{K: eName, S: "this", Line: line}
	}
	if phpSuperglobals[name] {
		return &expr{K: eField, X: &expr{K: eName, S: phpNS, Line: line}, S: name[1:], Line: line}
	}
	return &expr{K: eName, S: name, Line: line}
}
