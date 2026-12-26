// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package agents

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// tomlDoc is a decoded TOML document plus the line where each table and key
// was written (dotted path -> line), for pointing findings at a line.
type tomlDoc struct {
	root  map[string]any
	lines map[string]int
}

// parseTOML reads the TOML used by agent configs (Codex config.toml):
// tables, array tables, dotted keys, basic and literal strings (including
// multi-line), integers, floats, booleans, dates (kept as text), arrays and
// inline tables. It is a reader for audits, not a full TOML implementation:
// it never writes TOML and rejects what it does not understand.
func parseTOML(src []byte) (*tomlDoc, error) {
	p := &tomlParser{s: string(src), line: 1}
	p.s = strings.TrimPrefix(p.s, "\ufeff")
	doc := &tomlDoc{root: map[string]any{}, lines: map[string]int{}}
	cur := doc.root
	curPath := ""
	for {
		p.skipBlank()
		if p.eof() {
			return doc, nil
		}
		switch {
		case p.peek() == '[':
			array := strings.HasPrefix(p.s[p.i:], "[[")
			if array {
				p.i += 2
			} else {
				p.i++
			}
			keys, err := p.keyPath()
			if err != nil {
				return nil, err
			}
			p.skipSpace()
			if array {
				if !strings.HasPrefix(p.s[p.i:], "]]") {
					return nil, p.errf("expected ]] to close the table name")
				}
				p.i += 2
			} else {
				if p.peek() != ']' {
					return nil, p.errf("expected ] to close the table name")
				}
				p.i++
			}
			line := p.line
			if err := p.endLine(); err != nil {
				return nil, err
			}
			parent := doc.root
			for _, k := range keys[:len(keys)-1] {
				next, err := descend(parent, k)
				if err != nil {
					return nil, p.errf("%v", err)
				}
				parent = next
			}
			last := keys[len(keys)-1]
			if array {
				arr, _ := parent[last].([]any)
				t := map[string]any{}
				parent[last] = append(arr, t)
				cur = t
			} else {
				t, err := descend(parent, last)
				if err != nil {
					return nil, p.errf("%v", err)
				}
				cur = t
			}
			curPath = strings.Join(keys, ".")
			doc.lines[curPath] = line
		default:
			line := p.line
			keys, err := p.keyPath()
			if err != nil {
				return nil, err
			}
			p.skipSpace()
			if p.peek() != '=' {
				return nil, p.errf("expected = after the key")
			}
			p.i++
			p.skipSpace()
			v, err := p.value()
			if err != nil {
				return nil, err
			}
			if err := p.endLine(); err != nil {
				return nil, err
			}
			t := cur
			for _, k := range keys[:len(keys)-1] {
				next, err := descend(t, k)
				if err != nil {
					return nil, p.errf("%v", err)
				}
				t = next
			}
			t[keys[len(keys)-1]] = v
			full := strings.Join(keys, ".")
			if curPath != "" {
				full = curPath + "." + full
			}
			doc.lines[full] = line
		}
	}
}

func descend(t map[string]any, k string) (map[string]any, error) {
	switch v := t[k].(type) {
	case nil:
		n := map[string]any{}
		t[k] = n
		return n, nil
	case map[string]any:
		return v, nil
	case []any:
		if len(v) > 0 {
			if m, ok := v[len(v)-1].(map[string]any); ok {
				return m, nil
			}
		}
	}
	return nil, fmt.Errorf("%s is both a value and a table", k)
}

type tomlParser struct {
	s    string
	i    int
	line int
}

func (p *tomlParser) eof() bool { return p.i >= len(p.s) }

func (p *tomlParser) peek() byte {
	if p.eof() {
		return 0
	}
	return p.s[p.i]
}

func (p *tomlParser) errf(format string, a ...any) error {
	return fmt.Errorf("line %d: %s", p.line, fmt.Sprintf(format, a...))
}

func (p *tomlParser) skipSpace() {
	for !p.eof() && (p.s[p.i] == ' ' || p.s[p.i] == '\t') {
		p.i++
	}
}

// skipBlank skips spaces, new lines and comments.
func (p *tomlParser) skipBlank() {
	for !p.eof() {
		switch c := p.s[p.i]; {
		case c == ' ' || c == '\t' || c == '\r':
			p.i++
		case c == '\n':
			p.i++
			p.line++
		case c == '#':
			for !p.eof() && p.s[p.i] != '\n' {
				p.i++
			}
		default:
			return
		}
	}
}

// endLine accepts trailing spaces and a comment, then a new line or the end.
func (p *tomlParser) endLine() error {
	p.skipSpace()
	if p.peek() == '#' {
		for !p.eof() && p.s[p.i] != '\n' {
			p.i++
		}
	}
	if p.peek() == '\r' {
		p.i++
	}
	if p.eof() {
		return nil
	}
	if p.s[p.i] != '\n' {
		return p.errf("unexpected text after the value")
	}
	p.i++
	p.line++
	return nil
}

func (p *tomlParser) keyPath() ([]string, error) {
	var keys []string
	for {
		p.skipSpace()
		var k string
		switch p.peek() {
		case '"':
			s, err := p.basicString()
			if err != nil {
				return nil, err
			}
			k = s
		case '\'':
			s, err := p.literalString()
			if err != nil {
				return nil, err
			}
			k = s
		default:
			start := p.i
			for !p.eof() {
				c := p.s[p.i]
				if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' {
					p.i++
					continue
				}
				break
			}
			if p.i == start {
				return nil, p.errf("expected a key name")
			}
			k = p.s[start:p.i]
		}
		keys = append(keys, k)
		p.skipSpace()
		if p.peek() != '.' {
			return keys, nil
		}
		p.i++
	}
}

func (p *tomlParser) value() (any, error) {
	switch c := p.peek(); {
	case c == '"':
		if strings.HasPrefix(p.s[p.i:], `"""`) {
			return p.multiBasic()
		}
		return p.basicString()
	case c == '\'':
		if strings.HasPrefix(p.s[p.i:], "'''") {
			return p.multiLiteral()
		}
		return p.literalString()
	case c == '[':
		return p.array()
	case c == '{':
		return p.inlineTable()
	case strings.HasPrefix(p.s[p.i:], "true"):
		p.i += 4
		return true, nil
	case strings.HasPrefix(p.s[p.i:], "false"):
		p.i += 5
		return false, nil
	}
	start := p.i
	for !p.eof() {
		c := p.s[p.i]
		if c == ',' || c == ']' || c == '}' || c == '\n' || c == '\r' || c == '#' {
			break
		}
		p.i++
	}
	raw := strings.TrimSpace(p.s[start:p.i])
	if raw == "" {
		return nil, p.errf("expected a value")
	}
	clean := strings.ReplaceAll(raw, "_", "")
	if n, err := strconv.ParseInt(clean, 0, 64); err == nil {
		return n, nil
	}
	if f, err := strconv.ParseFloat(clean, 64); err == nil {
		return f, nil
	}
	switch clean {
	case "inf", "+inf", "-inf", "nan", "+nan", "-nan":
		return clean, nil
	}
	if len(raw) >= 8 && raw[0] >= '0' && raw[0] <= '9' {
		return raw, nil // a date or time, kept as written
	}
	return nil, p.errf("value %q is not valid TOML", raw)
}

func (p *tomlParser) basicString() (string, error) {
	p.i++ // opening quote
	var b strings.Builder
	for {
		if p.eof() || p.s[p.i] == '\n' {
			return "", p.errf("a string is not closed")
		}
		c := p.s[p.i]
		switch c {
		case '"':
			p.i++
			return b.String(), nil
		case '\\':
			if err := p.escape(&b); err != nil {
				return "", err
			}
		default:
			b.WriteByte(c)
			p.i++
		}
	}
}

func (p *tomlParser) escape(b *strings.Builder) error {
	p.i++
	if p.eof() {
		return p.errf("a string ends in a backslash")
	}
	c := p.s[p.i]
	p.i++
	switch c {
	case 'n':
		b.WriteByte('\n')
	case 't':
		b.WriteByte('\t')
	case 'r':
		b.WriteByte('\r')
	case 'b':
		b.WriteByte('\b')
	case 'f':
		b.WriteByte('\f')
	case 'e':
		b.WriteByte(0x1b)
	case '"', '\\':
		b.WriteByte(c)
	case 'u', 'U':
		n := 4
		if c == 'U' {
			n = 8
		}
		if p.i+n > len(p.s) {
			return p.errf("a \\%c escape is cut short", c)
		}
		v, err := strconv.ParseUint(p.s[p.i:p.i+n], 16, 32)
		if err != nil || !utf8.ValidRune(rune(v)) {
			return p.errf("a \\%c escape is not a valid character", c)
		}
		b.WriteRune(rune(v))
		p.i += n
	default:
		return p.errf("unknown escape \\%c", c)
	}
	return nil
}

func (p *tomlParser) literalString() (string, error) {
	p.i++
	start := p.i
	for !p.eof() && p.s[p.i] != '\'' {
		if p.s[p.i] == '\n' {
			return "", p.errf("a string is not closed")
		}
		p.i++
	}
	if p.eof() {
		return "", p.errf("a string is not closed")
	}
	s := p.s[start:p.i]
	p.i++
	return s, nil
}

func (p *tomlParser) multiBasic() (string, error) {
	p.i += 3
	if strings.HasPrefix(p.s[p.i:], "\r\n") {
		p.i += 2
		p.line++
	} else if p.peek() == '\n' {
		p.i++
		p.line++
	}
	var b strings.Builder
	for {
		if p.eof() {
			return "", p.errf("a multi-line string is not closed")
		}
		if strings.HasPrefix(p.s[p.i:], `"""`) {
			p.i += 3
			for p.peek() == '"' { // up to two quotes may end the content
				b.WriteByte('"')
				p.i++
			}
			return b.String(), nil
		}
		c := p.s[p.i]
		if c == '\\' {
			// A backslash at the end of a line trims the line break and
			// the leading white space of the next line.
			j := p.i + 1
			for j < len(p.s) && (p.s[j] == ' ' || p.s[j] == '\t' || p.s[j] == '\r') {
				j++
			}
			if j < len(p.s) && p.s[j] == '\n' {
				p.i = j
				for !p.eof() && strings.IndexByte(" \t\r\n", p.s[p.i]) >= 0 {
					if p.s[p.i] == '\n' {
						p.line++
					}
					p.i++
				}
				continue
			}
			if err := p.escape(&b); err != nil {
				return "", err
			}
			continue
		}
		if c == '\n' {
			p.line++
		}
		b.WriteByte(c)
		p.i++
	}
}

func (p *tomlParser) multiLiteral() (string, error) {
	p.i += 3
	if strings.HasPrefix(p.s[p.i:], "\r\n") {
		p.i += 2
		p.line++
	} else if p.peek() == '\n' {
		p.i++
		p.line++
	}
	end := strings.Index(p.s[p.i:], "'''")
	if end < 0 {
		return "", p.errf("a multi-line string is not closed")
	}
	s := p.s[p.i : p.i+end]
	p.line += strings.Count(s, "\n")
	p.i += end + 3
	for p.peek() == '\'' {
		s += "'"
		p.i++
	}
	return s, nil
}

func (p *tomlParser) array() ([]any, error) {
	p.i++
	out := []any{}
	for {
		p.skipBlank()
		if p.peek() == ']' {
			p.i++
			return out, nil
		}
		if p.eof() {
			return nil, p.errf("an array is not closed")
		}
		v, err := p.value()
		if err != nil {
			return nil, err
		}
		out = append(out, v)
		p.skipBlank()
		switch p.peek() {
		case ',':
			p.i++
		case ']':
		default:
			return nil, p.errf("expected , or ] in an array")
		}
	}
}

func (p *tomlParser) inlineTable() (map[string]any, error) {
	p.i++
	out := map[string]any{}
	for {
		p.skipBlank()
		if p.peek() == '}' {
			p.i++
			return out, nil
		}
		if p.eof() {
			return nil, p.errf("an inline table is not closed")
		}
		keys, err := p.keyPath()
		if err != nil {
			return nil, err
		}
		p.skipSpace()
		if p.peek() != '=' {
			return nil, p.errf("expected = in an inline table")
		}
		p.i++
		p.skipSpace()
		v, err := p.value()
		if err != nil {
			return nil, err
		}
		t := out
		for _, k := range keys[:len(keys)-1] {
			next, err := descend(t, k)
			if err != nil {
				return nil, p.errf("%v", err)
			}
			t = next
		}
		t[keys[len(keys)-1]] = v
		p.skipBlank()
		switch p.peek() {
		case ',':
			p.i++
		case '}':
		default:
			return nil, p.errf("expected , or } in an inline table")
		}
	}
}
