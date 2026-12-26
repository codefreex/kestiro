// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"strings"

	"go.yaml.in/yaml/v3"
)

// blockParser reads Terraform and Bicep files into the same tree that YAML
// files give, so one set of checks covers them all. It keeps going after
// things it does not know: an expression is kept as plain text.
type blockParser struct {
	s     string
	i     int
	line  int
	depth int
	// found is called for each resource, data source or parameter.
	found func(kind, typ, name string, body *yaml.Node, line int, deco string)
}

const maxBlockDepth = 60

func isWordByte(c byte) bool {
	return c == '_' || c == '-' || c == '.' || c == '$' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// space skips blanks and comments, and line breaks too when nl is true.
func (p *blockParser) space(nl bool) {
	for p.i < len(p.s) {
		c := p.s[p.i]
		switch {
		case c == '\n':
			if !nl {
				return
			}
			p.line++
			p.i++
		case c == ' ' || c == '\t' || c == '\r':
			p.i++
		case c == '#' || c == '/' && p.i+1 < len(p.s) && p.s[p.i+1] == '/':
			for p.i < len(p.s) && p.s[p.i] != '\n' {
				p.i++
			}
		case c == '/' && p.i+1 < len(p.s) && p.s[p.i+1] == '*':
			end := strings.Index(p.s[p.i:], "*/")
			if end < 0 {
				p.i = len(p.s)
				return
			}
			p.line += strings.Count(p.s[p.i:p.i+end], "\n")
			p.i += end + 2
		default:
			return
		}
	}
}

func (p *blockParser) peek() byte {
	if p.i < len(p.s) {
		return p.s[p.i]
	}
	return 0
}

func (p *blockParser) word() string {
	a := p.i
	for p.i < len(p.s) && isWordByte(p.s[p.i]) {
		p.i++
	}
	return p.s[a:p.i]
}

// text reads a quoted text at the current place.
func (p *blockParser) text() string {
	q := p.s[p.i : p.i+1]
	if strings.HasPrefix(p.s[p.i:], "'''") {
		q = "'''"
	}
	p.i += len(q)
	var b strings.Builder
	for p.i < len(p.s) {
		c := p.s[p.i]
		if strings.HasPrefix(p.s[p.i:], q) {
			p.i += len(q)
			return b.String()
		}
		if c == '\n' {
			if len(q) == 1 {
				return b.String() // not closed
			}
			p.line++
		}
		if c == '\\' && len(q) == 1 && p.i+1 < len(p.s) && p.s[p.i+1] != '\n' {
			p.i++
			c = p.s[p.i]
		}
		if c == '$' && strings.HasPrefix(p.s[p.i:], "${") { // may hold quotes of its own
			n, a := 0, p.i
			for p.i < len(p.s) && p.s[p.i] != '\n' {
				ch := p.s[p.i]
				p.i++
				if ch == '{' {
					n++
				} else if ch == '}' {
					if n--; n == 0 {
						break
					}
				}
			}
			b.WriteString(p.s[a:p.i])
			continue
		}
		b.WriteByte(c)
		p.i++
	}
	return b.String()
}

func scalarNode(v string, line int, quoted bool) *yaml.Node {
	n := &yaml.Node{Kind: yaml.ScalarNode, Value: v, Line: line}
	if quoted {
		n.Tag, n.Style = "!!str", yaml.DoubleQuotedStyle
	}
	return n
}

// body reads "key = value" pairs and blocks up to the closing brace.
func (p *blockParser) body() *yaml.Node {
	m := &yaml.Node{Kind: yaml.MappingNode, Line: p.line}
	if p.depth++; p.depth > maxBlockDepth {
		p.i = len(p.s)
	}
	defer func() { p.depth-- }()
	deco := ""
	for {
		p.space(true)
		c := p.peek()
		if c == 0 || c == '}' {
			if c == '}' {
				p.i++
			}
			return m
		}
		if c == '@' { // Bicep decorator
			a := p.i
			p.i++
			p.raw()
			deco += p.s[a:p.i] + "\n"
			continue
		}
		line, quoted := p.line, c == '"' || c == '\''
		var key string
		if quoted {
			key = p.text()
		} else if key = p.word(); key == "" {
			p.i++ // unknown sign
			continue
		}
		k := scalarNode(key, line, quoted)
		// Labels of a block, or the parts of a Bicep declaration.
		var labels []string
		for {
			p.space(false)
			if c = p.peek(); c == '"' || c == '\'' {
				labels = append(labels, p.text())
			} else if isWordByte(c) {
				labels = append(labels, p.word())
			} else {
				break
			}
		}
		switch c {
		case '{':
			p.i++
			v := p.body()
			v.Line = line
			p.tell(key, labels, v, line, deco)
			m.Content = append(m.Content, k, v)
		case '=', ':':
			p.i++
			if p.peek() == '>' { // key => value
				p.i++
			}
			v := p.value()
			p.tell(key, labels, v, line, deco)
			m.Content = append(m.Content, k, v)
		default:
			p.tell(key, labels, nil, line, deco)
			p.raw()
		}
		deco = ""
	}
}

func (p *blockParser) tell(key string, labels []string, v *yaml.Node, line int, deco string) {
	if p.found == nil || len(labels) == 0 {
		return
	}
	switch key {
	case "resource":
		if len(labels) >= 2 {
			typ, name := labels[0], labels[1]
			if strings.ContainsAny(labels[1], "@/") { // Bicep: resource name 'type@version'
				typ, name = labels[1], labels[0]
			}
			p.found(key, typ, name, v, line, deco)
		}
	case "data":
		if len(labels) >= 2 {
			p.found(key, labels[0], labels[1], v, line, deco)
		}
	case "param":
		typ := ""
		if len(labels) > 1 {
			typ = labels[1]
		}
		p.found(key, typ, labels[0], v, line, deco)
	case "variable", "provider", "module":
		p.found(key, key, labels[0], v, line, deco)
	}
}

// value reads one value. An expression becomes plain text.
func (p *blockParser) value() *yaml.Node {
	p.space(false)
	line := p.line
	switch c := p.peek(); {
	case c == '{':
		p.i++
		return p.body()
	case c == '[':
		return p.list()
	case c == '"' || c == '\'':
		v := p.text()
		p.space(false)
		if n := p.peek(); n == 0 || n == '\n' || n == ',' || n == '}' || n == ']' || n == ')' {
			return scalarNode(v, line, true)
		}
		return scalarNode("${"+p.raw()+"}", line, false) // part of an expression
	case strings.HasPrefix(p.s[p.i:], "<<"):
		return p.heredoc()
	case strings.HasPrefix(p.s[p.i:], "jsonencode("):
		p.i += len("jsonencode(")
		p.space(true)
		v := p.value()
		p.space(true)
		if p.peek() == ')' {
			p.i++
		}
		return v
	case strings.HasPrefix(p.s[p.i:], "if ") || strings.HasPrefix(p.s[p.i:], "if("):
		p.i += 2
		p.space(false)
		if p.peek() == '(' {
			p.i++
			p.closing(')')
		}
		return p.value()
	}
	return scalarNode(strings.TrimSpace(p.raw()), line, false)
}

func (p *blockParser) list() *yaml.Node {
	l := &yaml.Node{Kind: yaml.SequenceNode, Line: p.line}
	p.i++
	if p.depth++; p.depth > maxBlockDepth {
		p.i = len(p.s)
	}
	defer func() { p.depth-- }()
	for {
		p.space(true)
		switch p.peek() {
		case 0:
			return l
		case ']':
			p.i++
			return l
		case ',':
			p.i++
			continue
		}
		if strings.HasPrefix(p.s[p.i:], "for ") { // [for x in y: { ... }]
			for n := 0; p.i < len(p.s) && (p.s[p.i] != ':' || n > 0) && p.s[p.i] != '\n'; p.i++ {
				switch p.s[p.i] {
				case '(', '[':
					n++
				case ')', ']':
					n--
				}
			}
			if p.peek() == ':' {
				p.i++
			}
		}
		before := p.i
		l.Content = append(l.Content, p.value())
		if p.i == before {
			p.i++
		}
	}
}

// raw reads an expression up to the end of the value.
func (p *blockParser) raw() string {
	a, n := p.i, 0
	for p.i < len(p.s) {
		switch p.s[p.i] {
		case '\n':
			if n == 0 {
				return p.s[a:p.i]
			}
			p.line++
		case '(', '[', '{':
			n++
		case ')', ']', '}':
			if n == 0 {
				return p.s[a:p.i]
			}
			n--
		case ',':
			if n == 0 {
				return p.s[a:p.i]
			}
		case '"', '\'':
			p.text()
			continue
		}
		p.i++
	}
	return p.s[a:p.i]
}

// closing skips to the matching closing sign.
func (p *blockParser) closing(end byte) {
	n := 0
	for p.i < len(p.s) {
		switch c := p.s[p.i]; {
		case c == '\n':
			p.line++
		case c == '"' || c == '\'':
			p.text()
			continue
		case c == end && n == 0:
			p.i++
			return
		case c == '(' || c == '[' || c == '{':
			n++
		case c == ')' || c == ']' || c == '}':
			n--
		}
		p.i++
	}
}

func (p *blockParser) heredoc() *yaml.Node {
	p.i += 2
	if c := p.peek(); c == '-' || c == '~' {
		p.i++
	}
	mark := p.word()
	nl := strings.IndexByte(p.s[p.i:], '\n')
	if mark == "" || nl < 0 {
		return scalarNode(p.raw(), p.line, false)
	}
	start, line := p.i+nl+1, p.line+1
	end := start
	for end < len(p.s) {
		e := strings.IndexByte(p.s[end:], '\n')
		if e < 0 {
			e = len(p.s) - end
		}
		if strings.TrimSpace(p.s[end:end+e]) == mark {
			break
		}
		end = min(end+e+1, len(p.s))
	}
	text := p.s[start:end]
	p.line += strings.Count(p.s[p.i:end], "\n")
	p.i = end
	for p.i < len(p.s) && p.s[p.i] != '\n' {
		p.i++
	}
	if strings.HasPrefix(strings.TrimSpace(text), "{") {
		if docs := jsonDocs(text); len(docs) > 0 {
			moveLines(docs[0], line-1, 0)
			return docs[0]
		}
	}
	return scalarNode(text, line, true)
}

func moveLines(n *yaml.Node, by, depth int) {
	n.Line += by
	if depth < 200 {
		for _, c := range n.Content {
			moveLines(c, by, depth+1)
		}
	}
}

// jsonDocs reads JSON with the line of every value.
func jsonDocs(text string) []*yaml.Node {
	return yamlDocs(strings.ReplaceAll(text, "\t", " "))
}
