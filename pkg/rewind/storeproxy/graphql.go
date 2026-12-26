// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package storeproxy

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// A small reader for GraphQL requests (October 2021 specification): enough
// to know which operation runs, which mutations it holds and with which
// arguments, and what it asks to get back.

type gqlField struct {
	Name string
	Args map[string]any // variables filled in
	Sel  []*gqlField
	// Spread is the name of a fragment used here.
	Spread string
}

type gqlOp struct {
	Kind string // query, mutation or subscription
	Name string
	Sel  []*gqlField
	vars map[string]any // defaults
}

type gqlDoc struct {
	Ops       []*gqlOp
	Fragments map[string][]*gqlField
}

type gqlVar string

type gqlReader struct {
	s     string
	i     int
	depth int
}

var errGQL = errors.New("the GraphQL text cannot be read")

// readGraphQL reads a document and returns the operation that will run.
func readGraphQL(text, operation string) (*gqlDoc, *gqlOp, error) {
	r := &gqlReader{s: strings.TrimPrefix(text, "\ufeff")}
	d := &gqlDoc{Fragments: map[string][]*gqlField{}}
	for {
		r.space()
		if r.i >= len(r.s) {
			break
		}
		if r.s[r.i] == '{' {
			sel, err := r.selection()
			if err != nil {
				return nil, nil, err
			}
			d.Ops = append(d.Ops, &gqlOp{Kind: "query", Sel: sel})
			continue
		}
		switch w := r.name(); w {
		case "query", "mutation", "subscription":
			op := &gqlOp{Kind: w, vars: map[string]any{}}
			r.space()
			op.Name = r.name()
			if r.eat('(') {
				if err := r.variables(op); err != nil {
					return nil, nil, err
				}
			}
			if err := r.directives(); err != nil {
				return nil, nil, err
			}
			sel, err := r.selection()
			if err != nil {
				return nil, nil, err
			}
			op.Sel = sel
			d.Ops = append(d.Ops, op)
		case "fragment":
			r.space()
			name := r.name()
			r.space()
			if name == "" || r.name() != "on" {
				return nil, nil, errGQL
			}
			r.space()
			r.name()
			if err := r.directives(); err != nil {
				return nil, nil, err
			}
			sel, err := r.selection()
			if err != nil {
				return nil, nil, err
			}
			d.Fragments[name] = sel
		default:
			return nil, nil, errGQL
		}
	}
	var run *gqlOp
	for _, op := range d.Ops {
		if operation == "" && len(d.Ops) == 1 || operation != "" && op.Name == operation {
			if run != nil {
				return nil, nil, errGQL
			}
			run = op
		}
	}
	if run == nil {
		return nil, nil, fmt.Errorf("%w: name the operation to run", errGQL)
	}
	return d, run, nil
}

func (r *gqlReader) space() {
	for r.i < len(r.s) {
		switch c := r.s[r.i]; {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ',':
			r.i++
		case strings.HasPrefix(r.s[r.i:], "\ufeff"):
			r.i += 3
		case c == '#':
			for r.i < len(r.s) && r.s[r.i] != '\n' && r.s[r.i] != '\r' {
				r.i++
			}
		default:
			return
		}
	}
}

func isName(c byte, first bool) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || !first && c >= '0' && c <= '9'
}

func (r *gqlReader) name() string {
	at := r.i
	for r.i < len(r.s) && isName(r.s[r.i], r.i == at) {
		r.i++
	}
	return r.s[at:r.i]
}

func (r *gqlReader) eat(c byte) bool {
	r.space()
	if r.i < len(r.s) && r.s[r.i] == c {
		r.i++
		return true
	}
	return false
}

func (r *gqlReader) deeper() error {
	if r.depth++; r.depth > 200 {
		return fmt.Errorf("%w: it is nested too deeply", errGQL)
	}
	return nil
}

func (r *gqlReader) selection() ([]*gqlField, error) {
	if err := r.deeper(); err != nil {
		return nil, err
	}
	defer func() { r.depth-- }()
	if !r.eat('{') {
		return nil, errGQL
	}
	var out []*gqlField
	for !r.eat('}') {
		if r.i >= len(r.s) {
			return nil, errGQL
		}
		if strings.HasPrefix(r.s[r.i:], "...") {
			r.i += 3
			r.space()
			n := r.name()
			f := &gqlField{}
			if n != "" && n != "on" {
				f.Spread = n
				if err := r.directives(); err != nil {
					return nil, err
				}
				out = append(out, f)
				continue
			}
			if n == "on" {
				r.space()
				if r.name() == "" {
					return nil, errGQL
				}
			}
			if err := r.directives(); err != nil {
				return nil, err
			}
			sel, err := r.selection()
			if err != nil {
				return nil, err
			}
			out = append(out, sel...) // the fields count as if written here
			continue
		}
		f := &gqlField{Name: r.name()}
		if f.Name == "" {
			return nil, errGQL
		}
		if r.eat(':') { // the first name was an alias
			r.space()
			if f.Name = r.name(); f.Name == "" {
				return nil, errGQL
			}
		}
		if r.eat('(') {
			f.Args = map[string]any{}
			for !r.eat(')') {
				n := r.name()
				if n == "" || !r.eat(':') {
					return nil, errGQL
				}
				v, err := r.value()
				if err != nil {
					return nil, err
				}
				f.Args[n] = v
			}
		}
		if err := r.directives(); err != nil {
			return nil, err
		}
		r.space()
		if r.i < len(r.s) && r.s[r.i] == '{' {
			sel, err := r.selection()
			if err != nil {
				return nil, err
			}
			f.Sel = sel
		}
		out = append(out, f)
	}
	return out, nil
}

func (r *gqlReader) directives() error {
	for r.eat('@') {
		if r.name() == "" {
			return errGQL
		}
		if r.eat('(') {
			for !r.eat(')') {
				if r.name() == "" || !r.eat(':') {
					return errGQL
				}
				if _, err := r.value(); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (r *gqlReader) variables(op *gqlOp) error {
	for !r.eat(')') {
		if !r.eat('$') {
			return errGQL
		}
		n := r.name()
		if n == "" || !r.eat(':') {
			return errGQL
		}
		r.space()
		for r.i < len(r.s) && (strings.IndexByte("[]! \t\r\n", r.s[r.i]) >= 0 || isName(r.s[r.i], false)) {
			r.i++
		}
		if r.eat('=') {
			v, err := r.value()
			if err != nil {
				return err
			}
			op.vars[n] = v
		}
		if err := r.directives(); err != nil {
			return err
		}
	}
	return nil
}

func (r *gqlReader) value() (any, error) {
	if err := r.deeper(); err != nil {
		return nil, err
	}
	defer func() { r.depth-- }()
	r.space()
	if r.i >= len(r.s) {
		return nil, errGQL
	}
	switch c := r.s[r.i]; {
	case c == '$':
		r.i++
		n := r.name()
		if n == "" {
			return nil, errGQL
		}
		return gqlVar(n), nil
	case c == '[':
		r.i++
		out := []any{}
		for !r.eat(']') {
			v, err := r.value()
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	case c == '{':
		r.i++
		out := map[string]any{}
		for !r.eat('}') {
			n := r.name()
			if n == "" || !r.eat(':') {
				return nil, errGQL
			}
			v, err := r.value()
			if err != nil {
				return nil, err
			}
			out[n] = v
		}
		return out, nil
	case c == '"':
		return r.str()
	case c == '-' || c >= '0' && c <= '9':
		at := r.i
		for r.i < len(r.s) && strings.IndexByte("+-.eE0123456789", r.s[r.i]) >= 0 {
			r.i++
		}
		n := json.Number(r.s[at:r.i])
		if _, err := n.Float64(); err != nil {
			return nil, errGQL
		}
		return n, nil
	}
	switch n := r.name(); n {
	case "":
		return nil, errGQL
	case "true", "false":
		return n == "true", nil
	case "null":
		return nil, nil
	default:
		return n, nil // an enum
	}
}

func (r *gqlReader) str() (any, error) {
	if strings.HasPrefix(r.s[r.i:], `"""`) {
		rest := r.s[r.i+3:]
		for at := 0; ; {
			n := strings.Index(rest[at:], `"""`)
			if n < 0 {
				return nil, errGQL
			}
			if n > 0 && rest[at+n-1] == '\\' {
				at += n + 3
				continue
			}
			r.i += 3 + at + n + 3
			return strings.TrimSpace(strings.ReplaceAll(rest[:at+n], `\"""`, `"""`)), nil
		}
	}
	for j := r.i + 1; j < len(r.s); j++ {
		switch r.s[j] {
		case '\\':
			j++
		case '\n', '\r':
			return nil, errGQL
		case '"':
			text := r.s[r.i : j+1]
			r.i = j + 1
			var s string
			if err := json.Unmarshal([]byte(text), &s); err != nil {
				if s, err = strconv.Unquote(text); err != nil {
					return nil, errGQL
				}
			}
			return s, nil
		}
	}
	return nil, errGQL
}

// fill puts the variables' values into an argument.
func fill(v any, op *gqlOp, vars map[string]any) any {
	switch t := v.(type) {
	case gqlVar:
		if x, ok := vars[string(t)]; ok {
			return x
		}
		return op.vars[string(t)]
	case []any:
		out := make([]any, len(t))
		for i, x := range t {
			out[i] = fill(x, op, vars)
		}
		return out
	case map[string]any:
		out := map[string]any{}
		for k, x := range t {
			out[k] = fill(x, op, vars)
		}
		return out
	}
	return v
}

// flat expands named fragments.
func (d *gqlDoc) flat(sel []*gqlField, depth int) ([]*gqlField, error) {
	if depth > 50 {
		return nil, fmt.Errorf("%w: its fragments use each other", errGQL)
	}
	var out []*gqlField
	for _, f := range sel {
		if f.Spread == "" {
			out = append(out, f)
			continue
		}
		body, ok := d.Fragments[f.Spread]
		if !ok {
			return nil, fmt.Errorf("%w: it uses fragment %s, which it does not define", errGQL, f.Spread)
		}
		more, err := d.flat(body, depth+1)
		if err != nil {
			return nil, err
		}
		out = append(out, more...)
	}
	return out, nil
}

// asksFor reports whether the answer will hold a field called name,
// anywhere except in the list of errors.
func (d *gqlDoc) asksFor(sel []*gqlField, name string, depth int) bool {
	fields, err := d.flat(sel, 0)
	if err != nil || depth > 50 {
		return false
	}
	for _, f := range fields {
		if strings.HasSuffix(strings.ToLower(f.Name), "errors") {
			continue
		}
		if f.Name == name || d.asksFor(f.Sel, name, depth+1) {
			return true
		}
	}
	return false
}
