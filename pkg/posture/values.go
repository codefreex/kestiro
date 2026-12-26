// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package posture

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"strconv"
	"strings"
	"time"
)

// jv reads JSON without a type per answer. Missing parts read as empty.
type jv struct{ v any }

func parseJSON(b []byte) (jv, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return jv{}, err
	}
	return jv{v}, nil
}

func (j jv) isObj() bool { _, ok := j.v.(map[string]any); return ok }
func (j jv) isNil() bool { return j.v == nil }

// at walks a path of names separated by "/".
func (j jv) at(path string) jv {
	if path == "" {
		return j
	}
	for _, p := range strings.Split(path, "/") {
		m, ok := j.v.(map[string]any)
		if !ok {
			return jv{}
		}
		v, ok := m[p]
		if !ok {
			// Azure answers the same names in different case.
			for k := range m {
				if strings.EqualFold(k, p) {
					v = m[k]
					break
				}
			}
		}
		j = jv{v}
	}
	return j
}

func (j jv) s(path string) string {
	switch v := j.at(path).v.(type) {
	case string:
		return v
	case json.Number:
		return v.String()
	case bool:
		return strconv.FormatBool(v)
	}
	return ""
}

func (j jv) b(path string) bool { v, _ := j.at(path).v.(bool); return v }

// known returns a yes/no fact and whether it was in the answer.
func (j jv) known(path string) (v, ok bool) { v, ok = j.at(path).v.(bool); return v, ok }

func (j jv) n(path string) int {
	n, _ := strconv.Atoi(j.s(path))
	return n
}

func (j jv) f(path string) (float64, bool) {
	f, err := strconv.ParseFloat(j.s(path), 64)
	return f, err == nil
}

func (j jv) list(path string) []jv {
	a, _ := j.at(path).v.([]any)
	out := make([]jv, len(a))
	for i, v := range a {
		out[i] = jv{v}
	}
	return out
}

// strs reads a list of texts, or one text as a list.
func (j jv) strs(path string) []string {
	switch v := j.at(path).v.(type) {
	case string:
		return []string{v}
	case []any:
		var out []string
		for _, x := range v {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func (j jv) strMap(path string) map[string]string {
	m, _ := j.at(path).v.(map[string]any)
	if len(m) == 0 {
		return nil
	}
	out := map[string]string{}
	for k, v := range m {
		if s, ok := v.(string); ok {
			out[k] = s
		}
	}
	return out
}

func (j jv) t(path string) time.Time { return parseTime(j.s(path)) }

func parseTime(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	for _, f := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.000-0700", "2006-01-02T15:04:05-0700", "2006-01-02 15:04:05", "2006-01-02T15:04:05", "2006-01-02"} {
		if t, err := time.Parse(f, s); err == nil {
			if t.Year() < 1980 { // vendors write "never" as 1970
				return time.Time{}
			}
			return t.UTC()
		}
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil && f > 315532800 {
		if f > 1e12 {
			f /= 1000
		}
		return time.Unix(int64(f), 0).UTC()
	}
	return time.Time{}
}

// xn is one element of an XML answer.
type xn struct {
	name string
	text string
	attr map[string]string
	kids []*xn
}

func parseXML(b []byte) (*xn, error) {
	d := xml.NewDecoder(bytes.NewReader(b))
	root := &xn{}
	stack := []*xn{root}
	for {
		t, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		switch t := t.(type) {
		case xml.StartElement:
			if len(stack) > 200 {
				return nil, errors.New("too deep")
			}
			n := &xn{name: t.Name.Local}
			for _, a := range t.Attr {
				if n.attr == nil {
					n.attr = map[string]string{}
				}
				n.attr[a.Name.Local] = a.Value
			}
			top := stack[len(stack)-1]
			top.kids = append(top.kids, n)
			stack = append(stack, n)
		case xml.EndElement:
			stack = stack[:len(stack)-1]
		case xml.CharData:
			stack[len(stack)-1].text += string(t)
		}
	}
	if len(root.kids) == 0 {
		return nil, errors.New("no content")
	}
	return root.kids[0], nil
}

func (n *xn) at(path string) *xn {
	if n == nil || path == "" {
		return n
	}
next:
	for _, p := range strings.Split(path, "/") {
		for _, k := range n.kids {
			if k.name == p {
				n = k
				continue next
			}
		}
		return nil
	}
	return n
}

func (n *xn) s(path string) string {
	if e := n.at(path); e != nil {
		return strings.TrimSpace(e.text)
	}
	return ""
}

func (n *xn) b(path string) bool { return strings.EqualFold(n.s(path), "true") }

// all returns every element with the last name in path.
func (n *xn) all(path string) []*xn {
	parent, last := n, path
	if i := strings.LastIndex(path, "/"); i >= 0 {
		parent, last = n.at(path[:i]), path[i+1:]
	}
	if parent == nil {
		return nil
	}
	var out []*xn
	for _, k := range parent.kids {
		if k.name == last {
			out = append(out, k)
		}
	}
	return out
}

func (n *xn) texts(path string) []string {
	var out []string
	for _, k := range n.all(path) {
		out = append(out, strings.TrimSpace(k.text))
	}
	return out
}
