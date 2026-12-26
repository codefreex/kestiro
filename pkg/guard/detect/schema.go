// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package detect

import (
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"
)

// SchemaProblem is one place where a value does not match its JSON Schema.
type SchemaProblem struct {
	Path    string `json:"path"`
	Message string `json:"message"`
}

func (p SchemaProblem) String() string {
	if p.Path == "" {
		return p.Message
	}
	return p.Path + ": " + p.Message
}

// maxSchemaProblems stops validation output from growing without bound.
const maxSchemaProblems = 50

// ValidateSchema checks a decoded JSON value against a JSON Schema (the
// keywords MCP tools use in inputSchema and outputSchema: type, enum, const,
// properties, required, additionalProperties, items, minimum, maximum,
// exclusiveMinimum, exclusiveMaximum, minLength, maxLength, pattern,
// minItems, maxItems, anyOf, oneOf, allOf). Unknown keywords are ignored.
// GRD-011 output validation.
func ValidateSchema(schema map[string]any, v any) []SchemaProblem {
	var out []SchemaProblem
	validate(schema, v, "", &out, 0)
	return out
}

func add(out *[]SchemaProblem, path, format string, a ...any) {
	if len(*out) < maxSchemaProblems {
		*out = append(*out, SchemaProblem{Path: path, Message: fmt.Sprintf(format, a...)})
	}
}

func validate(s map[string]any, v any, p string, out *[]SchemaProblem, depth int) {
	if s == nil || depth > maxWalkDepth {
		return
	}
	if t, ok := s["type"]; ok {
		if !typeMatches(t, v) {
			add(out, p, "expected %s, got %s", typeText(t), jsonType(v))
			return
		}
	}
	if e, ok := s["enum"].([]any); ok {
		found := false
		for _, x := range e {
			if jsonEqual(x, v) {
				found = true
				break
			}
		}
		if !found {
			add(out, p, "value is not one of the allowed values")
		}
	}
	if c, ok := s["const"]; ok && !jsonEqual(c, v) {
		add(out, p, "value must be %v", c)
	}
	for _, key := range []string{"allOf", "anyOf", "oneOf"} {
		subs, ok := s[key].([]any)
		if !ok {
			continue
		}
		matched := 0
		for _, sub := range subs {
			sm, _ := sub.(map[string]any)
			var tmp []SchemaProblem
			validate(sm, v, p, &tmp, depth+1)
			if len(tmp) == 0 {
				matched++
			} else if key == "allOf" {
				*out = append(*out, tmp...)
			}
		}
		switch {
		case key == "anyOf" && matched == 0:
			add(out, p, "value matches none of the allowed shapes")
		case key == "oneOf" && matched != 1:
			add(out, p, "value must match exactly one allowed shape (matched %d)", matched)
		}
	}
	switch t := v.(type) {
	case map[string]any:
		props, _ := s["properties"].(map[string]any)
		if req, ok := s["required"].([]any); ok {
			for _, r := range req {
				name, _ := r.(string)
				if _, ok := t[name]; !ok && name != "" {
					add(out, join(p, name), "required field is missing")
				}
			}
		}
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if ps, ok := props[k].(map[string]any); ok {
				validate(ps, t[k], join(p, k), out, depth+1)
				continue
			}
			switch ap := s["additionalProperties"].(type) {
			case bool:
				if !ap {
					add(out, join(p, k), "field is not allowed")
				}
			case map[string]any:
				validate(ap, t[k], join(p, k), out, depth+1)
			}
		}
	case []any:
		if n, ok := num(s["minItems"]); ok && float64(len(t)) < n {
			add(out, p, "needs at least %v items", n)
		}
		if n, ok := num(s["maxItems"]); ok && float64(len(t)) > n {
			add(out, p, "allows at most %v items", n)
		}
		if is, ok := s["items"].(map[string]any); ok {
			for i, e := range t {
				validate(is, e, fmt.Sprintf("%s[%d]", p, i), out, depth+1)
			}
		}
	case string:
		l := float64(utf8.RuneCountInString(t))
		if n, ok := num(s["minLength"]); ok && l < n {
			add(out, p, "must be at least %v characters", n)
		}
		if n, ok := num(s["maxLength"]); ok && l > n {
			add(out, p, "must be at most %v characters", n)
		}
		if pat, ok := s["pattern"].(string); ok {
			re, err := compilePattern(pat)
			if err == nil && !re.MatchString(t) {
				add(out, p, "does not match the expected pattern")
			}
		}
	default:
		if f, ok := num(v); ok {
			if n, ok := num(s["minimum"]); ok && f < n {
				add(out, p, "must be at least %v", n)
			}
			if n, ok := num(s["maximum"]); ok && f > n {
				add(out, p, "must be at most %v", n)
			}
			if n, ok := num(s["exclusiveMinimum"]); ok && f <= n {
				add(out, p, "must be more than %v", n)
			}
			if n, ok := num(s["exclusiveMaximum"]); ok && f >= n {
				add(out, p, "must be less than %v", n)
			}
		}
	}
}

var patternCache sync.Map

func compilePattern(p string) (*regexp.Regexp, error) {
	if re, ok := patternCache.Load(p); ok {
		return re.(*regexp.Regexp), nil
	}
	re, err := regexp.Compile(p)
	if err != nil {
		return nil, err
	}
	patternCache.Store(p, re)
	return re, nil
}

func join(p, k string) string {
	if p == "" {
		return k
	}
	return p + "." + k
}

func typeMatches(t any, v any) bool {
	switch tt := t.(type) {
	case string:
		return oneType(tt, v)
	case []any:
		for _, x := range tt {
			if s, ok := x.(string); ok && oneType(s, v) {
				return true
			}
		}
		return false
	}
	return true
}

func oneType(t string, v any) bool {
	switch t {
	case "null":
		return v == nil
	case "boolean":
		_, ok := v.(bool)
		return ok
	case "string":
		_, ok := v.(string)
		return ok
	case "object":
		_, ok := v.(map[string]any)
		return ok
	case "array":
		_, ok := v.([]any)
		return ok
	case "number":
		_, ok := num(v)
		return ok
	case "integer":
		f, ok := num(v)
		return ok && f == math.Trunc(f)
	}
	return true
}

func typeText(t any) string {
	switch tt := t.(type) {
	case string:
		return tt
	case []any:
		var parts []string
		for _, x := range tt {
			parts = append(parts, fmt.Sprint(x))
		}
		return strings.Join(parts, " or ")
	}
	return "a valid value"
}

func jsonType(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case string:
		return "string"
	case map[string]any:
		return "object"
	case []any:
		return "array"
	}
	if _, ok := num(v); ok {
		return "number"
	}
	return fmt.Sprintf("%T", v)
}

func num(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	}
	return 0, false
}

func jsonEqual(a, b any) bool {
	if fa, ok := num(a); ok {
		fb, ok := num(b)
		return ok && fa == fb
	}
	ja, err1 := json.Marshal(a)
	jb, err2 := json.Marshal(b)
	return err1 == nil && err2 == nil && string(ja) == string(jb)
}
