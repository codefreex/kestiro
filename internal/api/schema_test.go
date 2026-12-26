// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

// openAPI is the parsed contract, docs/api/local-api.openapi.yaml.
type openAPI struct {
	doc map[string]any
}

func loadOpenAPI(t *testing.T) *openAPI {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", "api", "local-api.openapi.yaml"))
	if err != nil {
		t.Fatalf("read the contract: %v", err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(b, &doc); err != nil {
		t.Fatalf("parse the contract: %v", err)
	}
	return &openAPI{doc: doc}
}

type apiOp struct {
	Path, Method, ID string
	Op               map[string]any
	Params           []map[string]any
}

// ops lists every path and method.
func (o *openAPI) ops() []apiOp {
	paths := o.doc["paths"].(map[string]any)
	var out []apiOp
	for p, item := range paths {
		pi := item.(map[string]any)
		var shared []map[string]any
		if ps, ok := pi["parameters"].([]any); ok {
			for _, x := range ps {
				shared = append(shared, o.deref(x.(map[string]any)))
			}
		}
		for m, op := range pi {
			if m == "parameters" {
				continue
			}
			om := op.(map[string]any)
			params := append([]map[string]any{}, shared...)
			if ps, ok := om["parameters"].([]any); ok {
				for _, x := range ps {
					params = append(params, o.deref(x.(map[string]any)))
				}
			}
			id, _ := om["operationId"].(string)
			out = append(out, apiOp{Path: p, Method: strings.ToUpper(m), ID: id, Op: om, Params: params})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		return out[i].Method < out[j].Method
	})
	return out
}

// deref follows a local $ref.
func (o *openAPI) deref(m map[string]any) map[string]any {
	for i := 0; i < 10; i++ {
		ref, ok := m["$ref"].(string)
		if !ok {
			return m
		}
		cur := any(o.doc)
		for _, part := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
			cur = cur.(map[string]any)[part]
		}
		m = cur.(map[string]any)
	}
	return m
}

// response returns the documented response for a status (or default).
func (o *openAPI) response(op apiOp, status int) (map[string]any, bool) {
	rs := op.Op["responses"].(map[string]any)
	if r, ok := rs[fmt.Sprint(status)]; ok {
		return o.deref(r.(map[string]any)), true
	}
	if r, ok := rs["default"]; ok {
		return o.deref(r.(map[string]any)), true
	}
	return nil, false
}

// documented2xx lists the success statuses an operation documents.
func documented2xx(op apiOp) []int {
	var out []int
	for k := range op.Op["responses"].(map[string]any) {
		var n int
		if _, err := fmt.Sscan(k, &n); err == nil && n >= 200 && n < 300 {
			out = append(out, n)
		}
	}
	sort.Ints(out)
	return out
}

func jsonType(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case float64:
		if x == math.Trunc(x) {
			return "integer"
		}
		return "number"
	case string:
		return "string"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	}
	return fmt.Sprintf("%T", v)
}

func typeOK(want string, v any) bool {
	got := jsonType(v)
	return got == want || (want == "number" && got == "integer")
}

func sameValue(a, b any) bool {
	norm := func(v any) string {
		switch x := v.(type) {
		case int:
			return fmt.Sprint(float64(x))
		case int64:
			return fmt.Sprint(float64(x))
		case float64:
			return fmt.Sprint(x)
		}
		return fmt.Sprint(v)
	}
	return norm(a) == norm(b)
}

// validate checks v (decoded JSON) against an OpenAPI 3.1 schema: $ref,
// allOf, oneOf/anyOf, type (including [x, "null"]), enum, const, required,
// properties, items and the date-time format. It returns every problem.
func (o *openAPI) validate(schema map[string]any, v any, at string) []string {
	schema = o.deref(schema)
	var errs []string
	if all, ok := schema["allOf"].([]any); ok {
		for _, s := range all {
			errs = append(errs, o.validate(s.(map[string]any), v, at)...)
		}
	}
	for _, key := range []string{"oneOf", "anyOf"} {
		if alts, ok := schema[key].([]any); ok {
			pass := false
			var first []string
			for _, s := range alts {
				e := o.validate(s.(map[string]any), v, at)
				if len(e) == 0 {
					pass = true
					break
				}
				if first == nil {
					first = e
				}
			}
			if !pass {
				errs = append(errs, fmt.Sprintf("%s: matches none of %s (%s)", at, key, strings.Join(first, "; ")))
			}
		}
	}
	if c, ok := schema["const"]; ok && !sameValue(c, v) {
		errs = append(errs, fmt.Sprintf("%s: want %v, got %v", at, c, v))
	}
	if en, ok := schema["enum"].([]any); ok {
		found := false
		for _, x := range en {
			if sameValue(x, v) {
				found = true
			}
		}
		if !found {
			errs = append(errs, fmt.Sprintf("%s: %v is not one of %v", at, v, en))
		}
	}
	if ty, ok := schema["type"]; ok {
		var types []string
		switch x := ty.(type) {
		case string:
			types = []string{x}
		case []any:
			for _, y := range x {
				types = append(types, fmt.Sprint(y))
			}
		}
		okType := false
		for _, want := range types {
			if typeOK(want, v) {
				okType = true
			}
		}
		if !okType {
			return append(errs, fmt.Sprintf("%s: want type %v, got %s", at, types, jsonType(v)))
		}
	}
	if s, ok := v.(string); ok && schema["format"] == "date-time" {
		if _, err := time.Parse(time.RFC3339, s); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %q is not an RFC 3339 date-time", at, s))
		}
	}
	if obj, ok := v.(map[string]any); ok {
		if req, ok := schema["required"].([]any); ok {
			for _, k := range req {
				if _, ok := obj[k.(string)]; !ok {
					errs = append(errs, fmt.Sprintf("%s: missing required field %q", at, k))
				}
			}
		}
		if props, ok := schema["properties"].(map[string]any); ok {
			for k, val := range obj {
				if ps, ok := props[k].(map[string]any); ok {
					errs = append(errs, o.validate(ps, val, at+"."+k)...)
				}
			}
		}
	}
	if arr, ok := v.([]any); ok {
		if items, ok := schema["items"].(map[string]any); ok {
			for i, x := range arr {
				errs = append(errs, o.validate(items, x, fmt.Sprintf("%s[%d]", at, i))...)
			}
		}
	}
	return errs
}

// schemaFor returns the JSON schema of a documented response, or nil when
// the response is not JSON.
func (o *openAPI) schemaFor(resp map[string]any, contentType string) map[string]any {
	content, ok := resp["content"].(map[string]any)
	if !ok {
		return nil
	}
	ct := strings.TrimSpace(strings.SplitN(contentType, ";", 2)[0])
	if c, ok := content[ct].(map[string]any); ok {
		if s, ok := c["schema"].(map[string]any); ok {
			return s
		}
	}
	return nil
}

func (o *openAPI) component(name string) map[string]any {
	return o.doc["components"].(map[string]any)["schemas"].(map[string]any)[name].(map[string]any)
}
