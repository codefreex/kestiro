// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// Contract fragments (docs/api/fragments/*.openapi.yaml) describe the
// endpoints the parity work packages add (docs/analysis/parity-work-
// packages.md). Each fragment belongs to one work package and one mount
// hook; it references the main contract for shared parameters, responses and
// schemas. An operation is `x-kestiro-status: planned` until its handler is
// registered, then `implemented`. The tests below keep the fragments in step
// with the main contract's conventions and with what the server serves.

const mainContractRef = "../local-api.openapi.yaml#"

// fragmentOwners lists every fragment, its mount hook and the file that
// holds the hook. A new fragment needs a line here and an ADR.
var fragmentOwners = map[string]struct{ wp, mount, file string }{
	"missions.openapi.yaml":   {"WP-1", "mountMissions", "routes_missions.go"},
	"automation.openapi.yaml": {"WP-2", "mountAutomation", "routes_automation.go"},
	"engines.openapi.yaml":    {"WP-3", "mountEngines", "routes_engines.go"},
	"evals.openapi.yaml":      {"WP-4", "mountEvals", "routes_evals.go"},
	"codemap.openapi.yaml":    {"WP3-design", "mountCodemap", "routes_codemap.go"},
	"sessions.openapi.yaml":   {"w1-cloud-guard", "mountSessions", "h_session_steps.go"},
	"devices.openapi.yaml":    {"w1-cloud-guard", "mountDevices", "h_devices.go"},
	"pentest.openapi.yaml":    {"WP2-live-testing", "mountPentest", "routes_pentest.go"},
	"fixes.openapi.yaml":      {"w1-fix", "mountFixes", "fixes_service.go"},
	"protection.openapi.yaml": {"w2-runtime", "mountProtection", "routes_protection.go"},
	"scan-depth.openapi.yaml": {"w2-scan-depth", "mountScanDepth", "routes_scan_depth.go"},
	"desk.openapi.yaml":       {"w3-desk", "mountDesk", "h_desk.go"},
	"alerts.openapi.yaml":     {"w1-alerts-jobs", "mountAlerts", "h_alerts.go"},
	"validate.openapi.yaml":   {"w3-validation", "mountValidate", "h_validate.go"},
	"posture.openapi.yaml":    {"w3-cloud-posture", "mountPosture", "routes_posture.go"},
	"resilience.openapi.yaml": {"w3-resilience", "mountResilience", "h_resilience.go"},
	"owners.openapi.yaml":     {"owners-graph", "mountOwners", "routes_owners.go"},
	"fix-memory.openapi.yaml": {"fix-memory", "mountFixMemory", "routes_fixmemory.go"},
}

type apiFragment struct {
	file string
	doc  map[string]any
}

func fragmentsDir() string {
	return filepath.Join("..", "..", "..", "docs", "api", "fragments")
}

func loadFragments(t *testing.T) []apiFragment {
	t.Helper()
	names, err := filepath.Glob(filepath.Join(fragmentsDir(), "*.openapi.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(names)
	var out []apiFragment
	for _, n := range names {
		b, err := os.ReadFile(n)
		if err != nil {
			t.Fatalf("read %s: %v", n, err)
		}
		var doc map[string]any
		if err := yaml.Unmarshal(b, &doc); err != nil {
			t.Fatalf("parse %s: %v", n, err)
		}
		out = append(out, apiFragment{file: filepath.Base(n), doc: doc})
	}
	return out
}

// rewriteRefs returns a deep copy of v with references to the main contract
// made local, so a fragment can be merged into it.
func rewriteRefs(v any) any {
	switch x := v.(type) {
	case map[string]any:
		m := make(map[string]any, len(x))
		for k, val := range x {
			if s, ok := val.(string); ok && k == "$ref" {
				m[k] = strings.Replace(s, mainContractRef, "#", 1)
				continue
			}
			m[k] = rewriteRefs(val)
		}
		return m
	case []any:
		a := make([]any, len(x))
		for i := range x {
			a[i] = rewriteRefs(x[i])
		}
		return a
	}
	return v
}

// loadMergedOpenAPI is the main contract with every fragment merged in, for
// the work packages' own contract walks (it reuses ops, deref, response and
// validate). It fails on any clash of paths or component names.
func loadMergedOpenAPI(t *testing.T) *openAPI {
	t.Helper()
	o := loadOpenAPI(t)
	paths := o.doc["paths"].(map[string]any)
	comps := o.doc["components"].(map[string]any)
	for _, f := range loadFragments(t) {
		fd := rewriteRefs(f.doc).(map[string]any)
		for p, item := range asMap(fd["paths"]) {
			if _, dup := paths[p]; dup {
				t.Fatalf("%s: path %s is already in the contract", f.file, p)
			}
			paths[p] = item
		}
		for section, entries := range asMap(fd["components"]) {
			dst, ok := comps[section].(map[string]any)
			if !ok {
				dst = map[string]any{}
				comps[section] = dst
			}
			for name, val := range asMap(entries) {
				if _, dup := dst[name]; dup {
					t.Fatalf("%s: components.%s.%s is already in the contract", f.file, section, name)
				}
				dst[name] = val
			}
		}
	}
	return o
}

func asMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

// resolveRef follows one reference from a fragment, into the fragment itself
// or into the main contract.
func resolveRef(main, frag map[string]any, ref string) (any, bool) {
	doc := frag
	switch {
	case strings.HasPrefix(ref, mainContractRef+"/"):
		doc, ref = main, "#"+strings.TrimPrefix(ref, mainContractRef)
	case strings.HasPrefix(ref, "#/"):
	default:
		return nil, false
	}
	cur := any(doc)
	for _, part := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		if cur, ok = m[part]; !ok {
			return nil, false
		}
	}
	return cur, true
}

// walkRefs calls f for every $ref in v.
func walkRefs(v any, f func(string)) {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			if s, ok := val.(string); ok && k == "$ref" {
				f(s)
				continue
			}
			walkRefs(val, f)
		}
	case []any:
		for _, val := range x {
			walkRefs(val, f)
		}
	}
}

// walkProperties calls f with every property name of every schema in v.
func walkProperties(v any, at string, f func(name, at string)) {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			if k == "properties" {
				for name := range asMap(val) {
					f(name, at)
				}
			}
			walkProperties(val, at+"."+k, f)
		}
	case []any:
		for i, val := range x {
			walkProperties(val, fmt.Sprintf("%s[%d]", at, i), f)
		}
	}
}

var (
	snakeCase   = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
	pathParamRe = regexp.MustCompile(`\{([^}]+)\}`)
	writeMethod = map[string]bool{"post": true, "put": true, "patch": true, "delete": true}
	httpMethods = map[string]bool{"get": true, "post": true, "put": true, "patch": true, "delete": true}
)

// TestFragments_FollowTheContract checks every fragment against the main
// contract's conventions: shared parts referenced (not copied) and
// resolvable, both session halves on every route, the request header on
// every write, problem documents for errors, cursor pages, snake_case
// fields, and one owner per path.
func TestFragments_FollowTheContract(t *testing.T) {
	main := loadOpenAPI(t).doc
	frags := loadFragments(t)

	seenFiles := map[string]bool{}
	for _, f := range frags {
		seenFiles[f.file] = true
	}
	for name := range fragmentOwners {
		if !seenFiles[name] {
			t.Errorf("fragment %s is missing", name)
		}
	}

	mainPaths := asMap(main["paths"])
	opIDs := map[string]string{}
	for _, op := range loadOpenAPI(t).ops() {
		opIDs[op.ID] = "local-api.openapi.yaml"
	}
	mainComps := asMap(main["components"])
	owner := map[string]string{} // path -> fragment

	for _, f := range frags {
		f := f
		t.Run(f.file, func(t *testing.T) {
			own, ok := fragmentOwners[f.file]
			if !ok {
				t.Fatalf("fragment %s has no owner in fragmentOwners", f.file)
			}
			doc := f.doc
			if doc["openapi"] != "3.1.0" {
				t.Errorf("openapi is %v, want 3.1.0", doc["openapi"])
			}
			meta := asMap(doc["x-kestiro-fragment"])
			if meta["work_package"] != own.wp || meta["mount"] != own.mount {
				t.Errorf("x-kestiro-fragment names %v/%v, want %s/%s", meta["work_package"], meta["mount"], own.wp, own.mount)
			}
			hook, err := os.ReadFile(own.file)
			if err != nil || !strings.Contains(string(hook), "func (s *Server) "+own.mount+"(") {
				t.Errorf("%s does not define the hook %s: %v", own.file, own.mount, err)
			}
			var prefixes []string
			for _, p := range meta["path_prefixes"].([]any) {
				prefixes = append(prefixes, p.(string))
			}
			if !reflect.DeepEqual(doc["security"], main["security"]) {
				t.Errorf("top-level security %v differs from the contract's %v", doc["security"], main["security"])
			}

			// Every reference resolves, into this fragment or the contract.
			walkRefs(doc, func(ref string) {
				if _, ok := resolveRef(main, doc, ref); !ok {
					t.Errorf("$ref %q does not resolve", ref)
				}
			})
			// Fields are snake_case; component names do not clash.
			walkProperties(asMap(doc["components"]), "components", func(name, at string) {
				if !snakeCase.MatchString(name) {
					t.Errorf("%s: field %q is not snake_case", at, name)
				}
			})
			walkProperties(asMap(doc["paths"]), "paths", func(name, at string) {
				if !snakeCase.MatchString(name) {
					t.Errorf("%s: field %q is not snake_case", at, name)
				}
			})
			for section, entries := range asMap(doc["components"]) {
				for name := range asMap(entries) {
					if _, dup := asMap(mainComps[section])[name]; dup {
						t.Errorf("components.%s.%s is already in the contract; reference it instead", section, name)
					}
				}
			}
			tags := map[string]bool{}
			for _, tg := range doc["tags"].([]any) {
				tags[asMap(tg)["name"].(string)] = true
			}

			deref := func(v any) map[string]any {
				m := asMap(v)
				for i := 0; i < 10 && m != nil; i++ {
					ref, ok := m["$ref"].(string)
					if !ok {
						break
					}
					r, _ := resolveRef(main, doc, ref)
					m = asMap(r)
				}
				return m
			}
			isMain := func(v any, ref string) bool { return asMap(v)["$ref"] == mainContractRef+ref }

			for p, item := range asMap(doc["paths"]) {
				if _, dup := mainPaths[p]; dup {
					t.Errorf("%s is already in the contract", p)
				}
				if o, dup := owner[p]; dup {
					t.Errorf("%s is also in %s", p, o)
				}
				owner[p] = f.file
				prefixOK := false
				for _, pre := range prefixes {
					if p == pre || strings.HasPrefix(p, pre+"/") {
						prefixOK = true
					}
				}
				if !prefixOK {
					t.Errorf("%s is outside this fragment's prefixes %v", p, prefixes)
				}
				pi := asMap(item)
				var shared []any
				if ps, ok := pi["parameters"].([]any); ok {
					shared = ps
				}
				for m, opv := range pi {
					if m == "parameters" {
						continue
					}
					name := strings.ToUpper(m) + " " + p
					if !httpMethods[m] {
						t.Errorf("%s: unknown method", name)
						continue
					}
					op := asMap(opv)
					id, _ := op["operationId"].(string)
					if id == "" {
						t.Errorf("%s: no operationId", name)
					} else if where, dup := opIDs[id]; dup {
						t.Errorf("%s: operationId %s is also used in %s", name, id, where)
					} else {
						opIDs[id] = f.file
					}
					switch op["x-kestiro-status"] {
					case "planned", "implemented":
					default:
						t.Errorf("%s: x-kestiro-status is %v, want planned or implemented", name, op["x-kestiro-status"])
					}
					opTags, _ := op["tags"].([]any)
					if len(opTags) == 0 {
						t.Errorf("%s: no tags", name)
					}
					for _, tg := range opTags {
						if !tags[tg.(string)] {
							t.Errorf("%s: tag %v is not declared", name, tg)
						}
					}
					if _, ok := op["security"]; ok {
						t.Errorf("%s: overrides security; every fragment route needs both halves of the session", name)
					}

					params := append(append([]any{}, shared...), asSlice(op["parameters"])...)
					hasHeader, hasCursor := false, false
					declared := map[string]bool{}
					for _, pv := range params {
						if isMain(pv, "/components/parameters/RequestHeader") {
							hasHeader = true
						}
						if isMain(pv, "/components/parameters/Cursor") {
							hasCursor = true
						}
						if pm := deref(pv); pm["in"] == "path" {
							declared[pm["name"].(string)] = true
							if pm["required"] != true {
								t.Errorf("%s: path parameter %v is not required", name, pm["name"])
							}
						}
					}
					for _, sm := range pathParamRe.FindAllStringSubmatch(p, -1) {
						if !declared[sm[1]] {
							t.Errorf("%s: path parameter %s is not declared", name, sm[1])
						}
						delete(declared, sm[1])
					}
					for extra := range declared {
						t.Errorf("%s: declares path parameter %s that is not in the path", name, extra)
					}
					if writeMethod[m] && !hasHeader {
						t.Errorf("%s: a write without the X-Kestiro-Request header parameter", name)
					}

					rs := asMap(op["responses"])
					if !isMain(rs["default"], "/components/responses/Problem") {
						t.Errorf("%s: default response is not the contract's Problem", name)
					}
					has2xx := false
					for code, r := range rs {
						if strings.HasPrefix(code, "2") {
							has2xx = true
						}
						if (strings.HasPrefix(code, "4") || strings.HasPrefix(code, "5")) && !strings.HasPrefix(fmt.Sprint(asMap(r)["$ref"]), mainContractRef+"/components/responses/") {
							t.Errorf("%s: error %s is not one of the contract's problem responses", name, code)
						}
					}
					if !has2xx {
						t.Errorf("%s: no success response", name)
					}
					if op["x-kestiro-person-only"] == true && !isMain(rs["403"], "/components/responses/Forbidden") {
						t.Errorf("%s: person-only, but 403 is not documented", name)
					}
					if hasCursor {
						page := deref(asMap(asMap(asMap(asMap(rs["200"])["content"])["application/json"])["schema"]))
						paged := false
						for _, part := range asSlice(page["allOf"]) {
							// A page of the contract itself (FindingPage) refers to
							// PageMeta locally; a fragment cannot define its own
							// PageMeta (component names may not clash).
							if strings.HasSuffix(fmt.Sprint(asMap(part)["$ref"]), "#/components/schemas/PageMeta") {
								paged = true
							}
						}
						if !paged {
							t.Errorf("%s: takes a cursor but its 200 is not a page (allOf PageMeta)", name)
						}
					}
				}
			}
		})
	}
}

func asSlice(v any) []any {
	s, _ := v.([]any)
	return s
}

// TestFragments_MergeIntoTheContract checks that every fragment merges into
// the main contract without a clash, so a work package can validate its
// answers against the merged contract.
func TestFragments_MergeIntoTheContract(t *testing.T) {
	o := loadMergedOpenAPI(t)
	main := loadOpenAPI(t)
	if got, base := len(o.ops()), len(main.ops()); got <= base {
		t.Fatalf("merged contract has %d operations, the contract alone %d", got, base)
	}
	// Every schema of every merged operation dereferences.
	for _, op := range o.ops() {
		for code, r := range asMap(op.Op["responses"]) {
			resp := o.deref(asMap(r))
			for ct, c := range asMap(resp["content"]) {
				if s := asMap(asMap(c)["schema"]); s != nil && o.deref(s) == nil {
					t.Errorf("%s %s %s %s: schema does not resolve", op.Method, op.Path, code, ct)
				}
			}
		}
	}
}

// TestFragments_ServedMatchesStatus checks the server against each
// operation's status: a planned operation is not served at all (so nothing
// user-visible changes before its work package lands), and an implemented
// one has a handler. The work package's own walk checks the answers.
func TestFragments_ServedMatchesStatus(t *testing.T) {
	e := newTestEnv(t)
	for _, f := range loadFragments(t) {
		for p, item := range asMap(f.doc["paths"]) {
			for m, opv := range asMap(item) {
				if !httpMethods[m] {
					continue
				}
				op := asMap(opv)
				concrete := pathParamRe.ReplaceAllStringFunc(p, func(string) string { return url.PathEscape("x") })
				method := strings.ToUpper(m)
				var body any
				if writeMethod[m] && method != "DELETE" {
					body = map[string]any{}
				}
				res := e.do(e.client, method, "/api/v1"+concrete, body, nil)
				var pr Problem
				_ = json.Unmarshal(res.body, &pr)
				unserved := (res.StatusCode == http.StatusNotFound && pr.Detail == "There is no such API address.") ||
					(res.StatusCode == http.StatusMethodNotAllowed && pr.Code == "method_not_allowed")
				name := fmt.Sprintf("%s %s (%s)", method, p, f.file)
				switch op["x-kestiro-status"] {
				case "planned":
					if !unserved {
						t.Errorf("%s: planned, but the server answers %d; mark it implemented", name, res.StatusCode)
					}
				case "implemented":
					if unserved {
						t.Errorf("%s: implemented, but no handler is registered", name)
					}
				}
			}
		}
	}
}
