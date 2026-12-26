// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/docs/schemas"
)

// Every test in this package that runs a command with --json also checks
// its output against the published schema. The last test of the package
// (this file sorts last) reports what did not match.
var schemaCheck struct {
	sync.Mutex
	seen map[string]int
	bad  map[string]string
}

func init() {
	schemaCheck.seen, schemaCheck.bad = map[string]int{}, map[string]string{}
	checkOutput = func(command string, out []byte) {
		err := matchSchema(command, out)
		schemaCheck.Lock()
		defer schemaCheck.Unlock()
		schemaCheck.seen[command]++
		if err != nil && schemaCheck.bad[command] == "" {
			schemaCheck.bad[command] = err.Error()
		}
	}
}

func TestREQ_CLI003_EveryJSONOutputMatchesItsSchema(t *testing.T) {
	schemaCheck.Lock()
	defer schemaCheck.Unlock()
	names := make([]string, 0, len(schemaCheck.bad))
	for n := range schemaCheck.bad {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		t.Errorf("kestiro %s --json does not match docs/schemas/%s: %s\n(if the output changed on purpose: go run ./scripts/genschemas)", n, schemas.FileName(n), schemaCheck.bad[n])
	}
	t.Logf("%d commands checked against their schema", len(schemaCheck.seen))
}

func TestREQ_CLI003_AWrongOutputIsNoticed(t *testing.T) {
	for _, bad := range []string{`{}`, `{"ok":"yes","messages":[]}`, `{"ok":true,"messages":[1]}`, `not json`, ``} {
		if matchSchema("skills remove", []byte(bad)) == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if err := matchSchema("skills remove", []byte(`{"ok":true,"messages":["Removed."]}`)); err != nil {
		t.Error(err)
	}
}

func TestREQ_CLI003_EveryCommandHasASchema(t *testing.T) {
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		if c.Hidden {
			return
		}
		name := strings.TrimPrefix(c.CommandPath(), "kestiro ")
		if _, ok := schemas.For(name); !ok && name != "kestiro" && name != "mcp test-extra" { // test-extra is registered by a test
			t.Errorf("kestiro %s has no published output format: go run ./scripts/genschemas", name)
		}
		for _, k := range c.Commands() {
			walk(k)
		}
	}
	walk(Root(&App{Out: io.Discard, Err: io.Discard}))
}

func TestREQ_CLI003_GroupsAndHelpAnswerInJSON(t *testing.T) {
	for _, args := range [][]string{{"guard", "--json"}, {"scan", "--help", "--json"}, {"recover", "--json"}, {"--json"}} {
		var out bytes.Buffer
		app := &App{Out: &out, Err: io.Discard}
		root := Root(app)
		root.SetOut(&out)
		root.SetArgs(args)
		if err := root.Execute(); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		var h commandHelp
		if err := json.Unmarshal(out.Bytes(), &h); err != nil || h.Command == "" || h.Summary == "" {
			t.Errorf("%v: %v\n%.300s", args, err, out.String())
		}
	}
}

func matchSchema(command string, out []byte) error {
	raw, ok := schemas.For(command)
	if !ok {
		return nil // a new command; TestREQ_CLI003_EveryCommandHasASchema reports it
	}
	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		return err
	}
	kind, _ := root["x-kestiro-output"].(string)
	if kind == "text" {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(out))
	dec.UseNumber()
	n := 0
	for {
		var v any
		if err := dec.Decode(&v); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return fmt.Errorf("not JSON: %w", err)
		}
		n++
		if err := match(root, root, v, "$"); err != nil {
			return err
		}
	}
	if n == 0 && kind == "document" {
		return errors.New("nothing was printed")
	}
	if n > 1 && kind == "document" {
		return fmt.Errorf("%d JSON documents were printed, want one", n)
	}
	return nil
}

// match checks the parts of JSON Schema that genschemas writes.
func match(root, s map[string]any, v any, at string) error {
	if ref, ok := s["$ref"].(string); ok {
		d, ok := root["$defs"].(map[string]any)[strings.TrimPrefix(ref, "#/$defs/")].(map[string]any)
		if !ok {
			return fmt.Errorf("%s: broken $ref %s", at, ref)
		}
		if err := match(root, d, v, at); err != nil {
			return err
		}
	}
	if alts, ok := s["anyOf"].([]any); ok {
		var first error
		for _, a := range alts {
			err := match(root, a.(map[string]any), v, at)
			if err == nil {
				first = nil
				break
			}
			if first == nil || len(err.Error()) > len(first.Error()) {
				first = err
			}
		}
		if first != nil {
			return first
		}
	}
	var types []string
	switch t := s["type"].(type) {
	case string:
		types = []string{t}
	case []any:
		for _, x := range t {
			types = append(types, x.(string))
		}
	}
	if len(types) > 0 {
		ok := false
		for _, t := range types {
			ok = ok || isType(t, v)
		}
		if !ok {
			return fmt.Errorf("%s: %.60s is not %s", at, fmt.Sprint(v), strings.Join(types, " or "))
		}
	}
	switch x := v.(type) {
	case map[string]any:
		if req, ok := s["required"].([]any); ok {
			for _, r := range req {
				if _, ok := x[r.(string)]; !ok {
					return fmt.Errorf("%s: %s is missing", at, r)
				}
			}
		}
		props, _ := s["properties"].(map[string]any)
		extra, _ := s["additionalProperties"].(map[string]any)
		for k, e := range x {
			if p, ok := props[k].(map[string]any); ok {
				if err := match(root, p, e, at+"."+k); err != nil {
					return err
				}
			} else if extra != nil {
				if err := match(root, extra, e, at+"."+k); err != nil {
					return err
				}
			} else if props != nil {
				return fmt.Errorf("%s: %s is not in the schema", at, k)
			}
		}
	case []any:
		if items, ok := s["items"].(map[string]any); ok {
			for i, e := range x {
				if err := match(root, items, e, fmt.Sprintf("%s[%d]", at, i)); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func isType(t string, v any) bool {
	switch x := v.(type) {
	case nil:
		return t == "null"
	case bool:
		return t == "boolean"
	case string:
		return t == "string"
	case json.Number:
		return t == "number" || (t == "integer" && !strings.ContainsAny(x.String(), ".eE"))
	case []any:
		return t == "array"
	case map[string]any:
		return t == "object"
	}
	return false
}
