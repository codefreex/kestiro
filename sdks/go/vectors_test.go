// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package protect

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the full list of matching rules in the shared test cases")

type requestVector struct {
	Rule   string   `json:"rule"`
	Attack bool     `json:"attack"`
	Input  Input    `json:"input"`
	Rules  []string `json:"rules"`
}

type callVector struct {
	Note        string  `json:"note"`
	Call        Call    `json:"call"`
	Inputs      []Input `json:"inputs"`
	Want        string  `json:"want"`
	MonitorOnly bool    `json:"monitor_only,omitempty"`
}

type vectors struct {
	Format  string           `json:"format"`
	Request []*requestVector `json:"request"`
	Calls   []*callVector    `json:"calls"`
}

const vectorFile = "../spec/vectors.json"

func loadVectors(t *testing.T) *vectors {
	t.Helper()
	b, err := os.ReadFile(vectorFile)
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return &v
}

func builtin(t testing.TB) *Rules {
	t.Helper()
	r, err := ParseRules(builtinRules)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestRulesAreTheSharedFile(t *testing.T) {
	b, err := os.ReadFile("../spec/rules.json")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b, builtinRules) {
		t.Fatal("rules.json differs from sdks/spec/rules.json; copy it again")
	}
}

func TestRequestVectors(t *testing.T) {
	r, v := builtin(t), loadVectors(t)
	for _, c := range v.Request {
		got := []string{}
		hit := false
		for _, h := range r.ScanRequest([]Input{c.Input}) {
			got = append(got, h.Rule)
			if h.Rule == c.Rule {
				hit = true
			}
			if !c.Attack && strings.SplitN(h.Rule, ".", 2)[0] == strings.SplitN(c.Rule, ".", 2)[0] {
				t.Errorf("ordinary %q matched %s", c.Input.Value, h.Rule)
			}
		}
		sort.Strings(got)
		if hit != c.Attack {
			t.Errorf("%s on %q: matched %v, want %v (all: %v)", c.Rule, c.Input.Value, hit, c.Attack, got)
		}
		if *update {
			c.Rules = got
		} else if !reflect.DeepEqual(got, c.Rules) {
			t.Errorf("%q: rules %v, want %v", c.Input.Value, got, c.Rules)
		}
	}
	if *update && !t.Failed() {
		var b bytes.Buffer
		e := json.NewEncoder(&b)
		e.SetEscapeHTML(false)
		e.SetIndent("", " ")
		if err := e.Encode(v); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(vectorFile, b.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestREQ_MON002_CallVectors(t *testing.T) {
	r, v := builtin(t), loadVectors(t)
	attacks, ordinary := 0, 0
	for _, c := range v.Calls {
		got, monitor := "", false
		if h := r.CheckCall(c.Inputs, c.Call); h != nil {
			got, monitor = h.Rule, h.MonitorOnly
		}
		if got != c.Want || monitor != c.MonitorOnly {
			t.Errorf("%s: %+v with %+v: got %q (record only %v), want %q (record only %v)", c.Note, c.Call, c.Inputs, got, monitor, c.Want, c.MonitorOnly)
		}
		if c.Want != "" && !c.MonitorOnly {
			attacks++
		} else {
			ordinary++
		}
	}
	t.Logf("%d attacks, %d ordinary calls", attacks, ordinary)
}
