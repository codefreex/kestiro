// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package sarif

import (
	"strings"
	"testing"
)

func TestValidate(t *testing.T) {
	const ok = `{"version":"2.1.0","$schema":"https://json.schemastore.org/sarif-2.1.0.json","runs":[{"tool":{"driver":{"name":"x",
		"rules":[{"id":"r1","shortDescription":{"text":"t"},"defaultConfiguration":{"level":"error"},"properties":{"tags":["a","b"]}}]}},
		"results":[{"ruleId":"r1","ruleIndex":0,"level":"error","message":{"text":"m"},
		"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/a%20b.go","uriBaseId":"%SRCROOT%"},"region":{"startLine":3,"endLine":4,"snippet":{"text":"x"}}}}],
		"partialFingerprints":{"k":"v"},"suppressions":[{"kind":"external","status":"accepted","justification":"j"}]}]}]}`
	tests := []struct {
		name string
		doc  string
		want string // substring of the error, "" for valid
	}{
		{"valid", ok, ""},
		{"empty runs", `{"version":"2.1.0","runs":[]}`, ""},
		{"null results", `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":null}]}`, ""},
		{"not json", `{`, "not JSON"},
		{"wrong version", `{"version":"2.0.0","runs":[]}`, "version"},
		{"no runs", `{"version":"2.1.0"}`, "runs"},
		{"no driver name", `{"version":"2.1.0","runs":[{"tool":{"driver":{}}}]}`, "name"},
		{"extra property", `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[{"message":{"text":"m"},"severity":"high"}]}]}`, `"severity"`},
		{"bad level", strings.Replace(ok, `"level":"error","message"`, `"level":"critical","message"`, 1), "level"},
		{"no message", `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[{"ruleId":"r"}]}]}`, "message"},
		{"empty message", `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[{"message":{}}]}]}`, "text or id"},
		{"zero start line", strings.Replace(ok, `"startLine":3`, `"startLine":0`, 1), "startLine"},
		{"bad suppression", strings.Replace(ok, `"kind":"external"`, `"kind":"ignored"`, 1), "kind"},
		{"duplicate tags", strings.Replace(ok, `["a","b"]`, `["a","a"]`, 1), "unique"},
		{"uri with space", strings.Replace(ok, `src/a%20b.go`, `src/a b.go`, 1), "URI"},
		{"rule without id", `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x","rules":[{"name":"n"}]}}}]}`, "id"},
		{"bad ruleIndex", strings.Replace(ok, `"ruleIndex":0`, `"ruleIndex":-2`, 1), "ruleIndex"},
		{"unknown ruleId", strings.Replace(ok, `"ruleId":"r1"`, `"ruleId":"missing"`, 1), "not declared"},
		{"ruleIndex mismatch", strings.Replace(ok, `"ruleIndex":0`, `"ruleIndex":1`, 1), "ruleIndex"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := Validate([]byte(tt.doc))
			if tt.want == "" {
				if err != nil {
					t.Fatalf("unexpected: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want mention of %q", err, tt.want)
			}
		})
	}
}

func TestParseAndLooks(t *testing.T) {
	if !Looks([]byte(`{"version":"2.1.0","runs":[]}`)) || Looks([]byte(`{"findings":[]}`)) || Looks([]byte(`[1]`)) {
		t.Fatal("Looks")
	}
	if _, err := Parse([]byte(`{"version":"2.0.0","runs":[]}`)); err == nil {
		t.Fatal("old version accepted")
	}
	l, err := Parse([]byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[{"message":{"text":"m"},"extra":1}]}]}`))
	if err != nil || len(l.Runs[0].Results) != 1 {
		t.Fatalf("lenient parse: %v", err)
	}
}
