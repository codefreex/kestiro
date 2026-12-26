// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package policy

import (
	"strings"
	"testing"
)

// A broken pattern in an output schema would silently switch that check
// off, so the linter reports it with its line.
func TestLintReportsBadOutputSchemaPattern(t *testing.T) {
	src := `version: 1
tools:
  stripe.get_charge:
    kind: read
    output_schema:
      type: object
      properties:
        id: { type: string, pattern: "^ch_(" }
`
	is := Lint([]byte(src))
	if !HasErrors(is) {
		t.Fatalf("bad pattern not reported: %v", is)
	}
	found := false
	for _, i := range is {
		if strings.Contains(i.Message, "regular expression") && i.Line == 8 {
			found = true
		}
	}
	if !found {
		t.Fatalf("issue missing or on the wrong line: %v", is)
	}
	if HasErrors(Lint([]byte(strings.Replace(src, `"^ch_("`, `"^ch_"`, 1)))) {
		t.Fatal("a valid pattern is reported")
	}
}
