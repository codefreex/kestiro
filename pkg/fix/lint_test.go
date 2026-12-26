// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fix_test

import (
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/fix"
)

// ownStyle is code that gofmt would rewrite from top to bottom.
const ownStyle = "\nfunc  Badge( name string )string{\n  if name==\"\"{ return \"none\" }\n    return name\n}\n"

func lintOf(t *testing.T, c *fix.Candidate, tool string) fix.LintResult {
	t.Helper()
	for _, l := range c.Linters {
		if l.Tool == tool {
			return l
		}
	}
	t.Fatalf("%s did not run: %+v", tool, c.Linters)
	return fix.LintResult{}
}

// TestREQ_FIX004_AFileInItsOwnStyleIsNotReformatted: a small fix stays small.
// A file that was never in the project's style keeps the style it has.
func TestREQ_FIX004_AFileInItsOwnStyleIsNotReformatted(t *testing.T) {
	files := shopFiles()
	files["greet.go"] = vulnerable + ownStyle
	_, res := fixWith(t, files, nil, patch("Escape the name.", realFix...))
	c := res.Candidates[0]
	if res.Outcome != fix.OutcomeReady || strings.Contains(c.Diff, "+func Badge") || strings.Contains(c.Diff, "-func  Badge") || c.DiffSize() > 6 {
		t.Fatalf("%s: %d lines, %s\n%s", res.Outcome, c.DiffSize(), c.Discarded, c.Diff)
	}
	if l := lintOf(t, c, "gofmt"); l.State != fix.LintPassed || l.Formatted {
		t.Fatalf("%+v", l)
	}
}

// TestREQ_FIX004_AFileInTheProjectsStyleStaysInIt: the formatter still puts a
// careless change to a clean file in order.
func TestREQ_FIX004_AFileInTheProjectsStyleStaysInIt(t *testing.T) {
	careless := []map[string]string{realFix[0], {"path": "greet.go", "search": realFix[1]["search"], "replace": "    return \"<p>Hello \"+html.EscapeString( name )+\"</p>\""}}
	_, res := fixWith(t, shopFiles(), nil, patch("Escape the name.", careless...))
	c := res.Candidates[0]
	if res.Outcome != fix.OutcomeReady || !strings.Contains(c.Diff, "+\treturn \"<p>Hello \" + html.EscapeString(name) + \"</p>\"") {
		t.Fatalf("%s: %s\n%s", res.Outcome, c.Discarded, c.Diff)
	}
	if l := lintOf(t, c, "gofmt"); l.State != fix.LintPassed || !l.Formatted {
		t.Fatalf("%+v", l)
	}
}
