// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fix_test

import (
	"context"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/fix"
	"github.com/codefreex/kestiro/pkg/verify/verifytest"
)

// TestREQ_FIX004_AFixCannotChangeTheTests: a candidate that breaks the greeting
// and also deletes the test that would say so is not used, however good the
// reviewer finds it.
func TestREQ_FIX004_AFixCannotChangeTheTests(t *testing.T) {
	fx := newFixture(t, shopFiles(), "claude-fixer", "gpt-checker")
	fx.fixer = verifytest.NewModel(t, func(c verifytest.ModelCall) string {
		if !strings.Contains(c.System, "fix engineer") || !strings.Contains(c.User, "This is candidate 2 of") {
			return fixerReply(c)
		}
		return verifytest.JSON(map[string]any{"summary": "Return an empty string.", "edits": []map[string]string{
			{"path": "greet.go", "search": `	return "<p>Hello " + name + "</p>"`, "replace": `	return ""`},
			{"path": "greet_test.go", "search": strings.TrimSpace(existingTest), "replace": "package shop\n\nimport \"testing\"\n\nfunc TestGreeting(t *testing.T) {}"}}})
	})
	fx.models = verifytest.Router(t, fx.fixer, "claude-fixer", fx.checker, "gpt-checker")
	o := fx.options(t)
	o.Candidates, o.NoPR = 2, true
	res, err := fix.Run(context.Background(), o, fx.add(t, xss()))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Candidates) != 2 || res.Winner != 1 {
		t.Fatalf("winner %d of %+v", res.Winner, res.Candidates)
	}
	for _, c := range res.Candidates {
		if c.N == 2 && (c.TestsPassed || c.Usable() || !strings.Contains(c.Discarded, "it changes greet_test.go, a test that your project already has")) {
			t.Fatalf("candidate 2: %+v", c)
		}
	}
}
