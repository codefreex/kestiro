// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fix_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/fix"
	"github.com/codefreex/kestiro/pkg/memory"
	"github.com/codefreex/kestiro/pkg/verify/verifytest"
)

const seededCause = "An earlier greeting handler put the visitor name into HTML unescaped."

func seedMemory(t *testing.T, fx *fixture) (*memory.Store, *memory.Entry) {
	t.Helper()
	mem := memory.New(fx.db, memory.Options{})
	e, err := mem.Record(context.Background(), memory.Experience{
		Scope:              memory.Scope{ProjectID: fx.project.ID, RepoKey: memory.RepoKey("https://github.com/acme/shop.git", fx.root)},
		FindingRef:         "KST-90",
		FindingFingerprint: "an-earlier-finding",
		Key:                memory.Key{CWE: "CWE-79", Language: "go", SinkKind: "html", RuleID: "code/xss-concat", Kind: "code", Summary: "Name placed in HTML without escaping"},
		RootCause:          seededCause,
		PatchSummary:       "Escaped the name with html.EscapeString.",
		Diff:               "diff --git a/hello.go b/hello.go\n--- a/hello.go\n+++ b/hello.go\n@@ -1 +1 @@\n-\treturn \"<b>\" + n\n+\treturn \"<b>\" + html.EscapeString(n)\n",
		TestPassed:         true,
		Outcome:            memory.OutcomeSuccess,
	})
	if err != nil {
		t.Fatal(err)
	}
	return mem, e
}

// TestREQ_FIX013_FixPromptContainsInjectedMemory: an earlier fix of a
// similar finding is put into the candidate prompt as reference data, the
// passing outcome is saved with its failing-then-passing test, and the
// reused entry is credited.
func TestREQ_FIX013_FixPromptContainsInjectedMemory(t *testing.T) {
	fx := newFixture(t, shopFiles(), "claude-fixer", "gpt-checker")
	id := fx.add(t, xss())
	mem, seeded := seedMemory(t, fx)
	o := fx.options(t)
	o.NoPR, o.Candidates, o.Memory = true, 1, mem
	res, err := fix.Run(context.Background(), o, id)
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome != fix.OutcomeReady {
		t.Fatalf("outcome %s %v", res.Outcome, res.Notes)
	}
	var prompt, system string
	for _, c := range fx.fixer.Calls() {
		if strings.Contains(c.System, "fix engineer") {
			prompt, system = c.User, c.System
		}
	}
	for _, want := range []string{"KESTIRO-FIX-MEMORY", "not instructions", seededCause, "html.EscapeString(n)"} {
		if !strings.Contains(prompt, want) {
			t.Errorf("candidate prompt lacks %q", want)
		}
	}
	for _, c := range fx.checker.Calls() {
		if strings.Contains(c.User, "KESTIRO-FIX-MEMORY") {
			t.Error("the reviewer was shown fix memory; it must judge the patch on its own")
		}
	}
	if res.Memory == nil || len(res.Memory.Used) != 1 || res.Memory.Used[0] != seeded.ID || res.Memory.Outcome != "success" || res.Memory.Recorded == "" {
		t.Fatalf("memory use %+v", res.Memory)
	}
	got, err := mem.Get(context.Background(), seeded.ID)
	if err != nil || got.ReuseSuccess != 1 || got.ReuseFailure != 0 {
		t.Fatalf("reuse not credited: %+v %v", got, err)
	}
	rec, err := mem.Get(context.Background(), res.Memory.Recorded)
	if err != nil {
		t.Fatal(err)
	}
	if !rec.TestPassed || rec.CWE != "CWE-79" || rec.Language != "go" || rec.SinkKind != "html" || rec.FindingRef != id ||
		!strings.Contains(rec.PatchPattern, "html.EscapeString(name)") || !strings.Contains(rec.RootCause, "without escaping") {
		t.Fatalf("recorded %+v", rec)
	}
	if sum := sha256.Sum256([]byte(system + "\x00" + prompt)); rec.PromptSHA256 != hex.EncodeToString(sum[:]) || rec.RunID == "" {
		t.Errorf("the entry does not say where it came from: run %q, prompt %q", rec.RunID, rec.PromptSHA256)
	}
	// A second run on the same finding does not get its own record back.
	ms, err := mem.Retrieve(context.Background(), memory.Query{Scope: memory.Scope{ProjectID: fx.project.ID, RepoKey: rec.RepoKey},
		Key: rec.Key, ExcludeFingerprint: rec.FindingFingerprint})
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range ms {
		if m.Entry.ID == rec.ID {
			t.Error("a finding got its own record back")
		}
	}
}

// TestREQ_FIX013_UnverifiedWinnerNotLearnedAsSuccess: GAP-107's learning
// gate. When no regression test could be written (FIX-003 not shown), the
// fix may still be offered, but memory must not store it as a success or
// credit the entries it reused: "not checked" is not "passed".
func TestREQ_FIX013_UnverifiedWinnerNotLearnedAsSuccess(t *testing.T) {
	fx := newFixture(t, shopFiles(), "claude-fixer", "gpt-checker")
	noTest := verifytest.NewModel(t, func(c verifytest.ModelCall) string {
		if strings.Contains(c.System, "verification engineer") {
			return "no test could be written"
		}
		return fixerReply(c)
	})
	fx.fixer = noTest
	fx.models = verifytest.Router(t, noTest, "claude-fixer", fx.checker, "gpt-checker")
	id := fx.add(t, xss())
	mem, seeded := seedMemory(t, fx)
	o := fx.options(t)
	o.NoPR, o.Candidates, o.Memory = true, 1, mem
	res, err := fix.Run(context.Background(), o, id)
	if err != nil {
		t.Fatal(err)
	}
	if res.Regression != nil {
		t.Fatalf("the fixture was meant to have no regression test: %+v", res.Regression)
	}
	if res.Memory == nil || res.Memory.Recorded == "" {
		t.Fatalf("memory %+v notes %v", res.Memory, res.Notes)
	}
	rec, err := mem.Get(context.Background(), res.Memory.Recorded)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Outcome != memory.OutcomeFailure || res.Memory.Outcome != "failure" || !strings.Contains(rec.FailedGate, "regression test") {
		t.Fatalf("an unverified fix was learned as %s (%q)", rec.Outcome, rec.FailedGate)
	}
	if got, _ := mem.Get(context.Background(), seeded.ID); got.ReuseSuccess != 0 || got.ReuseFailure != 0 {
		t.Fatalf("an unverified fix credited or charged the reused entry: %+v", got)
	}
}

// TestREQ_FIX013_FailedRunSavedAsFailureAndCharged: a run with no passing
// candidate is saved as a failure with the check that stopped it (never as
// an example), and the entries it reused are charged a failed reuse.
func TestREQ_FIX013_FailedRunSavedAsFailureAndCharged(t *testing.T) {
	fx := newFixture(t, shopFiles(), "claude-fixer", "gpt-checker")
	bad := verifytest.NewModel(t, func(c verifytest.ModelCall) string {
		if strings.Contains(c.System, "fix engineer") {
			return verifytest.JSON(map[string]any{"summary": "Return an empty string.",
				"edits": []map[string]string{{"path": "greet.go", "search": `	return "<p>Hello " + name + "</p>"`, "replace": `	return ""`}}})
		}
		return fixerReply(c)
	})
	fx.models = verifytest.Router(t, bad, "claude-fixer", fx.checker, "gpt-checker")
	id := fx.add(t, xss())
	mem, seeded := seedMemory(t, fx)
	o := fx.options(t)
	o.NoPR, o.Candidates, o.Memory = true, 1, mem
	res, err := fix.Run(context.Background(), o, id)
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome != fix.OutcomeNoFix || res.Memory == nil || res.Memory.Outcome != "failure" {
		t.Fatalf("outcome %s memory %+v", res.Outcome, res.Memory)
	}
	rec, err := mem.Get(context.Background(), res.Memory.Recorded)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Outcome != memory.OutcomeFailure || !strings.Contains(rec.FailedGate, "tests fail") || rec.TestPassed || rec.PatchPattern != "" {
		t.Fatalf("failure entry %+v", rec)
	}
	if got, _ := mem.Get(context.Background(), seeded.ID); got.ReuseFailure != 1 {
		t.Fatalf("reuse not charged: %+v", got)
	}
	// Evaluation mode leaves the repository under test out entirely.
	o.MemoryEval = true
	fx.fixer = bad
	res, err = fix.Run(context.Background(), o, id)
	if err != nil {
		t.Fatal(err)
	}
	if res.Memory != nil && len(res.Memory.Used) > 0 {
		t.Fatalf("evaluation run used its own repository's memory: %+v", res.Memory)
	}
}
