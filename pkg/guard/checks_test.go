// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package guard

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/guard/engine"
	"github.com/codefreex/kestiro/pkg/guard/policy"
	"github.com/codefreex/kestiro/pkg/guard/watch"
	"github.com/codefreex/kestiro/pkg/store"
)

func openWith(t *testing.T, doc string) (*Runtime, *store.DB) {
	t.Helper()
	p := testPaths(t)
	ctx := context.Background()
	db, err := store.OpenDefault(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	raw := []byte("version: 1\nmode: enforce\ndefaults: {read: allow, write: allow}\n" + doc)
	signer, err := evidence.LoadOrCreateSigner(p.KeysDir)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := policy.Sign(raw, signer.Priv, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(p.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for f, b := range map[string][]byte{p.Policy: raw, p.PolicySig: sig} {
		if err := os.WriteFile(f, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rt, err := Open(ctx, db, Options{Paths: &p, ApprovalWait: -1})
	if err != nil {
		t.Fatal(err)
	}
	if !rt.Policy().Enforcing() {
		t.Fatalf("the policy does not enforce: %+v", rt.Layers())
	}
	return rt, db
}

// Every program that opens Guard gets the checks and the counting of tokens.
func TestREQ_GRD006_OpenConnectsChecksAndTokens(t *testing.T) {
	rt, _ := openWith(t, "limits: {tokens_per_day: 100}\nbrowser: {payments: deny}\n")
	ctx := context.Background()
	s, err := rt.StartSession(ctx, "bot", "", "test")
	if err != nil {
		t.Fatal(err)
	}
	answer := `{"model":"claude-x","usage":{"input_tokens":90,"output_tokens":20}}`
	do := func(tool string, args map[string]any) engine.Outcome {
		o, err := rt.Pipeline.Handle(ctx, &engine.Call{AgentID: "bot", SessionID: s.ID, Tool: tool, Args: args}, func(context.Context, *engine.Call) ([]byte, error) { return []byte(answer), nil })
		if err != nil {
			t.Fatal(err)
		}
		return o
	}
	if o := do("browser_click", map[string]any{"element": "Pay now"}); o.Status != engine.StatusDenied || o.Decision.RuleID != watch.RuleBrowser+"-payment" {
		t.Fatalf("a payment ran: %+v", o)
	}
	if o := do("llm.ask", nil); o.Status != engine.StatusOK || o.Usage == nil || o.Usage.Tokens != 110 {
		t.Fatalf("not counted: %+v", o)
	}
	if o := do("llm.ask", nil); o.Status != engine.StatusDenied || o.Decision.RuleID != engine.RuleTokens {
		t.Fatalf("the limit did not hold: %+v", o)
	}
}

// Watch learns from the sessions recorded so far, and what is still in
// memory when a program ends is written before Watch returns.
func TestWatchLearnsAndWritesAtTheEnd(t *testing.T) {
	rt, db := openWith(t, "detect: {unusual_behavior: alert, memory: alert}\n")
	ctx := context.Background()
	s, err := rt.StartSession(ctx, "old-bot", "", "test")
	if err != nil {
		t.Fatal(err)
	}
	fwd := func(context.Context, *engine.Call) ([]byte, error) { return []byte(`"ok"`), nil }
	if _, err := db.ExecContext(ctx, `DELETE FROM guard_profiles`); err != nil {
		t.Fatal(err)
	}
	for i := range 5 {
		if _, err := rt.Pipeline.Handle(ctx, &engine.Call{AgentID: "old-bot", SessionID: s.ID, Tool: "crm.read", Args: map[string]any{"id": i}}, fwd); err != nil {
			t.Fatal(err)
		}
	}
	for _, table := range []string{"guard_profiles", "guard_habits"} {
		if _, err := db.ExecContext(ctx, `DELETE FROM `+table); err != nil {
			t.Fatal(err)
		}
	}
	rt2, err := Open(ctx, db, Options{ApprovalWait: -1})
	if err != nil {
		t.Fatal(err)
	}
	life, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { rt2.Watch(life); close(done) }()
	for end := time.Now().Add(30 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if b, err := rt2.Checks.Behaviours(ctx, "agent", "old-bot"); err == nil && len(b) == 1 && b[0].Calls >= 5 {
			break
		}
		if time.Now().After(end) {
			t.Fatal("nothing was learned from the recorded sessions")
		}
	}
	s2, err := rt2.StartSession(ctx, "bot", "", "test")
	if err != nil {
		t.Fatal(err)
	}
	for i := range 10 {
		if _, err := rt2.Pipeline.Handle(ctx, &engine.Call{AgentID: "bot", SessionID: s2.ID, Tool: "save_memory", Args: map[string]any{"text": fmt.Sprintf("note number %d for later", i)}}, fwd); err != nil {
			t.Fatal(err)
		}
	}
	stop()
	<-done
	if m, err := watch.New(db).Memory(ctx, watch.MemoryKept, "bot", 0); err != nil || len(m) != 10 {
		t.Fatalf("%d of 10 entries were written (%v)", len(m), err)
	}
}
