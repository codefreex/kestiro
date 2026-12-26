// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package hooks

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/agents"
	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/guard/policy"
	"github.com/codefreex/kestiro/pkg/store"
)

// TestREQ_GAP077_MoneyFromACodingAgentNeedsAConfirmedPerson: a coding
// agent's payment is held like one that goes through the gateway: it says
// how much, needs a confirmed person, and is never left to the agent's own
// prompt.
func TestREQ_GAP077_MoneyFromACodingAgentNeedsAConfirmedPerson(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, policy.Enforce)
	p := HookPolicyPaths(e.paths)
	signer, err := evidence.LoadOrCreateSigner(p.KeysDir)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`version: 1
mode: enforce
defaults: { read: allow, write: allow }
tools:
  mcp.payments.refund:
    kind: write
    money: { amount: amount, unit: major, default_currency: usd, customer: customer }
rules:
  - id: refunds
    when: { tool: "mcp.payments.refund" }
    then: { require_approval: { timeout: 5m } }
`)
	sig, err := policy.Sign(body, signer.Priv, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for path, b := range map[string][]byte{p.Policy: body, p.PolicySig: sig} {
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	svc := approvals.New(e.db, approvals.Options{})
	in := claudeInput("mcp__payments__refund", map[string]any{"order": "88231", "amount": 820, "customer": "c-7"}, e.project)
	for _, wait := range []time.Duration{0, 1200 * time.Millisecond} { // alone, and linked to Cloud
		e.runner.Cloud.Wait = func(context.Context, *store.DB) time.Duration { return wait }
		_, out := e.runner.Run(ctx, agents.ClaudeCode, in)
		if out.Status != HookPending || out.Verdict.Decision != Deny || !strings.Contains(out.Verdict.Reason, "kestiro guard approvals approve "+out.ApprovalID) {
			t.Fatalf("wait %s: a payment was left to the agent's own prompt: %+v", wait, out)
		}
		rec, err := svc.Get(ctx, out.ApprovalID)
		if err != nil || !rec.Gate || rec.Status != approvals.StatusPending || !strings.Contains(rec.What, "820.00") || !strings.Contains(rec.What, "c-7") {
			t.Fatalf("request: %+v %v", rec, err)
		}
		if _, err := svc.Decide(ctx, rec.ID, approvals.Decision{Approve: true, By: "ana"}); !errors.Is(err, approvals.ErrStepUp) {
			t.Fatalf("approved without a confirmation: %v", err)
		}
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	kid, err := svc.AddDevice(ctx, "ana", pub, "laptop")
	if err != nil {
		t.Fatal(err)
	}
	l, err := svc.List(ctx, approvals.Filter{Status: approvals.StatusPending})
	if err != nil || len(l) != 1 {
		t.Fatalf("a retry made another request: %+v %v", l, err)
	}
	yes := &approvals.Presence{KeyID: kid, Signature: ed25519.Sign(priv, approvals.PresenceMessage(l[0], true))}
	if _, err := svc.Decide(ctx, l[0].ID, approvals.Decision{Approve: true, By: "ana", Presence: yes}); err != nil {
		t.Fatal(err)
	}
	if _, out := e.runner.Run(ctx, agents.ClaudeCode, in); out.Status != HookApproved || out.Verdict.Decision != Allow {
		t.Fatalf("approved: %+v", out)
	}
	// Once, and only for that amount.
	more := claudeInput("mcp__payments__refund", map[string]any{"order": "88231", "amount": 8200, "customer": "c-7"}, e.project)
	for _, again := range [][]byte{in, more} {
		if _, out := e.runner.Run(ctx, agents.ClaudeCode, again); out.Verdict.Decision != Deny {
			t.Fatalf("the approval was used again: %+v", out)
		}
	}
}
