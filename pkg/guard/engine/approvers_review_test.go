// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package engine

import (
	"reflect"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/guard/policy"
)

// A held call keeps the approvers of the enforcing rule that holds it. A
// stricter opinion of an unsigned layer, a money limit or a built-in check
// must never widen who may approve, and an unsigned layer must never choose
// the approvers.
func TestHeldCallApproversComeFromTheEnforcingRule(t *testing.T) {
	central := signedSet(t, enforcePolicy).Layers[0] // refunds-large: approvers [ana]
	bigRefund := func(customer string) *Call {
		return &Call{AgentID: "billing-bot", Tool: "stripe.create_refund",
			Args: map[string]any{"amount": 9000, "currency": "usd", "customer": customer}}
	}

	t.Run("stricter unsigned layer", func(t *testing.T) {
		local := unsignedLocal(t, "version: 1\nmode: enforce\nrules:\n  - id: no-refunds\n    when: { tool: stripe.create_refund }\n    then: deny\n")
		d := (&Engine{Policy: policy.NewSet(central, local)}).Decide(bigRefund("cus_1"))
		if d.Action != policy.RequireApproval || d.WouldBe != policy.Deny {
			t.Fatalf("got %s / would be %s", d.Action, d.WouldBe)
		}
		if d.Approval == nil || !reflect.DeepEqual(d.Approval.Approvers, []string{"ana"}) {
			t.Fatalf("approvers widened by an unsigned layer: %+v", d.Approval)
		}
	})

	t.Run("money limit on a call a rule already holds", func(t *testing.T) {
		lim := NewLimiter()
		now := time.Now()
		// USD 90 already refunded to this customer; the cap is USD 150 a day.
		lim.Observe(bigRefund("cus_7"), &Money{AmountMinor: 9000, Currency: "USD", Customer: "cus_7"}, now.Add(-time.Minute))
		c := bigRefund("cus_7")
		c.Time = now
		d := (&Engine{Policy: signedSet(t, enforcePolicy), Limits: lim}).Decide(c)
		if d.Action != policy.RequireApproval || d.RuleID != RuleMoneyLimit {
			t.Fatalf("got %s %s, want a money-limit hold", d.Action, d.RuleID)
		}
		if d.Approval == nil || !reflect.DeepEqual(d.Approval.Approvers, []string{"ana"}) {
			t.Fatalf("the money limit dropped the rule's approvers: %+v", d.Approval)
		}
	})

	t.Run("unsigned layer never picks approvers", func(t *testing.T) {
		enf := signedSet(t, "version: 1\nmode: enforce\ntools:\n  ledger.pay:\n    kind: write\n    money: { amount: amount, default_currency: usd }\nrules:\n  - id: pay-ok\n    when: { tool: ledger.pay }\n    then: allow\n").Layers[0]
		local := unsignedLocal(t, "version: 1\nmode: enforce\nrules:\n  - id: hold-pay\n    when: { tool: ledger.pay }\n    then: { require_approval: { approvers: [mallory], timeout: 24h, on_timeout: deny } }\n")
		// No amount: the built-in money check holds the call for real.
		d := (&Engine{Policy: policy.NewSet(enf, local)}).Decide(&Call{AgentID: "bot", Tool: "ledger.pay"})
		if d.Action != policy.RequireApproval {
			t.Fatalf("got %s %s, want held", d.Action, d.RuleID)
		}
		if d.Approval == nil || len(d.Approval.Approvers) != 0 || d.Approval.Timeout != policy.DefaultApprovalTimeout {
			t.Fatalf("approval settings came from an unsigned layer: %+v", d.Approval)
		}
	})
}
