// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package engine

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/approvals/approvalstest"
	"github.com/codefreex/kestiro/pkg/store"
)

// TestREQ_GRD012_ApprovedTicketExpiresBeforeUse: an approved held call
// must be retried within the approval's validity; afterwards the ticket is
// refused and the tool never runs.
func TestREQ_GRD012_ApprovedTicketExpiresBeforeUse(t *testing.T) {
	db, err := store.Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	var mu sync.Mutex
	now := time.Now()
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	advance := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }
	svc := approvals.New(db, approvals.Options{Now: clock, ValidFor: 10 * time.Minute})
	lim := NewLimiter()
	p := &Pipeline{Engine: &Engine{Policy: signedSet(t, enforcePolicy), Limits: lim}, Approvals: svc, Limiter: lim, ApprovalWait: -1}
	var fwd counter
	call := func(ticket string) Outcome {
		o, err := p.Handle(ctx, &Call{AgentID: "billing-bot", Server: "stripe", Tool: "stripe.create_refund", ApprovalID: ticket,
			Args: map[string]any{"amount": 9000, "currency": "usd", "customer": "cus_9"}}, fwd.forward)
		if err != nil {
			t.Fatal(err)
		}
		return o
	}
	o := call("")
	if o.Status != StatusPending {
		t.Fatalf("not held: %+v", o)
	}
	approvalstest.Approve(t, svc, o.ApprovalID, "ana")
	advance(10*time.Minute + time.Second)
	got := call(o.ApprovalID)
	if got.Status != StatusDenied || fwd.n.Load() != 0 || !strings.Contains(got.UserMessage, "not used in time") {
		t.Fatalf("lapsed ticket: %+v (forwarded %d)", got, fwd.n.Load())
	}
}
