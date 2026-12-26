// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package approvals

import (
	"context"
	"errors"
	"testing"
	"time"
)

// TestREQ_GRD012_ApprovedTicketLapsesAndIsSingleUse: an approval must be
// used within its validity (15 minutes by default) and only once.
func TestREQ_GRD012_ApprovedTicketLapsesAndIsSingleUse(t *testing.T) {
	clk := &fakeClock{t: time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)}
	svc, _ := newService(t, Options{Now: clk.Now})
	ctx := context.Background()
	if svc.ValidFor() != DefaultValidFor || DefaultValidFor != 15*time.Minute {
		t.Fatalf("default validity %v", svc.ValidFor())
	}

	// Used in time: runs once, never twice.
	rec, err := svc.Request(ctx, refund("billing-bot"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := svc.Decide(ctx, rec.ID, Decision{Approve: true, By: "ana"})
	if err != nil {
		t.Fatal(err)
	}
	if got.UseBy == nil || !got.UseBy.Equal(clk.Now().Add(15*time.Minute)) {
		t.Fatalf("use-by %v, want decision time + 15m", got.UseBy)
	}
	clk.Add(14 * time.Minute)
	if _, err := svc.Consume(ctx, rec.ID, rec.Digest); err != nil {
		t.Fatalf("approval used in time refused: %v", err)
	}
	if _, err := svc.Consume(ctx, rec.ID, rec.Digest); !errors.Is(err, ErrConsumed) {
		t.Fatalf("second use: %v, want ErrConsumed", err)
	}

	// Not used in time: lapses, and stays unusable.
	rec2, err := svc.Request(ctx, refund("billing-bot"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Decide(ctx, rec2.ID, Decision{Approve: true, By: "ana"}); err != nil {
		t.Fatal(err)
	}
	clk.Add(15 * time.Minute)
	if _, err := svc.Consume(ctx, rec2.ID, rec2.Digest); !errors.Is(err, ErrLapsed) {
		t.Fatalf("lapsed approval: %v, want ErrLapsed", err)
	}
	cur, err := svc.Get(ctx, rec2.ID)
	if err != nil || !cur.Lapsed(clk.Now()) || cur.ConsumedAt != nil {
		t.Fatalf("record after lapse: %+v %v", cur, err)
	}
	hist, _ := svc.History(ctx, rec2.ID)
	if hist[len(hist)-1].Action != "lapsed" {
		t.Fatalf("lapse not audited: %+v", hist)
	}
	// A denial never gets a use-by time.
	rec3, _ := svc.Request(ctx, refund("billing-bot"))
	if d, err := svc.Decide(ctx, rec3.ID, Decision{Approve: false, By: "ana"}); err != nil || d.UseBy != nil {
		t.Fatalf("denial: %+v %v", d, err)
	}
}

// TestApprovalValidityConfigurable: the service setting, the environment
// and each request can change how long an approval stays usable (capped).
func TestApprovalValidityConfigurable(t *testing.T) {
	ctx := context.Background()
	clk := &fakeClock{t: time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)}

	svc, _ := newService(t, Options{Now: clk.Now, ValidFor: 2 * time.Minute})
	rec, _ := svc.Request(ctx, refund("billing-bot"))
	if _, err := svc.Decide(ctx, rec.ID, Decision{Approve: true, By: "ana"}); err != nil {
		t.Fatal(err)
	}
	clk.Add(2 * time.Minute)
	if _, err := svc.Consume(ctx, rec.ID, rec.Digest); !errors.Is(err, ErrLapsed) {
		t.Fatalf("service validity ignored: %v", err)
	}

	// Per request.
	r := refund("billing-bot")
	r.ValidFor = time.Hour
	rec, _ = svc.Request(ctx, r)
	if _, err := svc.Decide(ctx, rec.ID, Decision{Approve: true, By: "ana"}); err != nil {
		t.Fatal(err)
	}
	clk.Add(59 * time.Minute)
	if _, err := svc.Consume(ctx, rec.ID, rec.Digest); err != nil {
		t.Fatalf("request validity ignored: %v", err)
	}

	// Environment, and the cap.
	t.Setenv(EnvValidFor, "5m")
	if s, _ := newService(t, Options{}); s.ValidFor() != 5*time.Minute {
		t.Fatalf("environment setting ignored: %v", s.ValidFor())
	}
	t.Setenv(EnvValidFor, "nonsense")
	if s, _ := newService(t, Options{}); s.ValidFor() != DefaultValidFor {
		t.Fatalf("bad environment value: %v", s.ValidFor())
	}
	if s, _ := newService(t, Options{ValidFor: 30 * 24 * time.Hour}); s.ValidFor() != MaxValidFor {
		t.Fatalf("validity not capped: %v", s.ValidFor())
	}
}

// TestApprovalFromOlderVersionLapses: an approval stored before use-by
// times existed (no use_by) still lapses after the default validity.
func TestApprovalFromOlderVersionLapses(t *testing.T) {
	ctx := context.Background()
	clk := &fakeClock{t: time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)}
	svc, db := newService(t, Options{Now: clk.Now})
	rec, _ := svc.Request(ctx, refund("billing-bot"))
	if _, err := svc.Decide(ctx, rec.ID, Decision{Approve: true, By: "ana"}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE approvals SET use_by=NULL, valid_for_ms=0 WHERE id=?`, rec.ID); err != nil {
		t.Fatal(err)
	}
	clk.Add(DefaultValidFor + time.Second)
	if _, err := svc.Consume(ctx, rec.ID, rec.Digest); !errors.Is(err, ErrLapsed) {
		t.Fatalf("old approval used after the default validity: %v", err)
	}
}
