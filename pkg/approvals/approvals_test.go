// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package approvals

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/store"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) Add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func newService(t *testing.T, o Options) (*Service, *store.DB) {
	t.Helper()
	db, err := store.Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return New(db, o), db
}

func refund(who string) Request {
	return Request{Source: SourceGuard, Kind: "tool_call", What: "Refund USD 120.00 to customer cus_42",
		Target: "stripe (production)", Who: who, Undo: "", Digest: ActionDigest("stripe.create_refund", map[string]any{"amount": 12000})}
}

// TestREQ_GRD012_UnansweredApprovalDeniesAfterTimeout: nobody answers, the
// request expires and the waiting call is denied.
func TestREQ_GRD012_UnansweredApprovalDeniesAfterTimeout(t *testing.T) {
	svc, _ := newService(t, Options{PollInterval: 10 * time.Millisecond})
	ctx := context.Background()
	r := refund("billing-bot")
	r.Timeout = 150 * time.Millisecond
	rec, err := svc.Request(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	got, err := svc.Wait(ctx, rec.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != StatusExpired || got.Approved() || !got.Final() {
		t.Fatalf("unanswered request must end denied: %+v", got)
	}
	if took := time.Since(start); took < 100*time.Millisecond || took > 2*time.Second {
		t.Fatalf("wait returned after %v", took)
	}
	if got.Status.Label() != "Denied (no answer in time)" {
		t.Fatalf("label %q", got.Status.Label())
	}
	if _, err := svc.Decide(ctx, rec.ID, Decision{Approve: true, By: "ana"}); !errors.Is(err, ErrExpired) {
		t.Fatalf("late approval must be refused: %v", err)
	}
	if _, err := svc.Consume(ctx, rec.ID, rec.Digest); !errors.Is(err, ErrNotApproved) {
		t.Fatalf("expired request used: %v", err)
	}
	hist, _ := svc.History(ctx, rec.ID)
	if len(hist) < 2 || hist[len(hist)-1].Action != "expired" {
		t.Fatalf("expiry not audited: %+v", hist)
	}
}

func TestREQ_GRD012_DecisionsAndWaiting(t *testing.T) {
	svc, _ := newService(t, Options{PollInterval: 10 * time.Millisecond})
	ctx := context.Background()
	rec, err := svc.Request(ctx, refund("billing-bot"))
	if err != nil {
		t.Fatal(err)
	}
	if rec.UndoText() != "Cannot be undone" || rec.ExpiresAt.Sub(rec.CreatedAt) != DefaultTimeout {
		t.Fatalf("defaults: %+v", rec)
	}
	// A short wait returns the still-pending record.
	got, err := svc.Wait(ctx, rec.ID, 30*time.Millisecond)
	if err != nil || got.Status != StatusPending {
		t.Fatalf("short wait: %+v %v", got, err)
	}
	go func() {
		time.Sleep(40 * time.Millisecond)
		_, _ = svc.Decide(ctx, rec.ID, Decision{Approve: true, By: "ana", Reason: "customer called"})
	}()
	got, err = svc.Wait(ctx, rec.ID, 5*time.Second)
	if err != nil || !got.Approved() || got.DecidedBy != "ana" {
		t.Fatalf("approved: %+v %v", got, err)
	}
	if _, err := svc.Decide(ctx, rec.ID, Decision{Approve: false, By: "bo"}); !errors.Is(err, ErrAlreadyDecided) {
		t.Fatalf("second answer: %v", err)
	}
}

// TestREQ_GRD032_ApprovalIdentityAndReplay covers GAP-077: no
// self-approval, approver lists, single use, digest binding, step-up.
func TestREQ_GRD032_ApprovalIdentityAndReplay(t *testing.T) {
	ctx := context.Background()
	t.Run("self approval refused", func(t *testing.T) {
		svc, _ := newService(t, Options{})
		rec, _ := svc.Request(ctx, refund("billing-bot"))
		if _, err := svc.Decide(ctx, rec.ID, Decision{Approve: true, By: "Billing-Bot"}); !errors.Is(err, ErrSelfApproval) {
			t.Fatalf("got %v", err)
		}
		if _, err := svc.Decide(ctx, rec.ID, Decision{Approve: true, By: ""}); !errors.Is(err, ErrNoApprover) {
			t.Fatalf("anonymous: %v", err)
		}
	})
	t.Run("approver list and roles", func(t *testing.T) {
		svc, _ := newService(t, Options{})
		r := refund("billing-bot")
		r.Approvers = []string{"role:finance", "cfo"}
		rec, _ := svc.Request(ctx, r)
		if _, err := svc.Decide(ctx, rec.ID, Decision{Approve: true, By: "dev", Roles: []string{"engineering"}}); !errors.Is(err, ErrNotApprover) {
			t.Fatalf("non approver: %v", err)
		}
		if got, err := svc.Decide(ctx, rec.ID, Decision{Approve: true, By: "fin1", Roles: []string{"Finance"}}); err != nil || !got.Approved() {
			t.Fatalf("role approver: %+v %v", got, err)
		}
	})
	t.Run("used once for the exact action", func(t *testing.T) {
		svc, _ := newService(t, Options{})
		rec, _ := svc.Request(ctx, refund("billing-bot"))
		if _, err := svc.Consume(ctx, rec.ID, rec.Digest); !errors.Is(err, ErrNotApproved) {
			t.Fatalf("pending used: %v", err)
		}
		_, _ = svc.Decide(ctx, rec.ID, Decision{Approve: true, By: "ana"})
		if _, err := svc.Consume(ctx, rec.ID, ActionDigest("stripe.create_refund", map[string]any{"amount": 99999})); !errors.Is(err, ErrDigestMismatch) {
			t.Fatalf("different action: %v", err)
		}
		if _, err := svc.Consume(ctx, rec.ID, rec.Digest); err != nil {
			t.Fatalf("first use: %v", err)
		}
		if _, err := svc.Consume(ctx, rec.ID, rec.Digest); !errors.Is(err, ErrConsumed) {
			t.Fatalf("replay: %v", err)
		}
	})
	t.Run("gate needs a registered device", func(t *testing.T) {
		svc, _ := newService(t, Options{})
		svc.UseDeviceVerifier()
		pub, priv, _ := ed25519.GenerateKey(rand.Reader)
		_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
		kid, err := svc.AddDevice(ctx, "ana", pub, "phone")
		if err != nil {
			t.Fatal(err)
		}
		r := refund("billing-bot")
		r.Gate = true
		rec, _ := svc.Request(ctx, r)
		if _, err := svc.Decide(ctx, rec.ID, Decision{Approve: true, By: "ana"}); !errors.Is(err, ErrStepUp) {
			t.Fatalf("no proof: %v", err)
		}
		forged := &Presence{KeyID: kid, Signature: ed25519.Sign(otherPriv, PresenceMessage(rec, true))}
		if _, err := svc.Decide(ctx, rec.ID, Decision{Approve: true, By: "ana", Presence: forged}); !errors.Is(err, ErrStepUp) {
			t.Fatalf("forged proof: %v", err)
		}
		other, _ := svc.Request(ctx, r)
		reused := &Presence{KeyID: kid, Signature: ed25519.Sign(priv, PresenceMessage(other, true))}
		if _, err := svc.Decide(ctx, rec.ID, Decision{Approve: true, By: "ana", Presence: reused}); !errors.Is(err, ErrStepUp) {
			t.Fatalf("proof for another request: %v", err)
		}
		if _, err := svc.Decide(ctx, rec.ID, Decision{Approve: true, By: "bo", Presence: &Presence{KeyID: kid, Signature: ed25519.Sign(priv, PresenceMessage(rec, true))}}); !errors.Is(err, ErrStepUp) {
			t.Fatalf("someone else's device: %v", err)
		}
		good := &Presence{KeyID: kid, Signature: ed25519.Sign(priv, PresenceMessage(rec, true))}
		got, err := svc.Decide(ctx, rec.ID, Decision{Approve: true, By: "ana", Presence: good})
		if err != nil || !got.Approved() || got.PresenceKey != kid {
			t.Fatalf("good proof: %+v %v", got, err)
		}
		// A denial needs no device.
		third, _ := svc.Request(ctx, r)
		if got, err := svc.Decide(ctx, third.ID, Decision{Approve: false, By: "ana"}); err != nil || got.Status != StatusDenied {
			t.Fatalf("deny: %+v %v", got, err)
		}
	})
}

// TestREQ_INT012_OneApprovalAPIForAllProducts: fixes, Guard, Recovery and
// disclosures use the same calls and the same rules.
func TestREQ_INT012_OneApprovalAPIForAllProducts(t *testing.T) {
	var sent []string
	var mu sync.Mutex
	n := NotifierFunc{ChannelName: "test", F: func(_ context.Context, r Record) error {
		mu.Lock()
		sent = append(sent, string(r.Source)+":"+r.What)
		mu.Unlock()
		return nil
	}}
	svc, _ := newService(t, Options{Notifiers: []Notifier{n}})
	ctx := context.Background()
	reqs := []Request{
		{Source: SourceFix, Kind: "merge", What: "Merge fix for KST-12", Target: "github.com/acme/shop main", Who: "kestiro-fixer", Undo: "Revert the merge commit"},
		{Source: SourceGuard, Kind: "tool_call", What: "Send email to 340 customers", Target: "email.send", Who: "support-bot"},
		{Source: SourceRecovery, Kind: "recovery", What: "Restore 1,204 order rows", Target: "orders database (production)", Who: "kestiro-recoverer", Undo: "Undo this recovery", Gate: true},
		{Source: SourceDisclosure, Kind: "submit", What: "Submit report to vendor security team", Target: "security@vendor.example", Who: "kestiro-desk"},
	}
	for _, r := range reqs {
		rec, err := svc.Request(ctx, r)
		if err != nil {
			t.Fatalf("%s: %v", r.Source, err)
		}
		d := Decision{Approve: r.Source != SourceDisclosure, By: "owner"}
		if r.Gate {
			pub, priv, _ := ed25519.GenerateKey(rand.Reader)
			kid, err := svc.AddDevice(ctx, "owner", pub, "phone")
			if err != nil {
				t.Fatal(err)
			}
			d.Presence = &Presence{KeyID: kid, Signature: ed25519.Sign(priv, PresenceMessage(rec, true))}
		}
		if _, err := svc.Decide(ctx, rec.ID, d); err != nil {
			t.Fatalf("%s decide: %v", r.Source, err)
		}
	}
	all, err := svc.List(ctx, Filter{})
	if err != nil || len(all) != 4 {
		t.Fatalf("list: %d %v", len(all), err)
	}
	approved, _ := svc.List(ctx, Filter{Status: StatusApproved})
	if len(approved) != 3 {
		t.Fatalf("approved: %d", len(approved))
	}
	if len(sent) != 4 {
		t.Fatalf("notifications: %v", sent)
	}
	if _, err := svc.Request(ctx, Request{Source: "billing", What: "x", Target: "y", Who: "z"}); err == nil {
		t.Fatal("unknown source accepted")
	}
	for _, bad := range []Request{{Source: SourceFix, Target: "t", Who: "w"}, {Source: SourceFix, What: "w", Who: "w"}, {Source: SourceFix, What: "w", Target: "t"}} {
		if _, err := svc.Request(ctx, bad); err == nil {
			t.Fatalf("incomplete request accepted: %+v", bad)
		}
	}
}

func TestRequestRedactsAndClampsTimeout(t *testing.T) {
	clk := &fakeClock{t: time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)}
	svc, _ := newService(t, Options{Now: clk.Now})
	ctx := context.Background()
	r := refund("bot")
	r.What = "Send key AKIAABCDEFGHIJKLMNOP to ops"
	r.Timeout = 72 * time.Hour
	rec, err := svc.Request(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(rec.What, "AKIA") {
		t.Fatalf("secret stored: %s", rec.What)
	}
	if rec.ExpiresAt.Sub(rec.CreatedAt) != MaxTimeout {
		t.Fatalf("timeout not clamped: %v", rec.ExpiresAt.Sub(rec.CreatedAt))
	}
	clk.Add(25 * time.Hour)
	n, err := svc.ExpireDue(ctx)
	if err != nil || n != 1 {
		t.Fatalf("expire due: %d %v", n, err)
	}
	ev := AlertFor(rec)
	if ev.Approval == nil || ev.Approval.ID != rec.ID || !ev.Approval.AllowStop {
		t.Fatalf("alert: %+v", ev)
	}
	if err := ev.Validate(); err != nil {
		t.Fatalf("alert invalid: %v", err)
	}
}

func TestCrossProcessDecisionWakesWaiter(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	path := filepath.Join(dir, "k.db")
	db1, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	db2, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer db1.Close()
	defer db2.Close()
	gw := New(db1, Options{PollInterval: 20 * time.Millisecond})
	cli := New(db2, Options{})
	rec, err := gw.Request(ctx, refund("bot"))
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(50 * time.Millisecond)
		_, _ = cli.Decide(ctx, rec.ID, Decision{Approve: false, By: "ana", Reason: "too large"})
	}()
	got, err := gw.Wait(ctx, rec.ID, 3*time.Second)
	if err != nil || got.Status != StatusDenied || got.Reason != "too large" {
		t.Fatalf("%+v %v", got, err)
	}
}
