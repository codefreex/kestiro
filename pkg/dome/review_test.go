// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package dome

import (
	"context"
	"crypto/ed25519"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
)

// Regression: an Okta login is an email address. The history masks it, but
// undo must still address the real account; before the fix the unsuspend
// call went to "[REDACTED:email]" and the user stayed suspended.
func TestUndoUsesUnmaskedTargetForEmailLogin(t *testing.T) {
	ctx := context.Background()
	fv := newFakeVendors()
	const login = "dana.lee@example.com"
	fv.users[login] = "ACTIVE"
	srv := httptest.NewServer(fv)
	defer srv.Close()
	cf, okta, cs := testAdapters(srv.URL)
	db := openDB(t)
	x := NewExecutor(db, cf, okta, cs)
	dec := Decide(DecisionInput{Kind: "disable_account", Requested: AskFirst, Env: "production", TargetVerified: true})
	rec, err := x.Run(ctx, Request{Adapter: "okta", Action: Action{Kind: "disable_account", Target: login, Reason: "test"}, Decision: dec,
		Live: true, Approval: &Approval{By: "Dana Lee", Reason: "Incident 2"}})
	if err != nil || rec.State != StateActive {
		t.Fatalf("suspend: %+v %v", rec, err)
	}
	if strings.Contains(rec.Target, login) {
		t.Fatalf("history shows the login unmasked: %q", rec.Target)
	}
	// A fresh executor reads the record from the database, as the CLI does.
	x2 := NewExecutor(db, cf, okta, cs)
	got, err := x2.Get(ctx, rec.ID)
	if err != nil || strings.Contains(got.Target, login) {
		t.Fatalf("stored record: %+v %v", got, err)
	}
	if _, err := x2.Undo(ctx, rec.ID); err != nil {
		t.Fatalf("undo: %v", err)
	}
	if fv.users[login] != "ACTIVE" {
		t.Fatalf("account still %s after undo", fv.users[login])
	}
}

// Regression: an undo whose effect the vendor cannot confirm (a host
// release still pending) must not be described as confirmed.
func TestUndoNotConfirmedIsNotCalledConfirmed(t *testing.T) {
	ctx := context.Background()
	db := openDB(t)
	fa := &pendingAdapter{}
	x := NewExecutor(db, fa)
	// Use a name the catalogue knows for isolate_host.
	dec := Decide(DecisionInput{Kind: "isolate_host", Requested: AskFirst, Env: "production", TargetVerified: true})
	rec, err := x.Run(ctx, Request{Adapter: "crowdstrike", Action: Action{Kind: "isolate_host", Target: "0123456789abcdef0123456789abcdef"}, Decision: dec,
		Live: true, Approval: &Approval{By: "Dana Lee", Reason: "Incident 2"}})
	if err != nil || rec.State != StateActive {
		t.Fatalf("isolate: %+v %v", rec, err)
	}
	fa.pending = true
	out, err := x.Undo(ctx, rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.Detail, "confirmed:") && !strings.Contains(out.Detail, "not confirmed") {
		t.Fatalf("unconfirmed undo described as confirmed: %q", out.Detail)
	}
}

type pendingAdapter struct{ pending bool }

func (p *pendingAdapter) Name() string                  { return "crowdstrike" }
func (p *pendingAdapter) Supports(kind string) bool     { return kind == "isolate_host" }
func (p *pendingAdapter) Plan(a Action) (string, error) { return "contain " + a.Target, nil }
func (p *pendingAdapter) Act(_ context.Context, a Action) (*Receipt, error) {
	return &Receipt{Adapter: "crowdstrike", Kind: a.Kind, Target: a.Target, VendorRef: a.Target}, nil
}
func (p *pendingAdapter) Check(context.Context, *Receipt) (Check, error) {
	if p.pending {
		return Check{Known: false, Detail: "Release is pending"}, nil
	}
	return Check{Known: true, Present: true, Detail: "Host is isolated"}, nil
}
func (p *pendingAdapter) Undo(context.Context, *Receipt) error { return nil }

// Regression: a production raise used to be accepted with any clean signed
// replay that had the playbook's name, even one of an older, different
// playbook or one run without the raise simulated (which can never show a
// false action, because nothing acts automatically on production).
func TestREQ_EID016_RaiseNeedsReplayOfThisExactPlaybook(t *testing.T) {
	signer, _ := evidence.NewSigner()
	trusted := []ed25519.PublicKey{signer.Pub}
	now := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	evs := writeEvents(
		`{"time":"2026-12-01T10:00:00Z","type":"identity.suspicious_login","severity":"high","confidence":0.95,"data":{"source_ip":"203.0.113.7","user":"00u1abc"},"label":"malicious"}`,
		`{"time":"2026-12-05T10:00:00Z","type":"identity.suspicious_login","severity":"low","confidence":0.9,"data":{"source_ip":"198.51.100.4","user":"00u2def"},"label":"benign"}`,
	)
	dir := t.TempDir()
	sign := func(name string, rep *ReplayReport) string {
		p := filepath.Join(dir, name)
		if err := SignReplay(p, rep, signer); err != nil {
			t.Fatal(err)
		}
		return p
	}
	parse := func(src string) *Playbook {
		pb, err := ParsePlaybook([]byte(src))
		if err != nil {
			t.Fatal(err)
		}
		return pb
	}
	raise := func(pb *Playbook, folder string) {
		pb.Raise = &ProductionRaise{Reason: "Night attacks", ApprovedBy: "Owner", ReplayReport: folder}
	}

	// The replayed playbook triggers only on high severity: the benign
	// low-severity event never fires, so the replay is clean.
	orig := parse(testPlaybook)
	good := sign("good", Replay(orig, evs, ReplayOptions{Now: now, AssumeRaise: true}))
	raise(orig, good)
	if err := CheckRaiseAt(orig, trusted, now); err != nil {
		t.Fatalf("clean replay of the same playbook refused: %v", err)
	}

	// The owner then loosens the trigger; the old clean replay no longer
	// describes it.
	loosened := parse(strings.Replace(testPlaybook, "min_severity: high", "min_severity: low", 1))
	raise(loosened, good)
	if err := CheckRaiseAt(loosened, trusted, now); core.CodeOf(err) != core.ExitRefused || !strings.Contains(err.Error(), "changed") {
		t.Fatalf("raise accepted with a replay of a different playbook: %v", err)
	}

	// A replay that did not simulate the raise shows no automatic actions
	// on production and so proves nothing.
	plain := parse(strings.Replace(testPlaybook, "min_severity: high", "min_severity: low", 1))
	noRaise := sign("noraise", Replay(plain, evs, ReplayOptions{Now: now}))
	raise(plain, noRaise)
	if err := CheckRaiseAt(plain, trusted, now); core.CodeOf(err) != core.ExitRefused || !strings.Contains(err.Error(), "did not simulate") {
		t.Fatalf("raise accepted with a replay that did not simulate it: %v", err)
	}
	// The same playbook replayed with the raise shows the false action.
	withRaise := sign("withraise", Replay(plain, evs, ReplayOptions{Now: now, AssumeRaise: true}))
	raise(plain, withRaise)
	if err := CheckRaiseAt(plain, trusted, now); core.CodeOf(err) != core.ExitRefused || !strings.Contains(err.Error(), "false actions") {
		t.Fatalf("raise accepted although the replay shows false actions: %v", err)
	}
}

// Regression (16 section 7, AUT-009): a decision with no confidence used to
// pass the confidence floor, so an event without a score could trigger a
// fully automatic action. Unknown confidence now stops at Ask first.
func TestREQ_EID002_UnknownConfidenceNeverActsAlone(t *testing.T) {
	cases := []struct {
		conf float64
		want Level
	}{
		{0, AskFirst},
		{-1, AskFirst},
		{0.5, Suggest},
		{0.79, Suggest},
		{0.8, FullyAutomatic},
		{0.99, FullyAutomatic},
	}
	for _, c := range cases {
		d := Decide(DecisionInput{Kind: "block_ip", Requested: FullyAutomatic, Env: "lab", TargetVerified: true, SafetyReplay: true, Confidence: c.conf})
		if d.Effective != c.want {
			t.Errorf("confidence %.2f: %s, want %s (%v)", c.conf, d.Effective.Text(), c.want.Text(), d.Reasons)
		}
		if c.conf <= 0 && d.Automatic {
			t.Errorf("confidence %.2f acted automatically", c.conf)
		}
	}
}

// Regression (DET-033): any trusted signed folder used to count as proof of
// a step, so an advisory bundle or a safety replay could make a path
// "proven". Only proof kinds count.
func TestREQ_DET033_OnlyProofKindsBackAStep(t *testing.T) {
	signer, _ := evidence.NewSigner()
	dir := t.TempDir()
	mk := func(name, kind string) string {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, "data.json"), []byte(`{}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := evidence.Bundle(p, evidence.Predicate{Kind: kind}, signer); err != nil {
			t.Fatal(err)
		}
		return p
	}
	check := SignedProof([]ed25519.PublicKey{signer.Pub})
	for kind, want := range map[string]bool{"finding-proof": true, "pentest-run": true, "redteam-run": true,
		"advisory-bundle": false, "safety-replay": false, "benchmark-result": false, "": false} {
		name := kind
		if name == "" {
			name = "none"
		}
		if got := check(mk(name, kind)); got != want {
			t.Errorf("kind %q accepted=%v, want %v", kind, got, want)
		}
	}
}
