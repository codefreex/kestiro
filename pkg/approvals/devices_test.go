// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package approvals_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/approvals/approvalstest"
	"github.com/codefreex/kestiro/pkg/store"
)

const console = "http://localhost:7420"

func gateSvc(t *testing.T, now func() time.Time) *approvals.Service {
	t.Helper()
	db, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "k.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return approvals.New(db, approvals.Options{Now: now})
}

func gate(t *testing.T, s *approvals.Service, action string) approvals.Record {
	t.Helper()
	r, err := s.Request(context.Background(), approvals.Request{Source: approvals.SourceRecovery, Kind: "recovery", What: "Put back 3 orders", Target: "shop",
		Who: "kestiro-recoverer", Gate: true, Digest: approvals.ActionDigest("recover", action)})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// TestREQ_GAP077_GateNeedsADeviceWithoutAnySetup: device confirmation is on
// by itself; a process that only calls the approval API is refused.
func TestREQ_GAP077_GateNeedsADeviceWithoutAnySetup(t *testing.T) {
	ctx := context.Background()
	s := gateSvc(t, nil)
	r := gate(t, s, "a")
	if _, err := s.Decide(ctx, r.ID, approvals.Decision{Approve: true, By: "ana"}); !errors.Is(err, approvals.ErrStepUp) {
		t.Fatalf("approved without a device: %v", err)
	}
	if _, err := s.Consume(ctx, r.ID, r.Digest); !errors.Is(err, approvals.ErrNotApproved) {
		t.Fatalf("used without an approval: %v", err)
	}
	// Someone who may not use a device can still say no.
	if got, err := s.Decide(ctx, r.ID, approvals.Decision{By: "ana"}); err != nil || got.Status != approvals.StatusDenied {
		t.Fatalf("deny: %v %v", got.Status, err)
	}
}

// TestREQ_GAP077_PasskeySignsOneActionOnce: a passkey answer counts for one
// request on the console's own page, and only when the device checked the
// person.
func TestREQ_GAP077_PasskeySignsOneActionOnce(t *testing.T) {
	ctx := context.Background()
	s := gateSvc(t, nil)
	s.ConfirmOn(func() []string { return []string{console} })
	b := approvalstest.NewBrowser(t, console)
	challenge := []byte("0123456789abcdef0123456789abcdef")
	att, client := b.Create(challenge)
	if _, err := approvals.ParsePasskey(att, client, []byte("another"), []string{console}); err == nil {
		t.Fatal("a registration for another challenge was accepted")
	}
	if _, err := approvals.ParsePasskey(att, client, challenge, []string{"http://localhost:3000"}); err == nil {
		t.Fatal("a registration on another page was accepted")
	}
	for cut := range att { // damaged answers never crash
		_, _ = approvals.ParsePasskey(att[:cut], client, challenge, []string{console})
	}
	pk, err := approvals.ParsePasskey(att, client, challenge, []string{console})
	if err != nil || pk.ID != b.ID() {
		t.Fatalf("register: %+v %v", pk, err)
	}
	if _, err := s.EnrollPasskey(ctx, "Ana", pk, "Chrome", ""); err != nil {
		t.Fatal(err)
	}

	r, other := gate(t, s, "a"), gate(t, s, "b")
	good := func(r approvals.Record) *approvals.Presence { return b.Get(approvals.PasskeyChallenge(r, true)) }
	bad := map[string]*approvals.Presence{
		"for another request": good(other),
		"for a denial":        b.Get(approvals.PasskeyChallenge(r, false)),
	}
	wrong := good(r)
	wrong.Signature = append([]byte(nil), wrong.Signature...)
	wrong.Signature[10] ^= 1
	bad["a damaged signature"] = wrong
	bad["another device"] = approvalstest.NewBrowser(t, console).Get(approvals.PasskeyChallenge(r, true))
	b.Origin = "http://localhost:3000" // a page an agent serves on this computer
	bad["on another page"] = good(r)
	b.Origin, b.Host = console, "evil.example"
	bad["on another site"] = good(r)
	b.Host, b.Unverified = approvals.PasskeyHost, true
	bad["without checking the person"] = good(r)
	b.Unverified = false
	for name, p := range bad {
		if _, err := s.Decide(ctx, r.ID, approvals.Decision{Approve: true, By: "ana", Presence: p}); !errors.Is(err, approvals.ErrStepUp) {
			t.Errorf("a passkey answer %s was accepted: %v", name, err)
		}
	}
	p := good(r)
	got, err := s.Decide(ctx, r.ID, approvals.Decision{Approve: true, By: "ana", Presence: p})
	if err != nil || got.PresenceKey != b.ID() {
		t.Fatalf("approve: %+v %v", got, err)
	}
	if _, err := s.Decide(ctx, other.ID, approvals.Decision{Approve: true, By: "ana", Presence: p}); !errors.Is(err, approvals.ErrStepUp) {
		t.Fatalf("a replayed answer was accepted: %v", err)
	}
	if _, err := s.Consume(ctx, r.ID, r.Digest); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Consume(ctx, r.ID, r.Digest); !errors.Is(err, approvals.ErrConsumed) {
		t.Fatalf("used twice: %v", err)
	}
}

// TestREQ_GAP077_MoreDevicesNeedAConfirmation: only the first device is
// taken on trust. Starting over makes the next device wait a day.
func TestREQ_GAP077_MoreDevicesNeedAConfirmation(t *testing.T) {
	approvals.PassphraseRounds = 1000
	ctx := context.Background()
	now := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	s := gateSvc(t, func() time.Time { return now })
	home := t.TempDir()
	if _, _, err := approvals.NewTerminalKey("short"); err == nil {
		t.Fatal("a short passphrase was accepted")
	}
	pub, save, err := approvals.NewTerminalKey("four words and a number 7")
	if err != nil {
		t.Fatal(err)
	}
	if err := save(home); err != nil {
		t.Fatal(err)
	}
	file, _ := os.ReadFile(approvals.TerminalKeyPath(home))
	if strings.Contains(string(file), "four words") {
		t.Fatal("the passphrase is in the key file")
	}
	first, err := s.EnrollKey(ctx, "ana", pub, "Terminal", "")
	if err != nil {
		t.Fatal(err)
	}
	r := gate(t, s, "a")
	if _, err := approvals.ConfirmWithPassphrase(home, "a wrong passphrase", r); !errors.Is(err, approvals.ErrPassphrase) {
		t.Fatalf("wrong passphrase: %v", err)
	}
	confirm := func(r approvals.Record) error {
		p, err := approvals.ConfirmWithPassphrase(home, "four words and a number 7", r)
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.Decide(ctx, r.ID, approvals.Decision{Approve: true, By: "ana", Presence: p})
		return err
	}
	if err := confirm(r); err != nil {
		t.Fatal(err)
	}

	// A second device waits for the first one.
	second, _, _ := approvals.NewTerminalKey("another passphrase")
	third, _, _ := approvals.NewTerminalKey("yet another passphrase")
	var need *approvals.NeedsDevice
	if _, err := s.EnrollKey(ctx, "ana", second, "Laptop", ""); !errors.As(err, &need) {
		t.Fatalf("a second device was added without a confirmation: %v", err)
	}
	if _, err := s.EnrollKey(ctx, "ana", second, "Laptop", need.Request.ID); !errors.Is(err, approvals.ErrNotApproved) {
		t.Fatalf("an unanswered request was enough: %v", err)
	}
	if err := confirm(need.Request); err != nil {
		t.Fatal(err)
	}
	if _, err := s.EnrollKey(ctx, "ana", third, "Laptop", need.Request.ID); !errors.Is(err, approvals.ErrDigestMismatch) {
		t.Fatalf("a confirmation for one device added another: %v", err)
	}
	if _, err := s.EnrollKey(ctx, "ana", second, "Laptop", need.Request.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveConfirmed(ctx, "ana", first.ID, ""); !errors.As(err, &need) {
		t.Fatalf("a device was removed without a confirmation: %v", err)
	}

	// Start over: the old devices are gone and the next one waits.
	works, err := s.ResetDevices(ctx, "ana")
	if err != nil || !works.Equal(now.Add(approvals.ResetWait)) {
		t.Fatalf("reset: %v %v", works, err)
	}
	if err := confirm(gate(t, s, "b")); !errors.Is(err, approvals.ErrStepUp) {
		t.Fatalf("a removed device still confirms: %v", err)
	}
	d, err := s.EnrollKey(ctx, "ana", pub, "Terminal", "")
	if err != nil || d.WorksFrom == nil {
		t.Fatalf("after a reset: %+v %v", d, err)
	}
	if err := confirm(gate(t, s, "c")); !errors.Is(err, approvals.ErrStepUp) || !strings.Contains(err.Error(), "works from") {
		t.Fatalf("a device added after a reset worked at once: %v", err)
	}
	now = now.Add(approvals.ResetWait + time.Minute)
	if err := confirm(gate(t, s, "d")); err != nil {
		t.Fatalf("after the wait: %v", err)
	}
}
