// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/guard/killswitch"
	"github.com/codefreex/kestiro/pkg/store"
)

// typePassphrase is a person at the terminal who types these passphrases,
// the last one again and again. It returns the prompts they saw.
func typePassphrase(t *testing.T, typed ...string) *[]string {
	t.Helper()
	if len(typed) == 0 {
		typed = []string{"correct horse battery"}
	}
	rounds, old := approvals.PassphraseRounds, readPassphrase
	approvals.PassphraseRounds = 1000
	var seen []string
	readPassphrase = func(_ *App, prompt string) (string, error) {
		seen = append(seen, prompt)
		p := typed[0]
		if len(typed) > 1 {
			typed = typed[1:]
		}
		return p, nil
	}
	t.Cleanup(func() { approvals.PassphraseRounds, readPassphrase = rounds, old })
	return &seen
}

// TestREQ_GAP077_TerminalNeedsThePassphrase: lifting a stop and approving a
// gate in a terminal need the person's passphrase. A program that fakes a
// terminal but does not know it is refused.
func TestREQ_GAP077_TerminalNeedsThePassphrase(t *testing.T) {
	grdSetup(t)
	old := grdInteractive
	grdInteractive = func() bool { return true } // even with a terminal
	t.Cleanup(func() { grdInteractive = old })
	ctx := context.Background()
	stop := func() { grdRun(t, "guard", "kill", "--agent", "billing-bot", "--reason", "loop") }
	resume := func() (string, string, int) {
		return grdRun(t, "guard", "resume", "--agent", "billing-bot", "--reason", "fixed the refund rule")
	}
	stopped := func() bool {
		out, _, _ := grdRun(t, "guard", "status")
		return strings.Contains(out, "billing-bot")
	}

	// The first time, the person chooses a passphrase and it lifts the stop.
	stop()
	seen := typePassphrase(t, "too short", "correct horse battery", "a typo here now", "correct horse battery")
	if out, errOut, code := resume(); code != 0 || !strings.Contains(out, "Resumed") {
		t.Fatalf("first resume: %d %s %s", code, out, errOut)
	}
	if len(*seen) != 5 { // short, then a mismatch (2), then both (2)
		t.Fatalf("prompts: %q", *seen)
	}
	home, _ := store.Home()
	b, err := os.ReadFile(filepath.Join(home, "keys", "confirm-device.json"))
	if err != nil || strings.Contains(string(b), "horse") {
		t.Fatalf("key file: %v", err)
	}

	// Someone who does not know it cannot lift the next stop.
	stop()
	seen = typePassphrase(t, "guess number one", "guess number two", "guess number three")
	if _, errOut, code := resume(); code != core.ExitRefused || !strings.Contains(errOut, "did not match") || len(*seen) != 3 {
		t.Fatalf("wrong passphrase: %d %s %q", code, errOut, *seen)
	}
	if !stopped() {
		t.Fatal("the stop was lifted with a wrong passphrase")
	}

	// A money request in the list needs it too; an ordinary one does not.
	db, err := store.OpenDefault(ctx)
	if err != nil {
		t.Fatal(err)
	}
	svc := approvals.New(db, approvals.Options{})
	ask := func(gate bool) string {
		r, err := svc.Request(ctx, approvals.Request{Source: approvals.SourceGuard, Kind: "tool_call", What: "Refund 820 USD", Target: "stripe", Who: "billing-bot", Gate: gate, Digest: "d"})
		if err != nil {
			t.Fatal(err)
		}
		return r.ID
	}
	money, plain := ask(true), ask(false)
	if _, _, code := grdRun(t, "guard", "approvals", "approve", money); code != core.ExitRefused {
		t.Fatalf("money without the passphrase: %d", code)
	}
	seen = typePassphrase(t)
	if _, errOut, code := grdRun(t, "guard", "approvals", "approve", plain); code != 0 || len(*seen) != 0 {
		t.Fatalf("an ordinary request: %d %s %q", code, errOut, *seen)
	}
	if out, errOut, code := grdRun(t, "guard", "approvals", "approve", money); code != 0 || !strings.Contains(out, "Approved") || len(*seen) != 1 {
		t.Fatalf("money with the passphrase: %d %s %s", code, out, errOut)
	}
	if out, errOut, code := resume(); code != 0 || !strings.Contains(out, "Resumed") {
		t.Fatalf("resume: %d %s", code, errOut)
	}
	db.Close()

	// Devices: list, replace and start over.
	out, _, code := grdRun(t, "guard", "devices")
	if code != 0 || !strings.Contains(out, "passphrase in the terminal") || !strings.Contains(out, "Add a second one") {
		t.Fatalf("devices: %d %s", code, out)
	}
	id := strings.Fields(out)[0]
	if out, errOut, code := grdRun(t, "guard", "devices", "remove", id); code != 0 || !strings.Contains(out, "Removed") {
		t.Fatalf("remove: %d %s %s", code, out, errOut)
	}
	if out, _, code := grdRun(t, "--yes", "guard", "devices", "reset"); code != 0 || !strings.Contains(out, "works from") {
		t.Fatalf("reset: %d %s", code, out)
	}
	stop()
	if _, errOut, code := resume(); code != core.ExitRefused || !strings.Contains(errOut, "works from") {
		t.Fatalf("a passphrase set after a reset worked at once: %d %s", code, errOut)
	}
	grdInteractive = func() bool { return false }
	if _, _, code := grdRun(t, "guard", "devices", "reset"); code != core.ExitRefused {
		t.Fatalf("reset without a terminal: %d", code)
	}
	if !stopped() {
		t.Fatalf("not stopped: %s", killswitch.Label(killswitch.ScopeAgent, "billing-bot"))
	}
}
