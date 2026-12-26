// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package killswitch

import (
	"context"
	"os"
	"testing"
	"time"
)

// GAP-017: "Payments" and "payments" are one team, also for stops that are
// lifted under the other spelling, and there is only ever one stop for them.
func TestREQ_GAP017_NamesIgnoreLetterCase(t *testing.T) {
	sw, other := openPair(t)
	ctx := context.Background()
	if _, err := sw.Stop(ctx, Request{Scope: ScopeTeam, Target: "payments"}); err != nil {
		t.Fatal(err)
	}
	if _, err := sw.Stop(ctx, Request{Scope: ScopeAgent, Target: "Billing-Bot"}); err != nil {
		t.Fatal(err)
	}
	other.Poll(ctx)
	for _, s := range []*Switch{sw, other} {
		if _, stopped := s.Stopped("x", "Payments"); !stopped {
			t.Error("an agent of the team Payments goes on")
		}
		if _, stopped := s.Stopped("billing-bot", ""); !stopped {
			t.Error("the agent billing-bot goes on")
		}
		if _, stopped := s.Stopped("x", "Growth"); stopped {
			t.Error("another team is stopped")
		}
	}
	if _, err := sw.Stop(ctx, Request{Scope: ScopeTeam, Target: "PAYMENTS"}); err != nil {
		t.Fatal(err)
	}
	if n := len(sw.Active()); n != 2 {
		t.Fatalf("%d stops: %+v", n, sw.Active())
	}
	if _, err := sw.Resume(ctx, Request{Scope: ScopeTeam, Target: "Payments", Reason: "fixed"}); err != nil {
		t.Fatal(err)
	}
	if _, stopped := sw.Stopped("x", "payments"); stopped {
		t.Fatal("still stopped after a resume under another spelling")
	}
	ev := Event{Entry: Entry{Scope: ScopeTeam, Target: "Payments"}}
	if !ev.Affects("x", "payments") || ev.Affects("x", "growth") || ev.Affects("payments", "") {
		t.Fatal("an event reaches the wrong agents")
	}
}

// GAP-017: the team of the machine is a second team of every agent on it.
// Another program on the computer refuses the agents in under a second.
func TestREQ_GAP017_MachineTeamCoversEveryAgent(t *testing.T) {
	sw, other := openPair(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go other.Watch(ctx, 0)
	events, stop := other.Subscribe()
	defer stop()
	if err := sw.SetMachineTeam(ctx, "Payments"); err != nil {
		t.Fatal(err)
	}
	if _, stopped := sw.Stopped("claude-code", "coding-agents"); stopped {
		t.Fatal("stopped by joining a team that is not stopped")
	}

	start := time.Now()
	if _, err := sw.Stop(ctx, Request{Scope: ScopeTeam, Target: "payments", Reason: "drill"}); err != nil {
		t.Fatal(err)
	}
	for _, a := range [][2]string{{"claude-code", "coding-agents"}, {"no-team", ""}, {"x", "payments"}} {
		if e, stopped := sw.Stopped(a[0], a[1]); !stopped || e.Scope != ScopeTeam {
			t.Errorf("%v goes on here", a)
		}
	}
	select {
	case ev := <-events:
		if ev.Action != "stop" || !ev.Everyone || !ev.Affects("claude-code", "coding-agents") || !ev.Affects("no-team", "") {
			t.Errorf("event %+v does not end what every agent is doing", ev)
		}
		took := time.Since(start)
		t.Logf("the other program knew after %s", took.Round(time.Millisecond))
		if took > time.Second {
			t.Errorf("took %s", took)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the other program was not told")
	}
	if _, stopped := other.Stopped("no-team", ""); !stopped {
		t.Error("an agent without a team goes on in the other program")
	}

	// Leaving the team lets the agents go on; joining a stopped team stops
	// them.
	if err := sw.SetMachineTeam(ctx, "growth"); err != nil {
		t.Fatal(err)
	}
	if _, stopped := sw.Stopped("claude-code", "coding-agents"); stopped {
		t.Fatal("stopped through a team the machine left")
	}
	if _, stopped := sw.Stopped("x", "payments"); !stopped {
		t.Fatal("an agent of the stopped team goes on")
	}
	if err := sw.SetMachineTeam(ctx, "payments"); err != nil {
		t.Fatal(err)
	}
	if _, stopped := sw.Stopped("no-team", ""); !stopped {
		t.Fatal("joining a stopped team did not stop the agents")
	}

	// The state cannot be read: the agents stay stopped.
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, stopped := other.Stopped("no-team", ""); stopped {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the other program does not know that the machine joined again")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := os.WriteFile(other.Path(), []byte("{garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	other.db.Close()
	other.Poll(ctx)
	_ = other.Reload(ctx)
	if _, stopped := other.Stopped("no-team", ""); !stopped {
		t.Fatal("the stop was lost when the state became unreadable")
	}
}

// GAP-017: a program that only has the signal file (its database is locked)
// still knows the machine's team.
func TestREQ_GAP017_MachineTeamIsInTheSignalFile(t *testing.T) {
	sw, other := openPair(t)
	ctx := context.Background()
	if err := sw.SetMachineTeam(ctx, "payments"); err != nil {
		t.Fatal(err)
	}
	other.Poll(ctx)
	if _, err := sw.Stop(ctx, Request{Scope: ScopeTeam, Target: "payments"}); err != nil {
		t.Fatal(err)
	}
	other.db.Close()
	other.Poll(ctx)
	if _, stopped := other.Stopped("no-team", ""); !stopped {
		t.Fatal("not stopped without the database")
	}
	if got := sw.MachineTeam(); got != "payments" {
		t.Fatalf("machine team %q", got)
	}
}
