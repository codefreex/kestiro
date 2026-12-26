// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package killswitch

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/store"
)

func openPair(t *testing.T) (cli, gateway *Switch) {
	t.Helper()
	dir := t.TempDir()
	ctx := context.Background()
	dbPath := filepath.Join(dir, "kestiro.db")
	sig := filepath.Join(dir, "guard", "kill.state")
	db1, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	db2, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db1.Close(); db2.Close() })
	cli, err = Open(ctx, db1, Options{SignalPath: sig})
	if err != nil {
		t.Fatal(err)
	}
	gateway, err = Open(ctx, db2, Options{SignalPath: sig})
	if err != nil {
		t.Fatal(err)
	}
	return cli, gateway
}

// TestREQ_GRD007_StopReachesGatewayWithin1s stops an agent from one Switch
// (as the CLI would, with its own database connection) and measures how
// long a second Switch (a running gateway in another process) takes to
// refuse that agent's calls.
func TestREQ_GRD007_StopReachesGatewayWithin1s(t *testing.T) {
	scopes := []struct {
		name  string
		req   Request
		agent string
		team  string
	}{
		{"agent", Request{Scope: ScopeAgent, Target: "billing-bot", Reason: "refund loop"}, "billing-bot", "finance"},
		{"team", Request{Scope: ScopeTeam, Target: "finance", Reason: "audit"}, "other-bot", "finance"},
		{"global", Request{Scope: ScopeGlobal, Reason: "incident"}, "any-bot", ""},
	}
	for _, sc := range scopes {
		t.Run(sc.name, func(t *testing.T) {
			cli, gw := openPair(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go gw.Watch(ctx, 0)
			if _, stopped := gw.Stopped(sc.agent, sc.team); stopped {
				t.Fatal("stopped before the test started")
			}
			start := time.Now()
			if _, err := cli.Stop(context.Background(), sc.req); err != nil {
				t.Fatal(err)
			}
			deadline := start.Add(time.Second)
			for {
				if e, stopped := gw.Stopped(sc.agent, sc.team); stopped {
					took := time.Since(start)
					t.Logf("%s stop seen by the gateway after %v (%s)", sc.name, took, e.Message())
					if took >= time.Second {
						t.Fatalf("took %v", took)
					}
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("gateway did not see the stop within 1 second")
				}
				time.Sleep(5 * time.Millisecond)
			}
			// And resume travels the same way.
			r := sc.req
			r.Reason = "checked and fixed"
			if _, err := cli.Resume(context.Background(), r); err != nil {
				t.Fatal(err)
			}
			deadline = time.Now().Add(time.Second)
			for {
				if _, stopped := gw.Stopped(sc.agent, sc.team); !stopped {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("gateway did not see the resume within 1 second")
				}
				time.Sleep(5 * time.Millisecond)
			}
		})
	}
}

func TestREQ_GRD007_InProcessBroadcastIsImmediate(t *testing.T) {
	sw, _ := openPair(t)
	ch, unsub := sw.Subscribe()
	defer unsub()
	if _, err := sw.Stop(context.Background(), Request{Scope: ScopeAgent, Target: "a1", Hard: true, Source: "cli"}); err != nil {
		t.Fatal(err)
	}
	if _, stopped := sw.Stopped("a1", ""); !stopped {
		t.Fatal("not stopped right after Stop returned")
	}
	select {
	case ev := <-ch:
		if ev.Action != "stop" || !ev.Entry.Hard || ev.Entry.Target != "a1" {
			t.Fatalf("event %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("no event")
	}
}

func TestREQ_GRD007_ResumeNeedsReasonAndIsAudited(t *testing.T) {
	sw, _ := openPair(t)
	ctx := context.Background()
	if _, err := sw.Stop(ctx, Request{Scope: ScopeAgent}); !errors.Is(err, ErrNoTarget) {
		t.Fatalf("stop without target: %v", err)
	}
	if _, err := sw.Stop(ctx, Request{Scope: "planet", Target: "x"}); !errors.Is(err, ErrUnknownScope) {
		t.Fatalf("bad scope: %v", err)
	}
	if _, err := sw.Stop(ctx, Request{Scope: ScopeAgent, Target: "bot", Actor: "ana", Source: "cli"}); err != nil {
		t.Fatal(err)
	}
	for _, reason := range []string{"", "  ", "ok"} {
		if _, err := sw.Resume(ctx, Request{Scope: ScopeAgent, Target: "bot", Reason: reason}); !errors.Is(err, ErrNeedReason) {
			t.Fatalf("resume with reason %q: %v", reason, err)
		}
	}
	if _, stopped := sw.Stopped("bot", ""); !stopped {
		t.Fatal("refused resume still lifted the stop")
	}
	if _, err := sw.Resume(ctx, Request{Scope: ScopeAgent, Target: "bot", Reason: "loop fixed, key AKIAABCDEFGHIJKLMNOP rotated", Actor: "ana"}); err != nil {
		t.Fatal(err)
	}
	audit, err := sw.Audit(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(audit) != 2 || audit[0].Action != "resume" || audit[1].Action != "stop" || audit[0].Actor != "ana" {
		t.Fatalf("audit %+v", audit)
	}
	if got := audit[0].Reason; got == "" || contains(got, "AKIAABCDEFGHIJKLMNOP") {
		t.Fatalf("reason not stored or not redacted: %q", got)
	}
	if bad, err := sw.VerifyAudit(ctx); err != nil || bad != 0 {
		t.Fatalf("audit chain: %d %v", bad, err)
	}
	if _, err := sw.db.Exec(`UPDATE guard_kill_audit SET reason='nothing to see' WHERE action='stop'`); err != nil {
		t.Fatal(err)
	}
	if bad, _ := sw.VerifyAudit(ctx); bad != audit[1].ID {
		t.Fatalf("tampered audit not detected: first bad id %d", bad)
	}
}

func TestResumingAgentDoesNotLiftTeamStop(t *testing.T) {
	sw, _ := openPair(t)
	ctx := context.Background()
	_, _ = sw.Stop(ctx, Request{Scope: ScopeTeam, Target: "finance"})
	_, _ = sw.Stop(ctx, Request{Scope: ScopeAgent, Target: "bot"})
	if _, err := sw.Resume(ctx, Request{Scope: ScopeAgent, Target: "bot", Reason: "agent fixed"}); err != nil {
		t.Fatal(err)
	}
	if e, stopped := sw.Stopped("bot", "finance"); !stopped || e.Scope != ScopeTeam {
		t.Fatalf("team stop lifted: %+v %v", e, stopped)
	}
	if len(sw.Active()) != 1 {
		t.Fatalf("active: %+v", sw.Active())
	}
}

// GAP-076: a gateway keeps refusing when the state cannot be read.
func TestREQ_GRD030_CachedStopSurvivesUnreadableState(t *testing.T) {
	cli, gw := openPair(t)
	ctx := context.Background()
	if _, err := cli.Stop(ctx, Request{Scope: ScopeGlobal, Reason: "incident"}); err != nil {
		t.Fatal(err)
	}
	if !gw.Poll(ctx) {
		t.Fatal("gateway did not pick up the change")
	}
	if _, stopped := gw.Stopped("x", ""); !stopped {
		t.Fatal("not stopped")
	}
	// The signal file is replaced with garbage and the database goes away.
	if err := os.WriteFile(gw.Path(), []byte("{garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	gw.db.Close()
	gw.Poll(ctx)
	_ = gw.Reload(ctx)
	if _, stopped := gw.Stopped("x", ""); !stopped {
		t.Fatal("stop was lost when the state became unreadable")
	}
}

func contains(s, sub string) bool {
	return len(sub) > 0 && len(s) >= len(sub) && (func() bool {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	})()
}
