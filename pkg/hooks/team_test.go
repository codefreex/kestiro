// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package hooks

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/agents"
	"github.com/codefreex/kestiro/pkg/guard/killswitch"
	"github.com/codefreex/kestiro/pkg/guard/policy"
	"github.com/codefreex/kestiro/pkg/store"
)

// GAP-017: a coding agent connected by a hook belongs to the team
// "coding-agents", and it stops with the team its computer belongs to: in
// every mode, also while the hooks are paused, and in under a second.
func TestREQ_GAP017_HookAgentStopsWithItsComputersTeam(t *testing.T) {
	for _, mode := range []policy.Mode{policy.Monitor, policy.Enforce} {
		t.Run(string(mode), func(t *testing.T) {
			e := newEnv(t, mode)
			ctx := context.Background()
			act := claudeInput("Read", map[string]any{"file_path": filepath.Join(e.project, "main.go")}, e.project)
			run := func() Outcome {
				_, out := e.runner.Run(ctx, agents.ClaudeCode, act)
				return out
			}
			ks, err := killswitch.Open(ctx, e.db, killswitch.Options{SignalPath: e.paths.KillSignal})
			if err != nil {
				t.Fatal(err)
			}
			if err := ks.SetMachineTeam(ctx, "Payments"); err != nil {
				t.Fatal(err)
			}
			if out := run(); out.Verdict.Decision != Allow {
				t.Fatalf("refused before the stop: %+v", out.Verdict)
			}
			if _, err := ks.Stop(ctx, killswitch.Request{Scope: killswitch.ScopeTeam, Target: "growth"}); err != nil {
				t.Fatal(err)
			}
			if out := run(); out.Verdict.Decision != Allow {
				t.Fatalf("stopped by another team's stop: %+v", out.Verdict)
			}
			// The stop is learned the way a linked computer learns it: by the
			// question before the action.
			e.runner.Cloud.Before = func(ctx context.Context, _ *store.DB, k *killswitch.Switch) error {
				_, err := k.Stop(ctx, killswitch.Request{Scope: killswitch.ScopeTeam, Target: "payments", Reason: "drill"})
				var se *killswitch.SignalError
				if errors.As(err, &se) {
					return nil
				}
				return err
			}
			start := time.Now()
			out := run()
			took := time.Since(start)
			if out.Verdict.Decision != Deny || out.Status != HookDenied {
				t.Fatalf("goes on after its computer's team was stopped: %+v", out.Verdict)
			}
			t.Logf("refused after %s", took.Round(time.Millisecond))
			if took > time.Second {
				t.Errorf("refused after %s", took)
			}
			e.runner.Cloud.Before = nil
			st, err := LoadState(e.dir)
			if err != nil {
				t.Fatal(err)
			}
			until := time.Now().Add(time.Hour)
			st.PausedUntil, st.PauseReason = &until, "testing"
			if err := SaveState(e.dir, st); err != nil {
				t.Fatal(err)
			}
			if out := run(); out.Verdict.Decision != Deny {
				t.Fatalf("pausing the hooks lifted the stop: %+v", out.Verdict)
			}
			if _, err := ks.Resume(ctx, killswitch.Request{Scope: killswitch.ScopeTeam, Target: "PAYMENTS", Reason: "over"}); err != nil {
				t.Fatal(err)
			}
			if out := run(); out.Verdict.Decision != Allow {
				t.Fatalf("still refused after the resume: %+v", out.Verdict)
			}
		})
	}
}
