// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package hooks

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/codefreex/kestiro/pkg/agents"
	"github.com/codefreex/kestiro/pkg/guard/policy"
	"github.com/codefreex/kestiro/pkg/store"
)

// TestREQ_IRD005_AgentsAreRefusedAsSetWhenGuardIsAway: a person may choose
// that an agent does nothing at all while Guard cannot decide.
func TestREQ_IRD005_AgentsAreRefusedAsSetWhenGuardIsAway(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, policy.Enforce)
	works := e.runner.OpenDB
	away := func(context.Context) (*store.DB, error) { return nil, errors.New("database is locked") }
	read := claudeInput("Read", map[string]any{"file_path": filepath.Join(e.project, "main.go")}, e.project)
	remove := claudeInput("Bash", map[string]any{"command": "rm -rf build"}, e.project)
	m := &Manager{Dir: e.dir, Actor: "tester"}
	for _, all := range []bool{false, true, false} {
		st, err := m.SetAway(all)
		if err != nil || st.Mode != policy.Enforce {
			t.Fatalf("%+v %v", st, err)
		}
		e.runner.OpenDB = away
		_, r := e.runner.Run(ctx, agents.ClaudeCode, read)
		_, d := e.runner.Run(ctx, agents.ClaudeCode, remove)
		if !r.FailSafe || (r.Verdict.Decision == Deny) != all || !d.FailSafe || d.Verdict.Decision != Deny {
			t.Fatalf("refuse everything %v: read %+v, delete %+v", all, r.Verdict, d.Verdict)
		}
		e.runner.OpenDB = works
		if _, r := e.runner.Run(ctx, agents.ClaudeCode, read); r.FailSafe || r.Verdict.Decision == Deny {
			t.Fatalf("Guard is there again: %+v", r.Verdict)
		}
	}
}
