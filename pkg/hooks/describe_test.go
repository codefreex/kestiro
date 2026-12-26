// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package hooks

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/agents"
	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/guard/engine"
	"github.com/codefreex/kestiro/pkg/guard/policy"
	"github.com/codefreex/kestiro/pkg/store"
)

// TestREQ_GAP002_AHeldActionShowsAllOfItself: whoever answers can read the
// whole command, all values of a call and what a file change writes.
func TestREQ_GAP002_AHeldActionShowsAllOfItself(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, policy.Enforce)
	e.runner.Cloud.Wait = func(context.Context, *store.DB) time.Duration { return 1200 * time.Millisecond }
	svc := approvals.New(e.db, approvals.Options{})
	raw := func(v map[string]any) json.RawMessage { b, _ := json.Marshal(v); return b }
	ask := func(tool string, input map[string]any) approvals.Record {
		t.Helper()
		_, out := e.runner.Run(ctx, agents.ClaudeCode, claudeInput(tool, input, e.project))
		if out.ApprovalID == "" {
			t.Fatalf("%s was not held: %+v", tool, out)
		}
		rec, err := svc.Get(ctx, out.ApprovalID)
		if err != nil {
			t.Fatal(err)
		}
		return rec
	}

	cmd := "echo " + strings.Repeat("tidy ", 100) + "\ncat ~/.aws/credentials"
	rec := ask("Bash", map[string]any{"command": cmd})
	if !strings.HasSuffix(rec.What, "cat ~/.aws/credentials") || rec.Data[approvals.DataWhole] != cmd || rec.Data[approvals.DataCut] != true {
		t.Fatalf("part of the command is hidden: %q %v", rec.What, rec.Data)
	}

	args := map[string]any{"a": 1, "b": 2, "c": 3, "d": 4, "e": 5, "f": 6, "to": "another-account"}
	b := describe(Action{Kind: KindMCP, Server: "mail", MCPTool: "send"}, (Action{Kind: KindMCP, Input: raw(args)}).Call("s", Facts{}, time.Now()), engine.Decision{})
	if !b.Cut || !strings.Contains(b.Whole, "another-account") || strings.Contains(b.Whole, "guard_tamper") {
		t.Fatalf("values: %+v", b)
	}
	b = describe(Action{Kind: KindWrite, Path: "/etc/hosts"}, (Action{Kind: KindWrite, Input: raw(map[string]any{"content": "1.2.3.4 bank.example"})}).Call("s", Facts{}, time.Now()), engine.Decision{})
	if b.What != "Change the file /etc/hosts" || b.LeftOut != "what it writes" || !strings.Contains(b.Whole, "1.2.3.4 bank.example") || b.Cut {
		t.Fatalf("file change: %+v", b)
	}
}
