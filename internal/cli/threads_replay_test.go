// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/guard/recorder"
	"github.com/codefreex/kestiro/pkg/missions"
	"github.com/codefreex/kestiro/pkg/store"
)

// TestREQ_INT010_ReplayCommand: a recorded thread comes out the same (exit
// 0); one whose recorded actions do not follow from its answers is reported
// (exit 1); a thread nobody recorded is a wrong argument (exit 2).
func TestREQ_INT010_ReplayCommand(t *testing.T) {
	grdSetup(t)
	ctx := context.Background()
	db, err := store.OpenDefault(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rec := recorder.New(db)
	record := func(id string, extra ...recorder.Record) {
		t.Helper()
		if _, err := rec.StartSession(ctx, recorder.SessionStart{ID: id, Agent: missions.AgentName, Source: "autonomy"}); err != nil {
			t.Fatal(err)
		}
		answer := func(a recorder.ModelAnswer) {
			t.Helper()
			a.Model = "test:model"
			if err := rec.AppendModel(ctx, id, a); err != nil {
				t.Fatal(err)
			}
		}
		answer(recorder.ModelAnswer{Turn: 2, Heard: []string{"Task from the person:\nlook"}, Text: `{"tool_calls":[{"tool":"scan","args":{"kinds":["code"]}}]}`, CallsLeft: 5})
		for _, r := range append([]recorder.Record{{Tool: "scan", Args: json.RawMessage(`{"kinds":["code"]}`), Result: json.RawMessage(`{"state":"done","output":"nothing"}`), Decision: "allowed"}}, extra...) {
			r.SessionID = id
			if _, err := rec.Append(ctx, r); err != nil {
				t.Fatal(err)
			}
		}
		answer(recorder.ModelAnswer{Turn: 2, Text: `{"say":"Nothing found.","done":true}`})
	}
	record("thr_same")
	record("thr_more", recorder.Record{Tool: "propose_fix", Args: json.RawMessage(`{"id":"KST-1"}`), Result: json.RawMessage(`{"state":"done"}`), Decision: "allowed"})
	db.Close()

	out, errOut, code := grdRun(t, "threads", "replay", "thr_same")
	if code != 0 || !strings.Contains(out, `scan {"kinds":["code"]} (allowed)`) || !strings.Contains(out, "came out as recorded") {
		t.Fatalf("the same: %d %s %s", code, out, errOut)
	}
	out, errOut, code = grdRun(t, "threads", "replay", "thr_more")
	if code != core.ExitFindings || !strings.Contains(out, "propose_fix") || !strings.Contains(out, "replayed  nothing") {
		t.Fatalf("different: %d %s %s", code, out, errOut)
	}
	var rep missions.ReplayReport
	out, _, _ = grdRun(t, "--json", "threads", "replay", "thr_more")
	if err := json.Unmarshal([]byte(out), &rep); err != nil || rep.Same || len(rep.Differences) != 1 {
		t.Fatalf("json: %v %s", err, out)
	}
	if _, errOut, code = grdRun(t, "threads", "replay", "thr_none"); code != core.ExitUsage || !strings.Contains(errOut, "no recording") {
		t.Fatalf("unknown: %d %s", code, errOut)
	}
}
