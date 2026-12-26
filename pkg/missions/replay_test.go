// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package missions_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/agenttools"
	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/autonomy"
	"github.com/codefreex/kestiro/pkg/guard/recorder"
	"github.com/codefreex/kestiro/pkg/missions"
	mt "github.com/codefreex/kestiro/pkg/missions/missionstest"
)

// noteTool counts how often it really runs.
type noteTool struct{ runs *int }

func (noteTool) Spec() agenttools.Spec {
	return agenttools.Spec{Name: "note", Description: "Writes a note.", Action: autonomy.ActScan, Verb: "Write a note"}
}

func (n noteTool) Run(_ context.Context, c agenttools.Call) (agenttools.Result, error) {
	*n.runs++
	if c.Args["text"] == "bad" {
		return agenttools.Result{}, errors.New("the disk is full")
	}
	return agenttools.Result{Summary: "Noted", Output: "saved " + agenttools.Str(c.Args, "text")}, nil
}

// TestREQ_INT010_ReplayMakesTheSameToolCalls runs threads with a scripted
// model, real Guard decisions and approvals, then replays each from its
// recording: the same calls come out, and neither the model nor a tool runs.
func TestREQ_INT010_ReplayMakesTheSameToolCalls(t *testing.T) {
	f := newFixture(t)
	f.seedFinding()
	runs := 0
	f.extra = []agenttools.Tool{noteTool{&runs}}
	model := &mt.Model{Script: mt.Replies(
		mt.JSON([]string{"Look", "Fix"}, 1, "Looking.", false, mt.Call("note", map[string]any{"text": "one", "n": 1.5}), mt.Call("no_such_tool", nil)),
		mt.JSON(nil, 1, "One failed.", false, mt.Call("note", map[string]any{"text": "bad"}), mt.Call("note", map[string]any{"text": "key AKIAIOSFODNN7EXAMPLE"})),
		mt.JSON(nil, 2, "Asking.", false, mt.Call("propose_fix", map[string]any{"id": "KST-1"})),
		mt.JSON(nil, 2, "Not allowed, so I stop here.", true),
		// A second message starts another turn.
		mt.JSON(nil, 2, "Trying once more.", false, mt.Call("propose_fix", map[string]any{"id": "KST-1"})),
		"All done, in plain words.",
	)}
	e := f.engine(model)
	id, err := e.Start(f.ctx, f.spec("look around", autonomy.AskFirst))
	must(t, err)
	_, err = f.appr.Decide(f.ctx, pendingApproval(t, f).ID, approvals.Decision{By: "ana"})
	must(t, err)
	wait(t, e, id, 10*time.Second)
	_, err = e.Send(f.ctx, id, "please try the fix again")
	must(t, err)
	_, err = f.appr.Decide(f.ctx, pendingApproval(t, f).ID, approvals.Decision{Approve: true, By: "ana"})
	must(t, err)
	wait(t, e, id, 10*time.Second)

	made := calls(t, f, id)
	if len(made) != 6 {
		t.Fatalf("the thread made %d calls, want 6", len(made))
	}
	asked, ran, fixed := len(model.Requests()), runs, f.fixCalls.Load()

	rep, err := missions.Replay(f.ctx, f.rec, id)
	must(t, err)
	if !rep.Same || len(rep.Differences) != 0 || rep.Answers != 6 || len(rep.Calls) != len(made) {
		b, _ := json.MarshalIndent(rep, "", " ")
		t.Fatalf("replay differs: %s", b)
	}
	for i, c := range rep.Calls {
		want, _ := json.Marshal(made[i].Args)
		got, _ := json.Marshal(c.Args)
		if len(c.Args)+len(made[i].Args) == 0 {
			got = want // stored without arguments either way
		}
		if c.Tool != made[i].Tool || string(got) != string(want) || c.Decision != made[i].GuardDecision || c.State != made[i].State {
			t.Errorf("call %d = %+v, want %s %s %s %s", i+1, c, made[i].Tool, want, made[i].GuardDecision, made[i].State)
		}
	}
	if len(model.Requests()) != asked || runs != ran || f.fixCalls.Load() != fixed {
		t.Error("the replay asked the model or ran a tool")
	}
	recs, err := f.rec.Records(f.ctx, id)
	must(t, err)
	for _, r := range recs {
		if strings.Contains(string(r.Data), "AKIAIOSFODNN7EXAMPLE") {
			t.Error("a key is in the recorded answers")
		}
	}
	// Twice gives the same again.
	again, err := missions.Replay(f.ctx, f.rec, id)
	must(t, err)
	a, _ := json.Marshal(rep)
	b, _ := json.Marshal(again)
	if string(a) != string(b) {
		t.Error("two replays of one recording differ")
	}
}

// A stopped thread and one that ran out of budget replay up to where they
// ended; a recording without answers or with a changed entry does not.
func TestREQ_INT010_ReplayEndsWhereTheThreadEnded(t *testing.T) {
	f := newFixture(t)
	runs := 0
	f.extra = []agenttools.Tool{noteTool{&runs}, slowTool{make(chan struct{})}}
	f.budget = missions.Budget{MaxToolCalls: 3}
	n := func(s string) map[string]any { return mt.Call("note", map[string]any{"text": s}) }
	e := f.engine(&mt.Model{Script: mt.Replies(mt.JSON(nil, 1, "", false, n("a"), n("b")), mt.JSON(nil, 1, "", false, n("c"), n("d")))})
	id, err := e.Start(f.ctx, f.spec("write notes", autonomy.AskFirst))
	must(t, err)
	if d := wait(t, e, id, 10*time.Second); d.Error == nil || d.Error.Code != "budget_exceeded" {
		t.Fatalf("thread ended with %+v", d.Error)
	}
	rep, err := missions.Replay(f.ctx, f.rec, id)
	must(t, err)
	if !rep.Same || len(rep.Calls) != 3 {
		t.Fatalf("budget: %+v", rep)
	}

	e = f.engine(&mt.Model{Script: mt.Replies(mt.JSON(nil, 1, "", false, mt.Call("slow_check", nil), n("never")))})
	id, err = e.Start(f.ctx, f.spec("be slow", autonomy.AskFirst))
	must(t, err)
	waitFor(t, 5*time.Second, "the slow call", func() bool { cs := calls(t, f, id); return len(cs) == 1 && cs[0].State == missions.CallRunning })
	must(t, e.Stop(id))
	rep, err = missions.Replay(f.ctx, f.rec, id)
	must(t, err)
	if !rep.Same || len(rep.Calls) != 1 || rep.Calls[0].State != missions.CallStopped {
		t.Fatalf("stopped: %+v", rep)
	}

	_, err = f.rec.StartSession(f.ctx, recorder.SessionStart{ID: "old", Agent: missions.AgentName, Source: "autonomy"})
	must(t, err)
	if _, err := missions.Replay(f.ctx, f.rec, "old"); !errors.Is(err, missions.ErrNoRecording) {
		t.Errorf("replay without answers: %v", err)
	}
	if _, err := f.db.ExecContext(f.ctx, `UPDATE guard_records SET data=replace(data,'"a"','"z"') WHERE session_id=? AND kind='model'`, id); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.ExecContext(f.ctx, `UPDATE guard_records SET tool='x' WHERE session_id=? AND kind='call'`, id); err != nil {
		t.Fatal(err)
	}
	if _, err := missions.Replay(f.ctx, f.rec, id); err == nil {
		t.Error("a changed recording was replayed")
	}
}
