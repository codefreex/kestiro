// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package missions_test

import (
	"context"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/agenttools"
	"github.com/codefreex/kestiro/pkg/autonomy"
	"github.com/codefreex/kestiro/pkg/missions"
	mt "github.com/codefreex/kestiro/pkg/missions/missionstest"
)

// A thread's findings say which ones it saved (they were new because of it)
// and which it only looked at. Only saved ones count.
func TestThreads_FindingsSavedVersusReferenced(t *testing.T) {
	f := newFixture(t)
	scanThenVerify := mt.Replies(
		mt.JSON([]string{"Scan", "Reproduce"}, 1, "Scanning.", false, mt.Call("scan", nil)),
		mt.JSON(nil, 2, "Reproducing KST-1.", false, mt.Call("verify", map[string]any{"id": "KST-1"})),
		mt.JSON(nil, 0, "Done.", true),
	)
	e := f.engine(&mt.Model{Script: scanThenVerify})
	id, err := e.Start(f.ctx, f.spec("scan and verify", autonomy.AskFirst))
	must(t, err)
	d := wait(t, e, id, 5*time.Second)
	if len(d.Findings) != 3 {
		t.Fatalf("first thread findings = %+v", d.Findings)
	}
	for _, fr := range d.Findings {
		// KST-1 came back from verify as referenced; it stays saved.
		if fr.Relation != missions.RelationSaved {
			t.Errorf("first thread: %s is %q, want saved", fr.ID, fr.Relation)
		}
	}
	if d.FindingCounts != (missions.FindingCounts{Verified: 1, Likely: 1, Lead: 1}) {
		t.Errorf("first thread counts = %+v", d.FindingCounts)
	}

	// A second thread looks one up and scans again: nothing is new, so it
	// saved nothing and its counts stay at zero.
	lookAgain := mt.Replies(
		mt.JSON([]string{"Look", "Scan"}, 1, "Opening KST-2.", false, mt.Call("finding_show", map[string]any{"id": "KST-2"})),
		mt.JSON(nil, 2, "Scanning again.", false, mt.Call("scan", nil)),
		mt.JSON(nil, 0, "Done.", true),
	)
	e2 := f.engine(&mt.Model{Script: lookAgain})
	id2, err := e2.Start(f.ctx, f.spec("look at KST-2", autonomy.AskFirst))
	must(t, err)
	d2 := wait(t, e2, id2, 5*time.Second)
	if len(d2.Findings) != 3 {
		t.Fatalf("second thread findings = %+v", d2.Findings)
	}
	for _, fr := range d2.Findings {
		if fr.Relation != missions.RelationReferenced {
			t.Errorf("second thread: %s is %q, want referenced", fr.ID, fr.Relation)
		}
	}
	if d2.FindingCounts != (missions.FindingCounts{}) {
		t.Errorf("second thread counts = %+v, want none", d2.FindingCounts)
	}
	// The thread list carries the same counts.
	list, err := missions.NewStore(f.db).List(f.ctx, missions.Filter{})
	must(t, err)
	for _, m := range list {
		if m.ID == id2 && m.FindingCounts != (missions.FindingCounts{}) {
			t.Errorf("list counts for the second thread = %+v", m.FindingCounts)
		}
	}
	// The finding event carries the relation too.
	for _, ev := range events(t, f, id2) {
		if ev.Kind == missions.EvFinding && (ev.Finding == nil || ev.Finding.Relation != missions.RelationReferenced) {
			t.Errorf("finding event = %+v", ev.Finding)
		}
	}
}

// Each plan step ends in the state its actions earned: done when they ran,
// not_allowed when the automation level refused, failed when the action
// broke. The model saying "done" does not mark them all done.
func TestThreads_PlanStepsReportWhatReallyHappened(t *testing.T) {
	f := newFixture(t)
	f.seedFinding()
	script := mt.Replies(
		mt.JSON([]string{"List the findings", "Fix KST-1", "Run the extra check", "Write it up"}, 1, "Listing.", false,
			mt.Call("findings_query", nil)),
		mt.JSON(nil, 2, "Fixing KST-1.", false, mt.Call("propose_fix", map[string]any{"id": "KST-1"})),
		mt.JSON(nil, 3, "Running the extra check.", false, mt.Call("no_such_tool", nil)),
		mt.JSON(nil, 4, "Here is what I found.", true),
	)
	e := f.engine(&mt.Model{Script: script})
	// At Suggest the fix is only suggested: the call is refused.
	id, err := e.Start(f.ctx, f.spec("fix what you can", autonomy.Suggest))
	must(t, err)
	d := wait(t, e, id, 5*time.Second)
	if d.Status != missions.StatusFinished {
		t.Fatalf("status %s (%v)", d.Status, d.Error)
	}
	want := []string{missions.StepDone, missions.StepNotAllowed, missions.StepFailed, missions.StepDone}
	if len(d.Plan) != len(want) {
		t.Fatalf("plan = %+v", d.Plan)
	}
	cs := calls(t, f, id)
	byID := map[string]missions.ToolCall{}
	for _, c := range cs {
		byID[c.ID] = c
	}
	for i, p := range d.Plan {
		if p.State != want[i] {
			t.Errorf("step %d %q is %s, want %s", p.No, p.Text, p.State, want[i])
		}
		// Each step lists the actions it took; the last one is the plain-text step.
		if i < 3 && len(p.ToolCallIDs) != 1 {
			t.Errorf("step %d actions = %v", p.No, p.ToolCallIDs)
			continue
		}
		if i == 3 && len(p.ToolCallIDs) != 0 {
			t.Errorf("step 4 took no action, got %v", p.ToolCallIDs)
		}
		for _, cid := range p.ToolCallIDs {
			if _, ok := byID[cid]; !ok {
				t.Errorf("step %d names an unknown action %s", p.No, cid)
			}
		}
	}
	if c := byID[d.Plan[1].ToolCallIDs[0]]; c.Tool != "propose_fix" || c.State != missions.CallDenied {
		t.Errorf("step 2's action = %+v", c)
	}
	if f.fixCalls.Load() != 0 {
		t.Error("the fix ran at Suggest")
	}
	// The last plan event matches the stored plan.
	var last []missions.PlanStep
	for _, ev := range events(t, f, id) {
		if ev.Kind == missions.EvPlan {
			last = ev.Plan
		}
	}
	if len(last) != 4 || last[1].State != missions.StepNotAllowed || last[2].State != missions.StepFailed {
		t.Errorf("last plan event = %+v", last)
	}
}

// stopProbeTool runs until its thread is stopped.
type stopProbeTool struct{ started chan struct{} }

func (stopProbeTool) Spec() agenttools.Spec {
	return agenttools.Spec{Name: "slow_check", Description: "A check that takes a while.", Action: autonomy.ActScan, Verb: "Run a slow check"}
}

func (s stopProbeTool) Run(ctx context.Context, c agenttools.Call) (agenttools.Result, error) {
	close(s.started)
	<-ctx.Done()
	return agenttools.Result{}, ctx.Err()
}

// A step cut short by a stop ends stopped, and the steps after it are not
// claimed.
func TestThreads_PlanStepStoppedMidAction(t *testing.T) {
	f := newFixture(t)
	st := stopProbeTool{started: make(chan struct{})}
	f.extra = []agenttools.Tool{st}
	script := mt.Replies(
		mt.JSON([]string{"Run the slow check", "Report"}, 1, "Checking.", false, mt.Call("slow_check", nil)),
		mt.JSON(nil, 0, "Done.", true),
	)
	e := f.engine(&mt.Model{Script: script})
	id, err := e.Start(f.ctx, f.spec("run the slow check", autonomy.AskFirst))
	must(t, err)
	select {
	case <-st.started:
	case <-time.After(5 * time.Second):
		t.Fatal("the slow check never started")
	}
	must(t, e.Stop(id))
	d := wait(t, e, id, 5*time.Second)
	if d.Status != missions.StatusStopped {
		t.Fatalf("status %s", d.Status)
	}
	if len(d.Plan) != 2 || d.Plan[0].State != missions.StepStopped || d.Plan[1].State != missions.StepPending {
		t.Fatalf("plan = %+v", d.Plan)
	}
	if len(d.Plan[0].ToolCallIDs) != 1 {
		t.Fatalf("step 1 actions = %v", d.Plan[0].ToolCallIDs)
	}
	cs := calls(t, f, id)
	if len(cs) != 1 || cs[0].ID != d.Plan[0].ToolCallIDs[0] || cs[0].State != missions.CallStopped {
		t.Fatalf("calls = %+v", cs)
	}
}
