// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/guard/recorder"
	"github.com/codefreex/kestiro/pkg/missions"
)

func appendRecord(t *testing.T, r *recorder.Recorder, rec recorder.Record) recorder.Record {
	t.Helper()
	out, err := r.Append(context.Background(), rec)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestREQ_GRD009_SessionStepsShowWhatEachStepChanged serves a session with
// a file change a hook recorded after the action, and the rows an agent
// really changed in a captured database.
func TestREQ_GRD009_SessionStepsShowWhatEachStepChanged(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	rec := recorder.New(e.db)
	id := e.seedCapture()
	if _, err := rec.StartSession(ctx, recorder.SessionStart{ID: id, Agent: "claude-code", Source: "hooks"}); err != nil {
		t.Fatal(err)
	}
	// The database was changed a moment ago: before the edit, after the query.
	now := time.Now().UTC()
	appendRecord(t, rec, recorder.Record{SessionID: id, Time: now.Add(-time.Hour), Tool: "sql.query", Args: json.RawMessage(`{"q":"update"}`), Decision: "allow"})
	edit := appendRecord(t, rec, recorder.Record{SessionID: id, Time: now.Add(time.Hour), Tool: "file.write", Args: json.RawMessage(`{"path":"app.py"}`), Decision: "allow"})
	link, _ := json.Marshal(recorder.Link{CallSeq: edit.Seq, Changes: []recorder.Change{{Kind: "file", Name: "app.py", Action: recorder.Changed, Before: "a\n", After: "b\n", Line: 4}}})
	appendRecord(t, rec, recorder.Record{SessionID: id, Kind: recorder.KindResult, Tool: "file.write", Result: json.RawMessage(`{"ok":true}`), Data: link})
	appendRecord(t, rec, recorder.Record{SessionID: id, Tool: "shell", Args: json.RawMessage(`{"command":"rm -rf /"}`), Decision: "deny", Reason: "Deletes the disk."})

	var got SessionSteps
	r := e.get("/api/v1/guard/sessions/" + id + "/steps")
	r.json(t, &got)
	if len(got.Steps) != 3 || got.Replayable || len(got.Notes) != 0 {
		t.Fatalf("steps = %s", r.body)
	}
	rows := got.Steps[0].Changes
	if len(rows) != 4 {
		t.Fatalf("the query shows %d row changes, want 3 updates and 1 deletion: %s", len(rows), r.body)
	}
	first := rows[0]
	if first.Kind != "row" || first.Source != "shop" || first.Key != "id 1" || first.Action != "changed" ||
		!strings.Contains(first.Before, "status: pending") || !strings.Contains(first.After, "status: cancelled") || strings.Contains(first.After, "currency") {
		t.Errorf("first row = %+v", first)
	}
	if last := rows[3]; last.Action != "deleted" || last.Key != "id 3" || last.After != "" {
		t.Errorf("last row = %+v", last)
	}
	w := got.Steps[1]
	if w.ResultRedacted["ok"] != true || len(w.Changes) != 1 || w.Changes[0].Line != 4 || w.Changes[0].After != "b\n" {
		t.Errorf("edit = %+v", w)
	}
	if s := got.Steps[2]; s.Decision != "denied" || len(s.Changes) != 0 {
		t.Errorf("refused step = %+v", s)
	}
	// The plain list of calls shows the later result too.
	var calls Page[GuardCall]
	e.get("/api/v1/guard/sessions/"+id+"/calls").json(t, &calls)
	if len(calls.Items) != 3 || calls.Items[1].ResultRedacted["ok"] != true {
		t.Errorf("calls = %+v", calls.Items)
	}
	// Its data can still be put back, so the page offers to undo it.
	var d GuardSessionDetail
	e.get("/api/v1/guard/sessions/"+id).json(t, &d)
	if d.ChangedData == nil || !*d.ChangedData {
		t.Error("the session is not marked as one that changed data")
	}
	if r := e.get("/api/v1/guard/sessions/nope/steps"); r.StatusCode != 404 {
		t.Errorf("unknown session: %d", r.StatusCode)
	}
}

// TestREQ_INT010_ThreadRunRepeatedFromItsRecording repeats a recorded
// thread over the API; a session without answers is refused.
func TestREQ_INT010_ThreadRunRepeatedFromItsRecording(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	rec := recorder.New(e.db)
	for _, id := range []string{"thr_a", "plain"} {
		if _, err := rec.StartSession(ctx, recorder.SessionStart{ID: id, Agent: missions.AgentName, Source: "autonomy"}); err != nil {
			t.Fatal(err)
		}
	}
	say := func(a recorder.ModelAnswer) {
		t.Helper()
		a.Model = "test:model"
		if err := rec.AppendModel(ctx, "thr_a", a); err != nil {
			t.Fatal(err)
		}
	}
	say(recorder.ModelAnswer{Turn: 2, Heard: []string{"Task from the person:\nlook"}, Text: `{"tool_calls":[{"tool":"scan","args":{"kinds":["code"]}}]}`, CallsLeft: 5})
	appendRecord(t, rec, recorder.Record{SessionID: "thr_a", Tool: "scan", Args: json.RawMessage(`{"kinds":["code"]}`), Result: json.RawMessage(`{"state":"done","output":"nothing"}`), Decision: "allowed"})
	say(recorder.ModelAnswer{Turn: 2, Text: `{"say":"Nothing found.","done":true}`})

	var steps SessionSteps
	e.get("/api/v1/guard/sessions/thr_a/steps").json(t, &steps)
	if !steps.Replayable || len(steps.Steps) != 3 || steps.Steps[0].Kind != "answer" || steps.Steps[1].Kind != "action" {
		t.Fatalf("steps = %+v", steps)
	}
	var got missions.ReplayReport
	r := e.send("POST", "/api/v1/guard/sessions/thr_a/repeat", nil)
	r.json(t, &got)
	if r.StatusCode != 200 || !got.Same || len(got.Calls) != 1 || got.Calls[0].Tool != "scan" {
		t.Errorf("repeat: %d %s", r.StatusCode, r.body)
	}
	if r := e.send("POST", "/api/v1/guard/sessions/plain/repeat", nil); r.StatusCode != 409 {
		t.Errorf("no recording: %d %s", r.StatusCode, r.body)
	}
	if _, err := e.db.ExecContext(ctx, `UPDATE guard_records SET tool='x' WHERE session_id='thr_a' AND seq=2`); err != nil {
		t.Fatal(err)
	}
	if r := e.send("POST", "/api/v1/guard/sessions/thr_a/repeat", nil); r.StatusCode != 409 {
		t.Errorf("changed recording: %d %s", r.StatusCode, r.body)
	}
}

func TestSessions_GoTypesMatchConsoleTypes(t *testing.T) {
	fields, bases := tsInterfaces(t)
	for name, v := range map[string]any{"SessionSteps": SessionSteps{}, "SessionStep": SessionStep{}, "SessionStepChange": SessionStepChange{},
		"RepeatResult": missions.ReplayReport{}, "RepeatCall": missions.ReplayCall{}, "RepeatDifference": missions.ReplayDifference{}} {
		if _, ok := fields[name]; !ok {
			t.Errorf("types.ts has no interface %s", name)
			continue
		}
		for _, msg := range compareShapes(name, tsFields(name, fields, bases), goFields(reflect.TypeOf(v)), false) {
			t.Error(msg)
		}
	}
}
