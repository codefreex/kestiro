// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/guard/recorder"
	"github.com/codefreex/kestiro/pkg/missions"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/rewind"
)

// Session replay (GRD-009, INT-010): a recorded session step by step, with
// what each step changed, and a thread's run repeated from its recording.
// Everything comes from what was recorded; no tool and no model is called.

// SessionStep is one action of an agent, or one answer of its AI model.
type SessionStep struct {
	Seq            int64               `json:"seq"`
	TS             time.Time           `json:"ts"`
	Kind           string              `json:"kind"` // action, answer
	Tool           string              `json:"tool,omitempty"`
	Server         string              `json:"server,omitempty"`
	Model          string              `json:"model,omitempty"`
	Answer         string              `json:"answer,omitempty"`
	Decision       string              `json:"decision,omitempty"`
	RuleID         string              `json:"rule_id,omitempty"`
	Reason         string              `json:"reason,omitempty"`
	ApprovalID     string              `json:"approval_id,omitempty"`
	ArgsRedacted   map[string]any      `json:"args_redacted,omitempty"`
	ResultRedacted map[string]any      `json:"result_redacted,omitempty"`
	LatencyMS      float64             `json:"latency_ms"`
	CostUSD        *float64            `json:"cost_usd,omitempty"`
	Changes        []SessionStepChange `json:"changes"`
}

// SessionStepChange is one thing a step changed. Before and After are
// masked.
type SessionStepChange struct {
	Kind   string `json:"kind"` // file, row, table, record
	Name   string `json:"name"`
	Key    string `json:"key,omitempty"`
	Action string `json:"action"` // created, changed, deleted
	Before string `json:"before,omitempty"`
	After  string `json:"after,omitempty"`
	Line   int    `json:"line,omitempty"`
	Note   string `json:"note,omitempty"`
	// Source is the database or store a row belongs to.
	Source string `json:"source,omitempty"`
}

// SessionSteps is a session, step by step.
type SessionSteps struct {
	SessionID string        `json:"session_id"`
	Steps     []SessionStep `json:"steps"`
	// Replayable is true when the answers of the AI model were recorded, so
	// the run can be repeated from the recording.
	Replayable bool `json:"replayable"`
	// Notes say what could not be shown.
	Notes []string `json:"notes"`
}

const maxSessionSteps = 5000

// mountSessions registers session replay. routes() calls it once.
func (s *Server) mountSessions(mux *http.ServeMux) {
	const v = "/api/v1"
	mux.HandleFunc("GET "+v+"/guard/sessions/{session_id}/steps", s.hSessionSteps)
	mux.HandleFunc("POST "+v+"/guard/sessions/{session_id}/repeat", s.hRepeatSession)
}

// GET /guard/sessions/{session_id}/steps
func (s *Server) hSessionSteps(w http.ResponseWriter, r *http.Request) {
	ss, err := s.rec.Session(r.Context(), r.PathValue("session_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	recs, err := s.rec.Records(r.Context(), ss.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := SessionSteps{SessionID: ss.ID, Steps: sessionSteps(recs), Notes: []string{}}
	for _, st := range out.Steps {
		out.Replayable = out.Replayable || st.Kind == "answer" && ss.Agent == missions.AgentName
	}
	s.addRowChanges(r.Context(), ss.ID, &out)
	if n := len(out.Steps); n > maxSessionSteps {
		out.Steps = out.Steps[:maxSessionSteps]
		out.Notes = append(out.Notes, fmt.Sprintf("This session has %d steps; the first %d are shown.", n, maxSessionSteps))
	}
	writeJSON(w, http.StatusOK, out)
}

// stepArgs is what the agent asked for. A coding agent's action is recorded
// with what Guard worked out about it; that is on the full list of calls.
func stepArgs(raw json.RawMessage) map[string]any {
	m := rawObject(raw)
	if in, ok := m["input"].(map[string]any); ok && m["agent_tool"] != nil {
		return in
	}
	return m
}

// sessionSteps joins results that were recorded on their own to their
// action.
func sessionSteps(recs []recorder.Record) []SessionStep {
	steps := []SessionStep{}
	at := map[int64]int{}
	for _, rc := range recs {
		link := recorder.LinkOf(rc)
		switch rc.Kind {
		case recorder.KindCall:
			st := SessionStep{Seq: rc.Seq, TS: rc.Time.UTC(), Kind: "action", Tool: rc.Tool, Server: rc.Server, Decision: callDecision(rc), RuleID: rc.RuleID, Reason: rc.Reason,
				ArgsRedacted: stepArgs(rc.Args), ResultRedacted: rawObject(rc.Result), LatencyMS: float64(rc.LatencyUS) / 1000, Changes: stepChanges(link)}
			if rc.CostUSD > 0 {
				st.CostUSD = ptr(rc.CostUSD)
			}
			var data struct {
				ApprovalID string `json:"approval_id"`
			}
			_ = json.Unmarshal(rc.Data, &data)
			st.ApprovalID = data.ApprovalID
			at[rc.Seq] = len(steps)
			steps = append(steps, st)
		case recorder.KindResult:
			i, ok := at[link.CallSeq]
			if !ok {
				continue
			}
			if v := rawObject(rc.Result); v != nil {
				steps[i].ResultRedacted = v
			}
			steps[i].Changes = append(steps[i].Changes, stepChanges(link)...)
		case recorder.KindModel:
			a, ok := recorder.ModelAnswerOf(rc)
			if !ok {
				continue
			}
			st := SessionStep{Seq: rc.Seq, TS: rc.Time.UTC(), Kind: "answer", Model: a.Model, Answer: a.Text, Changes: []SessionStepChange{}}
			if a.CostUSD > 0 {
				st.CostUSD = ptr(a.CostUSD)
			}
			steps = append(steps, st)
		}
	}
	return steps
}

func stepChanges(l recorder.Link) []SessionStepChange {
	out := []SessionStepChange{}
	for _, c := range l.Changes {
		out = append(out, SessionStepChange{Kind: c.Kind, Name: c.Name, Key: c.Key, Action: c.Action, Before: c.Before, After: c.After, Line: c.Line, Note: c.Note})
	}
	return out
}

// linkedResults finds the results that were recorded on their own, by the
// number of their action.
func linkedResults(recs []recorder.Record) map[int64]map[string]any {
	out := map[int64]map[string]any{}
	for _, rc := range recs {
		if rc.Kind == recorder.KindResult {
			if v := rawObject(rc.Result); v != nil {
				out[recorder.LinkOf(rc).CallSeq] = v
			}
		}
	}
	return out
}

// addRowChanges adds the database rows and store records the session
// changed, from the change history Recovery keeps, to the step that ran at
// that time.
func (s *Server) addRowChanges(ctx context.Context, id string, out *SessionSteps) {
	if len(out.Steps) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, ps, lost, err := s.openPlaces(ctx, "")
	if err != nil {
		out.Notes = append(out.Notes, "Database changes could not be read.")
		return
	}
	defer closePlaces(ps)
	for _, name := range sortedNames(lost) {
		out.Notes = append(out.Notes, "Changes in "+name+" are not shown. "+lost[name])
	}
	for _, p := range ps {
		var cs []rewind.Change
		var err error
		if p.db != nil {
			cs, err = p.db.Changes(ctx, rewind.ChangeFilter{Sessions: []string{id}, Limit: 2000})
		} else {
			cs, err = p.store.Changes(ctx, rewind.StoreChangeFilter{Sessions: []string{id}})
		}
		if errors.Is(err, rewind.ErrNotCaptured) {
			continue
		}
		if err != nil {
			out.Notes = append(out.Notes, "Changes in "+p.name+" could not be read.")
			continue
		}
		for _, c := range cs {
			i := stepAt(out.Steps, c.CommittedAt)
			out.Steps[i].Changes = append(out.Steps[i].Changes, rowChange(p, c))
		}
	}
}

// changedSessions remembers for a moment which sessions changed data, so a
// list that refreshes does not open every database each time.
type changedSessions struct {
	mu sync.Mutex
	at time.Time
	is map[string]*bool
}

// sessionsWithChanges says which sessions have changes in a connected
// database or store that Recovery could still put back.
func (s *Server) sessionsWithChanges(ctx context.Context) map[string]*bool {
	s.changed.mu.Lock()
	defer s.changed.mu.Unlock()
	if s.changed.is != nil && time.Since(s.changed.at) < 10*time.Second {
		return s.changed.is
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out := map[string]*bool{}
	_, ps, _, err := s.openPlaces(ctx, "")
	if err != nil {
		return out
	}
	defer closePlaces(ps)
	for _, p := range ps {
		list, err := p.sessions(ctx, time.Time{})
		if err != nil {
			continue
		}
		for _, x := range list {
			if x.RecoveryID == "" && x.Changes+int64(x.Schema) > 0 || x.NewChanges > 0 {
				out[x.SessionID] = ptr(true)
			}
		}
	}
	s.changed.at, s.changed.is = time.Now(), out
	return out
}

// stepAt is the last action that started before a change was saved.
func stepAt(steps []SessionStep, t time.Time) int {
	found := -1
	for i, st := range steps {
		if st.Kind != "action" {
			continue
		}
		if found < 0 || !st.TS.After(t) {
			found = i
		}
	}
	return max(found, 0)
}

func rowChange(p *place, c rewind.Change) SessionStepChange {
	out := SessionStepChange{Kind: "row", Name: c.Table, Key: rowText(c.Key, nil), Source: p.name}
	if p.store != nil {
		out.Kind = "record"
	}
	switch c.Op {
	case rewind.OpInsert:
		out.Action, out.After = recorder.Created, rowLines(c.After, nil)
	case rewind.OpDelete:
		out.Action, out.Before = recorder.Deleted, rowLines(c.Before, nil)
	default:
		// Only the columns that changed.
		same := map[string]bool{}
		for k, v := range c.Before {
			if after, ok := c.After[k]; ok && fmt.Sprint(after) == fmt.Sprint(v) {
				same[k] = true
			}
		}
		out.Action, out.Before, out.After = recorder.Changed, rowLines(c.Before, same), rowLines(c.After, same)
	}
	return out
}

func rowNames(r rewind.Row, skip map[string]bool) []string {
	var names []string
	for k := range r {
		if !skip[k] {
			names = append(names, k)
		}
	}
	sort.Strings(names)
	return names
}

func rowValue(v any) string {
	text, ok := v.(string)
	if !ok {
		b, _ := json.Marshal(v)
		text = string(b)
	}
	if len(text) > 2000 {
		text = text[:2000] + "..."
	}
	return strings.ReplaceAll(redact.String(text), "\n", " ")
}

func rowLines(r rewind.Row, skip map[string]bool) string {
	var b strings.Builder
	for _, k := range rowNames(r, skip) {
		fmt.Fprintf(&b, "%s: %s\n", k, rowValue(r[k]))
	}
	return b.String()
}

func rowText(r rewind.Row, skip map[string]bool) string {
	var parts []string
	for _, k := range rowNames(r, skip) {
		parts = append(parts, k+" "+rowValue(r[k]))
	}
	return strings.Join(parts, ", ")
}

func sortedNames(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// POST /guard/sessions/{session_id}/repeat
func (s *Server) hRepeatSession(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("session_id")
	rep, err := s.rec.Verify(r.Context(), id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !rep.OK {
		writeProblem(w, r, problemf("conflict", "This session's record was changed after it was written, so it is not replayed."))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	out, err := missions.Replay(ctx, s.rec, id)
	if errors.Is(err, missions.ErrNoRecording) {
		writeProblem(w, r, problemf("conflict", "This session has no recorded AI answers, so its run cannot be repeated. Its steps can still be read one by one."))
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.audit(r, "guard.repeat", "Repeated the run of session "+id+" from its recording", map[string]any{"same": out.Same})
	writeJSON(w, http.StatusOK, out)
}
