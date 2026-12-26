// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/missions"
)

// ForkThreadRequest is the body of POST /threads/{thread_id}/fork.
type ForkThreadRequest struct {
	// TurnNo is the last turn the new thread keeps (a checkpoint).
	TurnNo int `json:"turn_no"`
}

// forkPrompt builds the new thread's first message from the person's own
// messages up to the checkpoint. Kestiro's earlier answers are left out on
// purpose: they can quote text read from files or tools, and the new
// thread must never take that as an instruction. Findings recorded so far
// are named by id only.
func forkPrompt(d *missions.Detail, upTo int) string {
	var b strings.Builder
	// The first line becomes the new thread's title.
	b.WriteString(strings.TrimSuffix(d.Title, "…"))
	b.WriteString(" (continued)\n\nCarried over from an earlier thread. My messages up to the point I picked, in order:\n")
	n := 0
	for _, t := range d.Turns {
		if t.No > upTo || t.Role != "person" {
			continue
		}
		// A thread a scheduled job, an event or a pull request started has
		// a first message built from text nobody here typed (titles, event
		// text, notes). It is never carried over as the person's words.
		if t.No == 1 && d.Trigger.Kind != "" && d.Trigger.Kind != missions.TriggerPerson {
			continue
		}
		n++
		fmt.Fprintf(&b, "%d. %s\n", n, strings.TrimSpace(t.Text))
	}
	if len(d.Findings) > 0 {
		ids := make([]string, 0, len(d.Findings))
		for _, f := range d.Findings {
			ids = append(ids, f.ID)
		}
		b.WriteString("Findings the earlier thread recorded: ")
		b.WriteString(strings.Join(ids, ", "))
		b.WriteString(".\n")
	}
	return b.String()
}

// POST /threads/{thread_id}/fork
func (m *missionsAPI) hFork(w http.ResponseWriter, r *http.Request) {
	var body ForkThreadRequest
	if p := decode(r, &body, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	d, err := m.eng.Get(r.Context(), r.PathValue("thread_id"))
	if err != nil {
		m.fail(w, r, err)
		return
	}
	found, person := false, false
	byPerson := d.Trigger.Kind == "" || d.Trigger.Kind == missions.TriggerPerson
	for _, t := range d.Turns {
		if t.No == body.TurnNo {
			found = true
		}
		if t.No <= body.TurnNo && t.Role == "person" && (byPerson || t.No > 1) {
			person = true
		}
	}
	if !found || !person {
		writeProblem(w, r, invalidField("turn_no", "Choose a point of this thread that comes after one of your messages."))
		return
	}
	// A fork runs where the original ran, or not at all: it never moves.
	if p := m.checkRunsOn(r.Context(), d.RunsOn, d.Scope.ProjectID); p != nil {
		writeProblem(w, r, p)
		return
	}
	root, _, err := projectRoots{m.s}.Root(r.Context(), d.Scope.ProjectID)
	if err != nil {
		writeProblem(w, r, invalidField("scope.project_id", "The thread's project is no longer on this computer."))
		return
	}
	if _, err := m.model(r.Context(), d.Model); err != nil {
		writeProblem(w, r, problemf("engine_unavailable", "No AI model is connected. Connect one in Settings › Models."))
		return
	}
	spec := missions.Spec{
		Prompt: forkPrompt(d, body.TurnNo), Ceiling: d.MaxLevel, GuardPolicy: d.GuardPolicy,
		Scope:  d.Scope,
		Skills: d.Skills,
		Budget: missions.Budget{MaxUSD: d.Budget.MaxUSD, MaxTurns: d.Budget.MaxTurns, MaxToolCalls: d.Budget.MaxToolCalls,
			MaxDuration: time.Duration(d.Budget.MaxDurationS) * time.Second},
		Trigger: missions.Trigger{Kind: missions.TriggerPerson, SourceID: d.ID, Actor: m.s.o.Actor},
	}
	spec.Extensions = append(spec.Extensions, d.Extensions...)
	if err := spec.Validate(); err != nil {
		m.fail(w, r, err)
		return
	}
	m.ensureIndex(r.Context(), spec.Scope.ProjectID, root)
	id, err := m.eng.StartWith(r.Context(), spec, missions.RunOptions{Model: d.Model})
	if err != nil {
		m.fail(w, r, err)
		return
	}
	nd, err := m.eng.Get(r.Context(), id)
	if err != nil {
		m.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusAccepted, nd.Mission)
}
