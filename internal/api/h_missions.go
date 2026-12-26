// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/assets"
	"github.com/codefreex/kestiro/pkg/autonomy"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/missions"
	"github.com/codefreex/kestiro/pkg/router"
)

func findingsFilter(projectID string) findings.Filter {
	return findings.Filter{ProjectID: projectID, Statuses: []core.FindingStatus{core.StatusOpen, core.StatusFixing}, Limit: 500}
}

func (m *missionsAPI) fail(w http.ResponseWriter, r *http.Request, err error) {
	if p := missionProblem(err); p != nil {
		writeProblem(w, r, p)
		return
	}
	m.s.fail(w, r, err)
}

// GET /threads
func (m *missionsAPI) hList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := missions.Filter{ProjectID: q.Get("project_id")}
	if st := q.Get("status"); st != "" {
		switch missions.Status(st) {
		case missions.StatusQueued, missions.StatusRunning, missions.StatusWaiting, missions.StatusFinished, missions.StatusFailed, missions.StatusStopped:
			f.Status = missions.Status(st)
		default:
			writeProblem(w, r, invalidField("status", "Use queued, running, waiting_for_approval, finished, failed or stopped."))
			return
		}
	}
	list, err := m.st.List(r.Context(), f)
	if err != nil {
		m.fail(w, r, err)
		return
	}
	listPage(w, r, list, true)
}

// POST /threads
func (m *missionsAPI) hStart(w http.ResponseWriter, r *http.Request) {
	var body StartMissionRequest
	if p := decode(r, &body, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	var errs []FieldError
	prompt := strings.TrimSpace(body.Prompt)
	switch {
	case prompt == "":
		errs = append(errs, FieldError{Field: "prompt", Message: "Say what Kestiro should do."})
	case len([]rune(prompt)) > 20000:
		errs = append(errs, FieldError{Field: "prompt", Message: "Keep the message under 20,000 characters."})
	}
	if strings.TrimSpace(body.Scope.ProjectID) == "" {
		errs = append(errs, FieldError{Field: "scope.project_id", Message: "Choose a project."})
	}
	level := autonomy.Suggest
	if body.MaxLevel != nil {
		if *body.MaxLevel < 0 || *body.MaxLevel > 4 {
			errs = append(errs, FieldError{Field: "max_level", Message: "Choose Watch only, Suggest, Ask first, Act and tell me or Fully automatic."})
		} else {
			level = autonomy.Level(*body.MaxLevel)
		}
	}
	env := assets.Env(body.Scope.Environment)
	switch env {
	case "", assets.EnvLab, assets.EnvStaging, assets.EnvProduction:
	default:
		errs = append(errs, FieldError{Field: "scope.environment", Message: "Use lab, staging or production."})
	}
	if body.Model != "" {
		if _, err := router.ParseRef(body.Model); err != nil {
			errs = append(errs, FieldError{Field: "model", Message: "Write the model as provider:model."})
		}
	}
	var bud missions.Budget
	if b := body.Budget; b != nil {
		if b.MaxUSD < 0 || b.MaxTurns < 0 || b.MaxToolCalls < 0 || b.MaxDurationS < 0 {
			errs = append(errs, FieldError{Field: "budget", Message: "Budget caps cannot be negative."})
		}
		bud = missions.Budget{MaxUSD: b.MaxUSD, MaxTurns: b.MaxTurns, MaxToolCalls: b.MaxToolCalls, MaxDuration: time.Duration(b.MaxDurationS) * time.Second}
	}
	if len(errs) > 0 {
		p := problemf("invalid", "%s", errs[0].Message)
		p.Errors = errs
		writeProblem(w, r, p)
		return
	}
	// Where it runs is decided before anything else happens, so no code
	// leaves this computer for a place that cannot take the thread.
	if p := m.checkRunsOn(r.Context(), body.RunsOn, body.Scope.ProjectID); p != nil {
		writeProblem(w, r, p)
		return
	}
	note, pins, cp := m.threadContext(r.Context(), body.Scope.ProjectID, body.Context, false)
	if cp != nil {
		writeProblem(w, r, cp)
		return
	}
	prompt += note
	pol := missions.PolicyRef{ID: "local"}
	if body.Policy != nil && strings.TrimSpace(body.Policy.ID) != "" {
		pol = missions.PolicyRef{ID: body.Policy.ID, Version: body.Policy.Version}
	}
	spec := missions.Spec{
		Prompt: prompt, Ceiling: level, Budget: bud, GuardPolicy: pol,
		Scope:   missions.Scope{ProjectID: body.Scope.ProjectID, Paths: body.Scope.Paths, AssetIDs: body.Scope.AssetIDs, Environment: env},
		Trigger: missions.Trigger{Kind: missions.TriggerPerson, Actor: m.s.o.Actor},
	}
	for _, sk := range body.Skills {
		spec.Skills = append(spec.Skills, missions.SkillRef{ID: sk.ID, Version: sk.Version})
	}
	for _, pin := range pins {
		dup := false
		for _, sk := range spec.Skills {
			dup = dup || sk.ID == pin.ID
		}
		if !dup {
			spec.Skills = append(spec.Skills, pin)
		}
	}
	for _, ex := range body.Extensions {
		spec.Extensions = append(spec.Extensions, missions.ExtensionRef{ID: ex.ID, Version: ex.Version, Tools: ex.Tools})
	}
	if err := spec.Validate(); err != nil {
		m.fail(w, r, err)
		return
	}
	root, _, err := projectRoots{m.s}.Root(r.Context(), spec.Scope.ProjectID)
	if err != nil {
		writeProblem(w, r, invalidField("scope.project_id", "Choose a project that is on this computer."))
		return
	}
	// A thread needs a model before it starts.
	if _, err := m.model(r.Context(), body.Model); err != nil {
		writeProblem(w, r, problemf("engine_unavailable", "No AI model is connected. Connect one in Settings › Models."))
		return
	}
	m.ensureIndex(r.Context(), spec.Scope.ProjectID, root)
	id, err := m.eng.StartWith(r.Context(), spec, missions.RunOptions{Model: body.Model})
	if err != nil {
		m.fail(w, r, err)
		return
	}
	d, err := m.eng.Get(r.Context(), id)
	if err != nil {
		m.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusAccepted, d.Mission)
}

// GET /threads/{mission_id}
func (m *missionsAPI) hGet(w http.ResponseWriter, r *http.Request) {
	d, err := m.eng.Get(r.Context(), r.PathValue("thread_id"))
	if err != nil {
		m.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, d)
}

// POST /threads/{mission_id}/messages
func (m *missionsAPI) hMessage(w http.ResponseWriter, r *http.Request) {
	var body MissionMessageRequest
	if p := decode(r, &body, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	text := strings.TrimSpace(body.Text)
	if text == "" || len([]rune(text)) > 20000 {
		writeProblem(w, r, invalidField("text", "Write a message of 1 to 20,000 characters."))
		return
	}
	id := r.PathValue("thread_id")
	running := m.eng.Running(id)
	if !running || len(body.Context) > 0 {
		d, err := m.eng.Get(r.Context(), id)
		if err != nil {
			m.fail(w, r, err)
			return
		}
		// Files, findings and skills picked in the composer are checked
		// against the thread's project and added to the message.
		note, _, cp := m.threadContext(r.Context(), d.ProjectID, body.Context, true)
		if cp != nil {
			writeProblem(w, r, cp)
			return
		}
		text += note
		if !running {
			if root, _, err := (projectRoots{m.s}).Root(r.Context(), d.ProjectID); err == nil {
				m.ensureIndex(r.Context(), d.ProjectID, root)
			}
		}
	}
	t, err := m.eng.Send(r.Context(), id, text)
	if err != nil {
		m.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusAccepted, t)
}

// POST /threads/{mission_id}/stop
func (m *missionsAPI) hStop(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("thread_id")
	if err := m.eng.Stop(id); err != nil {
		m.fail(w, r, err)
		return
	}
	d, err := m.eng.Get(r.Context(), id)
	if err != nil {
		m.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, d.Mission)
}

// POST /threads/{mission_id}/retry
func (m *missionsAPI) hRetry(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("thread_id")
	if err := m.eng.Retry(r.Context(), id); err != nil {
		m.fail(w, r, err)
		return
	}
	d, err := m.eng.Get(r.Context(), id)
	if err != nil {
		m.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusAccepted, d.Mission)
}

// GET /threads/{mission_id}/stream
func (m *missionsAPI) hStream(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("thread_id")
	var after int64
	if v := strings.TrimSpace(r.Header.Get("Last-Event-ID")); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			writeProblem(w, r, invalidField("Last-Event-ID", "Last-Event-ID must be an event number."))
			return
		}
		after = n
	}
	replay, ch, cancel, err := m.eng.Subscribe(r.Context(), id, after)
	if err != nil {
		cancel()
		m.fail(w, r, err)
		return
	}
	defer cancel()
	fl, _ := w.(http.Flusher)
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	send := func(ev missions.Event) bool {
		b, err := json.Marshal(ev)
		if err != nil {
			return true
		}
		if _, err := fmt.Fprintf(w, "id: %d\ndata: %s\n\n", ev.Seq, b); err != nil {
			return false
		}
		if fl != nil {
			fl.Flush()
		}
		return true
	}
	for _, ev := range replay {
		if !send(ev) {
			return
		}
	}
	if fl != nil {
		fl.Flush()
	}
	ping := time.NewTicker(m.s.o.PingInterval)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-m.s.runCtx.Done():
			return
		case <-ping.C:
			if _, err := fmt.Fprint(w, ": ping\n\n"); err != nil {
				return
			}
			if fl != nil {
				fl.Flush()
			}
		case ev, ok := <-ch:
			if !ok {
				return
			}
			if !send(ev) {
				return
			}
		}
	}
}

// GET /threads/{mission_id}/events
func (m *missionsAPI) hEvents(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("thread_id")
	if _, err := m.eng.Get(r.Context(), id); err != nil {
		m.fail(w, r, err)
		return
	}
	var after int64
	if v := r.URL.Query().Get("after_seq"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			writeProblem(w, r, invalidField("after_seq", "after_seq must be a whole number."))
			return
		}
		after = n
	}
	evs, err := m.st.Events(r.Context(), id, after, 0)
	if err != nil {
		m.fail(w, r, err)
		return
	}
	listPage(w, r, evs, false)
}

// GET /threads/{mission_id}/tool-calls
func (m *missionsAPI) hToolCalls(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("thread_id")
	if _, err := m.eng.Get(r.Context(), id); err != nil {
		m.fail(w, r, err)
		return
	}
	cs, err := m.st.ToolCalls(r.Context(), id)
	if err != nil {
		m.fail(w, r, err)
		return
	}
	listPage(w, r, cs, false)
}
