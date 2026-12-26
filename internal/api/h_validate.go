// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/codefreex/kestiro/internal/validation"
	"github.com/codefreex/kestiro/pkg/assets"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/notify"
	"github.com/codefreex/kestiro/pkg/shield"
	"github.com/codefreex/kestiro/pkg/validate"
)

// Types and handlers of docs/api/fragments/validate.openapi.yaml: the
// protection tests (EID-007) and the wrong-alarm limits (IRD-006).

// ProtectionTestPlace is a website or app of the person that may be tested.
type ProtectionTestPlace struct {
	AssetID    string `json:"asset_id"`
	Address    string `json:"address"`
	Production bool   `json:"production"`
}

// ProtectionTestOverview is GET /protection-tests.
type ProtectionTestOverview struct {
	Tests     []validate.Test       `json:"tests"`
	Places    []ProtectionTestPlace `json:"places"`
	Schedules []validate.Schedule   `json:"schedules"`
	Tools     []validate.Control    `json:"tools"`
}

// ProtectionTestRunList is GET /protection-tests/runs, without the results.
type ProtectionTestRunList struct {
	Items []validate.Run `json:"items"`
}

// PlanProtectionTestsRequest asks what would happen. Nothing is sent.
type PlanProtectionTestsRequest struct {
	Tests       []string `json:"tests,omitempty"`
	Web         string   `json:"web,omitempty"`
	WebLayer    string   `json:"web_layer,omitempty"`
	Production  bool     `json:"production,omitempty"`
	Destination string   `json:"destination,omitempty"`
	Tools       []string `json:"tools,omitempty"`
}

// RunProtectionTestsRequest runs a plan that the person saw.
type RunProtectionTestsRequest struct {
	PlanID string `json:"plan_id"`
}

// AddProtectionTestScheduleRequest repeats the tests of a plan.
type AddProtectionTestScheduleRequest struct {
	PlanID       string `json:"plan_id"`
	Name         string `json:"name"`
	EverySeconds int64  `json:"every_seconds"`
}

// AddProtectionTestToolRequest adds another security tool by its log file.
type AddProtectionTestToolRequest struct {
	Name         string   `json:"name"`
	LogPath      string   `json:"log_path"`
	StoppedWords []string `json:"stopped_words,omitempty"`
	Tests        []string `json:"tests,omitempty"`
}

// WrongAlarmOverview is GET /wrong-alarms.
type WrongAlarmOverview struct {
	Layers []validate.Standing `json:"layers"`
	Alarms []validate.Alarm    `json:"alarms"`
	Checks []validate.Revert   `json:"reverts"`
}

// MarkWrongAlarmRequest says that one record was a wrong alarm.
type MarkWrongAlarmRequest struct {
	Ref        string `json:"ref"`
	Note       string `json:"note,omitempty"`
	ApprovalID string `json:"approval_id,omitempty"`
}

// MarkedWrongAlarm is the answer to a mark.
type MarkedWrongAlarm struct {
	Layer  shield.Layer     `json:"layer"`
	Revert *validate.Revert `json:"revert,omitempty"`
}

// UnmarkWrongAlarmRequest takes a mark back.
type UnmarkWrongAlarmRequest struct {
	Ref string `json:"ref"`
}

// SetWrongAlarmLimitRequest sets the limit of one layer.
type SetWrongAlarmLimitRequest struct {
	On         bool    `json:"on"`
	Count      int     `json:"count"`
	Percent    float64 `json:"percent"`
	AtLeast    int     `json:"at_least"`
	Hours      int     `json:"hours"`
	Reason     string  `json:"reason,omitempty"`
	ApprovalID string  `json:"approval_id,omitempty"`
}

type validateAPI struct {
	s *Server
	e *validate.Engine
}

// mountValidate registers the routes and runs due schedules while the
// console is open.
func (s *Server) mountValidate(mux *http.ServeMux) {
	hub := s.alertHub()
	e, err := validation.New(validation.Setup{DB: s.o.DB, Home: s.o.Home, Actor: s.o.Actor, Version: core.Version, Kill: s.kill, Findings: s.fnd, Registry: s.assets, Guard: s.gpaths,
		Signer: func() (*evidence.Signer, error) { return evidence.LoadOrCreateSigner(keysDir(s.o.Home)) },
		Tell: validation.ToPeople(func(ctx context.Context, key string, ev notify.Event) (int, error) {
			ev.Link = hub.Page(ctx, ev.Link)
			return hub.Center().Publish(ctx, key, ev)
		})})
	if err != nil {
		s.logf("protection tests are not available: %v", err)
		return
	}
	a := &validateAPI{s: s, e: e}
	const v = "/api/v1"
	person := func(pattern string, f http.HandlerFunc) { mux.HandleFunc(pattern, s.personOnly(f)) }
	mux.HandleFunc("GET "+v+"/protection-tests", a.hOverview)
	mux.HandleFunc("GET "+v+"/protection-tests/runs", a.hRuns)
	mux.HandleFunc("GET "+v+"/protection-tests/runs/{test_run_id}", a.hRun)
	person("POST "+v+"/protection-tests/plans", a.hPlan)
	person("POST "+v+"/protection-tests/runs", a.hStart)
	person("POST "+v+"/protection-tests/schedules", a.hAddSchedule)
	person("DELETE "+v+"/protection-tests/schedules/{test_schedule_id}", a.hRemoveSchedule)
	person("POST "+v+"/protection-tests/tools", a.hAddTool)
	person("DELETE "+v+"/protection-tests/tools/{test_tool_id}", a.hRemoveTool)
	mux.HandleFunc("GET "+v+"/wrong-alarms", a.hWrongAlarms)
	person("POST "+v+"/wrong-alarms", a.hMark)
	person("POST "+v+"/wrong-alarms/unmark", a.hUnmark)
	person("PUT "+v+"/wrong-alarms/limits/{layer}", a.hSetLimit)

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		e.Loop(s.runCtx, 0, func(err error) { s.logf("protection tests: %v", err) })
	}()
}

func (a *validateAPI) fail(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, validate.ErrNotFound) {
		writeProblem(w, r, problemf("not_found", "Nothing was found with that id."))
		return
	}
	a.s.fail(w, r, err)
}

// webAddress is the full address of a registered website, or "" for anything
// that is not one. A registered name says nothing about http or https; then
// https is taken.
func webAddress(x assets.Asset) string {
	if x.Kind != assets.KindURL && x.Kind != assets.KindHost && x.Kind != assets.KindDomain || x.Host == "" {
		return ""
	}
	scheme := x.Scheme
	switch scheme {
	case "http", "https":
	case "", "wss":
		scheme = "https"
	case "ws":
		scheme = "http"
	default:
		return ""
	}
	return assets.Target{Scheme: scheme, Host: x.Host, Port: x.Port, Path: x.Path}.String()
}

func (a *validateAPI) hOverview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	out := ProtectionTestOverview{Tests: validate.Tests, Places: []ProtectionTestPlace{}, Schedules: []validate.Schedule{}, Tools: []validate.Control{}}
	all, err := a.s.assets.List(ctx)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	for _, x := range all {
		if !x.HasNetworkLocation() || x.StatusAt(a.s.now(), a.s.assets.MachineID) != assets.StatusVerified {
			continue
		}
		if addr := webAddress(x); addr != "" {
			out.Places = append(out.Places, ProtectionTestPlace{AssetID: x.ID, Address: addr, Production: x.Env == assets.EnvProduction})
		}
	}
	ss, err := a.e.Schedules(ctx)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	cs, err := a.e.Controls(ctx)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	out.Schedules, out.Tools = append(out.Schedules, ss...), append(out.Tools, cs...)
	writeJSON(w, http.StatusOK, out)
}

func (a *validateAPI) hRuns(w http.ResponseWriter, r *http.Request) {
	rs, err := a.e.Runs(r.Context(), 50)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	out := ProtectionTestRunList{Items: append([]validate.Run{}, rs...)}
	for i := range out.Items {
		out.Items[i].Results = []validate.Result{}
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *validateAPI) hRun(w http.ResponseWriter, r *http.Request) {
	run, err := a.e.RunByID(r.Context(), r.PathValue("test_run_id"))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if run.Results == nil {
		run.Results = []validate.Result{}
	}
	writeJSON(w, http.StatusOK, run)
}

func (a *validateAPI) hPlan(w http.ResponseWriter, r *http.Request) {
	var b PlanProtectionTestsRequest
	if p := decode(r, &b, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	pl, err := a.e.Plan(r.Context(), validate.Options{Tests: b.Tests, Web: b.Web, WebArea: b.WebLayer, Production: b.Production, Destination: b.Destination, Controls: b.Tools})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, pl)
}

func (a *validateAPI) hStart(w http.ResponseWriter, r *http.Request) {
	var b RunProtectionTestsRequest
	if p := decode(r, &b, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	s := a.s
	s.wg.Add(1)
	// The run goes on when the page is closed; closing the console ends it.
	run, err := a.e.Start(s.runCtx, b.PlanID, func(_ *validate.Run, err error) {
		defer s.wg.Done()
		if err != nil && s.runCtx.Err() == nil {
			s.logf("protection tests: %v", err)
		}
	})
	if err != nil {
		s.wg.Done()
		a.fail(w, r, err)
		return
	}
	if run.Results == nil {
		run.Results = []validate.Result{}
	}
	s.audit(r, "protection_tests.run", "Started protection tests "+run.ID, map[string]any{"plan": b.PlanID})
	writeJSON(w, http.StatusAccepted, run)
}

func (a *validateAPI) hAddSchedule(w http.ResponseWriter, r *http.Request) {
	var b AddProtectionTestScheduleRequest
	if p := decode(r, &b, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	if b.EverySeconds < 0 || b.EverySeconds > int64(400*24*time.Hour/time.Second) {
		writeProblem(w, r, invalidField("every_seconds", "Choose a time from 15 minutes to 31 days."))
		return
	}
	sc, err := a.e.AddSchedule(r.Context(), b.Name, b.PlanID, time.Duration(b.EverySeconds)*time.Second)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.s.audit(r, "protection_tests.schedule_add", "Protection tests repeat: "+sc.Name, map[string]any{"schedule": sc.ID, "every_seconds": sc.EveryS})
	writeJSON(w, http.StatusCreated, sc)
}

func (a *validateAPI) hRemoveSchedule(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("test_schedule_id")
	if err := a.e.RemoveSchedule(r.Context(), id); err != nil {
		a.fail(w, r, err)
		return
	}
	a.s.audit(r, "protection_tests.schedule_remove", "Removed a schedule of protection tests", map[string]any{"schedule": id})
	w.WriteHeader(http.StatusNoContent)
}

func (a *validateAPI) hAddTool(w http.ResponseWriter, r *http.Request) {
	var b AddProtectionTestToolRequest
	if p := decode(r, &b, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	c, err := a.e.AddControl(r.Context(), validate.Control{Name: b.Name, LogPath: b.LogPath, StoppedWords: b.StoppedWords, Tests: b.Tests})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.s.audit(r, "protection_tests.tool_add", "Added a security tool to the protection tests: "+c.Name, map[string]any{"tool": c.ID})
	writeJSON(w, http.StatusCreated, c)
}

func (a *validateAPI) hRemoveTool(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("test_tool_id")
	if err := a.e.RemoveControl(r.Context(), id); err != nil {
		a.fail(w, r, err)
		return
	}
	a.s.audit(r, "protection_tests.tool_remove", "Removed a security tool from the protection tests", map[string]any{"tool": id})
	w.WriteHeader(http.StatusNoContent)
}

func (a *validateAPI) hWrongAlarms(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	ls, err := a.e.Limits(ctx)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	as, err := a.e.Alarms(ctx, 100)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	out := WrongAlarmOverview{Layers: append([]validate.Standing{}, ls...), Alarms: append([]validate.Alarm{}, as...), Checks: []validate.Revert{}}
	for _, l := range ls {
		rs, err := a.e.Reverts(ctx, l.Layer, 20)
		if err != nil {
			a.fail(w, r, err)
			return
		}
		out.Checks = append(out.Checks, rs...)
	}
	slices.SortFunc(out.Checks, func(x, y validate.Revert) int { return y.At.Compare(x.At) })
	writeJSON(w, http.StatusOK, out)
}

// hMark counts a wrong alarm. When this one sets the layer back to record
// only, the person confirms it on their device, like every other change that
// protects less: a program that reached the console could otherwise mark
// its own way out, also by sending many marks at the same moment.
func (a *validateAPI) hMark(w http.ResponseWriter, r *http.Request) {
	var b MarkWrongAlarmRequest
	if p := decode(r, &b, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	ctx := r.Context()
	l, st, err := a.e.TryMarkWrong(ctx, b.Ref, b.Note)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	var rv *validate.Revert
	if st != nil {
		if !a.s.lowers(w, r, "Count this wrong alarm. It reaches the limit, so "+st.Name+" will only record attacks from now on", "wrong alarm", b.ApprovalID, b.Ref) {
			return
		}
		if l, rv, err = a.e.MarkWrong(ctx, b.Ref, b.Note); err != nil {
			a.fail(w, r, err)
			return
		}
	}
	a.s.audit(r, "wrong_alarm.mark", "Marked a wrong alarm", map[string]any{"record": b.Ref, "layer": l, "back_to_record_only": rv != nil})
	writeJSON(w, http.StatusOK, MarkedWrongAlarm{Layer: l, Revert: rv})
}

func (a *validateAPI) hUnmark(w http.ResponseWriter, r *http.Request) {
	var b UnmarkWrongAlarmRequest
	if p := decode(r, &b, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	if err := a.e.UnmarkWrong(r.Context(), b.Ref); err != nil {
		a.fail(w, r, err)
		return
	}
	a.s.audit(r, "wrong_alarm.unmark", "Took a wrong-alarm mark back", map[string]any{"record": b.Ref})
	w.WriteHeader(http.StatusNoContent)
}

func (a *validateAPI) hSetLimit(w http.ResponseWriter, r *http.Request) {
	var b SetWrongAlarmLimitRequest
	if p := decode(r, &b, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	ctx := r.Context()
	id := shield.Layer(r.PathValue("layer"))
	was, ok, err := a.standing(ctx, id)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if !ok {
		writeProblem(w, r, problemf("not_found", "There is no such protection layer."))
		return
	}
	now := was.Limit
	now.On, now.Count, now.Percent, now.AtLeast, now.Hours = b.On, b.Count, b.Percent, b.AtLeast, b.Hours
	// A tighter limit takes the layer out of blocking sooner.
	sooner := now.On && (!was.On || now.Count < was.Count || now.Percent < was.Percent || now.AtLeast < was.AtLeast || now.Hours > was.Hours)
	if sooner && !a.s.lowers(w, r, was.Name+" returns to record only after fewer wrong alarms", b.Reason, b.ApprovalID, id, b.On, b.Count, b.Percent, b.AtLeast, b.Hours) {
		return
	}
	if err := a.e.SetLimit(ctx, now); err != nil {
		a.fail(w, r, err)
		return
	}
	a.s.audit(r, "wrong_alarm.limit", "Changed the wrong-alarm limit of "+was.Name, now)
	st, _, err := a.standing(ctx, id)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (a *validateAPI) standing(ctx context.Context, id shield.Layer) (validate.Standing, bool, error) {
	ls, err := a.e.Limits(ctx)
	if err != nil {
		return validate.Standing{}, false, err
	}
	i := slices.IndexFunc(ls, func(s validate.Standing) bool { return s.Layer == id })
	if i < 0 {
		return validate.Standing{}, false, nil
	}
	return ls[i], true, nil
}
