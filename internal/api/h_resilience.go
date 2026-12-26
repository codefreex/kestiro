// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/dome"
	"github.com/codefreex/kestiro/pkg/extensions/connectors"
	"github.com/codefreex/kestiro/pkg/guard/killswitch"
	"github.com/codefreex/kestiro/pkg/posture"
	"github.com/codefreex/kestiro/pkg/resilience"
	"github.com/codefreex/kestiro/pkg/rewind"
)

// ResilienceCheck is a backup check, early warning, comparison, job check or
// data health check, with its last result.
type ResilienceCheck struct {
	resilience.Item
	KindLabel string `json:"kind_label"`
	Running   bool   `json:"running"`
	// Proven is the measured recovery time of a backup.
	ProvenMS int64      `json:"proven_ms"`
	ProvenAt *time.Time `json:"proven_at"`
	// LookedAt, Files and Problem tell how an early warning is doing.
	LookedAt *time.Time `json:"looked_at"`
	Files    int        `json:"files"`
	Problem  string     `json:"problem"`
}

// ResilienceCheckInput sets a check up.
type ResilienceCheckInput struct {
	Kind         string          `json:"kind"`
	Name         string          `json:"name"`
	EveryMinutes int             `json:"every_minutes"`
	Config       json.RawMessage `json:"config"`
}

// ResilienceTestedInput is a restore that a person did.
type ResilienceTestedInput struct {
	Minutes float64 `json:"minutes"`
	Passed  bool    `json:"passed"`
	Note    string  `json:"note"`
}

// ResilienceRepairInput says how to put cases right.
type ResilienceRepairInput struct {
	Choices map[string]string `json:"choices"`
}

// ResiliencePlace is something a check can look at.
type ResiliencePlace struct {
	Name  string `json:"name"`
	Kind  string `json:"kind"`
	Label string `json:"label"`
	Where string `json:"where"`
}

// ResiliencePlaces is what the forms offer.
type ResiliencePlaces struct {
	Databases []ResiliencePlace `json:"databases"`
	Shops     []ResiliencePlace `json:"shops"`
	Stripe    []ResiliencePlace `json:"stripe"`
	Storage   []ResiliencePlace `json:"storage"`
	Folders   []ResiliencePlace `json:"folders"`
	Accounts  []ResiliencePlace `json:"accounts"`
	// Plans are response plans that an early warning can start.
	Plans []string `json:"plans"`
	// CanRestore says that throwaway databases can run on this computer.
	CanRestore bool   `json:"can_restore"`
	RestoreWhy string `json:"restore_why"`
}

// resilienceEvery is how often the console looks at watched places and at
// answers of people. Tests shorten it.
var resilienceEvery = 2 * time.Second

const sitesEvery = 24 * time.Hour

type resilienceAPI struct {
	s     *Server
	e     *resilience.Engine
	conns *connectors.Store
	// versions is where the newest versions of WordPress plugins are asked.
	versions string
}

// mountResilience registers the checks of backups, early warnings, payments,
// unfinished jobs and data, and the inventory of websites and shops. The
// contract is docs/api/fragments/resilience.openapi.yaml.
func (s *Server) mountResilience(mux *http.ServeMux) {
	e := &resilience.Engine{DB: s.o.DB, Findings: s.fnd, Home: s.o.Home, Now: s.o.Now, Approvals: s.appr, Offline: s.o.Alerts.Offline}
	a := &resilienceAPI{s: s, e: e, conns: &connectors.Store{DB: s.o.DB, Keys: lazyKeys{s}, Now: s.o.Now}, versions: connectors.WordPressVersions}
	s.resilience = a
	e.Cloud = resilience.CloudFrom(func(context.Context) (*posture.Engine, error) {
		if s.posture == nil {
			return nil, errors.New("no cloud account is connected")
		}
		return s.posture.e, nil
	})
	e.Stop = func(ctx context.Context, reason string) error {
		_, err := s.kill.Stop(ctx, killswitch.Request{Scope: killswitch.ScopeGlobal, Reason: reason, Actor: "Kestiro", Source: "automatic"})
		return err
	}
	if !e.Offline {
		r := &resilience.Responder{Exec: dome.NewExecutor(s.o.DB, resilience.EnvAdapters()...), Plans: s.playbooks,
			Accepted: func(p *dome.Playbook) bool {
				keys, err := trustedProofKeys(s.o.Home)
				return err == nil && dome.CheckRaise(p, keys) == nil
			},
			Critical: func(n string) bool {
				f, err := s.controls()
				if err != nil {
					return true
				}
				for _, c := range f.CriticalSystems {
					if strings.EqualFold(c.Name, n) {
						return true
					}
				}
				return false
			}}
		e.Playbook, e.Isolate = r.Playbook, r.Isolate
	}

	const v = "/api/v1"
	h := func(pattern string, fn http.HandlerFunc) { mux.HandleFunc(pattern, fn) }
	person := func(pattern string, fn http.HandlerFunc) { mux.HandleFunc(pattern, s.personOnly(fn)) }
	const check = v + "/resilience/checks/{resilience_check_id}"
	h("GET "+v+"/resilience/places", a.hPlaces)
	h("GET "+v+"/resilience/checks", a.hChecks)
	person("POST "+v+"/resilience/checks", a.hCreate)
	h("GET "+check, a.hGet)
	person("PUT "+check, a.hChange)
	person("DELETE "+check, a.hRemove)
	h("GET "+check+"/runs", a.hRuns)
	h("POST "+check+"/run", a.hRun)
	h("POST "+check+"/restore-test", a.hRestore)
	person("POST "+check+"/tested", a.hTested)
	person("POST "+check+"/close", a.hClose)
	h("GET "+check+"/repairs", a.hRepairs)
	h("POST "+check+"/repairs", a.hPlan)
	const repair = v + "/resilience/repairs/{repair_id}"
	h("GET "+repair, a.hRepair)
	person("POST "+repair+"/apply", a.hApply)
	h("POST "+repair+"/undo", a.hUndoRepair)
	person("POST "+repair+"/steps/{step}/done", a.hStepDone)
	h("GET "+v+"/sites", a.hSites)
	h("GET "+v+"/sites/{site_id}", a.hSite)
	h("POST "+v+"/sites/{site_id}/look", a.hLook)
	person("POST "+v+"/sites/{site_id}/record", a.hRecord)

	s.wg.Add(2)
	go func() { defer s.wg.Done(); a.watch(s.runCtx) }()
	go func() { defer s.wg.Done(); a.schedule(s.runCtx) }()
}

// watch looks for the first signs of an attack, and goes on with what people
// answered. It also runs while Stop agents is on: that is when it matters.
func (a *resilienceAPI) watch(ctx context.Context) {
	t := time.NewTicker(resilienceEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if err := a.e.LookAll(ctx, a.warn); err != nil && ctx.Err() == nil {
			a.s.logf("early warnings: %v", err)
		}
		if err := a.e.Answered(ctx, a.repaired); err != nil && ctx.Err() == nil {
			a.s.logf("approved repairs: %v", err)
		}
	}
}

// schedule runs the checks whose time has come.
func (a *resilienceAPI) schedule(ctx context.Context) {
	t := time.NewTicker(15 * resilienceEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if _, on := a.s.kill.Stopped("", ""); on {
			continue
		}
		run, end := a.s.posture.stoppable(ctx)
		if err := a.e.RunDue(run, func(it resilience.Item, r *resilience.Run, err error) { a.ran(it, r, err, "kestiro", "Kestiro") }); err != nil && run.Err() == nil {
			a.s.logf("recovery checks: %v", err)
		}
		if !a.e.Offline {
			a.sitesDue(run)
		}
		end()
	}
}

func (a *resilienceAPI) sitesDue(ctx context.Context) {
	all, err := a.conns.Sites(ctx)
	if err != nil {
		a.s.logf("websites and shops: %v", err)
		return
	}
	for _, x := range all {
		if ctx.Err() == nil && x.Connected && x.LookedAt != nil && a.s.now().Sub(*x.LookedAt) >= sitesEvery {
			_ = a.look(ctx, x, "kestiro", "Kestiro")
		}
	}
}

func (a *resilienceAPI) subject(it resilience.Item) *SubjectRef {
	return &SubjectRef{Type: "recovery_check", ID: it.ID, Label: it.Name}
}

func (a *resilienceAPI) warn(it resilience.Item, b *resilience.Burst, err error) {
	if err != nil {
		a.s.bus.Publish(RuntimeEvent{Source: "recovery", Kind: "early_warning.blind", Severity: "medium", ActorKind: "kestiro", ActorName: "Kestiro", Title: it.Name + " cannot be watched", Summary: plainJobError(err), Subject: a.subject(it)})
	}
	if b != nil {
		sev := "high"
		if b.Kind == resilience.BurstEncryption {
			sev = "critical"
		}
		a.s.bus.Publish(RuntimeEvent{Source: "recovery", Kind: b.Event(), Severity: sev, ActorKind: "kestiro", ActorName: "Kestiro", Title: b.Title(), Summary: "The state from before is kept. Open the early warning to see what was done and what waits for you.", Subject: a.subject(it)})
	}
}

func (a *resilienceAPI) repaired(r *resilience.Repair, err error) {
	title := map[string]string{"applied": "Repair done", "partly": "Repair done in part", "failed": "Repair failed", "draft": "Repair not approved"}[r.Status]
	sum, approver := r.Note, r.ApprovedBy
	if approver == "" {
		approver = "Kestiro"
	}
	if err != nil {
		title, sum = "Repair stopped", plainJobError(err)
	}
	a.s.bus.Publish(RuntimeEvent{Source: "recovery", Kind: "repair." + r.Status, ActorKind: "human", ActorName: approver, Title: title, Summary: sum, Subject: &SubjectRef{Type: "recovery_check", ID: r.ItemID, Label: r.ID}})
}

func (a *resilienceAPI) ran(it resilience.Item, r *resilience.Run, err error, kind, who string) {
	ev := RuntimeEvent{Source: "recovery", Kind: "recovery_check.done", ActorKind: kind, ActorName: who, Title: it.Kind.Label() + " " + it.Name, Subject: a.subject(it)}
	switch {
	case err != nil:
		ev.Kind, ev.Severity, ev.Title, ev.Summary = "recovery_check.failed", "medium", ev.Title+" could not be done", plainJobError(err)
	case r != nil:
		ev.Summary = r.Summary
		if r.What == "restore" {
			ev.Title = "Restore test of " + it.Name
		}
		if r.Status != resilience.StatusOK {
			ev.Severity = "medium"
		}
	}
	a.s.bus.Publish(ev)
}

func (a *resilienceAPI) fail(w http.ResponseWriter, r *http.Request, err error) {
	var x *core.ExitError
	switch {
	case errors.Is(err, resilience.ErrNotFound):
		writeProblem(w, r, problemf("not_found", "This is not there any more."))
	case errors.Is(err, connectors.ErrUnknown):
		writeProblem(w, r, problemf("not_found", "This site is not connected any more."))
	case errors.Is(err, resilience.ErrBusy):
		writeProblem(w, r, problemf("conflict", "This check is running right now."))
	case errors.As(err, &x) && x.Code == core.ExitUsage:
		writeProblem(w, r, problemf("invalid", "%s", sentence(x.Err.Error())))
	case errors.As(err, &x) && x.Code == core.ExitRefused:
		writeProblem(w, r, problemf("conflict", "%s", sentence(x.Err.Error())))
	default:
		a.s.fail(w, r, err)
	}
}

func (a *resilienceAPI) view(it resilience.Item) ResilienceCheck {
	out := ResilienceCheck{Item: it, KindLabel: it.Kind.Label(), Running: a.e.Busy(it.ID)}
	if it.Kind == resilience.KindBackup && it.Last != nil {
		var b resilience.BackupResult
		if json.Unmarshal(it.Last.Result, &b) == nil {
			out.ProvenMS, out.ProvenAt = b.ProvenMS, b.ProvenAt
		}
	}
	if l, ok := a.e.Looked(it.ID); ok {
		out.LookedAt, out.Files, out.Problem = &l.At, l.Files, l.Problem
	}
	return out
}

func (a *resilienceAPI) item(w http.ResponseWriter, r *http.Request) (resilience.Item, bool) {
	it, err := a.e.Item(r.Context(), "", r.PathValue("resilience_check_id"))
	if err != nil {
		a.fail(w, r, err)
	}
	return it, err == nil
}

// GET /resilience/checks
func (a *resilienceAPI) hChecks(w http.ResponseWriter, r *http.Request) {
	k := resilience.Kind(r.URL.Query().Get("kind"))
	if k != "" && k.Label() == string(k) {
		writeProblem(w, r, invalidField("kind", "There is no such kind of check."))
		return
	}
	l, err := a.e.Items(r.Context(), k)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	out := []ResilienceCheck{}
	for _, it := range l {
		out = append(out, a.view(it))
	}
	listPage(w, r, out, true)
}

func (a *resilienceAPI) save(w http.ResponseWriter, r *http.Request, old *resilience.Item) {
	var in ResilienceCheckInput
	if p := decode(r, &in, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	k, name := resilience.Kind(in.Kind), strings.TrimSpace(in.Name)
	if old != nil {
		k, name = old.Kind, old.Name
	} else if _, err := a.e.Item(r.Context(), k, name); err == nil {
		writeProblem(w, r, invalidField("name", "There is one with this name already."))
		return
	}
	if len(in.Config) == 0 {
		in.Config = json.RawMessage("{}")
	}
	it, err := a.e.Save(r.Context(), k, name, in.EveryMinutes, in.Config)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	status, verb := http.StatusCreated, "Set up "
	if old != nil {
		status, verb = http.StatusOK, "Changed "
	}
	a.s.audit(r, "recovery_check.saved", verb+it.Kind.Label()+" "+it.Name, map[string]any{"check_id": it.ID})
	if it.Kind != resilience.KindWatch {
		a.start(it)
	}
	writeJSON(w, status, a.view(it))
}

// start runs a check in the background.
func (a *resilienceAPI) start(it resilience.Item) Job {
	return a.s.jobs.start("recovery_check", a.subject(it), func(ctx context.Context, _ func(float64)) error {
		run, end := a.s.posture.stoppable(ctx)
		defer end()
		res, err := a.e.Check(run, it.ID, a.s.o.Actor)
		a.ran(it, res, err, "human", a.s.o.Actor)
		return err
	}, nil)
}

// POST /resilience/checks
func (a *resilienceAPI) hCreate(w http.ResponseWriter, r *http.Request) { a.save(w, r, nil) }

// PUT /resilience/checks/{resilience_check_id}
func (a *resilienceAPI) hChange(w http.ResponseWriter, r *http.Request) {
	if it, ok := a.item(w, r); ok {
		a.save(w, r, &it)
	}
}

// GET /resilience/checks/{resilience_check_id}
func (a *resilienceAPI) hGet(w http.ResponseWriter, r *http.Request) {
	if it, ok := a.item(w, r); ok {
		writeJSON(w, http.StatusOK, a.view(it))
	}
}

// DELETE /resilience/checks/{resilience_check_id}
func (a *resilienceAPI) hRemove(w http.ResponseWriter, r *http.Request) {
	it, ok := a.item(w, r)
	if !ok {
		return
	}
	if err := a.e.Remove(r.Context(), it.ID); err != nil {
		a.fail(w, r, err)
		return
	}
	a.s.audit(r, "recovery_check.removed", "Removed "+it.Kind.Label()+" "+it.Name, nil)
	w.WriteHeader(http.StatusNoContent)
}

// GET /resilience/checks/{resilience_check_id}/runs
func (a *resilienceAPI) hRuns(w http.ResponseWriter, r *http.Request) {
	it, ok := a.item(w, r)
	if !ok {
		return
	}
	l, err := a.e.Runs(r.Context(), it.ID, r.URL.Query().Get("what"), 50)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	listPage(w, r, l, true)
}

// ready refuses work that Stop agents or a running check forbids.
func (a *resilienceAPI) ready(w http.ResponseWriter, r *http.Request, it resilience.Item) bool {
	if a.s.posture.stopped(w, r) {
		return false
	}
	if a.e.Busy(it.ID) {
		a.fail(w, r, resilience.ErrBusy)
		return false
	}
	return true
}

// POST /resilience/checks/{resilience_check_id}/run
func (a *resilienceAPI) hRun(w http.ResponseWriter, r *http.Request) {
	it, ok := a.item(w, r)
	if !ok || !a.ready(w, r, it) {
		return
	}
	if it.Kind == resilience.KindWatch {
		writeProblem(w, r, problemf("invalid", "An early warning looks by itself, every few seconds."))
		return
	}
	writeJSON(w, http.StatusAccepted, a.start(it))
}

// POST /resilience/checks/{resilience_check_id}/restore-test
func (a *resilienceAPI) hRestore(w http.ResponseWriter, r *http.Request) {
	it, ok := a.item(w, r)
	if !ok || !a.ready(w, r, it) {
		return
	}
	if it.Kind != resilience.KindBackup {
		writeProblem(w, r, problemf("invalid", "Only a backup can be restored."))
		return
	}
	a.s.audit(r, "backup.restore_test", "Started a restore test of "+it.Name, nil)
	writeJSON(w, http.StatusAccepted, a.s.jobs.start("restore_test", a.subject(it), func(ctx context.Context, _ func(float64)) error {
		run, end := a.s.posture.stoppable(ctx)
		defer end()
		res, err := a.e.TestRestore(run, it.ID, a.s.o.Actor)
		a.ran(it, res, err, "human", a.s.o.Actor)
		return err
	}, nil))
}

// POST /resilience/checks/{resilience_check_id}/tested
func (a *resilienceAPI) hTested(w http.ResponseWriter, r *http.Request) {
	it, ok := a.item(w, r)
	if !ok {
		return
	}
	var in ResilienceTestedInput
	if p := decode(r, &in, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	if in.Minutes <= 0 || in.Minutes > 60*24*30 {
		writeProblem(w, r, invalidField("minutes", "Say how many minutes it took."))
		return
	}
	if _, err := a.e.Tested(r.Context(), it.ID, a.s.o.Actor, strings.TrimSpace(in.Note), time.Duration(in.Minutes*float64(time.Minute)), in.Passed); err != nil {
		a.fail(w, r, err)
		return
	}
	a.s.audit(r, "backup.tested", "Wrote down a restore of "+it.Name, map[string]any{"minutes": in.Minutes, "passed": in.Passed})
	a.hGet(w, r)
}

// POST /resilience/checks/{resilience_check_id}/close
func (a *resilienceAPI) hClose(w http.ResponseWriter, r *http.Request) {
	it, ok := a.item(w, r)
	if !ok {
		return
	}
	if _, err := a.e.Handled(r.Context(), it.ID, a.s.o.Actor); err != nil {
		a.fail(w, r, err)
		return
	}
	a.s.audit(r, "early_warning.closed", "Closed the warning of "+it.Name, nil)
	a.hGet(w, r)
}

// GET /resilience/checks/{resilience_check_id}/repairs
func (a *resilienceAPI) hRepairs(w http.ResponseWriter, r *http.Request) {
	it, ok := a.item(w, r)
	if !ok {
		return
	}
	l, err := a.e.Repairs(r.Context(), it.ID)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	listPage(w, r, l, true)
}

// POST /resilience/checks/{resilience_check_id}/repairs
func (a *resilienceAPI) hPlan(w http.ResponseWriter, r *http.Request) {
	it, ok := a.item(w, r)
	if !ok {
		return
	}
	var in ResilienceRepairInput
	if p := decode(r, &in, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	rp, err := a.e.Plan(r.Context(), it.ID, in.Choices)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, rp)
}

// GET /resilience/repairs/{repair_id}
func (a *resilienceAPI) hRepair(w http.ResponseWriter, r *http.Request) {
	rp, err := a.e.Repair(r.Context(), r.PathValue("repair_id"))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, rp)
}

// POST /resilience/repairs/{repair_id}/apply asks for the approval; the
// repair is written once a person gave it.
func (a *resilienceAPI) hApply(w http.ResponseWriter, r *http.Request) {
	rp, rec, err := a.e.AskRepair(r.Context(), r.PathValue("repair_id"))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.s.audit(r, "repair.apply_requested", "Asked for approval of "+rp.ID, map[string]any{"approval_id": rec.ID})
	a.s.bus.Publish(RuntimeEvent{Source: "recovery", Kind: "repair.waiting", ActorKind: "human", ActorName: a.s.o.Actor, Title: rec.What + " is waiting for approval", Subject: &SubjectRef{Type: "approval", ID: rec.ID, Label: rec.What}})
	writeJSON(w, http.StatusAccepted, rp)
}

// POST /resilience/repairs/{repair_id}/undo
func (a *resilienceAPI) hUndoRepair(w http.ResponseWriter, r *http.Request) {
	rp, err := a.e.UndoRepair(r.Context(), r.PathValue("repair_id"))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, rp)
}

// POST /resilience/repairs/{repair_id}/steps/{step}/done
func (a *resilienceAPI) hStepDone(w http.ResponseWriter, r *http.Request) {
	n, err := strconv.Atoi(r.PathValue("step"))
	if err != nil {
		writeProblem(w, r, problemf("invalid", "There is no such step."))
		return
	}
	rp, err := a.e.TaskDone(r.Context(), r.PathValue("repair_id"), n, a.s.o.Actor)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.s.audit(r, "repair.step_done", fmt.Sprintf("Closed step %d of %s", n+1, rp.ID), nil)
	writeJSON(w, http.StatusOK, rp)
}

// GET /resilience/places
func (a *resilienceAPI) hPlaces(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	out := ResiliencePlaces{Databases: []ResiliencePlace{}, Shops: []ResiliencePlace{}, Stripe: []ResiliencePlace{}, Storage: []ResiliencePlace{}, Folders: []ResiliencePlace{}, Accounts: []ResiliencePlace{}, Plans: []string{}}
	l, err := rewind.OpenLocal(ctx, a.s.o.DB)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	dbs, err := l.Sources(ctx)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	for _, d := range dbs {
		out.Databases = append(out.Databases, ResiliencePlace{Name: d.Name, Kind: string(d.Engine), Label: d.Engine.Label(), Where: d.Display})
	}
	stores, err := l.Stores(ctx)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	for _, s := range stores {
		p := ResiliencePlace{Name: s.Name, Kind: string(s.Kind), Label: s.Kind.Label(), Where: s.URL}
		switch s.Kind {
		case rewind.StoreWooCommerce, rewind.StoreShopify:
			out.Shops = append(out.Shops, p)
		case rewind.StoreStripe:
			out.Stripe = append(out.Stripe, p)
		case rewind.StoreBucket:
			out.Storage = append(out.Storage, p)
		case rewind.StoreFiles:
			out.Folders = append(out.Folders, p)
		}
	}
	if a.s.posture != nil {
		accs, err := a.s.posture.e.Store.Accounts(ctx)
		if err != nil {
			a.fail(w, r, err)
			return
		}
		for _, x := range accs {
			if x.Provider == posture.AWS || x.Provider == posture.GCP || x.Provider == posture.Azure {
				out.Accounts = append(out.Accounts, ResiliencePlace{Name: x.Name, Kind: string(x.Provider), Label: x.Provider.Label(), Where: x.Ref})
			}
		}
	}
	if pbs, err := a.s.playbooks(); err == nil {
		for _, p := range pbs {
			for _, k := range []string{resilience.EventEncryption, resilience.EventDeletion} {
				if p.Matches(dome.Event{Type: k, Severity: "critical", Confidence: 1}) {
					out.Plans = append(out.Plans, p.Name)
					break
				}
			}
		}
	}
	if err := a.e.CanRestore(ctx); err != nil {
		out.RestoreWhy = sentence(err.Error())
	} else {
		out.CanRestore = true
	}
	writeJSON(w, http.StatusOK, out)
}

// GET /sites
func (a *resilienceAPI) hSites(w http.ResponseWriter, r *http.Request) {
	l, err := a.conns.Sites(r.Context())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	listPage(w, r, l, true)
}

func (a *resilienceAPI) site(w http.ResponseWriter, r *http.Request) (connectors.SiteState, bool) {
	s, err := a.conns.SiteByID(r.Context(), r.PathValue("site_id"))
	if err != nil {
		a.fail(w, r, err)
	}
	return s, err == nil
}

// GET /sites/{site_id}
func (a *resilienceAPI) hSite(w http.ResponseWriter, r *http.Request) {
	if s, ok := a.site(w, r); ok {
		writeJSON(w, http.StatusOK, s)
	}
}

func (a *resilienceAPI) look(ctx context.Context, x connectors.SiteState, kind, who string) error {
	subj := &SubjectRef{Type: "site", ID: x.ID, Label: x.Name}
	got, err := a.conns.LookAt(ctx, x, connectors.LookOptions{Versions: a.versions})
	if err == nil {
		err = resilience.SaveSite(ctx, a.s.fnd, a.s.o.Home, got)
	}
	if err != nil {
		a.s.bus.Publish(RuntimeEvent{Source: "asset", Kind: "site.check_failed", ActorKind: kind, ActorName: who, Title: "Could not read " + x.Name, Summary: plainJobError(err), Subject: subj})
		return err
	}
	a.s.bus.Publish(RuntimeEvent{Source: "asset", Kind: "site.checked", ActorKind: kind, ActorName: who, Title: "Checked " + x.Name, Summary: countWord(len(got.Report.Issues), "open finding", "open findings") + ".", Subject: subj})
	return nil
}

// POST /sites/{site_id}/look
func (a *resilienceAPI) hLook(w http.ResponseWriter, r *http.Request) {
	x, ok := a.site(w, r)
	if !ok || a.s.posture.stopped(w, r) || a.s.posture.offline(w, r) {
		return
	}
	a.s.audit(r, "site.checked", "Checked "+x.Name, nil)
	writeJSON(w, http.StatusAccepted, a.s.jobs.start("check_site", &SubjectRef{Type: "site", ID: x.ID, Label: x.Name}, func(ctx context.Context, _ func(float64)) error {
		run, end := a.s.posture.stoppable(ctx)
		defer end()
		return a.look(run, x, "human", a.s.o.Actor)
	}, nil))
}

// POST /sites/{site_id}/record
func (a *resilienceAPI) hRecord(w http.ResponseWriter, r *http.Request) {
	x, ok := a.site(w, r)
	if !ok || a.s.posture.offline(w, r) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	n, err := a.conns.Record(ctx, x)
	if err != nil {
		writeProblem(w, r, problemf("conflict", "%s", sentence(err.Error())))
		return
	}
	a.s.audit(r, "site.recorded", "Changes to "+n+" are recorded", nil)
	a.hSite(w, r)
}
