// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/fuzz"
	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/verify"
)

func toFuzzRun(r *fuzz.Record) FuzzRun {
	out := FuzzRun{ID: r.ID, ProjectID: r.ProjectID, Target: r.Target, Engine: string(r.Engine), Status: r.Status, Crashes: []FuzzCrash{},
		CreatedAt: r.CreatedAt.UTC(), FinishedAt: r.Finished, CanContinue: r.CanContinue}
	if out.Engine == "" || out.Engine == string(fuzz.EngineAuto) {
		out.Engine = string(fuzz.EngineGo)
	}
	if res := r.Result; res != nil {
		out.Engine = string(res.Engine)
		out.Execs, out.CoverageEdges, out.Runner, out.Notes = res.Execs, res.Edges, res.Runner, res.Notes
		for _, c := range res.Crashes {
			fc := FuzzCrash{ID: c.ID, Signature: c.Signature, Kind: c.Kind, Title: c.Title, ReplaysPassed: c.ReplaysPassed, ReplaysTotal: c.ReplaysTotal,
				Label: string(c.Label), NotReproduced: c.NotReproduced, EvidenceBundle: c.Evidence}
			if fc.Label == "" {
				fc.Label = string(core.LabelLead)
			}
			if c.FindingUID != "" {
				fc.Finding = &SubjectRef{Type: "finding", ID: c.FindingUID, Label: c.FindingID + " " + c.Title}
			}
			out.Crashes = append(out.Crashes, fc)
		}
	}
	if r.Error != "" {
		out.Error = problemf("internal", "%s", r.Error)
		out.Error.Title = "The fuzz run did not finish"
		if r.CanContinue {
			out.Error.Title = "The fuzz run was interrupted"
		}
	}
	return out
}

func (es *engineState) hListFuzz(w http.ResponseWriter, r *http.Request) {
	list, err := es.runs.List(r.Context(), r.URL.Query().Get("project_id"))
	if err != nil {
		es.s.fail(w, r, err)
		return
	}
	items := make([]FuzzRun, 0, len(list))
	for i := range list {
		items = append(items, toFuzzRun(&list[i]))
	}
	listPage(w, r, items, true)
}

func (es *engineState) hGetFuzz(w http.ResponseWriter, r *http.Request) {
	rec, err := es.runs.Get(r.Context(), r.PathValue("fuzz_run_id"))
	if errors.Is(err, fuzz.ErrNotFound) {
		writeProblem(w, r, problemf("not_found", "There is no such fuzz run."))
		return
	}
	if err != nil {
		es.s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toFuzzRun(rec))
}

func (es *engineState) hStartFuzz(w http.ResponseWriter, r *http.Request) {
	var req StartFuzzRunRequest
	if p := decode(r, &req, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	p, err := es.s.fnd.Project(r.Context(), req.ProjectID)
	if err != nil || req.ProjectID == "" {
		writeProblem(w, r, invalidField("project_id", "There is no such project."))
		return
	}
	engine, err := fuzz.ParseEngine(req.Engine)
	if err != nil {
		writeProblem(w, r, invalidField("engine", "engine must be "+fuzz.EngineNames()+"."))
		return
	}
	if req.MaxDurationS == 0 {
		req.MaxDurationS = int(fuzz.DefaultDuration.Seconds())
	}
	if req.MaxDurationS < 10 || req.MaxDurationS > 86400 {
		writeProblem(w, r, invalidField("max_duration_s", "Fuzz for 10 seconds to 24 hours."))
		return
	}
	target, err := fuzz.FindTarget(p.Root, req.Target)
	if err != nil {
		writeProblem(w, r, invalidField("target", err.Error()))
		return
	}
	if _, err := fuzz.ChooseEngine(target, engine); err != nil {
		writeProblem(w, r, invalidField("engine", plainJobError(err)))
		return
	}
	spec := fuzz.Spec{Root: p.Root, Target: target, Engine: engine, Duration: time.Duration(req.MaxDurationS) * time.Second, Seeds: req.Seeds}
	if err := fuzz.Validate(&spec); err != nil {
		writeProblem(w, r, invalidField("seeds", plainJobError(err)))
		return
	}
	rec := &fuzz.Record{ID: core.NewID("fzr"), ProjectID: p.ID, Target: target.ID(), Engine: spec.Engine, Status: fuzz.StatusRunning,
		Duration: spec.Duration.String(), CreatedAt: es.s.now().UTC(), Settings: &fuzz.Settings{DurationS: req.MaxDurationS, Seeds: spec.Seeds}}
	es.launchFuzz(w, r, rec, p, "fuzz.start", "Started fuzzing "+target.ID())
}

// hResumeFuzz continues a run that was stopped or interrupted.
func (es *engineState) hResumeFuzz(w http.ResponseWriter, r *http.Request) {
	rec, err := es.runs.Get(r.Context(), r.PathValue("fuzz_run_id"))
	if errors.Is(err, fuzz.ErrNotFound) {
		writeProblem(w, r, problemf("not_found", "There is no such fuzz run."))
		return
	}
	if err != nil {
		es.s.fail(w, r, err)
		return
	}
	if rec.Going() {
		writeProblem(w, r, problemf("conflict", "This fuzz run is still going, or was cut off less than a minute ago. Try again in a minute."))
		return
	}
	if !rec.CanContinue {
		writeProblem(w, r, problemf("conflict", "This fuzz run is %s, so there is nothing to continue.", rec.Status))
		return
	}
	p, err := es.s.fnd.Project(r.Context(), rec.ProjectID)
	if err != nil {
		writeProblem(w, r, problemf("conflict", "The project of this fuzz run is not on this computer any more."))
		return
	}
	es.launchFuzz(w, r, rec, p, "fuzz.resume", "Continued fuzzing "+rec.Target)
}

// launchFuzz starts or continues a stored run in the background.
func (es *engineState) launchFuzz(w http.ResponseWriter, r *http.Request, rec *fuzz.Record, p *findings.Project, action, summary string) {
	if e, ok := es.s.kill.Stopped("", ""); ok {
		writeProblem(w, r, problemf("conflict", "%s Resume agents before fuzzing.", e.Message()))
		return
	}
	runner := &fuzz.Runner{Sandboxes: engineSandboxes(), Packages: es.fuzzPackages, EndsNow: func(cause error) bool { return errors.Is(cause, errAgentsStopped) }}
	probe := sandbox.Spec{Purpose: sandbox.PurposeVerify, Image: fuzz.ImageNative, Cmd: []string{"true"}} // any image: it only asks what can run one
	if _, err := runner.Select(r.Context(), probe); err != nil {
		writeProblem(w, r, problemf("engine_unavailable", "%s", plainJobError(err)))
		return
	}
	if err := es.runs.Claim(r.Context(), rec.ID); err != nil {
		writeProblem(w, r, problemf("conflict", "%s", plainJobError(err)))
		return
	}
	rec.Status, rec.Error, rec.Finished, rec.CanContinue = fuzz.StatusRunning, "", nil, false
	if err := es.runs.Put(r.Context(), rec); err != nil {
		es.s.fail(w, r, err)
		return
	}
	answer := toFuzzRun(rec)
	es.track(func(ctx context.Context) { es.runFuzz(ctx, rec, runner, p) })
	es.s.audit(r, action, summary, nil)
	writeJSON(w, http.StatusAccepted, answer)
}

// fuzzPackages installs a project's packages the way a proof does.
func (es *engineState) fuzzPackages(ctx context.Context, r sandbox.Runner, root, file string) (*sandbox.Prepared, map[string]string, []string, error) {
	return (&verify.Sandbox{Home: es.s.o.Home}).PackagesFor(ctx, r, root, file, false)
}

// errAgentsStopped ends a run when someone presses Stop agents.
var errAgentsStopped = errors.New("Stop agents was pressed")

func (es *engineState) runFuzz(parent context.Context, rec *fuzz.Record, runner *fuzz.Runner, p *findings.Project) {
	ctx, cancel := context.WithCancelCause(parent)
	es.mu.Lock()
	es.cancels[rec.ID] = func() { cancel(nil) }
	es.mu.Unlock()
	changes, unsubscribe := es.s.kill.Subscribe()
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case ev, ok := <-changes:
				if !ok {
					return
				}
				if ev.Action == "stop" && ev.Everyone {
					cancel(errAgentsStopped)
					return
				}
			}
		}
	}()
	defer func() {
		cancel(nil)
		unsubscribe()
		es.mu.Lock()
		delete(es.cancels, rec.ID)
		es.mu.Unlock()
	}()
	_ = fuzz.Do(ctx, fuzz.JobOptions{Runs: es.runs, Runner: runner, Record: rec, Root: p.Root, Message: plainJobError, Now: es.s.now,
		Prove: func(ctx context.Context, res *fuzz.Result) error { return es.prove(ctx, p, p.Root, res) }})
}

// prove records the crashes, signing proofs with the local key; a store
// that trusts that key checks each proof before a finding is confirmed.
func (es *engineState) prove(ctx context.Context, p *findings.Project, root string, res *fuzz.Result) error {
	if len(res.Crashes) == 0 {
		return nil
	}
	signer, err := evidence.LoadOrCreateSigner(keysDir(es.s.o.Home))
	if err != nil {
		return err
	}
	st := findings.New(es.s.o.DB, findings.Options{Trusted: append(es.s.fnd.Trusted(), signer.Pub)})
	return fuzz.Prove(ctx, fuzz.ProveOptions{Store: st, ProjectID: p.ID, Signer: signer, EvidenceDir: filepath.Join(es.s.o.Home, "evidence"),
		Actor: localActor()}, root, res)
}

func (es *engineState) hStopFuzz(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("fuzz_run_id")
	rec, err := es.runs.Get(r.Context(), id)
	if errors.Is(err, fuzz.ErrNotFound) {
		writeProblem(w, r, problemf("not_found", "There is no such fuzz run."))
		return
	}
	if err != nil {
		es.s.fail(w, r, err)
		return
	}
	es.mu.Lock()
	cancel := es.cancels[id]
	es.mu.Unlock()
	if cancel != nil {
		cancel()
		rec.Status = fuzz.StatusStopped
		es.s.audit(r, "fuzz.stop", "Stopped fuzzing "+rec.Target, nil)
	}
	writeJSON(w, http.StatusOK, toFuzzRun(rec))
}
