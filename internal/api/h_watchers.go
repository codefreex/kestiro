// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"errors"
	"net/http"
	"strings"

	"github.com/codefreex/kestiro/pkg/assets"
	"github.com/codefreex/kestiro/pkg/autonomy"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/watchers"
)

// Scheduled jobs ("watchers" in code): custom agents on a schedule, on each
// pull request, or on an event.

func jobInputOf(d watchers.Definition) ScheduledJobInput {
	name, prompt, lvl := d.Name, d.Prompt, int(d.MaxLevel)
	skills, exts := nonNilStrings(d.Skills), nonNilStrings(d.Extensions)
	trig := triggersOut(d.Triggers)
	mem, send := d.Memory, d.SendResult
	in := ScheduledJobInput{Name: &name, Prompt: &prompt, MaxLevel: &lvl, Skills: &skills, Extensions: &exts, Triggers: &trig, Memory: &mem,
		Budget: &JobBudgetBody{PerRunUSD: d.Budget.PerRunUSD, PerDayUSD: d.Budget.PerDayUSD, PerMonthUSD: d.Budget.PerMonthUSD}, Caps: capsOut(d.Caps), SendResult: &send}
	if d.Schedule != nil {
		in.Schedule = &ScheduleBody{Cron: d.Schedule.Cron, Timezone: d.Schedule.Timezone}
	}
	return in
}

func capsOut(c watchers.Caps) *JobCapsBody {
	return &JobCapsBody{PullRequests: c.PullRequests, Rules: c.Rules, Rows: c.Rows, Failures: c.Failures}
}

func triggersOut(ts []watchers.Trigger) []TriggerBody {
	out := make([]TriggerBody, 0, len(ts))
	for _, t := range ts {
		out = append(out, TriggerBody{Kind: t.Kind, Filter: t.Filter})
	}
	return out
}

// applyJobInput overlays the fields the person sent on d.
func applyJobInput(d watchers.Definition, in ScheduledJobInput) (watchers.Definition, *Problem) {
	set := func(dst *string, v *string) {
		if v != nil {
			*dst = *v
		}
	}
	set(&d.Name, in.Name)
	set(&d.Prompt, in.Prompt)
	set(&d.ProjectID, in.ProjectID)
	set(&d.GuardPolicyID, in.GuardPolicyID)
	set(&d.Model, in.Model)
	if in.Skills != nil {
		d.Skills = *in.Skills
	}
	if in.Extensions != nil {
		d.Extensions = *in.Extensions
	}
	if in.Paths != nil {
		d.Paths = *in.Paths
	}
	if in.AssetIDs != nil {
		d.AssetIDs = *in.AssetIDs
	}
	if in.Environment != nil {
		d.Environment = assets.Env(*in.Environment)
	}
	if in.Memory != nil {
		d.Memory = *in.Memory
	}
	if in.SendResult != nil {
		d.SendResult = *in.SendResult
	}
	if in.Caps != nil {
		d.Caps = watchers.Caps{PullRequests: in.Caps.PullRequests, Rules: in.Caps.Rules, Rows: in.Caps.Rows, Failures: in.Caps.Failures}
	}
	if in.Schedule != nil {
		if strings.TrimSpace(in.Schedule.Cron) == "" {
			d.Schedule = nil
		} else {
			d.Schedule = &watchers.Schedule{Cron: in.Schedule.Cron, Timezone: in.Schedule.Timezone}
		}
	}
	if in.Triggers != nil {
		d.Triggers = nil
		for _, t := range *in.Triggers {
			d.Triggers = append(d.Triggers, watchers.Trigger{Kind: t.Kind, Filter: strings.TrimSpace(t.Filter)})
		}
	}
	if in.MaxLevel != nil {
		if *in.MaxLevel < 0 || *in.MaxLevel > 4 {
			return d, invalidField("max_level", "Choose Watch only, Suggest, Ask first, Act and tell me or Fully automatic.")
		}
		d.MaxLevel = autonomy.Level(*in.MaxLevel)
	}
	if in.Budget != nil {
		d.Budget = watchers.Budget{PerRunUSD: in.Budget.PerRunUSD, PerDayUSD: in.Budget.PerDayUSD, PerMonthUSD: in.Budget.PerMonthUSD}
	}
	return d, nil
}

func (a *automationAPI) jobOut(v watchers.View) ScheduledJobView {
	out := ScheduledJobView{ID: v.ID, Name: v.Name, PresetID: v.PresetID, Prompt: v.Prompt, ProjectID: v.ProjectID,
		Skills: nonNilStrings(v.Skills), Extensions: nonNilStrings(v.Extensions), Triggers: triggersOut(v.Triggers), MaxLevel: int(v.MaxLevel),
		Budget:        JobBudgetBody{PerRunUSD: v.Budget.PerRunUSD, PerDayUSD: v.Budget.PerDayUSD, PerMonthUSD: v.Budget.PerMonthUSD},
		GuardPolicyID: v.GuardPolicyID, Model: v.Model, Paths: nonNilStrings(v.Paths), AssetIDs: nonNilStrings(v.AssetIDs),
		Environment: string(v.Environment), Memory: v.Memory, Caps: *capsOut(v.Caps.Filled()), SendResult: v.SendResult, UsesModel: v.UsesModel, State: v.State, StateReason: v.StateReason, Running: v.Running,
		Fingerprint: v.Fingerprint, Reviewed: v.Reviewed, ReviewedBy: v.ReviewedBy, ReviewedAt: timePtr(v.ReviewedAt),
		NextRunAt: timePtr(v.NextRunAt), LastRunAt: timePtr(v.LastRunAt), SpentTodayUSD: v.SpentToday, SpentMonthUSD: v.SpentMonth, CreatedAt: v.CreatedAt}
	if !v.Reviewed {
		out.ReviewedBy, out.ReviewedAt = "", nil
	}
	if v.Schedule != nil {
		out.Schedule = &ScheduleBody{Cron: v.Schedule.Cron, Timezone: v.Schedule.Timezone}
	}
	return out
}

func (a *automationAPI) jobErr(w http.ResponseWriter, r *http.Request, err error) {
	var fe *watchers.FieldError
	msg := redact.String(err.Error())
	switch {
	case errors.As(err, &fe):
		writeProblem(w, r, invalidField(fe.Field, fe.Message))
	case errors.Is(err, watchers.ErrNotFound):
		writeProblem(w, r, problemf("not_found", "There is no such scheduled job."))
	case errors.Is(err, watchers.ErrStaleReview):
		writeProblem(w, r, problemf("plan_changed", "The scheduled job changed since you looked. Look at it again before you review it."))
	case errors.Is(err, watchers.ErrNotReviewed):
		writeProblem(w, r, problemf("conflict", "Review the scheduled job as it is now before it can run."))
	case errors.Is(err, watchers.ErrStopped):
		writeProblem(w, r, problemf("conflict", "Agents are stopped. Lift the stop first, then resume the job."))
	case errors.Is(err, watchers.ErrRunning):
		writeProblem(w, r, problemf("conflict", "A run of this job is still going. Wait for it to finish."))
	case errors.Is(err, watchers.ErrOverBudget):
		writeProblem(w, r, problemf("budget_exceeded", "This job has used its daily or monthly budget. It runs again when the budget allows, or raise it (that needs a new review)."))
	case errors.Is(err, watchers.ErrStartFailed):
		writeProblem(w, r, problemf("conflict", "The run could not start: %s", strings.TrimPrefix(msg, watchers.ErrStartFailed.Error()+": ")))
	case errors.Is(err, watchers.ErrInvalid):
		writeProblem(w, r, problemf("conflict", "%s", upperFirst(strings.TrimPrefix(msg, watchers.ErrInvalid.Error()+": "))))
	default:
		a.s.fail(w, r, err)
	}
}

// checkJobScope refuses projects that do not exist and assets that are
// not registered and verified.
func (a *automationAPI) checkJobScope(r *http.Request, d watchers.Definition) *Problem {
	if d.ProjectID != "" {
		if _, err := a.s.fnd.Project(r.Context(), d.ProjectID); err != nil {
			return invalidField("project_id", "Choose a project that Kestiro knows (Projects).")
		}
	}
	mid, _ := assets.MachineID()
	for _, id := range d.AssetIDs {
		ast, err := a.s.assets.Get(r.Context(), id)
		if err != nil {
			return invalidField("asset_ids", "There is no such asset. Register and verify it first (Assets).")
		}
		if ast.StatusAt(a.s.now(), mid) != assets.StatusVerified {
			return invalidField("asset_ids", "Only registered and verified assets can be in a job's scope. Prove you own "+ast.Value+" first (Assets).")
		}
	}
	return nil
}

// GET /scheduled-jobs
func (a *automationAPI) hListJobs(w http.ResponseWriter, r *http.Request) {
	jobs, err := a.jobs.St.Jobs(r.Context())
	if err != nil {
		a.jobErr(w, r, err)
		return
	}
	out := make([]ScheduledJobView, 0, len(jobs))
	for _, j := range jobs {
		v, err := a.jobs.ViewOf(r.Context(), j)
		if err != nil {
			a.jobErr(w, r, err)
			return
		}
		out = append(out, a.jobOut(v))
	}
	listPage(w, r, out, true)
}

// POST /scheduled-jobs
func (a *automationAPI) hCreateJob(w http.ResponseWriter, r *http.Request) {
	var in ScheduledJobInput
	if p := decode(r, &in, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	var d watchers.Definition
	if in.PresetID != "" {
		p, ok := watchers.PresetByID(in.PresetID)
		if !ok {
			writeProblem(w, r, invalidField("preset_id", "There is no such preset."))
			return
		}
		d = p.Defaults
		d.PresetID = p.ID
	} else {
		d.MaxLevel = autonomy.Suggest
		d.Memory = true
	}
	d, p := applyJobInput(d, in)
	if p != nil {
		writeProblem(w, r, p)
		return
	}
	d = d.Normalize()
	if err := d.Validate(a.s.now()); err != nil {
		a.jobErr(w, r, err)
		return
	}
	if p := a.checkJobScope(r, d); p != nil {
		writeProblem(w, r, p)
		return
	}
	j, err := a.jobs.Create(r.Context(), d, a.s.o.Actor)
	if err != nil {
		a.jobErr(w, r, err)
		return
	}
	a.s.audit(r, "scheduled_jobs.create", "Created scheduled job "+j.Name+" (paused)", map[string]any{"scheduled_job_id": j.ID, "preset_id": j.PresetID})
	v, err := a.jobs.ViewOf(r.Context(), j)
	if err != nil {
		a.jobErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, a.jobOut(v))
}

// GET /scheduled-jobs/presets
func (a *automationAPI) hListPresets(w http.ResponseWriter, r *http.Request) {
	ps := watchers.Presets()
	out := make([]ScheduledJobPresetView, 0, len(ps))
	for _, p := range ps {
		out = append(out, ScheduledJobPresetView{ID: p.ID, Name: p.Name, Description: p.Description, Defaults: jobInputOf(p.Defaults)})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
}

func (a *automationAPI) view(w http.ResponseWriter, r *http.Request, j watchers.Job, status int) {
	v, err := a.jobs.ViewOf(r.Context(), j)
	if err != nil {
		a.jobErr(w, r, err)
		return
	}
	writeJSON(w, status, a.jobOut(v))
}

// GET /scheduled-jobs/{scheduled_job_id}
func (a *automationAPI) hGetJob(w http.ResponseWriter, r *http.Request) {
	j, err := a.jobs.St.Job(r.Context(), r.PathValue("scheduled_job_id"))
	if err != nil {
		a.jobErr(w, r, err)
		return
	}
	a.view(w, r, j, http.StatusOK)
}

// PATCH /scheduled-jobs/{scheduled_job_id}
func (a *automationAPI) hUpdateJob(w http.ResponseWriter, r *http.Request) {
	var in ScheduledJobInput
	if p := decode(r, &in, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	j, err := a.jobs.St.Job(r.Context(), r.PathValue("scheduled_job_id"))
	if err != nil {
		a.jobErr(w, r, err)
		return
	}
	d, p := applyJobInput(j.Definition, in)
	if p != nil {
		writeProblem(w, r, p)
		return
	}
	if p := a.checkJobScope(r, d.Normalize()); p != nil {
		writeProblem(w, r, p)
		return
	}
	j, err = a.jobs.Update(r.Context(), j.ID, d)
	if err != nil {
		a.jobErr(w, r, err)
		return
	}
	a.s.audit(r, "scheduled_jobs.update", "Changed scheduled job "+j.Name, map[string]any{"scheduled_job_id": j.ID, "state": j.State})
	a.view(w, r, j, http.StatusOK)
}

// DELETE /scheduled-jobs/{scheduled_job_id}
func (a *automationAPI) hDeleteJob(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("scheduled_job_id")
	j, err := a.jobs.St.Job(r.Context(), id)
	if err == nil {
		err = a.jobs.Delete(r.Context(), id)
	}
	if err != nil {
		a.jobErr(w, r, err)
		return
	}
	a.s.audit(r, "scheduled_jobs.delete", "Deleted scheduled job "+j.Name, map[string]any{"scheduled_job_id": id})
	w.WriteHeader(http.StatusNoContent)
}

// POST /scheduled-jobs/{scheduled_job_id}/review
func (a *automationAPI) hReviewJob(w http.ResponseWriter, r *http.Request) {
	var body ReviewJobBody
	if p := decode(r, &body, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	if strings.TrimSpace(body.Fingerprint) == "" {
		writeProblem(w, r, invalidField("fingerprint", "Send the fingerprint of the job you looked at."))
		return
	}
	j, err := a.jobs.Review(r.Context(), r.PathValue("scheduled_job_id"), body.Fingerprint, a.s.o.Actor)
	if err != nil {
		a.jobErr(w, r, err)
		return
	}
	a.s.audit(r, "scheduled_jobs.review", "Reviewed scheduled job "+j.Name, map[string]any{"scheduled_job_id": j.ID, "fingerprint": body.Fingerprint, "reason": body.Reason})
	a.view(w, r, j, http.StatusOK)
}

// POST /scheduled-jobs/{scheduled_job_id}/pause
func (a *automationAPI) hPauseJob(w http.ResponseWriter, r *http.Request) {
	j, err := a.jobs.Pause(r.Context(), r.PathValue("scheduled_job_id"), "")
	if err != nil {
		a.jobErr(w, r, err)
		return
	}
	a.s.audit(r, "scheduled_jobs.pause", "Paused scheduled job "+j.Name, map[string]any{"scheduled_job_id": j.ID})
	a.view(w, r, j, http.StatusOK)
}

// POST /scheduled-jobs/{scheduled_job_id}/resume
func (a *automationAPI) hResumeJob(w http.ResponseWriter, r *http.Request) {
	j, err := a.jobs.Resume(r.Context(), r.PathValue("scheduled_job_id"), a.s.o.Actor)
	if err != nil {
		a.jobErr(w, r, err)
		return
	}
	a.s.audit(r, "scheduled_jobs.resume", "Resumed scheduled job "+j.Name, map[string]any{"scheduled_job_id": j.ID})
	a.view(w, r, j, http.StatusOK)
}

func runOut(r watchers.Run) ScheduledJobRunView {
	return ScheduledJobRunView{ID: r.ID, ScheduledJobID: r.JobID, TaskID: r.TaskID, Cause: r.Cause, Status: r.Status, Source: r.SourceID,
		Detail: r.Detail, USD: r.USD, StartedAt: r.StartedAt, FinishedAt: timePtr(r.FinishedAt)}
}

// POST /scheduled-jobs/{scheduled_job_id}/run
func (a *automationAPI) hRunJob(w http.ResponseWriter, r *http.Request) {
	run, err := a.jobs.RunNow(r.Context(), r.PathValue("scheduled_job_id"), a.s.o.Actor)
	if err != nil {
		a.jobErr(w, r, err)
		return
	}
	a.s.audit(r, "scheduled_jobs.run", "Ran a scheduled job now", map[string]any{"scheduled_job_id": run.JobID, "run_id": run.ID, "task_id": run.TaskID})
	writeJSON(w, http.StatusAccepted, runOut(run))
}

// GET /scheduled-jobs/{scheduled_job_id}/runs
func (a *automationAPI) hListJobRuns(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("scheduled_job_id")
	if _, err := a.jobs.St.Job(r.Context(), id); err != nil {
		a.jobErr(w, r, err)
		return
	}
	runs, err := a.jobs.St.Runs(r.Context(), id)
	if err != nil {
		a.jobErr(w, r, err)
		return
	}
	out := make([]ScheduledJobRunView, 0, len(runs))
	for _, x := range runs {
		out = append(out, runOut(x))
	}
	listPage(w, r, out, true)
}

// GET /scheduled-jobs/{scheduled_job_id}/notes
func (a *automationAPI) hListJobNotes(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("scheduled_job_id")
	if _, err := a.jobs.St.Job(r.Context(), id); err != nil {
		a.jobErr(w, r, err)
		return
	}
	notes, err := a.jobs.St.Notes(r.Context(), id, 100)
	if err != nil {
		a.jobErr(w, r, err)
		return
	}
	out := make([]ScheduledJobNoteView, 0, len(notes))
	for _, n := range notes {
		out = append(out, ScheduledJobNoteView{Seq: n.Seq, RunID: n.RunID, At: n.At, Text: n.Text})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
}
