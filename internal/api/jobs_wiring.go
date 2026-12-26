// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"net/http"
	"strings"

	"github.com/codefreex/kestiro/pkg/autonomy"
	"github.com/codefreex/kestiro/pkg/extensions"
	"github.com/codefreex/kestiro/pkg/fix/deliver"
	"github.com/codefreex/kestiro/pkg/guard"
	"github.com/codefreex/kestiro/pkg/missions"
	"github.com/codefreex/kestiro/pkg/router"
	"github.com/codefreex/kestiro/pkg/router/config"
	"github.com/codefreex/kestiro/pkg/skills"
	"github.com/codefreex/kestiro/pkg/watchers"
)

// What the console and `kestiro scheduled-jobs` read about a job the same
// way, so a job reviewed in one is reviewed in the other.

// JobModel names the models a job's threads use, in order of use. Choice is
// the job's own model, or empty for the one in the settings.
func JobModel(cfg *config.Config, choice string) string {
	rt, err := router.New(router.Options{Config: cfg})
	if err != nil {
		return "none"
	}
	chain, err := rt.Chain(missions.ModelTask, choice)
	if err != nil || len(chain) == 0 {
		return "none"
	}
	names := make([]string, 0, len(chain))
	for _, m := range chain {
		names = append(names, m.String())
	}
	return strings.Join(names, ", then ")
}

// JobPins reads the versions of everything a review of a job covers.
func JobPins(ctx context.Context, d watchers.Definition, sk *skills.Store, ex *extensions.Store, cfg *config.Config, gp guard.Paths) watchers.Pins {
	p := watchers.Pins{Skills: map[string]string{}, Extensions: map[string]string{}, Model: "none", Policy: watchers.Policies{Paths: gp}.Digest(d.GuardPolicyID)}
	if cfg != nil {
		p.Model = JobModel(cfg, d.Model)
	}
	for _, id := range d.Skills {
		v := "unavailable"
		if sk != nil {
			if s, err := sk.Get(ctx, id); err == nil && s.Enabled {
				v = s.Pin()
			}
		}
		p.Skills[id] = v
	}
	for _, id := range d.Extensions {
		v := "unavailable"
		if ex != nil {
			if e, err := ex.Get(ctx, id); err == nil && e.Usable() == nil {
				v = e.Version() + "/" + e.ApprovedDigest()
			}
		}
		p.Extensions[id] = v
	}
	return p
}

// JobResolve returns the skills and extensions a job's thread gets, pinned to
// what is installed now.
func JobResolve(ctx context.Context, d watchers.Definition, sk *skills.Store, ex *extensions.Store) ([]missions.SkillRef, []missions.ExtensionRef, error) {
	rs, err := sk.Resolve(ctx, d.Skills)
	if err != nil {
		return nil, nil, err
	}
	re, err := ex.Resolve(ctx, d.Extensions)
	if err != nil {
		return nil, nil, err
	}
	var sks []missions.SkillRef
	for _, s := range rs {
		sks = append(sks, missions.SkillRef{ID: s.ID, Version: s.Pin})
	}
	var exts []missions.ExtensionRef
	for _, e := range re {
		exts = append(exts, missions.ExtensionRef{ID: e.ID, Version: e.Version})
	}
	return sks, exts, nil
}

// SkillText loads the text of a skill a thread was given, at the version it
// was given.
func SkillText(st *skills.Store) func(context.Context, missions.SkillRef) (string, string, error) {
	return func(ctx context.Context, ref missions.SkillRef) (string, string, error) {
		return st.Load(ctx, ref.ID, ref.Version)
	}
}

// JobOutcome is how a job's thread ended.
func JobOutcome(d *missions.Detail) watchers.TaskOutcome {
	o := watchers.TaskOutcome{USD: d.Spending.USD}
	switch d.Status {
	case missions.StatusFinished:
		o.Done, o.Status = true, watchers.RunFinished
	case missions.StatusFailed:
		o.Done, o.Status = true, watchers.RunFailed
	case missions.StatusStopped:
		o.Done, o.Status = true, watchers.RunStopped
	}
	for i := len(d.Turns) - 1; i >= 0; i-- {
		if d.Turns[i].Role == "kestiro" && strings.TrimSpace(d.Turns[i].Text) != "" {
			o.Summary = d.Turns[i].Text
			break
		}
	}
	if d.Error != nil {
		o.Code = d.Error.Code
		// Why it did not finish says more than its last words.
		if o.Status != watchers.RunFinished || o.Summary == "" {
			o.Summary = d.Error.Detail
		}
	}
	return o
}

// JobOpenPulls counts the fixes that are an open pull request or wait for a
// person to approve one. A pull request that was merged or closed on the code
// host no longer counts, as far as the host answers.
func JobOpenPulls(svc *deliver.Service) func(context.Context, []string) (int, error) {
	return func(ctx context.Context, ids []string) (int, error) {
		n := 0
		for _, id := range ids {
			r, err := svc.Get(ctx, id)
			if err != nil {
				continue // the project and its fixes were removed
			}
			if r.Status == deliver.StatusOpened {
				if now, err := svc.Refresh(ctx, id); err == nil && now != nil {
					r = now
				}
			}
			if r.Status == deliver.StatusOpened || r.Status == deliver.StatusWaiting {
				n++
			}
		}
		return n, nil
	}
}

// CapLevels limits what is done by itself to the most a job may do.
func CapLevels(of func(context.Context) (deliver.Levels, error), most autonomy.Level) func(context.Context) (deliver.Levels, error) {
	return func(ctx context.Context) (deliver.Levels, error) {
		l, err := of(ctx)
		if err != nil {
			return l, err
		}
		env := map[string]autonomy.Level{}
		for e, lv := range l.Env {
			env[e] = min(lv, most)
		}
		l.Env = env
		return l, nil
	}
}

// GET /scheduled-jobs/policies
func (a *automationAPI) hListJobPolicies(w http.ResponseWriter, r *http.Request) {
	list := watchers.Policies{Paths: a.s.gpaths}.List()
	out := make([]JobPolicyView, 0, len(list))
	for _, p := range list {
		out = append(out, JobPolicyView{ID: p.ID, Name: p.Name, About: p.About, Problem: p.Problem, OwnFile: p.OwnFile})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
}
