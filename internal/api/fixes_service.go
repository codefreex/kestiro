// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"errors"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/codehost"
	"github.com/codefreex/kestiro/pkg/extensions/connectors"
	"github.com/codefreex/kestiro/pkg/fix"
	"github.com/codefreex/kestiro/pkg/fix/deliver"
	"github.com/codefreex/kestiro/pkg/router/config"
)

// fixesAPI keeps the fixes of this computer in step with the code hosts and
// tells the open pages what happens to them, whoever does it: this console, a
// command or a watcher.
type fixesAPI struct {
	s   *Server
	svc *deliver.Service
}

// fixSweepEvery is how often open pull requests are read. Tests shorten it.
var fixSweepEvery = time.Minute

func (s *Server) mountFixes(mux *http.ServeMux) {
	conns := &connectors.Store{DB: s.o.DB, Keys: lazyKeys{s}, Now: s.o.Now}
	f := &fixesAPI{s: s, svc: &deliver.Service{DB: s.o.DB, Findings: s.fnd, Approvals: s.appr, Recorder: s.rec, Now: s.o.Now,
		// The account a person connected here comes before the ones in the
		// environment of the terminal.
		Accounts:   codehost.Accounts{Getenv: os.Getenv, SavedFirst: true, Connected: conns.CodeHostAccount},
		Automation: func(ctx context.Context) (deliver.Levels, error) { return FixLevels(ctx, s.o.DB) },
		Stopped: func(context.Context) (string, bool) {
			e, on := s.kill.Stopped("", "")
			return e.Reason, on
		},
		Tell: s.o.Runners.FixAlert, Checked: s.o.Runners.DeployAlert}}
	s.fixes = f

	const v = "/api/v1"
	h := func(pattern string, fn http.HandlerFunc) { mux.HandleFunc(pattern, fn) }
	person := func(pattern string, fn http.HandlerFunc) { mux.HandleFunc(pattern, s.personOnly(fn)) }
	h("GET "+v+"/fixes/{fix_id}/proposal", f.hProposal)
	h("POST "+v+"/fixes/{fix_id}/refresh", f.hRefresh)
	person("POST "+v+"/fixes/{fix_id}/undo", f.hUndo)
	h("GET "+v+"/projects/{project_id}/fix-rules", f.hRules)
	person("PUT "+v+"/projects/{project_id}/fix-rules", f.hPutRules)
	h("GET "+v+"/deploy-checks", f.hDeploys)
	person("POST "+v+"/deploy-checks", f.hCheckDeploy)

	seq, _ := f.svc.LastSeq(s.runCtx)
	s.wg.Add(2)
	go func() { defer s.wg.Done(); f.follow(s.runCtx, seq) }()
	go func() { defer s.wg.Done(); f.sweep(s.runCtx) }()
}

func (s *Server) protectedBranches(root string) []string {
	pc, _, err := config.LoadProject(s.o.Home, root, false)
	if err != nil || pc == nil {
		return nil
	}
	return pc.ProtectedBranches
}

// follow announces what happened to fixes, and the step that a running fix is
// at. The steps are kept with the fix, so a page that is opened later shows
// all of them.
func (f *fixesAPI) follow(ctx context.Context, seq int64) {
	at := map[string]int{}
	t := time.NewTicker(f.s.o.WatchInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		// The steps first: a finished fix is announced after its last step.
		running, err := f.svc.List(ctx, deliver.Filter{Statuses: []deliver.Status{deliver.StatusMaking, deliver.StatusTesting}})
		if err == nil {
			now := map[string]int{}
			for _, r := range running {
				n := len(r.Steps) * 2
				if n > 0 && r.Steps[len(r.Steps)-1].State != fix.StepRunning {
					n++
				}
				now[r.ID] = n
				if at[r.ID] != n {
					f.s.bus.signal(RuntimeEvent{Source: "fix", Kind: "fix.step", ActorKind: "kestiro", ActorName: "Kestiro", Title: fixStepTitle(r), Subject: fixSubject(r.ID, r.FindingID)})
				}
			}
			at = now
		}
		happened, err := f.svc.Since(ctx, seq, 200)
		if err != nil {
			continue
		}
		for _, h := range happened {
			seq = h.Seq
			ev := RuntimeEvent{TS: h.At, Source: "fix", Kind: "fix." + h.Kind, ActorKind: actorKindOf(h.Actor), ActorName: h.Actor, Title: h.Text, Subject: fixSubject(h.FixID, h.FindingID)}
			if ev.ActorKind == "kestiro" {
				ev.ActorName = "Kestiro"
			}
			if h.FixID == "" {
				ev.Subject = &SubjectRef{Type: "project", ID: h.ProjectID, Label: "Rules for fixes"}
			}
			f.s.bus.Publish(ev)
		}
	}
}

func fixSubject(id, findingID string) *SubjectRef {
	return &SubjectRef{Type: "fix", ID: id, Label: "Fix for " + findingID}
}

func fixStepTitle(r *deliver.Record) string {
	if len(r.Steps) == 0 {
		return "Making a fix for " + r.FindingID
	}
	return r.FindingID + ": " + r.Steps[len(r.Steps)-1].Title
}

// signal delivers an event to the open pages without keeping it: a step of a
// fix belongs to the fix, not to the activity of the day.
func (b *Bus) signal(ev RuntimeEvent) {
	b.pubMu.Lock()
	defer b.pubMu.Unlock()
	b.mu.Lock()
	defer b.mu.Unlock()
	if ev.TS.IsZero() {
		ev.TS = b.now()
	}
	ev.TS = ev.TS.UTC()
	ev.ID = b.ulid.next(ev.TS)
	for _, c := range b.subs {
		select {
		case c <- ev:
		default:
		}
	}
}

// sweep reads the open pull requests, continues what was approved, and merges
// what the person's rules allow.
func (f *fixesAPI) sweep(ctx context.Context) {
	last := ""
	wait := time.Duration(0)
	for {
		if err := f.svc.Interrupted(ctx); err != nil && ctx.Err() == nil {
			f.s.logf("fixes: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(max(wait, fixSweepEvery)):
		}
		seen, problems := f.svc.Sweep(ctx, "")
		// Many open pull requests are read less often, so that the account's
		// limit on the code host is not used up.
		wait = time.Duration(len(seen)/5) * fixSweepEvery
		text := ""
		if err := errors.Join(problems...); err != nil && ctx.Err() == nil {
			text = err.Error()
		}
		if text != "" && text != last {
			f.s.logf("open pull requests: %s", text)
		}
		last = text
	}
}

// answered continues a fix whose approval was answered here.
func (f *fixesAPI) answered(rec approvals.Record) {
	fixID, _ := rec.Data["fix_id"].(string)
	project, _ := rec.Data["fix_policy_project"].(string)
	if fixID == "" && project == "" {
		return
	}
	f.s.wg.Add(1)
	go func() {
		defer f.s.wg.Done()
		ctx, cancel := context.WithTimeout(f.s.runCtx, 3*time.Minute)
		defer cancel()
		if _, err := f.svc.Answered(ctx, rec); err != nil && !errors.Is(err, deliver.ErrNotFound) {
			f.s.logf("continue the fix after its approval: %v", err)
			f.s.bus.Publish(RuntimeEvent{Source: "fix", Kind: "fix.problem", ActorKind: "kestiro", ActorName: "Kestiro", Title: "An approved fix could not continue: " + plainJobError(fixError(err)),
				Subject: &SubjectRef{Type: "fix", ID: fixID, Label: "Fix"}})
		}
	}()
}

// ---------------------------------------------------------------- handlers

// GET /fixes/{fix_id}/proposal: where a pull request would go, before a person
// says yes.
func (f *fixesAPI) hProposal(w http.ResponseWriter, r *http.Request) {
	p, err := f.svc.Preview(r.Context(), r.PathValue("fix_id"))
	if err != nil {
		f.s.fail(w, r, fixError(err))
		return
	}
	writeJSON(w, http.StatusOK, p)
}

// POST /fixes/{fix_id}/refresh
func (f *fixesAPI) hRefresh(w http.ResponseWriter, r *http.Request) {
	f.s.changeFix(w, r, http.StatusOK, f.svc.Refresh)
}

// POST /fixes/{fix_id}/undo
func (f *fixesAPI) hUndo(w http.ResponseWriter, r *http.Request) {
	f.s.changeFix(w, r, http.StatusOK, func(ctx context.Context, id string) (*deliver.Record, error) {
		rec, err := f.svc.Undo(ctx, id, f.s.o.Actor)
		if err == nil {
			f.s.audit(r, "fix.undone", "Took back the fix for "+rec.FindingID, map[string]any{"how": rec.Undo.Kind})
		}
		return rec, err
	})
}

func (f *fixesAPI) rulesDoc(ctx context.Context, p *deliver.StoredPolicy) (*FixRules, error) {
	hist, err := f.svc.PolicyHistory(ctx, p.ProjectID)
	if err != nil {
		return nil, err
	}
	out := &FixRules{Policy: p.Policy, ProjectID: p.ProjectID, UpdatedAt: p.UpdatedAt, UpdatedBy: p.UpdatedBy, Text: sentence(p.Policy.String()), History: hist, Lowest: deliver.MinReviewFloor}
	if out.Kinds == nil {
		out.Kinds = []string{}
	}
	if w := p.Pending; w != nil {
		out.Pending = &FixRulesWaits{Policy: w.Policy, Text: sentence(w.Policy.String()), ApprovalID: w.ApprovalID, By: w.By, At: w.At.UTC()}
	}
	return out, nil
}

func (f *fixesAPI) project(w http.ResponseWriter, r *http.Request) (string, bool) {
	p, err := f.s.fnd.Project(r.Context(), r.PathValue("project_id"))
	if err != nil {
		f.s.fail(w, r, err)
		return "", false
	}
	return p.ID, true
}

// GET /projects/{project_id}/fix-rules
func (f *fixesAPI) hRules(w http.ResponseWriter, r *http.Request) {
	id, ok := f.project(w, r)
	if !ok {
		return
	}
	p, err := f.svc.Policy(r.Context(), id)
	if err != nil {
		f.s.fail(w, r, err)
		return
	}
	f.writeRules(w, r, p)
}

func (f *fixesAPI) writeRules(w http.ResponseWriter, r *http.Request, p *deliver.StoredPolicy) {
	doc, err := f.rulesDoc(r.Context(), p)
	if err != nil {
		f.s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, doc)
}

// PUT /projects/{project_id}/fix-rules
func (f *fixesAPI) hPutRules(w http.ResponseWriter, r *http.Request) {
	var in FixRulesInput
	if p := decode(r, &in, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	id, ok := f.project(w, r)
	if !ok {
		return
	}
	cur, err := f.svc.Policy(r.Context(), id)
	if err != nil {
		f.s.fail(w, r, err)
		return
	}
	next := cur.Policy
	setIf(&next.AutoMerge, in.AutoMerge)
	setIf(&next.Environment, in.Environment)
	setIf(&next.Production, in.Production)
	setIf(&next.Kinds, in.Kinds)
	setIf(&next.MinReview, in.MinReview)
	setIf(&next.TwoPerson, in.TwoPerson)
	setIf(&next.MaxOpen, in.MaxOpen)
	if more := deliver.AllowsMore(cur.Policy, next); len(more) > 0 && !in.Confirmed {
		p := problemf("conflict", "This lets Kestiro do more by itself. Confirm it first.")
		for _, m := range more {
			p.Errors = append(p.Errors, FieldError{Field: "confirmed", Message: sentence(m)})
		}
		writeProblem(w, r, p)
		return
	}
	now, err := f.svc.SetPolicy(r.Context(), id, next, f.s.o.Actor)
	if err != nil {
		f.s.fail(w, r, fixError(err))
		return
	}
	if now.Pending != nil {
		f.s.audit(r, "fix.rules_asked", "Asked a second person to change what Kestiro may do with fixes: "+next.String(), next)
	} else {
		f.s.audit(r, "fix.rules_changed", "Changed what Kestiro may do with fixes: "+next.String(), next)
	}
	f.writeRules(w, r, now)
}

func setIf[T any](to *T, v *T) {
	if v != nil {
		*to = *v
	}
}

// GET /deploy-checks
func (f *fixesAPI) hDeploys(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	fl := deliver.DeployFilter{ProjectID: q.Get("project"), Limit: 1000}
	if ref := q.Get("finding"); ref != "" {
		fd, err := f.s.fnd.Get(r.Context(), fl.ProjectID, ref)
		if err != nil {
			f.s.fail(w, r, err)
			return
		}
		fl.FindingUID = fd.UID
	}
	list, err := f.svc.Deploys(r.Context(), fl)
	if err != nil {
		f.s.fail(w, r, err)
		return
	}
	if list == nil {
		list = []*deliver.DeployCheck{}
	}
	listPage(w, r, list, true)
}

// DeployCheckRequest asks for the proofs to be run again after a deploy.
type DeployCheckRequest struct {
	ProjectID     string   `json:"project_id"`
	Target        string   `json:"target,omitempty"`
	Environment   string   `json:"environment,omitempty"`
	OwnProduction bool     `json:"i_own_this_production_system,omitempty"`
	Commit        string   `json:"commit,omitempty"`
	Findings      []string `json:"findings,omitempty"`
	AtMost        int      `json:"at_most,omitempty"`
}

func fixCount(n int, word string) string {
	if n != 1 {
		word += "s"
	}
	return strconv.Itoa(n) + " " + word
}

// POST /deploy-checks
func (f *fixesAPI) hCheckDeploy(w http.ResponseWriter, r *http.Request) {
	s := f.s
	var in DeployCheckRequest
	if p := decode(r, &in, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	in.Target, in.Commit = strings.TrimSpace(in.Target), strings.TrimSpace(in.Commit)
	switch {
	case in.ProjectID == "":
		writeProblem(w, r, invalidField("project_id", "Choose a project."))
		return
	case in.Target == "" && in.Commit == "":
		writeProblem(w, r, invalidField("target", "Say what was deployed: the address, the commit, or both."))
		return
	case in.AtMost < 0:
		writeProblem(w, r, invalidField("at_most", "Must be 1 or more."))
		return
	}
	proj, err := s.fnd.Project(r.Context(), in.ProjectID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	for _, ref := range in.Findings {
		if _, err := s.fnd.Get(r.Context(), proj.ID, ref); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	if s.o.Runners.Deployed == nil {
		writeProblem(w, r, problemf("engine_unavailable", "Checks after a deploy are not part of this build."))
		return
	}
	o := deliver.DeployRun{ProjectID: proj.ID, Root: proj.Root, Target: in.Target, Env: in.Environment, OwnProduction: in.OwnProduction, Commit: in.Commit,
		Findings: in.Findings, AtMost: in.AtMost, By: s.o.Actor}
	job := s.jobs.start("deploy_check", &SubjectRef{Type: "project", ID: proj.ID, Label: proj.Name}, func(ctx context.Context, progress func(float64)) error {
		list, err := s.o.Runners.Deployed(ctx, f.svc, o)
		if err != nil {
			return s.toProblem(r, fixError(err))
		}
		still := 0
		for _, c := range list {
			if c.State == deliver.DeployStill {
				still++
			}
		}
		title := fixCount(len(list), "finding") + " checked after the deploy of " + proj.Name
		if still > 0 {
			title += ": " + fixCount(still, "flaw") + " still there"
		}
		s.bus.Publish(RuntimeEvent{Source: "fix", Kind: "fix.deploy_checked", ActorKind: "human", ActorName: s.o.Actor, Title: title, Subject: &SubjectRef{Type: "project", ID: proj.ID, Label: proj.Name}})
		return nil
	}, nil)
	s.audit(r, "fix.deploy_check", "Checked the deployed version of "+proj.Name, map[string]any{"target": in.Target, "commit": in.Commit})
	writeJSON(w, http.StatusAccepted, job)
}
