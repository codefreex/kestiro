// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/codefreex/kestiro/pkg/codehost"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/fix"
	"github.com/codefreex/kestiro/pkg/fix/deliver"
	"github.com/codefreex/kestiro/pkg/github"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/scan"
)

// fixExtra is how earlier versions kept the diffs and logs of a fix. Such fixes
// can still be read.
type fixExtra struct {
	Branch  string         `json:"branch,omitempty"`
	TestCmd string         `json:"test_cmd,omitempty"`
	Diffs   map[int]string `json:"diffs"`
	Logs    map[int]string `json:"logs"`
	Passed  map[int]string `json:"status"`
}

// POST /findings/{finding_id}/fix
func (s *Server) hStartFix(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Candidates *int     `json:"candidates"`
		BudgetUSD  *float64 `json:"budget_usd"`
	}
	if p := decode(r, &body, true); p != nil {
		writeProblem(w, r, p)
		return
	}
	n := 3
	if body.Candidates != nil {
		n = *body.Candidates
	}
	if n < 1 || n > 5 {
		writeProblem(w, r, invalidField("candidates", "Choose 1 to 5 candidate fixes."))
		return
	}
	if body.BudgetUSD != nil && *body.BudgetUSD < 0 {
		writeProblem(w, r, invalidField("budget_usd", "Must be 0 or more."))
		return
	}
	f, err := s.getFinding(r.Context(), r.PathValue("finding_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if f.Status == core.StatusFixed || f.Status == core.StatusAccepted {
		why := "is fixed already"
		if f.Status == core.StatusAccepted {
			why = "is an accepted risk"
		}
		writeProblem(w, r, problemf("conflict", "%s %s, so there is nothing to fix.", f.ID, why))
		return
	}
	if s.posture.startCodeFix(w, r, f) { // the setting of a connected account
		return
	}
	if s.o.Runners.Fix == nil {
		writeProblem(w, r, problemf("engine_unavailable", "Fixes are not part of this build."))
		return
	}
	// A safe version of a package is computed, so it needs no model.
	if ms := s.modelState(r.Context()); !ms.Connected && scan.Kind(f.Kind) != scan.KindDeps {
		writeProblem(w, r, problemf("engine_unavailable", "%s", ms.Reason))
		return
	}
	if ok, why := s.isolatingSandbox(r.Context()); !ok {
		writeProblem(w, r, problemf("engine_unavailable", "%s", why))
		return
	}
	proj, err := s.fnd.Project(r.Context(), f.ProjectID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	id := core.NewID("fix")
	began, failed := make(chan *deliver.Record, 1), make(chan error, 1)
	s.jobs.start("fix", &SubjectRef{Type: "fix", ID: id, Label: "Fix for " + f.ID}, func(ctx context.Context, progress func(float64)) error {
		_, _, err := s.makeFix(ctx, deliver.MakeRun{ID: id, Finding: f, Origin: deliver.OriginPerson, By: s.o.Actor, Root: proj.Root,
			Began: func(r *deliver.Record) { began <- r }}, n, body.BudgetUSD)
		failed <- err
		return err
	}, nil)
	select {
	case rec := <-began:
		s.audit(r, "fix.started", "Started a fix for "+f.ID, map[string]any{"candidates": n})
		writeJSON(w, http.StatusAccepted, s.fixDoc(rec, nil))
	case err := <-failed:
		if err == nil {
			err = problemf("conflict", "There is nothing to fix in %s.", f.ID)
		}
		s.fail(w, r, fixError(err))
	}
}

// makeFix runs the fix engine and keeps what it does, step by step.
func (s *Server) makeFix(ctx context.Context, m deliver.MakeRun, candidates int, budgetUSD *float64) (*deliver.Record, *fix.Result, error) {
	m.Protected = s.protectedBranches(m.Root)
	uid := m.Finding.UID
	m.Run = func(ctx context.Context) (*fix.Result, error) {
		return s.o.Runners.Fix(ctx, m.Root, uid, candidates, budgetUSD)
	}
	return s.fixes.svc.Make(ctx, m)
}

// recordedFix is Runners.Fix for work that Kestiro does in a thread: the
// result is on the Fixes page like any other.
func (s *Server) recordedFix(ctx context.Context, root, ref string, candidates int, budgetUSD *float64) (*fix.Result, error) {
	p, err := s.fnd.ProjectByRoot(ctx, root)
	if err != nil {
		return nil, err
	}
	f, err := s.fnd.Get(ctx, p.ID, ref)
	if err != nil {
		return nil, err
	}
	_, res, err := s.makeFix(ctx, deliver.MakeRun{Finding: f, Origin: deliver.OriginThread, By: deliver.Kestiro, Root: p.Root}, candidates, budgetUSD)
	return res, err
}

// fixError keeps the texts that are written for people.
func fixError(err error) error {
	var p *Problem
	var ee *core.ExitError
	var he *codehost.Error
	var ge *github.Error
	var nc *codehost.NotConnected
	var ne *url.Error
	switch {
	case err == nil || errors.As(err, &p):
		return err
	case errors.As(err, &nc):
		return problemf("conflict", "%s", sentence(nc.Error()))
	case errors.As(err, &ee):
		return err
	case errors.Is(err, deliver.ErrNotFound):
		return problemf("not_found", "There is no such fix.")
	case errors.Is(err, deliver.ErrBusy):
		return problemf("conflict", "%s", sentence(err.Error()))
	case errors.As(err, &he), errors.As(err, &ge):
		return problemf("conflict", "%s", sentence(plainJobError(err)))
	case errors.As(err, &ne):
		return problemf("conflict", "The code host could not be reached: %s", sentence(plainJobError(ne.Err)))
	}
	return err
}

// ---------------------------------------------------------------- documents

var fixStatuses = []string{"queued", "generating", "testing", "ready", "waiting_for_approval", "pr_opened", "merged", "closed", "undone", "failed", "cancelled"}

func (s *Server) fixSummary(r *deliver.Record) FixSummary {
	out := FixSummary{ID: r.ID, FindingUID: r.FindingUID, FindingID: r.FindingID, FindingTitle: r.FindingTitle, Status: string(r.Status), PR: pullDoc(r.Pull),
		CreatedAt: r.CreatedAt.UTC(), UpdatedAt: timePtr(r.UpdatedAt.UTC()),
		fixSummaryMore: fixSummaryMore{StatusText: r.Status.Label(), Origin: r.Origin, Package: r.Package}}
	if w := r.Winner(); w != nil {
		out.ShownBy = w.Shown
		if u := w.Upgrade; u != nil && out.Package == "" {
			out.Package = u.Name + " " + u.To
		}
	}
	if p := r.Production; p != nil {
		out.Production = &FixProduction{CheckID: p.Check, State: p.State, Text: p.Text, Environment: p.Environment, At: p.At.UTC()}
	}
	return out
}

func pullDoc(p *deliver.Pull) *PullRequest {
	if p == nil {
		return nil
	}
	host := p.Host
	if host == "" {
		host = codehost.GitHub
	}
	out := &PullRequest{URL: p.URL, Number: p.Number, State: p.State, Branch: p.Branch, pullMore: pullMore{Host: string(host), HostName: host.Name(), RequestName: host.Request(),
		Repo: p.Repo, Base: p.Base, Draft: p.Draft, Blocked: p.Blocked}}
	if !p.OpenedAt.IsZero() {
		out.OpenedAt = timePtr(p.OpenedAt.UTC())
	}
	if !p.CheckedAt.IsZero() {
		out.CheckedAt = timePtr(p.CheckedAt.UTC())
	}
	if c := p.Checks; c != nil {
		out.Checks = &PullChecks{State: c.State, Items: []PullCheck{}}
		for _, i := range c.Items {
			out.Checks.Items = append(out.Checks.Items, PullCheck{Name: i.Name, State: i.State, URL: i.URL})
		}
	}
	return out
}

// testSummary counts the project's tests. status is what they say as a whole.
func testSummary(status string, c *fix.TestCounts) TestSummary {
	out := TestSummary{Status: status}
	if c != nil {
		out.Passed, out.Failed, out.Skipped = c.Passed, c.Failed, c.Skipped
	}
	return out
}

func candidateTests(res *fix.Result, c *fix.Candidate) string {
	switch {
	case c.Discarded != "" && !c.TestsPassed && c.Tests == nil:
		return "error"
	case !c.TestsPassed || c.BuildPassed != nil && !*c.BuildPassed:
		return "failed"
	case res.NoTests:
		return "not_run"
	}
	return "passed"
}

func (s *Server) candidateDoc(res *fix.Result, c *fix.Candidate, rank int) FixCandidate {
	out := FixCandidate{No: c.N, Rank: rank, Summary: c.Summary, FilesChanged: len(c.Files), LinesAdded: c.Added, LinesRemoved: c.Deleted,
		Tests: testSummary(candidateTests(res, c), c.Tests), ProofAfter: "not_run",
		fixCandidateMore: fixCandidateMore{ShownBy: c.Shown, Discarded: c.Discarded, Breaking: c.Breaking, Unreviewed: c.Unreviewed, Linters: c.Linters,
			FileChecks: c.FileChecks, Upgrade: c.Upgrade}}
	if c.Shown != "" {
		out.ShownText = fix.ShownText(c.Shown)
	}
	if c.ProofGone != nil {
		out.ProofAfter = "still_reproduces"
		if *c.ProofGone {
			out.ProofAfter = "blocked"
		}
	}
	if rv := c.Review; rv != nil {
		out.VerifierScore = ptr(rv.Score)
		out.Review = &FixReview{Model: rv.Model, Score: rv.Score, Approved: rv.Approved(), Correctness: rv.Correctness, Security: rv.Security, SideEffects: rv.SideEffects, Notes: rv.Notes,
			Objection: rv.Reason(), StopsWorking: rv.StopsWorking}
	}
	return out
}

func (s *Server) fixDoc(r *deliver.Record, hist []deliver.Event) *Fix {
	out := &Fix{FixSummary: s.fixSummary(r), Candidates: []FixCandidate{}, ApprovalID: r.ApprovalID,
		fixMore: fixMore{Title: r.Title, StartedBy: r.StartedBy, Steps: r.Steps, Merge: r.Merge, History: hist, Actions: fixActions(r), PublishedBranch: r.PushedTo}}
	if r.Error != "" {
		out.Error = problemf("conflict", "%s", sentence(redact.String(r.Error)))
		out.Error.Title = r.Status.Label()
	}
	if u := r.Undo; u != nil {
		out.Undo = &FixUndo{Kind: u.Kind, By: u.By, At: u.At.UTC(), Text: u.Text, PR: pullDoc(u.Pull)}
	}
	res := r.Result
	if res == nil {
		return out
	}
	out.ChosenCandidate, out.Branch, out.Isolation, out.TestCommand, out.Notes = res.Winner, res.Branch, res.Isolation, res.TestCmd, res.Notes
	if res.RootCause != nil {
		out.RootCause = res.RootCause.Cause
	}
	if res.TestsBefore != nil {
		out.TestsBefore = ptr(testSummary(countStatus(res.TestsBefore), res.TestsBefore))
	}
	rank := map[int]int{}
	for i, c := range fix.Rank(slices.Clone(res.Candidates)) {
		rank[c.N] = i + 1
	}
	for _, c := range res.Candidates {
		n := rank[c.N]
		if c.Rank > 0 {
			n = c.Rank
		}
		out.Candidates = append(out.Candidates, s.candidateDoc(res, c, n))
	}
	return out
}

func countStatus(c *fix.TestCounts) string {
	switch {
	case c.Failed > 0:
		return "failed"
	case c.Passed == 0:
		return "not_run"
	}
	return "passed"
}

// fixActions are what a person can do with a fix now.
func fixActions(r *deliver.Record) (out []string) {
	switch r.Status {
	case deliver.StatusReady:
		out = []string{"open_pull_request", "undo"}
	case deliver.StatusWaiting:
		out = []string{"undo"}
	case deliver.StatusOpened:
		out = []string{"refresh", "undo"}
	case deliver.StatusMerged:
		if r.Undo == nil || r.Undo.Pull != nil && r.Undo.Pull.State == codehost.PullClosed {
			return []string{"undo"}
		}
		out = []string{"refresh"}
	}
	return out
}

// ---------------------------------------------------------------- reading

// fixList returns every fix of this computer, newest first: the recorded ones
// and those that older versions kept.
func (s *Server) fixList(ctx context.Context, f deliver.Filter) ([]FixSummary, error) {
	recs, err := s.fixes.svc.List(ctx, f)
	if err != nil {
		return nil, err
	}
	out := make([]FixSummary, 0, len(recs))
	for _, r := range recs {
		out = append(out, s.fixSummary(r))
	}
	if len(f.Statuses) > 0 {
		return out, nil
	}
	old, err := recList[Fix](ctx, s, "fix")
	if err != nil {
		return nil, err
	}
	for _, fx := range old {
		if f.FindingUID != "" && fx.FindingUID != f.FindingUID {
			continue
		}
		if f.ProjectID != "" {
			if fd, err := s.fnd.Get(ctx, "", fx.FindingUID); err != nil || fd.ProjectID != f.ProjectID {
				continue
			}
		}
		out = append(out, fx.FixSummary)
	}
	slices.SortStableFunc(out, func(a, b FixSummary) int { return b.CreatedAt.Compare(a.CreatedAt) })
	return out, nil
}

// GET /fixes
func (s *Server) hListFixes(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	st, finding := q.Get("status"), q.Get("finding")
	if st != "" && !slices.Contains(fixStatuses, st) {
		writeProblem(w, r, invalidField("status", "That is not a fix status."))
		return
	}
	all, err := s.fixList(r.Context(), deliver.Filter{ProjectID: q.Get("project"), Limit: 10000})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := []FixSummary{}
	for _, fx := range all {
		if (st == "" || fx.Status == st) && (finding == "" || fx.FindingUID == finding || fx.FindingID == finding) {
			out = append(out, fx)
		}
	}
	listPage(w, r, out, true)
}

func (s *Server) getFix(ctx context.Context, id string) (*Fix, error) {
	rec, err := s.fixes.svc.Get(ctx, id)
	if err == nil {
		hist, err := s.fixes.svc.History(ctx, rec.ID)
		if err != nil {
			return nil, err
		}
		return s.fixDoc(rec, hist), nil
	}
	if !errors.Is(err, deliver.ErrNotFound) {
		return nil, err
	}
	var fx Fix
	ok, err := s.recGet(ctx, "fix", id, &fx)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, problemf("not_found", "There is no such fix.")
	}
	if fx.Candidates == nil {
		fx.Candidates = []FixCandidate{}
	}
	return &fx, nil
}

// GET /fixes/{fix_id}
func (s *Server) hGetFix(w http.ResponseWriter, r *http.Request) {
	fx, err := s.getFix(r.Context(), r.PathValue("fix_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, fx)
}

// fixText is a candidate with its diff and its tests.
type fixText struct {
	diff string
	run  TestRun
}

func (s *Server) candidate(r *http.Request) (*fixText, error) {
	ctx, id := r.Context(), r.PathValue("fix_id")
	n, err := strconv.Atoi(r.PathValue("candidate_no"))
	if err != nil || n < 1 {
		return nil, problemf("not_found", "Candidate numbers start at 1.")
	}
	none := problemf("not_found", "This fix has no candidate %d.", n)
	rec, err := s.fixes.svc.Get(ctx, id)
	if errors.Is(err, deliver.ErrNotFound) {
		return s.oldCandidate(ctx, id, n, none)
	}
	if err != nil {
		return nil, err
	}
	if rec.Result == nil {
		return nil, none
	}
	for _, c := range rec.Result.Candidates {
		if c.N != n {
			continue
		}
		t, err := s.fixes.svc.Texts(ctx, id, n)
		if err != nil {
			return nil, fixError(err)
		}
		st := testSummary(candidateTests(rec.Result, c), c.Tests)
		out := &fixText{diff: t.Diff, run: TestRun{Status: st.Status, Command: rec.Result.TestCmd, Passed: st.Passed, Failed: st.Failed, Skipped: st.Skipped, Cases: []TestCase{}, Log: t.Log}}
		if b := rec.Result.TestsBefore; b != nil {
			out.run.Baseline = ptr(testSummary(countStatus(b), b))
		}
		if c.Tests != nil {
			var ms int64
			for _, tc := range c.Tests.Cases {
				row := TestCase{Name: tc.Name, Status: tc.Status, BaselineStatus: tc.Before}
				if row.BaselineStatus == "" && rec.Result.TestsBefore != nil && len(rec.Result.TestsBefore.Cases) > 0 {
					row.BaselineStatus = "not_run" // the test is new
				}
				if tc.DurationMS > 0 {
					row.DurationMS = ptr(tc.DurationMS)
					ms += tc.DurationMS
				}
				out.run.Cases = append(out.run.Cases, row)
			}
			if ms > 0 {
				out.run.DurationMS = ptr(ms)
			}
		}
		return out, nil
	}
	return nil, none
}

func (s *Server) oldCandidate(ctx context.Context, id string, n int, none *Problem) (*fixText, error) {
	fx, err := s.getFix(ctx, id)
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(fx.Candidates, func(c FixCandidate) bool { return c.No == n }) {
		return nil, none
	}
	var ex fixExtra
	if ok, err := s.recGet(ctx, "fix_extra", id, &ex); err != nil || !ok {
		return nil, problemf("not_found", "The details of this candidate are not stored.")
	}
	st := ex.Passed[n]
	if st == "" {
		st = "not_run"
	}
	return &fixText{diff: ex.Diffs[n], run: TestRun{Status: st, Command: ex.TestCmd, Cases: []TestCase{}, Log: ex.Logs[n]}}, nil
}

// GET /fixes/{fix_id}/candidates/{candidate_no}/diff
func (s *Server) hFixDiff(w http.ResponseWriter, r *http.Request) {
	c, err := s.candidate(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "text/x-diff; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(c.diff))
}

// GET /fixes/{fix_id}/candidates/{candidate_no}/tests
func (s *Server) hFixTests(w http.ResponseWriter, r *http.Request) {
	c, err := s.candidate(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, c.run)
}

// ---------------------------------------------------------------- what a person does

// changeFix runs a change that a person asked for. It goes on when the page is
// closed in the meantime.
func (s *Server) changeFix(w http.ResponseWriter, r *http.Request, status int, change func(ctx context.Context, id string) (*deliver.Record, error)) {
	id := r.PathValue("fix_id")
	if _, err := s.fixes.svc.Get(r.Context(), id); errors.Is(err, deliver.ErrNotFound) {
		if _, err := s.getFix(r.Context(), id); err == nil {
			writeProblem(w, r, problemf("conflict", "This fix was made by an older version of Kestiro. Make it again to go on from here."))
			return
		}
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 3*time.Minute)
	defer cancel()
	rec, err := change(ctx, id)
	if err != nil {
		s.fail(w, r, fixError(err))
		return
	}
	hist, err := s.fixes.svc.History(ctx, rec.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, status, s.fixDoc(rec, hist))
}

// POST /fixes/{fix_id}/pull-request
func (s *Server) hFixPullRequest(w http.ResponseWriter, r *http.Request) {
	var body struct {
		CandidateNo *int  `json:"candidate_no"`
		Ready       *bool `json:"ready"`
	}
	if p := decode(r, &body, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	fx, err := s.getFix(r.Context(), r.PathValue("fix_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if body.CandidateNo == nil || *body.CandidateNo < 1 {
		writeProblem(w, r, invalidField("candidate_no", "Choose a candidate."))
		return
	}
	if fx.Status != "ready" {
		writeProblem(w, r, problemf("conflict", "A pull request can be opened only for a fix that is ready."))
		return
	}
	if *body.CandidateNo != fx.ChosenCandidate {
		writeProblem(w, r, invalidField("candidate_no", fmt.Sprintf("Only candidate %d (the one that passed every check) is on the fix branch.", fx.ChosenCandidate)))
		return
	}
	s.changeFix(w, r, http.StatusAccepted, func(ctx context.Context, id string) (*deliver.Record, error) {
		rec, err := s.fixes.svc.OpenPull(ctx, id, s.o.Actor, body.Ready == nil || !*body.Ready)
		if err == nil {
			s.audit(r, "fix.pr_opened", "Opened "+rec.Pull.Host.Request()+" for "+rec.FindingID, map[string]any{"url": rec.Pull.URL})
		}
		return rec, err
	})
}
