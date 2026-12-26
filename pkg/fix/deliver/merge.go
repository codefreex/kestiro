// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package deliver

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/assets"
	"github.com/codefreex/kestiro/pkg/autonomy"
	"github.com/codefreex/kestiro/pkg/codehost"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/fix"
	"github.com/codefreex/kestiro/pkg/guard/recorder"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/scan"
)

// Merge states.
const (
	MergeOff      = "off"      // the project does not merge automatically
	MergeNo       = "no"       // a rule is not met, and that does not change by itself
	MergeWaiting  = "waiting"  // for example for the project's checks
	MergeApproval = "approval" // a person has to say yes
	MergeDone     = "merged"
)

// Condition is one rule of automatic merging. Every one must be true.
type Condition struct {
	Key  string `json:"key"`
	Text string `json:"text"`
	OK   bool   `json:"ok"`
	// Wait is true for a condition that can still become true by itself.
	Wait   bool   `json:"wait,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// Merge is what automatic merging decided about a fix.
type Merge struct {
	State      string      `json:"state"`
	Text       string      `json:"text"`
	Conditions []Condition `json:"conditions,omitempty"`
	CheckedAt  time.Time   `json:"checked_at"`
	// ReadyAt is when Kestiro took the pull request out of draft.
	ReadyAt *time.Time `json:"ready_at,omitempty"`
	// Head is the commit that a person was asked about.
	Head string `json:"head_commit,omitempty"`
	By   string `json:"by,omitempty"`
}

// readySettle is how long Kestiro waits after a pull request is no longer a
// draft, so that checks that only then start are seen.
const readySettle = time.Minute

// facts is everything the conditions look at.
type facts struct {
	policy Policy
	rec    *Record
	pull   *codehost.Pull
	checks *codehost.Checks
	def    string // the host's default branch
	level  autonomy.Decision
	stop   error
}

// conditions says for every rule whether it is met. It decides nothing by
// itself and asks nobody, so the same facts always give the same answer.
func conditions(f facts) []Condition {
	p, r, w := f.policy, f.rec, f.rec.Winner()
	var out []Condition
	add := func(key, text string, ok bool, detail string) *Condition {
		if ok {
			detail = ""
		}
		out = append(out, Condition{Key: key, Text: text, OK: ok, Detail: redact.String(detail)})
		return &out[len(out)-1]
	}
	prod := p.Environment == string(assets.EnvProduction)
	add("policy", "The project allows automatic merging", p.AutoMerge, "It is turned off")
	add("environment", "Automatic merging is allowed for "+p.Environment, !prod || p.Production, "The main branch goes to production, and nobody allowed automatic merging there")
	kind, detail := mergeKind(r, w)
	allowed := slices.Contains(p.Kinds, kind) || kind == MergePatchUpgrades && slices.Contains(p.Kinds, MergeUpgrades)
	if allowed && p.Environment != string(assets.EnvLab) && kind != MergePatchUpgrades {
		allowed, detail = false, "For "+p.Environment+", only upgrades of the last version number are merged automatically"
	} else if detail == "" {
		detail = "This kind of fix is not one the project merges automatically"
	}
	add("kind", "This kind of fix may be merged automatically", allowed, detail)

	shown := ""
	if w != nil {
		shown = w.Shown
	}
	add("shown", "Something shows that the flaw is gone", w != nil && r.Result.Shown == shown && (shown == fix.ShownByTest || shown == fix.ShownByCheck) && !w.StillReported,
		"No failing test and no check shows it, so only a person may merge it")
	tests := w != nil && w.TestsPassed && !r.Result.NoTests && w.Tests != nil && w.Tests.Passed > 0 && w.Tests.Failed == 0
	add("tests", "The project's tests ran and passed", tests, "The project's tests did not run, or did not all pass")
	add("build", "The build succeeds", w != nil && (w.BuildPassed == nil || *w.BuildPassed), "The build did not succeed")
	add("linters", "The project's linters found nothing new", w != nil && w.LintClean(), "A linter found something new")
	filesOK := w != nil && (w.Valid == nil || *w.Valid)
	if w != nil {
		for _, c := range w.FileChecks {
			filesOK = filesOK && c.State != fix.FileFailed
		}
	}
	add("files", "The changed files are valid", filesOK, "A check of the changed files failed")
	score, family := 0.0, false
	if w != nil && w.Review != nil && w.Review.Approved() {
		score, family = w.Review.Score, w.Review.Family != "" && !strings.EqualFold(w.Review.Family, r.Result.FixerFamily)
	}
	add("review", fmt.Sprintf("A model of another family reviewed it with at least %.0f in 100", p.MinReview*100), family && score >= p.MinReview && score >= MinReviewFloor, fmt.Sprintf("The review gave %.0f in 100", score*100))
	add("breaking", "No breaking change is known", w != nil && !w.Breaking && (w.Upgrade == nil || !w.Upgrade.Breaking), "The new version may break something")

	open := f.pull != nil && r.Pull != nil && f.pull.State == codehost.PullOpen
	add("open", "The pull request is open", open, "It is not open")
	add("own", "It is the branch that Kestiro made", open && !f.pull.FromElsewhere(), "It comes from another repository")
	add("same", "Nobody changed the pull request after it was tested", open && r.Pull.HeadSHA != "" && strings.EqualFold(f.pull.HeadSHA, r.Pull.HeadSHA), "It has commits that Kestiro did not test")
	add("base", "It goes into the main branch", open && f.def != "" && f.pull.Base == f.def, "It goes into another branch")
	state := codehost.CheckNone
	if f.checks != nil {
		state = f.checks.State
	}
	c := add("checks", "The project's own checks passed", state == codehost.CheckPassed, map[string]string{codehost.CheckFailed: "A check failed", codehost.CheckRunning: "They are still running",
		codehost.CheckNone: "No check of the project reported anything"}[state])
	c.Wait = !c.OK && state != codehost.CheckFailed
	blocked := ""
	if f.pull != nil {
		blocked = f.pull.Blocked
	}
	c = add("host", "The code host allows the merge", open && blocked == "", orText(blocked, "It is not open"))
	c.Wait = !c.OK && open
	lvl := f.level.Outcome.Runs() || f.level.Outcome == autonomy.OutcomeNeedsApproval
	add("level", "The automation level allows it", lvl, fmt.Sprintf("The automation level for %s is %s", p.Environment, f.level.Effective.Label()))
	why := ""
	if f.stop != nil {
		why = f.stop.Error()
	}
	add("stop", "Stop agents is off", f.stop == nil, why).Wait = f.stop != nil
	return out
}

// mergeKind says which rule a fix falls under, "" when it is under none.
func mergeKind(r *Record, w *fix.Candidate) (kind, why string) {
	switch {
	case w == nil:
		return "", "There is no fix"
	case w.Upgrade != nil && len(w.Upgrade.Moved) > 0 && slices.ContainsFunc(w.Upgrade.Moved, func(m fix.Move) bool { return !m.Small() }):
		return MergeUpgrades, "Other packages move to another version too"
	case w.Upgrade != nil && w.Upgrade.PatchLevel():
		return MergePatchUpgrades, ""
	case w.Upgrade != nil:
		return MergeUpgrades, "This upgrade changes more than the last version number"
	}
	switch scan.Kind(r.FindingKind) {
	case scan.KindConfig, scan.KindCI:
		return MergeSettings, ""
	case scan.KindSecrets:
		// A leaked secret must be replaced as well, and only a person can.
		return "", "A fix for a leaked secret always needs a person, because the secret has to be replaced too"
	}
	return MergeCode, ""
}

// level routes a merge under the automation settings of the environment.
func (s *Service) level(ctx context.Context, action autonomy.Action, p Policy, w *fix.Candidate, sessionID string) (autonomy.Decision, error) {
	if s.Automation == nil {
		return autonomy.Decision{Outcome: autonomy.OutcomeRefused}, core.Refused("the automation settings could not be read, so Kestiro does nothing by itself")
	}
	lv, err := s.Automation(ctx)
	if err != nil {
		return autonomy.Decision{Outcome: autonomy.OutcomeRefused}, err
	}
	l, ok := lv.Env[p.Environment]
	if !ok {
		l = autonomy.Suggest
	}
	q := autonomy.Request{Action: action, Env: p.Environment, Level: &l}
	if w != nil && w.Review != nil {
		q.Confidence, q.HasConfidence = w.Review.Score, true
	}
	if sessionID == "" {
		return autonomy.Route(q, lv.Config), nil
	}
	if s.Recorder == nil {
		return autonomy.Decision{Outcome: autonomy.OutcomeRefused}, autonomy.ErrNoRecorder
	}
	if _, err := s.Recorder.Session(ctx, sessionID); err != nil {
		if _, err := s.Recorder.StartSession(ctx, recorder.SessionStart{ID: sessionID, Agent: "kestiro-fix", Team: "kestiro", Source: "autonomy", Mode: "enforce"}); err != nil {
			return autonomy.Decision{Outcome: autonomy.OutcomeRefused}, err
		}
	}
	rt := autonomy.Router{Config: lv.Config, Recorder: autonomy.ChainRecorder{R: s.Recorder}, SessionID: sessionID}
	return rt.Route(ctx, q)
}

// TryMerge looks at an open fix and merges it when every rule of the project
// is met. Otherwise it saves which ones are not.
func (s *Service) TryMerge(ctx context.Context, id string) (*Record, error) {
	free, err := s.hold(ctx, id)
	if err != nil {
		return nil, err
	}
	defer free()
	r, err := s.Refresh(ctx, id)
	if err != nil || r.Status != StatusOpened {
		return r, err
	}
	p, err := s.Policy(ctx, r.ProjectID)
	if err != nil {
		return r, err
	}
	if !p.AutoMerge && r.Merge == nil {
		return r, nil
	}
	t, err := s.target(ctx, r)
	if err != nil {
		return r, err
	}
	pull, checks, err := look(ctx, t.host, r.Pull.Number)
	if err != nil {
		return r, err
	}
	lvl, err := s.level(ctx, autonomy.ActMergeFix, p.Policy, r.Winner(), "")
	if err != nil {
		return r, err
	}
	m := &Merge{CheckedAt: s.now(), Conditions: conditions(facts{policy: p.Policy, rec: r, pull: pull, checks: checks, def: t.info.DefaultBranch, level: lvl, stop: s.notStopped(ctx)})}
	if r.Merge != nil {
		m.ReadyAt, m.Head = r.Merge.ReadyAt, r.Merge.Head
	}
	save := func(state, text string) (*Record, error) {
		m.State, m.Text = state, redact.String(text)
		return s.Update(ctx, id, func(r *Record) error { r.Merge = m; return nil })
	}
	var no, wait []string
	for _, c := range m.Conditions {
		if !c.OK && c.Wait {
			wait = append(wait, orText(c.Detail, c.Text))
		} else if !c.OK {
			no = append(no, orText(c.Detail, c.Text))
		}
	}
	switch {
	case !p.AutoMerge:
		return save(MergeOff, "This project does not merge fixes automatically")
	case len(no) > 0:
		return save(MergeNo, "A person has to merge this: "+strings.Join(no, "; "))
	case len(wait) > 0:
		return save(MergeWaiting, strings.Join(wait, "; "))
	}

	head := r.Pull.HeadSHA
	what := fmt.Sprintf("%s #%d", r.Pull.Host.Request(), r.Pull.Number)
	digest := approvals.ActionDigest("fix_merge", r.Pull.Repo, r.Pull.Number, head)
	const refused = "The merge was not approved, so Kestiro leaves it to you"
	if s.Approvals != nil && r.ApprovalID != "" && m.Head == head {
		// A no about this commit stays a no when the automation level is
		// raised later.
		if rec, err := s.Approvals.Get(ctx, r.ApprovalID); err != nil {
			return r, err
		} else if rec.Final() && !rec.Approved() {
			return save(MergeNo, refused)
		}
	}
	by := Kestiro
	if !lvl.Outcome.Runs() {
		if s.Approvals == nil {
			return save(MergeNo, "A person has to merge this: approvals are not set up here")
		}
		if r.ApprovalID == "" || m.Head != head {
			if _, err := s.level(ctx, autonomy.ActMergeFix, p.Policy, r.Winner(), r.ID); err != nil {
				return r, err // it could not be recorded
			}
			rec, err := s.Approvals.Request(ctx, approvals.Request{Source: approvals.SourceFix, Kind: "fix_merge", Who: Kestiro, Gate: true,
				What: fmt.Sprintf("Merge the fix for %s (%s, %s)", r.FindingID, what, r.FindingTitle), Target: fmt.Sprintf("%s, branch %s (%s)", r.Pull.Repo, r.Pull.Base, p.Environment),
				Undo: "One click opens a change that takes the fix back", Digest: digest, Timeout: approvals.MaxTimeout, ValidFor: approvals.MaxValidFor,
				Data: map[string]any{"fix_id": r.ID, "env": p.Environment}})
			if err != nil {
				return r, err
			}
			m.Head, m.State, m.Text = head, MergeApproval, "Waiting for a person to approve the merge"
			return s.Update(ctx, id, func(r *Record) error { r.Merge, r.ApprovalID = m, rec.ID; return nil })
		}
		rec, err := s.Approvals.Get(ctx, r.ApprovalID)
		switch {
		case err != nil:
			return r, err
		case !rec.Final():
			return save(MergeApproval, "Waiting for a person to approve the merge")
		case !rec.Approved():
			return save(MergeNo, refused)
		}
		by = orText(rec.DecidedBy, "a person")
	}
	if pull.Draft {
		if err := t.host.Ready(ctx, r.Pull.Number); err != nil {
			return r, err
		}
		now := s.now()
		m.ReadyAt = &now
		return save(MergeWaiting, "It is no longer a draft. Kestiro waits a minute for checks that start now")
	}
	if m.ReadyAt != nil && s.now().Sub(*m.ReadyAt) < readySettle {
		return save(MergeWaiting, "It is no longer a draft. Kestiro waits a minute for checks that start now")
	}
	// Everything is met. Record the decision, use the approval, then merge
	// exactly the commit that was tested.
	d, err := s.level(ctx, autonomy.ActMergeFix, p.Policy, r.Winner(), r.ID)
	if err != nil {
		return r, err
	}
	if !d.Outcome.Runs() {
		if d.Outcome != autonomy.OutcomeNeedsApproval || by == Kestiro {
			return save(MergeNo, "The automation level does not allow it any more")
		}
		if _, err := s.Approvals.Consume(ctx, r.ApprovalID, digest); err != nil {
			return save(MergeNo, "The approval could not be used: "+err.Error())
		}
	}
	if err := s.notStopped(ctx); err != nil {
		return save(MergeWaiting, err.Error())
	}
	done, err := t.host.Merge(ctx, r.Pull.Number, codehost.MergeRequest{HeadSHA: head, Message: fmt.Sprintf("Fix %s: %s (#%d)", r.FindingID, r.FindingTitle, r.Pull.Number)})
	if err != nil {
		var ee *core.ExitError
		if errors.As(err, &ee) && ee.Code == core.ExitRefused {
			return save(MergeNo, "The merge was refused: "+err.Error())
		}
		return r, err
	}
	r, err = s.Update(ctx, id, func(r *Record) error {
		r.Pull.take(done, checks, s.now())
		r.Status = StatusMerged
		m.State, m.By, m.Text = MergeDone, by, "Merged automatically: every rule of the project was met"
		if by != Kestiro {
			m.Text = "Merged by Kestiro, approved by " + by
		}
		r.Merge = m
		return nil
	})
	if err != nil {
		return nil, err
	}
	s.unask(ctx, r, Kestiro, what+" is merged")
	return r, s.event(ctx, r, by, "merged", fmt.Sprintf("Merged %s for %s. Take it back with one click, or with kestiro fix undo %s", what, r.FindingID, r.FindingID))
}

// Sweep follows every open fix: it reads the state from the code host, makes
// policy changes that were approved, and merges what the rules allow. Problems
// with one fix do not stop the others.
func (s *Service) Sweep(ctx context.Context, projectID string) (seen []*Record, problems []error) {
	projects, err := s.policyProjects(ctx, projectID)
	if err != nil {
		return nil, []error{err}
	}
	for _, p := range projects {
		if err := s.applyPending(ctx, p); err != nil {
			problems = append(problems, err)
		}
	}
	list, err := s.List(ctx, Filter{ProjectID: projectID, Statuses: []Status{StatusOpened, StatusMerged, StatusWaiting}})
	if err != nil {
		return nil, append(problems, err)
	}
	for _, r := range list {
		if ctx.Err() != nil {
			return seen, append(problems, ctx.Err())
		}
		var up *Record
		var err error
		switch {
		case r.Status == StatusWaiting:
			up, err = s.afterApproval(ctx, r.ID)
		case r.Status == StatusOpened:
			up, err = s.TryMerge(ctx, r.ID)
		case r.Undo != nil && r.Undo.Pull != nil && r.Undo.Pull.State == codehost.PullOpen:
			up, err = s.Refresh(ctx, r.ID)
		default:
			continue
		}
		if err != nil {
			if !errors.Is(err, ErrBusy) {
				problems = append(problems, fmt.Errorf("%s: %w", r.FindingID, err))
			}
			continue
		}
		seen = append(seen, up)
	}
	return seen, problems
}

func (s *Service) policyProjects(ctx context.Context, projectID string) ([]string, error) {
	if projectID != "" {
		return []string{projectID}, nil
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT project_id FROM fix_policies`)
	if err != nil {
		return nil, fmt.Errorf("read the merge rules: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// Answered continues what an answered approval was asked for.
func (s *Service) Answered(ctx context.Context, rec approvals.Record) (*Record, error) {
	if p, ok := rec.Data["fix_policy_project"].(string); ok && p != "" {
		return nil, s.applyPending(ctx, p)
	}
	id, ok := rec.Data["fix_id"].(string)
	if !ok || id == "" {
		return nil, nil
	}
	r, err := s.Get(ctx, id)
	if err != nil || r.ApprovalID != rec.ID {
		return r, err
	}
	if r.Status == StatusWaiting {
		return s.afterApproval(ctx, id)
	}
	return s.TryMerge(ctx, id)
}
