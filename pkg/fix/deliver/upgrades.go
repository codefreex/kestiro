// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package deliver

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/autonomy"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/fix"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/scan"
	"github.com/codefreex/kestiro/pkg/verify"
)

// What happened to an upgrade.
const (
	UpgradeOpened    = "opened"    // the pull request is open
	UpgradeWaiting   = "waiting"   // a person has to approve it
	UpgradePrepared  = "prepared"  // tested on a local branch
	UpgradeSuggested = "suggested" // nothing was done; a person can start it
	UpgradeSkipped   = "skipped"
	UpgradeFailed    = "failed"
)

// UpgradeOutcome is what was done about one vulnerable package.
type UpgradeOutcome struct {
	FindingID string `json:"finding_id"`
	Package   string `json:"package"`
	To        string `json:"to,omitempty"`
	Action    string `json:"action"`
	Text      string `json:"text"`
	FixID     string `json:"fix_id,omitempty"`
	URL       string `json:"url,omitempty"`
}

// UpgradeRun asks for upgrades of vulnerable packages.
type UpgradeRun struct {
	ProjectID string
	// Findings are the findings to look at (ids); nil means every open one
	// about a package.
	Findings []string
	Origin   string
	// Make writes and tests the fix on a local branch and proposes nothing.
	Make func(ctx context.Context, root, ref string) (*fix.Result, error)
	// AtMost is how many upgrades one run prepares (0: 5). Each of them runs
	// the project's tests.
	AtMost int
	// Protected are the project's protected branch patterns.
	Protected []string
	Log       func(string)
}

// retryFailed is how long an upgrade that did not work out is left alone.
const retryFailed = 24 * time.Hour

// Upgrades proposes the smallest safe version of every vulnerable package, as
// far as the project's automation level allows: on "Watch only" and "Suggest"
// it changes nothing, on "Ask first" it tests the upgrade and asks before it
// opens the pull request, above that it opens the pull request and says so
// (TI-006, MON-010). It never opens again what a person closed.
func (s *Service) Upgrades(ctx context.Context, o UpgradeRun) ([]UpgradeOutcome, error) {
	if err := s.notStopped(ctx); err != nil {
		return nil, err
	}
	if o.AtMost <= 0 {
		o.AtMost = 5
	}
	if o.Log == nil {
		o.Log = func(string) {}
	}
	pr, err := s.Findings.Project(ctx, o.ProjectID)
	if err != nil {
		return nil, err
	}
	pol, err := s.Policy(ctx, o.ProjectID)
	if err != nil {
		return nil, err
	}
	lvl, err := s.level(ctx, autonomy.ActOpenFixPR, pol.Policy, nil, "")
	if err != nil {
		return nil, err
	}
	list, err := s.vulnerable(ctx, o)
	if err != nil {
		return nil, err
	}
	var out []UpgradeOutcome
	made, covered := 0, map[string]string{}
	for i := range list {
		f := &list[i]
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		u := UpgradeOutcome{FindingID: f.ID, Package: f.Location.Snippet, Action: UpgradeSkipped}
		done := func(action, format string, a ...any) {
			u.Action, u.Text = action, redact.String(fmt.Sprintf(format, a...))
			o.Log(u.FindingID + ": " + u.Text)
			out = append(out, u)
		}
		if by := covered[f.ID]; by != "" {
			done(UpgradeSkipped, "The upgrade for %s closes this one too", by)
			continue
		}
		facts, err := fix.PackageNow(ctx, pr.Root, f)
		if err != nil {
			return out, err
		}
		if facts.Unknown != "" {
			done(UpgradeSkipped, "%s", facts.Unknown)
			continue
		}
		if !facts.Found {
			done(UpgradeSkipped, "%s is not in %s any more", f.Location.Snippet, f.Location.File)
			continue
		}
		u.Package, u.To = facts.Package.Name, facts.UpgradeTo
		if facts.Fixed == "" {
			done(UpgradeSkipped, "No version of %s with a fix is known yet", facts.Package.Name)
			continue
		}
		if len(facts.Flawed) == 0 {
			done(UpgradeSkipped, "%s is at %s already, which has the fix. The next scan closes this", facts.Package.Name, strings.Join(facts.Clean, " and "))
			continue
		}
		want := facts.Package.Name + "@" + facts.UpgradeTo
		if why := s.already(ctx, f, want); why != "" {
			done(UpgradeSkipped, "%s", why)
			continue
		}
		if !lvl.Outcome.Runs() && lvl.Outcome != autonomy.OutcomeNeedsApproval {
			if lvl.Outcome == autonomy.OutcomeObserveOnly {
				done(UpgradeSkipped, "The automation level is %s", lvl.Effective.Label())
			} else {
				done(UpgradeSuggested, "Upgrade %s to %s: kestiro fix %s", facts.Package.Name, facts.UpgradeTo, f.ID)
			}
			continue
		}
		openNow, err := s.List(ctx, Filter{ProjectID: o.ProjectID, Statuses: []Status{StatusOpened, StatusWaiting}})
		if err != nil {
			return out, err
		}
		n := 0
		for _, r := range openNow {
			if r.Origin != OriginPerson {
				n++
			}
		}
		if n >= pol.MaxOpen {
			done(UpgradeSkipped, "%d pull requests by Kestiro are open, the most this project allows", n)
			continue
		}
		if made >= o.AtMost {
			done(UpgradeSkipped, "This run made %d upgrades already; the next run continues", made)
			continue
		}
		if why := onMain(ctx, pr.Root); why != "" {
			done(UpgradeSkipped, "%s", why)
			continue
		}
		made++
		r, err := s.make(ctx, o, pr, f, want)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, verify.ErrAgentsStopped) {
				done(UpgradeFailed, "Stopped")
				return out, err
			}
			done(UpgradeFailed, "%v", err)
			continue
		}
		u.FixID = r.ID
		if r.Status != StatusReady {
			done(UpgradeFailed, "%s", orText(r.Error, "No version passed every check"))
			continue
		}
		if w := r.Winner(); w != nil && w.Upgrade != nil {
			u.To = w.Upgrade.To
			for _, id := range w.Upgrade.AlsoFixes {
				covered[id] = f.ID
			}
		}
		r, action, err := s.propose(ctx, r, pol.Policy)
		if r != nil && r.Pull != nil {
			u.URL = r.Pull.URL
		}
		switch {
		case err != nil:
			done(UpgradePrepared, "The upgrade is tested on branch %s, but it could not be proposed: %v", r.Result.Branch, err)
		case action == UpgradeOpened:
			done(action, "Opened %s #%d: %s", r.Pull.Host.Request(), r.Pull.Number, r.Pull.URL)
		case action == UpgradeWaiting:
			done(action, "Tested on branch %s; waiting for a person to approve the pull request", r.Result.Branch)
		default:
			done(action, "Tested on branch %s; open the pull request yourself when you agree", r.Result.Branch)
		}
	}
	return out, nil
}

// vulnerable lists the open findings about packages, the worst first.
func (s *Service) vulnerable(ctx context.Context, o UpgradeRun) ([]findings.Finding, error) {
	list, err := s.Findings.List(ctx, findings.Filter{ProjectID: o.ProjectID, Statuses: []core.FindingStatus{core.StatusOpen}})
	if err != nil {
		return nil, err
	}
	want := map[string]bool{}
	for _, id := range o.Findings {
		want[id] = true
	}
	var out []findings.Finding
	for _, f := range list {
		if scan.Kind(f.Kind) == scan.KindDeps && (len(want) == 0 || want[f.ID] || want[f.UID]) {
			out = append(out, f)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Severity.Rank() > out[j].Severity.Rank() })
	return out, nil
}

// already says why this upgrade is not made again, "" when it can be.
func (s *Service) already(ctx context.Context, f *findings.Finding, want string) string {
	list, err := s.List(ctx, Filter{ProjectID: f.ProjectID})
	if err != nil {
		return "The earlier fixes could not be read: " + err.Error()
	}
	for _, r := range list {
		same := r.Package == "" || r.Package == want
		if r.FindingUID != f.UID {
			// Two advisories, or two watchers, can report the same flawed
			// package. What a person decided about the upgrade counts for
			// all of them.
			if !s.sameUpgrade(ctx, r, f, want) {
				continue
			}
			same = true
		}
		switch {
		case r.Status.Running():
			return "A fix is being made already"
		case r.Status == StatusReady, r.Status == StatusWaiting, r.Status == StatusOpened, r.Status == StatusMerged:
			return "There is a fix already (" + strings.ToLower(r.Status.Label()) + ")"
		case same && (r.Status == StatusClosed || r.Status == StatusUndone):
			return "A person closed or took back this upgrade, so it is not opened again"
		case same && r.Status == StatusFailed && s.now().Sub(r.UpdatedAt) < retryFailed:
			return "This upgrade did not work out a short time ago: " + orText(r.Error, "no version passed every check")
		}
	}
	return ""
}

// sameUpgrade says whether r, a fix for another finding, brings the package of
// f to the version want in the same file.
func (s *Service) sameUpgrade(ctx context.Context, r *Record, f *findings.Finding, want string) bool {
	pkg := r.Package
	if w := r.Winner(); w != nil && w.Upgrade != nil {
		pkg = w.Upgrade.Name + "@" + w.Upgrade.To
	}
	if pkg != want {
		return false
	}
	other, err := s.Findings.Get(ctx, r.ProjectID, r.FindingUID)
	return err == nil && other.Location.File == f.Location.File
}

// onMain says why a fix cannot be built on what is checked out now, "" when it
// can: a pull request must not carry somebody's unfinished commits.
func onMain(ctx context.Context, root string) string {
	ri := verify.Inspect(ctx, root, "origin")
	if !ri.IsGit || ri.Head == "" {
		return "The project is not a Git repository with commits"
	}
	def, err := verify.Git(ctx, root, "symbolic-ref", "--quiet", "--short", "refs/remotes/origin/HEAD")
	def = strings.TrimSpace(def)
	if err != nil || def == "" {
		for _, b := range []string{"origin/main", "origin/master"} {
			if _, err := verify.Git(ctx, root, "rev-parse", "--verify", "--quiet", "refs/remotes/"+b); err == nil {
				def = b
				break
			}
		}
	}
	if def == "" {
		return "" // the code host says whether it knows the commit
	}
	if _, err := verify.Git(ctx, root, "merge-base", "--is-ancestor", ri.Head, "refs/remotes/"+def); err != nil {
		return "The folder has commits that are not in " + def + " yet, so no upgrade was built on them"
	}
	return ""
}

func (s *Service) make(ctx context.Context, o UpgradeRun, pr *findings.Project, f *findings.Finding, want string) (*Record, error) {
	o.Log(f.ID + ": upgrading " + want)
	r, _, err := s.Make(ctx, MakeRun{Finding: f, Origin: orText(o.Origin, OriginJob), By: Kestiro, Root: pr.Root, Protected: o.Protected, Package: want,
		Run: func(ctx context.Context) (*fix.Result, error) { return o.Make(ctx, pr.Root, f.UID) }})
	if err != nil && r != nil && !r.Status.Running() && ctx.Err() == nil && !errors.Is(err, verify.ErrAgentsStopped) {
		return r, nil // it did not work out, and the record says why
	}
	return r, err
}

// propose opens the pull request of a prepared upgrade, or asks for it.
func (s *Service) propose(ctx context.Context, r *Record, p Policy) (*Record, string, error) {
	// The level is asked again, now with the review's score, and recorded.
	d, err := s.level(ctx, autonomy.ActOpenFixPR, p, r.Winner(), r.ID)
	if err != nil {
		return r, "", err
	}
	w := r.Winner()
	if d.Outcome.Runs() && (w == nil || w.Review == nil) {
		d.Outcome = autonomy.OutcomeNeedsApproval // nobody reviewed it yet
	}
	switch {
	case d.Outcome.Runs():
		r2, err := s.OpenPull(ctx, r.ID, Kestiro, true)
		if r2 != nil {
			r = r2
		}
		return r, UpgradeOpened, err
	case d.Outcome == autonomy.OutcomeNeedsApproval && s.Approvals != nil:
		pl, err := s.Preview(ctx, r.ID)
		if err != nil {
			return r, "", err
		}
		if pl.Problem != "" {
			return r, "", errors.New(pl.Problem)
		}
		what := "Open a " + pl.Request + " for " + r.FindingID
		if w != nil && w.Upgrade != nil {
			what = fmt.Sprintf("Open a %s that upgrades %s from %s to %s (%s)", pl.Request, w.Upgrade.Name, w.Upgrade.From, w.Upgrade.To, r.FindingID)
		}
		if w == nil || w.Review == nil {
			what += ". No model reviewed it"
		}
		rec, err := s.Approvals.Request(ctx, approvals.Request{Source: approvals.SourceFix, Kind: "fix_open", Who: Kestiro, What: what,
			Target: pl.Repo + " on " + pl.HostName, Undo: "Close it with one click", Digest: openDigest(r), Timeout: approvals.MaxTimeout, ValidFor: approvals.MaxValidFor,
			Data: map[string]any{"fix_id": r.ID, "env": p.Environment}})
		if err != nil {
			return r, "", err
		}
		r, err = s.Update(ctx, r.ID, func(r *Record) error { r.Status, r.ApprovalID = StatusWaiting, rec.ID; return nil })
		if err != nil {
			return r, "", err
		}
		return r, UpgradeWaiting, s.event(ctx, r, Kestiro, "asked", what+": waiting for approval")
	}
	return r, UpgradePrepared, nil
}

func openDigest(r *Record) string {
	return approvals.ActionDigest("fix_open", r.ID, r.Result.Commit)
}

// afterApproval continues a fix that waited for a person.
func (s *Service) afterApproval(ctx context.Context, id string) (*Record, error) {
	r, err := s.Get(ctx, id)
	if err != nil || r.Status != StatusWaiting || s.Approvals == nil {
		return r, err
	}
	rec, err := s.Approvals.Get(ctx, r.ApprovalID)
	if err != nil || !rec.Final() {
		return r, err
	}
	ready := func(kind, text string) (*Record, error) {
		r, err := s.Update(ctx, id, func(r *Record) error {
			if r.ApprovalID != rec.ID || r.Status != StatusWaiting {
				return ErrBusy // another process was faster
			}
			r.Status, r.ApprovalID = StatusReady, ""
			return nil
		})
		if err != nil {
			return r, err
		}
		return r, s.event(ctx, r, orText(rec.DecidedBy, Kestiro), kind, text)
	}
	if !rec.Approved() {
		return ready("denied", "The pull request for "+r.FindingID+" was not approved. The fix stays on the local branch "+r.Result.Branch)
	}
	if err := s.notStopped(ctx); err != nil {
		return r, err
	}
	if _, err := s.Approvals.Consume(ctx, rec.ID, openDigest(r)); err != nil {
		return ready("denied", "The approval for "+r.FindingID+" could not be used: "+err.Error())
	}
	if r, err = ready("approved", "The pull request for "+r.FindingID+" was approved"); err != nil {
		return r, err
	}
	return s.OpenPull(ctx, id, orText(rec.DecidedBy, "a person"), true)
}
