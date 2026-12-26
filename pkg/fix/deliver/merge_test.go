// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package deliver_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/approvals/approvalstest"
	"github.com/codefreex/kestiro/pkg/autonomy"
	"github.com/codefreex/kestiro/pkg/codehost"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/fix"
	"github.com/codefreex/kestiro/pkg/fix/deliver"
	"github.com/codefreex/kestiro/pkg/scan/deps"
)

// bump turns the used change into a package upgrade.
func bump(from, to string) func(*fix.Candidate) {
	return func(c *fix.Candidate) {
		c.Source, c.Shown, c.RegressionPassed = "upgrade", fix.ShownByCheck, nil
		c.Upgrade = &fix.Upgrade{Ecosystem: deps.NPM, Name: "lodash", From: from, To: to, Direct: true}
	}
}

// settle lets the sweep see the pull request leave its draft state and waits
// until the checks that start then would be there.
func (w *world) settle(id string) *deliver.Record {
	w.t.Helper()
	var r *deliver.Record
	for range 2 {
		var err error
		if r, err = w.s.TryMerge(context.Background(), id); err != nil {
			w.t.Fatal(err)
		}
		w.clock = w.clock.Add(2 * time.Minute)
	}
	return r
}

func merged(w *world) bool {
	sha, _ := w.host.Ref("main")
	return sha != w.base
}

// A fix merges by itself only when every rule is met. Each row breaks exactly
// one rule, and then nothing is merged (FIX-010).
func TestREQ_FIX010_MergesOnlyWhenEveryRuleIsMet(t *testing.T) {
	ctx := context.Background()
	no := false
	rows := []struct {
		name, key string
		policy    func(*deliver.Policy)
		cand      func(*fix.Candidate)
		result    func(*fix.Result)
		world     func(*world, *deliver.Record)
	}{
		{name: "everything is met"},
		{name: "turned off", key: "off", policy: func(p *deliver.Policy) { p.AutoMerge = false }},
		{name: "production without permission", key: "environment", policy: func(p *deliver.Policy) { p.Environment = "production" }, cand: bump("4.17.15", "4.17.21")},
		{name: "a code fix in staging", key: "kind", policy: func(p *deliver.Policy) { p.Environment = "staging" }},
		{name: "a kind nobody chose", key: "kind", policy: func(p *deliver.Policy) { p.Kinds = []string{deliver.MergePatchUpgrades} }},
		{name: "a minor upgrade in staging", key: "kind", policy: func(p *deliver.Policy) { p.Environment, p.Kinds = "staging", []string{deliver.MergeUpgrades} }, cand: bump("4.17.15", "4.18.0")},
		{name: "an upgrade that moves others far", key: "kind", policy: func(p *deliver.Policy) { p.Environment = "staging" }, cand: func(c *fix.Candidate) {
			bump("4.17.15", "4.17.21")(c)
			c.Upgrade.Moved = []fix.Move{{Name: "react", From: "17.0.0", To: "18.0.0"}}
		}},
		{name: "no failing test", key: "shown", cand: func(c *fix.Candidate) { c.Shown, c.ProofGone, c.RegressionPassed = fix.ShownByNothing, nil, nil }},
		{name: "still reported", key: "shown", cand: func(c *fix.Candidate) { c.StillReported = true }},
		{name: "no tests in the project", key: "tests", result: func(r *fix.Result) { r.NoTests = true }},
		{name: "tests were not counted", key: "tests", cand: func(c *fix.Candidate) { c.Tests = nil }},
		{name: "a test failed", key: "tests", cand: func(c *fix.Candidate) { c.Tests = &fix.TestCounts{Passed: 3, Failed: 1} }},
		{name: "the build failed", key: "build", cand: func(c *fix.Candidate) { c.BuildPassed = &no }},
		{name: "a linter complains", key: "linters", cand: func(c *fix.Candidate) { c.Linters = []fix.LintResult{{Tool: "eslint", State: fix.LintFailed}} }},
		{name: "a file is not valid", key: "files", cand: func(c *fix.Candidate) { c.FileChecks = []fix.FileCheck{{Tool: "tofu", State: fix.FileFailed}} }},
		{name: "a weak review", key: "review", cand: func(c *fix.Candidate) { c.Review.Score = 0.89 }},
		{name: "a review below the project's own bar", key: "review", policy: func(p *deliver.Policy) { p.MinReview = 0.97 }},
		{name: "a review by the same family", key: "review", cand: func(c *fix.Candidate) { c.Review.Family = "claude" }},
		{name: "no review", key: "review", cand: func(c *fix.Candidate) { c.Review = nil }},
		{name: "a breaking change", key: "breaking", cand: func(c *fix.Candidate) { bump("4.17.15", "4.17.21")(c); c.Upgrade.Breaking = true }},
		{name: "a commit by somebody else", key: "same", world: func(w *world, r *deliver.Record) {
			sha := w.host.Commit(r.Pull.Branch, "Also this", map[string]string{"extra.go": "package shop\n"})
			w.host.SetCheck(sha, "tests", codehost.CheckPassed)
		}},
		{name: "from a fork", key: "own", world: func(w *world, r *deliver.Record) { w.host.SetFork(r.Pull.Number) }},
		{name: "a failed check", key: "checks", world: func(w *world, r *deliver.Record) { w.host.SetCheck(r.Pull.HeadSHA, "lint", codehost.CheckFailed) }},
		{name: "a rule of the host", key: "host", world: func(w *world, r *deliver.Record) { w.host.SetRule(r.Pull.Number, "approvals") }},
		{name: "the automation level is Suggest", key: "level", world: func(w *world, r *deliver.Record) { w.level = autonomy.Suggest }},
		{name: "stop agents", key: "stop", world: func(w *world, r *deliver.Record) { w.stop = "drill" }},
	}
	for _, c := range rows {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, codehost.GitHub)
			p := lab()
			if c.policy != nil {
				c.policy(&p)
			}
			w.policy(p)
			res := w.fixed(escaped, c.cand)
			if c.result != nil {
				c.result(res)
			}
			r, err := w.s.Begin(ctx, w.f, deliver.OriginPerson, "ada")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := w.s.Finish(ctx, r.ID, w.root, nil, res, nil); err != nil {
				t.Fatal(err)
			}
			if r, err = w.s.OpenPull(ctx, r.ID, "ada", true); err != nil {
				t.Fatal(err)
			}
			w.host.SetCheck(r.Pull.HeadSHA, "tests", codehost.CheckPassed)
			if c.world != nil {
				c.world(w, r)
			}
			w.settle(r.ID)
			r, err = w.s.TryMerge(ctx, r.ID)
			if err != nil {
				t.Fatal(err)
			}
			if c.key == "" {
				if !merged(w) || r.Status != deliver.StatusMerged || r.Merge.State != deliver.MergeDone || r.Merge.By != deliver.Kestiro {
					t.Fatalf("not merged: %+v", r.Merge)
				}
				if ok, err := w.s.Recorder.Session(ctx, r.ID); err != nil || ok.Agent != "kestiro-fix" {
					t.Errorf("the decision was not recorded: %v %+v", err, ok)
				}
				return
			}
			if merged(w) || r.Status == deliver.StatusMerged {
				t.Fatal("it was merged")
			}
			if c.key == "off" {
				if r.Merge != nil {
					t.Errorf("%+v", r.Merge)
				}
				return
			}
			var broken []string
			for _, x := range r.Merge.Conditions {
				if !x.OK {
					broken = append(broken, x.Key)
				}
			}
			if strings.Join(broken, ",") != c.key {
				t.Errorf("not met: %v, want %s", broken, c.key)
			}
		})
	}
}

// Without checks on the code host nothing merges, and a draft is given time
// for the checks that start only when it is no longer one.
func TestREQ_FIX010_WaitsForTheProjectsChecks(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, codehost.GitLab)
	w.policy(lab())
	r := w.opened(nil)
	step := func(state string) {
		t.Helper()
		var err error
		if r, err = w.s.TryMerge(ctx, r.ID); err != nil || r.Merge.State != state {
			t.Fatalf("%v %+v, want %s", err, r.Merge, state)
		}
	}
	step(deliver.MergeWaiting) // no check at all; Kestiro's own status does not count
	w.host.SetCheck(r.Pull.HeadSHA, "pipeline", codehost.CheckRunning)
	step(deliver.MergeWaiting)
	if !w.host.Pulls()[0].Draft {
		t.Error("it left the draft state before the checks were done")
	}
	w.host.SetCheck(r.Pull.HeadSHA, "pipeline", codehost.CheckPassed)
	step(deliver.MergeWaiting)
	if w.host.Pulls()[0].Draft {
		t.Error("still a draft")
	}
	step(deliver.MergeWaiting) // the minute is not over
	w.host.SetCheck(r.Pull.HeadSHA, "pipeline", codehost.CheckRunning)
	w.clock = w.clock.Add(2 * time.Minute)
	step(deliver.MergeWaiting) // a check started again
	w.host.SetCheck(r.Pull.HeadSHA, "pipeline", codehost.CheckPassed)
	step(deliver.MergeDone)
	if !merged(w) {
		t.Error("not merged")
	}
	if last := w.told[len(w.told)-1]; last != "merged" {
		t.Errorf("told %v", w.told)
	}
}

// On "Ask first" a person decides, about exactly the tested commit. No answer
// is a no.
func TestREQ_FIX010_AsksFirst(t *testing.T) {
	ctx := context.Background()
	prepare := func(t *testing.T) (*world, *deliver.Record) {
		w := newWorld(t, codehost.GitHub)
		w.level = autonomy.AskFirst
		w.policy(lab())
		r := w.opened(nil)
		w.host.SetCheck(r.Pull.HeadSHA, "tests", codehost.CheckPassed)
		r, err := w.s.TryMerge(ctx, r.ID)
		if err != nil || r.Merge.State != deliver.MergeApproval || r.ApprovalID == "" || merged(w) {
			t.Fatalf("%v %+v", err, r.Merge)
		}
		return w, r
	}
	answer := func(w *world, r *deliver.Record, yes bool, by string) (*deliver.Record, error) {
		rec, err := w.s.Approvals.Get(ctx, r.ApprovalID)
		if err != nil {
			return nil, err
		}
		d := approvals.Decision{Approve: yes, By: by}
		if yes {
			if _, err := w.s.Approvals.Decide(ctx, r.ApprovalID, d); err == nil {
				t.Fatal("a merge was approved without the person's device")
			}
			d.Presence = approvalstest.Confirm(t, w.s.Approvals, rec, by)
		}
		if rec, err = w.s.Approvals.Decide(ctx, r.ApprovalID, d); err != nil {
			return nil, err
		}
		return w.s.Answered(ctx, rec)
	}
	t.Run("yes", func(t *testing.T) {
		w, r := prepare(t)
		if _, err := answer(w, r, true, deliver.Kestiro); err == nil {
			t.Fatal("Kestiro approved its own request")
		}
		r, err := answer(w, r, true, "bea")
		if err != nil || merged(w) {
			t.Fatalf("%v", err) // first out of the draft state
		}
		w.clock = w.clock.Add(2 * time.Minute)
		if r, err = w.s.TryMerge(ctx, r.ID); err != nil || r.Status != deliver.StatusMerged || r.Merge.By != "bea" || !merged(w) {
			t.Fatalf("%v %+v", err, r.Merge)
		}
	})
	t.Run("no", func(t *testing.T) {
		w, r := prepare(t)
		if r, err := answer(w, r, false, "bea"); err != nil || r.Merge.State != deliver.MergeNo {
			t.Fatalf("%v %+v", err, r)
		}
		w.settle(r.ID)
		if merged(w) {
			t.Error("merged after a no")
		}
		w.level = autonomy.FullyAutomatic
		if r := w.settle(r.ID); r.Merge.State != deliver.MergeNo || merged(w) {
			t.Errorf("a higher automation level turned a no into a yes: %+v", r.Merge)
		}
	})
	t.Run("no answer", func(t *testing.T) {
		w, r := prepare(t)
		w.clock = w.clock.Add(approvals.MaxTimeout + time.Minute)
		if r := w.settle(r.ID); r.Merge.State != deliver.MergeNo || merged(w) {
			t.Errorf("%+v", r.Merge)
		}
	})
	t.Run("not needed any more", func(t *testing.T) {
		w, r := prepare(t)
		w.level = autonomy.FullyAutomatic
		w.settle(r.ID)
		if rec, err := w.s.Approvals.Get(ctx, r.ApprovalID); err != nil || !rec.Final() || rec.Approved() || !merged(w) {
			t.Errorf("a person is still asked about a merged fix: %v %+v", err, rec)
		}
		w, r = prepare(t)
		if err := w.host.Host().Ready(ctx, r.Pull.Number); err != nil {
			t.Fatal(err)
		}
		if _, err := w.host.Host().Merge(ctx, r.Pull.Number, codehost.MergeRequest{HeadSHA: r.Pull.HeadSHA, Message: "by a person"}); err != nil {
			t.Fatal(err)
		}
		w.settle(r.ID)
		if rec, err := w.s.Approvals.Get(ctx, r.ApprovalID); err != nil || !rec.Final() || rec.Approved() {
			t.Errorf("a person is still asked about a fix that somebody merged: %v %+v", err, rec)
		}
	})
	t.Run("changed after the yes", func(t *testing.T) {
		w, r := prepare(t)
		if _, err := answer(w, r, true, "bea"); err != nil {
			t.Fatal(err)
		}
		sha := w.host.Commit(r.Pull.Branch, "Also this", map[string]string{"extra.go": "package shop\n"})
		w.host.SetCheck(sha, "tests", codehost.CheckPassed)
		w.settle(r.ID)
		if merged(w) {
			t.Error("a commit nobody tested was merged")
		}
	})
}

// The rules are kept on this computer, off by default, and with the two-person
// rule on, one person alone cannot allow more.
func TestREQ_FIX010_PolicyChanges(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, codehost.GitHub)
	p, err := w.s.Policy(ctx, w.pid)
	if err != nil || p.AutoMerge || p.Production || p.Environment != "production" || p.MinReview != 0.9 || p.MaxOpen != 5 {
		t.Fatalf("%v %+v", err, p)
	}
	for name, edit := range map[string]func(*deliver.Policy){
		"a low bar":       func(p *deliver.Policy) { p.MinReview = 0.89 },
		"an unknown kind": func(p *deliver.Policy) { p.Kinds = []string{"everything"} },
		"nothing chosen":  func(p *deliver.Policy) { p.Kinds = nil },
		"a wrong place":   func(p *deliver.Policy) { p.Environment = "moon" },
		"too many":        func(p *deliver.Policy) { p.MaxOpen = 51 },
	} {
		q := lab()
		edit(&q)
		if _, err := w.s.SetPolicy(ctx, w.pid, q, "ada"); code(err) != core.ExitUsage {
			t.Errorf("%s: %v", name, err)
		}
	}
	two := deliver.DefaultPolicy()
	two.TwoPerson = true
	w.policy(two)
	want := lab()
	want.TwoPerson = true
	p, err = w.s.SetPolicy(ctx, w.pid, want, "ada")
	if err != nil || p.AutoMerge || p.Pending == nil {
		t.Fatalf("%v %+v", err, p)
	}
	ask, err := w.s.Approvals.Get(ctx, p.Pending.ApprovalID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.s.Approvals.Decide(ctx, ask.ID, approvals.Decision{Approve: true, By: "ada", Presence: approvalstest.Confirm(t, w.s.Approvals, ask, "ada")}); err == nil {
		t.Fatal("one person approved alone")
	}
	rec := approvalstest.Approve(t, w.s.Approvals, ask.ID, "bea")
	if _, err := w.s.Answered(ctx, rec); err != nil {
		t.Fatal(err)
	}
	if p, err = w.s.Policy(ctx, w.pid); err != nil || !p.AutoMerge || p.Pending != nil {
		t.Fatalf("%v %+v", err, p)
	}
	// Less is allowed at once; no longer asking a second person is not.
	off := p.Policy
	off.AutoMerge = false
	if p, err = w.s.SetPolicy(ctx, w.pid, off, "ada"); err != nil || p.AutoMerge || p.Pending != nil {
		t.Errorf("%v %+v", err, p)
	}
	off.TwoPerson = false
	if p, err = w.s.SetPolicy(ctx, w.pid, off, "ada"); err != nil || !p.TwoPerson || p.Pending == nil {
		t.Errorf("%v %+v", err, p)
	}
	w.clock = w.clock.Add(approvals.MaxTimeout + time.Minute)
	if _, problems := w.s.Sweep(ctx, w.pid); len(problems) > 0 {
		t.Error(problems)
	}
	if p, err = w.s.Policy(ctx, w.pid); err != nil || !p.TwoPerson || p.Pending != nil {
		t.Errorf("no answer changed the rules: %v %+v", err, p)
	}
	h, err := w.s.PolicyHistory(ctx, w.pid)
	if err != nil || len(h) != 6 {
		t.Errorf("%v %d %+v", err, len(h), h)
	}
}

func TestSweepFollowsEveryFix(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, codehost.GitHub)
	w.policy(lab())
	r := w.opened(nil)
	w.host.SetCheck(r.Pull.HeadSHA, "tests", codehost.CheckPassed)
	for range 2 {
		if _, problems := w.s.Sweep(ctx, ""); len(problems) > 0 {
			t.Fatal(problems)
		}
		w.clock = w.clock.Add(2 * time.Minute)
	}
	r, _ = w.s.Get(ctx, r.ID)
	if r.Status != deliver.StatusMerged {
		t.Fatalf("%+v", r.Merge)
	}
	if r, err := w.s.Undo(ctx, r.ID, "ada"); err != nil || r.Undo.Pull == nil {
		t.Fatalf("%v %+v", err, r)
	} else if _, err := w.host.Host().Merge(ctx, r.Undo.Pull.Number, codehost.MergeRequest{HeadSHA: r.Undo.Pull.HeadSHA}); err != nil {
		t.Fatal(err)
	}
	if _, problems := w.s.Sweep(ctx, ""); len(problems) > 0 {
		t.Fatal(problems)
	}
	if r, _ = w.s.Get(ctx, r.ID); r.Status != deliver.StatusUndone {
		t.Errorf("%s", r.Status)
	}
}
