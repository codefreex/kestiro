// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package deliver_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/approvals/approvalstest"
	"github.com/codefreex/kestiro/pkg/autonomy"
	"github.com/codefreex/kestiro/pkg/codehost"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/fix"
	"github.com/codefreex/kestiro/pkg/fix/deliver"
)

// packages gives the project a file with pinned packages, on the host too.
func packages(t *testing.T, w *world) {
	t.Helper()
	req := "jinja2==3.1.2\nrequests==2.31.0\nurllib3==1.26.17\n"
	if err := os.WriteFile(filepath.Join(w.root, "requirements.txt"), []byte(req), 0o600); err != nil {
		t.Fatal(err)
	}
	git(t, w.root, "add", "-A")
	git(t, w.root, "commit", "-q", "-m", "Packages")
	w.base = git(t, w.root, "rev-parse", "HEAD")
	w.files["requirements.txt"] = req
	w.host.AddCommit(w.base, "main", w.files)
	git(t, w.root, "update-ref", "refs/remotes/origin/main", w.base)
}

func (w *world) vulnerable(name, from, to string, sev core.Severity, rule ...string) *findings.Finding {
	in := findings.Input{}
	in.Kind, in.RuleID, in.Title, in.Severity, in.Label = "deps", "GHSA-"+name, name+" has a known flaw", sev, core.LabelLikely
	if len(rule) > 0 {
		in.RuleID = rule[0]
	}
	in.Location = core.Location{File: "requirements.txt", StartLine: 1, Snippet: name + "@" + from}
	in.Remediation = "Upgrade " + name + " to " + to + " or later."
	return w.add(in)
}

// maker stands in for the fix engine: it leaves a tested branch behind.
func maker(w *world, made *[]string) func(context.Context, string, string) (*fix.Result, error) {
	return func(ctx context.Context, root, ref string) (*fix.Result, error) {
		f, err := w.s.Findings.Get(ctx, w.pid, ref)
		if err != nil {
			return nil, err
		}
		*made = append(*made, f.ID)
		name, from, _ := strings.Cut(f.Location.Snippet, "@")
		to := strings.Fields(strings.SplitN(f.Remediation, " to ", 2)[1])[0]
		w.f = f
		return w.fixed(map[string]string{"requirements.txt": strings.Replace(w.files["requirements.txt"], name+"=="+from, name+"=="+to, 1)}, func(c *fix.Candidate) {
			bump(from, to)(c)
			c.Upgrade.Name = name
		}), nil
	}
}

func actions(list []deliver.UpgradeOutcome) string {
	var out []string
	for _, u := range list {
		out = append(out, u.Package+" "+u.Action)
	}
	return strings.Join(out, ", ")
}

// A new advisory with a patched version leads to a pull request, as far as the
// automation level allows, the worst flaw first and never more than the
// project's limit (TI-006, MON-010).
func TestREQ_TI006_UpgradesFollowTheAutomationLevel(t *testing.T) {
	ctx := context.Background()
	setup := func(t *testing.T, l autonomy.Level, env string) (*world, *[]string, deliver.UpgradeRun) {
		w := newWorld(t, codehost.GitHub)
		packages(t, w)
		w.vulnerable("requests", "2.31.0", "2.32.0", core.SevMedium)
		w.vulnerable("jinja2", "3.1.2", "3.1.3", core.SevHigh)
		w.level = l
		p := deliver.DefaultPolicy()
		p.Environment = env
		w.policy(p)
		made := &[]string{}
		return w, made, deliver.UpgradeRun{ProjectID: w.pid, Origin: deliver.OriginAdvisory, Make: maker(w, made)}
	}
	t.Run("on its own", func(t *testing.T) {
		w, made, run := setup(t, autonomy.ActAndTell, "staging")
		out, err := w.s.Upgrades(ctx, run)
		if err != nil || actions(out) != "jinja2 opened, requests opened" || len(w.host.Pulls()) != 2 || out[0].URL == "" || out[0].To != "3.1.3" {
			t.Fatalf("%v %+v", err, out)
		}
		if merged(w) {
			t.Error("something was merged")
		}
		r, _ := w.s.Get(ctx, out[0].FixID)
		if r.Origin != deliver.OriginAdvisory || r.Pull.OpenedBy != deliver.Kestiro || !r.Pull.Draft {
			t.Errorf("%+v", r)
		}
		// The next run has nothing to do.
		*made = nil
		if out, err = w.s.Upgrades(ctx, run); err != nil || len(*made) != 0 || len(w.host.Pulls()) != 2 {
			t.Errorf("again: %v %+v", err, out)
		}
		// One that a person closed is not opened again.
		if err := w.host.Host().ClosePull(ctx, r.Pull.Number); err != nil {
			t.Fatal(err)
		}
		if _, problems := w.s.Sweep(ctx, w.pid); len(problems) > 0 {
			t.Fatal(problems)
		}
		out, err = w.s.Upgrades(ctx, run)
		if err != nil || len(*made) != 0 || actions(out) != "jinja2 skipped" || !strings.Contains(out[0].Text, "A person closed") {
			t.Errorf("after closing: %v %+v", err, out)
		}
		// Neither when another source reports the same package again.
		again := w.vulnerable("jinja2", "3.1.2", "3.1.3", core.SevHigh, "CVE-1")
		out, err = w.s.Upgrades(ctx, run)
		if err != nil || len(*made) != 0 || len(w.host.Pulls()) != 2 || actions(out) != "jinja2 skipped, jinja2 skipped" || !strings.Contains(out[0].Text+out[1].Text, "A person closed") {
			t.Errorf("the closed upgrade came back for %s: %v %+v", again.ID, err, out)
		}
		// An advisory that asks for a newer version is another question.
		w.vulnerable("jinja2", "3.1.2", "3.1.6", core.SevHigh, "CVE-2")
		if out, err = w.s.Upgrades(ctx, run); err != nil || len(*made) != 1 || len(w.host.Pulls()) != 3 {
			t.Errorf("a newer version: %v %+v", err, out)
		}
	})
	t.Run("ask first", func(t *testing.T) {
		w, made, run := setup(t, autonomy.AskFirst, "production")
		run.AtMost = 1
		out, err := w.s.Upgrades(ctx, run)
		if err != nil || actions(out) != "jinja2 waiting, requests skipped" || len(w.host.Pulls()) != 0 || len(*made) != 1 {
			t.Fatalf("%v %+v", err, out)
		}
		r, _ := w.s.Get(ctx, out[0].FixID)
		if r.Status != deliver.StatusWaiting {
			t.Fatalf("%s", r.Status)
		}
		rec := approvalstest.Approve(t, w.s.Approvals, r.ApprovalID, "bea")
		if !strings.Contains(rec.What, "upgrades jinja2 from 3.1.2 to 3.1.3") {
			t.Fatalf("%v %+v", err, rec)
		}
		if r, err = w.s.Answered(ctx, rec); err != nil || r.Status != deliver.StatusOpened || r.Pull.OpenedBy != "bea" || len(w.host.Pulls()) != 1 {
			t.Fatalf("%v %+v", err, r)
		}
	})
	t.Run("not approved", func(t *testing.T) {
		w, _, run := setup(t, autonomy.AskFirst, "production")
		run.AtMost = 1
		out, err := w.s.Upgrades(ctx, run)
		if err != nil {
			t.Fatal(err)
		}
		w.clock = w.clock.Add(approvals.MaxTimeout + time.Minute)
		if _, problems := w.s.Sweep(ctx, w.pid); len(problems) > 0 {
			t.Fatal(problems)
		}
		r, _ := w.s.Get(ctx, out[0].FixID)
		if r.Status != deliver.StatusReady || len(w.host.Pulls()) != 0 {
			t.Errorf("no answer opened it: %+v", r)
		}
	})
	t.Run("suggest", func(t *testing.T) {
		w, made, run := setup(t, autonomy.Suggest, "lab")
		out, err := w.s.Upgrades(ctx, run)
		if err != nil || actions(out) != "jinja2 suggested, requests suggested" || len(*made) != 0 || !strings.Contains(out[0].Text, "kestiro fix KST-") {
			t.Errorf("%v %+v", err, out)
		}
	})
	t.Run("watch only", func(t *testing.T) {
		w, made, run := setup(t, autonomy.WatchOnly, "lab")
		if out, err := w.s.Upgrades(ctx, run); err != nil || actions(out) != "jinja2 skipped, requests skipped" || len(*made) != 0 {
			t.Errorf("%v %+v", err, out)
		}
	})
	t.Run("the most open pull requests", func(t *testing.T) {
		w, made, run := setup(t, autonomy.FullyAutomatic, "lab")
		p := deliver.DefaultPolicy()
		p.Environment, p.MaxOpen = "lab", 1
		w.policy(p)
		out, err := w.s.Upgrades(ctx, run)
		if err != nil || actions(out) != "jinja2 opened, requests skipped" || len(*made) != 1 {
			t.Errorf("%v %+v", err, out)
		}
	})
	t.Run("stop agents", func(t *testing.T) {
		w, made, run := setup(t, autonomy.FullyAutomatic, "lab")
		w.stop = "drill"
		if _, err := w.s.Upgrades(ctx, run); code(err) != core.ExitRefused || len(*made) != 0 {
			t.Errorf("%v", err)
		}
	})
	t.Run("unfinished work in the folder", func(t *testing.T) {
		w, made, run := setup(t, autonomy.FullyAutomatic, "lab")
		if err := os.WriteFile(filepath.Join(w.root, "wip.go"), []byte("package shop\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		git(t, w.root, "add", "-A")
		git(t, w.root, "commit", "-q", "-m", "Not finished")
		if out, err := w.s.Upgrades(ctx, run); err != nil || actions(out) != "jinja2 skipped, requests skipped" || len(*made) != 0 || !strings.Contains(out[0].Text, "not in origin/main") {
			t.Errorf("%v %+v", err, out)
		}
	})
	t.Run("it did not work out", func(t *testing.T) {
		w, made, run := setup(t, autonomy.FullyAutomatic, "lab")
		run.Findings = []string{"KST-3"}
		run.Make = func(context.Context, string, string) (*fix.Result, error) {
			*made = append(*made, "x")
			return nil, errors.New("the registry is down")
		}
		if out, err := w.s.Upgrades(ctx, run); err != nil || actions(out) != "jinja2 failed" || !strings.Contains(out[0].Text, "registry is down") {
			t.Fatalf("%v %+v", err, out)
		}
		if out, err := w.s.Upgrades(ctx, run); err != nil || actions(out) != "jinja2 skipped" || len(*made) != 1 {
			t.Errorf("tried again at once: %v %+v", err, out)
		}
		w.clock = w.clock.Add(25 * time.Hour)
		if _, err := w.s.Upgrades(ctx, run); err != nil || len(*made) != 2 {
			t.Errorf("not tried again a day later: %v", err)
		}
	})
}
