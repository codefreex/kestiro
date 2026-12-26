// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/agenttools"
	"github.com/codefreex/kestiro/pkg/autonomy"
	"github.com/codefreex/kestiro/pkg/codehost"
	"github.com/codefreex/kestiro/pkg/codehost/hosttest"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/fix"
	"github.com/codefreex/kestiro/pkg/fix/deliver"
	"github.com/codefreex/kestiro/pkg/verify/verifytest"
	"github.com/codefreex/kestiro/pkg/watchers"
)

// TestREQ_UIP062_TheDependencyJobOpensADraftPullRequest takes the ready-made
// "Weekly dependency pull requests" job through the real wiring: the tool its
// runs get, the fix service and a code host that speaks GitHub's API. Only the
// step that installs packages and runs the tests is replaced; package fix
// tests it with real package managers.
func TestREQ_UIP062_TheDependencyJobOpensADraftPullRequest(t *testing.T) {
	ctx := context.Background()
	files := map[string]string{
		"package.json": `{"name":"shop","version":"1.0.0","dependencies":{"lodash":"4.17.20","minimist":"1.2.5"}}`,
		"package-lock.json": `{"name":"shop","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"shop","version":"1.0.0","dependencies":{"lodash":"4.17.20","minimist":"1.2.5"}},` +
			`"node_modules/lodash":{"version":"4.17.20"},"node_modules/minimist":{"version":"1.2.5"}}}`,
	}
	c := vfyCLISetup(t, files)
	gh := hosttest.New(codehost.GitHub, "acme/shop", "main", "test-token")
	t.Cleanup(gh.Close)
	head := verifytest.Head(t, c.project)
	gh.AddCommit(head, "main", files)
	gitIn(t, c.project, "remote", "add", "origin", gh.Remote())
	gitIn(t, c.project, "update-ref", "refs/remotes/origin/main", head)
	t.Setenv("GITHUB_TOKEN", "test-token")
	t.Setenv("KESTIRO_GITHUB_API_URL", gh.URL)
	vulnerable := func(name, from, to, rule string, sev core.Severity) findings.Input {
		in := findings.Input{}
		in.Kind, in.RuleID, in.Title, in.Severity, in.Label = "deps", rule, name+" has a known flaw", sev, core.LabelLikely
		in.Location = core.Location{File: "package-lock.json", StartLine: 1, Snippet: name + "@" + from}
		in.Remediation = "Upgrade " + name + " to " + to + " or later."
		return in
	}
	ids := c.seed(t, vulnerable("minimist", "1.2.5", "1.2.6", "GHSA-xvch-5gv4-984h", core.SevCritical), vulnerable("lodash", "4.17.20", "4.17.21", "GHSA-35jh-r3h4-6jhm", core.SevHigh))

	app := &App{ConfigPath: c.cfg, ProjectDir: c.project, Out: io.Discard, Err: io.Discard}
	db, err := app.DB(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	known := findings.New(db, findings.Options{})
	project, err := known.EnsureProject(ctx, c.project, "")
	if err != nil {
		t.Fatal(err)
	}
	minimist, err := known.Get(ctx, project.ID, ids[0])
	if err != nil {
		t.Fatal(err)
	}
	// The person chose "Act and tell me" for staging, where main goes.
	if _, err := db.ExecContext(ctx, `INSERT INTO api_kv(key, value, updated_at) VALUES('automation', ?, '2026-12-24T00:00:00Z')`,
		`{"environments":{"staging":{"environment":"staging","level":3,"max_level":3}}}`); err != nil {
		t.Fatal(err)
	}
	old := grdInteractive
	grdInteractive = func() bool { return true }
	t.Cleanup(func() { grdInteractive = old })
	if out, errOut, code := c.run(t, "--yes", "fix", "rules", "--environment", "staging"); code != 0 {
		t.Fatalf("exit %d %s %s", code, out, errOut)
	}

	// minimist breaks the project's tests, lodash does not.
	var made []string
	maker := fixUpgradeMaker
	t.Cleanup(func() { fixUpgradeMaker = maker })
	fixUpgradeMaker = func(*App) func(context.Context, string, string) (*fix.Result, error) {
		return func(_ context.Context, root, ref string) (*fix.Result, error) {
			made = append(made, ref)
			if ref == minimist.UID {
				return &fix.Result{ID: ref, Title: "minimist 1.2.5", Outcome: fix.OutcomeNoFix, Base: head, DefaultBranch: "main", Remote: "origin", TestCmd: "npm test"}, nil
			}
			gitIn(t, root, "checkout", "-q", "-b", "kestiro/upgrade")
			for name, content := range files {
				if err := os.WriteFile(filepath.Join(root, name), []byte(strings.ReplaceAll(content, "4.17.20", "4.17.21")), 0o600); err != nil {
					return nil, err
				}
			}
			gitIn(t, root, "commit", "-qam", "Upgrade lodash to 4.17.21")
			commit, diff := gitIn(t, root, "rev-parse", "HEAD"), gitIn(t, root, "diff", "HEAD~1")
			gitIn(t, root, "checkout", "-q", "-")
			gone := true
			return &fix.Result{ID: ref, Title: "lodash 4.17.20", Outcome: fix.OutcomeReady, Branch: "kestiro/upgrade", Commit: commit, Base: head, DefaultBranch: "main", Remote: "origin",
				Winner: 1, Shown: fix.ShownByCheck, PRBody: "## What was wrong\n\nA known flaw.\n", TestCmd: "npm test",
				Candidates: []*fix.Candidate{{N: 1, Source: "upgrade", Summary: "Upgrade lodash to 4.17.21", Files: []string{"package.json", "package-lock.json"}, Commit: commit, TestsPassed: true, ProofGone: &gone,
					Shown: fix.ShownByCheck, Review: &fix.Review{Model: "openai:gpt", Family: "gpt", Score: 0.95, Verdict: "approve"}, Diff: diff,
					Upgrade: &fix.Upgrade{Ecosystem: "npm", Name: "lodash", From: "4.17.20", To: "4.17.21", Direct: true}}}}, nil
		}
	}

	presets := watchers.Presets()
	preset := presets[slices.IndexFunc(presets, func(p watchers.Preset) bool { return p.ID == "weekly-dependency-prs" })]
	jobs := &watchers.Store{DB: db, Now: time.Now}
	def := preset.Defaults
	def.ProjectID, def.PresetID = project.ID, preset.ID
	if err := jobs.Insert(ctx, watchers.Job{ID: "sj_1", Definition: def}); err != nil {
		t.Fatal(err)
	}
	if err := jobs.InsertRun(ctx, watchers.Run{ID: "sjr_1", JobID: "sj_1", Cause: "schedule", Status: watchers.RunRunning, TaskID: "thr_1", StartedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	tools := watchers.Tools(jobs, jobUpgrades(app))
	upgrade := tools[slices.IndexFunc(tools, func(x agenttools.Tool) bool { return x.Spec().Name == watchers.UpgradeToolName })]
	run := func(l autonomy.Level) agenttools.Result {
		t.Helper()
		res, err := upgrade.Run(ctx, agenttools.Call{MissionID: "thr_1", ProjectID: project.ID, Root: c.project, Level: l, Left: &agenttools.Made{PullRequests: 3}})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}

	// The settings allow more, but this job may only suggest.
	if res := run(autonomy.Suggest); len(made) != 0 || len(gh.Pulls()) != 0 || res.Made.PullRequests != 0 || !strings.Contains(res.Output, "kestiro fix "+ids[1]) {
		t.Fatalf("a job at Suggest: %d made, %d pull requests\n%s", len(made), len(gh.Pulls()), res.Output)
	}
	// It may act: one draft for the upgrade that passed. The one that failed
	// does not count against the job's limit.
	res := run(autonomy.ActAndTell)
	pulls := gh.Pulls()
	if len(made) != 2 || len(pulls) != 1 || !pulls[0].Draft || res.Made.PullRequests != 1 || !strings.Contains(res.Summary, "1 of 2") {
		t.Fatalf("%d made, %+v, %+v", len(made), pulls, res)
	}
	if sha, _ := gh.Ref(pulls[0].Head); !strings.Contains(gh.Files(sha)["package-lock.json"], "4.17.21") {
		t.Fatalf("the branch does not have the new version: %v", gh.Files(sha))
	}
	// The next run sees it as open until a person closes it on the code host.
	fixes, err := jobs.Pulls(ctx, "sj_1")
	if err != nil {
		t.Fatal(err)
	}
	if n, err := jobOpenPulls(app)(ctx, fixes); err != nil || n != 1 {
		t.Fatalf("open: %d %v (%v)", n, err, fixes)
	}
	if err := gh.Host().ClosePull(ctx, pulls[0].Number); err != nil {
		t.Fatal(err)
	}
	if n, err := jobOpenPulls(app)(ctx, fixes); err != nil || n != 0 {
		t.Fatalf("open after a person closed it: %d %v", n, err)
	}
	// What a person closed is not opened again.
	if res = run(autonomy.ActAndTell); len(gh.Pulls()) != 1 || res.Made.PullRequests != 0 {
		t.Fatalf("opened again: %+v", res)
	}
	st, err := fndOpen(ctx, app)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := fixService(ctx, app, db, st, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range fixes {
		if r, err := svc.Get(ctx, id); err != nil || r.Origin != deliver.OriginJob {
			t.Fatalf("%s: %+v %v", id, r, err)
		}
	}
}
