// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/codehost"
	"github.com/codefreex/kestiro/pkg/codehost/hosttest"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/fix"
	"github.com/codefreex/kestiro/pkg/fix/deliver"
	"github.com/codefreex/kestiro/pkg/store"
	"github.com/codefreex/kestiro/pkg/ti"
	"github.com/codefreex/kestiro/pkg/verify/verifytest"
)

func gitIn(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, err := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=dana", "-c", "user.email=dana@example.com"}, args...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// TestREQ_FIX008_TheLifeOfAFixFromTheCommandLine: a fix is made without a
// request, proposed later on GitLab, merged by a person there, checked in the
// deployed version, and taken back. Every step is one command.
func TestREQ_FIX008_TheLifeOfAFixFromTheCommandLine(t *testing.T) {
	c := vfyCLISetup(t, vfyShopFiles())
	gl := hosttest.New(codehost.GitLab, "acme/shop", "main", "test-token")
	t.Cleanup(gl.Close)
	gl.AddCommit(verifytest.Head(t, c.project), "main", vfyShopFiles())
	gitIn(t, c.project, "remote", "add", "origin", gl.Remote())
	t.Setenv("GITLAB_TOKEN", "test-token")
	t.Setenv("KESTIRO_GITLAB_URL", gl.URL)
	id := c.seed(t, vfyXSS())[0]
	run := func(code int, wants []string, args ...string) string {
		t.Helper()
		out, errOut, got := c.run(t, args...)
		if got != code {
			t.Fatalf("%v: exit %d, want %d\n%s\n%s", args, got, code, out, errOut)
		}
		for _, w := range wants {
			if !strings.Contains(out+errOut, w) {
				t.Errorf("%v lacks %q:\n%s\n%s", args, w, out, errOut)
			}
		}
		if strings.Contains(out+errOut, "test-token") {
			t.Errorf("%v printed the token", args)
		}
		return out
	}

	run(core.ExitOK, []string{"No fixes yet"}, "fix", "list")
	run(core.ExitUsage, []string{"no fix for " + id}, "fix", "show", id)
	run(core.ExitOK, []string{"Fix ready for review"}, "fix", id, "--no-pr", "--candidates", "1", "--test-cmd", "go test -count=1 ./...")
	run(core.ExitOK, []string{id, "Ready to review"}, "fix", "list")
	shown := run(core.ExitOK, []string{"Ready to review", "Steps:", "Branch: kestiro/fix-" + id, "How it was shown: "}, "fix", "show", id)
	t.Log("\n" + shown)

	// Nothing leaves this computer before a person says yes.
	run(core.ExitRefused, []string{"merge request", "acme/shop", "GITLAB_TOKEN", "nothing was opened"}, "fix", "open", id)
	if n := len(gl.Pulls()); n != 0 {
		t.Fatalf("%d merge requests were opened without a yes", n)
	}
	run(core.ExitOK, []string{"Merge request: ", "draft", "Proposed"}, "--yes", "fix", "open", id)
	if p := gl.Pulls(); len(p) != 1 || !p[0].Draft {
		t.Fatalf("merge requests %+v", p)
	}
	run(core.ExitUsage, nil, "--yes", "fix", "open", id) // it is open already

	// A person merges it on GitLab; the pipeline deploys that version.
	p := gl.Pulls()[0]
	h := gl.Host()
	if err := h.Ready(context.Background(), p.Number); err != nil {
		t.Fatal(err)
	}
	pull, err := h.Pull(context.Background(), p.Number)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.Merge(context.Background(), p.Number, codehost.MergeRequest{HeadSHA: pull.HeadSHA}); err != nil {
		t.Fatal(err)
	}
	run(core.ExitOK, []string{"Merged"}, "fix", "sync")
	run(core.ExitUsage, []string{"say what was deployed"}, "fix", "deployed")
	base := verifytest.Head(t, c.project)
	run(core.ExitFindings, []string{id, "still"}, "fix", "deployed", "--commit", base, id)
	run(core.ExitOK, []string{id, "Fixed in the deployed version"}, "fix", "deployed", "--commit", "kestiro/fix-"+id, id)

	// Taking it back is a new request that a person merges.
	run(core.ExitRefused, []string{"reverts the merged fix", "nothing was undone"}, "fix", "undo", id)
	run(core.ExitOK, []string{"Undone by"}, "--yes", "fix", "undo", id)
	if p := gl.Pulls(); len(p) != 2 || p[1].State != "open" {
		t.Fatalf("merge requests %+v", p)
	}
	var out fixShown
	if err := json.Unmarshal([]byte(run(core.ExitOK, nil, "--json", "fix", "show", id)), &out); err != nil || out.Undo == nil || out.Undo.Pull == nil || out.StatusText != "Merged" || len(out.History) < 5 {
		t.Fatalf("%v %+v", err, out)
	}
}

// TestREQ_FIX010_RulesFromTheCommandLine: merging is off, a change that allows
// more needs a person at a terminal, and one that allows less does not.
func TestREQ_FIX010_RulesFromTheCommandLine(t *testing.T) {
	c := vfyCLISetup(t, vfyShopFiles())
	c.seed(t, vfyXSS())
	old := grdInteractive
	defer func() { grdInteractive = old }()
	person := false
	grdInteractive = func() bool { return person }
	policy := func(args ...string) (deliver.Policy, string, int) {
		out, errOut, code := c.run(t, append([]string{"--json", "--yes", "fix", "rules"}, args...)...)
		var p deliver.Policy
		if code == 0 {
			if err := json.Unmarshal([]byte(out), &p); err != nil {
				t.Fatalf("%v %s", err, out)
			}
		}
		return p, out + errOut, code
	}
	if p, _, _ := policy(); p.AutoMerge || p.Environment != "production" || p.Production || p.MinReview < deliver.MinReviewFloor {
		t.Fatalf("the rules without a choice: %+v", p)
	}
	if _, text, code := policy("--auto-merge", "on", "--environment", "staging"); code != core.ExitRefused || !strings.Contains(text, "your own terminal") {
		t.Fatalf("an agent turned merging on: %d %s", code, text)
	}
	if p, _, _ := policy(); p.AutoMerge || p.Environment != "production" {
		t.Fatalf("a refused change was saved: %+v", p)
	}
	person = true
	if p, text, code := policy("--auto-merge", "on", "--environment", "staging"); code != 0 || !p.AutoMerge || p.Environment != "staging" || len(p.Kinds) != 1 {
		t.Fatalf("%d %s", code, text)
	}
	if _, text, code := policy("--min-review", "0.5"); code != core.ExitUsage {
		t.Fatalf("a score below the floor: %d %s", code, text)
	}
	if _, text, code := policy("--auto-merge", "maybe"); code != core.ExitUsage {
		t.Fatalf("%d %s", code, text)
	}
	person = false
	if p, text, code := policy("--auto-merge", "off"); code != 0 || p.AutoMerge {
		t.Fatalf("turning it off needs nobody: %d %s", code, text)
	}
}

// TestREQ_TI006_UpgradesFromTheCommandLine: at the level a new project has,
// Kestiro only says what to do. Nothing is changed.
func TestREQ_TI006_UpgradesFromTheCommandLine(t *testing.T) {
	c := vfyCLISetup(t, map[string]string{"package.json": `{"name":"shop","dependencies":{"lodash":"4.17.15"}}`})
	old := fixUpgradeMaker
	defer func() { fixUpgradeMaker = old }()
	fixUpgradeMaker = func(*App) func(context.Context, string, string) (*fix.Result, error) {
		return func(context.Context, string, string) (*fix.Result, error) {
			t.Error("an upgrade was made")
			return nil, errors.New("not at this level")
		}
	}
	in := findings.Input{}
	in.Kind, in.RuleID, in.Title, in.Severity, in.Label = "deps", "GHSA-p6mc-m468-83gw", "lodash 4.17.15: prototype pollution", core.SevHigh, core.LabelLikely
	in.Location = core.Location{File: "package.json", StartLine: 1, Snippet: "lodash@4.17.15"}
	in.Remediation = "Upgrade lodash to 4.17.19 or later."
	id := c.seed(t, in, vfyXSS())[0]
	out, errOut, code := c.run(t, "fix", "upgrades")
	if code != 0 || !strings.Contains(out, id) || !strings.Contains(out, "lodash") {
		t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
	}
	t.Log("\n" + out)
	if out, _, code := c.run(t, "fix", "list"); code != 0 || !strings.Contains(out, "No fixes yet") {
		t.Errorf("%d %s", code, out)
	}
}

// TestREQ_CMP023_APipelineChecksTheDeploy: a pipeline has no findings of its
// own. It reads them from an export, and refuses a system nobody registered.
func TestREQ_CMP023_APipelineChecksTheDeploy(t *testing.T) {
	c := vfyCLISetup(t, map[string]string{"app.py": "print('hello')\n"})
	in := findings.Input{}
	in.Kind, in.RuleID, in.Title, in.Severity, in.Label = "web", "live/reflected-xss", "Input comes back unescaped", core.SevHigh, core.LabelLikely
	in.Location = core.Location{File: "http://127.0.0.1:9/greet?name=1"}
	c.seed(t, in)
	file := filepath.Join(t.TempDir(), "findings.json")
	out, errOut, code := c.run(t, "findings", "export", "--output", file)
	if code != 0 {
		t.Fatalf("exit %d %s %s", code, out, errOut)
	}
	b, err := os.ReadFile(file)
	if err != nil || !strings.Contains(string(b), "reflected-xss") {
		t.Fatalf("%v %s", err, b)
	}
	// Another computer: the same repository, an empty home.
	t.Setenv("KESTIRO_HOME", t.TempDir())
	out, errOut, code = c.run(t, "fix", "deployed", "--target", "http://127.0.0.1:9", "--env", "lab", "--findings", file)
	if code != core.ExitRefused || !strings.Contains(out+errOut, "127.0.0.1:9") {
		t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
	}
	out, _, _ = c.run(t, "findings", "list")
	if !strings.Contains(out, "Input comes back unescaped") {
		t.Errorf("the findings were not read:\n%s", out)
	}
}

// TestREQ_MON010_ANewAdvisoryLeadsToAPullRequest: an advisory is published for
// a package this project uses. Both watchers open a finding, and where the
// person allows it, one draft pull request with the safe version.
func TestREQ_MON010_ANewAdvisoryLeadsToAPullRequest(t *testing.T) {
	const lock = `{"name":"shop","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"shop","version":"1.0.0","dependencies":{"lodash":"4.17.20"}},"node_modules/lodash":{"version":"4.17.20"}}}`
	files := map[string]string{"package.json": `{"name":"shop","version":"1.0.0","dependencies":{"lodash":"4.17.20"}}`, "package-lock.json": lock}
	ctx := context.Background()
	setup := func(t *testing.T) (*vfyCLI, *hosttest.Server, *int) {
		c := vfyCLISetup(t, files)
		gh := hosttest.New(codehost.GitHub, "acme/shop", "main", "test-token")
		t.Cleanup(gh.Close)
		head := verifytest.Head(t, c.project)
		gh.AddCommit(head, "main", files)
		gitIn(t, c.project, "remote", "add", "origin", gh.Remote())
		gitIn(t, c.project, "update-ref", "refs/remotes/origin/main", head)
		t.Setenv("GITHUB_TOKEN", "test-token")
		t.Setenv("KESTIRO_GITHUB_API_URL", gh.URL)
		db, err := store.OpenDefault(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		// The person chose "Act and tell me" for staging, where main goes.
		if _, err := db.ExecContext(ctx, `INSERT INTO api_kv(key, value, updated_at) VALUES('automation', ?, '2026-12-24T00:00:00Z')`,
			`{"environments":{"staging":{"environment":"staging","level":3,"max_level":3}}}`); err != nil {
			t.Fatal(err)
		}
		if err := ti.Open(db).Upsert(ctx, ti.Advisory{ID: "GHSA-35jh-r3h4-6jhm", Summary: "Command injection in lodash", Severity: "high", Sources: []string{"ghsa"},
			Affected: []ti.Affected{{Ecosystem: "npm", Package: "lodash", Ranges: []ti.Range{{Type: ti.RangeSemver, Events: []ti.Event{{Introduced: "0"}, {Fixed: "4.17.21"}}}}}}}); err != nil {
			t.Fatal(err)
		}
		made := 0
		old := fixUpgradeMaker
		t.Cleanup(func() { fixUpgradeMaker = old })
		// The engine has its own tests with real package managers. Here it
		// leaves behind what it does: a tested, reviewed branch.
		fixUpgradeMaker = func(*App) func(context.Context, string, string) (*fix.Result, error) {
			return func(_ context.Context, root, ref string) (*fix.Result, error) {
				made++
				gitIn(t, root, "checkout", "-q", "-b", "kestiro/upgrade")
				for name, content := range files {
					if err := os.WriteFile(filepath.Join(root, name), []byte(strings.ReplaceAll(content, "4.17.20", "4.17.21")), 0o600); err != nil {
						return nil, err
					}
				}
				gitIn(t, root, "commit", "-qam", "Upgrade lodash to 4.17.21")
				commit, diff := gitIn(t, root, "rev-parse", "HEAD"), gitIn(t, root, "diff", "HEAD~1")
				gitIn(t, root, "checkout", "-q", "-")
				yes := true
				return &fix.Result{ID: ref, Title: "lodash 4.17.20", Outcome: fix.OutcomeReady, Branch: "kestiro/upgrade", Commit: commit, Base: head, DefaultBranch: "main", Remote: "origin",
					Winner: 1, Shown: fix.ShownByCheck, PRBody: "## What was wrong\n\nA known flaw.\n", TestCmd: "npm test",
					Candidates: []*fix.Candidate{{N: 1, Source: "upgrade", Summary: "Upgrade lodash to 4.17.21", Files: []string{"package.json", "package-lock.json"}, Commit: commit, TestsPassed: true, ProofGone: &yes,
						Shown: fix.ShownByCheck, Review: &fix.Review{Model: "openai:gpt", Family: "gpt", Score: 0.95, Verdict: "approve"}, Diff: diff,
						Upgrade: &fix.Upgrade{Ecosystem: "npm", Name: "lodash", From: "4.17.20", To: "4.17.21", Direct: true}}}}, nil
			}
		}
		return c, gh, &made
	}
	osv := filepath.Join(t.TempDir(), "feed.json")
	if err := os.WriteFile(osv, []byte(`{"id":"GHSA-35jh-r3h4-6jhm","summary":"Command injection in lodash","affected":[{"package":{"ecosystem":"npm","name":"lodash"},
		"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]}],"database_specific":{"severity":"HIGH"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	person := func(t *testing.T) {
		old := grdInteractive
		grdInteractive = func() bool { return true }
		t.Cleanup(func() { grdInteractive = old })
	}
	for name, tc := range map[string]struct {
		args   []string
		origin string
	}{
		"packages":   {[]string{"packages", "watch", "--once", "--no-update", "--osv", osv}, deliver.OriginPackages},
		"advisories": {[]string{"--offline", "coverage", "intel", "watch", "--once"}, deliver.OriginAdvisory},
	} {
		t.Run(name, func(t *testing.T) {
			c, gh, made := setup(t)
			// With the rules of a new project, main goes to production, where
			// Kestiro only suggests.
			out, errOut, code := c.run(t, tc.args...)
			if code != 0 || *made != 0 || len(gh.Pulls()) != 0 || !strings.Contains(out, "Upgrade lodash to 4.17.21: kestiro fix KST-1") {
				t.Fatalf("exit %d, %d made\n%s\n%s", code, *made, out, errOut)
			}
			person(t)
			if out, errOut, code = c.run(t, "--yes", "fix", "rules", "--environment", "staging"); code != 0 {
				t.Fatalf("exit %d %s %s", code, out, errOut)
			}
			if out, _, code = c.run(t, append(tc.args, "--no-upgrades")...); code != 0 || *made != 0 || strings.Contains(out, "Upgrades:") {
				t.Fatalf("exit %d, %d made\n%s", code, *made, out)
			}
			out, errOut, code = c.run(t, append([]string{"--json"}, tc.args...)...)
			var doc struct {
				Upgrades []deliver.UpgradeOutcome `json:"upgrades"`
			}
			if err := json.Unmarshal([]byte(out), &doc); err != nil || code != 0 || len(doc.Upgrades) != 1 || doc.Upgrades[0].Action != deliver.UpgradeOpened || doc.Upgrades[0].URL == "" {
				t.Fatalf("exit %d %v\n%s\n%s", code, err, out, errOut)
			}
			pulls := gh.Pulls()
			if len(pulls) != 1 || !pulls[0].Draft {
				t.Fatalf("%+v", pulls)
			}
			if sha, _ := gh.Ref(pulls[0].Head); !strings.Contains(gh.Files(sha)["package-lock.json"], "4.17.21") {
				t.Fatalf("the branch does not have the new version: %v", gh.Files(sha))
			}
			// The next round has nothing to do and says nothing.
			if out, _, code = c.run(t, tc.args...); code != 0 || *made != 1 || len(gh.Pulls()) != 1 || strings.Contains(out, "Upgrades:") {
				t.Fatalf("exit %d, %d made\n%s", code, *made, out)
			}
			out, _, _ = c.run(t, "--json", "fix", "show", "KST-1")
			var shown fixShown
			if err := json.Unmarshal([]byte(out), &shown); err != nil || shown.Origin != tc.origin {
				t.Fatalf("%v %s", err, out)
			}
		})
	}
}
