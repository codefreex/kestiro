// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"encoding/json"
	"os/exec"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/fix"
	"github.com/codefreex/kestiro/pkg/github/githubtest"
	"github.com/codefreex/kestiro/pkg/verify/verifytest"
)

func fixRemote(t *testing.T, c *vfyCLI) *githubtest.Server {
	t.Helper()
	if out, err := exec.Command("git", "-C", c.project, "remote", "add", "origin", "git@github.com:acme/shop.git").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	gh := githubtest.New("acme", "shop", "main", "test-token")
	t.Cleanup(gh.Close)
	gh.AddCommit(verifytest.Head(t, c.project), "main", vfyShopFiles())
	t.Setenv("GH_TOKEN", "test-token")
	t.Setenv(fixGitHubAPIEnv, gh.URL)
	return gh
}

// TestREQ_FIX008_FixCommandOpensDraftPR: kestiro fix runs end to end from
// the command line and opens a draft pull request on a new branch.
func TestREQ_FIX008_FixCommandOpensDraftPR(t *testing.T) {
	c := vfyCLISetup(t, vfyShopFiles())
	gh := fixRemote(t, c)
	ids := c.seed(t, vfyXSS())
	out, errOut, code := c.run(t, "fix", ids[0], "--candidates", "1", "--test-cmd", "go test -count=1 ./...")
	if code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
	}
	t.Log("\n" + out)
	for _, want := range []string{"Fix ready for review", "Branch: kestiro/fix-" + ids[0], "Pull request: ", "draft", "Regression test: greet_proof_test.go"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	pulls := gh.Pulls()
	if len(pulls) != 1 || !pulls[0].Draft || !strings.HasPrefix(pulls[0].Title, "[Kestiro] ") {
		t.Fatalf("pulls %+v", pulls)
	}
	show, _, _ := fndRun(t, c.project, "findings", "show", ids[0])
	if !strings.Contains(show, "Being fixed") {
		t.Errorf("status not updated:\n%s", show)
	}
}

func TestFixCommandRefusalsAndUsage(t *testing.T) {
	c := vfyCLISetup(t, vfyShopFiles())
	fixRemote(t, c)
	ids := c.seed(t, vfyXSS())
	cases := []struct {
		name string
		args []string
		code int
		want string
	}{
		{"default branch", []string{"fix", ids[0], "--branch", "main", "--test-cmd", "go test ./..."}, core.ExitRefused, "default branch"},
		{"protected name", []string{"fix", ids[0], "--branch", "release/2", "--no-pr", "--test-cmd", "go test ./..."}, core.ExitRefused, "protected"},
		{"no isolation", []string{"fix", ids[0], "--isolation", "basic"}, core.ExitRefused, "isolated container"},
		{"no isolation, old flag name", []string{"fix", ids[0], "--sandbox", "basic"}, core.ExitRefused, "isolated container"},
		{"no finding", []string{"fix"}, core.ExitUsage, "say which finding"},
		{"too many candidates", []string{"fix", ids[0], "--candidates", "9"}, core.ExitUsage, "between 1 and 8"},
		{"same family reviewer", []string{"fix", ids[0], "--verifier-model", "fixlab:claude-other", "--no-pr", "--test-cmd", "go test ./..."}, core.ExitRefused, "different model family"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, errOut, code := c.run(t, tc.args...)
			if code != tc.code || !strings.Contains(out+errOut, tc.want) {
				t.Fatalf("exit %d (want %d)\n%s\n%s", code, tc.code, out, errOut)
			}
		})
	}
	if n := len(c.fixer.Calls()) + len(c.checker.Calls()); n != 0 {
		t.Errorf("%d model calls during refusals", n)
	}
}

func TestFixCommandPlanSpendsNothing(t *testing.T) {
	c := vfyCLISetup(t, vfyShopFiles())
	ids := c.seed(t, vfyXSS())
	out, errOut, code := c.run(t, "--json", "fix", ids[0], "--plan", "--no-pr")
	if code != 0 {
		t.Fatalf("exit %d %s %s", code, out, errOut)
	}
	var plan map[string]any
	if json.Unmarshal([]byte(out), &plan) != nil || plan["lines"] == nil {
		t.Fatalf("plan: %s", out)
	}
	if n := len(c.fixer.Calls()) + len(c.checker.Calls()); n != 0 {
		t.Errorf("--plan made %d model calls", n)
	}
}

// TestFixCommandNeverSendsTokenToOtherHosts: with a remote on another code
// host, or on a server the person did not name, kestiro fix stops before the
// GitHub token is sent anywhere.
func TestFixCommandNeverSendsTokenToOtherHosts(t *testing.T) {
	for remote, want := range map[string][]string{
		"git@gitlab.com:acme/shop.git":              {"needs a GitLab token", "GITLAB_TOKEN"},
		"git@code.shop.example.com:acme/shop.git":   {"not github.com", fixGitHubAPIEnv},
		"git@github.com.evil.example:acme/shop.git": {"not github.com", fixGitHubAPIEnv},
	} {
		t.Run(remote, func(t *testing.T) {
			c := vfyCLISetup(t, vfyShopFiles())
			if out, err := exec.Command("git", "-C", c.project, "remote", "add", "origin", remote).CombinedOutput(); err != nil {
				t.Fatalf("%v %s", err, out)
			}
			ids := c.seed(t, vfyXSS())
			t.Setenv("GH_TOKEN", "test-token")
			t.Setenv(fixGitHubAPIEnv, "")
			t.Setenv("GITLAB_TOKEN", "")
			out, errOut, code := c.run(t, "fix", ids[0], "--test-cmd", "go test ./...")
			if code != core.ExitUsage {
				t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
			}
			for _, w := range want {
				if !strings.Contains(out+errOut, w) {
					t.Errorf("without %q: %s %s", w, out, errOut)
				}
			}
			if strings.Contains(out+errOut, "test-token") {
				t.Error("the token was printed")
			}
			if n := len(c.fixer.Calls()) + len(c.checker.Calls()); n != 0 {
				t.Errorf("%d model calls", n)
			}
		})
	}
}

// TestFixPrintUsesChosenRemote: the push hint names the --remote in use,
// not always origin.
func TestFixPrintUsesChosenRemote(t *testing.T) {
	var b strings.Builder
	fixPrint(&b, &fix.Result{ID: "KST-3", Outcome: fix.OutcomeReady, Text: fix.OutcomeReady.Text(), Branch: "kestiro/fix-KST-3", Remote: "upstream"})
	if !strings.Contains(b.String(), "git push upstream kestiro/fix-KST-3") {
		t.Fatalf("output:\n%s", b.String())
	}
}
