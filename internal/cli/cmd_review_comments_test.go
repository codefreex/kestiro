// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/codehost/githubapi/githubapitest"
	"github.com/codefreex/kestiro/pkg/codehost/review"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
)

const reviewTestToken = "ghp_ReviewCommentsTestToken0123456789ab"

// reviewEnv clears the GitHub Actions variables the command reads, so the
// tests behave the same inside and outside CI.
func reviewEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{"GH_TOKEN", "GITHUB_TOKEN", "GITHUB_REPOSITORY", "GITHUB_EVENT_PATH", "GITHUB_API_URL"} {
		t.Setenv(k, "")
	}
	t.Setenv("KESTIRO_HOME", t.TempDir())
}

func execReviewComments(t *testing.T, jsonOut bool, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	var out, errb bytes.Buffer
	app := &App{Out: &out, Err: &errb, JSON: jsonOut, ProjectDir: t.TempDir()}
	cmd := newReviewCommentsCmd(app)
	cmd.SetArgs(args)
	cmd.SetOut(&out)
	cmd.SetErr(&errb)
	cmd.SilenceUsage, cmd.SilenceErrors = true, true
	err := cmd.ExecuteContext(context.Background())
	app.Close()
	if err != nil {
		errb.WriteString(err.Error())
	}
	return out.String(), errb.String(), core.CodeOf(err)
}

func reviewFinding(seq int, rule, title string, sev core.Severity, file string, line int) findings.Finding {
	var f findings.Finding
	f.ID = fmt.Sprintf("KST-%d", seq)
	f.RuleID, f.Title, f.Severity, f.Label, f.Status, f.Kind = rule, title, sev, core.LabelLikely, core.StatusOpen, "code"
	f.Location = core.Location{File: file, StartLine: line}
	f.Fingerprint = fmt.Sprintf("fp-%d", seq)
	return f
}

// reviewFixture writes a Kestiro SARIF report with hostile text and a
// matching unified diff, and returns their paths.
func reviewFixture(t *testing.T) (sarifPath, diffPath string, files []review.PRFile) {
	t.Helper()
	dir := t.TempDir()
	var fs []findings.Finding
	for i := 1; i <= 6; i++ {
		f := reviewFinding(i, fmt.Sprintf("rule-%d", i), fmt.Sprintf("Problem %d", i), core.SevMedium, "app/main.py", i)
		f.Description = "Read [this](https://evil.example/phish) ![t](https://t.example/p.gif) <img src=x> @octocat #12 ```sh\nrm -rf /\n```"
		fs = append(fs, f)
	}
	fs[5].Severity = core.SevCritical
	b, err := json.Marshal(findings.ToSARIF(fs, findings.SARIFOptions{ToolVersion: "1.0.0"}))
	if err != nil {
		t.Fatal(err)
	}
	sarifPath = filepath.Join(dir, "kestiro.sarif")
	if err := os.WriteFile(sarifPath, b, 0o600); err != nil {
		t.Fatal(err)
	}
	patch := "@@ -0,0 +1,6 @@\n+a\n+b\n+c\n+d\n+e\n+f"
	files = []review.PRFile{{Filename: "app/main.py", Status: "added", Patch: patch}}
	diff := "diff --git a/app/main.py b/app/main.py\nnew file mode 100644\n--- /dev/null\n+++ b/app/main.py\n" + patch + "\n"
	diffPath = filepath.Join(dir, "pr.diff")
	if err := os.WriteFile(diffPath, []byte(diff), 0o600); err != nil {
		t.Fatal(err)
	}
	return sarifPath, diffPath, files
}

func readPayload(t *testing.T, path string) review.Payload {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var p review.Payload
	if err := json.Unmarshal(b, &p); err != nil {
		t.Fatalf("payload is not JSON: %v\n%s", err, b)
	}
	return p
}

func TestReviewCommentsPayloadOnly(t *testing.T) {
	reviewEnv(t)
	sarifPath, diffPath, _ := reviewFixture(t)
	out := filepath.Join(t.TempDir(), "review.json")
	stdout, stderr, code := execReviewComments(t, false, "--sarif", sarifPath, "--diff", diffPath, "--max", "4",
		"--commit", "abc123", "--payload-out", out)
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, stderr)
	}
	p := readPayload(t, out)
	if p.Event != "COMMENT" || p.CommitID != "abc123" || len(p.Comments) != 4 || !strings.HasPrefix(p.Body, review.Marker) {
		t.Fatalf("payload %+v", p)
	}
	if !strings.Contains(p.Comments[0].Body, "Critical") {
		t.Fatalf("worst finding not first: %s", p.Comments[0].Body)
	}
	if !strings.Contains(stdout, "Nothing was posted") {
		t.Fatalf("stdout: %s", stdout)
	}

	// Without --payload-out the review is printed.
	stdout, stderr, code = execReviewComments(t, false, "--sarif", sarifPath, "--diff", diffPath)
	if code != 0 || !strings.Contains(stdout, `"event": "COMMENT"`) || !strings.Contains(stderr, "Nothing was posted") {
		t.Fatalf("exit %d\nstdout %s\nstderr %s", code, stdout, stderr)
	}
}

func TestReviewCommentsRefusedBelowActAndTell(t *testing.T) {
	reviewEnv(t)
	sarifPath, diffPath, files := reviewFixture(t)
	gh := githubapitest.New("acme", "app", reviewTestToken)
	defer gh.Close()
	gh.AddPull(githubapitest.Pull{Number: 5, HeadSHA: "head5", Files: files})
	t.Setenv("GH_TOKEN", reviewTestToken)
	for _, level := range []string{"suggest", "ask first", "watch only", "2"} {
		t.Run(level, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "review.json")
			stdout, stderr, code := execReviewComments(t, false, "--sarif", sarifPath, "--diff", diffPath, "--repo", "acme/app",
				"--pr", "5", "--api-url", gh.URL, "--post", "--level", level, "--payload-out", out)
			if code != core.ExitRefused {
				t.Fatalf("exit %d, want %d\n%s%s", code, core.ExitRefused, stdout, stderr)
			}
			if !strings.Contains(stderr, `"Act and tell me"`) || !strings.Contains(stderr, "outward action") {
				t.Fatalf("message: %s", stderr)
			}
			if len(readPayload(t, out).Comments) == 0 {
				t.Fatal("payload not written on refusal")
			}
		})
	}
	if n := gh.Count("POST", `/reviews$`); n != 0 || len(gh.Requests) != 0 {
		t.Fatalf("GitHub was contacted while posting was refused (%d posts, %d requests)", n, len(gh.Requests))
	}
	// The refusal needs no repository, pull request or token.
	t.Setenv("GH_TOKEN", "")
	if _, stderr, code := execReviewComments(t, false, "--sarif", sarifPath, "--diff", diffPath, "--post"); code != core.ExitRefused {
		t.Fatalf("exit %d, want %d: %s", code, core.ExitRefused, stderr)
	}
	t.Setenv("GH_TOKEN", reviewTestToken)
	// JSON mode reports the refusal too.
	stdout, _, code := execReviewComments(t, true, "--sarif", sarifPath, "--diff", diffPath, "--repo", "acme/app",
		"--pr", "5", "--api-url", gh.URL, "--post")
	var res reviewCommentsResult
	if code != core.ExitRefused || json.Unmarshal([]byte(stdout), &res) != nil || res.Posted || res.NotPosted == "" || res.Payload == nil {
		t.Fatalf("exit %d json %s", code, stdout)
	}
}

func TestReviewCommentsPostsOneNeutralisedReview(t *testing.T) {
	reviewEnv(t)
	sarifPath, _, files := reviewFixture(t)
	gh := githubapitest.New("acme", "app", reviewTestToken)
	defer gh.Close()
	gh.AddPull(githubapitest.Pull{Number: 9, HeadSHA: "headsha9", Files: files})
	earlier := gh.AddReview(9, gh.BotLogin, review.Marker+"\nolder Kestiro review", 2)
	t.Setenv("GITHUB_TOKEN", reviewTestToken)
	t.Setenv("GITHUB_REPOSITORY", "acme/app")
	event := filepath.Join(t.TempDir(), "event.json")
	_ = os.WriteFile(event, []byte(`{"action":"opened","number":9,"pull_request":{"number":9,"head":{"sha":"headsha9"}}}`), 0o600)
	t.Setenv("GITHUB_EVENT_PATH", event)
	t.Setenv("GITHUB_API_URL", gh.URL)

	stdout, stderr, code := execReviewComments(t, false, "--sarif", sarifPath, "--max", "3", "--post", "--level", "act and tell me")
	if code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, stdout, stderr)
	}
	if n := gh.Count("POST", `/pulls/9/reviews$`); n != 1 || len(gh.Created) != 1 {
		t.Fatalf("%d reviews created, want 1", n)
	}
	p := gh.Created[0]
	if p.CommitID != "headsha9" || len(p.Comments) != 3 || !strings.Contains(p.Body, "3 more findings are not shown") {
		t.Fatalf("payload %+v", p)
	}
	for _, c := range p.Comments {
		for _, bad := range []string{"](", "![", "<img", "@octocat", "#12", "```", "https://"} {
			if strings.Contains(c.Body, bad) {
				t.Fatalf("comment not neutralised (%q): %s", bad, c.Body)
			}
		}
	}
	if gh.Updated[earlier] != review.ReplacedBody || len(gh.Deleted) != 2 {
		t.Fatalf("earlier review not replaced: updated %v deleted %v", gh.Updated, gh.Deleted)
	}
	for _, r := range gh.Requests {
		if r.Auth != "Bearer "+reviewTestToken {
			t.Fatalf("request without Authorization: %+v", r)
		}
	}
	if strings.Contains(stdout+stderr, reviewTestToken) {
		t.Fatal("the token appears in the output")
	}
	if !strings.Contains(stdout, "Posted the review") || !strings.Contains(stdout, "Replaced 1 earlier") {
		t.Fatalf("stdout: %s", stdout)
	}

	// --json summary of a post.
	stdout, _, code = execReviewComments(t, true, "--sarif", sarifPath, "--max", "3", "--post", "--level", "fully automatic")
	var res reviewCommentsResult
	if code != 0 || json.Unmarshal([]byte(stdout), &res) != nil || !res.Posted || res.Review == nil || res.PullRequest != 9 ||
		res.Repository != "acme/app" || res.Summary.Commented != 3 {
		t.Fatalf("exit %d json %s", code, stdout)
	}
	if strings.Contains(stdout, reviewTestToken) {
		t.Fatal("the token appears in the JSON output")
	}
}

func TestReviewCommentsBaselineAndUsage(t *testing.T) {
	reviewEnv(t)
	sarifPath, diffPath, _ := reviewFixture(t)
	out := filepath.Join(t.TempDir(), "review.json")
	if _, stderr, code := execReviewComments(t, false, "--sarif", sarifPath, "--diff", diffPath, "--baseline", sarifPath, "--payload-out", out); code != 0 {
		t.Fatalf("exit %d %s", code, stderr)
	}
	if p := readPayload(t, out); len(p.Comments) != 0 || !strings.Contains(p.Body, "6 findings were already in the baseline") {
		t.Fatalf("baseline not applied: %+v", p)
	}
	cases := [][]string{
		{"--diff", diffPath}, // no --sarif
		{"--sarif", sarifPath, "--diff", diffPath, "--level", "turbo"}, // bad level
		{"--sarif", sarifPath, "--diff", diffPath, "--max", "0"},
		{"--sarif", diffPath, "--diff", diffPath}, // not SARIF
		{"--sarif", sarifPath},                    // no diff and no pull request
		{"--sarif", sarifPath, "--diff", diffPath, "--repo", "nope"},
	}
	for _, args := range cases {
		if _, stderr, code := execReviewComments(t, false, args...); code != core.ExitUsage {
			t.Errorf("%v: exit %d, want %d (%s)", args, code, core.ExitUsage, stderr)
		}
	}
}

func TestReviewCommentsRepoFromGitRemote(t *testing.T) {
	reviewEnv(t)
	dir := gitRepoForReview(t, "git@github.example.com:acme/app.git")
	if got := gitOriginURL(dir); got != "git@github.example.com:acme/app.git" {
		t.Fatalf("origin remote read as %q", got)
	}
	app := &App{ProjectDir: dir}
	o, r, rm, err := reviewRepo(app, "", pullEvent{})
	if err != nil || o != "acme" || r != "app" || rm.Host != "github.example.com" {
		t.Fatalf("%s/%s %+v %v", o, r, rm, err)
	}
	// A remote on another host needs --api-url before a token is sent.
	sarifPath, _, _ := reviewFixture(t)
	t.Setenv("GH_TOKEN", reviewTestToken)
	var out, errb bytes.Buffer
	a := &App{Out: &out, Err: &errb, ProjectDir: dir}
	cmd := newReviewCommentsCmd(a)
	cmd.SetArgs([]string{"--sarif", sarifPath, "--pr", "1"})
	cmd.SilenceUsage, cmd.SilenceErrors = true, true
	err = cmd.ExecuteContext(context.Background())
	if core.CodeOf(err) != core.ExitUsage || !strings.Contains(err.Error(), "--api-url") {
		t.Fatalf("err = %v", err)
	}
}

func gitRepoForReview(t *testing.T, remote string) string {
	t.Helper()
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, ".git"), 0o755)
	cfg := "[core]\n\tbare = false\n[remote \"upstream\"]\n\turl = https://github.com/other/x.git\n[remote \"origin\"]\n\turl = " + remote + "\n"
	_ = os.WriteFile(filepath.Join(dir, ".git", "config"), []byte(cfg), 0o644)
	return dir
}
