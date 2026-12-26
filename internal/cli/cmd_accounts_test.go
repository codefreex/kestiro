// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/posture"
	"github.com/codefreex/kestiro/pkg/posture/posturetest"
)

// acctRun runs a command and, with want 0, expects it to work.
func acctRun(t *testing.T, want int, args ...string) string {
	t.Helper()
	out, errs, code := relRun(t, args...)
	if code != want {
		t.Fatalf("kestiro %s: exit code %d, not %d\n%s\n%s", strings.Join(args, " "), code, want, out, errs)
	}
	return out + errs
}

func acctJSON(t *testing.T, v any, args ...string) {
	t.Helper()
	out, errs, code := relRun(t, append(args, "--json")...)
	if code != 0 {
		t.Fatalf("kestiro %s: %d %s", strings.Join(args, " "), code, errs)
	}
	if err := json.Unmarshal([]byte(out), v); err != nil {
		t.Fatalf("kestiro %s: %v\n%s", strings.Join(args, " "), err, out)
	}
}

func acctFile(t *testing.T, text string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestREQ_CON008_AccountsFromTheCommandLine(t *testing.T) {
	relSetup(t)
	v, key := posturetest.GoogleCloud(t)
	if s := acctRun(t, 0, "accounts", "setup", "aws", "--account", "123456789012"); !strings.Contains(s, "arn:aws:iam::") || !strings.Contains(s, "kst-") {
		t.Errorf("setup: %s", s)
	}
	for _, p := range acctProviders {
		var s posture.Setup
		if acctJSON(t, &s, "accounts", "setup", p); len(s.Steps) == 0 || len(s.Reads) == 0 || len(s.Permissions) == 0 {
			t.Errorf("setup %s: %+v", p, s)
		}
	}
	acctRun(t, core.ExitUsage, "accounts", "check")
	acctRun(t, core.ExitUsage, "accounts", "connect", "gcp", "--account", posturetest.Project, "--url", v.URL, "--secret-file", acctFile(t, "{}"))
	s := acctRun(t, 0, "accounts", "connect", "gcp", "--account", posturetest.Project, "--url", v.URL, "--owner", "cloud-team", "--secret-file", acctFile(t, key))
	if strings.Contains(s, "PRIVATE") || !strings.Contains(s, "kestiro accounts check") {
		t.Errorf("connect: %s", s)
	}
	s = acctRun(t, core.ExitFindings, "accounts", "check", "--fail-on", "high")
	if !strings.Contains(s, "lab-brochures") || !strings.Contains(s, "kestiro findings show fnd_") {
		t.Errorf("check: %s", s)
	}
	show := regexp.MustCompile(`kestiro findings show (fnd_\w+)`).FindStringSubmatch(s)
	if out := acctRun(t, 0, "findings", "show", show[1]); !strings.Contains(out, "cloud-team") {
		t.Errorf("the printed command does not show the finding: %s", out)
	}
	var list struct{ Accounts []posture.Account }
	acctJSON(t, &list, "accounts", "list")
	if len(list.Accounts) != 1 || list.Accounts[0].Open == 0 {
		t.Fatalf("list: %+v", list)
	}
	var detail acctView
	acctJSON(t, &detail, "accounts", "show", posturetest.Project)
	if len(detail.Issues) != list.Accounts[0].Open || detail.Reads == 0 {
		t.Errorf("show: %d issues, %d reads", len(detail.Issues), detail.Reads)
	}
	if s := acctRun(t, 0, "accounts", "show", posturetest.Project); !strings.Contains(s, "cloud-team") || strings.Contains(s, "The last check failed") {
		t.Errorf("show: %s", s)
	}
	acctRun(t, 0, "accounts", "list")
	if s := acctRun(t, 0, "accounts", "check", "--due"); !strings.Contains(s, "No account is due") {
		t.Errorf("due: %s", s)
	}
	if s := acctRun(t, 0, "accounts", "data"); !strings.Contains(s, "--samples") {
		t.Errorf("data: %s", s)
	}
	for _, q := range v.Asked {
		if strings.HasPrefix(q, "PUT ") || strings.HasPrefix(q, "PATCH ") || strings.HasPrefix(q, "DELETE ") {
			t.Errorf("a write: %s", q)
		}
	}
	// The same map as on the page, without a source file.
	var m posture.Map
	acctJSON(t, &m, "coverage", "paths")
	if m.Accounts != 1 || len(m.Paths) == 0 {
		t.Errorf("map: %+v", m)
	}
	if s := acctRun(t, 0, "coverage", "paths"); !strings.Contains(s, "(no signed proof)") || !strings.Contains(s, "closes this step") || !regexp.MustCompile(`[1-9]\d* systems, [1-9]\d* identities`).MatchString(s) {
		t.Errorf("paths: %s", s)
	}
}

func TestREQ_ENT011_CommandLineProvesWithTheCloudRole(t *testing.T) {
	relSetup(t)
	v, key := posturetest.GoogleCloud(t)
	v.Open = map[string]any{"/storage/v1/b/lab-brochures/o": posturetest.Obj{"kind": "storage#objects", "items": posturetest.List{}}}
	target := "gcp:" + posturetest.Project
	acctRun(t, 0, "assets", "add", target, "--env", "production")
	acctRun(t, core.ExitRefused, "assets", "check", target)
	acctRun(t, 0, "accounts", "connect", "gcp", "--account", posturetest.Project, "--url", v.URL, "--secret-file", acctFile(t, key))
	acctRun(t, 0, "accounts", "check")
	var detail acctView
	acctJSON(t, &detail, "accounts", "show", posturetest.Project)
	id := ""
	for _, i := range detail.Issues {
		if i.Check == "storage-public" {
			id = i.Finding
		}
	}
	acctRun(t, core.ExitRefused, "accounts", "prove", id, "--i-own-this-production-system")
	acctRun(t, core.ExitRefused, "assets", "verify", target, "--method", "cloud")
	mark := regexp.MustCompile(`kestiro-verify=([\w-]+)`).FindStringSubmatch(acctRun(t, 0, "accounts", "setup", "gcp", "--account", posturetest.Project))
	if mark == nil {
		t.Fatal("the steps do not name the mark")
	}
	labels := v.Routes["/v1/projects/"+posturetest.Project].(posturetest.Obj)["labels"].(posturetest.Obj)
	v.Mu.Lock()
	labels["kestiro-verify"] = mark[1]
	v.Mu.Unlock()
	acctRun(t, 0, "assets", "verify", target)
	acctRun(t, core.ExitRefused, "accounts", "prove", id)
	if s := acctRun(t, 0, "accounts", "prove", id, "--i-own-this-production-system"); !strings.Contains(s, "Confirmed") {
		t.Errorf("prove: %s", s)
	}
	v.Mu.Lock()
	delete(labels, "kestiro-verify")
	v.Mu.Unlock()
	acctRun(t, core.ExitRefused, "accounts", "prove", id, "--i-own-this-production-system")
}

func TestREQ_EID014_CommandLineListsWhatToTakeAway(t *testing.T) {
	relSetup(t)
	v := posturetest.GitHub(t)
	// Without a token there is nobody to ask here, so it stops and says so. The
	// token of this computer is for github.com, not for another address.
	t.Setenv("GH_TOKEN", "the-token-of-this-computer")
	if s := acctRun(t, core.ExitRefused, "accounts", "connect", "github", "--account", "lab-org", "--url", v.URL); strings.Contains(s, "the-token-of") {
		t.Errorf("connect without a token: %s", s)
	}
	for _, q := range v.Asked {
		t.Errorf("GitHub was asked without a token for it: %s", q)
	}
	acctRun(t, 0, "accounts", "connect", "github", "--account", "lab-org", "--url", v.URL, "--secret-file", acctFile(t, "gh-token"))
	acctRun(t, 0, "accounts", "check")
	if s := acctRun(t, 0, "accounts", "suppliers"); !strings.Contains(s, "To take it away") {
		t.Errorf("suppliers: %s", s)
	}
	var b acctBreach
	acctJSON(t, &b, "accounts", "suppliers", "breach", "robot-inc", "--happened", "2026-12-01")
	if len(b.Suppliers) != 1 || len(b.Suppliers[0].Grants) == 0 {
		t.Fatalf("breach: %+v", b)
	}
	for _, g := range b.Suppliers[0].Grants {
		if g.Revoke == "" {
			t.Errorf("no step for %s", g.App)
		}
	}
	acctRun(t, 0, "accounts", "suppliers", "--changes")
	acctRun(t, 0, "accounts", "suppliers", "name", "robot-inc", "Robot Inc")
	acctRun(t, 0, "coverage", "intel", "sources", "disable", posture.BreachSource)
	if s := acctRun(t, core.ExitUsage, "accounts", "suppliers", "news"); !strings.Contains(s, "sources enable") {
		t.Errorf("a source that is off: %s", s)
	}
}

func TestREQ_EID005_CommandLineFixesTheCode(t *testing.T) {
	path := os.Getenv("PATH")
	src, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	relSetup(t)
	t.Setenv("PATH", path) // git
	v, key := posturetest.GoogleCloud(t)
	repo := t.TempDir()
	if err := os.CopyFS(repo, os.DirFS(filepath.Join(src, "..", "..", "pkg", "posture", "testdata", "terraform", "gcp"))); err != nil {
		t.Fatal(err)
	}
	for _, a := range [][]string{{"init", "-q", "-b", "main"}, {"config", "core.autocrlf", "false"}, {"config", "user.name", "Lab"}, {"config", "user.email", "lab@lab.example"}, {"add", "-A"}, {"commit", "-q", "-m", "first"}} {
		gitIn(t, repo, a...)
	}
	acctRun(t, 0, "accounts", "connect", "gcp", "--account", posturetest.Project, "--url", v.URL, "--code", repo, "--secret-file", acctFile(t, key))
	acctRun(t, 0, "accounts", "check")
	var detail acctView
	acctJSON(t, &detail, "accounts", "show", posturetest.Project)
	id := map[string]string{}
	for _, i := range detail.Issues {
		id[i.Check+" "+i.Name] = i.Finding
	}
	for k, f := range id {
		switch {
		case strings.HasPrefix(k, "storage-public ") && strings.Contains(k, "lab-brochures"):
			s := acctRun(t, 0, "accounts", "fix", f)
			branch := regexp.MustCompile(`The branch (\S+) in`).FindStringSubmatch(s)
			if branch == nil || !strings.Contains(gitIn(t, repo, "show", branch[1]+":main.tf"), "public_access_prevention") {
				t.Errorf("fix: %s", s)
			}
		case strings.HasPrefix(k, "key-unused "):
			if s := acctRun(t, core.ExitUsage, "accounts", "fix", f); !strings.Contains(s, "Follow the steps") {
				t.Errorf("not in the code: %s", s)
			}
		}
	}
}
