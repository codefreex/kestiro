// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package github_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/github"
	"github.com/codefreex/kestiro/pkg/github/githubtest"
)

const base = "1111111111111111111111111111111111111111"

func newFake(t *testing.T) (*githubtest.Server, *github.Client) {
	t.Helper()
	f := githubtest.New("acme", "shop", "main", "tok123")
	t.Cleanup(f.Close)
	f.AddCommit(base, "main", map[string]string{"app.go": "package app\n", "README.md": "hi\n"})
	return f, github.New(f.URL, "tok123", nil)
}

func push(branch string, protected ...string) github.PushRequest {
	return github.PushRequest{Owner: "acme", Repo: "shop", Branch: branch, BaseSHA: base, Protected: protected,
		Commits: []github.CommitSpec{
			{Message: "Add failing test", Files: []github.FileChange{{Path: "app_test.go", Content: []byte("package app\n")}}},
			{Message: "Fix", Files: []github.FileChange{{Path: "app.go", Content: []byte("package app // fixed\n")}, {Path: "README.md", Delete: true}}},
		}}
}

// TestREQ_FIX008_NeverPushesToDefaultOrProtected: pushing to the default
// branch, a branch protected on GitHub, or a branch matching a protected
// pattern fails closed with exit code 3 and writes nothing.
func TestREQ_FIX008_NeverPushesToDefaultOrProtected(t *testing.T) {
	f, c := newFake(t)
	f.Protect("release", base)
	cases := []struct {
		name, branch string
		patterns     []string
	}{
		{"default branch", "main", nil},
		{"default branch other case", "MAIN", nil},
		{"protected on GitHub", "release", nil},
		{"protected pattern", "release/2.0", []string{"release/*"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := len(f.Requests())
			_, err := c.PushBranch(context.Background(), push(tc.branch, tc.patterns...))
			if core.CodeOf(err) != core.ExitRefused {
				t.Fatalf("want refusal (exit 3), got %v (exit %d)", err, core.CodeOf(err))
			}
			for _, r := range f.Requests()[before:] {
				if strings.HasPrefix(r, "POST") {
					t.Fatalf("a write was sent after refusal: %s", r)
				}
			}
		})
	}
	if sha, _ := f.Ref("main"); sha != base {
		t.Fatalf("main moved to %s", sha)
	}
}

func TestPushBranchAndPull(t *testing.T) {
	f, c := newFake(t)
	res, err := c.PushBranch(context.Background(), push("kestiro/fix-KST-3"))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Commits) != 2 || res.DefaultBranch != "main" {
		t.Fatalf("result %+v", res)
	}
	files := f.Files(res.HeadSHA)
	if files["app.go"] != "package app // fixed\n" || files["app_test.go"] == "" {
		t.Fatalf("files %v", files)
	}
	if _, ok := files["README.md"]; ok {
		t.Fatal("deleted file still present")
	}
	parents, msg := f.Parents(res.HeadSHA)
	if len(parents) != 1 || parents[0] != res.Commits[0] || msg != "Fix" {
		t.Fatalf("parents %v msg %q", parents, msg)
	}
	// Test-first: the first commit holds the test but not the fix.
	first := f.Files(res.Commits[0])
	if first["app.go"] != "package app\n" || first["app_test.go"] == "" {
		t.Fatalf("first commit %v", first)
	}
	// Pushing the same branch again never overwrites it.
	if _, err := c.PushBranch(context.Background(), push("kestiro/fix-KST-3")); !errors.Is(err, github.ErrBranchExists) {
		t.Fatalf("second push: %v", err)
	}
	pr, err := c.CreatePull(context.Background(), "acme", "shop", github.NewPull{Title: "Fix KST-3", Head: "kestiro/fix-KST-3", Base: "main", Body: "body", Draft: true})
	if err != nil {
		t.Fatal(err)
	}
	pulls := f.Pulls()
	if pr.Number != 1 || len(pulls) != 1 || !pulls[0].Draft {
		t.Fatalf("pulls %+v", pulls)
	}
	if !strings.HasPrefix(pulls[0].Title, "[Kestiro] ") || !strings.HasSuffix(strings.TrimSpace(pulls[0].Body), "Found and fixed by Kestiro") {
		t.Fatalf("title/body %q %q", pulls[0].Title, pulls[0].Body)
	}
}

func TestPushNeedsBaseOnGitHub(t *testing.T) {
	_, c := newFake(t)
	p := push("kestiro/fix-KST-4")
	p.BaseSHA = "2222222222222222222222222222222222222222"
	_, err := c.PushBranch(context.Background(), p)
	if core.CodeOf(err) != core.ExitUsage || !strings.Contains(err.Error(), "Push your current branch first") {
		t.Fatalf("got %v", err)
	}
}

func TestBadTokenNeverEchoed(t *testing.T) {
	f, _ := newFake(t)
	c := github.New(f.URL, "ghp_wrongwrongwrongwrongwrongwrongwrong12", nil)
	_, err := c.Repo(context.Background(), "acme", "shop")
	if err == nil || strings.Contains(err.Error(), "ghp_wrong") || !strings.Contains(err.Error(), "token was not accepted") {
		t.Fatalf("got %v", err)
	}
}

func TestParseRemote(t *testing.T) {
	cases := []struct {
		in    string
		want  github.Remote
		ok    bool
		apiGH bool
	}{
		{"https://github.com/acme/shop.git", github.Remote{"github.com", "acme", "shop"}, true, true},
		{"https://github.com/acme/shop", github.Remote{"github.com", "acme", "shop"}, true, true},
		{"git@github.com:acme/shop.git", github.Remote{"github.com", "acme", "shop"}, true, true},
		{"ssh://git@github.com/acme/shop.git", github.Remote{"github.com", "acme", "shop"}, true, true},
		{"https://git.corp.example/acme/shop.git", github.Remote{"git.corp.example", "acme", "shop"}, true, false},
		{"https://github.com/acme", github.Remote{}, false, false},
		{"", github.Remote{}, false, false},
	}
	for _, c := range cases {
		got, ok := github.ParseRemote(c.in)
		if ok != c.ok || got != c.want {
			t.Errorf("%q: got %+v %v", c.in, got, ok)
		}
		if ok && (got.APIBase() == github.DefaultBaseURL) != c.apiGH {
			t.Errorf("%q: api base %s", c.in, got.APIBase())
		}
	}
}

type keys map[string]string

func (k keys) Lookup(name string, _ ...string) (string, string, error) {
	if v, ok := k[name]; ok {
		return v, "test store", nil
	}
	return "", "", errors.New("missing")
}

func TestTokenOrder(t *testing.T) {
	env := map[string]string{}
	get := func(k string) string { return env[k] }
	if _, _, err := github.Token(keys{}, get); !errors.Is(err, github.ErrNoToken) {
		t.Fatal("expected no token")
	}
	tok, src, _ := github.Token(keys{"github": "stored"}, get)
	if tok != "stored" || src != "test store" {
		t.Fatalf("%s %s", tok, src)
	}
	env["GITHUB_TOKEN"] = "b"
	env["GH_TOKEN"] = "a"
	if tok, _, _ := github.Token(keys{"github": "stored"}, get); tok != "a" {
		t.Fatalf("GH_TOKEN should win, got %s", tok)
	}
}

func TestMatchProtected(t *testing.T) {
	if ok, _ := github.MatchProtected("release/1.2", []string{"main", "release/*"}); !ok {
		t.Fatal("release/* should match")
	}
	if ok, _ := github.MatchProtected("kestiro/fix-KST-1", []string{"main", "release/*"}); ok {
		t.Fatal("fix branch should not match")
	}
}

// TestOnGitHubCom: only github.com remotes count as github.com; GitLab,
// GitHub Enterprise and look-alike hosts never do.
func TestOnGitHubCom(t *testing.T) {
	cases := map[string]bool{
		"https://github.com/acme/shop.git":           true,
		"git@github.com:acme/shop.git":               true,
		"ssh://git@ssh.github.com:443/acme/shop.git": true,
		"https://WWW.GitHub.com/acme/shop":           true,
		"git@gitlab.com:acme/shop.git":               false,
		"https://github.com.evil.example/acme/shop":  false,
		"https://git.corp.example/acme/shop.git":     false,
		"https://bitbucket.org/acme/shop.git":        false,
	}
	for in, want := range cases {
		r, ok := github.ParseRemote(in)
		if !ok {
			t.Fatalf("%q did not parse", in)
		}
		if r.OnGitHubCom() != want {
			t.Errorf("%q: OnGitHubCom = %v, want %v", in, !want, want)
		}
	}
}
