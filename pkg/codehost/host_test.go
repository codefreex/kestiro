// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package codehost_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/codehost"
	"github.com/codefreex/kestiro/pkg/codehost/hosttest"
	"github.com/codefreex/kestiro/pkg/core"
)

const (
	hostToken = "hosttest-token-4f1c"
	firstSHA  = "1111111111111111111111111111111111111111"
)

func hostPath(k codehost.Kind) string {
	switch k {
	case codehost.GitLab:
		return "acme/platform/shop"
	case codehost.Azure:
		return "acme/Web Shop/shop"
	}
	return "acme/shop"
}

// eachHost runs a test against a local server for every code host.
func eachHost(t *testing.T, f func(t *testing.T, s *hosttest.Server, h codehost.Host)) {
	for _, k := range codehost.Kinds {
		t.Run(string(k), func(t *testing.T) {
			s := hosttest.New(k, hostPath(k), "main", hostToken)
			defer s.Close()
			s.AddCommit(firstSHA, "main", map[string]string{"app.go": "package app\n", "old.go": "package app // old\n", "docs/read me.md": "hello\n"})
			f(t, s, s.Host())
		})
	}
}

func fixCommits() []codehost.CommitSpec {
	who := &codehost.Signature{Name: "Kestiro", Email: "fix@kestiro.example", Date: time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)}
	return []codehost.CommitSpec{
		{Message: "Add a failing test for KST-1", Author: who, Files: []codehost.FileChange{{Path: "app_test.go", Content: []byte("package app\n\n// test\n")}}},
		{Message: "Fix KST-1: escape the name", Author: who, Files: []codehost.FileChange{
			{Path: "app.go", Content: []byte("package app // fixed \x00\xff\n")},
			{Path: "old.go", Delete: true},
			{Path: "docs/read me.md", Content: []byte("hello again\n")}}},
	}
}

func push(t *testing.T, h codehost.Host, branch string) *codehost.PushResult {
	t.Helper()
	r, err := h.PushBranch(context.Background(), codehost.PushRequest{Branch: branch, BaseSHA: firstSHA, Commits: fixCommits()})
	if err != nil {
		t.Fatalf("push: %v", err)
	}
	return r
}

// TestREQ_FIX008_ProposalOnEveryHost: branch, commits, draft, comment,
// status, checks, merge on GitHub, GitLab, Bitbucket and Azure DevOps.
func TestREQ_FIX008_ProposalOnEveryHost(t *testing.T) {
	eachHost(t, func(t *testing.T, s *hosttest.Server, h codehost.Host) {
		ctx := context.Background()
		s.SlowMerge = true
		info, err := h.Info(ctx)
		if err != nil || info.DefaultBranch != "main" || !strings.HasSuffix(info.FullName, "shop") {
			t.Fatalf("info %+v %v", info, err)
		}
		r := push(t, h, "kestiro/fix-KST-1")
		if r.DefaultBranch != "main" || len(r.Commits) != 2 || r.HeadSHA != r.Commits[1] {
			t.Fatalf("push result %+v", r)
		}
		if at, _ := s.Ref("kestiro/fix-KST-1"); at != r.HeadSHA {
			t.Fatalf("branch is at %s, not %s", at, r.HeadSHA)
		}
		if at, _ := s.Ref("main"); at != firstSHA {
			t.Fatal("main moved")
		}
		files := s.Files(r.HeadSHA)
		if files["app.go"] != "package app // fixed \x00\xff\n" || files["docs/read me.md"] != "hello again\n" || files["app_test.go"] == "" {
			t.Errorf("files %q", files)
		}
		if _, there := files["old.go"]; there {
			t.Error("the deleted file is still there")
		}
		if log := s.Log(r.HeadSHA); len(log) < 2 || log[0] != "Fix KST-1: escape the name" || log[1] != "Add a failing test for KST-1" {
			t.Errorf("log %q", log)
		}
		b, err := h.ReadFile(ctx, "kestiro/fix-KST-1", "docs/read me.md")
		if err != nil || string(b) != "hello again\n" {
			t.Errorf("read %q %v", b, err)
		}
		if _, err := h.ReadFile(ctx, "main", "nothing.go"); !codehost.IsNotFound(err) {
			t.Errorf("missing file: %v", err)
		}

		pr, err := h.OpenPull(ctx, codehost.NewPull{Title: "[Kestiro] Escape the name", Head: "kestiro/fix-KST-1", Base: "main", Body: "Why.\n\n" + codehost.BodyFooter, Draft: true})
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		if pr.Number != 1 || !pr.Draft || !strings.HasPrefix(pr.URL, s.URL) || pr.State != codehost.PullOpen {
			t.Fatalf("proposal %+v", pr)
		}
		if err := h.Comment(ctx, 1, "Proof: signed."); err != nil {
			t.Errorf("comment: %v", err)
		}
		if err := h.SetStatus(ctx, r.HeadSHA, codehost.Status{State: codehost.CheckPassed, Description: "The proof no longer works"}); err != nil {
			t.Errorf("status: %v", err)
		}
		if st := s.Statuses(r.HeadSHA); len(st) != 1 || st[0].Name != codehost.StatusContext || st[0].State != codehost.CheckPassed {
			t.Errorf("statuses %+v", st)
		}
		if got := s.Pulls()[0]; len(got.Comments) != 1 || got.Comments[0] != "Proof: signed." || !strings.Contains(got.Body, codehost.BodyFooter) {
			t.Errorf("on the server: %+v", got)
		}

		p, err := h.Pull(ctx, 1)
		if err != nil || p.HeadSHA != r.HeadSHA || p.Branch != "kestiro/fix-KST-1" || p.Base != "main" || !p.Draft || p.FromElsewhere() {
			t.Fatalf("read %+v %v", p, err)
		}
		// Kestiro's own status never counts as the project's checks.
		if c, err := h.Checks(ctx, p); err != nil || c.State != codehost.CheckNone {
			t.Fatalf("own status counted: %+v %v", c, err)
		}
		for _, step := range []struct{ state, want string }{{"running", codehost.CheckRunning}, {"failed", codehost.CheckFailed}, {"passed", codehost.CheckPassed}} {
			s.SetCheck(r.HeadSHA, "ci/test", step.state)
			if c, err := h.Checks(ctx, p); err != nil || c.State != step.want {
				t.Fatalf("%s: %+v %v", step.state, c, err)
			}
		}
		// A draft is never merged.
		if _, err := h.Merge(ctx, 1, codehost.MergeRequest{HeadSHA: r.HeadSHA}); core.CodeOf(err) != core.ExitRefused {
			t.Fatalf("draft merged: %v", err)
		}
		if err := h.Ready(ctx, 1); err != nil {
			t.Fatalf("ready: %v", err)
		}
		m, err := h.Merge(ctx, 1, codehost.MergeRequest{HeadSHA: r.HeadSHA, Message: "Merge the fix for KST-1"})
		if err != nil || m.State != codehost.PullMerged || m.MergeSHA == "" {
			t.Fatalf("merge %+v %v", m, err)
		}
		if at, _ := s.Ref("main"); at != m.MergeSHA || s.Files(at)["app.go"] != "package app // fixed \x00\xff\n" {
			t.Errorf("main is at %s, the merge at %s", at, m.MergeSHA)
		}
	})
}

// TestREQ_FIX008_ProtectedBranchFailsClosed: a push to a default, protected
// or existing branch is refused and nothing is written.
func TestREQ_FIX008_ProtectedBranchFailsClosed(t *testing.T) {
	eachHost(t, func(t *testing.T, s *hosttest.Server, h codehost.Host) {
		ctx := context.Background()
		s.AddCommit("2222222222222222222222222222222222222222", "release/1.0", map[string]string{"app.go": "x"})
		s.AddCommit("3333333333333333333333333333333333333333", "taken", map[string]string{"app.go": "x"})
		s.Protect("release/1.0")
		wild := "release/2.0" // not there yet, but covered by a rule
		if h.Kind() != codehost.GitHub {
			s.Protect("release/*") // GitHub enforces rules for new names itself
		}
		for _, branch := range []string{"main", "MAIN", "release/1.0", "prod-eu", wild} {
			if branch == wild && h.Kind() == codehost.GitHub {
				continue
			}
			_, err := h.PushBranch(ctx, codehost.PushRequest{Branch: branch, BaseSHA: firstSHA, Commits: fixCommits(), Protected: []string{"prod-*"}})
			if core.CodeOf(err) != core.ExitRefused {
				t.Errorf("%s: %v", branch, err)
			}
		}
		if _, err := h.PushBranch(ctx, codehost.PushRequest{Branch: "taken", BaseSHA: firstSHA, Commits: fixCommits()}); !errors.Is(err, codehost.ErrBranchExists) {
			t.Errorf("existing branch: %v", err)
		}
		if _, err := h.PushBranch(ctx, codehost.PushRequest{Branch: "new", BaseSHA: "9999999999999999999999999999999999999999", Commits: fixCommits()}); core.CodeOf(err) != core.ExitUsage {
			t.Errorf("unknown base: %v", err)
		}
		for _, p := range []string{"../x", "/etc/passwd", ".git/config", "a//b", `a\b`} {
			_, err := h.PushBranch(ctx, codehost.PushRequest{Branch: "new", BaseSHA: firstSHA, Commits: []codehost.CommitSpec{{Message: "x", Files: []codehost.FileChange{{Path: p}}}}})
			if core.CodeOf(err) != core.ExitUsage {
				t.Errorf("path %q: %v", p, err)
			}
		}
		s.Archived = true
		if h.Kind() != codehost.Bitbucket { // Bitbucket Cloud has no archived repositories
			if _, err := h.PushBranch(ctx, codehost.PushRequest{Branch: "new", BaseSHA: firstSHA, Commits: fixCommits()}); core.CodeOf(err) != core.ExitRefused {
				t.Errorf("archived: %v", err)
			}
		}
		for _, r := range s.Requests() {
			if !strings.HasPrefix(r, "GET ") && !strings.HasPrefix(r, "HEAD ") {
				t.Errorf("a refused push wrote something: %s", r)
			}
		}
		if at, _ := s.Ref("main"); at != firstSHA {
			t.Error("main moved")
		}
	})
}

// TestREQ_FIX008_HalfPushedBranchIsRemoved: when the second commit fails the
// new branch does not stay behind, so the next try works.
func TestREQ_FIX008_HalfPushedBranchIsRemoved(t *testing.T) {
	suffix := map[codehost.Kind]string{codehost.GitLab: "/repository/commits", codehost.Bitbucket: "/src", codehost.Azure: "/pushes", codehost.GitHub: "/git/refs"}
	eachHost(t, func(t *testing.T, s *hosttest.Server, h codehost.Host) {
		commits := fixCommits()
		if h.Kind() != codehost.GitHub {
			// Let the first commit through and fail the second one.
			commits[1].Files = append(commits[1].Files, codehost.FileChange{Path: "big.bin", Content: []byte(hosttest.TooBig)})
		} else {
			s.FailOnce("POST", suffix[h.Kind()], 500)
		}
		if _, err := h.PushBranch(context.Background(), codehost.PushRequest{Branch: "kestiro/fix-KST-1", BaseSHA: firstSHA, Commits: commits}); err == nil {
			t.Fatal("no error")
		}
		if _, there := s.Ref("kestiro/fix-KST-1"); there {
			t.Fatal("half of the fix is still on the host")
		}
		push(t, h, "kestiro/fix-KST-1")
	})
}

// TestREQ_FIX010_HostRefusesUnsafeMerge: a merge is pinned to the commit that
// was checked and never goes around a rule of the host.
func TestREQ_FIX010_HostRefusesUnsafeMerge(t *testing.T) {
	eachHost(t, func(t *testing.T, s *hosttest.Server, h codehost.Host) {
		ctx := context.Background()
		r := push(t, h, "kestiro/fix-KST-1")
		if _, err := h.OpenPull(ctx, codehost.NewPull{Title: "[Kestiro] x", Head: "kestiro/fix-KST-1", Base: "main", Body: codehost.BodyFooter}); err != nil {
			t.Fatal(err)
		}
		refused := func(why, head, says string) {
			t.Helper()
			_, err := h.Merge(ctx, 1, codehost.MergeRequest{HeadSHA: head})
			if core.CodeOf(err) != core.ExitRefused || !strings.Contains(err.Error(), says) {
				t.Errorf("%s: %v", why, err)
			}
		}
		s.SetRule(1, "minimum_approvals")
		refused("a rule is not met", r.HeadSHA, "cannot be merged")
		s.SetRule(1, "")
		s.SetFork(1)
		refused("from a fork", r.HeadSHA, "only its own branches")
		s.Unfork(1)
		moved := s.Commit("kestiro/fix-KST-1", "Something else", map[string]string{"evil.go": "package app"})
		refused("the branch moved", r.HeadSHA, "changed after it was checked")
		s.Commit("main", "Change the same line", map[string]string{"app.go": "package app // mine\n"})
		refused("a conflict", moved, "conflict")
		if s.Pulls()[0].State != codehost.PullOpen {
			t.Fatal("it was merged")
		}
		if err := h.ClosePull(ctx, 1); err != nil {
			t.Fatal(err)
		}
		if p, err := h.Pull(ctx, 1); err != nil || p.State != codehost.PullClosed {
			t.Fatalf("closed: %+v %v", p, err)
		}
		refused("closed", moved, "closed already")
	})
}

// TestREQ_FIX010_EveryCheckIsRead: a project can have more checks than fit in
// one answer of the host, and the one that failed may be the last.
func TestREQ_FIX010_EveryCheckIsRead(t *testing.T) {
	eachHost(t, func(t *testing.T, s *hosttest.Server, h codehost.Host) {
		ctx := context.Background()
		r := push(t, h, "kestiro/fix-KST-1")
		if _, err := h.OpenPull(ctx, codehost.NewPull{Title: "[Kestiro] x", Head: "kestiro/fix-KST-1", Base: "main", Body: codehost.BodyFooter}); err != nil {
			t.Fatal(err)
		}
		p, err := h.Pull(ctx, 1)
		if err != nil {
			t.Fatal(err)
		}
		for i := range 230 {
			s.SetCheck(r.HeadSHA, fmt.Sprintf("job %d", i), codehost.CheckPassed)
		}
		if c, err := h.Checks(ctx, p); err != nil || c.State != codehost.CheckPassed || len(c.Items) != 230 {
			t.Fatalf("%v %+v", err, c)
		}
		s.SetCheck(r.HeadSHA, "job 229", codehost.CheckFailed)
		if c, err := h.Checks(ctx, p); err != nil || c.State != codehost.CheckFailed {
			t.Fatalf("%v %s", err, c.State)
		}
	})
}

// TestHostErrors: a bad token is explained and never printed, and an answer
// that points at another server is not followed.
func TestHostErrors(t *testing.T) {
	got := make(chan string, 8)
	other := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got <- r.Header.Get("Authorization") }))
	defer other.Close()
	for _, k := range codehost.Kinds {
		t.Run(string(k), func(t *testing.T) {
			s := hosttest.New(k, hostPath(k), "main", hostToken)
			defer s.Close()
			h, err := codehost.New(k, s.URL, "wrong-token-9a", hostPath(k), nil)
			if err != nil {
				t.Fatal(err)
			}
			_, err = h.Info(context.Background())
			if err == nil || strings.Contains(err.Error(), "wrong-token-9a") || !strings.Contains(err.Error(), "token") {
				t.Errorf("bad token: %v", err)
			}
			from := httptest.NewServer(http.RedirectHandler(other.URL, http.StatusFound))
			defer from.Close()
			h, _ = codehost.New(k, from.URL, hostToken, hostPath(k), nil)
			if _, err := h.Info(context.Background()); err == nil {
				t.Error("the redirect was followed")
			}
			select {
			case auth := <-got:
				t.Errorf("another server was asked, with %q", auth)
			default:
			}
		})
	}
}

// TestBitbucketAtlassianToken: an Atlassian API token is email:token.
func TestBitbucketAtlassianToken(t *testing.T) {
	s := hosttest.New(codehost.Bitbucket, "acme/shop", "main", "dana@acme.example:tok")
	defer s.Close()
	if _, err := s.Host().Info(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// TestAzureLongText: Azure DevOps takes 4000 characters; the rest is a
// comment, so nothing of the evidence is lost.
func TestAzureLongText(t *testing.T) {
	s := hosttest.New(codehost.Azure, hostPath(codehost.Azure), "main", hostToken)
	defer s.Close()
	s.AddCommit(firstSHA, "main", map[string]string{"app.go": "package app\n", "old.go": "x", "docs/read me.md": "x"})
	h := s.Host()
	push(t, h, "kestiro/fix-KST-1")
	body := strings.Repeat("Évidence line that says something.\n", 300) + codehost.BodyFooter
	if _, err := h.OpenPull(context.Background(), codehost.NewPull{Title: "[Kestiro] x", Head: "kestiro/fix-KST-1", Base: "main", Body: body, Draft: true}); err != nil {
		t.Fatal(err)
	}
	p := s.Pulls()[0]
	if len([]rune(p.Body)) > 4000 || !strings.Contains(p.Body, codehost.BodyFooter) || len(p.Comments) != 1 || p.Comments[0] != body {
		t.Fatalf("body %d characters, %d comments", len([]rune(p.Body)), len(p.Comments))
	}
}
