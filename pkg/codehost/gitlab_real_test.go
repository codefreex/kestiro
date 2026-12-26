// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package codehost_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/codehost"
	"github.com/codefreex/kestiro/pkg/core"
)

// TestREQ_FIX008_RealGitLab does with a real GitLab server what
// TestREQ_FIX008_ProposalOnEveryHost does with a local one. It runs only when
// KESTIRO_REAL_GITLAB names a test server and KESTIRO_REAL_GITLAB_TOKEN has a
// token for it. It makes one project there and removes it.
func TestREQ_FIX008_RealGitLab(t *testing.T) {
	base, token := strings.TrimRight(os.Getenv("KESTIRO_REAL_GITLAB"), "/"), os.Getenv("KESTIRO_REAL_GITLAB_TOKEN")
	if base == "" || token == "" {
		t.Skip("set KESTIRO_REAL_GITLAB and KESTIRO_REAL_GITLAB_TOKEN to run this against a GitLab test server")
	}
	ctx := context.Background()
	call := func(method, path string, in any, out any) int {
		t.Helper()
		var body io.Reader
		if in != nil {
			b, _ := json.Marshal(in)
			body = bytes.NewReader(b)
		}
		req, err := http.NewRequestWithContext(ctx, method, base+"/api/v4/"+path, body)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("PRIVATE-TOKEN", token)
		req.Header.Set("Content-Type", "application/json")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		if out != nil && res.StatusCode < 300 {
			if err := json.Unmarshal(b, out); err != nil {
				t.Fatalf("%s %s: %v %.300s", method, path, err, b)
			}
		}
		return res.StatusCode
	}
	var version struct{ Version string }
	call("GET", "version", nil, &version)
	t.Log("GitLab", version.Version)
	var pr struct {
		ID   int
		Path string `json:"path_with_namespace"`
	}
	name := "shop-" + time.Now().UTC().Format("150405")
	if code := call("POST", "projects", map[string]any{"name": name, "default_branch": "main", "initialize_with_readme": true, "visibility": "private"}, &pr); code != 201 {
		t.Fatalf("new project: %d", code)
	}
	id := url.PathEscape(pr.Path)
	defer call("DELETE", "projects/"+id, nil, nil)
	file := func(path, content string) map[string]string {
		return map[string]string{"action": "create", "file_path": path, "content": content}
	}
	var first struct{ ID string }
	if code := call("POST", "projects/"+id+"/repository/commits", map[string]any{"branch": "main", "commit_message": "start",
		"actions": []any{file("app.go", "package app\n"), file("old.go", "package app // old\n"), file("docs/read me.md", "hello\n")}}, &first); code != 201 {
		t.Fatalf("first commit: %d", code)
	}

	h, err := codehost.New(codehost.GitLab, base, token, pr.Path, nil)
	if err != nil {
		t.Fatal(err)
	}
	info, err := h.Info(ctx)
	if err != nil || info.DefaultBranch != "main" || info.FullName != pr.Path {
		t.Fatalf("info %+v %v", info, err)
	}
	if _, _, err := h.CheckBranch(ctx, "main", nil); core.CodeOf(err) != core.ExitRefused {
		t.Errorf("the default branch was accepted: %v", err)
	}
	propose := func(branch string, commits []codehost.CommitSpec) (*codehost.PushResult, *codehost.Pull) {
		t.Helper()
		at, err := h.Branch(ctx, "main")
		if err != nil {
			t.Fatal(err)
		}
		r, err := h.PushBranch(ctx, codehost.PushRequest{Branch: branch, BaseSHA: at.SHA, Commits: commits})
		if err != nil || len(r.Commits) != len(commits) || r.HeadSHA != r.Commits[len(r.Commits)-1] {
			t.Fatalf("push: %+v %v", r, err)
		}
		p, err := h.OpenPull(ctx, codehost.NewPull{Title: "[Kestiro] Escape the name", Head: branch, Base: "main", Body: "Why.\n\n" + codehost.BodyFooter, Draft: true})
		if err != nil || !p.Draft || p.State != codehost.PullOpen || !strings.HasPrefix(p.URL, "http") {
			t.Fatalf("open: %+v %v", p, err)
		}
		return r, p
	}
	r, p := propose("kestiro/fix-KST-1", fixCommits())
	if b, err := h.Branch(ctx, "main"); err != nil || b.SHA != first.ID || !b.Protected {
		t.Errorf("main: %+v %v", b, err)
	}
	for path, want := range map[string]string{"app.go": "package app // fixed \x00\xff\n", "docs/read me.md": "hello again\n", "app_test.go": "package app\n\n// test\n"} {
		if b, err := h.ReadFile(ctx, "kestiro/fix-KST-1", path); err != nil || string(b) != want {
			t.Errorf("%s: %q %v", path, b, err)
		}
	}
	if _, err := h.ReadFile(ctx, "kestiro/fix-KST-1", "old.go"); !codehost.IsNotFound(err) {
		t.Errorf("the deleted file: %v", err)
	}
	if ok, err := h.HasCommit(ctx, r.HeadSHA); err != nil || !ok {
		t.Errorf("the commit is not there: %v", err)
	}
	if ok, err := h.HasCommit(ctx, strings.Repeat("a", 40)); err != nil || ok {
		t.Errorf("a commit that is not there: %v %v", ok, err)
	}
	if _, err := h.PushBranch(ctx, codehost.PushRequest{Branch: "kestiro/fix-KST-1", BaseSHA: first.ID, Commits: fixCommits()}); err == nil {
		t.Error("an existing branch was written again")
	}
	if err := h.Comment(ctx, p.Number, "Proof: signed."); err != nil {
		t.Errorf("comment: %v", err)
	}

	// until waits for what GitLab works out in the background.
	until := func(what string, ok func() bool) {
		t.Helper()
		for end := time.Now().Add(2 * time.Minute); time.Now().Before(end); time.Sleep(2 * time.Second) {
			if ok() {
				return
			}
		}
		t.Fatalf("waited too long until %s", what)
	}
	until("the head commit is known", func() bool {
		p, err = h.Pull(ctx, p.Number)
		return err == nil && p.HeadSHA == r.HeadSHA
	})
	if !p.Draft || p.Branch != "kestiro/fix-KST-1" || p.Base != "main" || p.FromElsewhere() {
		t.Fatalf("read: %+v", p)
	}
	if err := h.SetStatus(ctx, r.HeadSHA, codehost.Status{State: codehost.CheckPassed, Description: "The proof no longer works"}); err != nil {
		t.Errorf("status: %v", err)
	}
	if c, err := h.Checks(ctx, p); err != nil || c.State != codehost.CheckNone {
		t.Errorf("Kestiro's own status counted: %+v %v", c, err)
	}
	for _, s := range []struct{ state, want string }{{"running", codehost.CheckRunning}, {"success", codehost.CheckPassed}} {
		if code := call("POST", "projects/"+id+"/statuses/"+r.HeadSHA, map[string]any{"state": s.state, "name": "ci/test", "ref": "kestiro/fix-KST-1"}, nil); code != 201 {
			t.Fatalf("the project's status: %d", code)
		}
		until("the check is "+s.want, func() bool {
			c, err := h.Checks(ctx, p)
			return err == nil && c.State == s.want
		})
	}
	if _, err := h.Merge(ctx, p.Number, codehost.MergeRequest{HeadSHA: r.HeadSHA}); core.CodeOf(err) != core.ExitRefused {
		t.Fatalf("a draft was merged: %v", err)
	}
	if err := h.Ready(ctx, p.Number); err != nil {
		t.Fatal(err)
	}
	until("GitLab allows the merge", func() bool {
		p, err = h.Pull(ctx, p.Number)
		return err == nil && !p.Draft && !p.Unknown && p.Blocked == ""
	})
	if _, err := h.Merge(ctx, p.Number, codehost.MergeRequest{HeadSHA: first.ID}); err == nil {
		t.Fatal("merged with another commit than the one that was checked")
	}
	m, err := h.Merge(ctx, p.Number, codehost.MergeRequest{HeadSHA: r.HeadSHA, Message: "Merge the fix for KST-1"})
	if err != nil || m.State != codehost.PullMerged || m.MergeSHA == "" {
		t.Fatalf("merge: %+v %v", m, err)
	}
	if b, err := h.ReadFile(ctx, "main", "app.go"); err != nil || !strings.Contains(string(b), "fixed") {
		t.Errorf("main after the merge: %q %v", b, err)
	}

	// The way back: a second proposal with the old files, then closed.
	_, back := propose("kestiro/undo-KST-1", []codehost.CommitSpec{{Message: "Take back the fix for KST-1", Files: []codehost.FileChange{{Path: "app.go", Content: []byte("package app\n")}}}})
	if err := h.ClosePull(ctx, back.Number); err != nil {
		t.Fatal(err)
	}
	if back, err = h.Pull(ctx, back.Number); err != nil || back.State != codehost.PullClosed {
		t.Errorf("closed: %+v %v", back, err)
	}

	// A wrong token is explained and never printed.
	bad, _ := codehost.New(codehost.GitLab, base, "glpat-wrong-token-9a", pr.Path, nil)
	if _, err := bad.Info(ctx); err == nil || strings.Contains(err.Error(), "wrong-token") {
		t.Errorf("a wrong token: %v", err)
	}
	t.Logf("done on GitLab %s: branch, %d commits, draft, comment, status, checks, ready, merge %s, undo, close", version.Version, len(r.Commits), m.MergeSHA)
}
