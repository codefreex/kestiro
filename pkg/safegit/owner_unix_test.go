// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

//go:build unix

package safegit_test

import (
	"context"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/safegit"
	"github.com/codefreex/kestiro/pkg/verify/verifytest"
)

const someUser = 12345 // a user that owns the project; it needs no name

func ownerOf(t *testing.T, path string) int {
	t.Helper()
	st, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return int(st.Sys().(*syscall.Stat_t).Uid)
}

func ofRoot(t *testing.T, dir string) (list []string) {
	t.Helper()
	if err := filepath.WalkDir(dir, func(p string, _ fs.DirEntry, err error) error {
		if err == nil && ownerOf(t, p) == 0 {
			list = append(list, p)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return list
}

// TestREQ_ENT010_GitFilesStayWithTheOwner: virtual machines need root, and
// what root's Kestiro adds to a person's project has to be theirs.
func TestREQ_ENT010_GitFilesStayWithTheOwner(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("only root works in the folders of other people; run this test as root")
	}
	ctx := context.Background()
	root := verifytest.Repo(t, map[string]string{"a.txt": "a\n", "sub/b.txt": "b\n"})
	git := func(args ...string) string {
		t.Helper()
		out, err := safegit.Text(ctx, root, args...)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	git("pack-refs", "--all") // so that a deleted branch writes this file anew
	gitDir := filepath.Join(root, ".git")
	// Root's own file, from before Kestiro came: not Kestiro's to give away.
	before := filepath.Join(gitDir, "info", "of-root")
	if err := os.MkdirAll(filepath.Dir(before), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(before, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-time.Hour)
	if err := os.Chtimes(before, past, past); err != nil {
		t.Fatal(err)
	}
	if err := filepath.WalkDir(root, func(p string, _ fs.DirEntry, err error) error {
		if err != nil || p == before {
			return err
		}
		return os.Lchown(p, someUser, someUser)
	}); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SUDO_UID", "12345") // as sudo sets it; without it Git refuses the folder

	// Traps: a second name of a file of root, and a link to one.
	secret := filepath.Join(filepath.Dir(root), "secret")
	if err := os.WriteFile(secret, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(secret, filepath.Join(gitDir, "info", "second-name")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Dir(root), filepath.Join(gitDir, "info", "link")); err != nil {
		t.Fatal(err)
	}

	// What a fix does.
	wt := filepath.Join(t.TempDir(), "wt")
	git("worktree", "add", "--detach", "-q", wt, "HEAD")
	if err := os.WriteFile(filepath.Join(wt, "a.txt"), []byte("fixed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := safegit.Output(ctx, wt, nil, "add", "-A"); err != nil {
		t.Fatal(err)
	}
	if _, err := safegit.Output(ctx, wt, []string{"GIT_AUTHOR_NAME=T", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=T", "GIT_COMMITTER_EMAIL=t@example.com"},
		"commit", "-q", "-m", "fix"); err != nil {
		t.Fatal(err)
	}
	sha, err := safegit.Text(ctx, wt, "rev-parse", "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	git("update-ref", "refs/kestiro/tmp", sha)
	git("branch", "kestiro/fix-1", sha)
	git("branch", "kestiro/fix-2", sha)
	git("branch", "-D", "kestiro/fix-2")
	git("worktree", "remove", "--force", wt)
	git("worktree", "prune")

	want := map[string]bool{before: true, filepath.Join(gitDir, "info", "second-name"): true, filepath.Join(gitDir, "info", "link"): true}
	for _, p := range ofRoot(t, root) {
		if !want[p] {
			t.Errorf("%s belongs to root", p)
		}
		delete(want, p)
	}
	for p := range want {
		t.Errorf("%s was given away", p)
	}
	if ownerOf(t, secret) != 0 || ownerOf(t, filepath.Dir(root)) != 0 {
		t.Error("something outside the project was given away")
	}

	// The person can delete the branch, without root.
	parent := root
	for range 3 { // the test's own temporary folders are private
		parent = filepath.Dir(parent)
		_ = os.Chmod(parent, 0o755) //nolint:gosec // so that the other user can go through
	}
	cmd := exec.Command("git", "-C", root, "branch", "-D", "kestiro/fix-1")
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=/nonexistent"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: someUser, Gid: someUser}}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("the owner cannot delete the branch: %v %s", err, out)
	}
}
