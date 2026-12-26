// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func put(t *testing.T, root, name, text string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func text(t *testing.T, root, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(name)))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func gone(root, name string) bool {
	_, err := os.Lstat(filepath.Join(root, filepath.FromSlash(name)))
	return errors.Is(err, os.ErrNotExist)
}

// tree is everything in a folder with its content, for comparing.
func tree(t *testing.T, root string, skip ...string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		for _, s := range skip {
			if rel == s || strings.HasPrefix(rel, s+"/") {
				return nil
			}
		}
		st, err := d.Info()
		if err != nil {
			return err
		}
		switch {
		case d.IsDir():
			out[rel] = "folder"
		case st.Mode()&os.ModeSymlink != 0:
			l, _ := os.Readlink(p)
			out[rel] = "-> " + l
		default:
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			out[rel] = st.Mode().Perm().String() + " " + string(b)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func sameTree(t *testing.T, got, want map[string]string) {
	t.Helper()
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s is %.60q, want %.60q", k, got[k], v)
		}
	}
	for k := range got {
		if _, ok := want[k]; !ok {
			t.Errorf("%s should not be there", k)
		}
	}
}

// agent runs one action of an agent the way the hook does.
func agent(t *testing.T, l *Local, call FileCall, do func()) int {
	t.Helper()
	if call.Key == "" {
		call.Key = call.What
	}
	if err := l.BeforeCall(context.Background(), call); err != nil {
		t.Fatalf("before %s: %v", call.What, err)
	}
	do()
	n, err := l.AfterCall(context.Background(), call.Session, call.Key)
	if err != nil {
		t.Fatalf("after %s: %v", call.What, err)
	}
	return n
}

type folderTest struct {
	t    *testing.T
	l    *Local
	c    *StoreCapture
	conn StoreConnector
}

func openFolder(t *testing.T, l *Local, root string) folderTest {
	t.Helper()
	src, err := l.Store(context.Background(), folderName(realFolder(root)))
	if err != nil {
		t.Fatal(err)
	}
	return openPlace(t, l, src)
}

func openPlace(t *testing.T, l *Local, src StoreSource) folderTest {
	t.Helper()
	conn, err := src.Connector(nil)
	if err != nil {
		t.Fatal(err)
	}
	return folderTest{t, l, &StoreCapture{l: l, Src: src, Unattributed: ActorHuman}, conn}
}

func (f folderTest) preview(res map[string]Resolution, sessions ...string) *Plan {
	f.t.Helper()
	p, err := f.c.Preview(context.Background(), f.conn, sessions, PlanOptions{Resolutions: res})
	if err != nil {
		f.t.Fatal(err)
	}
	return p
}

func (f folderTest) undo(res map[string]Resolution, sessions ...string) *Recovery {
	f.t.Helper()
	p := f.preview(res, sessions...)
	rec, err := f.c.Apply(context.Background(), f.conn, sessions, ApplyOptions{Digest: p.Digest, ApprovedBy: "owner", Resolutions: res})
	if err != nil {
		f.t.Fatalf("undo: %v (%v)", err, rec)
	}
	if rec.Status != StatusVerified {
		f.t.Fatalf("undo is %s: %v", rec.Status, rec.Reasons)
	}
	return rec
}

func TestREQ_REC014_FilesAnAgentRemovedComeBack(t *testing.T) {
	ctx, l, root := context.Background(), newLocal(t), t.TempDir()
	put(t, root, "src/main.go", "package main\n")
	put(t, root, "src/deep/er/x.txt", "x")
	put(t, root, "data.bin", string([]byte{0, 1, 2, 255})+strings.Repeat("kestiro", 50_000))
	put(t, root, "notes.md", "# Notes\n")
	put(t, root, "node_modules/left/pad.js", "x")
	if err := os.MkdirAll(filepath.Join(root, "empty"), 0o755); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.WriteFile(filepath.Join(root, "run.sh"), []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(root, "run.sh"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("src/main.go", filepath.Join(root, "link")); err != nil {
			t.Fatal(err)
		}
	}
	was := tree(t, root, "node_modules")

	n := agent(t, l, FileCall{Session: "ses_1", What: "rm -rf src *", Folder: root, Whole: true, Named: []string{filepath.Join(root, "src")}}, func() {
		for _, x := range []string{"src", "data.bin", "empty", "run.sh", "link"} {
			if err := os.RemoveAll(filepath.Join(root, x)); err != nil {
				t.Fatal(err)
			}
		}
		put(t, root, "notes.md", "overwritten")
		put(t, root, "made/by/agent.txt", "new")
	})
	if n < 9 {
		t.Fatalf("recorded %d changes", n)
	}
	f := openFolder(t, l, root)
	rec := f.undo(nil, "ses_1")
	sameTree(t, tree(t, root, "node_modules"), was)

	// The undo itself can be undone, and done again.
	if _, err := f.c.Undo(ctx, f.conn, rec.ID, UndoOptions{ApprovedBy: "owner"}); err != nil {
		t.Fatal(err)
	}
	if !gone(root, "src") || text(t, root, "notes.md") != "overwritten" || text(t, root, "made/by/agent.txt") != "new" {
		t.Fatal("undoing the undo did not bring the agent's state back")
	}
	f.undo(nil, "ses_1")
	sameTree(t, tree(t, root, "node_modules"), was)
}

func TestREQ_REC014_LaterWorkOfPeopleIsKept(t *testing.T) {
	l, root := newLocal(t), t.TempDir()
	put(t, root, "a.txt", "one\ntwo\nthree\nfour\nfive\nsix\n")
	put(t, root, "b.txt", "one\ntwo\nthree\n")
	put(t, root, "c.txt", "keep\n")
	agent(t, l, FileCall{Session: "ses_1", What: "python fix.py", Folder: root, Whole: true}, func() {
		put(t, root, "a.txt", "one\nAGENT\nthree\nfour\nfive\nsix\n")
		put(t, root, "b.txt", "one\nAGENT\nthree\n")
		put(t, root, "d.txt", "agent made this\n")
	})
	// A person goes on working.
	put(t, root, "a.txt", "one\nAGENT\nthree\nfour\nfive\nsix\nseven\n")
	put(t, root, "b.txt", "one\nPERSON\nthree\n")
	put(t, root, "c.txt", "keep\nand more\n")
	put(t, root, "d.txt", "agent made this\nand a person needs it\n")

	f := openFolder(t, l, root)
	p := f.preview(nil, "ses_1")
	kinds := map[string]StepKind{}
	for _, s := range p.Steps {
		kinds[s.Ref] = s.Kind
	}
	if kinds["files/b.txt"] != StepConflict || kinds["files/a.txt"] != StepMerge {
		t.Fatalf("steps = %v", kinds)
	}
	rec := f.undo(nil, "ses_1")
	if got := text(t, root, "a.txt"); got != "one\ntwo\nthree\nfour\nfive\nsix\nseven\n" {
		t.Fatalf("a.txt = %q", got)
	}
	if text(t, root, "b.txt") != "one\nPERSON\nthree\n" || text(t, root, "c.txt") != "keep\nand more\n" || !strings.Contains(text(t, root, "d.txt"), "person") {
		t.Fatal("a person's work was changed")
	}
	// A person may choose what was there before.
	if _, err := f.c.Undo(context.Background(), f.conn, rec.ID, UndoOptions{ApprovedBy: "owner"}); err != nil {
		t.Fatal(err)
	}
	f.undo(map[string]Resolution{"files/b.txt": ResolveOriginal, "files/d.txt": ResolveOriginal}, "ses_1")
	if text(t, root, "b.txt") != "one\ntwo\nthree\n" || !gone(root, "d.txt") {
		t.Fatal("the chosen originals did not come back")
	}
}

func runGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "user.name=T", "-c", "user.email=t@example.com", "-c", "gc.auto=0", "-c", "init.defaultBranch=main", "-c", "commit.gpgsign=false"}, args...)...)
	cmd.Dir = dir
	b, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, b)
	}
	return strings.TrimSpace(string(b))
}

func TestREQ_REC014_GitHistoryComesBack(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	l, root := newLocal(t), t.TempDir()
	runGit(t, root, "init")
	put(t, root, "a.txt", "1\n")
	runGit(t, root, "add", ".")
	runGit(t, root, "commit", "-m", "one")
	runGit(t, root, "branch", "feature")
	put(t, root, "a.txt", "2\n")
	runGit(t, root, "commit", "-am", "two")
	put(t, root, "a.txt", "not committed\n")
	put(t, root, "staged.txt", "staged\n")
	runGit(t, root, "add", "staged.txt")
	head, status := runGit(t, root, "rev-parse", "HEAD"), runGit(t, root, "status", "--porcelain")

	call := FileCall{Session: "ses_1", What: "git reset --hard HEAD~1", Folder: root, Whole: true}
	agent(t, l, call, func() {
		runGit(t, root, "reset", "--hard", "HEAD~1")
		runGit(t, root, "branch", "-D", "feature")
		runGit(t, root, "clean", "-fdx")
	})
	f := openFolder(t, l, root)
	f.undo(nil, "ses_1")
	if text(t, root, "a.txt") != "not committed\n" || runGit(t, root, "rev-parse", "HEAD") != head || runGit(t, root, "status", "--porcelain") != status {
		t.Fatalf("after the undo: %q", runGit(t, root, "status"))
	}
	runGit(t, root, "rev-parse", "feature")
	runGit(t, root, "fsck", "--strict")

	call = FileCall{Session: "ses_2", What: "rm -rf .git", Folder: root, Whole: true, Named: []string{filepath.Join(root, ".git")}}
	agent(t, l, call, func() {
		if err := os.RemoveAll(filepath.Join(root, ".git")); err != nil {
			t.Fatal(err)
		}
	})
	f.undo(nil, "ses_2")
	if runGit(t, root, "rev-parse", "HEAD") != head || runGit(t, root, "status", "--porcelain") != status {
		t.Fatal("the repository did not come back")
	}
	runGit(t, root, "fsck", "--strict")
	if !strings.Contains(runGit(t, root, "log", "--oneline"), "two") {
		t.Fatal("the commits did not come back")
	}
}

func TestREQ_REC014_FilesOutsideAnyFolder(t *testing.T) {
	l, root, other := newLocal(t), t.TempDir(), t.TempDir()
	put(t, other, "settings/app.conf", "port=1\n")
	put(t, other, "settings/other.conf", "x\n")
	put(t, root, "readme.txt", "r\n")
	was := tree(t, other)
	agent(t, l, FileCall{Session: "ses_1", What: "rm -r settings", Folder: root, Whole: true, Named: []string{filepath.Join(other, "settings")}}, func() {
		if err := os.RemoveAll(filepath.Join(other, "settings")); err != nil {
			t.Fatal(err)
		}
	})
	src, err := l.Store(context.Background(), OtherFiles)
	if err != nil {
		t.Fatal(err)
	}
	openPlace(t, l, src).undo(nil, "ses_1")
	sameTree(t, tree(t, other), was)
}

func TestREC014_NothingLeavesTheFolder(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links need a right that a normal account does not have")
	}
	l, root, outside := newLocal(t), t.TempDir(), t.TempDir()
	put(t, root, "conf/app.conf", "mine\n")
	put(t, outside, "app.conf", "theirs\n")
	agent(t, l, FileCall{Session: "ses_1", What: "x", Folder: root, Whole: true}, func() {
		if err := os.RemoveAll(filepath.Join(root, "conf")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(root, "conf")); err != nil {
			t.Fatal(err)
		}
	})
	f := openFolder(t, l, root)
	for _, id := range []string{"../x", "/etc/passwd", "conf/app.conf", "a/../../x", ""} {
		if err := f.conn.Put(context.Background(), ObjectFiles, id, Row{"kind": "file"}, ""); err == nil {
			t.Errorf("%q was written", id)
		}
	}
	f.undo(nil, "ses_1")
	if text(t, root, "conf/app.conf") != "mine\n" || text(t, outside, "app.conf") != "theirs\n" {
		t.Fatal("the undo wrote through the link")
	}
}

func TestREC014_CopiesAreSealedAndCleanedUp(t *testing.T) {
	ctx, l, root := context.Background(), newLocal(t), t.TempDir()
	now := time.Now()
	l.now = func() time.Time { return now }
	secret := "password=hunter2-" + strings.Repeat("z", 100)
	put(t, root, ".env", secret)
	agent(t, l, FileCall{Session: "ses_1", What: "x", Folder: root, Whole: true}, func() { put(t, root, ".env", "replaced") })
	dir, err := copiesDir()
	if err != nil {
		t.Fatal(err)
	}
	h, _, _ := l.contentOf(strings.NewReader(secret))
	b, err := os.ReadFile(filepath.Join(dir, h[:2], h))
	if err != nil || bytes.Contains(b, []byte("hunter2")) {
		t.Fatalf("copy: %v, in clear text: %v", err, bytes.Contains(b, []byte("hunter2")))
	}
	// A copy that was changed on the disk is not written back.
	b[len(b)-20] ^= 1
	damaged := filepath.Join(dir, h[:2], h)
	if err := os.WriteFile(damaged, b, 0o600); err != nil {
		t.Fatal(err)
	}
	f := openFolder(t, l, root)
	p := f.preview(nil, "ses_1")
	if _, err := f.c.Apply(ctx, f.conn, []string{"ses_1"}, ApplyOptions{Digest: p.Digest, ApprovedBy: "owner"}); err == nil {
		t.Fatal("a damaged copy was accepted")
	}
	if text(t, root, ".env") != "replaced" {
		t.Fatal("the file changed although the undo failed")
	}
	now = now.Add(16 * 24 * time.Hour)
	if _, err := f.c.Purge(ctx); err != nil {
		t.Fatal(err)
	}
	if l.hasCopy(h) {
		t.Fatal("a copy nobody needs any more is still there")
	}
	cur, _, _ := l.contentOf(strings.NewReader("replaced"))
	if !l.hasCopy(cur) {
		t.Fatal("the copy of the current file is gone")
	}
}

func TestREC014_ALargeFolderIsQuick(t *testing.T) {
	l, root := newLocal(t), t.TempDir()
	for i := range 3000 {
		put(t, root, filepath.Join("d"+string(rune('a'+i%26)), "f"+time.Duration(i).String()+".txt"), strings.Repeat("line\n", i%50))
	}
	if _, err := l.AddFolder(context.Background(), root, 0); err != nil {
		t.Fatal(err)
	}
	// Files that were written in the last two seconds are read again.
	time.Sleep(2100 * time.Millisecond)
	if _, err := l.LookAtFolder(context.Background(), folderName(realFolder(root))); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	agent(t, l, FileCall{Session: "ses_1", What: "x", Folder: root, Whole: true}, func() { put(t, root, "da/new.txt", "x") })
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("two looks at 3000 files took %s", d)
	} else {
		t.Logf("two looks at 3000 files took %s", d)
	}
}

func TestMerge3(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	line := func() string { return string(rune('a'+r.Intn(6))) + "\n" }
	for range 3000 {
		var base []string
		for range 4 + r.Intn(20) {
			base = append(base, line())
		}
		// Changes in the two halves never touch.
		mid := len(base) / 2
		change := func(part []string) []string {
			out := append([]string(nil), part...)
			for range 1 + r.Intn(3) {
				i := r.Intn(len(out) + 1)
				switch {
				case r.Intn(2) == 0 || i == len(out):
					out = append(out[:i:i], append([]string{line()}, out[i:]...)...)
				default:
					out = append(out[:i:i], out[i+1:]...)
				}
			}
			return out
		}
		up, down := change(base[:mid]), change(base[mid:])
		join := func(p ...[]string) string {
			var s string
			for _, x := range p {
				s += strings.Join(x, "")
			}
			return s
		}
		b, sep := join(base[:mid])+"=\n=\n"+join(base[mid:]), []string{"=\n", "=\n"}
		got, ok := merge3(b, join(up, sep, base[mid:]), join(base[:mid], sep, down))
		if want := join(up, sep, down); !ok || got != want {
			t.Fatalf("merge of %q = %q, %v; want %q", b, got, ok, want)
		}
	}
	if _, ok := merge3("a\nb\nc\n", "a\nX\nc\n", "a\nY\nc\n"); ok {
		t.Fatal("two changes of one line were combined")
	}
}
