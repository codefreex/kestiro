// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
)

type undoAgent struct {
	t       *testing.T
	dir     string
	session string
	n       int
}

func (a *undoAgent) hook(event string, more map[string]any) {
	a.t.Helper()
	in := map[string]any{"session_id": a.session, "cwd": a.dir, "hook_event_name": event, "tool_use_id": "toolu_" + a.session + string(rune('a'+a.n))}
	for k, v := range more {
		in[k] = v
	}
	b, _ := json.Marshal(in)
	if out, errOut, code := grdRunIn(a.t, string(b), "guard", "hook", "--agent", "claude-code"); code != 0 {
		a.t.Fatalf("hook %s: %d %s %s", event, code, out, errOut)
	}
}

// sh is an agent running a command with Kestiro's hooks around it.
func (a *undoAgent) sh(command string, run func()) {
	a.t.Helper()
	a.n++
	in := map[string]any{"tool_name": "Bash", "tool_input": map[string]any{"command": command}}
	a.hook("PreToolUse", in)
	run()
	in["tool_response"] = map[string]any{"stdout": ""}
	a.hook("PostToolUse", in)
}

func undoGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	c := exec.Command("git", append([]string{"-c", "user.name=T", "-c", "user.email=t@example.com", "-c", "init.defaultBranch=main", "-c", "core.autocrlf=false"}, args...)...)
	c.Dir = dir
	out, err := c.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return string(out)
}

func undoWrite(t *testing.T, dir, name, text string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func undoRead(t *testing.T, dir, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(name)))
	if err != nil {
		return "(" + filepath.Base(name) + " is gone)"
	}
	return string(b)
}

// GAP-104: an agent throws away work with git reset --hard and rm -rf; undo
// brings back the files, the branch and the stash, and can be undone.
func TestREQ_REC014_UndoAfterResetAndDelete(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	t.Setenv("KESTIRO_HOME", t.TempDir())
	typePassphrase(t)
	old := rcvInteractive
	rcvInteractive = func() bool { return true }
	t.Cleanup(func() { rcvInteractive = old })
	dir := t.TempDir()
	undoGit(t, dir, "init", "-q")
	undoWrite(t, dir, "src/app.txt", "one\n")
	undoWrite(t, dir, "src/lib/util.txt", "util\n")
	undoWrite(t, dir, "README.md", "readme\n")
	undoGit(t, dir, "add", ".")
	undoGit(t, dir, "commit", "-qm", "first")
	undoWrite(t, dir, "src/app.txt", "two\n")
	undoGit(t, dir, "commit", "-qam", "second")
	head := strings.TrimSpace(undoGit(t, dir, "rev-parse", "HEAD"))
	undoWrite(t, dir, "README.md", "stashed work\n")
	undoGit(t, dir, "stash")
	undoWrite(t, dir, "src/app.txt", "never committed\n")
	undoWrite(t, dir, "notes.txt", "never added\n")

	a := &undoAgent{t: t, dir: dir, session: "s1"}
	a.sh("git reset --hard HEAD~1 && git stash clear", func() {
		undoGit(t, dir, "reset", "--hard", "HEAD~1")
		undoGit(t, dir, "stash", "clear")
	})
	a.sh("rm -rf src/ notes.txt", func() {
		os.RemoveAll(filepath.Join(dir, "src"))
		os.Remove(filepath.Join(dir, "notes.txt"))
	})
	if got := undoRead(t, dir, "src/app.txt"); !strings.Contains(got, "gone") {
		t.Fatalf("the test did not delete anything: %s", got)
	}

	// The person's own later work stays.
	undoWrite(t, dir, "mine.txt", "written after\n")

	out, errOut, code := grdRun(t, "--project", dir, "undo", "--preview")
	if code != 0 || !strings.Contains(out, "src/app.txt") && !strings.Contains(out, "the agent deleted, put back") {
		t.Fatalf("preview: %d %s %s", code, out, errOut)
	}
	if !strings.Contains(undoRead(t, dir, "src/app.txt"), "gone") {
		t.Fatal("a preview wrote files")
	}
	// The second action alone: it is step 3, after the first and its result.
	out, errOut, code = grdRun(t, "--project", dir, "--json", "recover", "files", "sessions")
	if code != 0 {
		t.Fatalf("sessions: %d %s %s", code, out, errOut)
	}
	out, errOut, code = grdRun(t, "--yes", "--project", dir, "undo", "--session", "s1", "--call", "3", "--approve")
	if code != 0 {
		t.Fatalf("undo a step: %d %s %s", code, out, errOut)
	}
	if got := undoRead(t, dir, "src/app.txt"); got != "one\n" {
		t.Fatalf("after undoing the delete only, the file as the reset left it comes back: %q", got)
	}
	if got := undoRead(t, dir, "notes.txt"); got != "never added\n" {
		t.Fatalf("notes: %q", got)
	}
	// The whole session.
	out, errOut, code = grdRun(t, "--yes", "--project", dir, "undo", "--session", "s1", "--approve")
	if code != 0 {
		t.Fatalf("undo: %d %s %s", code, out, errOut)
	}
	rcvCheckWords(t, out)
	for name, want := range map[string]string{"src/app.txt": "never committed\n", "src/lib/util.txt": "util\n", "notes.txt": "never added\n", "mine.txt": "written after\n"} {
		if got := undoRead(t, dir, name); got != want {
			t.Errorf("%s is %q, want %q\n%s", name, got, want, out)
		}
	}
	if got := strings.TrimSpace(undoGit(t, dir, "rev-parse", "HEAD")); got != head {
		t.Errorf("the branch is at %s, want %s", got, head)
	}
	if got := undoGit(t, dir, "stash", "list"); !strings.Contains(got, "stash@{0}") {
		t.Errorf("the stash did not come back: %q\n%s\n%v", got, out, undoTree(dir))
	}
	undoGit(t, dir, "fsck", "--no-dangling")
	// Again: nothing is left to undo.
	if _, errOut, code := grdRun(t, "--yes", "--project", dir, "undo", "--session", "s1", "--approve"); code != core.ExitRefused || !strings.Contains(errOut, "already") {
		t.Errorf("undo twice: %d %s", code, errOut)
	}
}

func TestREC014_RecordedFoldersAreManaged(t *testing.T) {
	t.Setenv("KESTIRO_HOME", t.TempDir())
	dir := t.TempDir()
	undoWrite(t, dir, "a.txt", "a\n")
	if out, errOut, code := grdRun(t, "recover", "files", "add", dir); code != 0 || !strings.Contains(out, "14 days") {
		t.Fatalf("add: %d %s %s", code, out, errOut)
	}
	out, _, code := grdRun(t, "recover", "files", "list")
	if code != 0 || !strings.Contains(out, "1 files") && !strings.Contains(out, "files, ") {
		t.Fatalf("list: %d %s", code, out)
	}
	if _, _, code := grdRun(t, "recover", "files", "off"); code != 0 {
		t.Fatal("off failed")
	}
	// With automatic recording off, an agent elsewhere is not recorded.
	other := t.TempDir()
	a := &undoAgent{t: t, dir: other, session: "s2"}
	undoWrite(t, other, "b.txt", "b\n")
	a.sh("rm b.txt", func() { os.Remove(filepath.Join(other, "b.txt")) })
	if _, errOut, code := grdRun(t, "--project", other, "undo", "--session", "s2", "--preview"); code != core.ExitUsage {
		t.Fatalf("undo without a record: %d %s", code, errOut)
	}
	var v struct {
		Folders []struct{ Name string } `json:"folders"`
	}
	out, _, _ = grdRun(t, "--json", "recover", "files", "list")
	if err := json.Unmarshal([]byte(out), &v); err != nil || len(v.Folders) != 1 {
		t.Fatalf("folders: %v %s", err, out)
	}
	if _, errOut, code := grdRun(t, "--yes", "recover", "files", "forget", v.Folders[0].Name); code != 0 {
		t.Fatalf("forget: %d %s", code, errOut)
	}
}

func undoTree(dir string) (out []string) {
	_ = filepath.WalkDir(filepath.Join(dir, ".git"), func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && !strings.Contains(p, "hooks") {
			rel, _ := filepath.Rel(dir, p)
			out = append(out, rel)
		}
		return nil
	})
	return out
}

// REC-014: an agent deletes a recorded database and makes a new one. The undo
// brings the old one back beside it, and its advice works.
func TestREQ_REC014_UndoOfADatabaseMadeAnew(t *testing.T) {
	t.Setenv("KESTIRO_HOME", t.TempDir())
	typePassphrase(t)
	old := rcvInteractive
	rcvInteractive = func() bool { return true }
	t.Cleanup(func() { rcvInteractive = old })
	dir := t.TempDir()
	p := filepath.Join(dir, "shop.db")
	rcvLite(t, p, `CREATE TABLE orders(id INTEGER PRIMARY KEY); INSERT INTO orders VALUES (1), (2)`).Close()
	rcvMust(t, "recover", "capture", "--sqlite", p, "--name", "webshop")
	a := &undoAgent{t: t, dir: dir, session: "5d2c"}
	a.sh("rm shop.db && ./migrate", func() {
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
		rcvLite(t, p, `CREATE TABLE orders(id INTEGER PRIMARY KEY); INSERT INTO orders VALUES (9)`).Close()
	})
	out, errOut, code := grdRun(t, "--project", dir, "undo", "--preview")
	if code != 0 || !strings.Contains(out, "shop-before-agent.db") || !strings.Contains(out, "recover capture --name webshop") || strings.Contains(out, "--source webshop") {
		t.Fatalf("preview: %d %s %s", code, out, errOut)
	}
	if out, errOut, code = grdRun(t, "--yes", "--project", dir, "undo", "--approve"); code != 0 {
		t.Fatalf("undo: %d %s %s", code, out, errOut)
	}
	count := func(name string) (n, sum int) {
		db := rcvLite(t, filepath.Join(dir, name), `SELECT 1`)
		defer db.Close()
		if err := db.QueryRow(`SELECT COUNT(*), SUM(id) FROM orders`).Scan(&n, &sum); err != nil {
			t.Fatal(err)
		}
		return n, sum
	}
	if n, sum := count("shop-before-agent.db"); n != 2 || sum != 3 {
		t.Errorf("the copy has %d orders, %d", n, sum)
	}
	if n, sum := count("shop.db"); n != 1 || sum != 9 {
		t.Errorf("the new database has %d orders, %d", n, sum)
	}
	rcvMust(t, "recover", "capture", "--name", "webshop")

	// An approval that somebody else gives is for the same choices.
	b := &undoAgent{t: t, dir: dir, session: "7e1f"}
	b.sh("./cleanup", func() { rcvLite(t, p, `DELETE FROM orders`).Close() })
	rcvInteractive = func() bool { return false }
	out, errOut, code = grdRun(t, "--project", dir, "undo", "--session", "7e1f", "--choose", "files/shop.db=original")
	if code == 0 || !strings.Contains(out, "--choose files/shop.db=original --approval") {
		t.Errorf("waiting: %d %s %s", code, out, errOut)
	}
}
