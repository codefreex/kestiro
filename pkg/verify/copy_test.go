// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package verify_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/verify"
	"github.com/codefreex/kestiro/pkg/verify/verifytest"
)

const shopMod = "module example.com/shop\n\ngo 1.22\n"

// TestREQ_DET020_NewFilesAreInTheTestedCopy: a scan also reads files that Git
// does not know yet, so the test must find them in its copy. Before, the model
// was paid for a test that could never compile.
func TestREQ_DET020_NewFilesAreInTheTestedCopy(t *testing.T) {
	for name, ignore := range map[string]string{"not added yet": "", "ignored by Git": "greet.go\n"} {
		t.Run(name, func(t *testing.T) {
			e := setup(t, map[string]string{"go.mod": shopMod, "other.go": "package shop\n", ".gitignore": "big.bin\n" + ignore})
			writeInto(t, e.root, "greet.go", vulnerable)
			writeInto(t, e.root, "sub/new.txt", "new")
			writeInto(t, e.root, "big.bin", "ignored")
			id := e.add(t, xss())
			_, model := codeModel(t, false)
			res, err := verify.Run(context.Background(), e.opts(t, model), id)
			if err != nil {
				t.Fatal(err)
			}
			if res.Outcome != verify.Reproduced || res.Label != core.LabelVerified {
				t.Fatalf("%s: %s", res.Outcome, res.Reason)
			}
			b, _ := os.ReadFile(filepath.Join(res.Proof, "result.json"))
			if !strings.Contains(string(b), `"dirty": true`) {
				t.Fatalf("the proof does not say that the copy had files outside the commit:\n%s", b)
			}
		})
	}
}

func TestNewFilesInACopy(t *testing.T) {
	ctx := context.Background()
	root := verifytest.Repo(t, map[string]string{"app/a.txt": "a", ".gitignore": "secret.env\n"})
	writeInto(t, root, "app/new.txt", "new")
	writeInto(t, root, "lib/beside.txt", "beside")
	writeInto(t, root, "app/secret.env", "ignored")
	ws, err := verify.NewWorkspace(ctx, filepath.Join(root, "app"), t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	has := func(rel string) bool {
		_, err := os.Stat(filepath.Join(ws.Dir, filepath.FromSlash(rel)))
		return err == nil
	}
	if !ws.Dirty || !has("a.txt") || !has("new.txt") || !has("../lib/beside.txt") || has("secret.env") {
		t.Fatalf("dirty %v, a %v, new %v, beside %v, ignored %v", ws.Dirty, has("a.txt"), has("new.txt"), has("../lib/beside.txt"), has("secret.env"))
	}
	if err := ws.Need(filepath.Join(root, "app"), "../../outside"); err != nil || has("../../outside") {
		t.Fatal("a path outside the project was followed")
	}

	// A fix starts from the last commit and nothing else.
	fx, err := verify.NewWorkspace(ctx, root, t.TempDir(), true)
	if err != nil {
		t.Fatal(err)
	}
	defer fx.Close()
	if _, err := os.Stat(filepath.Join(fx.Dir, "app", "new.txt")); err == nil || fx.Dirty {
		t.Fatal("a fix must start from the commit")
	}
}

// TestREQ_DET020_APassingTestMustTryTheReportedCode: a careless test that
// passes without the reported line does not take a real flaw off the list.
func TestREQ_DET020_APassingTestMustTryTheReportedCode(t *testing.T) {
	e := setup(t, map[string]string{"go.mod": shopMod, "greet.go": vulnerable})
	id := e.add(t, xss())
	var calls []verifytest.ModelCall
	m := verifytest.NewModel(t, func(c verifytest.ModelCall) string {
		calls = append(calls, c)
		return verifytest.JSON(map[string]any{"path": "careless_test.go", "language": "go",
			"command": []string{"go", "test", "-count=1", "-run", "TestCareless", "./"},
			"content": "package shop\n\nimport \"testing\"\n\nfunc TestCareless(t *testing.T) {\n\tif 1 == 2 {\n\t\tt.Fatal(\"KESTIRO_PROOF:\" + \"" + verifytest.Nonce(c.User) + "\")\n\t}\n}\n"})
	})
	o := e.opts(t, verifytest.Router(t, m, "claude-test", m, "gpt-test"))
	res, err := verify.Run(context.Background(), o, id)
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome != verify.Inconclusive || res.Status != core.StatusOpen || !strings.Contains(res.Reason, "passed without getting to line 5 of greet.go") {
		t.Fatalf("%s, %s: %s", res.Outcome, res.Status, res.Reason)
	}
	if len(calls) != 2 || !strings.Contains(calls[1].User, "Write one that runs the reported code") {
		t.Fatalf("the model was not told why (%d calls)", len(calls))
	}
}

// TestREQ_DET020_AProofPutsTheFindingBackOnTheList: a finding that was closed
// as not reproduced, or as fixed, is open again once its flaw was reproduced.
// A risk that a person accepted stays accepted.
func TestREQ_DET020_AProofPutsTheFindingBackOnTheList(t *testing.T) {
	ctx := context.Background()
	for from, want := range map[core.FindingStatus]core.FindingStatus{
		core.StatusNotReproduced: core.StatusOpen, core.StatusFixed: core.StatusOpen, core.StatusFixing: core.StatusFixing, core.StatusAccepted: core.StatusAccepted} {
		t.Run(string(from), func(t *testing.T) {
			e := setup(t, map[string]string{"go.mod": shopMod, "greet.go": vulnerable})
			id := e.add(t, xss())
			ch := findings.StatusChange{To: from, Reason: "earlier", Actor: "tester"}
			if from == core.StatusAccepted {
				ch.Approver, ch.ExpiresAt = "lead", time.Now().Add(24*time.Hour)
			}
			if _, err := e.st.UpdateStatus(ctx, e.project.ID, id, ch); err != nil {
				t.Fatal(err)
			}
			_, model := codeModel(t, false)
			res, err := verify.Run(ctx, e.opts(t, model), id)
			if err != nil {
				t.Fatal(err)
			}
			f, err := e.st.Get(ctx, e.project.ID, id)
			if err != nil {
				t.Fatal(err)
			}
			if f.Label != core.LabelVerified || f.Status != want || res.Status != want || f.EvidenceRef == "" {
				t.Fatalf("label %s, status %s (result says %s), want %s", f.Label, f.Status, res.Status, want)
			}
		})
	}
}

func TestSettingsRefuseABadImageName(t *testing.T) {
	home, root := t.TempDir(), t.TempDir()
	for _, bad := range []string{"bad image;", "--privileged", "$(id)"} {
		if err := verify.SaveSettings(home, root, verify.Settings{Image: bad}); core.CodeOf(err) != core.ExitUsage {
			t.Errorf("%q: %v", bad, err)
		}
	}
	for _, good := range []string{"node:22", "registry.corp.example:5000/team/node:22-slim", "node@sha256:" + strings.Repeat("a", 64)} {
		if err := verify.SaveSettings(home, root, verify.Settings{Image: good}); err != nil || !sandbox.ValidImage(good) {
			t.Errorf("%q: %v", good, err)
		}
	}
}

// TestRepositoryHooksNeverRun: a hook is code from the project, and nothing
// of the project may run on the computer itself. Nothing is left in the temp
// folder either.
func TestRepositoryHooksNeverRun(t *testing.T) {
	root := verifytest.Repo(t, map[string]string{"a.txt": "a"})
	ran := filepath.ToSlash(filepath.Join(t.TempDir(), "ran"))
	for _, h := range []string{"post-checkout", "pre-commit", "post-commit", "reference-transaction", "post-index-change"} {
		p := filepath.Join(root, ".git", "hooks", h)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("#!/bin/sh\necho "+h+" >> \""+ran+"\"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	tmp := t.TempDir()
	for _, k := range []string{"TMPDIR", "TMP", "TEMP"} {
		t.Setenv(k, tmp)
	}
	ws, err := verify.NewWorkspace(context.Background(), root, "", true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verify.GitCommit(context.Background(), ws.Dir, "test"); err != nil {
		t.Fatal(err)
	}
	ws.Close()
	if b, err := os.ReadFile(ran); err == nil {
		t.Fatalf("hooks of the project ran on this computer: %s", b)
	}
	if left, _ := os.ReadDir(tmp); len(left) != 0 {
		t.Fatalf("left in the temp folder: %v", left[0].Name())
	}
}

// TestProjectGitSettingsNeverRunPrograms: a folder can come with its own Git
// settings. A filter, a compare or a merge program named there must not start
// on this computer.
func TestProjectGitSettingsNeverRunPrograms(t *testing.T) {
	ctx := context.Background()
	root := verifytest.Repo(t, map[string]string{"a.txt": "one\n", ".gitattributes": "* filter=evil diff=evil merge=evil\n"})
	marks := filepath.ToSlash(t.TempDir())
	set := func(k, v string) {
		t.Helper()
		if _, err := verify.Git(ctx, root, "config", k, v); err != nil {
			t.Fatal(err)
		}
	}
	mark := func(n string) string { return "sh -c 'touch \"" + marks + "/" + n + "\"; cat'" }
	set("filter.evil.clean", mark("clean"))
	set("filter.evil.smudge", mark("smudge"))
	set("filter.Other One.process", mark("process"))
	set("filter.evil.required", "true")
	set("diff.evil.command", mark("diff"))
	set("diff.evil.textconv", mark("textconv"))
	set("merge.evil.driver", mark("merge"))
	set("core.fsmonitor", mark("fsmonitor"))
	set("diff.external", mark("external"))
	writeInto(t, root, "a.txt", "two\n")
	if !verify.Inspect(ctx, root, "").Dirty {
		t.Fatal("the change was not seen")
	}
	writeInto(t, root, "a.txt", "one\n")
	ws, err := verify.NewWorkspace(ctx, root, t.TempDir(), true)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	writeInto(t, ws.Dir, "a.txt", "three\n")
	if _, err := verify.GitCommit(ctx, ws.Dir, "test"); err != nil {
		t.Fatal(err)
	}
	d, err := verify.Git(ctx, ws.Dir, "diff", "--relative", "HEAD^", "HEAD")
	if err != nil || !strings.Contains(d, "+three") {
		t.Fatalf("%v\n%s", err, d)
	}
	if ran, _ := os.ReadDir(marks); len(ran) > 0 {
		t.Fatalf("a program of the project ran on this computer: %v", ran)
	}
	set("filter.a=b.clean", mark("odd"))
	if _, err := verify.NewWorkspace(ctx, root, t.TempDir(), true); core.CodeOf(err) != core.ExitRefused {
		t.Fatalf("an odd name: %v", err)
	}
}

// TestREQ_INT009_CopiesOfAKilledRunAreDeleted: a killed run cannot delete its
// copy of the project, so a later one does. A copy that may be in use stays.
func TestREQ_INT009_CopiesOfAKilledRunAreDeleted(t *testing.T) {
	ctx := context.Background()
	root := verifytest.Repo(t, map[string]string{"a.txt": "a"})
	tmp := t.TempDir()
	dead, err := verify.NewWorkspace(ctx, root, tmp, true) // never closed
	if err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-25 * time.Hour)
	if err := os.Chtimes(filepath.Dir(dead.Dir), old, old); err != nil {
		t.Fatal(err)
	}
	busy, err := verify.NewWorkspace(ctx, root, tmp, true)
	if err != nil {
		t.Fatal(err)
	}
	last, err := verify.NewWorkspace(ctx, root, tmp, true)
	if err != nil {
		t.Fatal(err)
	}
	last.Close()
	if _, err := os.Stat(dead.Dir); err == nil {
		t.Fatal("the copy of the killed run is still there")
	}
	if _, err := os.Stat(filepath.Join(busy.Dir, "a.txt")); err != nil {
		t.Fatal("a copy that is in use was deleted")
	}
	list, err := verify.Git(ctx, root, "worktree", "list")
	if err != nil || strings.Count(list, "kestiro-ws-") != 1 {
		t.Fatalf("worktrees of the project: %v\n%s", err, list)
	}
	busy.Close()
}
