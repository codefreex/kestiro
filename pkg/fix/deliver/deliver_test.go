// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package deliver_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/autonomy"
	"github.com/codefreex/kestiro/pkg/codehost"
	"github.com/codefreex/kestiro/pkg/codehost/hosttest"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/fix"
	"github.com/codefreex/kestiro/pkg/fix/deliver"
	"github.com/codefreex/kestiro/pkg/guard/recorder"
	"github.com/codefreex/kestiro/pkg/store"
	"github.com/codefreex/kestiro/pkg/verify"
	"github.com/codefreex/kestiro/pkg/verify/verifytest"
)

// world is a project with a finding, a code host that follows the published
// API, and the real approvals, recorder and findings on a real database.
type world struct {
	t     *testing.T
	s     *deliver.Service
	host  *hosttest.Server
	root  string
	base  string
	files map[string]string
	pid   string
	f     *findings.Finding
	clock time.Time
	stop  string
	level autonomy.Level
	told  []string
}

const page = "package shop\n\n// Hello greets a visitor.\nfunc Hello(name string) string {\n\treturn \"<b>\" + name + \"</b>\"\n}\n\nfunc Bye() string { return \"bye\" }\n"

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, err := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=Test", "-c", "user.email=test@example.com"}, args...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func newWorld(t *testing.T, kind codehost.Kind) *world {
	t.Helper()
	ctx := context.Background()
	w := &world{t: t, clock: time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC), level: autonomy.ActAndTell,
		files: map[string]string{"go.mod": "module shop\n\ngo 1.22\n", "page.go": page, "run.sh": "#!/bin/sh\necho hi\n"}}
	w.root = verifytest.Repo(t, w.files)
	w.base = verifytest.Head(t, w.root)
	repo := "acme/shop"
	if kind == codehost.Azure {
		repo = "acme/web/shop"
	}
	w.host = hosttest.New(kind, repo, "main", "tok-1")
	t.Cleanup(w.host.Close)
	w.host.AddCommit(w.base, "main", w.files)
	git(t, w.root, "remote", "add", "origin", w.host.Remote())

	db, err := store.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	st := findings.New(db, findings.Options{})
	p, err := st.EnsureProject(ctx, w.root, "shop")
	if err != nil {
		t.Fatal(err)
	}
	w.pid = p.ID
	in := findings.Input{}
	in.Kind, in.RuleID, in.Title, in.Severity, in.Label = "code", "code/xss-concat", "User input placed in HTML without escaping", core.SevHigh, core.LabelLikely
	in.Location = core.Location{File: "page.go", StartLine: 5}
	w.s = &deliver.Service{Findings: st}
	w.f = w.add(in)

	w.s = &deliver.Service{DB: db, Findings: st, Now: func() time.Time { return w.clock }, Approvals: approvals.New(db, approvals.Options{Now: func() time.Time { return w.clock }}),
		Recorder: recorder.New(db),
		Open: func(ctx context.Context, remote string, a codehost.Accounts) (codehost.Host, codehost.Account, error) {
			if remote != w.host.Remote() {
				t.Errorf("remote %q", remote)
			}
			return w.host.Host(), codehost.Account{Kind: kind, Source: "your connected " + kind.Name() + " account"}, nil
		},
		Stopped: func(context.Context) (string, bool) { return w.stop, w.stop != "" },
		Automation: func(context.Context) (deliver.Levels, error) {
			return deliver.Levels{Env: map[string]autonomy.Level{"lab": w.level, "staging": w.level, "production": w.level}}, nil
		},
		Tell: func(_ context.Context, r *deliver.Record, e deliver.Event) { w.told = append(w.told, e.Kind) },
	}
	return w
}

func (w *world) add(in findings.Input) *findings.Finding {
	w.t.Helper()
	st := w.st()
	res, err := st.Ingest(context.Background(), w.pid, "", []findings.Input{in}, findings.IngestOptions{})
	if err != nil {
		w.t.Fatal(err)
	}
	f, err := st.Get(context.Background(), w.pid, res.IDs[0])
	if err != nil {
		w.t.Fatal(err)
	}
	return f
}

func (w *world) st() *findings.Store {
	if w.s != nil {
		return w.s.Findings
	}
	return nil
}

func (w *world) status() core.FindingStatus {
	w.t.Helper()
	f, err := w.s.Findings.Get(context.Background(), w.pid, w.f.UID)
	if err != nil {
		w.t.Fatal(err)
	}
	return f.Status
}

// fixed makes the commit and the result that a real run leaves behind.
func (w *world) fixed(change map[string]string, edit func(*fix.Candidate)) *fix.Result {
	w.t.Helper()
	branch := "kestiro/fix-" + w.f.ID
	git(w.t, w.root, "checkout", "-q", "-b", branch)
	var names []string
	for name, content := range change {
		p := filepath.Join(w.root, name)
		if content == "" {
			if err := os.Remove(p); err != nil {
				w.t.Fatal(err)
			}
		} else if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			w.t.Fatal(err)
		}
		names = append(names, name)
	}
	git(w.t, w.root, "add", "-A")
	git(w.t, w.root, "commit", "-q", "-m", "Fix "+w.f.ID)
	head := git(w.t, w.root, "rev-parse", "HEAD")
	diff := git(w.t, w.root, "diff", w.base, head)
	git(w.t, w.root, "checkout", "-q", "-")
	yes := true
	c := &fix.Candidate{N: 1, Source: "model", Summary: "Escape the name", Files: names, Commit: head, BuildPassed: &yes, TestsPassed: true, RegressionPassed: &yes, ProofGone: &yes,
		Shown: fix.ShownByTest, Tests: &fix.TestCounts{Passed: 4}, Review: &fix.Review{Model: "openai:gpt", Family: "gpt", Score: 0.95, Verdict: "approve"}, Diff: diff, TestLog: "ok shop"}
	if edit != nil {
		edit(c)
	}
	return &fix.Result{ID: w.f.ID, Title: w.f.Title, Outcome: fix.OutcomeReady, Branch: branch, Commit: head, Base: w.base, DefaultBranch: "main", Remote: "origin",
		FixerFamily: "claude", VerifierFamily: "gpt", Candidates: []*fix.Candidate{c}, Winner: 1, Shown: c.Shown, PRBody: "## What was wrong\n\nIt was not escaped.\n", TestCmd: "go test ./...",
		Steps: []fix.Step{{N: 1, Kind: fix.StepPrepare, State: fix.StepDone}}}
}

var escaped = map[string]string{"page.go": strings.Replace(page, "+ name +", "+ html.EscapeString(name) +", 1), "page_test.go": "package shop\n"}

// ready is a fix that waits for a person.
func (w *world) ready(change map[string]string, edit func(*fix.Candidate)) *deliver.Record {
	w.t.Helper()
	ctx := context.Background()
	r, err := w.s.Begin(ctx, w.f, deliver.OriginPerson, "ada")
	if err != nil {
		w.t.Fatal(err)
	}
	if r, err = w.s.Finish(ctx, r.ID, w.root, nil, w.fixed(change, edit), nil); err != nil || r.Status != deliver.StatusReady {
		w.t.Fatalf("%v %+v", err, r)
	}
	return r
}

func (w *world) opened(edit func(*fix.Candidate)) *deliver.Record {
	w.t.Helper()
	r, err := w.s.OpenPull(context.Background(), w.ready(escaped, edit).ID, "ada", true)
	if err != nil {
		w.t.Fatal(err)
	}
	return r
}

func (w *world) policy(p deliver.Policy) {
	w.t.Helper()
	if _, err := w.s.SetPolicy(context.Background(), w.pid, p, "ada"); err != nil {
		w.t.Fatal(err)
	}
}

func lab() deliver.Policy {
	p := deliver.DefaultPolicy()
	p.AutoMerge, p.Environment, p.Kinds = true, "lab", []string{deliver.MergePatchUpgrades, deliver.MergeCode}
	return p
}

func code(err error) int { return core.CodeOf(err) }

// Opening the pull request of a finished fix works on every code host: a new
// branch, a draft, the text, and nothing written to the main branch (FIX-008).
func TestREQ_FIX008_OpenAReadyFixOnEveryHost(t *testing.T) {
	for _, k := range codehost.Kinds {
		t.Run(string(k), func(t *testing.T) {
			w := newWorld(t, k)
			ctx := context.Background()
			r := w.ready(escaped, nil)
			pl, err := w.s.Preview(ctx, r.ID)
			if err != nil || pl.Problem != "" || pl.HostName != k.Name() || pl.Request != k.Request() || pl.Repo != w.host.Host().Repo() || pl.Onto != "main" || !pl.Draft || pl.Branch != r.Result.Branch ||
				pl.Account != "your connected "+k.Name()+" account" {
				t.Fatalf("%v %+v", err, pl)
			}
			if len(w.host.Pulls()) != 0 {
				t.Fatal("the preview opened something")
			}
			r, err = w.s.OpenPull(ctx, r.ID, "ada", true)
			if err != nil {
				t.Fatal(err)
			}
			pulls := w.host.Pulls()
			if len(pulls) != 1 || r.Status != deliver.StatusOpened || r.Pull.Number != pulls[0].Number || !strings.HasPrefix(r.Pull.URL, "http") || !r.Pull.Draft || r.Pull.OpenedBy != "ada" {
				t.Fatalf("%+v %+v", pulls, r.Pull)
			}
			if sha, _ := w.host.Ref("main"); sha != w.base {
				t.Error("the main branch moved")
			}
			sha, ok := w.host.Ref(r.Result.Branch)
			if got := w.host.Files(sha); !ok || got["page.go"] != escaped["page.go"] || got["page_test.go"] == "" {
				t.Errorf("files on the branch %v", got)
			}
			if w.status() != core.StatusFixing {
				t.Errorf("finding is %s", w.status())
			}
			// Doing it again opens nothing new.
			if _, err := w.s.OpenPull(ctx, r.ID, "ada", true); code(err) != core.ExitUsage || len(w.host.Pulls()) != 1 {
				t.Errorf("again: %v", err)
			}
		})
	}
}

func TestOpenPullProblems(t *testing.T) {
	ctx := context.Background()
	t.Run("stop agents", func(t *testing.T) {
		w := newWorld(t, codehost.GitHub)
		r := w.ready(escaped, nil)
		w.stop = "drill"
		if pl, err := w.s.Preview(ctx, r.ID); err != nil || !strings.Contains(pl.Problem, "Stop agents is on") {
			t.Errorf("%v %+v", err, pl)
		}
		if _, err := w.s.OpenPull(ctx, r.ID, "ada", true); code(err) != core.ExitRefused || len(w.host.Requests()) != 0 {
			t.Errorf("%v, %v", err, w.host.Requests())
		}
		w.s.Stopped = nil
		if _, err := w.s.OpenPull(ctx, r.ID, "ada", true); code(err) != core.ExitRefused {
			t.Errorf("without knowing: %v", err)
		}
	})
	t.Run("commit not on the host", func(t *testing.T) {
		w := newWorld(t, codehost.GitHub)
		if err := os.WriteFile(filepath.Join(w.root, "new.go"), []byte("package shop\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		git(t, w.root, "add", "-A")
		git(t, w.root, "commit", "-q", "-m", "Not pushed")
		w.base = git(t, w.root, "rev-parse", "HEAD")
		r := w.ready(escaped, nil)
		if _, err := w.s.OpenPull(ctx, r.ID, "ada", true); code(err) != core.ExitUsage || !strings.Contains(err.Error(), "Push your branch first") {
			t.Errorf("%v", err)
		}
	})
	t.Run("no account", func(t *testing.T) {
		w := newWorld(t, codehost.GitHub)
		git(t, w.root, "remote", "set-url", "origin", "https://github.com/acme/shop.git")
		w.s.Open = nil
		r := w.ready(escaped, nil)
		pl, err := w.s.Preview(ctx, r.ID)
		if err != nil || pl.Connect != "github" || pl.Problem == "" || pl.Repo != "acme/shop" {
			t.Errorf("%v %+v", err, pl)
		}
	})
	t.Run("the pull request fails after the push", func(t *testing.T) {
		w := newWorld(t, codehost.GitHub)
		r := w.ready(escaped, nil)
		w.host.FailOnce("POST", "/pulls", 422)
		r, err := w.s.OpenPull(ctx, r.ID, "ada", true)
		if err == nil || r.Status != deliver.StatusReady || r.Pushed == "" {
			t.Fatalf("%v %+v", err, r)
		}
		sha, _ := w.host.Ref(r.Result.Branch)
		r, err = w.s.OpenPull(ctx, r.ID, "ada", true)
		if err != nil || r.Pull.HeadSHA != sha || r.Pull.Branch != r.Result.Branch || r.Pushed != "" {
			t.Errorf("the pushed branch was not used: %v %+v", err, r)
		}
	})
	t.Run("the branch exists with other work", func(t *testing.T) {
		w := newWorld(t, codehost.GitHub)
		r := w.ready(escaped, nil)
		w.host.AddCommit("1111111111111111111111111111111111111111", r.Result.Branch, map[string]string{"x": "somebody's work"})
		r, err := w.s.OpenPull(ctx, r.ID, "ada", true)
		if err != nil || r.Pull.Branch != r.Result.Branch+"-2" {
			t.Fatalf("%v %+v", err, r.Pull)
		}
		if sha, _ := w.host.Ref(r.Result.Branch); sha != "1111111111111111111111111111111111111111" {
			t.Error("somebody's branch was changed")
		}
	})
}

// A person closes the pull request, or merges it: the record follows, and a
// merge alone does not close the finding (CMP-023).
func TestRefreshFollowsTheHost(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, codehost.GitLab)
	r := w.opened(nil)
	w.host.SetCheck(r.Pull.HeadSHA, "tests", "passed")
	r, err := w.s.Refresh(ctx, r.ID)
	if err != nil || r.Pull.Checks == nil || r.Pull.Checks.State != codehost.CheckPassed || r.Status != deliver.StatusOpened {
		t.Fatalf("%v %+v", err, r.Pull)
	}
	if err := w.host.Host().Ready(ctx, r.Pull.Number); err != nil {
		t.Fatal(err)
	}
	if _, err := w.host.Host().Merge(ctx, r.Pull.Number, codehost.MergeRequest{HeadSHA: r.Pull.HeadSHA}); err != nil {
		t.Fatal(err)
	}
	if r, err = w.s.Refresh(ctx, r.ID); err != nil || r.Status != deliver.StatusMerged || r.Pull.MergeSHA == "" {
		t.Fatalf("%v %+v", err, r)
	}
	if w.status() != core.StatusFixing {
		t.Errorf("after the merge the finding is %s", w.status())
	}

	w = newWorld(t, codehost.Bitbucket)
	r = w.opened(nil)
	if err := w.host.Host().ClosePull(ctx, r.Pull.Number); err != nil {
		t.Fatal(err)
	}
	if r, err = w.s.Refresh(ctx, r.ID); err != nil || r.Status != deliver.StatusClosed || w.status() != core.StatusOpen {
		t.Errorf("%v %s %s", err, r.Status, w.status())
	}
}

// One step takes a fix back, wherever it is (UI-020). For a merged fix that is
// a pull request that puts back only what the fix changed.
func TestREQ_UI020_TakeAFixBack(t *testing.T) {
	ctx := context.Background()
	t.Run("ready", func(t *testing.T) {
		w := newWorld(t, codehost.GitHub)
		r := w.ready(escaped, nil)
		branch := r.Result.Branch
		r, err := w.s.Undo(ctx, r.ID, "ada")
		if err != nil || r.Status != deliver.StatusUndone || r.Undo.Kind != "branch_deleted" || w.status() != core.StatusOpen {
			t.Fatalf("%v %+v", err, r)
		}
		if exec.Command("git", "-C", w.root, "rev-parse", "--verify", "--quiet", branch).Run() == nil {
			t.Error("the branch is still there")
		}
	})
	t.Run("somebody worked on the branch", func(t *testing.T) {
		w := newWorld(t, codehost.GitHub)
		r := w.ready(escaped, nil)
		git(t, w.root, "branch", "-f", r.Result.Branch, w.base)
		if _, err := w.s.Undo(ctx, r.ID, "ada"); code(err) != core.ExitRefused {
			t.Errorf("%v", err)
		}
		git(t, w.root, "rev-parse", "--verify", r.Result.Branch)
	})
	t.Run("open", func(t *testing.T) {
		w := newWorld(t, codehost.Azure)
		r := w.opened(nil)
		r, err := w.s.Undo(ctx, r.ID, "ada")
		if err != nil || r.Status != deliver.StatusUndone || r.Undo.Kind != "pull_closed" || w.host.Pulls()[0].State != codehost.PullClosed || w.status() != core.StatusOpen {
			t.Fatalf("%v %+v %+v", err, r.Undo, w.host.Pulls())
		}
		if _, err := w.s.Undo(ctx, r.ID, "ada"); code(err) != core.ExitUsage {
			t.Errorf("twice: %v", err)
		}
	})
	for _, k := range codehost.Kinds {
		t.Run("merged on "+string(k), func(t *testing.T) {
			w := newWorld(t, k)
			change := map[string]string{"page.go": escaped["page.go"], "page_test.go": "package shop\n", "run.sh": ""}
			r, err := w.s.OpenPull(ctx, w.ready(change, nil).ID, "ada", false)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := w.host.Host().Merge(ctx, r.Pull.Number, codehost.MergeRequest{HeadSHA: r.Pull.HeadSHA}); err != nil {
				t.Fatal(err)
			}
			// Somebody changes another place of the same file, and adds one.
			now := strings.Replace(escaped["page.go"], `"bye"`, `"see you"`, 1)
			w.host.Commit("main", "Friendlier", map[string]string{"page.go": now, "other.go": "package shop\n"})
			main, _ := w.host.Ref("main")
			r, err = w.s.Undo(ctx, r.ID, "ada")
			if err != nil || r.Status != deliver.StatusMerged || r.Undo.Kind != "revert_pull" || r.Undo.Pull == nil {
				t.Fatalf("%v %+v", err, r.Undo)
			}
			if sha, _ := w.host.Ref("main"); sha != main {
				t.Error("the main branch was written to")
			}
			sha, _ := w.host.Ref(r.Undo.Pull.Branch)
			got := w.host.Files(sha)
			if got["page.go"] != strings.Replace(page, `"bye"`, `"see you"`, 1) || got["page_test.go"] != "" || got["other.go"] == "" || got["run.sh"] != w.files["run.sh"] {
				t.Errorf("after the undo: %q", got)
			}
			if w.status() != core.StatusFixing {
				t.Errorf("the finding is %s before the undo is merged", w.status())
			}
			if _, err := w.s.Undo(ctx, r.ID, "ada"); code(err) != core.ExitUsage {
				t.Errorf("twice: %v", err)
			}
			if _, err := w.host.Host().Merge(ctx, r.Undo.Pull.Number, codehost.MergeRequest{HeadSHA: r.Undo.Pull.HeadSHA}); err != nil {
				t.Fatal(err)
			}
			if r, err = w.s.Refresh(ctx, r.ID); err != nil || r.Status != deliver.StatusUndone || w.status() != core.StatusOpen {
				t.Errorf("%v %s, finding %s", err, r.Status, w.status())
			}
		})
	}
	t.Run("changed in the same place", func(t *testing.T) {
		w := newWorld(t, codehost.GitHub)
		r, err := w.s.OpenPull(ctx, w.ready(escaped, nil).ID, "ada", false)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.host.Host().Merge(ctx, r.Pull.Number, codehost.MergeRequest{HeadSHA: r.Pull.HeadSHA}); err != nil {
			t.Fatal(err)
		}
		w.host.Commit("main", "Rewrite", map[string]string{"page.go": strings.Replace(escaped["page.go"], "<b>", "<i>", 1)})
		_, err = w.s.Undo(ctx, r.ID, "ada")
		if code(err) != core.ExitRefused || !strings.Contains(err.Error(), "page.go") || len(w.host.Pulls()) != 1 {
			t.Errorf("%v", err)
		}
	})
}

func TestRecordsSurviveAndResume(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, codehost.GitHub)
	r, err := w.s.Begin(ctx, w.f, deliver.OriginPerson, "ada")
	if err != nil {
		t.Fatal(err)
	}
	// Steps are saved one by one, so a page that is opened again shows all.
	for _, st := range []fix.Step{{N: 1, Kind: fix.StepPrepare, State: fix.StepRunning}, {N: 1, Kind: fix.StepPrepare, State: fix.StepDone}, {N: 2, Kind: fix.StepTests, State: fix.StepRunning, Candidate: 1}} {
		if err := w.s.Step(ctx, r.ID, st); err != nil {
			t.Fatal(err)
		}
	}
	r, _ = w.s.Get(ctx, r.ID)
	if len(r.Steps) != 2 || r.Steps[0].State != fix.StepDone || r.Status != deliver.StatusTesting {
		t.Fatalf("%+v", r)
	}
	// Kestiro ended in the middle.
	if err := w.s.Interrupted(ctx); err != nil {
		t.Fatal(err)
	}
	if r, _ = w.s.Get(ctx, r.ID); r.Status != deliver.StatusTesting {
		t.Error("a fix that was seen working a moment ago was given up")
	}
	made := 0
	again := deliver.MakeRun{Finding: w.f, By: "bea", Root: w.root, Run: func(ctx context.Context) (*fix.Result, error) { made++; return nil, errors.New("no") }}
	if _, _, err := w.s.Make(ctx, again); code(err) != core.ExitUsage || made != 0 {
		t.Errorf("two fixes for one finding at the same time: %v", err)
	}
	w.clock = w.clock.Add(5 * time.Minute)
	if err := w.s.Interrupted(ctx); err != nil {
		t.Fatal(err)
	}
	if r, _ = w.s.Get(ctx, r.ID); r.Status != deliver.StatusStopped || r.Steps[1].State != fix.StepFailed {
		t.Errorf("%+v", r)
	}
	// A run that failed or was stopped says so.
	for _, c := range []struct {
		err  error
		want deliver.Status
	}{{errors.New("no"), deliver.StatusFailed}, {context.Canceled, deliver.StatusStopped}, {verify.ErrAgentsStopped, deliver.StatusStopped}, {nil, deliver.StatusFailed}} {
		r, _ := w.s.Begin(ctx, w.f, deliver.OriginPerson, "ada")
		if r, err = w.s.Finish(ctx, r.ID, w.root, nil, nil, c.err); err != nil || r.Status != c.want || r.Error == "" {
			t.Errorf("%v: %v %+v", c.err, err, r)
		}
	}
	r = w.ready(escaped, nil)
	if x, err := w.s.Texts(ctx, r.ID, 1); err != nil || !strings.Contains(x.Diff, "EscapeString") || x.Log != "ok shop" {
		t.Errorf("%v %+v", err, x)
	}
	if x, err := w.s.Find(ctx, w.pid, w.f.ID); err != nil || x.ID != r.ID {
		t.Errorf("%v %+v", err, x)
	}
	// A later try without a result does not hide the branch of this one.
	late, _ := w.s.Begin(ctx, w.f, deliver.OriginPerson, "ada")
	if _, err := w.s.Finish(ctx, late.ID, w.root, nil, nil, errors.New("no")); err != nil {
		t.Fatal(err)
	}
	if x, err := w.s.Find(ctx, w.pid, w.f.ID); err != nil || x.ID != late.ID {
		t.Errorf("%v %+v", err, x)
	}
	if x, err := w.s.Find(ctx, w.pid, w.f.ID, deliver.StatusFailed, deliver.StatusStopped); err != nil || x.ID != r.ID {
		t.Errorf("%v %+v", err, x)
	}
	if x, err := w.s.Find(ctx, w.pid, late.ID, deliver.StatusFailed); err != nil || x.ID != late.ID {
		t.Errorf("%v %+v", err, x)
	}
	if h, err := w.s.History(ctx, r.ID); err != nil || len(h) != 2 || h[0].Actor != "ada" {
		t.Errorf("%v %+v", err, h)
	}
	for _, want := range []deliver.ChangedFile{{Path: "page.go", Before: true, After: true}, {Path: "page_test.go", After: true}} {
		found := false
		for _, f := range r.Files {
			found = found || f == want
		}
		if !found {
			t.Errorf("no %+v in %+v", want, r.Files)
		}
	}
}
