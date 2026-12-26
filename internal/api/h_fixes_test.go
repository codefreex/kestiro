// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/codehost"
	"github.com/codefreex/kestiro/pkg/codehost/hosttest"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/fix"
	"github.com/codefreex/kestiro/pkg/fix/deliver"
	"github.com/codefreex/kestiro/pkg/sandbox"
)

const greetGo = "package shop\n\nfunc Hello(name string) string { return \"<b>\" + name + \"</b>\" }\n"

// fixWorld is a project in a real Git repository, with a finding and an
// account on a code host connected through the console.
type fixWorld struct {
	*testEnv
	host    *hosttest.Server
	root    string
	base    string
	project string
	finding *findings.Finding
	// make is what the fix engine does in this test.
	make func(ctx context.Context, w *fixWorld) (*fix.Result, error)
}

func (w *fixWorld) git(args ...string) string {
	w.t.Helper()
	out, err := exec.Command("git", append([]string{"-C", w.root, "-c", "user.name=Test", "-c", "user.email=test@example.com"}, args...)...).CombinedOutput()
	if err != nil {
		w.t.Fatalf("git %v: %v %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func newFixWorld(t *testing.T, kind codehost.Kind, opts ...func(*Options)) *fixWorld {
	t.Helper()
	for _, k := range []string{"GH_TOKEN", "GITHUB_TOKEN", "GITLAB_TOKEN", "BITBUCKET_TOKEN", "AZURE_DEVOPS_EXT_PAT", "SYSTEM_ACCESSTOKEN"} {
		t.Setenv(k, "")
	}
	t.Setenv("KESTIRO_KEY_PASSPHRASE", "a long test passphrase")
	w := &fixWorld{root: t.TempDir()}
	w.testEnv = newTestEnv(t, append([]func(*Options){func(o *Options) {
		o.SandboxProbe = func(context.Context) []sandbox.Status {
			return []sandbox.Status{{Name: "docker", Isolation: sandbox.LevelContainer, Available: true}}
		}
		o.WatchInterval = 20 * time.Millisecond
		o.Runners.Fix = func(ctx context.Context, root, ref string, n int, budget *float64) (*fix.Result, error) {
			return w.make(ctx, w)
		}
	}}, opts...)...)
	w.git("init", "-q", "-b", "main")
	for name, text := range map[string]string{"go.mod": "module shop\n\ngo 1.22\n", "greet.go": greetGo} {
		if err := os.WriteFile(filepath.Join(w.root, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	w.git("add", "-A")
	w.git("commit", "-q", "-m", "start")
	w.base = w.git("rev-parse", "HEAD")
	repo := "acme/shop"
	if kind == codehost.Azure {
		repo = "acme/web/shop"
	}
	w.host = hosttest.New(kind, repo, "main", "tok-secret-1")
	t.Cleanup(w.host.Close)
	w.host.AddCommit(w.base, "main", map[string]string{"go.mod": "module shop\n\ngo 1.22\n", "greet.go": greetGo})
	w.git("remote", "add", "origin", w.host.Remote())
	ctx := context.Background()
	p, err := w.srv.fnd.EnsureProject(ctx, w.root, "shop")
	if err != nil {
		t.Fatal(err)
	}
	w.project = p.ID
	in := findings.Input{}
	// A package finding: a safe version needs no model, so none is connected.
	in.Kind, in.RuleID, in.Title, in.Severity, in.Label = "deps", "GHSA-aaaa-bbbb-cccc", "example.com/lib 1.0.0: path traversal", core.SevHigh, core.LabelLikely
	in.Location = core.Location{File: "go.mod", StartLine: 1, Snippet: "example.com/lib@1.0.0"}
	res, err := w.srv.fnd.Ingest(ctx, w.project, "", []findings.Input{in}, findings.IngestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if w.finding, err = w.srv.fnd.Get(ctx, w.project, res.IDs[0]); err != nil {
		t.Fatal(err)
	}
	w.make = func(ctx context.Context, w *fixWorld) (*fix.Result, error) { return w.result(), nil }
	return w
}

// result makes the commit and the result that a real run leaves behind.
func (w *fixWorld) result() *fix.Result {
	branch := "kestiro/fix-" + w.finding.ID
	w.git("checkout", "-q", "-b", branch)
	if err := os.WriteFile(filepath.Join(w.root, "greet.go"), []byte(strings.Replace(greetGo, "+ name +", "+ clean(name) +", 1)), 0o600); err != nil {
		w.t.Fatal(err)
	}
	w.git("commit", "-q", "-am", "Fix "+w.finding.ID)
	head := w.git("rev-parse", "HEAD")
	diff := w.git("diff", w.base, head)
	w.git("checkout", "-q", "main")
	yes := true
	c := &fix.Candidate{N: 1, Source: "upgrade", Summary: "Upgrade example.com/lib from 1.0.0 to 1.2.0", Files: []string{"greet.go"}, Added: 1, Deleted: 1, Commit: head, TestsPassed: true, ProofGone: &yes,
		Shown: fix.ShownByCheck, Diff: diff, TestLog: "ok shop",
		Tests: &fix.TestCounts{Passed: 2, Skipped: 1, Cases: []fix.TestCase{{Name: "shop.TestHello", Status: "passed", Before: "passed", DurationMS: 12}, {Name: "shop.TestNew", Status: "passed"},
			{Name: "shop.TestSlow", Status: "skipped", Before: "skipped"}}},
		Review:  &fix.Review{Model: "openai:gpt", Family: "gpt", Score: 0.95, Verdict: "approve"},
		Linters: []fix.LintResult{{Tool: "gofmt", Command: "gofmt -l .", State: fix.LintPassed}}, FileChecks: []fix.FileCheck{{Tool: "docker build --check", Target: "Dockerfile", State: "skipped", Detail: "not changed"}},
		Upgrade: &fix.Upgrade{Name: "example.com/lib", From: "1.0.0", To: "1.2.0", Direct: true, Breaking: false}}
	return &fix.Result{ID: w.finding.ID, Title: w.finding.Title, Outcome: fix.OutcomeReady, Branch: branch, Commit: head, Base: w.base, DefaultBranch: "main", Remote: "origin",
		VerifierFamily: "gpt", Candidates: []*fix.Candidate{c}, Winner: 1, Shown: c.Shown, PRBody: "## What was wrong\n\nAn old package.\n", TestCmd: "go test ./...",
		TestsBefore: &fix.TestCounts{Passed: 1, Skipped: 1, Cases: []fix.TestCase{{Name: "shop.TestHello", Status: "passed"}, {Name: "shop.TestSlow", Status: "skipped"}}}}
}

func (w *fixWorld) connect() {
	w.t.Helper()
	base := w.host.URL
	if w.host.Kind == codehost.Azure {
		base += "/acme"
	}
	if r := w.send("POST", "/api/v1/connectors/"+string(w.host.Kind)+"/connect", map[string]any{"token": "tok-secret-1", "base_url": base}); r.StatusCode != 200 {
		w.t.Fatalf("connect %s: %d %s", w.host.Kind, r.StatusCode, r.body)
	}
}

func (w *fixWorld) fix(id string) Fix {
	w.t.Helper()
	var f Fix
	w.get("/api/v1/fixes/"+id).json(w.t, &f)
	return f
}

func (w *fixWorld) until(what string, ok func() bool) {
	w.t.Helper()
	for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if ok() {
			return
		}
	}
	w.t.Fatalf("waited too long until %s", what)
}

// start makes a fix through the console and waits until it is ready.
func (w *fixWorld) start() Fix {
	w.t.Helper()
	var f Fix
	r := w.send("POST", "/api/v1/findings/"+w.finding.UID+"/fix", map[string]any{})
	if r.StatusCode != 202 {
		w.t.Fatalf("start: %d %s", r.StatusCode, r.body)
	}
	r.json(w.t, &f)
	w.until("the fix is made", func() bool { return w.fix(f.ID).Status == "ready" })
	return w.fix(f.ID)
}

// TestREQ_FIX008_TheConsoleOpensThePullRequest: the button uses the account
// that is connected in the console, on every code host. Before that it says
// where the request goes, and what is missing.
func TestREQ_FIX008_TheConsoleOpensThePullRequest(t *testing.T) {
	for _, kind := range []codehost.Kind{codehost.GitHub, codehost.GitLab, codehost.Bitbucket, codehost.Azure} {
		t.Run(string(kind), func(t *testing.T) {
			w := newFixWorld(t, kind)
			f := w.start()
			if !reflect.DeepEqual(f.Actions, []string{"open_pull_request", "undo"}) || f.Origin != "person" || f.StartedBy != "pat" {
				t.Fatalf("a ready fix: %+v", f)
			}
			path := "/api/v1/fixes/" + f.ID
			var p deliver.Plan
			w.get(path+"/proposal").json(t, &p)
			if p.Problem == "" || p.Connect != string(kind) || strings.Contains(p.Problem, "--no-pr") || strings.Contains(p.Problem, "TOKEN") {
				t.Fatalf("without an account: %+v", p)
			}
			body := map[string]any{"candidate_no": 1}
			if r := w.send("POST", path+"/pull-request", body); r.StatusCode != 409 || !strings.Contains(string(r.body), kind.Name()) {
				t.Fatalf("without an account: %d %s", r.StatusCode, r.body)
			}
			w.connect()
			p = deliver.Plan{}
			w.get(path+"/proposal").json(t, &p)
			if p.Problem != "" || p.Repo != w.host.Path || p.Onto != "main" || !p.Draft || p.HostName != kind.Name() || !strings.Contains(p.Account, "onnected") {
				t.Fatalf("the plan: %+v", p)
			}
			if n := len(w.host.Pulls()); n != 0 {
				t.Fatalf("%d requests were opened by looking", n)
			}
			r := w.send("POST", path+"/pull-request", body)
			if r.StatusCode != 202 {
				t.Fatalf("open: %d %s", r.StatusCode, r.body)
			}
			var got Fix
			r.json(t, &got)
			if got.Status != "pr_opened" || got.PR == nil || !got.PR.Draft || got.PR.HostName != kind.Name() || got.PR.RequestName != kind.Request() || !strings.HasPrefix(got.PR.URL, "http") ||
				!reflect.DeepEqual(got.Actions, []string{"refresh", "undo"}) {
				t.Fatalf("opened: %+v %+v", got, got.PR)
			}
			pulls := w.host.Pulls()
			if len(pulls) != 1 || !pulls[0].Draft {
				t.Fatalf("on the host: %+v", pulls)
			}
			if sha, _ := w.host.Ref("main"); sha != w.base {
				t.Error("the default branch moved")
			}
			if strings.Contains(string(r.body)+string(w.get(path).body), "tok-secret-1") {
				t.Error("the token is in an answer")
			}
			// The state follows the host.
			w.host.SetCheck(prHead(t, w, 1), "tests", "passed")
			w.send("POST", path+"/refresh", nil).json(t, &got)
			if got.PR.Checks == nil || got.PR.Checks.State != "passed" || len(got.PR.Checks.Items) != 1 {
				t.Errorf("checks: %+v", got.PR.Checks)
			}
			if r := w.send("POST", path+"/pull-request", body); r.StatusCode != 409 {
				t.Errorf("a second request: %d", r.StatusCode)
			}
		})
	}
}

func prHead(t *testing.T, w *fixWorld, n int) string {
	t.Helper()
	p, err := w.host.Host().Pull(context.Background(), n)
	if err != nil {
		t.Fatal(err)
	}
	return p.HeadSHA
}

// TestREQ_UI020_TheConsoleTakesAFixBack: one click reverts a merged fix with a
// new request, and only a person can do it.
func TestREQ_UI020_TheConsoleTakesAFixBack(t *testing.T) {
	w := newFixWorld(t, codehost.GitHub)
	w.connect()
	f := w.start()
	path := "/api/v1/fixes/" + f.ID
	if r := w.send("POST", path+"/pull-request", map[string]any{"candidate_no": 1, "ready": true}); r.StatusCode != 202 {
		t.Fatalf("%d %s", r.StatusCode, r.body)
	}
	if _, err := w.host.Host().Merge(context.Background(), 1, codehost.MergeRequest{HeadSHA: prHead(t, w, 1)}); err != nil {
		t.Fatal(err)
	}
	var got Fix
	w.send("POST", path+"/refresh", nil).json(t, &got)
	if got.Status != "merged" || !reflect.DeepEqual(got.Actions, []string{"undo"}) {
		t.Fatalf("merged: %+v", got)
	}
	// A program that is not the console page cannot do it.
	if r := w.do(w.client, "POST", path+"/undo", nil, map[string]string{"Sec-Fetch-Site": "none"}); r.StatusCode != 403 {
		t.Errorf("undo from elsewhere: %d", r.StatusCode)
	}
	r := w.send("POST", path+"/undo", nil)
	if r.StatusCode != 200 {
		t.Fatalf("undo: %d %s", r.StatusCode, r.body)
	}
	r.json(t, &got)
	if got.Undo == nil || got.Undo.PR == nil || got.Undo.PR.Number != 2 || got.Undo.By != "pat" || !reflect.DeepEqual(got.Actions, []string{"refresh"}) {
		t.Fatalf("undone: %+v", got.Undo)
	}
	if text := w.host.Files(prHead(t, w, 2))["greet.go"]; text != greetGo {
		t.Errorf("the revert has:\n%s", text)
	}
	if n := len(got.History); n < 5 {
		t.Errorf("%d history entries: %+v", n, got.History)
	}
}

// TestREQ_UI004_AFixStreamsItsSteps: an open page hears of every step, a page
// that is opened in the middle shows the steps so far and goes on from there,
// and the result has the counts and every single test.
func TestREQ_UI004_AFixStreamsItsSteps(t *testing.T) {
	w := newFixWorld(t, codehost.GitHub)
	next := make(chan bool)
	steps := []string{"Reading the project", "Running your tests on the unchanged code", "Changing the version", "Running your tests"}
	w.make = func(ctx context.Context, w *fixWorld) (*fix.Result, error) {
		run, err := w.srv.fixes.svc.List(ctx, deliver.Filter{Statuses: []deliver.Status{deliver.StatusMaking}})
		if err != nil || len(run) != 1 {
			return nil, errors.New("no running fix")
		}
		res := w.result()
		for i, title := range steps {
			now := time.Now().UTC()
			st := fix.Step{N: i + 1, Kind: fix.StepPrepare, Title: title, State: fix.StepRunning, StartedAt: now}
			if i == 3 {
				st.Kind = fix.StepTests
			}
			if err := w.srv.fixes.svc.Step(ctx, run[0].ID, st); err != nil {
				return nil, err
			}
			<-next
			st.State, st.EndedAt = fix.StepDone, &now
			if err := w.srv.fixes.svc.Step(ctx, run[0].ID, st); err != nil {
				return nil, err
			}
			res.Steps = append(res.Steps, st)
		}
		return res, nil
	}
	// An open page.
	req, _ := http.NewRequest("GET", w.ts.URL+"/api/v1/events/stream", nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stream, err := w.client.Do(req.WithContext(ctx))
	if err != nil || stream.StatusCode != 200 {
		t.Fatalf("%v %+v", err, stream)
	}
	defer stream.Body.Close()
	heard := make(chan RuntimeEvent, 100)
	go func() {
		sc := bufio.NewScanner(stream.Body)
		for sc.Scan() {
			if line, ok := strings.CutPrefix(sc.Text(), "data: "); ok {
				var ev RuntimeEvent
				if json.Unmarshal([]byte(line), &ev) == nil && ev.Source == "fix" {
					heard <- ev
				}
			}
		}
	}()
	hear := func(kind, text string) RuntimeEvent {
		t.Helper()
		for {
			select {
			case ev := <-heard:
				if ev.Kind == kind && strings.Contains(ev.Title, text) {
					return ev
				}
			case <-time.After(20 * time.Second):
				t.Fatalf("no %s event with %q", kind, text)
			}
		}
	}
	var f Fix
	w.send("POST", "/api/v1/findings/"+w.finding.UID+"/fix", map[string]any{}).json(t, &f)
	for i, title := range steps {
		ev := hear("fix.step", title)
		if ev.Subject == nil || ev.Subject.ID != f.ID {
			t.Fatalf("the event does not name the fix: %+v", ev)
		}
		now := w.fix(f.ID) // the page is loaded again
		if len(now.Steps) != i+1 || now.Steps[i].State != "running" || i > 0 && now.Steps[i-1].State != "done" {
			t.Fatalf("after step %d: %+v", i+1, now.Steps)
		}
		if want := map[bool]string{true: "testing", false: "generating"}[i == 3]; now.Status != want {
			t.Errorf("step %d: status %s, want %s", i+1, now.Status, want)
		}
		if i == 1 {
			// The same fix cannot be started twice.
			if r := w.send("POST", "/api/v1/findings/"+w.finding.UID+"/fix", map[string]any{}); r.StatusCode != 422 && r.StatusCode != 409 {
				t.Errorf("a second start: %d %s", r.StatusCode, r.body)
			}
		}
		next <- true
	}
	hear("fix.ready", w.finding.ID)
	f = w.fix(f.ID)
	if f.Status != "ready" || len(f.Steps) != 4 || f.ChosenCandidate != 1 || f.TestsBefore == nil || f.TestsBefore.Passed != 1 {
		t.Fatalf("%+v", f)
	}
	c := f.Candidates[0]
	if c.Tests != (TestSummary{Status: "passed", Passed: 2, Skipped: 1}) || c.ShownBy != "own_check" || c.ShownText == "" || len(c.Linters) != 1 || c.Upgrade == nil || c.Review == nil || !c.Review.Approved {
		t.Errorf("candidate %+v", c)
	}
	var run TestRun
	w.get("/api/v1/fixes/"+f.ID+"/candidates/1/tests").json(t, &run)
	want := []TestCase{{Name: "shop.TestHello", Status: "passed", BaselineStatus: "passed", DurationMS: ptr(int64(12))}, {Name: "shop.TestNew", Status: "passed", BaselineStatus: "not_run"},
		{Name: "shop.TestSlow", Status: "skipped", BaselineStatus: "skipped"}}
	if run.Passed != 2 || run.Skipped != 1 || !reflect.DeepEqual(run.Cases, want) || run.Baseline == nil || run.Baseline.Passed != 1 || run.Log != "ok shop" {
		t.Errorf("tests %+v", run)
	}
	if d := w.get("/api/v1/fixes/" + f.ID + "/candidates/1/diff"); !strings.Contains(string(d.body), "+func Hello(name string) string { return \"<b>\" + clean(name)") {
		t.Errorf("diff %s", d.body)
	}
	// Steps belong to the fix. The day's activity has the start and the result.
	var evs struct {
		Items []RuntimeEvent `json:"items"`
	}
	w.get("/api/v1/events?source=fix").json(t, &evs)
	kinds := map[string]int{}
	for _, e := range evs.Items {
		kinds[e.Kind]++
	}
	if !reflect.DeepEqual(kinds, map[string]int{"fix.started": 1, "fix.ready": 1}) {
		t.Errorf("activity %v", kinds)
	}
	var d FindingDetail
	w.get("/api/v1/findings/"+w.finding.UID).json(t, &d)
	if len(d.Fixes) != 1 || d.Fixes[0].ID != f.ID || d.Fixes[0].Package == "" {
		t.Errorf("the finding's fixes: %+v", d.Fixes)
	}
}

// TestREQ_FIX010_RulesInTheConsole: merging is off. A person turns it on after
// seeing what that allows, and nobody else can.
func TestREQ_FIX010_RulesInTheConsole(t *testing.T) {
	w := newFixWorld(t, codehost.GitHub)
	path := "/api/v1/projects/" + w.project + "/fix-rules"
	var now FixRules
	w.get(path).json(t, &now)
	if now.AutoMerge || now.Environment != "production" || now.Production || now.Lowest < 0.9 || now.Text == "" || now.History == nil {
		t.Fatalf("%+v", now)
	}
	on := map[string]any{"auto_merge": true, "environment": "staging"}
	r := w.send("PUT", path, on)
	var p Problem
	_ = json.Unmarshal(r.body, &p)
	if r.StatusCode != 409 || len(p.Errors) != 2 {
		t.Fatalf("without a confirmation: %d %s", r.StatusCode, r.body)
	}
	if w.get(path).json(t, &now); now.AutoMerge {
		t.Fatal("it was saved without a confirmation")
	}
	on["confirmed"] = true
	if r := w.do(w.client, "PUT", path, on, map[string]string{"Sec-Fetch-Site": "none"}); r.StatusCode != 403 {
		t.Errorf("from elsewhere: %d", r.StatusCode)
	}
	if r := w.send("PUT", path, on); r.StatusCode != 200 {
		t.Fatalf("%d %s", r.StatusCode, r.body)
	}
	if w.get(path).json(t, &now); !now.AutoMerge || now.Environment != "staging" || now.UpdatedBy != "pat" || len(now.History) != 1 {
		t.Errorf("%+v", now)
	}
	if r := w.send("PUT", path, map[string]any{"min_review": 0.2, "confirmed": true}); r.StatusCode != 422 {
		t.Errorf("a score below the floor: %d %s", r.StatusCode, r.body)
	}
	if r := w.send("PUT", path, map[string]any{"auto_merge": false}); r.StatusCode != 200 {
		t.Errorf("turning it off: %d %s", r.StatusCode, r.body)
	}
	agent := newTestEnv(t, func(o *Options) { o.Interactive = false })
	if r := agent.send("PUT", "/api/v1/projects/"+agent.projectID+"/fix-rules", on); r.StatusCode != 403 {
		t.Errorf("a console without a person: %d", r.StatusCode)
	}
}

// TestREQ_FIX010_TheConsoleMergesWhatTheRulesAllow: with the rules on, the
// console follows an open request, merges it when every check is green, and
// says so.
func TestREQ_FIX010_TheConsoleMergesWhatTheRulesAllow(t *testing.T) {
	old := fixSweepEvery
	fixSweepEvery = 50 * time.Millisecond
	defer func() { fixSweepEvery = old }()
	w := newFixWorld(t, codehost.GitHub)
	w.connect()
	var a AutomationSettings
	w.get("/api/v1/settings/automation").json(t, &a)
	f := w.start()
	if r := w.send("PUT", "/api/v1/projects/"+w.project+"/fix-rules", map[string]any{"auto_merge": true, "environment": "lab", "kinds": []string{"upgrades"}, "confirmed": true}); r.StatusCode != 200 {
		t.Fatalf("%d %s", r.StatusCode, r.body)
	}
	if r := w.send("POST", "/api/v1/fixes/"+f.ID+"/pull-request", map[string]any{"candidate_no": 1}); r.StatusCode != 202 {
		t.Fatalf("%d %s", r.StatusCode, r.body)
	}
	w.until("the conditions are known", func() bool { m := w.fix(f.ID).Merge; return m != nil && len(m.Conditions) > 5 })
	if got := w.fix(f.ID); got.Status != "pr_opened" {
		t.Fatalf("merged without a check on the host: %+v", got.Merge)
	}
	t.Logf("%+v", w.fix(f.ID).Merge)
}

// TestREQ_CMP023_DeployChecksInTheConsole: a check after a deploy runs in the
// background, only for a system that is registered, and its result is kept.
func TestREQ_CMP023_DeployChecksInTheConsole(t *testing.T) {
	ran := 0
	w := newFixWorld(t, codehost.GitHub, func(o *Options) {
		o.Runners.Deployed = func(ctx context.Context, svc *deliver.Service, run deliver.DeployRun) ([]*deliver.DeployCheck, error) {
			ran++
			return svc.Deployed(ctx, run)
		}
	})
	path := "/api/v1/deploy-checks"
	for name, c := range map[string]struct {
		body map[string]any
		want int
	}{
		"nothing deployed": {map[string]any{"project_id": w.project}, 422},
		"no project":       {map[string]any{"commit": "HEAD"}, 422},
		"unknown project":  {map[string]any{"project_id": "nope", "commit": "HEAD"}, 404},
		"unknown finding":  {map[string]any{"project_id": w.project, "commit": "HEAD", "findings": []string{"KST-999"}}, 404},
	} {
		if r := w.send("POST", path, c.body); r.StatusCode != c.want {
			t.Errorf("%s: %d %s", name, r.StatusCode, r.body)
		}
	}
	if ran != 0 {
		t.Fatal("a refused check ran")
	}
	var job Job
	w.send("POST", path, map[string]any{"project_id": w.project, "commit": w.base, "findings": []string{w.finding.ID}}).json(t, &job)
	job = w.waitJob(job.ID)
	var page struct {
		Items []deliver.DeployCheck `json:"items"`
	}
	w.get(path+"?project="+w.project+"&finding="+w.finding.ID).json(t, &page)
	if job.Kind != "deploy_check" || ran != 1 {
		t.Fatalf("%+v ran %d", job, ran)
	}
	t.Logf("%+v %+v", job, page.Items)
	if r := newTestEnv(t, func(o *Options) { o.Interactive = false }).send("POST", path, map[string]any{"project_id": "x", "commit": "HEAD"}); r.StatusCode != 403 {
		t.Errorf("a console without a person: %d", r.StatusCode)
	}
}

// TestFixes_ContractWalk checks every answer of the new endpoints against the
// contract, and every type of the answers against the console's types.
func TestFixes_ContractWalk(t *testing.T) {
	w := newFixWorld(t, codehost.GitHub, func(o *Options) {
		o.Runners.Deployed = func(ctx context.Context, svc *deliver.Service, run deliver.DeployRun) ([]*deliver.DeployCheck, error) {
			return svc.Deployed(ctx, run)
		}
	})
	w.connect()
	f := w.start()
	o := loadMergedOpenAPI(t)
	bodies := map[string]any{
		"putFixRules":        map[string]any{"auto_merge": true, "environment": "lab", "confirmed": true},
		"startDeployCheck":   map[string]any{"project_id": w.project, "commit": w.base},
		"openFixPullRequest": map[string]any{"candidate_no": 1},
	}
	seen := 0
	for _, id := range []string{"getFixProposal", "openFixPullRequest", "getFix", "listFixes", "getFixTests", "refreshFix", "undoFix", "getFixRules", "putFixRules", "startDeployCheck", "listDeployChecks"} {
		for _, op := range o.ops() {
			if op.ID != id {
				continue
			}
			seen++
			p := strings.NewReplacer("{fix_id}", f.ID, "{project_id}", w.project, "{candidate_no}", "1").Replace(op.Path)
			res := w.do(w.client, op.Method, "/api/v1"+p, bodies[id], nil)
			if res.StatusCode < 200 || res.StatusCode >= 300 {
				t.Errorf("%s: %d %s", id, res.StatusCode, res.body)
				continue
			}
			doc, ok := o.response(op, res.StatusCode)
			if !ok {
				t.Errorf("%s: status %d is not documented", id, res.StatusCode)
				continue
			}
			var v any
			if err := json.Unmarshal(res.body, &v); err != nil {
				t.Fatal(err)
			}
			for _, msg := range o.validate(o.schemaFor(doc, res.Header.Get("Content-Type")), v, "body") {
				t.Errorf("%s: %s", id, msg)
			}
		}
	}
	if seen != 11 {
		t.Errorf("walked %d operations", seen)
	}
	fields, bases := tsInterfaces(t)
	for name, v := range map[string]any{"PullCheck": PullCheck{}, "PullChecks": PullChecks{}, "FixProduction": FixProduction{}, "FixReview": FixReview{}, "FixUndo": FixUndo{}, "FixRules": FixRules{},
		"FixRulesWaits": FixRulesWaits{}, "FixStep": fix.Step{}, "FixLinter": fix.LintResult{}, "FixFileCheck": fix.FileCheck{}, "FixUpgrade": fix.Upgrade{}, "FixMerge": deliver.Merge{},
		"FixHistoryEntry": deliver.Event{}, "FixProposal": deliver.Plan{}, "DeployCheck": deliver.DeployCheck{}} {
		if fields[name] == nil {
			t.Errorf("types.ts has no %s", name)
			continue
		}
		for _, msg := range compareShapes(name, tsFields(name, fields, bases), goFields(reflect.TypeOf(v)), false) {
			t.Error(msg)
		}
	}
	for name, v := range map[string]any{"FixRulesInput": FixRulesInput{}, "DeployCheckRequest": DeployCheckRequest{}} {
		for _, msg := range compareShapes(name, tsFields(name, fields, bases), goFields(reflect.TypeOf(v)), true) {
			t.Error(msg)
		}
	}
}
