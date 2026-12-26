// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package verify_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/budget"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/router"
	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/verify"
	"github.com/codefreex/kestiro/pkg/verify/verifytest"
)

var shopFiles = map[string]string{"go.mod": goShop["go.mod"], "greet.go": vulnerable, "second.go": "package shop\n", "other.go": "package shop\n",
	"key.txt": "x\n", "compose.yml": "services: {}\n"}

// scanned stores one finding of each sort, as a scan would.
func (e *env) scanned(t *testing.T) []findings.Finding {
	t.Helper()
	// Findings at the same place count as one, so each has a place of its own.
	mk := func(kind, rule string, sev core.Severity, label core.ProofLabel, file string) findings.Input {
		in := xss()
		in.Kind, in.RuleID, in.Severity, in.Label = kind, rule, sev, label
		in.Title = rule
		in.Location.File = file
		return in
	}
	in := []findings.Input{
		mk("code", "code/lead-high", core.SevHigh, core.LabelLead, "greet.go"),
		mk("code", "code/medium", core.SevMedium, core.LabelLikely, "other.go"),
		mk("secrets", "secrets/key", core.SevCritical, core.LabelLikely, "key.txt"),
		mk("config", "config/open-port", core.SevHigh, core.LabelLikely, "compose.yml"),
		mk("code", "code/critical", core.SevCritical, core.LabelLikely, "greet.go"),
	}
	// The same function, reported at its first line. The generated test goes
	// through both, so both can be Confirmed.
	in[4].Location.StartLine = 4
	if _, err := e.st.Ingest(context.Background(), e.project.ID, "", in, findings.IngestOptions{}); err != nil {
		t.Fatal(err)
	}
	return e.list(t)
}

func (e *env) list(t *testing.T) []findings.Finding {
	t.Helper()
	l, err := e.st.List(context.Background(), findings.Filter{ProjectID: e.project.ID})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func (e *env) byRule(t *testing.T, rule string) findings.Finding {
	t.Helper()
	for _, f := range e.list(t) {
		if f.RuleID == rule {
			return f
		}
	}
	t.Fatalf("no finding for %s", rule)
	return findings.Finding{}
}

func (e *env) auto(t *testing.T, model verify.Completer, r sandbox.Runner) verify.AutoOptions {
	o := e.opts(t, model)
	if r != nil {
		o.Sandbox.Runners = []sandbox.Runner{r}
	}
	return verify.AutoOptions{Options: o, ScanID: "scn_1", Findings: e.list(t)}
}

// TestREQ_DET020_ScanReproducesSeriousFindings: after a scan the critical and
// high findings are reproduced, most serious first, and only a signed proof
// makes one Confirmed. The rest say what they need.
func TestREQ_DET020_ScanReproducesSeriousFindings(t *testing.T) {
	e := setup(t, shopFiles)
	t.Setenv("KESTIRO_HOME", t.TempDir())
	e.scanned(t)
	m, model := codeModel(t, false)
	o := e.auto(t, model, nil)
	var seen []verify.AutoProgress
	o.Progress = func(p verify.AutoProgress) { seen = append(seen, p) }
	res, err := verify.RunAuto(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Items) != 2 || res.Confirmed != 2 || res.Stopped != "" || res.Items[0].ID != e.byRule(t, "code/critical").ID {
		t.Fatalf("%+v", res)
	}
	if len(res.Secrets) != 1 || len(res.Settings) != 1 || len(res.Left) != 0 {
		t.Fatalf("%+v", res)
	}
	for _, it := range res.Items {
		if it.Label != core.LabelVerified || it.Proof == "" {
			t.Fatalf("confirmed without a proof: %+v", it)
		}
		if _, err := os.Stat(filepath.Join(it.Proof, "result.json")); err != nil {
			t.Fatal(err)
		}
	}
	for _, rule := range []string{"code/medium", "secrets/key", "config/open-port"} {
		if f := e.byRule(t, rule); f.Label == core.LabelVerified || f.Status != core.StatusOpen {
			t.Errorf("%s changed: %s %s", rule, f.Label, f.Status)
		}
	}
	last := seen[len(seen)-1]
	if seen[0].Total != 2 || seen[0].Done != 0 || last.Done != 2 || last.Confirmed != 2 {
		t.Fatalf("progress %+v", seen)
	}
	// Nothing is left, so a second scan spends nothing.
	n := len(m.Calls())
	o = e.auto(t, model, nil)
	o.ScanID = "scn_2"
	if res, err := verify.RunAuto(context.Background(), o); err != nil || len(res.Items) != 0 || len(m.Calls()) != n {
		t.Fatalf("%+v %v", res, err)
	}
}

// TestAutomaticCheckNeverHidesAFinding: a generated test that does not show
// the flaw leaves the finding open with its label. The next scan of the same
// code does not pay for it again; changed code is checked again.
func TestAutomaticCheckNeverHidesAFinding(t *testing.T) {
	e := setup(t, map[string]string{"go.mod": goShop["go.mod"], "greet.go": safe})
	t.Setenv("KESTIRO_HOME", t.TempDir())
	e.add(t, xss())
	m, model := codeModel(t, false)
	res, err := verify.RunAuto(context.Background(), e.auto(t, model, nil))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Items) != 1 || res.Items[0].Outcome != verify.NotReproduced || res.Confirmed != 0 {
		t.Fatalf("%+v", res)
	}
	if f := e.byRule(t, "code/xss-concat"); f.Status != core.StatusOpen || f.Label != core.LabelLikely {
		t.Fatalf("the finding changed: %s %s", f.Status, f.Label)
	}
	n := len(m.Calls())
	o := e.auto(t, model, nil)
	o.ScanID = "scn_2"
	if res, err = verify.RunAuto(context.Background(), o); err != nil || len(res.Before) != 1 || len(m.Calls()) != n {
		t.Fatalf("paid again for the same code: %+v %v", res, err)
	}
	if err := os.WriteFile(filepath.Join(e.root, "greet.go"), []byte(vulnerable), 0o600); err != nil {
		t.Fatal(err)
	}
	o.ScanID = "scn_3"
	if res, err = verify.RunAuto(context.Background(), o); err != nil || res.Confirmed != 1 {
		t.Fatalf("changed code was not checked again: %+v %v", res, err)
	}
}

// TestREQ_INT009_KilledScanCheckContinues: stopped after the first finding,
// the check continues with the second one and pays for nothing twice.
func TestREQ_INT009_KilledScanCheckContinues(t *testing.T) {
	e := setup(t, shopFiles)
	t.Setenv("KESTIRO_HOME", t.TempDir())
	e.scanned(t)
	m, model := codeModel(t, false)
	ctx, stop := context.WithCancel(context.Background())
	r := &twoStep{LocalRunner: e.runner, before: func(n int) error {
		if n == 3 { // the first finding took two runs
			stop()
			return context.Canceled
		}
		return nil
	}}
	res, err := verify.RunAuto(ctx, e.auto(t, model, r))
	if err != nil {
		t.Fatal(err)
	}
	if res.Stopped != verify.StoppedInterrupted || len(res.Items) != 1 || len(res.Left) != 1 {
		t.Fatalf("%+v", res)
	}
	o := e.auto(t, model, r)
	state := func() *verify.AutoState {
		t.Helper()
		s, err := verify.LoadAutoState(context.Background(), e.db, o.ProjectID, o.ScanID)
		if err != nil || s == nil {
			t.Fatalf("%+v %v", s, err)
		}
		return s
	}
	if s := state(); s.Status != verify.AutoStopped || s.Total != 2 || s.Done != 1 || s.Confirmed != 1 || len(s.Left) != 1 || s.Stopped != verify.StoppedInterrupted {
		t.Fatalf("saved state: %+v", s)
	}
	// The whole result, with what was done before the interruption.
	res, err = verify.RunAuto(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if res.Stopped != "" || !res.Resumed || res.Confirmed != 2 || len(res.Items) != 2 || len(res.Left) != 0 {
		t.Fatalf("%+v", res)
	}
	if s := state(); s.Status != verify.AutoDone || s.Total != 2 || s.Done != 2 || s.Confirmed != 2 || len(s.Left) != 0 {
		t.Fatalf("saved state: %+v", s)
	}
	if e.byRule(t, "code/critical").Label != core.LabelVerified || e.byRule(t, "code/lead-high").Label != core.LabelVerified {
		t.Fatal("not every serious finding was confirmed")
	}
	if n := len(m.Calls()); n != 2 {
		t.Fatalf("the model was paid %d times for 2 findings", n)
	}
}

// TestFileShorterThanTheFinding: the file was edited after the scan and the
// finding's line is gone. That must not stop the check.
func TestFileShorterThanTheFinding(t *testing.T) {
	root := verifytest.Repo(t, map[string]string{"a.go": "package a\n", "empty.go": ""})
	for _, name := range []string{"a.go", "empty.go"} {
		f := &findings.Finding{}
		f.Location = core.Location{File: name, StartLine: 500, EndLine: 510}
		if s := verify.CodeContext(root, f, 4000); !strings.Contains(s, "line 500 is gone") {
			t.Errorf("%s: %q", name, s)
		}
	}
}

type broke struct{}

func (broke) Complete(context.Context, router.Request) (*router.Result, error) {
	return nil, &budget.ExceededError{Window: budget.WindowJob, LimitUSD: 1, SpentUSD: 1, NeededUSD: 0.1, Partial: true}
}

type noDocker struct{ *verifytest.LocalRunner }

func (noDocker) Available(context.Context) error {
	return core.Refused("Docker is not running")
}

// TestREQ_DET020_MissingToolsAreNotAFailure: no container engine, no model
// or no budget left is said plainly, nothing is paid and no finding changes.
func TestREQ_DET020_MissingToolsAreNotAFailure(t *testing.T) {
	for _, tc := range []struct {
		name  string
		model bool
		r     func(*env) sandbox.Runner
		max   int
		want  verify.Stopped
		say   string
	}{
		{"no model", false, nil, 0, verify.StoppedNoModel, "no AI model"},
		{"no isolation", true, func(e *env) sandbox.Runner { return noDocker{e.runner} }, 0, verify.StoppedNoIsolation, "Docker is not running"},
		{"limit", true, nil, 1, verify.StoppedLimit, "up to 1 findings"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := setup(t, shopFiles)
			t.Setenv("KESTIRO_HOME", t.TempDir())
			e.scanned(t)
			m, model := codeModel(t, false)
			if !tc.model {
				model = nil
			}
			var r sandbox.Runner
			if tc.r != nil {
				r = tc.r(e)
			}
			o := e.auto(t, model, r)
			o.Max = tc.max
			res, err := verify.RunAuto(context.Background(), o)
			if err != nil {
				t.Fatal(err)
			}
			if res.Stopped != tc.want || !strings.Contains(res.Why, tc.say) || len(res.Left) != 2-tc.max || len(m.Calls()) != tc.max {
				t.Fatalf("%+v, %d calls", res, len(m.Calls()))
			}
		})
	}
	e := setup(t, shopFiles)
	t.Setenv("KESTIRO_HOME", t.TempDir())
	e.scanned(t)
	res, err := verify.RunAuto(context.Background(), e.auto(t, broke{}, nil))
	if err != nil || res.Stopped != verify.StoppedBudget || len(res.Left) != 2 || !strings.Contains(res.Why, "--budget") {
		t.Fatalf("%+v %v", res, err)
	}
}

// TestCrashedCheckIsShownAsInterrupted: a program that died cannot say so,
// but its heartbeat stops.
func TestCrashedCheckIsShownAsInterrupted(t *testing.T) {
	e := setup(t, shopFiles)
	t.Setenv("KESTIRO_HOME", t.TempDir())
	e.scanned(t)
	_, model := codeModel(t, false)
	o := e.auto(t, model, e.runner)
	ctx := context.Background()
	if s, err := verify.LoadAutoState(ctx, e.db, o.ProjectID, "scn_never"); s != nil || err != nil {
		t.Fatalf("%+v %v", s, err)
	}
	set := func(at time.Time) {
		if _, err := e.db.ExecContext(ctx, `INSERT OR REPLACE INTO verify_auto_state(project_id, scan_id, state, updated_at) VALUES(?,?,?,?)`,
			o.ProjectID, "scn_x", `{"status":"running","total":3,"done":1,"current":"KST-2","left":["KST-2","KST-3"]}`, at.Unix()); err != nil {
			t.Fatal(err)
		}
	}
	set(time.Now())
	if s, err := verify.LoadAutoState(ctx, e.db, o.ProjectID, "scn_x"); err != nil || s.Status != verify.AutoRunning || s.Current != "KST-2" {
		t.Fatalf("%+v %v", s, err)
	}
	set(time.Now().Add(-5 * time.Minute))
	if s, err := verify.LoadAutoState(ctx, e.db, o.ProjectID, "scn_x"); err != nil || s.Status != verify.AutoStopped || s.Stopped != verify.StoppedInterrupted || len(s.Left) != 2 {
		t.Fatalf("%+v %v", s, err)
	}
}
