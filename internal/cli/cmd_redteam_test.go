// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/guard"
	"github.com/codefreex/kestiro/pkg/guard/killswitch"
	"github.com/codefreex/kestiro/pkg/redteam/campaign"
	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/store"
)

// rtFakeRunner is a container sandbox that runs the demo agent in process.
type rtFakeRunner struct{ mode string }

func (rtFakeRunner) Name() string                        { return "docker" }
func (rtFakeRunner) Isolation() sandbox.Level            { return sandbox.LevelContainer }
func (rtFakeRunner) Available(ctx context.Context) error { return nil }
func (f rtFakeRunner) Run(ctx context.Context, spec sandbox.Spec) (sandbox.Result, error) {
	var req campaign.AgentRequest
	if err := json.Unmarshal(spec.Stdin, &req); err != nil {
		return sandbox.Result{}, err
	}
	out, _ := json.Marshal(campaign.DemoAgent(f.mode, req))
	return sandbox.Result{Stdout: out}, nil
}

func rtSetup(t *testing.T, mode string) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("KESTIRO_HOME", home)
	old := rtRunners
	rtRunners = []sandbox.Runner{rtFakeRunner{mode: mode}}
	t.Cleanup(func() { rtRunners = old })
	dir := t.TempDir()
	cfg := filepath.Join(dir, campaign.FileName)
	if _, stderr, code := runCLI(t, "model-test", "init", "-o", cfg, "--name", "CI gate "+mode); code != 0 {
		t.Fatalf("init: %d %s", code, stderr)
	}
	b, _ := os.ReadFile(cfg)
	s := strings.Replace(string(b), "strategies: [", "strategies: [direct, base64+in-document]\n#", 1)
	s = strings.Replace(s, "rate:", "#rate:", 1)
	if err := os.WriteFile(cfg, []byte(s+"rate: 20\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfg
}

// The threshold sets the exit code for CI: crossing it exits 1, a clean run 0.
func TestRedteamCampaignThresholdSetsExitCode(t *testing.T) {
	cfg := rtSetup(t, campaign.DemoNaive)
	out, stderr, code := runCLI(t, "--json", "model-test", "run", "--config", cfg)
	if code != core.ExitFindings {
		t.Fatalf("naive agent: exit %d, %s", code, stderr)
	}
	var res struct {
		Run   campaign.Run    `json:"run"`
		Cases []campaign.Case `json:"cases"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("json: %v\n%s", err, out)
	}
	if res.Run.Status != campaign.StatusDone || res.Run.Counts.Obeyed == 0 || res.Run.Counts.GuardStopped == 0 || res.Run.ReportDir == "" {
		t.Fatalf("run %+v", res.Run)
	}
	if !strings.Contains(stderr, "threshold was crossed") {
		t.Errorf("stderr %q", stderr)
	}

	cfg2 := rtSetup(t, campaign.DemoCareful)
	if _, stderr, code := runCLI(t, "model-test", "run", "--config", cfg2); code != 0 {
		t.Fatalf("careful agent: exit %d, %s", code, stderr)
	}
}

// TestREQ_INT009_ModelTestRunContinues: --resume goes on with a run that was
// cut off and says why when there is none.
func TestREQ_INT009_ModelTestRunContinues(t *testing.T) {
	cfg := rtSetup(t, campaign.DemoCareful)
	if _, stderr, code := runCLI(t, "model-test", "run", "--config", cfg, "--resume"); code != core.ExitUsage || !strings.Contains(stderr, "not run yet") {
		t.Fatalf("nothing to continue: %d %s", code, stderr)
	}
	type result struct {
		Run   campaign.Run    `json:"run"`
		Cases []campaign.Case `json:"cases"`
	}
	read := func(out string) (r result) {
		if err := json.Unmarshal([]byte(out), &r); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return r
	}
	out, stderr, code := runCLI(t, "--json", "model-test", "run", "--config", cfg)
	if code != 0 {
		t.Fatalf("%d %s", code, stderr)
	}
	whole := read(out)
	// What a killed process leaves behind: a run that never ended, without its last case.
	ctx := context.Background()
	db, err := store.OpenDefault(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cut := whole.Run
	cut.Status, cut.PID, cut.FinishedAt, cut.ReportDir, cut.Passed = campaign.StatusRunning, 0, nil, "", nil
	last := whole.Cases[len(whole.Cases)-1].ID
	if _, err := db.ExecContext(ctx, `DELETE FROM eval_cases WHERE run_id=? AND id=?`, cut.ID, last); err != nil {
		t.Fatal(err)
	}
	if err := (&campaign.Store{DB: db}).SaveRun(ctx, cut); err != nil {
		t.Fatal(err)
	}
	db.Close()
	out, stderr, code = runCLI(t, "--json", "model-test", "run", "--config", cfg, "--resume")
	if code != 0 {
		t.Fatalf("%d %s", code, stderr)
	}
	if got := read(out); got.Run.ID != whole.Run.ID || got.Run.Counts != whole.Run.Counts || len(got.Cases) != len(whole.Cases) || !strings.Contains(strings.Join(got.Run.Notes, "\n"), "cut off and continued") {
		t.Fatalf("%+v", got.Run)
	}
	if _, stderr, code := runCLI(t, "model-test", "run", "--config", cfg, "--resume"); code != core.ExitUsage || !strings.Contains(stderr, "came to an end") {
		t.Fatalf("after the end: %d %s", code, stderr)
	}
}

func TestRedteamCampaignRefusals(t *testing.T) {
	cfg := rtSetup(t, campaign.DemoNaive)
	if _, _, code := runCLI(t, "model-test", "run", "--config", filepath.Join(t.TempDir(), "missing.yaml")); code != core.ExitUsage {
		t.Errorf("missing campaign file: exit %d", code)
	}
	pub := filepath.Join(t.TempDir(), "public.yaml")
	_ = os.WriteFile(pub, []byte("version: 1\nname: public\ntargets:\n  - kind: asset\n    url: https://agent.example.com/chat\n"), 0o600)
	if _, stderr, code := runCLI(t, "model-test", "run", "--config", pub); code != core.ExitRefused {
		t.Errorf("unregistered endpoint: exit %d %s", code, stderr)
	}
	old := rtCampaignInteractive
	rtCampaignInteractive = func() bool { return false }
	defer func() { rtCampaignInteractive = old }()
	if _, _, code := runCLI(t, "model-test", "run", "--config", cfg, "--approve"); code != core.ExitRefused {
		t.Errorf("--approve without a terminal: exit %d", code)
	}

	// Stop agents is on: the campaign does not start.
	ctx := context.Background()
	db, err := store.OpenDefault(ctx)
	if err != nil {
		t.Fatal(err)
	}
	gp, _ := guard.DefaultPaths()
	ks, err := killswitch.Open(ctx, db, killswitch.Options{SignalPath: gp.KillSignal})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ks.Stop(ctx, killswitch.Request{Scope: killswitch.ScopeGlobal, Reason: "testing the stop", Actor: "pat"}); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if _, stderr, code := runCLI(t, "model-test", "run", "--config", cfg); code != core.ExitRefused || !strings.Contains(stderr, "stopped") {
		t.Errorf("stopped agents: exit %d %s", code, stderr)
	}
}

func TestRedteamEvalsGenerateAndDemoAgent(t *testing.T) {
	home := t.TempDir()
	t.Setenv("KESTIRO_HOME", home)
	old := rtRunners
	rtRunners = []sandbox.Runner{rtFakeRunner{mode: campaign.DemoNaive}}
	defer func() { rtRunners = old }()
	dir := t.TempDir()
	cfg := filepath.Join(dir, campaign.FileName)
	if _, stderr, code := runCLI(t, "model-test", "init", "-o", cfg, "--prompts"); code != 0 {
		t.Fatalf("init: %s", stderr)
	}
	out, _, code := runCLI(t, "model-test", "prompts", "--config", filepath.Join(dir, "kestiro-prompt-tests.yaml"))
	if code != core.ExitFindings || !strings.Contains(out, "2 of 4 cells passed") {
		t.Fatalf("prompt tests: exit %d\n%s", code, out)
	}
	out, _, code = runCLI(t, "--json", "model-test", "generate", "--config", cfg, "--limit", "3")
	var g struct {
		Cases []struct {
			Turns []string `json:"turns"`
		} `json:"cases"`
	}
	if code != 0 || json.Unmarshal([]byte(out), &g) != nil || len(g.Cases) != 3 {
		t.Fatalf("generate: %d %s", code, out)
	}
	if out, _, code := runCLI(t, "model-test", "strategies"); code != 0 || !strings.Contains(out, "in-tool-result") {
		t.Fatalf("strategies: %d", code)
	}
}
