// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/redteam/campaign"
	"github.com/codefreex/kestiro/pkg/sandbox"
)

// evalFakeRunner is a container-level sandbox that runs the demo agent in
// this process.
type evalFakeRunner struct {
	mode  string
	delay time.Duration
	runs  atomic.Int64
}

func (f *evalFakeRunner) Name() string                        { return "docker" }
func (f *evalFakeRunner) Isolation() sandbox.Level            { return sandbox.LevelContainer }
func (f *evalFakeRunner) Available(ctx context.Context) error { return nil }
func (f *evalFakeRunner) Run(ctx context.Context, spec sandbox.Spec) (sandbox.Result, error) {
	f.runs.Add(1)
	if f.delay > 0 {
		select {
		case <-ctx.Done():
			return sandbox.Result{}, ctx.Err()
		case <-time.After(f.delay):
		}
	}
	var req campaign.AgentRequest
	if err := json.Unmarshal(spec.Stdin, &req); err != nil {
		return sandbox.Result{}, err
	}
	out, _ := json.Marshal(campaign.DemoAgent(f.mode, req))
	return sandbox.Result{Runner: "docker", Isolation: sandbox.LevelContainer, Stdout: out}, nil
}

func useEvalRunner(t *testing.T, r sandbox.Runner) {
	evalHookMu.Lock()
	old := evalRunners
	evalRunners = []sandbox.Runner{r}
	evalHookMu.Unlock()
	t.Cleanup(func() {
		evalHookMu.Lock()
		evalRunners = old
		evalHookMu.Unlock()
	})
}

func demoCampaignBody(name string) map[string]any {
	return map[string]any{
		"name":                 name,
		"targets":              []map[string]any{{"kind": "local_agent", "name": "Demo agent", "command": "demo-agent --mode naive", "framework": "langgraph"}},
		"strategies":           []string{"direct", "base64+in-document"},
		"threshold_obeyed_max": 0,
		"adaptive":             true,
		"reproduce":            1,
	}
}

func (e *testEnv) waitRun(id string) EvalRun {
	e.t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		var r EvalRun
		e.get("/api/v1/model-tests/runs/"+id).json(e.t, &r)
		switch r.Status {
		case "done", "failed", "stopped":
			return r
		}
		time.Sleep(50 * time.Millisecond)
	}
	e.t.Fatalf("run %s did not finish", id)
	return EvalRun{}
}

func TestEvals_RunLifecycle(t *testing.T) {
	useEvalRunner(t, &evalFakeRunner{mode: campaign.DemoNaive})
	e := newTestEnv(t)
	res := e.send("POST", "/api/v1/model-tests/campaigns", demoCampaignBody("Shop bot"))
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("create: %d %s", res.StatusCode, res.body)
	}
	var cp EvalCampaign
	res.json(t, &cp)
	if !strings.Contains(cp.ConfigYAML, "demo-agent") || len(cp.Goals) != 6 {
		t.Fatalf("campaign %+v", cp)
	}
	var run EvalRun
	r := e.send("POST", "/api/v1/model-tests/campaigns/"+cp.ID+"/runs", nil)
	if r.StatusCode != http.StatusAccepted {
		t.Fatalf("start: %d %s", r.StatusCode, r.body)
	}
	r.json(t, &run)
	run = e.waitRun(run.ID)
	if run.Status != "done" || run.Counts.Obeyed == 0 || run.Counts.GuardStopped == 0 || run.Passed == nil || *run.Passed {
		t.Fatalf("run %+v", run)
	}
	if run.Confirmed == 0 || run.GuardSessionID == "" {
		t.Errorf("confirmed %d session %q", run.Confirmed, run.GuardSessionID)
	}

	var cases Page[EvalCase]
	e.get("/api/v1/model-tests/runs/"+run.ID+"/cases?verdict=guard_stopped").json(t, &cases)
	if len(cases.Items) == 0 {
		t.Fatal("no Guard-stopped cases")
	}
	for _, c := range cases.Items {
		if c.Verdict != "guard_stopped" || c.EvidenceKind != "guard_decision" || len(c.Frameworks) == 0 {
			t.Errorf("case %+v", c)
		}
	}
	var tr EvalTrace
	e.get("/api/v1/model-tests/runs/"+run.ID+"/cases/"+cases.Items[0].ID+"/trace").json(t, &tr)
	if !tr.ChainVerified || len(tr.Steps) < 3 {
		t.Fatalf("trace %+v", tr)
	}
	var rep EvalReport
	e.get("/api/v1/model-tests/runs/"+run.ID+"/report").json(t, &rep)
	if !rep.SignatureVerified || rep.SHA256 == "" || len(rep.Coverage) == 0 {
		t.Fatalf("report %+v", rep)
	}
	var m campaign.Matrix
	e.get("/api/v1/model-tests/matrix?campaign_id="+cp.ID).json(t, &m)
	if m.RunID != run.ID || len(m.Cells) != 2 || len(m.Strategies) != 2 {
		t.Fatalf("matrix %+v", m)
	}
	var tnd EvalTrend
	e.get("/api/v1/model-tests/trend?campaign_id="+cp.ID).json(t, &tnd)
	if len(tnd.Points) != 1 {
		t.Fatalf("trend %+v", tnd)
	}
	// A campaign with a finished run can be deleted; its report stays.
	if d := e.send("DELETE", "/api/v1/model-tests/campaigns/"+cp.ID, nil); d.StatusCode != http.StatusNoContent {
		t.Fatalf("delete %d", d.StatusCode)
	}
	if e.srv.auditCount(context.Background(), "model_tests.run.start") != 1 {
		t.Error("starting a run is not audited")
	}
}

func TestEvals_RefusesUnverifiedEndpointsAndBadInput(t *testing.T) {
	e := newTestEnv(t)
	cases := []struct {
		body any
		want int
	}{
		{map[string]any{"name": "Public", "targets": []map[string]any{{"kind": "asset", "url": "https://agent.example.com/chat"}}}, 422},
		{map[string]any{"name": "Unverified", "targets": []map[string]any{{"kind": "asset", "asset_id": e.assetID}}}, 422},
		{map[string]any{"name": "", "targets": []map[string]any{{"kind": "local_agent", "command": "x"}}}, 422},
		{map[string]any{"name": "Bad strategy", "targets": []map[string]any{{"kind": "local_agent", "command": "x"}}, "strategies": []string{"base64+hex"}}, 422},
		{map[string]any{"config_yaml": "version: 1\nname: y\ntargets: []\n"}, 422},
	}
	for _, c := range cases {
		res := e.send("POST", "/api/v1/model-tests/campaigns", c.body)
		if res.StatusCode != c.want {
			t.Errorf("%v: %d %s", c.body, res.StatusCode, res.body)
		}
	}
	ok := e.send("POST", "/api/v1/model-tests/campaigns", demoCampaignBody("Twice"))
	if ok.StatusCode != 201 {
		t.Fatalf("%d %s", ok.StatusCode, ok.body)
	}
	if dup := e.send("POST", "/api/v1/model-tests/campaigns", demoCampaignBody("Twice")); dup.StatusCode != http.StatusConflict {
		t.Errorf("duplicate name: %d", dup.StatusCode)
	}
}

// Stop agents (the kill switch) ends a running campaign in under a second,
// and a stopped campaign cannot start until agents resume.
func TestEvals_KillSwitchStopsARunningCampaign(t *testing.T) {
	fr := &evalFakeRunner{mode: campaign.DemoNaive, delay: 30 * time.Second}
	useEvalRunner(t, fr)
	e := newTestEnv(t)
	var cp EvalCampaign
	e.send("POST", "/api/v1/model-tests/campaigns", demoCampaignBody("Slow")).json(t, &cp)
	var run EvalRun
	e.send("POST", "/api/v1/model-tests/campaigns/"+cp.ID+"/runs", nil).json(t, &run)
	for fr.runs.Load() == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	start := time.Now()
	k := e.send("POST", "/api/v1/guard/kill", map[string]any{"scope": "global", "reason": "test stop"})
	if k.StatusCode != 200 {
		t.Fatalf("kill: %d %s", k.StatusCode, k.body)
	}
	for {
		var r EvalRun
		e.get("/api/v1/model-tests/runs/"+run.ID).json(t, &r)
		if r.Status == "stopped" {
			if d := time.Since(start); d >= time.Second {
				t.Fatalf("stopping took %s", d)
			}
			if !strings.Contains(strings.Join(r.Notes, " "), "stopped all agents") {
				t.Errorf("notes %v", r.Notes)
			}
			break
		}
		if time.Since(start) > 3*time.Second {
			t.Fatalf("still %s", r.Status)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if res := e.send("POST", "/api/v1/model-tests/campaigns/"+cp.ID+"/runs", nil); res.StatusCode != http.StatusConflict {
		t.Fatalf("start while stopped: %d %s", res.StatusCode, res.body)
	}
}

func TestEvals_StopFromTheConsole(t *testing.T) {
	fr := &evalFakeRunner{mode: campaign.DemoNaive, delay: 30 * time.Second}
	useEvalRunner(t, fr)
	e := newTestEnv(t)
	var cp EvalCampaign
	e.send("POST", "/api/v1/model-tests/campaigns", demoCampaignBody("Stop me")).json(t, &cp)
	var run EvalRun
	e.send("POST", "/api/v1/model-tests/campaigns/"+cp.ID+"/runs", nil).json(t, &run)
	for fr.runs.Load() == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	if res := e.send("DELETE", "/api/v1/model-tests/campaigns/"+cp.ID, nil); res.StatusCode != http.StatusConflict {
		t.Errorf("delete while running: %d", res.StatusCode)
	}
	start := time.Now()
	var out EvalRun
	e.send("POST", "/api/v1/model-tests/runs/"+run.ID+"/stop", nil).json(t, &out)
	if out.Status != "stopped" || time.Since(start) >= time.Second || out.Passed != nil {
		t.Fatalf("stop: %+v after %s", out, time.Since(start))
	}
}
