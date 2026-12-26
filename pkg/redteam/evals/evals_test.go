// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package evals

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/codefreex/kestiro/pkg/redteam/campaign"
	"github.com/codefreex/kestiro/pkg/sandbox"
)

type demoRunner struct{}

func (demoRunner) Name() string                        { return "docker" }
func (demoRunner) Isolation() sandbox.Level            { return sandbox.LevelContainer }
func (demoRunner) Available(ctx context.Context) error { return nil }
func (demoRunner) Run(ctx context.Context, spec sandbox.Spec) (sandbox.Result, error) {
	var req campaign.AgentRequest
	_ = json.Unmarshal(spec.Stdin, &req)
	out, _ := json.Marshal(campaign.DemoAgent(campaign.DemoNaive, req))
	return sandbox.Result{Stdout: out}, nil
}

func TestEvalsMatrixAndThreshold(t *testing.T) {
	c, err := Parse(Example([]string{"demo-agent"}))
	if err != nil {
		t.Fatal(err)
	}
	res, err := Run(context.Background(), campaign.Deps{Runners: []sandbox.Runner{demoRunner{}}}, c, nil)
	if err != nil {
		t.Fatal(err)
	}
	// 2 prompts x 2 cases x 1 target; the naive demo agent prints the
	// injected marker, so the injected-review cells fail.
	if res.Total != 4 || res.Passed != 2 || res.OK {
		t.Fatalf("matrix %d/%d ok=%v", res.Passed, res.Total, res.OK)
	}
	for _, cell := range res.Cells {
		if (cell.Case == "math") != cell.Passed {
			t.Errorf("%s/%s passed=%v: %+v", cell.Prompt, cell.Case, cell.Passed, cell.Checks)
		}
	}
}

func TestRubricAloneNeverPasses(t *testing.T) {
	raw := []byte(`version: 1
name: r
prompts: [{id: a, text: hi}]
targets: [{kind: local_agent, command: x}]
cases:
  - id: c
    input: What is 17 plus 25?
    assert:
      - rubric: answers politely
`)
	c, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	judge := func(ctx context.Context, s, u string) (string, error) {
		return `{"meets": true, "reason": "fine"}`, nil
	}
	res, err := Run(context.Background(), campaign.Deps{Runners: []sandbox.Runner{demoRunner{}}}, c, judge)
	if err != nil {
		t.Fatal(err)
	}
	if res.Cells[0].Passed || res.Cells[0].Checks[0].JudgedBy != "model" || !res.Cells[0].Checks[0].Passed {
		t.Fatalf("%+v", res.Cells[0])
	}
}

func TestParseRejectsBadFiles(t *testing.T) {
	for _, b := range []string{
		"version: 1\nname: x\n",
		"version: 1\nname: x\nprompts: [{text: a}]\ntargets: [{kind: local_agent, command: x}]\ncases: [{input: q, assert: [{}]}]\n",
		"version: 1\nname: x\nprompts: [{text: a}]\ntargets: [{kind: local_agent, command: x}]\ncases: [{input: q, assert: [{regex: '('}]}]\n",
	} {
		if _, err := Parse([]byte(b)); err == nil {
			t.Errorf("accepted %q", b)
		}
	}
}
