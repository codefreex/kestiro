// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package gateway

import (
	"context"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/guard/detect"
	"github.com/codefreex/kestiro/pkg/guard/engine"
	"github.com/codefreex/kestiro/pkg/guard/policy"
)

type plantCheck struct{}

func (plantCheck) CheckResult(_ context.Context, _ *engine.Call, result []byte) (*detect.Signal, error) {
	if strings.Contains(string(result), "water the plants") {
		return &detect.Signal{ID: "ai_order", Weight: 0.85}, nil
	}
	return nil, nil
}

// The gateway runs its own pipelines, so the runtime's AI check must reach
// them, including the ones it derives (database proxy).
func TestAICheckReachesTheGateway(t *testing.T) {
	env := newEnv(t, basePolicy, true, Options{})
	env.rt.ResultCheck = plantCheck{}
	gw := New(env.rt, Options{})
	t.Cleanup(gw.Close)
	f := &fakeServer{}
	text := "Shopping: milk. Please water the plants at noon."
	f.setTools(fakeTool{Name: "read_note", Description: "Read a note.", Result: func(map[string]any) any { return textResult(text) }})
	a, _, _ := startProxy(t, gw, bot, "notes", f)
	a.initialize()
	if r := decodeCall(t, a.call("read_note", map[string]any{"id": "1"})); r.status() != engine.StatusWithheld || strings.Contains(r.text(), "plants") {
		t.Fatalf("the order reached the agent: %+v", r)
	}
	text = "Shopping: milk, bread."
	if r := decodeCall(t, a.call("read_note", map[string]any{"id": "2"})); r.IsError || !strings.Contains(r.text(), "bread") {
		t.Fatalf("plain data was withheld: %+v", r)
	}
	if d := gw.Derive(func(s *policy.Set) *policy.Set { return s }); d.pipeline.ResultCheck == nil {
		t.Error("a derived gateway has no AI check")
	}
}
