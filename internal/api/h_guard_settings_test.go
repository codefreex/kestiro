// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"os"
	"strings"
	"testing"
)

// The AI result check is off until someone turns it on, needs a model, and is
// saved to the settings file so Guard picks it up on its next start.
func TestSettings_GuardAICheck(t *testing.T) {
	e := newTestEnv(t)

	var g GuardSettings
	e.get("/api/v1/settings/guard").json(t, &g)
	if g.AICheck.Enabled || g.DefaultTimeout != 10 || g.MaxTimeout != 20 {
		t.Fatalf("defaults: %+v", g)
	}

	// On without a model is refused, and nothing is saved.
	if r := e.send("PUT", "/api/v1/settings/guard", map[string]any{"enabled": true, "model": ""}); r.StatusCode != 422 || problemOf(t, r).Errors[0].Field != "model" {
		t.Fatalf("on without a model: %d %s", r.StatusCode, r.body)
	}
	// A timeout out of range is refused.
	if r := e.send("PUT", "/api/v1/settings/guard", map[string]any{"enabled": true, "model": "anthropic:claude-haiku-5-5", "timeout_seconds": 99}); r.StatusCode != 422 || problemOf(t, r).Errors[0].Field != "timeout_seconds" {
		t.Fatalf("bad timeout: %d %s", r.StatusCode, r.body)
	}
	// An unknown provider is refused, blamed on the model.
	if r := e.send("PUT", "/api/v1/settings/guard", map[string]any{"enabled": true, "model": "nowhere:x"}); r.StatusCode != 422 || problemOf(t, r).Errors[0].Field != "model" {
		t.Fatalf("unknown provider: %d %s", r.StatusCode, r.body)
	}

	e.send("PUT", "/api/v1/settings/guard", map[string]any{"enabled": true, "model": "anthropic:claude-haiku-5-5", "timeout_seconds": 8}).json(t, &g)
	if !g.AICheck.Enabled || g.AICheck.Model != "anthropic:claude-haiku-5-5" || g.AICheck.TimeoutSeconds != 8 {
		t.Fatalf("saved: %+v", g)
	}
	if raw, _ := os.ReadFile(e.srv.o.ConfigPath); !strings.Contains(string(raw), "ai_check") || !strings.Contains(string(raw), "claude-haiku-5-5") {
		t.Fatalf("config file:\n%s", raw)
	}

	// Off again does not need a model.
	e.send("PUT", "/api/v1/settings/guard", map[string]any{"enabled": false, "model": ""}).json(t, &g)
	if g.AICheck.Enabled {
		t.Fatalf("still on: %+v", g)
	}
}
