// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"strings"
	"testing"
)

// TestModels_LocalProvidersDoNotClaimAKey: a provider that runs on this
// computer needs no key. It must not be reported as having one
// (key_configured was true for ollama, vllm and llama.cpp); key_source
// "not_needed" says what is true instead.
func TestModels_LocalProvidersDoNotClaimAKey(t *testing.T) {
	e := newTestEnv(t)
	var ms ModelSettings
	e.get("/api/v1/settings/models").json(t, &ms)
	seen := map[string]ProviderInfo{}
	for _, p := range ms.Providers {
		seen[p.ID] = p
	}
	for _, id := range []string{"ollama", "vllm", "llamacpp"} {
		p, ok := seen[id]
		if !ok {
			t.Fatalf("%s missing: %+v", id, ms.Providers)
		}
		if p.KeyConfigured || p.KeySource != "not_needed" {
			t.Errorf("%s: %+v", id, p)
		}
	}
	a := seen["anthropic"]
	if a.KeyConfigured || a.KeySource != "none" {
		t.Errorf("anthropic without a key: %+v", a)
	}
	// With a key in the environment it is stored and ready.
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-test-"+strings.Repeat("x", 40))
	e.get("/api/v1/settings/models").json(t, &ms)
	for _, p := range ms.Providers {
		if p.ID == "anthropic" && (!p.KeyConfigured || p.KeySource != "env") {
			t.Errorf("anthropic with a key: %+v", p)
		}
	}
}

// TestStatus_ModelReasonLeadsWithPlainWords: the reason shown when no model
// is connected says what to do in plain words first; the terminal command
// comes after, never as the only guidance.
func TestStatus_ModelReasonLeadsWithPlainWords(t *testing.T) {
	e := newTestEnv(t)
	var st Status
	e.get("/api/v1/status").json(t, &st)
	r := st.Model.Reason
	if st.Model.Connected || r == "" || strings.HasPrefix(r, "kestiro") || strings.Contains(r, "<provider>") ||
		!strings.Contains(r, "Settings") || strings.Index(r, "kestiro models connect") < strings.Index(r, "Settings") {
		t.Fatalf("reason: %q", r)
	}
	// A provider without a key: plain words first, the command second.
	if r := e.send("PUT", "/api/v1/settings/models", map[string]any{"default": "anthropic:claude-opus-5-5"}); r.StatusCode != 200 {
		t.Fatalf("set default: %d %s", r.StatusCode, r.body)
	}
	st = Status{}
	e.get("/api/v1/status").json(t, &st)
	r = st.Model.Reason
	if st.Model.Connected || !strings.HasPrefix(r, "Kestiro has no key for anthropic") || !strings.Contains(r, "kestiro models connect anthropic") {
		t.Fatalf("reason with no key: %q", r)
	}
	// A local default needs no key and is connected.
	if r := e.send("PUT", "/api/v1/settings/models", map[string]any{"default": "ollama:llama3"}); r.StatusCode != 200 {
		t.Fatalf("set local default: %d %s", r.StatusCode, r.body)
	}
	st = Status{}
	e.get("/api/v1/status").json(t, &st)
	if !st.Model.Connected || st.Model.Reason != "" {
		t.Fatalf("local model: %+v", st.Model)
	}
}
