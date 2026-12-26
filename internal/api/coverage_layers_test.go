// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/guard/policy"
	"github.com/codefreex/kestiro/pkg/guard/recorder"
	"github.com/codefreex/kestiro/pkg/hooks"
)

func domainState(t *testing.T, e *testEnv, key string) string {
	t.Helper()
	var cov Coverage
	e.get("/api/v1/coverage").json(t, &cov)
	n := 0
	for _, v := range cov.Summary {
		n += v
	}
	if n != 12 {
		t.Fatalf("summary does not add up to the 12 areas: %+v", cov.Summary)
	}
	for _, d := range cov.Domains {
		if d.Key == key {
			return d.State
		}
	}
	t.Fatalf("no area %s", key)
	return ""
}

func controlsIn(t *testing.T, e *testEnv, domain string) []Control {
	t.Helper()
	var page Page[Control]
	e.get("/api/v1/coverage/controls?domain="+domain).json(t, &page)
	return page.Items
}

func signLocalPolicyEnforcing(t *testing.T, e *testEnv) {
	t.Helper()
	var p Policy
	e.get("/api/v1/guard/policies/local").json(t, &p)
	enforcing := strings.Replace(p.YAML, "mode: monitor", "mode: enforce", 1)
	r := e.send("PUT", "/api/v1/guard/policies/local", map[string]any{"yaml": enforcing, "base_version": p.Version, "reason": "go live"})
	if r.StatusCode != 200 {
		t.Fatalf("save: %d %s", r.StatusCode, r.body)
	}
	r.json(t, &p)
	e.send("POST", "/api/v1/guard/policies/local/sign", map[string]any{"version": p.Version}).json(t, &p)
	if !p.Signed || p.EffectiveMode != "enforce" {
		t.Fatalf("signed: %+v", p.PolicySummary)
	}
}

// TestCoverage_FromRunningLayers: the coverage map comes from what Kestiro
// really runs, not from the controls file alone. A declared "Kestiro Guard:
// owned" does not make AI agents protected while Guard only watches; it
// becomes "Kestiro can act" once a signed policy enforces; Recovery
// recording a data store and a finished scan count too.
func TestCoverage_FromRunningLayers(t *testing.T) {
	e := newTestEnv(t)

	// Guard only watches billing-bot: the policy is not signed.
	if st := domainState(t, e, "ai_agents"); st != "monitored" {
		t.Fatalf("ai_agents with Guard watching = %s", st)
	}
	cs := controlsIn(t, e, "ai_agents")
	if len(cs) != 1 || cs[0].Name != "Kestiro Guard" || cs[0].Vendor != "kestiro" || cs[0].State != "monitored" ||
		!strings.Contains(cs[0].Detail, "monitor mode") || !strings.Contains(cs[0].Detail, "1 agent") {
		t.Fatalf("ai_agents controls = %+v", cs)
	}
	// The finished scan: code is monitored by a running layer the file does not name.
	if st := domainState(t, e, "code_supply_chain"); st != "monitored" {
		t.Fatalf("code with a finished scan = %s", st)
	}
	cs = controlsIn(t, e, "code_supply_chain")
	if len(cs) != 1 || cs[0].Kind != "kestiro" || cs[0].Name != "Kestiro scans" || cs[0].Health != "healthy" {
		t.Fatalf("code controls = %+v", cs)
	}
	// Nothing records a data store yet.
	if st := domainState(t, e, "data_saas"); st != "not_covered" {
		t.Fatalf("data with no recording = %s", st)
	}

	// A signed enforcing policy: Guard can act on the agent.
	signLocalPolicyEnforcing(t, e)
	if st := domainState(t, e, "ai_agents"); st != "can_act" {
		t.Fatalf("ai_agents with Guard enforcing = %s", st)
	}
	cs = controlsIn(t, e, "ai_agents")
	if len(cs) != 1 || cs[0].State != "can_act" || !strings.Contains(cs[0].Detail, "can block") {
		t.Fatalf("ai_agents controls when enforcing = %+v", cs)
	}

	// Recovery records a database: data stores read "Kestiro can act".
	e.seedCapture()
	if st := domainState(t, e, "data_saas"); st != "can_act" {
		t.Fatalf("data with Recovery recording = %s", st)
	}
	cs = controlsIn(t, e, "data_saas")
	if len(cs) != 1 || cs[0].Name != "Kestiro Recovery" || !strings.Contains(cs[0].Detail, "1 data store") {
		t.Fatalf("data controls = %+v", cs)
	}
}

// TestCoverage_DeclaredLayerNotRunning: a controls file that names a Kestiro
// layer that never ran does not cover the area.
func TestCoverage_DeclaredLayerNotRunning(t *testing.T) {
	e := newTestEnv(t)
	if _, err := e.db.Exec(`DELETE FROM guard_records`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.db.Exec(`DELETE FROM guard_sessions`); err != nil {
		t.Fatal(err)
	}
	if st := domainState(t, e, "ai_agents"); st != "not_covered" {
		t.Fatalf("ai_agents with no agent seen = %s", st)
	}
	cs := controlsIn(t, e, "ai_agents")
	if len(cs) != 1 || cs[0].Name != "Kestiro Guard" || cs[0].State != "not_covered" || cs[0].Health != "offline" ||
		!strings.Contains(cs[0].Detail, "not running") {
		t.Fatalf("declared but not running = %+v", cs)
	}
}

// TestAgents_ModeIsTheOneThatApplies: the agent list shows the mode Guard
// decides in now. A gateway agent whose session was recorded as enforce
// runs in monitor mode while its policy is unsigned, and a coding agent
// through hooks follows the hooks' own rules, not the gateway policy.
func TestAgents_ModeIsTheOneThatApplies(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	rec := recorder.New(e.db)
	// The gateway recorded "enforce" at the start (from the mode line), but the
	// policy is not signed.
	if _, err := rec.StartSession(ctx, recorder.SessionStart{Agent: "ops-bot", Source: "gateway", Mode: "enforce"}); err != nil {
		t.Fatal(err)
	}
	// A coding agent through hooks, with the hooks set to enforce.
	if err := hooks.SaveState(hooks.Dir{Root: filepath.Join(e.home, "guard", "hooks")}, &hooks.State{Mode: policy.Enforce}); err != nil {
		t.Fatal(err)
	}
	if _, err := rec.StartSession(ctx, recorder.SessionStart{Agent: "claude-code", Source: "hooks", Mode: "monitor"}); err != nil {
		t.Fatal(err)
	}
	agent := func(name string) Agent {
		t.Helper()
		var a Agent
		if r := e.get("/api/v1/guard/agents/" + name); r.StatusCode != 200 {
			t.Fatalf("%s: %d %s", name, r.StatusCode, r.body)
		} else {
			r.json(t, &a)
		}
		return a
	}
	if a := agent("ops-bot"); a.Mode != "monitor" || a.PolicyID != "local" {
		t.Fatalf("gateway agent under an unsigned policy: %+v", a)
	}
	if a := agent("claude-code"); a.Mode != "enforce" || a.PolicyID != "" || a.Kind != "coding_tool" {
		t.Fatalf("coding agent through enforcing hooks: %+v", a)
	}
	// Pausing the hooks puts coding agents in monitor mode.
	until := time.Now().Add(time.Hour)
	if err := hooks.SaveState(hooks.Dir{Root: filepath.Join(e.home, "guard", "hooks")}, &hooks.State{Mode: policy.Enforce, PausedUntil: &until}); err != nil {
		t.Fatal(err)
	}
	if a := agent("claude-code"); a.Mode != "monitor" {
		t.Fatalf("coding agent while hooks are paused: %+v", a)
	}
	// Once the policy is signed and enforcing, the gateway agent enforces.
	signLocalPolicyEnforcing(t, e)
	if a := agent("ops-bot"); a.Mode != "enforce" {
		t.Fatalf("gateway agent under a signed enforcing policy: %+v", a)
	}
}
