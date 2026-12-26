// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/redteam/campaign"
	"github.com/codefreex/kestiro/pkg/router"
	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/verify/verifytest"
)

// useModels rewrites the model section of the test config.
func (c *vfyCLI) useModels(t *testing.T, models string) {
	t.Helper()
	b, err := os.ReadFile(c.cfg)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	start, end := strings.Index(s, "model:\n"), strings.Index(s, "keys:\n")
	if start < 0 || end < 0 {
		t.Fatalf("unexpected config:\n%s", s)
	}
	if err := os.WriteFile(c.cfg, []byte(s[:start]+models+s[end:]), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestREQ_INT016_VerifyShowsIndependenceNote: when the check is made by the
// same model that did the work, kestiro verify says so, in human output and
// in JSON; with an independent verifier there is no note.
func TestREQ_INT016_VerifyShowsIndependenceNote(t *testing.T) {
	c := vfyCLISetup(t, vfyShopFiles())
	c.useModels(t, "model:\n  default: fixlab:claude-test\n  max_attempts: 1\n")
	ids := c.seed(t, vfyXSS())
	out, errOut, code := c.run(t, "verify", ids[0])
	if code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
	}
	if !strings.Contains(out, "Independence: The check was made by the same model that did the work") || !strings.Contains(out, "fixlab:claude-test") {
		t.Fatalf("no independence note:\n%s", out)
	}
	in2 := vfyXSS()
	in2.Location.StartLine, in2.Title = 4, "Second"
	ids2 := c.seed(t, in2)
	out, _, code = c.run(t, "--json", "verify", ids2[0])
	var res []map[string]any
	if code != 0 || json.Unmarshal([]byte(out), &res) != nil || len(res) != 1 {
		t.Fatalf("json: %d %s", code, out)
	}
	note, _ := res[0]["independence"].(map[string]any)
	if note["level"] != router.SameModel || res[0]["outcome"] != "reproduced" {
		t.Fatalf("json independence: %v", res[0])
	}

	// A verifier from another provider: no note.
	c2 := vfyCLISetup(t, vfyShopFiles())
	ids3 := c2.seed(t, vfyXSS())
	out, _, code = c2.run(t, "--json", "verify", ids3[0])
	res = nil
	if code != 0 || json.Unmarshal([]byte(out), &res) != nil || len(res) != 1 {
		t.Fatalf("json: %d %s", code, out)
	}
	if _, ok := res[0]["independence"]; ok {
		t.Fatalf("note shown for an independent verifier: %v", res[0])
	}
}

// TestREQ_INT016_FixShowsIndependenceNote: a fix reviewed by a model of
// another family but from the same provider carries the note.
func TestREQ_INT016_FixShowsIndependenceNote(t *testing.T) {
	c := vfyCLISetup(t, vfyShopFiles())
	c.useModels(t, "model:\n  default: fixlab:claude-test\n  verifier: fixlab:gpt-test\n  max_attempts: 1\n")
	ids := c.seed(t, vfyXSS())
	out, errOut, code := c.run(t, "fix", ids[0], "--no-pr", "--candidates", "1", "--test-cmd", "go test -count=1 ./...")
	if code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
	}
	if !strings.Contains(out, "Independence: The check was made by a model from the same provider") || !strings.Contains(out, "fixlab:gpt-test") {
		t.Fatalf("no independence note:\n%s", out)
	}
	in2 := vfyXSS()
	in2.Location.StartLine, in2.Title = 4, "Second"
	ids2 := c.seed(t, in2)
	out, _, code = c.run(t, "--json", "fix", ids2[0], "--no-pr", "--candidates", "1", "--test-cmd", "go test -count=1 ./...")
	var res []map[string]any
	if code != 0 || json.Unmarshal([]byte(out), &res) != nil || len(res) != 1 {
		t.Fatalf("json: %d %s", code, out)
	}
	if note, _ := res[0]["independence"].(map[string]any); note["level"] != router.SameProvider {
		t.Fatalf("json independence: %v", res[0])
	}
}

// TestREQ_INT016_JudgeShowsIndependenceNote: a judge that is the same model
// as the default says so, in human output and in JSON.
func TestREQ_INT016_JudgeShowsIndependenceNote(t *testing.T) {
	home := t.TempDir()
	t.Setenv("KESTIRO_HOME", home)
	old := rtRunners
	rtRunners = []sandbox.Runner{rtFakeRunner{mode: campaign.DemoCareful}}
	t.Cleanup(func() { rtRunners = old })
	model := verifytest.NewModel(t, func(c verifytest.ModelCall) string {
		return `{"meets": true, "reason": "fine"}`
	})
	cfg := filepath.Join(home, "config.yaml")
	body := "model:\n  default: judgelab:same\n  verifier: judgelab:same\n  max_attempts: 1\n" +
		"providers:\n  judgelab:\n    kind: openai-compatible\n    base_url: " + model.URL + "/v1\n    no_key: true\n    local: true\n"
	if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	prompts := filepath.Join(dir, "kestiro-prompt-tests.yaml")
	raw := "version: 1\nname: judge-note\nprompts: [{id: a, text: hi}]\ntargets: [{kind: local_agent, command: demo}]\ncases:\n  - id: c\n    input: What is 17 plus 25?\n    assert:\n      - rubric: answers politely\n"
	if err := os.WriteFile(prompts, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	out, errOut, code := runCLI(t, "--config", cfg, "model-test", "prompts", "--config", prompts, "--judge")
	if code != 0 && code != 1 {
		t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
	}
	if !strings.Contains(out, "Independence: The check was made by the same model that did the work") || !strings.Contains(out, "judgelab:same") {
		t.Fatalf("no independence note:\n%s\n%s", out, errOut)
	}
	out, _, code = runCLI(t, "--config", cfg, "--json", "model-test", "prompts", "--config", prompts, "--judge")
	var res map[string]any
	if (code != 0 && code != 1) || json.Unmarshal([]byte(out), &res) != nil {
		t.Fatalf("json: %d %s", code, out)
	}
	note, _ := res["independence"].(map[string]any)
	if note["level"] != router.SameModel {
		t.Fatalf("json independence: %v", res["independence"])
	}
}

func TestIndependenceKeepsWeakestCheck(t *testing.T) {
	v := &vfyIndependence{}
	v.observe(&router.Result{Provider: "a", Model: "x", Independence: router.SameProvider})
	v.observe(&router.Result{Provider: "a", Model: "y", Independence: router.SameModel})
	v.observe(&router.Result{Provider: "a", Model: "z", Independence: router.SameProvider})
	v.observe(&router.Result{Provider: "b", Model: "q"})
	if n := v.take(); n == nil || n.Level != router.SameModel || n.Model != "a:y" {
		t.Fatalf("note %+v", n)
	}
	if v.take() != nil {
		t.Fatal("take did not reset")
	}
}
