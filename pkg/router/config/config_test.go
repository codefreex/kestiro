// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package config

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestDefaultsMatchSpec(t *testing.T) {
	c := Defaults()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if c.Budget.PerCommandUSD != 5 || c.Budget.PerDayUSD != 25 || c.Budget.AlertAt != 0.8 || c.Telemetry != "off" || c.Sandbox != "auto" {
		t.Errorf("defaults = %+v", c)
	}
}

func TestLoadSpecExample(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.yaml")
	// The example from 04-cli-spec section 6.
	os.WriteFile(p, []byte(`model:
  default: anthropic:claude-sonnet-5-5
  verifier: openai:gpt-6-luna
  local: ollama:qwen3-coder
budget:
  per_command_usd: 5
  per_day_usd: 25
telemetry: off
sandbox: auto
notify:
  slack_webhook_env: KESTIRO_SLACK_WEBHOOK
`), 0o600)
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Exists || c.Model.Default != "anthropic:claude-sonnet-5-5" || c.Model.Local != "ollama:qwen3-coder" || c.Telemetry != "off" {
		t.Errorf("loaded = %+v", c)
	}
	// Unset values keep defaults.
	if c.Model.MaxAttempts != 3 || c.Budget.AlertAt != 0.8 {
		t.Errorf("defaults lost: %+v", c.Model)
	}
}

func TestLoadMissingFileGivesDefaults(t *testing.T) {
	c, err := Load(filepath.Join(t.TempDir(), "nope.yaml"))
	if err != nil || c.Exists {
		t.Fatalf("c=%+v err=%v", c, err)
	}
}

func TestValidation(t *testing.T) {
	cases := []struct {
		name string
		yaml string
		want string // substring of the error; empty means valid
	}{
		{"typo in key", "modle:\n  default: anthropic:x\n", "unknown setting modle"},
		{"bad ref", "model:\n  default: claude\n", "must look like provider:model"},
		{"unknown provider", "model:\n  default: acme:x\n", `unknown provider "acme"`},
		{"custom provider ok", "model:\n  default: gpubox:llama\nproviders:\n  gpubox:\n    kind: openai-compatible\n    base_url: http://10.0.0.5:8000/v1\n", ""},
		{"custom needs url", "providers:\n  gpubox:\n    kind: openai-compatible\n", "base_url is required"},
		{"bad kind", "providers:\n  x:\n    kind: cohere\n    base_url: https://x.example\n", "not supported"},
		{"url with password", "providers:\n  x:\n    kind: openai-compatible\n    base_url: https://u:p@x.example/v1\n", "must not contain a user name"},
		{"proxy ok", "model:\n  proxy: http://127.0.0.1:8080\n", ""},
		{"proxy with password", "model:\n  proxy: http://u:p@127.0.0.1:8080\n", "must not contain a user name"},
		{"proxy not a url", "model:\n  proxy: 127.0.0.1:8080\n", "model.proxy must be an http or https address"},
		{"unknown task", "model:\n  tasks:\n    reviw: anthropic:x\n", `unknown task "reviw"`},
		{"negative budget", "budget:\n  per_day_usd: -1\n", "cannot be negative"},
		{"alert range", "budget:\n  alert_at: 1.5\n", "alert_at"},
		{"sandbox", "sandbox: vmware\n", "sandbox must be"},
		{"telemetry", "telemetry: maybe\n", "telemetry must be"},
		{"webhook url instead of env", "notify:\n  slack_webhook_env: https://hooks.slack.com/x\n", "environment variable name"},
		{"price key", "prices:\n  gpt: {input_per_mtok: 1, output_per_mtok: 2}\n", "provider:model"},
		{"price ok", "prices:\n  \"openai:gpt-4.1\": {input_per_mtok: 2, output_per_mtok: 8}\n  \"ollama:*\": {input_per_mtok: 0, output_per_mtok: 0}\n", ""},
		{"wrong type", "budget:\n  per_day_usd: lots\n", "wrong type"},
		{"short term", "redaction:\n  terms: [ab]\n", "too short"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "config.yaml")
			os.WriteFile(p, []byte(c.yaml), 0o600)
			_, err := Load(p)
			if c.want == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
		})
	}
}

func TestSetKeepsCommentsAndValidates(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.yaml")
	os.WriteFile(p, []byte("# my settings\nmodel:\n  default: anthropic:a # main model\nbudget:\n  per_day_usd: 25\n"), 0o600)
	c, err := Set(p, "model.default", "openai:gpt-test")
	if err != nil {
		t.Fatal(err)
	}
	if c.Model.Default != "openai:gpt-test" {
		t.Errorf("default = %q", c.Model.Default)
	}
	b, _ := os.ReadFile(p)
	if !strings.Contains(string(b), "# my settings") || !strings.Contains(string(b), "# main model") {
		t.Errorf("comments lost:\n%s", b)
	}
	// New nested keys and typed values.
	if _, err := Set(p, "budget.teams.payments", "40"); err != nil {
		t.Fatal(err)
	}
	if _, err := Set(p, `prices."openai:gpt-4.1".input_per_mtok`, "2"); err != nil {
		t.Fatal(err)
	}
	if _, err := Set(p, "model.fallbacks", "[ollama:qwen3-coder, mistral:m]"); err != nil {
		t.Fatal(err)
	}
	c, err = Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.Budget.Teams["payments"] != 40 || c.Prices["openai:gpt-4.1"].InputPerMTok != 2 || !reflect.DeepEqual(c.Model.Fallbacks, []string{"ollama:qwen3-coder", "mistral:m"}) {
		t.Errorf("after set: %+v %+v %+v", c.Budget, c.Prices, c.Model)
	}
	// Invalid values are rejected and the file is untouched.
	before, _ := os.ReadFile(p)
	if _, err := Set(p, "budget.alert_at", "3"); err == nil {
		t.Fatal("invalid value accepted")
	}
	if _, err := Set(p, "model.default.name", "x"); err == nil {
		t.Fatal("setting inside a value accepted")
	}
	after, _ := os.ReadFile(p)
	if string(before) != string(after) {
		t.Error("file changed after a rejected set")
	}
}

func TestREQ_INT002_ConfigRefusesKeys(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.yaml")
	cases := []struct{ key, val string }{
		{"providers.openai.api_key", "anything"},
		{"model.default", "sk-ant-api03-" + strings.Repeat("Ab1x", 8)},
		{"notify.slack_token", "xoxb-1234567890-abcdefghijkl"},
		{"providers.mistral.base_url", "AbCdEf0123456789GhIjKl0123"},
	}
	for _, c := range cases {
		if _, err := Set(p, c.key, c.val); !errors.Is(err, ErrSecretValue) {
			t.Errorf("Set(%s) = %v, want refusal", c.key, err)
		}
	}
	if _, err := os.Stat(p); err == nil {
		t.Error("config file was written")
	}
	// Env var names for secrets are fine.
	if _, err := Set(p, "notify.slack_webhook_env", "KESTIRO_SLACK_WEBHOOK"); err != nil {
		t.Errorf("env name refused: %v", err)
	}
	if _, err := Set(p, "model.max_output_tokens", "8000"); err != nil {
		t.Errorf("max_output_tokens refused: %v", err)
	}
}

func TestGet(t *testing.T) {
	c := Defaults()
	c.Model.Default = "anthropic:x"
	c.Prices = map[string]Price{"openai:gpt-4.1": {InputPerMTok: 2, OutputPerMTok: 8}}
	cases := []struct {
		key  string
		want any
	}{
		{"model.default", "anthropic:x"},
		{"budget.per_day_usd", 25},
		{"telemetry", "off"},
		{`prices."openai:gpt-4.1".output_per_mtok`, 8},
	}
	for _, cc := range cases {
		got, err := c.Get(cc.key)
		if err != nil {
			t.Fatalf("Get(%s): %v", cc.key, err)
		}
		if !reflect.DeepEqual(got, cc.want) {
			t.Errorf("Get(%s) = %#v, want %#v", cc.key, got, cc.want)
		}
	}
	if _, err := c.Get("model.nope"); err == nil {
		t.Error("missing key returned no error")
	}
	if all, err := c.Get(""); err != nil || all.(map[string]any)["model"] == nil {
		t.Errorf("Get all = %v %v", all, err)
	}
}

func TestSplitKey(t *testing.T) {
	cases := []struct {
		in   string
		want []string
		err  bool
	}{
		{"a.b.c", []string{"a", "b", "c"}, false},
		{`prices."openai:gpt-4.1".input_per_mtok`, []string{"prices", "openai:gpt-4.1", "input_per_mtok"}, false},
		{"a..b", nil, true},
		{`a."b`, nil, true},
	}
	for _, c := range cases {
		got, err := SplitKey(c.in)
		if (err != nil) != c.err || (!c.err && !reflect.DeepEqual(got, c.want)) {
			t.Errorf("SplitKey(%q) = %v, %v", c.in, got, err)
		}
	}
}

func TestSaveFileMode(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "config.yaml")
	c := Defaults()
	c.Path = p
	c.Model.Default = "ollama:x"
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if !isWindows() && st.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v", st.Mode().Perm())
	}
	back, err := Load(p)
	if err != nil || back.Model.Default != "ollama:x" {
		t.Fatalf("reload: %+v %v", back, err)
	}
}
