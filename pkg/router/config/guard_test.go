// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAICheckIsOffByDefaultAndNeedsAModel(t *testing.T) {
	if Defaults().Guard.AICheck.Enabled {
		t.Fatal("the AI check must be off by default")
	}
	p := filepath.Join(t.TempDir(), FileName)
	if _, err := Set(p, "guard.ai_check.enabled", "true"); err == nil || !strings.Contains(err.Error(), "guard.ai_check.model is required") {
		t.Fatalf("turned on without a model: %v", err)
	}
	if _, err := os.Stat(p); err == nil {
		t.Error("a refused setting was written")
	}
	if _, err := Set(p, "guard.ai_check.model", "nowhere:x"); err == nil {
		t.Error("an unknown provider was accepted")
	}
	if _, err := SetMany(p, [][2]string{{"guard.ai_check.model", "ollama:qwen4"}, {"guard.ai_check.enabled", "true"}}); err != nil {
		t.Fatal(err)
	}
	for v, ok := range map[string]bool{"0": true, "20": true, "21": false, "-1": false} {
		if _, err := Set(p, "guard.ai_check.timeout_seconds", v); (err == nil) != ok {
			t.Errorf("timeout %s: %v", v, err)
		}
	}
	c, err := Load(p)
	if err != nil || !c.Guard.AICheck.Enabled || c.Guard.AICheck.Model != "ollama:qwen4" {
		t.Fatalf("%+v, %v", c, err)
	}
}

// A repository cannot turn the check on or off: its settings have no such key.
func TestProjectSettingsCannotTouchTheAICheck(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".kestiro"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(RepoProjectFile)), []byte("guard:\n  ai_check:\n    enabled: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadProject(t.TempDir(), dir, true); err == nil {
		t.Error("a repository's guard settings were accepted")
	}
}
