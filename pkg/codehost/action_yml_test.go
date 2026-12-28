// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package codehost_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

type actionFile struct {
	Inputs map[string]struct {
		Required bool    `yaml:"required"`
		Default  *string `yaml:"default"`
	} `yaml:"inputs"`
	Outputs map[string]struct {
		Value string `yaml:"value"`
	} `yaml:"outputs"`
	Runs struct {
		Using string `yaml:"using"`
		Steps []struct {
			Name  string            `yaml:"name"`
			ID    string            `yaml:"id"`
			If    string            `yaml:"if"`
			Uses  string            `yaml:"uses"`
			Run   string            `yaml:"run"`
			Shell string            `yaml:"shell"`
			Env   map[string]string `yaml:"env"`
		} `yaml:"steps"`
	} `yaml:"runs"`
}

func readActionFile(t *testing.T) actionFile {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "integrations", "github-action", "action.yml"))
	if err != nil {
		t.Skipf("integrations/github-action is not next to this module: %v", err)
	}
	var a actionFile
	if err := yaml.Unmarshal(b, &a); err != nil {
		t.Fatalf("action.yml is not valid YAML: %v", err)
	}
	return a
}

func TestReviewActionYAMLShape(t *testing.T) {
	a := readActionFile(t)
	if a.Runs.Using != "composite" {
		t.Fatalf("runs.using = %q", a.Runs.Using)
	}
	for _, in := range []string{"version", "mode", "path", "fail-on", "fail-on-unconfirmed", "diff-base", "baseline-sarif", "scope", "suppressions",
		"budget", "upload-sarif", "pr-review", "pr-review-max", "automation-level", "github-token"} {
		if _, ok := a.Inputs[in]; !ok {
			t.Errorf("input %q is missing", in)
		}
	}
	for _, out := range []string{"sarif-file", "review-payload", "findings-count", "exit-code"} {
		if _, ok := a.Outputs[out]; !ok {
			t.Errorf("output %q is missing", out)
		}
	}
	def := func(name string) string {
		if d := a.Inputs[name].Default; d != nil {
			return *d
		}
		return ""
	}
	if v := def("version"); !a.Inputs["version"].Required || v == "" || v == "latest" || !regexp.MustCompile(`^\d+\.\d+\.\d+$`).MatchString(v) {
		t.Errorf("version must be required with a pinned release default, got required=%v default=%q", a.Inputs["version"].Required, v)
	}
	if def("automation-level") != "suggest" || def("pr-review") != "false" || def("upload-sarif") != "true" || def("pr-review-max") != "50" {
		t.Error("safety defaults changed: automation-level suggest, pr-review false, upload-sarif true, pr-review-max 50")
	}
}

func TestReviewActionYAMLNoScriptInjection(t *testing.T) {
	a := readActionFile(t)
	pinned := regexp.MustCompile(`^[\w./-]+@[0-9a-f]{40}$`)
	sawUpload := false
	for _, s := range a.Runs.Steps {
		if s.Run != "" {
			// Inputs, outputs and contexts reach scripts only through env.
			if strings.Contains(s.Run, "${{") {
				t.Errorf("step %q interpolates an expression into run: %q", s.Name, s.Run)
			}
			if !strings.HasPrefix(s.Run, `sh "$GITHUB_ACTION_PATH/scripts/`) {
				t.Errorf("step %q runs inline shell instead of a script: %q", s.Name, s.Run)
			}
		}
		if s.Uses != "" {
			if !pinned.MatchString(s.Uses) {
				t.Errorf("step %q uses %q, which is not pinned to a full commit SHA", s.Name, s.Uses)
			}
			if strings.HasPrefix(s.Uses, "github/codeql-action/upload-sarif@") {
				sawUpload = true
			}
		}
		for k, v := range s.Env {
			if strings.Contains(strings.ToLower(k), "token") && v != "${{ inputs.github-token }}" {
				t.Errorf("step %q takes a token from %q; it must come only from the github-token input", s.Name, v)
			}
		}
		if s.ID == "review" {
			if _, ok := s.Env["GITHUB_TOKEN"]; !ok {
				t.Error("the review step gets no token")
			}
		} else if _, ok := s.Env["GITHUB_TOKEN"]; ok {
			t.Errorf("step %q gets the token but does not need it", s.Name)
		}
	}
	if !sawUpload {
		t.Error("no SARIF upload step")
	}
}
