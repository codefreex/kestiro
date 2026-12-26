// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// Regression: with --print --json the file contents were left out, so a
// script asking for the workflow as JSON got only the paths.
func TestCIInitPrintJSONIncludesValidYAML(t *testing.T) {
	dir := t.TempDir()
	out, errs, code := runCLI(t, "ci", "init", "--project", dir, "--provider", "all", "--print", "--json",
		"--branch", "release/2.x", "--fail-on", "critical", "--kestiro-version", "v1.2.3")
	if code != 0 {
		t.Fatal(errs)
	}
	var files []struct {
		Provider, Path, Status, Content string
	}
	if err := json.Unmarshal([]byte(out), &files); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	if len(files) != 4 { // github, gitlab job + root include, bitbucket
		t.Fatalf("want 4 files, got %d: %+v", len(files), files)
	}
	for _, f := range files {
		if f.Status != "printed" || f.Content == "" {
			t.Fatalf("%s: status %q, %d bytes of content", f.Path, f.Status, len(f.Content))
		}
		var doc map[string]any
		if err := yaml.Unmarshal([]byte(f.Content), &doc); err != nil {
			t.Fatalf("%s is not valid YAML: %v\n%s", f.Path, err, f.Content)
		}
		if f.Path == ".gitlab-ci.yml" {
			continue
		}
		for _, want := range []string{"--fail-on critical", `KESTIRO_VERSION`, "1.2.3"} {
			if !strings.Contains(f.Content, want) {
				t.Errorf("%s lacks %q", f.Path, want)
			}
		}
	}
}

// Regression: when a CI file of the user's already existed, the refusal said
// "pass --force ... or --print to see the file", but --print failed with the
// same refusal. --print must show the files and change nothing.
func TestCIInitPrintWorksWhenUserFilesExist(t *testing.T) {
	dir := t.TempDir()
	userFiles := map[string]string{
		".github/workflows/kestiro.yml": "name: mine\n",
		"bitbucket-pipelines.yml":       "image: node:22\n",
		".gitlab-ci.yml":                "stages: [build]\n",
	}
	for p, c := range userFiles {
		full := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, provider := range []string{"github", "gitlab", "bitbucket"} {
		t.Run(provider, func(t *testing.T) {
			out, errs, code := runCLI(t, "ci", "init", "--project", dir, "--provider", provider, "--print", "--kestiro-version", "1.2.3")
			if code != 0 {
				t.Fatalf("exit %d: %s", code, errs)
			}
			if !strings.Contains(out, "kestiro scan --format sarif") {
				t.Fatalf("workflow not printed:\n%s", out)
			}
			if provider == "gitlab" && !strings.Contains(out, "# include:") {
				t.Fatalf("the lines to add to .gitlab-ci.yml were not shown:\n%s", out)
			}
		})
	}
	for p, c := range userFiles {
		b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(p)))
		if err != nil || string(b) != c {
			t.Fatalf("--print changed %s: %q (%v)", p, b, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, ".gitlab", "kestiro.gitlab-ci.yml")); !os.IsNotExist(err) {
		t.Fatalf("--print wrote the GitLab job file: %v", err)
	}
}
