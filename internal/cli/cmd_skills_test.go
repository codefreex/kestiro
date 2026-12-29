// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
)

// autoHome is a fresh Kestiro folder with keys in an encrypted file.
func autoHome(t *testing.T, person bool) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("KESTIRO_HOME", home)
	t.Setenv("KESTIRO_KEY_PASSPHRASE", "a long test passphrase")
	if err := os.WriteFile(filepath.Join(home, "config.yaml"), []byte("keys:\n  backend: file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	prev := autoInteractive
	autoInteractive = func() bool { return person }
	t.Cleanup(func() { autoInteractive = prev })
	return home
}

func TestSkillsCommands(t *testing.T) {
	autoHome(t, false)
	out, errs, code := runCLI(t, "skills", "list", "--json")
	if code != 0 || !strings.Contains(out, "dependency-review") {
		t.Fatalf("list: %d %s %s", code, out, errs)
	}
	if _, errs, code := runCLI(t, "skills", "add", "--git", "https://example.com/s.git", "--commit", "main"); code != core.ExitUsage || !strings.Contains(errs, "40 or 64 characters") {
		t.Fatalf("unpinned: %d %s", code, errs)
	}
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte("---\nname: Header review\ndescription: Check headers.\n---\nLook at headers.\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "setup.sh"), []byte("echo hi\n"), 0o600)
	out, errs, code = runCLI(t, "skills", "add", dir)
	if code != 0 || !strings.Contains(out, "It is off") || !strings.Contains(out, "setup.sh") {
		t.Fatalf("add: %d %s %s", code, out, errs)
	}
	// Turning a skill on is a person's action.
	if _, errs, code := runCLI(t, "skills", "enable", "header-review"); code != core.ExitRefused {
		t.Fatalf("enable without a person: %d %s", code, errs)
	}
	autoInteractive = func() bool { return true }
	if out, errs, code := runCLI(t, "skills", "enable", "header-review", "--json"); code != 0 || !strings.Contains(out, `"enabled": true`) {
		t.Fatalf("enable: %d %s %s", code, out, errs)
	}
	out, _, _ = runCLI(t, "skills", "show", "header-review")
	if !strings.Contains(out, "shown as data") || !strings.Contains(out, "Look at headers.") {
		t.Fatalf("show: %s", out)
	}
	zip := filepath.Join(t.TempDir(), "h.zip")
	if _, errs, code := runCLI(t, "skills", "export", "header-review", "-o", zip); code != 0 {
		t.Fatalf("export: %d %s", code, errs)
	}
	if _, errs, code := runCLI(t, "skills", "remove", "dependency-review"); code != core.ExitUsage {
		t.Fatalf("remove built-in: %d %s", code, errs)
	}
	if _, errs, code := runCLI(t, "skills", "remove", "header-review"); code != 0 {
		t.Fatalf("remove: %d %s", code, errs)
	}
}

func TestExtensionsCommands(t *testing.T) {
	autoHome(t, true)
	dir := t.TempDir()
	m := `{"name":"Issue tracker","version":"1.0.0","licence":"MIT","kind":"mcp_server","credentials":["linear"],
"mcp_servers":[{"name":"tracker","command":"npx","args":["-y","@acme/tracker-mcp@1.2.3"],"env":{"LINEAR_API_KEY":"credential:linear"}}],
"tools":[{"server":"tracker","name":"lookup","description":"Look up an issue."}]}`
	_ = os.WriteFile(filepath.Join(dir, "kestiro-extension.json"), []byte(m), 0o600)
	out, errs, code := runCLI(t, "extensions", "add", dir)
	if code != 0 || !strings.Contains(out, "not approved") {
		t.Fatalf("add: %d %s %s", code, out, errs)
	}
	if _, errs, code := runCLI(t, "extensions", "enable", "issue-tracker"); code != core.ExitRefused {
		t.Fatalf("enable before approval: %d %s", code, errs)
	}
	out, _, _ = runCLI(t, "extensions", "show", "issue-tracker", "--json")
	var shown struct {
		Digest string `json:"tools_digest"`
		Review string `json:"review"`
	}
	if err := json.Unmarshal([]byte(out), &shown); err != nil || shown.Review != "unreviewed" {
		t.Fatalf("show: %v %s", err, out)
	}
	if _, errs, code := runCLI(t, "extensions", "approve", "issue-tracker", "--digest", "sha256:old"); code != core.ExitUsage {
		t.Fatalf("stale digest: %d %s", code, errs)
	}
	if _, errs, code := runCLI(t, "extensions", "approve", "issue-tracker", "--digest", shown.Digest); code != 0 {
		t.Fatalf("approve: %d %s", code, errs)
	}
	if _, errs, code := runCLI(t, "extensions", "enable", "issue-tracker"); code != 0 {
		t.Fatalf("enable: %d %s", code, errs)
	}
	out, _, _ = runCLI(t, "extensions", "list")
	if !strings.Contains(out, "approved") {
		t.Fatalf("list: %s", out)
	}
	// An unpinned npx package is refused at install.
	bad := t.TempDir()
	_ = os.WriteFile(filepath.Join(bad, "kestiro-extension.json"), []byte(strings.Replace(strings.Replace(m, "@1.2.3", "", 1), "Issue tracker", "Other", 1)), 0o600)
	if _, errs, code := runCLI(t, "extensions", "add", bad); code != core.ExitUsage || !strings.Contains(errs, "exact package version") {
		t.Fatalf("unpinned npx: %d %s", code, errs)
	}
}
