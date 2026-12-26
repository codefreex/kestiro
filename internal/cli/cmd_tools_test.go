// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/toolchain"
)

// engEnv is a fresh Kestiro home with no external tools on PATH.
func engEnv(t *testing.T) string {
	t.Helper()
	home := scnEnv(t)
	t.Setenv("PATH", t.TempDir())
	t.Setenv("GHIDRA_INSTALL_DIR", "")
	return home
}

func TestREQ_WP3_ToolsDoctorCommand(t *testing.T) {
	engEnv(t)
	out, errOut, code := scnRun(t, "tools", "list", "--json")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	var rep toolsReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Tools) != len(toolchain.Registry()) {
		t.Fatalf("%d tools listed", len(rep.Tools))
	}
	for _, s := range rep.Tools {
		if s.Licence == "" || s.RunsAs != "separate_process" || s.InstallHint == "" {
			t.Errorf("tool %+v", s)
		}
	}
	out, _, code = scnRun(t, "tools", "doctor")
	if code != 0 || !strings.Contains(out, "LICENCE") || !strings.Contains(out, "Ghidra (headless)") || !strings.Contains(out, "separate program") {
		t.Fatalf("doctor: %d\n%s", code, out)
	}
	if strings.Contains(strings.ToLower(out), "canary") || strings.Contains(strings.ToLower(out), "backend") {
		t.Error("internal words in customer text")
	}
}

func TestTools_SetupSavesAPath(t *testing.T) {
	engEnv(t)
	out, _, code := scnRun(t, "tools", "setup", "ghidra")
	if code != 0 || !strings.Contains(out, "Not found") || !strings.Contains(out, "GHIDRA_INSTALL_DIR") {
		t.Fatalf("setup: %d %s", code, out)
	}
	gh := t.TempDir()
	os.MkdirAll(filepath.Join(gh, "support"), 0o755)
	os.MkdirAll(filepath.Join(gh, "Ghidra"), 0o755)
	for _, n := range []string{"analyzeHeadless", "analyzeHeadless.bat"} {
		os.WriteFile(filepath.Join(gh, "support", n), []byte("x"), 0o755)
	}
	os.WriteFile(filepath.Join(gh, "Ghidra", "application.properties"), []byte("application.version=11.2.1\n"), 0o644)
	out, errOut, code := scnRun(t, "tools", "setup", "ghidra", "--path", gh)
	if code != 0 || !strings.Contains(out, "Found version 11.2.1") {
		t.Fatalf("setup --path: %d %s %s", code, out, errOut)
	}
	if _, _, code := scnRun(t, "tools", "setup", "ida"); code != core.ExitUsage {
		t.Fatalf("unknown tool exit %d", code)
	}
	if _, _, code := scnRun(t, "tools", "setup", "rizin", "--path", filepath.Join(gh, "missing")); code != core.ExitUsage {
		t.Fatalf("missing path exit %d", code)
	}
}
