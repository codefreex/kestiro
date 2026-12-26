// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/binary/triage"
	"github.com/codefreex/kestiro/pkg/core"
)

func fixtureBin(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "pkg", "binary", "triage", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestREQ_WP3_BinaryTriageCommand(t *testing.T) {
	engEnv(t)
	dir := t.TempDir()
	for _, n := range []string{"elf-weak.bin", "pe-hardened.bin", "macho-weak.bin"} {
		os.WriteFile(filepath.Join(dir, n), fixtureBin(t, n), 0o600)
	}
	out, errOut, code := scnRun(t, "binary", "triage", filepath.Join(dir, "pe-hardened.bin"), "--json")
	if code != 0 {
		t.Fatalf("exit %d %s", code, errOut)
	}
	var r triage.Report
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatal(err)
	}
	if r.Format != "pe" || r.Mitigations.CFG == nil || !*r.Mitigations.CFG {
		t.Fatalf("report: %+v", r)
	}
	out, _, code = scnRun(t, "binary", "triage", filepath.Join(dir, "elf-weak.bin"))
	for _, want := range []string{"ELF x86_64", "Stack protector", "gets", "Missing protections"} {
		if code != 0 || !strings.Contains(out, want) {
			t.Errorf("human output misses %q:\n%s", want, out)
		}
	}
	if strings.Contains(strings.ToLower(out), "canary") {
		t.Error("customer text says stack protector, not canary")
	}
}

func TestREQ_WP3_BinaryAnalyzeWithoutToolExitsCleanly(t *testing.T) {
	engEnv(t)
	proj := t.TempDir()
	os.WriteFile(filepath.Join(proj, "app.bin"), fixtureBin(t, "elf-weak.bin"), 0o600)
	out, errOut, code := scnRun(t, "--project", proj, "binary", "analyze", filepath.Join(proj, "app.bin"))
	if code != core.ExitPartial {
		t.Fatalf("exit %d, want partial: %s %s", code, out, errOut)
	}
	if !strings.Contains(out, "Deeper analysis did not run") || !strings.Contains(errOut, "Ghidra") || !strings.Contains(errOut, "angr") {
		t.Fatalf("output:\n%s\n%s", out, errOut)
	}
	other := filepath.Join(t.TempDir(), "x.bin")
	os.WriteFile(other, fixtureBin(t, "elf-weak.bin"), 0o600)
	if _, errOut, code := scnRun(t, "--project", proj, "binary", "analyze", other); code != core.ExitRefused || !strings.Contains(errOut, "outside the project") {
		t.Fatalf("outside the project: %d %s", code, errOut)
	}
}
