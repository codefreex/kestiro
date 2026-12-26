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

func TestFuzz_PlanCommand(t *testing.T) {
	engEnv(t)
	root, _ := filepath.Abs(filepath.Join("..", "..", "pkg", "fuzz", "testdata"))
	out, errOut, code := scnRun(t, "--project", root, "fuzz", "plan", "--json")
	if code != 0 {
		t.Fatalf("exit %d %s", code, errOut)
	}
	var p fuzzPlanOut
	if err := json.Unmarshal([]byte(out), &p); err != nil {
		t.Fatal(err)
	}
	if len(p.Targets) != 2 {
		t.Fatalf("targets: %+v", p.Targets)
	}
	out, _, _ = scnRun(t, "--project", root, "fuzz", "plan")
	if !strings.Contains(out, "kestiro fuzz run cparser/fuzz_record.c") {
		t.Fatalf("plan text:\n%s", out)
	}
	if _, errOut, code := scnRun(t, "--project", root, "fuzz", "run", "FuzzNope"); code != core.ExitUsage || !strings.Contains(errOut, "no fuzz target") {
		t.Fatalf("unknown target: %d %s", code, errOut)
	}
	if _, _, code := scnRun(t, "--project", root, "fuzz", "run", "FuzzParseHeader", "--time", "2s"); code != core.ExitUsage {
		t.Fatalf("too short: %d", code)
	}
}

func TestREQ_WP3_FuzzKernelCommands(t *testing.T) {
	engEnv(t)
	cfg := filepath.Join(t.TempDir(), "syz.cfg")
	os.WriteFile(cfg, []byte(`{"type":"qemu","workdir":"w","http":"127.0.0.1:1"}`), 0o600)
	if _, errOut, code := scnRun(t, "fuzz", "kernel", "run", "--config", cfg); code != core.ExitRefused || !strings.Contains(errOut, "only in a lab") {
		t.Fatalf("no environment: %d %s", code, errOut)
	}
	proj := t.TempDir()
	report := filepath.Join("..", "..", "pkg", "binary", "crash", "testdata", "kasan-slab.txt")
	out, errOut, code := scnRun(t, "--project", proj, "fuzz", "kernel", "import", report, "--json")
	if code != 0 {
		t.Fatalf("import: %d %s", code, errOut)
	}
	var o struct {
		Crashes int      `json:"crashes"`
		IDs     []string `json:"ids"`
	}
	json.Unmarshal([]byte(out), &o)
	if o.Crashes != 1 || len(o.IDs) != 1 {
		t.Fatalf("import result: %s", out)
	}
	out, _, _ = scnRun(t, "--project", proj, "findings", "list", "--json")
	if !strings.Contains(out, "kernel-crash/slab-out-of-bounds") || !strings.Contains(out, `"label": "lead"`) {
		t.Fatalf("finding not saved as a lead:\n%s", out)
	}
	out, _, code = scnRun(t, "--project", proj, "fuzz", "crashes")
	if code != 0 || !strings.Contains(out, "No fuzz runs yet") {
		t.Fatalf("crashes: %d %s", code, out)
	}
}
