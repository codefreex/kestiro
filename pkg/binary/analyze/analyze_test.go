// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package analyze

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/toolchain"
)

func loadExport(t *testing.T) *Export {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "ghidra-export.json"))
	if err != nil {
		t.Fatal(err)
	}
	ex, err := ParseExport(b)
	if err != nil {
		t.Fatal(err)
	}
	return ex
}

func TestAnalyze_LeadsCarryCallChains(t *testing.T) {
	res := Analyze(loadExport(t))
	if res.Functions != 8 || res.Edges == 0 {
		t.Fatalf("functions %d edges %d", res.Functions, res.Edges)
	}
	got := map[string]Lead{}
	for _, l := range res.Leads {
		got[l.Sink] = l
	}
	strcpy, ok := got["strcpy"]
	if !ok {
		t.Fatalf("no strcpy lead: %+v", res.Leads)
	}
	if strings.Join(strcpy.Chain, ">") != "parse_file>parse_record>strcpy" || !strcpy.ReadsInput || strcpy.Severity != core.SevHigh {
		t.Errorf("strcpy lead: %+v", strcpy)
	}
	sys := got["system"]
	if strings.Join(sys.Chain, ">") != "setup>run_hook>system" || !sys.ReadsInput || sys.CWE != "CWE-78" {
		t.Errorf("system lead: %+v", sys)
	}
	spr := got["sprintf"]
	if spr.ReadsInput || strings.Join(spr.Chain, ">") != "main>log_line>sprintf" {
		t.Errorf("sprintf lead: %+v", spr)
	}
	if res.Leads[0].Severity.Rank() < res.Leads[len(res.Leads)-1].Severity.Rank() {
		t.Error("leads are not ordered by severity")
	}
	for _, l := range res.Leads {
		if l.Title == "" || l.Why == "" || len(l.Chain) < 2 {
			t.Errorf("incomplete lead %+v", l)
		}
	}
}

// fakeExec answers like analyzeHeadless: it writes the export named after
// -postScript KestiroExport.java.
func fakeGhidraExec(t *testing.T, export []byte, gotArgs *[]string) Exec {
	return func(ctx context.Context, dir, name string, args ...string) ([]byte, error) {
		*gotArgs = args
		for i, a := range args {
			if a == "-postScript" && i+2 < len(args) {
				script := ""
				for j, b := range args {
					if b == "-scriptPath" {
						script = args[j+1]
					}
				}
				if _, err := os.Stat(filepath.Join(script, "KestiroExport.java")); err != nil {
					t.Errorf("the export script is not in -scriptPath: %v", err)
				}
				return []byte("INFO  ANALYZING all memory and code"), os.WriteFile(args[i+2], export, 0o600)
			}
		}
		return nil, errors.New("no -postScript")
	}
}

func TestAnalyze_GhidraBackendWithFakeRunner(t *testing.T) {
	export, _ := os.ReadFile(filepath.Join("testdata", "ghidra-export.json"))
	var args []string
	g := &Ghidra{Run: fakeGhidraExec(t, export, &args)}
	ex, err := g.Export(context.Background(), toolchain.Status{ID: "ghidra", Path: "/opt/ghidra/support/analyzeHeadless"}, "/work/app.bin")
	if err != nil {
		t.Fatal(err)
	}
	if ex.Tool != "ghidra" || len(ex.Functions) != 18 {
		t.Fatalf("export: %+v", ex)
	}
	line := strings.Join(args, " ")
	for _, want := range []string{"-import /work/app.bin", "-postScript KestiroExport.java", "-deleteProject", "-analysisTimeoutPerFile"} {
		if !strings.Contains(line, want) {
			t.Errorf("command misses %q: %s", want, line)
		}
	}
	// A tool that writes nothing is an error with its output, not a crash.
	g = &Ghidra{Run: func(context.Context, string, string, ...string) ([]byte, error) {
		return []byte("ERROR REPORT: Import failed for file"), errors.New("exit status 1")
	}}
	if _, err := g.Export(context.Background(), toolchain.Status{Path: "x"}, "/work/app.bin"); err == nil || !strings.Contains(err.Error(), "Import failed") {
		t.Fatalf("failed run: %v", err)
	}
}

func TestAnalyze_RizinParsing(t *testing.T) {
	b, _ := os.ReadFile(filepath.Join("testdata", "rizin-aflj.txt"))
	ex, err := ParseRizin(b)
	if err != nil {
		t.Fatal(err)
	}
	res := Analyze(ex)
	if len(res.Leads) != 1 || strings.Join(res.Leads[0].Chain, ">") != "handle>strcpy" || !res.Leads[0].ReadsInput {
		t.Fatalf("rizin leads: %+v", res.Leads)
	}
}

func TestREQ_WP3_AnalyzeSaysWhichToolIsMissing(t *testing.T) {
	env := toolchain.Env{GOOS: "linux"}
	_, err := Pick(context.Background(), env, "")
	var nt *NoToolError
	if !errors.As(err, &nt) {
		t.Fatalf("want NoToolError, got %v", err)
	}
	for _, want := range []string{"Ghidra", "angr", "rizin", "GHIDRA_INSTALL_DIR"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("message misses %q: %v", want, err)
		}
	}
	_, err = Pick(context.Background(), env, "ghidra")
	var me *toolchain.MissingError
	if !errors.As(err, &me) {
		t.Fatalf("named missing tool: %v", err)
	}
	if _, err := Pick(context.Background(), env, "ida"); core.CodeOf(err) != core.ExitUsage {
		t.Fatalf("unknown tool: %v", err)
	}
}

// TestAnalyze_RealGhidra runs Ghidra headless when it is installed.
func TestAnalyze_RealGhidra(t *testing.T) {
	if testing.Short() {
		t.Skip("short mode")
	}
	st, err := toolchain.Require(context.Background(), toolchain.SystemEnv(), "ghidra")
	if err != nil {
		t.Skip("Ghidra is not installed: ", err)
	}
	if _, err := exec.LookPath("java"); err != nil && os.Getenv("JAVA_HOME") == "" {
		t.Skip("no Java runtime for Ghidra")
	}
	file, _ := filepath.Abs(filepath.Join("..", "triage", "testdata", "elf-weak.bin"))
	ex, err := Backends(nil)["ghidra"].Export(context.Background(), st, file)
	if err != nil {
		t.Fatal(err)
	}
	if ex.Tool != "ghidra" || len(ex.Functions) == 0 {
		t.Fatalf("export: %+v", ex)
	}
}
