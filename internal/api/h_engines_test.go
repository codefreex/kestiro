// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/binary/analyze"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/fuzz"
	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/toolchain"
)

// engFakeSandbox answers fuzz runs and replays like Docker would.
type engFakeSandbox struct {
	mu     sync.Mutex
	fuzz   []byte
	replay []byte
	runs   int
}

func (f *engFakeSandbox) Name() string                    { return "docker" }
func (f *engFakeSandbox) Isolation() sandbox.Level        { return sandbox.LevelContainer }
func (f *engFakeSandbox) Available(context.Context) error { return nil }
func (f *engFakeSandbox) NeedsImage() bool                { return true }
func (f *engFakeSandbox) Run(ctx context.Context, sp sandbox.Spec) (sandbox.Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.runs++
	out := f.fuzz
	if strings.Contains(sp.Cmd[len(sp.Cmd)-1], "kestiro-replay") {
		out = f.replay
	}
	return sandbox.Result{Runner: "docker", Isolation: sandbox.LevelContainer, Stdout: out, Duration: time.Millisecond}, nil
}

const engPanic = `--- FAIL: FuzzParseHeader (0.00s)
    testing.go:1591: panic: runtime error: index out of range [202] with length 4
        goroutine 7 [running]:
        example.com/kvparse.ParseHeader({0xc000016270, 0x4, 0x4})
        	/work/header.go:14 +0x1a5
        example.com/kvparse.FuzzParseHeader.func1(0x0?, {0xc000016270, 0x4, 0x4})
        	/work/header_fuzz_test.go:10 +0x2c
FAIL
`

type engFakeBackend struct{}

func (engFakeBackend) ID() string { return "ghidra" }
func (engFakeBackend) Export(context.Context, toolchain.Status, string) (*analyze.Export, error) {
	b, err := os.ReadFile(filepath.Join("..", "..", "pkg", "binary", "analyze", "testdata", "ghidra-export.json"))
	if err != nil {
		return nil, err
	}
	return analyze.ParseExport(b)
}

// useEngineFakes swaps the machine the engine routes see: Ghidra installed
// (with a fake export), and a Docker sandbox that answers with a crash.
func useEngineFakes(t *testing.T, replayCrashes bool) *engFakeSandbox {
	t.Helper()
	fs := &engFakeSandbox{fuzz: fuzz.SandboxAnswer(1, "fuzz: elapsed: 2s, execs: 5000 (2500/sec)\n"+engPanic,
		map[string][]byte{"5f2a": []byte("go test fuzz v1\n[]byte(\"KV\\xc8ab\")\n")})}
	fs.replay = fuzz.SandboxAnswer(1, engPanic, nil)
	if !replayCrashes {
		fs.replay = fuzz.SandboxAnswer(0, "ok  example.com/kvparse 0.01s\n", nil)
	}
	oldEnv, oldSb, oldBe := engineToolEnv, engineSandboxes, engineBackends
	engineToolEnv = func() toolchain.Env {
		return toolchain.Env{GOOS: "linux", LookPath: func(n string) (string, error) {
			if n == "analyzeHeadless" {
				return "/opt/ghidra/support/analyzeHeadless", nil
			}
			return "", exec.ErrNotFound
		}}
	}
	engineSandboxes = func() []sandbox.Runner { return []sandbox.Runner{fs, sandbox.NewBasic(sandbox.BasicConfig{})} }
	engineBackends = map[string]analyze.Backend{"ghidra": engFakeBackend{}}
	t.Cleanup(func() { engineToolEnv, engineSandboxes, engineBackends = oldEnv, oldSb, oldBe })
	return fs
}

func copyDir(t *testing.T, src, dst string) {
	t.Helper()
	filepath.Walk(src, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		if info.IsDir() {
			return os.MkdirAll(filepath.Join(dst, rel), 0o755)
		}
		b, _ := os.ReadFile(p)
		return os.WriteFile(filepath.Join(dst, rel), b, 0o644)
	})
}

// goFuzzProject registers a copy of the Go fuzz fixture as a project.
func goFuzzProject(t *testing.T, e *testEnv) string {
	t.Helper()
	dir := t.TempDir()
	copyDir(t, filepath.Join("..", "..", "pkg", "fuzz", "testdata", "goparser"), dir)
	p, err := e.srv.fnd.EnsureProject(context.Background(), dir, "kvparse")
	if err != nil {
		t.Fatal(err)
	}
	return p.ID
}

func (e *testEnv) waitFuzz(id string) FuzzRun {
	e.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		var r FuzzRun
		e.get("/api/v1/fuzz/runs/"+id).json(e.t, &r)
		if r.Status != fuzz.StatusRunning && r.Status != fuzz.StatusReplaying {
			return r
		}
		time.Sleep(20 * time.Millisecond)
	}
	e.t.Fatalf("fuzz run %s did not finish", id)
	return FuzzRun{}
}

func (e *testEnv) waitBinary(id string) BinaryAnalysis {
	e.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		var a BinaryAnalysis
		e.get("/api/v1/binary/analyses/"+id).json(e.t, &a)
		if a.Status != "running" && a.Status != "queued" {
			return a
		}
		time.Sleep(20 * time.Millisecond)
	}
	e.t.Fatalf("analysis %s did not finish", id)
	return BinaryAnalysis{}
}

func writeFixtureBinary(t *testing.T, dir, name string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "pkg", "binary", "triage", "testdata", "elf-weak.bin"))
	if err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Join(dir, "bin"), 0o700)
	if err := os.WriteFile(filepath.Join(dir, "bin", name), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestEngines_ToolsList(t *testing.T) {
	useEngineFakes(t, true)
	e := newTestEnv(t)
	var tl ToolList
	r := e.get("/api/v1/tools")
	if r.StatusCode != 200 {
		t.Fatalf("%d %s", r.StatusCode, r.body)
	}
	r.json(t, &tl)
	got := map[string]ExternalTool{}
	for _, x := range tl.Items {
		got[x.ID] = x
	}
	if !got["ghidra"].Found || got["rizin"].Found || !got["rizin"].UserInstalledOnly || got["rizin"].InstallHint == "" || got["ghidra"].RunsAs != "separate_process" {
		t.Fatalf("tools: %+v", tl.Items)
	}
	if r := e.send("POST", "/api/v1/tools/detect", nil); r.StatusCode != 200 {
		t.Fatalf("detect: %d", r.StatusCode)
	}
}

func TestREQ_WP3_ApiBinaryAnalysisLeads(t *testing.T) {
	useEngineFakes(t, true)
	e := newTestEnv(t)
	writeFixtureBinary(t, e.projectDir, "app.bin")
	var a BinaryAnalysis
	r := e.send("POST", "/api/v1/binary/analyses", map[string]any{"project_id": e.projectID, "path": "bin/app.bin", "depth": "analyze"})
	if r.StatusCode != 202 {
		t.Fatalf("%d %s", r.StatusCode, r.body)
	}
	r.json(t, &a)
	a = e.waitBinary(a.ID)
	if a.Status != "done" || a.Format != "elf" || a.Leads == nil || *a.Leads == 0 || len(a.Findings) == 0 || a.Mitigations == nil || len(a.RiskyCalls) == 0 {
		t.Fatalf("analysis: %+v", a)
	}
	f, err := e.srv.fnd.Get(context.Background(), e.projectID, a.Findings[0].ID)
	if err != nil || f.Label != core.LabelLead {
		t.Fatalf("lead: %+v %v", f, err)
	}
	// Paths that leave the project, folders and text files are refused.
	for _, bad := range []map[string]any{
		{"project_id": e.projectID, "path": "../outside.bin", "depth": "triage"},
		{"project_id": e.projectID, "path": "app.py", "depth": "triage"},
		{"project_id": e.projectID, "path": "bin/app.bin", "depth": "deep"},
		{"project_id": "prj_nope", "path": "bin/app.bin", "depth": "triage"},
	} {
		if r := e.send("POST", "/api/v1/binary/analyses", bad); r.StatusCode != 422 {
			t.Errorf("%v: %d %s", bad, r.StatusCode, r.body)
		}
	}
	// No tool installed: analyze is unavailable, triage still works.
	engineToolEnv = func() toolchain.Env { return toolchain.Env{GOOS: "linux"} }
	if r := e.send("POST", "/api/v1/binary/analyses", map[string]any{"project_id": e.projectID, "path": "bin/app.bin", "depth": "analyze"}); r.StatusCode != 503 || !strings.Contains(string(r.body), "Ghidra") {
		t.Fatalf("no tool: %d %s", r.StatusCode, r.body)
	}
	if r := e.send("POST", "/api/v1/binary/analyses", map[string]any{"project_id": e.projectID, "path": "bin/app.bin", "depth": "triage"}); r.StatusCode != 202 {
		t.Fatalf("triage: %d %s", r.StatusCode, r.body)
	}
}

func TestREQ_WP3_ApiFuzzRunConfirmsAndShowsTimeline(t *testing.T) {
	fs := useEngineFakes(t, true)
	e := newTestEnv(t)
	pid := goFuzzProject(t, e)
	var run FuzzRun
	r := e.send("POST", "/api/v1/fuzz/runs", map[string]any{"project_id": pid, "target": "FuzzParseHeader", "max_duration_s": 30})
	if r.StatusCode != 202 {
		t.Fatalf("%d %s", r.StatusCode, r.body)
	}
	r.json(t, &run)
	run = e.waitFuzz(run.ID)
	if run.Status != "done" || len(run.Crashes) != 1 || fs.runs != 4 {
		t.Fatalf("run: %+v (sandbox runs %d)", run, fs.runs)
	}
	c := run.Crashes[0]
	if c.Label != "verified" || c.ReplaysPassed != 3 || c.EvidenceBundle == "" || c.Finding == nil {
		t.Fatalf("crash: %+v", c)
	}
	var tl ProofTimeline
	e.get("/api/v1/findings/"+c.Finding.ID+"/proof-timeline").json(t, &tl)
	var kinds []string
	for _, s := range tl.Steps {
		kinds = append(kinds, s.Kind)
	}
	if tl.CurrentLabel != "verified" || strings.Join(kinds, ",") != "detected,reproduced,replayed,signed" {
		t.Fatalf("timeline: %s %v", tl.CurrentLabel, kinds)
	}
	if s := tl.Steps[3]; s.SignatureValid == nil || !*s.SignatureValid || s.EvidenceBundle == "" {
		t.Fatalf("signed step: %+v", s)
	}
	// The finding page shows what the proof recorded, while it checks out.
	var d FindingDetail
	e.get("/api/v1/findings/"+c.Finding.ID).json(t, &d)
	if d.Proof == nil || len(d.Proof.Steps) != 1 || d.Proof.Steps[0].Output == "" {
		t.Fatalf("proof on the finding page: %+v", d.Proof)
	}
	// Tampering with the proof takes "verified" away from the timeline.
	os.WriteFile(filepath.Join(c.EvidenceBundle, "crash.input"), []byte("changed"), 0o600)
	d = FindingDetail{}
	e.get("/api/v1/findings/"+c.Finding.ID).json(t, &d)
	if d.Proof != nil && len(d.Proof.Steps) != 0 {
		t.Fatalf("a changed proof is still shown: %+v", d.Proof)
	}
	e.get("/api/v1/findings/"+c.Finding.ID+"/proof-timeline").json(t, &tl)
	if tl.CurrentLabel != "likely" || *tl.Steps[len(tl.Steps)-1].SignatureValid {
		t.Fatalf("tampered timeline: %+v", tl)
	}
}

// The finding page reads a generated test, its output and the second run from
// the proof, and nothing outside its folder.
func TestProofRunSteps(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "proof")
	write := func(name, text string) {
		t.Helper()
		_ = os.MkdirAll(dir, 0o700)
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("result.json", `{"test":{"path":"greet_test.go","command":["go","test"],"file":"proof-greet_test.go"},"control":{"file":"greet.go","line":5,"reached":true,"still_shown":false}}`)
	write("proof-greet_test.go", "package shop")
	write("output.txt", strings.Repeat("x", maxProofText+10))
	write("second-run.txt", "exit 97")
	s := proofRunSteps(dir)
	if len(s) != 2 || s[0].Request != "package shop" || !strings.Contains(s[0].Title, "greet_test.go") || !strings.HasSuffix(s[0].Output, "in the evidence file)") ||
		s[1].Output != "exit 97" || !strings.Contains(s[1].Title, "line 5 of greet.go") {
		t.Fatalf("%+v", s)
	}
	if err := os.WriteFile(filepath.Join(parent, "secret.txt"), []byte("no"), 0o600); err != nil {
		t.Fatal(err)
	}
	write("result.json", `{"test":{"path":"a","file":"../secret.txt"}}`)
	if s := proofRunSteps(dir); len(s) != 1 || s[0].Request != "" {
		t.Fatalf("%+v", s)
	}
	if s := proofRunSteps(parent); s != nil {
		t.Fatalf("%+v", s)
	}
}

func TestREQ_WP3_ApiCrashThatDoesNotReplayStaysLead(t *testing.T) {
	useEngineFakes(t, false)
	e := newTestEnv(t)
	pid := goFuzzProject(t, e)
	var run FuzzRun
	e.send("POST", "/api/v1/fuzz/runs", map[string]any{"project_id": pid, "target": "FuzzParseHeader", "max_duration_s": 30}).json(t, &run)
	run = e.waitFuzz(run.ID)
	c := run.Crashes[0]
	if c.Label != "lead" || !c.NotReproduced || c.EvidenceBundle != "" || c.ReplaysPassed != 0 {
		t.Fatalf("crash: %+v", c)
	}
	var tl ProofTimeline
	e.get("/api/v1/findings/"+c.Finding.ID+"/proof-timeline").json(t, &tl)
	if tl.CurrentLabel != "lead" || tl.Steps[len(tl.Steps)-1].Kind != "not_reproduced" {
		t.Fatalf("timeline: %+v", tl)
	}
}

func TestEngines_FuzzNeedsAnIsolatedSandbox(t *testing.T) {
	useEngineFakes(t, true)
	engineSandboxes = func() []sandbox.Runner { return []sandbox.Runner{sandbox.NewBasic(sandbox.BasicConfig{})} }
	e := newTestEnv(t)
	pid := goFuzzProject(t, e)
	r := e.send("POST", "/api/v1/fuzz/runs", map[string]any{"project_id": pid, "target": "FuzzParseHeader"})
	if r.StatusCode != 503 || !strings.Contains(string(r.body), "isolated container or virtual machine") {
		t.Fatalf("basic only: %d %s", r.StatusCode, r.body)
	}
	for _, bad := range []map[string]any{
		{"project_id": pid, "target": "FuzzNope"},
		{"project_id": pid, "target": "FuzzParseHeader", "max_duration_s": 5},
		{"project_id": pid, "target": "FuzzParseHeader", "engine": "libfuzzer"},
		{"project_id": pid, "target": "FuzzParseHeader", "seeds": "../x"},
	} {
		if r := e.send("POST", "/api/v1/fuzz/runs", bad); r.StatusCode != 422 {
			t.Errorf("%v: %d %s", bad, r.StatusCode, r.body)
		}
	}
}

func TestEngines_FixProofShowsPatchTestsValidated(t *testing.T) {
	useEngineFakes(t, true)
	e := newTestEnv(t)
	pid := goFuzzProject(t, e)
	var run FuzzRun
	e.send("POST", "/api/v1/fuzz/runs", map[string]any{"project_id": pid, "target": "FuzzParseHeader", "max_duration_s": 30}).json(t, &run)
	run = e.waitFuzz(run.ID)
	c := run.Crashes[0]
	f, _ := e.srv.fnd.Get(context.Background(), pid, c.Finding.ID)
	writeFixProof(t, e, pid, f)
	var tl ProofTimeline
	e.get("/api/v1/findings/"+f.UID+"/proof-timeline").json(t, &tl)
	var kinds []string
	for _, s := range tl.Steps {
		kinds = append(kinds, s.Kind)
	}
	if got := strings.Join(kinds, ","); got != "detected,reproduced,replayed,signed,patch_applied,tests_passed,validated" {
		t.Fatalf("timeline kinds: %s", got)
	}
}

// writeFixProof signs a fix bundle the way kestiro fix does.
func writeFixProof(t *testing.T, e *testEnv, projectID string, f *findings.Finding) {
	t.Helper()
	signerDir := keysDir(e.home)
	signer := mustSigner(t, signerDir)
	dir := filepath.Join(e.home, "evidence", safePart(projectID), safePart(f.ID)+"-fix-20991231T000000Z-abc123")
	os.MkdirAll(dir, 0o700)
	doc, _ := json.Marshal(map[string]any{"finding": map[string]any{"id": f.ID}, "branch": "kestiro/fix-" + f.ID, "commit": "0123456789abcdef",
		"test_command": "go test ./...", "review_model": "openai:gpt-review", "regression_test": map[string]any{"path": "header_test.go"},
		"created_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)})
	os.WriteFile(filepath.Join(dir, "fix.json"), doc, 0o600)
	os.WriteFile(filepath.Join(dir, "fix.patch"), []byte("--- a\n+++ b\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "tests.txt"), []byte("ok\n"), 0o600)
	signBundle(t, dir, signer, "fix-proof")
}

func mustSigner(t *testing.T, dir string) *evidence.Signer {
	t.Helper()
	s, err := evidence.LoadOrCreateSigner(dir)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func signBundle(t *testing.T, dir string, s *evidence.Signer, kind string) {
	t.Helper()
	if _, err := evidence.Bundle(dir, evidence.Predicate{Kind: kind}, s); err != nil {
		t.Fatal(err)
	}
}
