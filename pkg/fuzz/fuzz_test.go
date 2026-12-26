// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fuzz

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/binary/crash"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/store"
)

// wrappedOut builds what the sandbox prints for a wrapped run.
func wrappedOut(exit int, log string, arts map[string][]byte) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "%s%d\n%s\n%s\n%s\n", markStatus, exit, markLogBegin, log, markLogEnd)
	for name, data := range arts {
		fmt.Fprintf(&b, "%s%s %s\n", markArtifact, name, base64.StdEncoding.EncodeToString(data))
	}
	return []byte(b.String())
}

// fakeSandbox stands in for Docker: it answers the fuzz run and each
// replay with scripted output and records every spec it was given.
type fakeSandbox struct {
	mu      sync.Mutex
	name    string
	level   sandbox.Level
	fuzz    []byte
	replays [][]byte
	n       int
	specs   []sandbox.Spec
}

func (f *fakeSandbox) Name() string                    { return f.name }
func (f *fakeSandbox) Isolation() sandbox.Level        { return f.level }
func (f *fakeSandbox) Available(context.Context) error { return nil }
func (f *fakeSandbox) NeedsImage() bool                { return f.level == sandbox.LevelContainer }
func (f *fakeSandbox) Run(ctx context.Context, sp sandbox.Spec) (sandbox.Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.specs = append(f.specs, sp)
	script := sp.Cmd[len(sp.Cmd)-1]
	res := sandbox.Result{Runner: f.name, Isolation: f.level, Duration: 40 * time.Millisecond}
	if strings.Contains(script, "kestiro-replay") || strings.Contains(script, "replay.input") {
		out := f.replays[f.n%len(f.replays)]
		f.n++
		res.Stdout = out
		return res, nil
	}
	res.Stdout = f.fuzz
	return res, nil
}

func fixtureRoot(t *testing.T, name string) string {
	t.Helper()
	p, err := filepath.Abs(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

const goPanicLog = `--- FAIL: FuzzParseHeader (0.00s)
    testing.go:1591: panic: runtime error: index out of range [202] with length 4
        goroutine 7 [running]:
        runtime/debug.Stack()
        	/usr/local/go/src/runtime/debug/stack.go:26 +0x5e
        panic({0x5f1e20?, 0xc0000aa018?})
        	/usr/local/go/src/runtime/panic.go:791 +0x132
        example.com/kvparse.ParseHeader({0xc000016270, 0x4, 0x4})
        	/work/header.go:14 +0x1a5
        example.com/kvparse.FuzzParseHeader.func1(0x0?, {0xc000016270, 0x4, 0x4})
        	/work/header_fuzz_test.go:10 +0x2c
FAIL
`

const asanLog = `==41==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x60200000001c at pc 0x4f2e1d bp 0x7ffc sp 0x7ffc
WRITE of size 13 at 0x60200000001c thread T0
    #0 0x4f2e1c in __asan_memcpy (/work/.kestiro-fuzz/bin/target+0x4f2e1c)
    #1 0x55c9e0 in parse_record /work/record.c:15:2
    #2 0x55c9f0 in LLVMFuzzerTestOneInput /work/fuzz_record.c:10:2

SUMMARY: AddressSanitizer: heap-buffer-overflow /work/record.c:15:2 in parse_record
`

type env struct {
	db     *store.DB
	st     *findings.Store
	signer *evidence.Signer
	proj   *findings.Project
	evDir  string
}

func newEnv(t *testing.T, root string) *env {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "k.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	signer, err := evidence.NewSigner()
	if err != nil {
		t.Fatal(err)
	}
	st := findings.New(db, findings.Options{Trusted: []ed25519.PublicKey{signer.Pub}})
	p, err := st.EnsureProject(ctx, root, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	return &env{db: db, st: st, signer: signer, proj: p, evDir: t.TempDir()}
}

func (e *env) prove(t *testing.T, root string, res *Result) {
	t.Helper()
	if err := Prove(context.Background(), ProveOptions{Store: e.st, ProjectID: e.proj.ID, Signer: e.signer, EvidenceDir: e.evDir}, root, res); err != nil {
		t.Fatal(err)
	}
}

func TestREQ_WP3_FuzzGoParserReplaysAndConfirms(t *testing.T) {
	root := fixtureRoot(t, "goparser")
	target, err := FindTarget(root, "FuzzParseHeader")
	if err != nil {
		t.Fatal(err)
	}
	input := []byte("go test fuzz v1\n[]byte(\"KV\\xc8ab\")\n")
	fs := &fakeSandbox{name: "docker", level: sandbox.LevelContainer,
		fuzz:    wrappedOut(1, "fuzz: elapsed: 3s, execs: 41234 (13700/sec), new interesting: 2 (total: 3)\n"+goPanicLog, map[string][]byte{"582528ddfad69eb5": input}),
		replays: [][]byte{wrappedOut(1, goPanicLog, nil)}}
	r := &Runner{Sandboxes: []sandbox.Runner{fs, sandbox.NewBasic(sandbox.BasicConfig{})}}
	res, err := r.Fuzz(context.Background(), Spec{Root: root, Target: target, Duration: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if res.Engine != EngineGo || res.Runner != "docker" || res.Execs != 41234 || res.Image != "golang:1.21" {
		t.Fatalf("result: %+v", res)
	}
	if len(res.Crashes) != 1 {
		t.Fatalf("crashes: %+v", res.Crashes)
	}
	c := res.Crashes[0]
	if c.ReplaysPassed != 3 || c.ReplaysTotal != 3 || !c.Reproduced() || c.Kind != "index-out-of-range" {
		t.Fatalf("crash: %+v", c)
	}
	// Four sandbox runs (fuzz + three replays), every one isolated and offline,
	// each replay fed the crash input on standard input.
	if len(fs.specs) != 4 {
		t.Fatalf("%d sandbox runs, want 4", len(fs.specs))
	}
	for i, sp := range fs.specs {
		if sp.Purpose != sandbox.PurposeVerify || sp.Network != sandbox.NetworkNone || sp.WorkDir.Mode != sandbox.MountCopy {
			t.Errorf("run %d: %+v", i, sp)
		}
		if i > 0 && string(sp.Stdin) != string(input) {
			t.Errorf("replay %d did not get the crash input", i)
		}
	}
	if !strings.Contains(fs.specs[0].Cmd[2], "-fuzz='^FuzzParseHeader$'") || !strings.Contains(fs.specs[0].Cmd[2], "-fuzztime=60s") {
		t.Errorf("fuzz command: %s", fs.specs[0].Cmd[2])
	}

	e := newEnv(t, root)
	e.prove(t, root, res)
	f, err := e.st.Get(context.Background(), e.proj.ID, c.FindingUID)
	if err != nil {
		t.Fatal(err)
	}
	if f.Label != core.LabelVerified || f.EvidenceRef == "" || c.Label != core.LabelVerified {
		t.Fatalf("finding: label %s evidence %q", f.Label, f.EvidenceRef)
	}
	if f.Location.File != "header.go" || f.Location.StartLine != 14 || f.CWE != "CWE-129" {
		t.Errorf("finding location: %+v %s", f.Location, f.CWE)
	}
	rep := evidence.Verify(c.Evidence, []ed25519.PublicKey{e.signer.Pub})
	if rep.Result != evidence.Valid || rep.Statement.Predicate.Kind != findings.ProofKind || rep.Statement.Predicate.Counts["replays_passed"] != 3 {
		t.Fatalf("bundle: %+v", rep)
	}
	got, _ := os.ReadFile(filepath.Join(c.Evidence, "crash.input"))
	if string(got) != string(input) {
		t.Error("the bundle does not hold the crash input")
	}
}

func TestREQ_WP3_FuzzCParserConfirmsHeapOverflow(t *testing.T) {
	root := fixtureRoot(t, "cparser")
	target, err := FindTarget(root, "fuzz_record.c")
	if err != nil {
		t.Fatal(err)
	}
	fs := &fakeSandbox{name: "gvisor", level: sandbox.LevelUserKernel,
		fuzz:    wrappedOut(1, "#2097152\tpulse  cov: 12 ft: 13 corp: 4/12b\n"+asanLog+"stat::number_of_executed_units: 2100345\n", map[string][]byte{"crash-6b1e": []byte("R\x0dAAAAAAAAAAAAA")}),
		replays: [][]byte{wrappedOut(1, asanLog, nil)}}
	r := &Runner{Sandboxes: []sandbox.Runner{fs}}
	res, err := r.Fuzz(context.Background(), Spec{Root: root, Target: target, Duration: 30 * time.Second, Image: "example/clang@sha256:" + strings.Repeat("a", 64)})
	if err != nil {
		t.Fatal(err)
	}
	cmd := fs.specs[0].Cmd[2]
	for _, want := range []string{"clang -g -O1 -fsanitize=fuzzer,address,undefined", "'fuzz_record.c' 'record.c'", "-max_total_time=30", "-artifact_prefix=.kestiro-fuzz/art/"} {
		if !strings.Contains(cmd, want) {
			t.Errorf("build or fuzz command misses %q:\n%s", want, cmd)
		}
	}
	if res.Execs != 2100345 || res.Edges != 12 || len(res.Crashes) != 1 {
		t.Fatalf("result: %+v", res)
	}
	c := res.Crashes[0]
	if c.Kind != "heap-buffer-overflow" || c.Report.Access != "write" || !c.Reproduced() {
		t.Fatalf("crash: %+v", c)
	}
	e := newEnv(t, root)
	e.prove(t, root, res)
	f, _ := e.st.Get(context.Background(), e.proj.ID, c.FindingUID)
	if f.Label != core.LabelVerified || f.Severity != core.SevHigh || f.CWE != "CWE-122" || f.Location.File != "record.c" {
		t.Fatalf("finding: %+v", f)
	}
}

func TestREQ_WP3_CrashThatDoesNotReplayStaysLead(t *testing.T) {
	root := fixtureRoot(t, "goparser")
	target, _ := FindTarget(root, "FuzzParseHeader")
	fs := &fakeSandbox{name: "docker", level: sandbox.LevelContainer,
		fuzz: wrappedOut(1, goPanicLog, map[string][]byte{"flaky": []byte("go test fuzz v1\n[]byte(\"KVz\")\n")}),
		// Only the first replay crashes.
		replays: [][]byte{wrappedOut(1, goPanicLog, nil), wrappedOut(0, "ok  example.com/kvparse 0.01s\n", nil), wrappedOut(0, "ok\n", nil)}}
	r := &Runner{Sandboxes: []sandbox.Runner{fs}}
	res, err := r.Fuzz(context.Background(), Spec{Root: root, Target: target, Duration: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	c := res.Crashes[0]
	if c.ReplaysPassed != 1 || c.Reproduced() || !c.NotReproduced {
		t.Fatalf("crash: %+v", c)
	}
	e := newEnv(t, root)
	e.prove(t, root, res)
	f, _ := e.st.Get(context.Background(), e.proj.ID, c.FindingUID)
	if f.Label != core.LabelLead || f.Status != core.StatusNotReproduced || c.Evidence != "" {
		t.Fatalf("finding: label %s status %s evidence %q", f.Label, f.Status, c.Evidence)
	}
	hist, _ := e.st.History(context.Background(), f.UID)
	found := false
	for _, ev := range hist {
		if strings.Contains(ev.Reason, "replayed 1 of 3") {
			found = true
		}
	}
	if !found {
		t.Errorf("history does not say why: %+v", hist)
	}
}

func TestREQ_WP3_BasicRunnerRefusesUntrustedBinaries(t *testing.T) {
	root := fixtureRoot(t, "cparser")
	target, _ := FindTarget(root, "fuzz_record.c")
	r := &Runner{Sandboxes: []sandbox.Runner{sandbox.NewBasic(sandbox.BasicConfig{})}}
	_, err := r.Fuzz(context.Background(), Spec{Root: root, Target: target, Duration: time.Minute})
	if core.CodeOf(err) != core.ExitRefused || !strings.Contains(err.Error(), "isolated container or virtual machine") {
		t.Fatalf("basic runner: %v", err)
	}
	// Asking for the basic runner by name is refused too.
	r = &Runner{Sandboxes: []sandbox.Runner{sandbox.NewBasic(sandbox.BasicConfig{})}, Preference: "basic"}
	if _, err := r.Fuzz(context.Background(), Spec{Root: root, Target: target, Duration: time.Minute}); core.CodeOf(err) != core.ExitRefused {
		t.Fatalf("basic by name: %v", err)
	}
}

func TestFuzz_BuildFailureIsReported(t *testing.T) {
	root := fixtureRoot(t, "cparser")
	target, _ := FindTarget(root, "fuzz_record.c")
	fs := &fakeSandbox{name: "docker", level: sandbox.LevelContainer,
		fuzz: wrappedOut(127, "sh: 1: clang: not found\n", nil), replays: [][]byte{nil}}
	r := &Runner{Sandboxes: []sandbox.Runner{fs}}
	_, err := r.Fuzz(context.Background(), Spec{Root: root, Target: target, Duration: time.Minute})
	if err == nil || !strings.Contains(err.Error(), "clang: not found") {
		t.Fatalf("build failure: %v", err)
	}
}

func TestFuzz_SpecChecks(t *testing.T) {
	root := fixtureRoot(t, "goparser")
	target, _ := FindTarget(root, "FuzzParseHeader")
	for _, s := range []Spec{
		{Root: root, Target: target, Duration: time.Second},
		{Root: root, Target: target, Duration: 25 * time.Hour},
		{Root: root, Target: target, Duration: time.Minute, Seeds: "../outside"},
		{Root: root, Target: target, Duration: time.Minute, Engine: EngineLibFuzzer},
	} {
		if err := Validate(&s); err == nil {
			t.Errorf("accepted %+v", s)
		}
	}
}

func TestFuzz_DiscoverAndSuggest(t *testing.T) {
	ts, err := Discover(fixtureRoot(t, "."))
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, x := range ts {
		ids = append(ids, x.ID())
	}
	want := "cparser/fuzz_record.c,goparser/header_fuzz_test.go:FuzzParseHeader"
	if strings.Join(ids, ",") != want {
		t.Fatalf("targets %v, want %s", ids, want)
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "codec.go"), []byte("package codec\n\nfunc DecodeFrame(b []byte) (int, error) { return 0, nil }\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "png.c"), []byte("int png_parse_chunk(const uint8_t *buf, size_t len) {\n return 0;\n}\n"), 0o600)
	sug, err := Suggest(dir)
	if err != nil || len(sug) != 2 {
		t.Fatalf("suggestions: %+v %v", sug, err)
	}
	if !strings.Contains(sug[0].Harness, "func FuzzDecodeFrame(f *testing.F)") || !strings.Contains(sug[1].Harness, "LLVMFuzzerTestOneInput") {
		t.Errorf("harnesses:\n%s\n%s", sug[0].Harness, sug[1].Harness)
	}
	// A suggested Go harness compiles.
	if gobin, err := exec.LookPath("go"); err == nil && !testing.Short() {
		os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module codec\ngo 1.21\n"), 0o600)
		os.WriteFile(filepath.Join(dir, sug[0].SaveAs), []byte(sug[0].Harness), 0o600)
		os.Remove(filepath.Join(dir, "png.c"))
		cmd := exec.Command(gobin, "vet", ".")
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GOWORK=off", "GOFLAGS=")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("suggested harness does not compile: %v\n%s", err, out)
		}
	}
}

func TestFuzz_ParseWrappedKeepsNamesSafe(t *testing.T) {
	out := wrappedOut(0, "x", map[string][]byte{"id:000000,sig:11,src:000000": []byte("A")})
	out = append(out, []byte(markArtifact+"README.txt "+base64.StdEncoding.EncodeToString([]byte("notes"))+"\n")...)
	w := parseWrapped(out)
	if len(w.Artifacts) != 1 || w.Artifacts[0].Name != "id_000000_sig_11_src_000000" {
		t.Fatalf("artifacts: %+v", w.Artifacts)
	}
}

// TestFuzz_RealGoFuzzer runs Go's own fuzzer on the committed fixture (our
// own test code, run like any test) and checks that crash triage reads its
// real output, and that three replays give the same signature.
func TestFuzz_RealGoFuzzer(t *testing.T) {
	if testing.Short() {
		t.Skip("short mode")
	}
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go is not installed")
	}
	work := t.TempDir()
	if err := copyTree(fixtureRoot(t, "goparser"), work); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) string {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, gobin, args...)
		cmd.Dir = work
		cmd.Env = append(os.Environ(), "GOWORK=off", "GOFLAGS=", "GOTOOLCHAIN=local")
		out, _ := cmd.CombinedOutput()
		return string(out)
	}
	out := run("test", "-run=^$", "-fuzz=^FuzzParseHeader$", "-fuzztime=90s", "-parallel=2", ".")
	rep, ok := crash.Parse(out)
	if !ok {
		t.Fatalf("the fuzzer found no crash:\n%s", tail(out, 3000))
	}
	if rep.Kind != "index-out-of-range" || rep.TopFrame() == nil || !strings.HasSuffix(rep.TopFrame().Function, "ParseHeader") {
		t.Fatalf("report: %+v", rep)
	}
	ents, _ := os.ReadDir(filepath.Join(work, "testdata", "fuzz", "FuzzParseHeader"))
	var name string
	for _, e := range ents {
		if e.Name() != "seed-ok" {
			name = e.Name()
		}
	}
	if name == "" {
		t.Fatal("no failing input was written")
	}
	for i := 0; i < Replays; i++ {
		r2, ok := crash.Parse(run("test", "-count=1", "-run=^FuzzParseHeader$/^"+name+"$", "."))
		if !ok || r2.Signature != rep.Signature {
			t.Fatalf("replay %d: %+v", i+1, r2)
		}
	}
}

// TestFuzz_RealLibFuzzer builds the C fixture with clang's libFuzzer and
// AddressSanitizer when available (Linux, usually) and fuzzes it briefly.
func TestFuzz_RealLibFuzzer(t *testing.T) {
	if testing.Short() {
		t.Skip("short mode")
	}
	clang, err := exec.LookPath("clang")
	if err != nil {
		t.Skip("clang is not installed")
	}
	work := t.TempDir()
	root := fixtureRoot(t, "cparser")
	bin := filepath.Join(work, "fuzzer")
	build := exec.Command(clang, "-g", "-O1", "-fsanitize=fuzzer,address", "-o", bin, filepath.Join(root, "fuzz_record.c"), filepath.Join(root, "record.c"))
	if out, err := build.CombinedOutput(); err != nil {
		t.Skipf("this clang cannot build libFuzzer targets: %v\n%s", err, out)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "-max_total_time=60", "-artifact_prefix="+work+string(os.PathSeparator))
	out, _ := cmd.CombinedOutput()
	rep, ok := crash.Parse(string(out))
	if !ok || rep.Kind != "heap-buffer-overflow" || rep.Access != "write" || rep.TopFrame().Function != "parse_record" {
		t.Fatalf("report %+v from:\n%s", rep, tail(string(out), 3000))
	}
}

// TestFuzz_RealSandbox fuzzes the Go fixture end to end in Docker. It pulls
// an image, so it runs only when KESTIRO_TEST_DOCKER=1 and Docker works.
func TestFuzz_RealSandbox(t *testing.T) {
	if os.Getenv("KESTIRO_TEST_DOCKER") != "1" {
		t.Skip("set KESTIRO_TEST_DOCKER=1 to fuzz in a real Docker sandbox")
	}
	d := sandbox.NewDocker(sandbox.DockerConfig{})
	if err := d.Available(context.Background()); err != nil {
		t.Skip("Docker is not available: ", err)
	}
	root := fixtureRoot(t, "goparser")
	target, _ := FindTarget(root, "FuzzParseHeader")
	r := &Runner{Sandboxes: []sandbox.Runner{d}, Log: func(s string) { t.Log(s) }}
	res, err := r.Fuzz(context.Background(), Spec{Root: root, Target: target, Duration: 60 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Crashes) == 0 || !res.Crashes[0].Reproduced() {
		t.Fatalf("result: %+v", res)
	}
}

func copyTree(src, dst string) error {
	return filepath.Walk(src, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		target := filepath.Join(dst, rel)
		if info.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(target, b, 0o644)
	})
}
