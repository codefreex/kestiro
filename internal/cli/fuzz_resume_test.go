// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/fuzz"
	"github.com/codefreex/kestiro/pkg/sandbox"
)

// fuzzFake answers fuzz slices; while cut is set they end with the command.
type fuzzFake struct {
	mu   sync.Mutex
	cut  context.CancelFunc
	runs int
}

func (f *fuzzFake) Name() string                    { return "docker" }
func (f *fuzzFake) Isolation() sandbox.Level        { return sandbox.LevelContainer }
func (f *fuzzFake) Available(context.Context) error { return nil }
func (f *fuzzFake) NeedsImage() bool                { return true }
func (f *fuzzFake) Run(ctx context.Context, _ sandbox.Spec) (sandbox.Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.runs++
	if f.cut != nil && f.runs == 2 {
		f.cut()
		<-ctx.Done()
		return sandbox.Result{}, ctx.Err()
	}
	return sandbox.Result{Runner: "docker", Isolation: sandbox.LevelContainer, Stdout: fuzz.SandboxAnswer(0, "fuzz: elapsed: 60s, execs: 100 (1/sec)\n", nil), Duration: time.Millisecond}, nil
}

func TestREQ_INT009_FuzzCommandContinues(t *testing.T) {
	engEnv(t)
	root := t.TempDir()
	for _, n := range []string{"go.mod", "header.go", "header_fuzz_test.go"} {
		b, err := os.ReadFile(filepath.Join("..", "..", "pkg", "fuzz", "testdata", "goparser", n))
		if err != nil {
			t.Skipf("fixture: %v", err)
		}
		if err := os.WriteFile(filepath.Join(root, n), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old := fuzzSandboxes
	t.Cleanup(func() { fuzzSandboxes = old })
	ctx, cancel := context.WithCancel(context.Background())
	fake := &fuzzFake{cut: cancel}
	fuzzSandboxes = func() []sandbox.Runner { return []sandbox.Runner{fake} }

	run := func(ctx context.Context, args ...string) (string, int) {
		var out bytes.Buffer
		app := &App{Out: &out, Err: &out}
		cmd := Root(app)
		cmd.SetArgs(append([]string{"--project", root}, args...))
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetIn(strings.NewReader(""))
		err := cmd.ExecuteContext(ctx)
		app.Close()
		if err != nil {
			out.WriteString(err.Error())
		}
		return out.String(), core.CodeOf(err)
	}
	out, code := run(ctx, "fuzz", "run", "FuzzParseHeader", "--time", "5m")
	i := strings.Index(out, "kestiro fuzz run --resume fzr_")
	if code != core.ExitPartial || i < 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	id := strings.Fields(out[i:])[4]
	if out, code := run(context.Background(), "fuzz", "crashes"); code != 0 || !strings.Contains(out, "continue with kestiro fuzz run --resume "+id) {
		t.Fatalf("exit %d: %s", code, out)
	}
	if out, code := run(context.Background(), "fuzz", "run", "--resume", id, "--time", "1m"); code != core.ExitUsage {
		t.Fatalf("exit %d: %s", code, out)
	}
	fake.cut = nil
	out, code = run(context.Background(), "fuzz", "run", "--resume", id)
	if code != 0 || !strings.Contains(out, "4m0s of 5m0s are left") || !strings.Contains(out, "500 runs") || fake.runs != 6 {
		t.Fatalf("exit %d after %d slices: %s", code, fake.runs, out)
	}
	if out, code := run(context.Background(), "fuzz", "run", "--resume", id); code != core.ExitUsage || !strings.Contains(out, "nothing to continue") {
		t.Fatalf("exit %d: %s", code, out)
	}
}
