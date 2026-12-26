// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/guard/killswitch"
	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/verify"
	"github.com/codefreex/kestiro/pkg/verify/verifytest"
)

// stopSwitch is Stop agents as another process uses it.
func stopSwitch(t *testing.T, c *vfyCLI) *killswitch.Switch {
	t.Helper()
	app := &App{Out: &strings.Builder{}, Err: &strings.Builder{}, ProjectDir: c.project, ConfigPath: c.cfg}
	ks, err := grdKill(context.Background(), app)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { app.Close() })
	return ks
}

// stopHeld presses Stop agents during its first run, which then lasts until
// something ends it.
type stopHeld struct {
	*verifytest.LocalRunner
	n     *int
	press func()
}

func (r stopHeld) Run(ctx context.Context, s sandbox.Spec) (sandbox.Result, error) {
	if *r.n++; *r.n == 1 {
		r.press()
		<-ctx.Done()
		return sandbox.Result{}, ctx.Err()
	}
	return r.LocalRunner.Run(ctx, s)
}

// Stop agents, pressed in another window, ends verify and the automatic
// check of a scan within a second. While it is on nothing runs, and both
// continue afterwards without paying the model again.
func TestStopAgentsEndsVerifyAndScan(t *testing.T) {
	c := vfyCLISetup(t, svFiles())
	ids := c.seed(t, vfyXSS())
	ks := stopSwitch(t, c)
	ctx := context.Background()
	var pressed time.Time
	n := 0
	press := func() {
		pressed = time.Now()
		if _, err := ks.Stop(ctx, killswitch.Request{Scope: killswitch.ScopeGlobal, Reason: "wrong project", Actor: "tester"}); err != nil {
			t.Error(err)
		}
	}
	resume := func() {
		if _, err := ks.Resume(ctx, killswitch.Request{Scope: killswitch.ScopeGlobal, Reason: "checked it", Actor: "tester"}); err != nil {
			t.Fatal(err)
		}
		vfySandboxRunners = func() []sandbox.Runner { return []sandbox.Runner{c.runner} }
	}
	hold := func() {
		n = 0
		vfySandboxRunners = func() []sandbox.Runner {
			return []sandbox.Runner{stopHeld{LocalRunner: c.runner, n: &n, press: press}}
		}
	}

	hold()
	out, errOut, code := c.run(t, "verify", ids[0])
	if took := time.Since(pressed); code != core.ExitPartial || took > 2*time.Second || !strings.Contains(errOut, "Stop agents ended this check; continue with kestiro verify --resume") || strings.Contains(errOut, "context canceled") {
		t.Fatalf("%d after %s\n%s\n%s", code, took, out, errOut)
	}
	paid := svProofs(c.fixer) + svProofs(c.checker)
	if _, errOut, code = c.run(t, "verify", ids[0]); code != core.ExitRefused || !strings.Contains(errOut, "wrong project") || !strings.Contains(errOut, "kestiro guard resume --all") {
		t.Fatalf("while stopped: %d %s", code, errOut)
	}
	rep := filepath.Join(t.TempDir(), "r.md")
	out, errOut, code = c.run(t, "--json", "scan", "--only", "code", "--format", "md", "-o", rep)
	s := svSummary(t, out)
	if code != core.ExitPartial || s.Verify == nil || s.Verify.Stopped != verify.StoppedAgents || svProofs(c.fixer)+svProofs(c.checker) != paid {
		t.Fatalf("a scan while stopped: %d %+v\n%s", code, s.Verify, errOut)
	}
	resume()
	if out, errOut, code = c.run(t, "verify", "--resume"); code != 0 || !strings.Contains(out, "Confirmed") || svProofs(c.fixer)+svProofs(c.checker) != paid {
		t.Fatalf("%d\n%s\n%s", code, out, errOut)
	}

	hold()
	out, errOut, code = c.run(t, "--json", "scan", "--only", "code", "--format", "md", "-o", rep)
	if s = svSummary(t, out); code != core.ExitPartial || s.Verify.Stopped != verify.StoppedAgents || time.Since(pressed) > 3*time.Second {
		t.Fatalf("%d after %s: %+v\n%s", code, time.Since(pressed), s.Verify, errOut)
	}
	if b, _ := os.ReadFile(rep); len(b) == 0 {
		t.Fatal("the report is missing")
	}
	resume()
	out, errOut, code = c.run(t, "--json", "scan", "--only", "code", "-o", rep, "--resume", s.ScanID)
	if s = svSummary(t, out); code != 0 || s.Verify.Confirmed < 1 {
		t.Fatalf("%d %+v\n%s", code, s.Verify, errOut)
	}
}

// Stop agents also ends the model review of a scan, and while it is on no
// model is asked at all. What the built-in checks found is stored.
func TestStopAgentsEndsTheModelReview(t *testing.T) {
	c := vfyCLISetup(t, svFiles())
	ks := stopSwitch(t, c)
	ctx := context.Background()
	calls := func() int { return len(c.fixer.Calls()) + len(c.checker.Calls()) }
	answer := c.fixer.Reply
	var pressed time.Time
	c.fixer.Reply = func(m verifytest.ModelCall) string {
		pressed = time.Now()
		if _, err := ks.Stop(ctx, killswitch.Request{Scope: killswitch.ScopeGlobal, Reason: "wrong project", Actor: "tester"}); err != nil {
			t.Error(err)
		}
		time.Sleep(4 * time.Second) // a slow model
		return answer(m)
	}
	rep := filepath.Join(t.TempDir(), "r.md")
	args := []string{"--json", "scan", "--only", "code", "--format", "md", "-o", rep, "--verify=false"}
	out, errOut, code := c.run(t, args...)
	took := time.Since(pressed)
	s := svSummary(t, out)
	if code != core.ExitPartial || took > 2*time.Second || calls() != 1 || !strings.Contains(out, "Stop agents ended the model review") || !strings.Contains(out, "kestiro scan --resume "+s.ScanID) {
		t.Fatalf("%d after %s, %d calls\n%s\n%s", code, took, calls(), out, errOut)
	}
	if list, _, _ := c.run(t, "findings", "list"); !strings.Contains(list, "KST-1") {
		t.Fatalf("what the built-in checks found is gone:\n%s", list)
	}

	c.fixer.Reply = answer
	out, _, code = c.run(t, args...)
	if s = svSummary(t, out); code != core.ExitPartial || calls() != 1 || !strings.Contains(out, "Stop agents is on, so the model review did not run") {
		t.Fatalf("a model was asked while stopped: %d, %d calls\n%s", code, calls(), out)
	}
	if _, err := ks.Resume(ctx, killswitch.Request{Scope: killswitch.ScopeGlobal, Reason: "checked it", Actor: "tester"}); err != nil {
		t.Fatal(err)
	}
	out, errOut, code = c.run(t, append(args, "--resume", s.ScanID)...)
	if s = svSummary(t, out); code != 0 || s.Status != "complete" || calls() < 2 {
		t.Fatalf("%d, %d calls\n%s\n%s", code, calls(), out, errOut)
	}
}
