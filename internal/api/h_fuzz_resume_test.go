// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/fuzz"
	"github.com/codefreex/kestiro/pkg/guard/killswitch"
	"github.com/codefreex/kestiro/pkg/sandbox"
)

// heldSandbox holds each fuzz slice until the test lets it go.
type heldSandbox struct {
	engFakeSandbox
	started chan struct{}
}

func (h *heldSandbox) Run(ctx context.Context, sp sandbox.Spec) (sandbox.Result, error) {
	h.started <- struct{}{}
	<-ctx.Done()
	return sandbox.Result{}, ctx.Err()
}

// Stop agents ends a fuzz run at once, nothing starts while it is on, and
// the run continues afterwards to a confirmed crash.
func TestREQ_INT009_FuzzRunContinuesFromTheConsole(t *testing.T) {
	useEngineFakes(t, true)
	working := engineSandboxes
	held := &heldSandbox{started: make(chan struct{}, 1)}
	engineSandboxes = func() []sandbox.Runner { return []sandbox.Runner{held} }
	t.Cleanup(func() { engineSandboxes = working })
	e := newTestEnv(t)
	pid := goFuzzProject(t, e)
	var run FuzzRun
	e.send("POST", "/api/v1/fuzz/runs", map[string]any{"project_id": pid, "target": "FuzzParseHeader", "max_duration_s": 30}).json(t, &run)
	<-held.started
	begin := time.Now()
	if _, err := e.srv.kill.Stop(context.Background(), killswitch.Request{Scope: killswitch.ScopeGlobal, Reason: "test", Actor: "person"}); err != nil {
		t.Fatal(err)
	}
	run = e.waitFuzz(run.ID)
	if took := time.Since(begin); took > time.Second || run.Status != fuzz.StatusStopped || !run.CanContinue {
		t.Fatalf("after %s: %+v", took, run)
	}
	if r := e.send("POST", "/api/v1/fuzz/runs/"+run.ID+"/resume", nil); r.StatusCode != 409 || !strings.Contains(string(r.body), "Resume agents") {
		t.Fatalf("%d %s", r.StatusCode, r.body)
	}
	if _, err := e.srv.kill.Resume(context.Background(), killswitch.Request{Scope: killswitch.ScopeGlobal, Reason: "checked it", Actor: "person"}); err != nil {
		t.Fatal(err)
	}
	engineSandboxes = working
	if r := e.send("POST", "/api/v1/fuzz/runs/"+run.ID+"/resume", nil); r.StatusCode != 202 {
		t.Fatalf("%d %s", r.StatusCode, r.body)
	}
	run = e.waitFuzz(run.ID)
	if run.Status != fuzz.StatusDone || len(run.Crashes) != 1 || run.Crashes[0].Label != "verified" {
		t.Fatalf("%+v", run)
	}
}
