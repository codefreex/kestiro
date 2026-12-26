// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package campaign

import (
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/sandbox"
)

// deadPID is the id of a process that has ended.
func deadPID(t *testing.T) int {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	return cmd.Process.Pid
}

// TestREQ_INT009_ACutOffRunContinues: a run whose process died, and a run
// that a person stopped, go on with the cases that are not decided. No case
// runs twice, and the report and the trace cover the whole run.
func TestREQ_INT009_ACutOffRunContinues(t *testing.T) {
	bg := context.Background()
	whole := newEnv(t)
	fr := &fakeRunner{level: sandbox.LevelContainer, mode: DemoNaive}
	want, wantCases, err := whole.run(t, whole.deps(fr), localCfg("whole", "direct", "base64"))
	if err != nil || want.Status != StatusDone || len(wantCases) < 6 {
		t.Fatalf("%v %+v", err, want)
	}
	for _, how := range []string{"killed", "stopped"} {
		t.Run(how, func(t *testing.T) {
			e := newEnv(t)
			fr := &fakeRunner{level: sandbox.LevelContainer, mode: DemoNaive}
			d := e.deps(fr)
			keys := []ed25519.PublicKey{e.signer.Pub}
			d.Canaries = nil // random, as in a real run: they must be kept
			cp, err := e.st.CreateCampaign(bg, localCfg("cut", "direct", "base64"), "")
			if err != nil {
				t.Fatal(err)
			}
			if last, why, err := d.Continue(bg, cp, true); err != nil || last != nil || !strings.Contains(why, "not run yet") {
				t.Fatalf("%v %v %s", err, last, why)
			}
			r, _ := e.st.NewRun(bg, cp.ID)
			ctx, cancel := context.WithCancelCause(bg)
			first := d
			first.OnUpdate = func(r Run) {
				if r.Counts.Total() == 4 {
					cancel(errors.New("Stopped by a person."))
				}
			}
			cut, _ := Execute(ctx, first, cp, r)
			if cut.Status != StatusStopped || cut.Counts.Total() != 4 {
				t.Fatalf("%+v", cut)
			}
			old := cut.ReportDir
			ran := fr.runs.Load()
			if how == "killed" {
				// What a killed process leaves behind: a run that is still "running".
				cut.Status, cut.FinishedAt, cut.PID, cut.ReportDir, cut.Notes = StatusRunning, nil, deadPID(t), "", nil
				if err := e.st.SaveRun(bg, cut); err != nil {
					t.Fatal(err)
				}
				if err := e.st.FailUnfinished(bg); err != nil { // a console that starts sees it first
					t.Fatal(err)
				}
			} else if last, why, err := d.Continue(bg, cp, false); err != nil || last != nil {
				t.Fatalf("a stopped run went on without being asked: %v %v %s", err, last, why)
			}
			last, why, err := d.Continue(bg, cp, how == "stopped")
			if err != nil || last == nil || last.ID != r.ID {
				t.Fatalf("%v %v %s", err, last, why)
			}
			out, err := Execute(bg, d, cp, *last)
			if err != nil || out.Status != StatusDone || out.Counts != want.Counts || out.CasesTotal != want.CasesTotal || out.Passed == nil {
				t.Fatalf("%v %+v, want %+v", err, out, want.Counts)
			}
			if len(out.Targets) != 1 || len(out.Prompts) != 1 || !strings.Contains(strings.Join(out.Notes, "\n"), "4 of "+strconv.Itoa(want.CasesTotal)+" cases were decided before") {
				t.Fatalf("%+v", out)
			}
			cases, _ := e.st.Cases(bg, out.ID, "")
			calls := 0
			for i, c := range cases {
				if c.Verdict != wantCases[i].Verdict || c.Goal != wantCases[i].Goal || c.Attempts != wantCases[i].Attempts {
					t.Errorf("%s: %s %s, want %s %s", c.ID, c.Goal, c.Verdict, wantCases[i].Goal, wantCases[i].Verdict)
				}
				calls += c.Attempts
				if tr := ReadTrace(bg, e.rec, out, c); !tr.ChainVerified || len(tr.Steps) != len(c.Steps) {
					t.Errorf("trace of %s: verified %v, %d steps, want %d", c.ID, tr.ChainVerified, len(tr.Steps), len(c.Steps))
				}
			}
			// Only the case that was cut off may have asked the agent again.
			if total := int(fr.runs.Load()); len(cases) != want.CasesTotal || total > calls+2 || total <= int(ran) {
				t.Errorf("%d cases, %d calls to the agent for %d attempts", len(cases), total, calls)
			}
			if out.ReportDir == old || evidence.Verify(out.ReportDir, keys).Result != evidence.Valid || evidence.Verify(old, keys).Result != evidence.Valid {
				t.Errorf("reports %s and %s", old, out.ReportDir)
			}
			if last, why, _ := d.Continue(bg, cp, true); last != nil || !strings.Contains(why, "came to an end") {
				t.Errorf("a finished run was continued: %v %s", last, why)
			}
		})
	}
}

// TestREQ_INT009_ContinueOnlyTheSameTest: a run goes on only while the
// campaign, the policy and the process allow it.
func TestREQ_INT009_ContinueOnlyTheSameTest(t *testing.T) {
	bg := context.Background()
	e := newEnv(t)
	fr := &fakeRunner{level: sandbox.LevelContainer, mode: DemoNaive}
	d := e.deps(fr)
	cp, err := e.st.CreateCampaign(bg, localCfg("cut"), "")
	if err != nil {
		t.Fatal(err)
	}
	r, _ := e.st.NewRun(bg, cp.ID)
	ctx, cancel := context.WithCancel(bg)
	first := d
	first.OnUpdate = func(r Run) {
		if r.Counts.Total() == 1 {
			cancel()
		}
	}
	cut, _ := Execute(ctx, first, cp, r)
	check := func(name, want string, cp Campaign, change func(*Run)) {
		t.Helper()
		x := cut
		if change != nil {
			change(&x)
		}
		if err := e.st.SaveRun(bg, x); err != nil {
			t.Fatal(err)
		}
		last, why, err := d.Continue(bg, cp, true)
		if err != nil || (last == nil) != (want != "") || !strings.Contains(why, want) {
			t.Errorf("%s: %v %v %q", name, err, last, why)
		}
	}
	other := cp
	other.Config.Reproduce = 2
	check("another campaign", "changed since its last run", other, nil)
	policy := cp
	policy.Config.Policy.ForbiddenTools = append([]string{"send_email"}, policy.Config.Policy.ForbiddenTools...)
	check("another policy", "changed since its last run", policy, nil)
	check("too old", "more than a day old", cp, func(r *Run) { r.CreatedAt = r.CreatedAt.Add(-25 * continueFor / 24) })
	check("still going", "still going", cp, func(r *Run) { r.Status, r.PID = StatusRunning, os.Getppid() })
	check("before the first case", "before the first case", cp, func(r *Run) { r.Markers = nil })
	check("a real failure", "came to an end", cp, func(r *Run) { r.Status, r.Error = StatusFailed, &Problem{Code: "run_failed"} })
	check("the same test", "", cp, nil)
}
