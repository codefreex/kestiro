// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package deliver_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/codehost"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/fix"
	"github.com/codefreex/kestiro/pkg/fix/deliver"
)

// TestREQ_FIX008_OneFixAtATime: the console, a schedule and a watcher may ask
// in the same moment. One of them makes the fix.
func TestREQ_FIX008_OneFixAtATime(t *testing.T) {
	w := newWorld(t, codehost.GitHub)
	res := w.fixed(escaped, nil)
	var runs, refused atomic.Int32
	var wg sync.WaitGroup
	start, busy := make(chan struct{}), make(chan struct{})
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, _, err := w.s.Make(context.Background(), deliver.MakeRun{Finding: w.f, By: "ada", Root: w.root, Run: func(context.Context) (*fix.Result, error) {
				runs.Add(1)
				<-busy
				return res, nil
			}})
			if code(err) == core.ExitUsage && strings.Contains(err.Error(), "being made already") {
				if refused.Add(1) == 7 {
					close(busy)
				}
			} else if err != nil {
				t.Error(err)
			}
		}()
	}
	close(start)
	timer := time.AfterFunc(30*time.Second, func() {
		if refused.Load() < 7 {
			t.Errorf("%d fixes were made at once", runs.Load())
			close(busy)
		}
	})
	defer timer.Stop()
	wg.Wait()
	if runs.Load() != 1 {
		t.Fatalf("%d fixes were made", runs.Load())
	}
}

// slow waits before it publishes a branch.
type slow struct {
	codehost.Host
	at, on chan struct{}
}

func (s slow) PushBranch(ctx context.Context, p codehost.PushRequest) (*codehost.PushResult, error) {
	close(s.at)
	<-s.on
	return s.Host.PushBranch(ctx, p)
}

// TestREQ_FIX008_ASlowHostKeepsItsPlace: publishing a big change can take
// longer than a reservation, and nobody else gets in between.
func TestREQ_FIX008_ASlowHostKeepsItsPlace(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, codehost.GitHub)
	r := w.ready(escaped, nil)
	var skip atomic.Int64
	w.s.Now = func() time.Time { return time.Now().Add(time.Duration(skip.Load())) }
	w.s.Beat = 20 * time.Millisecond
	open := w.s.Open
	at, on := make(chan struct{}), make(chan struct{})
	w.s.Open = func(ctx context.Context, remote string, a codehost.Accounts) (codehost.Host, codehost.Account, error) {
		h, acc, err := open(ctx, remote, a)
		return slow{h, at, on}, acc, err
	}
	done := make(chan error)
	go func() { _, err := w.s.OpenPull(ctx, r.ID, "ada", true); done <- err }()
	<-at
	for range 3 { // six minutes pass
		skip.Add(int64(2 * time.Minute))
		time.Sleep(200 * time.Millisecond)
	}
	if _, err := w.s.Undo(ctx, r.ID, "bob"); !errors.Is(err, deliver.ErrBusy) {
		t.Errorf("somebody else got in: %v", err)
	}
	close(on)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	w.s.Open = open
	if _, err := w.s.Undo(ctx, r.ID, "bob"); err != nil {
		t.Errorf("it is still reserved: %v", err)
	}
}

// TestREQ_UI020_ABranchOnTheHostIsNamed: taking back a fix whose branch was
// published, but never proposed, says that the branch is still there.
func TestREQ_UI020_ABranchOnTheHostIsNamed(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, codehost.GitHub)
	r := w.ready(escaped, nil)
	w.host.FailOnce("POST", "/pulls", 422)
	if _, err := w.s.OpenPull(ctx, r.ID, "ada", true); err == nil {
		t.Fatal("it was opened")
	}
	r, err := w.s.Undo(ctx, r.ID, "ada")
	if err != nil || r.Status != deliver.StatusUndone || !strings.Contains(r.Undo.Text, "The branch "+r.Result.Branch+" is still on ") {
		t.Fatalf("%v %+v", err, r.Undo)
	}
}

// TestREQ_CMP023_ALockFileThatCannotBeReadClosesNothing: a deployed version
// with a broken lock file says nothing about the package.
func TestREQ_CMP023_ALockFileThatCannotBeReadClosesNothing(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, codehost.GitHub)
	lock := func(versions ...string) string {
		out := `{"name":"shop","lockfileVersion":3,"packages":{"":{"name":"shop"}`
		for i, v := range versions {
			out += `,"node_modules/` + strings.Repeat("a/node_modules/", i) + `minimist":{"version":"` + v + `"}`
		}
		return out + "}}"
	}
	in := findings.Input{}
	in.Kind, in.RuleID, in.Title, in.Severity, in.Label = "deps", "GHSA-minimist", "minimist has a known flaw", core.SevHigh, core.LabelLikely
	in.Location = core.Location{File: "package-lock.json", StartLine: 1, Snippet: "minimist@1.2.5"}
	in.Remediation = "Upgrade minimist to 1.2.6 or later."
	w.f = w.add(in)
	signer, err := evidence.NewSigner()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ name, text, state, says string }{
		{"broken", "<<<<<<< HEAD\n" + lock("1.2.5"), deliver.DeployUnknown, "is not known"},
		{"one copy left", lock("1.2.8", "1.2.5"), deliver.DeployStill, "still at 1.2.5"},
		{"every copy", lock("1.2.8", "1.2.6"), deliver.DeployFixed, "at 1.2.6 and 1.2.8"},
	} {
		res := w.fixed(map[string]string{"package-lock.json": c.text}, nil)
		list, err := w.s.Deployed(ctx, deliver.DeployRun{ProjectID: w.pid, Root: w.root, By: "ada", Signer: signer, EvidenceDir: t.TempDir(), TempDir: t.TempDir(), Commit: res.Commit, Findings: []string{w.f.ID}})
		if err != nil || len(list) != 1 || list[0].State != c.state || !strings.Contains(list[0].Detail, c.says) {
			t.Fatalf("%s: %v %+v", c.name, err, list[0])
		}
		if closed := list[0].Status == core.StatusFixed; closed != (c.state == deliver.DeployFixed) {
			t.Errorf("%s: the finding is %s", c.name, list[0].Status)
		}
		git(t, w.root, "branch", "-D", res.Branch)
	}
}
