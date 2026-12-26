// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fuzz

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/sandbox"
)

// sliceSandbox answers slice n with answers[n] and calls before first.
type sliceSandbox struct {
	mu      sync.Mutex
	answers [][]byte
	replay  []byte
	specs   []sandbox.Spec
	replays int
	before  func(slice int)
	onPlay  func(n int)
}

func (f *sliceSandbox) Name() string                    { return "docker" }
func (f *sliceSandbox) Isolation() sandbox.Level        { return sandbox.LevelContainer }
func (f *sliceSandbox) Available(context.Context) error { return nil }
func (f *sliceSandbox) NeedsImage() bool                { return true }
func (f *sliceSandbox) Run(ctx context.Context, sp sandbox.Spec) (sandbox.Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	res := sandbox.Result{Runner: "docker", Isolation: sandbox.LevelContainer, Duration: time.Millisecond}
	if strings.Contains(sp.Cmd[len(sp.Cmd)-1], "kestiro-replay") {
		f.replays++
		if f.onPlay != nil {
			f.onPlay(f.replays)
		}
		res.Stdout = f.replay
		return res, ctx.Err()
	}
	n := len(f.specs)
	f.specs = append(f.specs, sp)
	if f.before != nil {
		f.before(n)
	}
	if ctx.Err() != nil {
		return res, ctx.Err()
	}
	res.Stdout = f.answers[min(n, len(f.answers)-1)]
	return res, nil
}

func sliceAnswer(execs int, corpus string) []byte {
	return []byte(fmt.Sprintf("%s0\n%s\nfuzz: elapsed: 60s, execs: %d (1/sec)\n%s\n%s%d %s\n", markStatus, markLogBegin, execs, markLogEnd,
		markCorpus, len(corpus), base64.StdEncoding.EncodeToString([]byte(corpus))))
}

func (e *env) newRun(t *testing.T, target string, d time.Duration) *Record {
	t.Helper()
	rec := &Record{ID: core.NewID("fzr"), ProjectID: e.proj.ID, Target: target, Engine: EngineGo, Status: StatusRunning,
		Duration: d.String(), CreatedAt: time.Now().UTC(), Settings: &Settings{DurationS: int(d.Seconds())}}
	return rec
}

// A fuzz run that is killed goes on from its last saved slice, with the
// inputs the fuzzer built up, and spends only the time that was left.
func TestREQ_INT009_KilledFuzzRunContinues(t *testing.T) {
	root := t.TempDir()
	if err := copyTree(fixtureRoot(t, "goparser"), root); err != nil {
		t.Fatal(err)
	}
	e := newEnv(t, root)
	ctx, kill := context.WithCancel(context.Background())
	runs := NewStore(e.db)
	rec := e.newRun(t, "FuzzParseHeader", 10*time.Minute)
	first := &sliceSandbox{answers: [][]byte{sliceAnswer(1000, "corpus-one"), sliceAnswer(2000, "corpus-two")}}
	first.before = func(n int) {
		if n == 2 {
			kill() // the third slice never reports back
		}
	}
	if err := runs.Put(ctx, rec); err != nil {
		t.Fatal(err)
	}
	if err := runs.Claim(ctx, rec.ID); err != nil {
		t.Fatal(err)
	}
	job := JobOptions{Runs: runs, Record: rec, Root: root, Runner: &Runner{Sandboxes: []sandbox.Runner{first}}}
	if err := Do(ctx, job); err != nil {
		t.Fatal(err)
	}
	ctx = context.Background()
	got, err := runs.Get(ctx, rec.ID)
	if err != nil || got.Status != StatusStopped || !got.CanContinue || got.Result.Execs != 3000 {
		t.Fatalf("after the stop: %v %+v %+v", err, got, got.Result)
	}
	if first.specs[0].Stdin != nil || string(first.specs[1].Stdin) != "corpus-one" || !strings.Contains(first.specs[1].Cmd[2], "tar -xzf - -C") {
		t.Fatalf("the second slice did not get the inputs of the first: %q", first.specs[1].Stdin)
	}

	// A new process: a crash turns up in the fourth slice overall.
	crashed := SandboxAnswer(1, "fuzz: elapsed: 2s, execs: 500 (1/sec)\n"+goPanicLog, map[string][]byte{"5f2a": []byte("go test fuzz v1\n[]byte(\"KV\\xc8ab\")\n")})
	second := &sliceSandbox{answers: [][]byte{sliceAnswer(4000, "corpus-three"), crashed}, replay: SandboxAnswer(1, goPanicLog, nil)}
	if err := runs.Claim(ctx, got.ID); err != nil {
		t.Fatal(err)
	}
	var log []string
	job = JobOptions{Runs: runs, Record: got, Root: root, Runner: &Runner{Sandboxes: []sandbox.Runner{second}, Log: func(s string) { log = append(log, s) }},
		Prove: func(ctx context.Context, res *Result) error { e.prove(t, root, res); return nil }}
	if err := Do(ctx, job); err != nil {
		t.Fatal(err)
	}
	end, _ := runs.Get(ctx, rec.ID)
	if end.Status != StatusDone || end.CanContinue || end.Result.Execs != 7500 || len(end.Result.Crashes) != 1 || end.Result.Crashes[0].Label != core.LabelVerified {
		t.Fatalf("after continuing: %+v %+v", end, end.Result)
	}
	if string(second.specs[0].Stdin) != "corpus-two" {
		t.Fatalf("continued with the wrong inputs: %q", second.specs[0].Stdin)
	}
	if !strings.Contains(strings.Join(log, "\n"), "6m0s of 10m0s are left") {
		t.Fatalf("log: %q", log)
	}
	if p, err := runs.LoadProgress(ctx, rec.ID); err != nil || p != nil {
		t.Fatalf("the saved progress is still there: %v %v", p, err)
	}
}

// Someone who watches a run never sees it as interrupted while it ends.
func TestREQ_INT009_ARunThatEndsNeverLooksInterrupted(t *testing.T) {
	root := t.TempDir()
	if err := copyTree(fixtureRoot(t, "goparser"), root); err != nil {
		t.Fatal(err)
	}
	e := newEnv(t, root)
	ctx, runs := context.Background(), NewStore(e.db)
	for range 40 {
		rec := e.newRun(t, "FuzzParseHeader", 10*time.Second)
		id := rec.ID
		if err := runs.Claim(ctx, id); err != nil {
			t.Fatal(err)
		}
		if err := runs.Put(ctx, rec); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			done <- Do(ctx, JobOptions{Runs: runs, Record: rec, Root: root,
				Runner: &Runner{Sandboxes: []sandbox.Runner{&sliceSandbox{answers: [][]byte{sliceAnswer(1, "c")}}}}})
		}()
		for over := false; !over; {
			r, err := runs.Get(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			if !r.Going() && r.Status != StatusDone {
				t.Fatalf("the run looks %s: %s", r.Status, r.Error)
			}
			over = r.Status == StatusDone
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
}

// A crash that was replayed before the interruption is not replayed again,
// and one whose replay was cut off is.
func TestREQ_INT009_ReplaysContinueToo(t *testing.T) {
	root := t.TempDir()
	if err := copyTree(fixtureRoot(t, "goparser"), root); err != nil {
		t.Fatal(err)
	}
	target, err := FindTarget(root, "FuzzParseHeader")
	if err != nil {
		t.Fatal(err)
	}
	halt := errors.New("everything must end now")
	ctx, stop := context.WithCancelCause(context.Background())
	sb := &sliceSandbox{replay: SandboxAnswer(1, goPanicLog, nil), answers: [][]byte{SandboxAnswer(1, goPanicLog,
		map[string][]byte{"a": []byte("one"), "b": []byte("three"), "c": []byte("fives!")})}}
	sb.onPlay = func(n int) {
		if n == Replays+1 {
			stop(halt)
			time.Sleep(50 * time.Millisecond)
		}
	}
	var saved *Progress
	r := &Runner{Sandboxes: []sandbox.Runner{sb}, Save: func(p *Progress) error { c := *p; saved = &c; return nil },
		EndsNow: func(cause error) bool { return errors.Is(cause, halt) }}
	res, err := r.Fuzz(ctx, Spec{Root: root, Target: target, Duration: time.Minute})
	if err != nil || !res.Stopped || len(saved.Crashes) != 1 || !saved.FuzzingDone {
		t.Fatalf("%v %+v %+v", err, res, saved)
	}
	if res.Crashes[0].ReplaysPassed != Replays {
		t.Fatalf("a finished replay was lost: %+v", res.Crashes[0])
	}
	again := &sliceSandbox{replay: SandboxAnswer(1, goPanicLog, nil)}
	r = &Runner{Sandboxes: []sandbox.Runner{again}, Progress: saved}
	res, err = r.Fuzz(context.Background(), Spec{Root: root, Target: target, Duration: time.Minute})
	if err != nil || res.Stopped || len(again.specs) != 0 || again.replays != 2*Replays {
		t.Fatalf("%v stopped=%v slices=%d replays=%d", err, res.Stopped, len(again.specs), again.replays)
	}
}

// A process that died leaves its run marked running: it is shown as stopped
// and can continue, and two processes never work on the same run.
func TestCrashedFuzzRunIsShownAsStopped(t *testing.T) {
	root := t.TempDir()
	if err := copyTree(fixtureRoot(t, "goparser"), root); err != nil {
		t.Fatal(err)
	}
	e := newEnv(t, root)
	ctx := context.Background()
	runs := NewStore(e.db)
	rec := e.newRun(t, "FuzzParseHeader", time.Minute)
	if err := errors.Join(runs.Put(ctx, rec), runs.Claim(ctx, rec.ID)); err != nil {
		t.Fatal(err)
	}
	if got, _ := runs.Get(ctx, rec.ID); got.Status != StatusRunning || got.CanContinue {
		t.Fatalf("a live run: %+v", got)
	}
	if err := runs.Claim(ctx, rec.ID); core.CodeOf(err) != core.ExitRefused {
		t.Fatalf("a second process took the run: %v", err)
	}
	if _, err := e.db.ExecContext(ctx, `UPDATE fuzz_alive SET seen_at=?`, time.Now().Add(-2*aliveFor).UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	if err := runs.FailUnfinished(ctx); err != nil {
		t.Fatal(err)
	}
	got, _ := runs.Get(ctx, rec.ID)
	if got.Status != StatusStopped || !got.CanContinue || got.Finished == nil {
		t.Fatalf("a dead run: %+v", got)
	}
	if err := runs.Claim(ctx, rec.ID); err != nil {
		t.Fatal(err)
	}
}

func TestSlices(t *testing.T) {
	for _, c := range []struct{ total, left, want time.Duration }{
		{10 * time.Second, 10 * time.Second, 10 * time.Second},
		{20 * time.Second, 20 * time.Second, 20 * time.Second},
		{30 * time.Second, 30 * time.Second, 15 * time.Second},
		{time.Minute, time.Minute, 15 * time.Second},
		{time.Minute, 15 * time.Second, 15 * time.Second},
		{90 * time.Second, 90 * time.Second, 18 * time.Second},
		{10 * time.Minute, 10 * time.Minute, 2 * time.Minute},
		{10 * time.Minute, 2 * time.Minute, 2 * time.Minute},
		{24 * time.Hour, 24 * time.Hour, 10 * time.Minute},
		{24 * time.Hour, 10*time.Minute + 20*time.Second, 10*time.Minute + 20*time.Second},
	} {
		if got := sliceFor(c.total, c.left); got != c.want {
			t.Errorf("%s with %s left: %s, want %s", c.total, c.left, got, c.want)
		}
	}
}

// The corpus that comes back is checked for size and never unpacked here.
func TestCorpusFromTheRunIsOnlyBytes(t *testing.T) {
	big := strings.Repeat("A", maxCorpusBytes+10)
	for _, line := range []string{markCorpus + "3 " + base64.StdEncoding.EncodeToString([]byte("four")), markCorpus + "x !!",
		fmt.Sprintf("%s%d %s", markCorpus, len(big), base64.StdEncoding.EncodeToString([]byte(big)))} {
		if w := parseWrapped([]byte(markStatus + "0\n" + line + "\n")); w.Corpus != nil {
			t.Fatalf("accepted %.60q", line)
		}
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "x"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if h := codeHash(dir, Target{Dir: "."}); h == "" || h == codeHash(t.TempDir(), Target{Dir: "."}) {
		t.Fatal("the code hash does not follow the folder")
	}
}
