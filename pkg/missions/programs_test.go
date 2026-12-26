// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package missions_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/autonomy"
	"github.com/codefreex/kestiro/pkg/missions"
	mt "github.com/codefreex/kestiro/pkg/missions/missionstest"
)

// The console and the background service run threads side by side: opening
// one leaves the threads of the other alone, either can stop them, and a
// thread is closed only after its program has gone.
func TestTwoProgramsLeaveEachOthersThreadsAlone(t *testing.T) {
	f := newFixture(t)
	slow := &mt.Model{Delay: time.Minute, Script: mt.Replies(mt.JSON(nil, 0, "x", true))}
	one := f.engine(slow)
	ctx, leave := context.WithCancel(f.ctx)
	gone := make(chan struct{})
	go func() { one.Watch(ctx); close(gone) }()
	programs := func() int {
		var n int
		must(t, f.db.QueryRowContext(f.ctx, `SELECT COUNT(*) FROM mission_programs`).Scan(&n))
		return n
	}
	waitFor(t, 5*time.Second, "the first program to say it is there", func() bool { return programs() == 1 })
	start := func() string {
		id, err := one.Start(f.ctx, f.spec("anything", autonomy.AskFirst))
		must(t, err)
		waitFor(t, 5*time.Second, "the thread to run", func() bool {
			d, err := one.Get(f.ctx, id)
			return err == nil && d.Status == missions.StatusRunning
		})
		return id
	}
	a, b := start(), start()

	two := missions.New(missions.Options{Store: missions.NewStore(f.db), Gate: f.gate})
	must(t, two.Recover(f.ctx))
	if d, _ := two.Get(f.ctx, a); d.Status != missions.StatusRunning {
		t.Fatalf("a second program marked the thread %s", d.Status)
	}
	if _, err := two.Send(f.ctx, a, "and now?"); !errors.Is(err, missions.ErrBusy) {
		t.Fatalf("a second program continued a running thread: %v", err)
	}
	if err := two.Retry(f.ctx, a); !errors.Is(err, missions.ErrBusy) {
		t.Fatalf("a second program started a running thread again: %v", err)
	}
	must(t, two.Stop(a))
	if d, _ := two.Get(f.ctx, a); d.Status != missions.StatusStopped {
		t.Fatalf("after Stop from the second program: %s", d.Status)
	}
	if d, _ := two.Get(f.ctx, b); d.Status != missions.StatusRunning {
		t.Fatalf("the other thread is %s", d.Status)
	}

	// The first program is gone without ending its thread.
	leave()
	<-gone
	if programs() != 0 {
		t.Fatal("a program that left is still listed")
	}
	must(t, two.Recover(f.ctx))
	if d, _ := two.Get(f.ctx, b); d.Status != missions.StatusFailed || d.Error == nil || d.Error.Code != missions.CodeInterrupted {
		t.Fatalf("the thread of a program that is gone: %s %+v", d.Status, d.Error)
	}
}
