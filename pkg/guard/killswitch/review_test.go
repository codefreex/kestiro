// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package killswitch

import (
	"context"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/store"
)

// Many stops made at once in one process must all be in force afterwards:
// a slower writer must never put back an older snapshot that lacks a stop.
func TestConcurrentStopsAreAllInForce(t *testing.T) {
	ks, _ := openPair(t)
	ctx := context.Background()
	const n = 40
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			if _, err := ks.Stop(ctx, Request{Scope: ScopeAgent, Target: fmt.Sprintf("bot-%d", i), Reason: "test"}); err != nil {
				t.Error(err)
			}
			// A reload racing with the stops must not lift any of them.
			_ = ks.Reload(ctx)
		}(i)
	}
	close(start)
	wg.Wait()
	for i := 0; i < n; i++ {
		if _, stopped := ks.Stopped(fmt.Sprintf("bot-%d", i), ""); !stopped {
			t.Fatalf("bot-%d is not stopped in memory after its stop returned", i)
		}
	}
}

// A listener may react to a change by making another change.
func TestListenerMayStopFromOnChange(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(dir, "k.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var ks *Switch
	done := make(chan struct{}, 1)
	ks, err = Open(ctx, db, Options{SignalPath: filepath.Join(dir, "kill.state"), OnChange: func(ev Event) {
		if ev.Entry.Target == "first" && ev.Action == "stop" {
			if _, err := ks.Stop(ctx, Request{Scope: ScopeTeam, Target: "followup", Reason: "chained"}); err != nil {
				t.Error(err)
			}
			done <- struct{}{}
		}
	}})
	if err != nil {
		t.Fatal(err)
	}
	finished := make(chan struct{})
	go func() {
		_, _ = ks.Stop(ctx, Request{Scope: ScopeAgent, Target: "first", Reason: "test"})
		close(finished)
	}()
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatal("a stop made from a listener deadlocked")
	}
	<-done
	if _, stopped := ks.Stopped("x", "followup"); !stopped {
		t.Fatal("chained stop missing")
	}
}
