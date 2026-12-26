// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package gateway

import (
	"context"
	"testing"
	"time"
)

// GRD-017: an agent that is served for weeks does not collect all its work
// in one session, which could only be undone as a whole.
func TestREQ_GRD017_SessionsAreRenewed(t *testing.T) {
	e := newEnv(t, "", false, Options{})
	ctx := context.Background()
	id := Identity{Agent: "billing-bot", Source: "db"}
	get := func(asked string) string {
		t.Helper()
		s, err := e.gw.SessionFor(ctx, id, asked)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	first := get("")
	if get("") != first {
		t.Fatal("a second call got another session")
	}
	// Somebody ended it, for example by recovering it.
	if err := e.rt.Recorder.EndSession(ctx, first); err != nil {
		t.Fatal(err)
	}
	second := get("")
	if second == first || get("") != second {
		t.Fatalf("after the end: %s, then %s", first, second)
	}
	if get(first) != first {
		t.Fatal("work that has begun in a session no longer belongs to it")
	}
	// A pause.
	e.gw.RenewSessions(time.Hour)
	if get("") != second {
		t.Fatal("a new session without a pause")
	}
	e.gw.RenewSessions(time.Nanosecond)
	time.Sleep(2 * time.Millisecond)
	third := get("")
	if third == second {
		t.Fatal("no new session after a pause")
	}
	if s, err := e.rt.Recorder.Session(ctx, second); err != nil || s.EndedAt == nil {
		t.Fatalf("the session before the pause is still open: %+v %v", s, err)
	}
}
