// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package recorder

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/store"
)

// Verifying a live session while calls are still being recorded must never
// report tampering: the head and the records are read from one view.
func TestVerifyLiveSessionIsNeverAFalseAlarm(t *testing.T) {
	ctx := context.Background()
	w, rd := openTwo(t)
	sess, err := w.StartSession(ctx, SessionStart{Agent: "a"})
	if err != nil {
		t.Fatal(err)
	}
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
			}
			if _, err := w.Append(ctx, Record{SessionID: sess.ID, Tool: "t", Args: []byte(`{"i":1}`)}); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	defer func() { close(stop); <-done }()
	// Every check reads all records so far, so the time is limited, not only
	// the number of checks. A check counts when calls were recorded since the
	// one before it. A slow disk still gets a few that count.
	const enough, fewest = 60, 5
	start, last := time.Now(), int64(0)
	for counted := 0; counted < enough && !t.Failed(); {
		if took := time.Since(start); took > 2*time.Minute || took > 5*time.Second && counted >= fewest {
			if counted < fewest {
				t.Fatalf("only %d checks met new records in %s", counted, took)
			}
			break
		}
		rep, err := rd.Verify(ctx, sess.ID)
		if err != nil {
			t.Fatal(err)
		}
		if !rep.OK {
			t.Fatalf("false tamper alarm on a live session: %s", rep.Text())
		}
		if rep.HeadSeq > last {
			counted, last = counted+1, rep.HeadSeq
		}
	}
}

// Checking or replaying a session reads only. When it asked for the write
// lock, a long session on a slow disk kept the calls of running agents
// waiting until their records were given up as "database is locked".
func TestVerifyDoesNotKeepCallsFromBeingRecorded(t *testing.T) {
	ctx := context.Background()
	w, rd := openTwo(t)
	sess, err := w.StartSession(ctx, SessionStart{Agent: "a"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Append(ctx, Record{SessionID: sess.ID, Tool: "t"}); err != nil {
		t.Fatal(err)
	}
	// While one program holds the write lock, only a reader gets through.
	tx, err := w.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if rep, err := rd.Verify(ctx, sess.ID); err != nil || !rep.OK || rep.Records != 1 {
		t.Fatalf("%+v %v", rep, err)
	}
	if _, err := rd.Replay(ctx, sess.ID, func(Step) error { return nil }); err != nil {
		t.Fatal(err)
	}
}

// openTwo opens one database twice, as two programs do.
func openTwo(t *testing.T) (a, b *Recorder) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "rec.db")
	var rs [2]*Recorder
	for i := range rs {
		db, err := store.Open(context.Background(), path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		rs[i] = New(db)
	}
	return rs[0], rs[1]
}
