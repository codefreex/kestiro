// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package recorder

import (
	"context"
	"path/filepath"
	"sync"
	"testing"

	"github.com/codefreex/kestiro/pkg/store"
)

// Verifying a live session while calls are still being recorded must never
// report tampering: the head and the records are read from one view.
func TestVerifyLiveSessionIsNeverAFalseAlarm(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "rec.db")
	writerDB, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer writerDB.Close()
	readerDB, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer readerDB.Close()
	w, rd := New(writerDB), New(readerDB)
	sess, err := w.StartSession(ctx, SessionStart{Agent: "a"})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	stop := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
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
	for i := 0; i < 60; i++ {
		rep, err := rd.Verify(ctx, sess.ID)
		if err != nil {
			t.Fatal(err)
		}
		if !rep.OK {
			close(stop)
			wg.Wait()
			t.Fatalf("false tamper alarm on a live session: %s", rep.Text())
		}
	}
	close(stop)
	wg.Wait()
}
