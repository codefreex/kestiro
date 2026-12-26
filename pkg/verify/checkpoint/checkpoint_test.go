// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package checkpoint

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/codefreex/kestiro/pkg/store"
)

// TestREQ_INT009_FinishedStepsAreNotRepeated: a job that was cancelled in
// the middle continues with its next step, in a new process.
func TestREQ_INT009_FinishedStepsAreNotRepeated(t *testing.T) {
	path := filepath.Join(t.TempDir(), "k.db")
	job := Job{Kind: "fix", ProjectID: "prj", Subject: "KST-1", Fingerprint: "abc"}
	calls := map[string]int{}
	work := func(stopAt string) error {
		db, err := store.Open(context.Background(), path)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		r, err := Open(ctx, db, job)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range []string{"one", "two", "three"} {
			v, _, err := Step(ctx, r, s, func(ctx context.Context) (string, error) {
				if s == stopAt {
					cancel()
					return "", ctx.Err()
				}
				calls[s]++
				if stopAt == "after "+s {
					cancel() // the answer arrived, then the user pressed Ctrl+C
				}
				return s + " done", nil
			})
			if err != nil {
				return err
			}
			if v != s+" done" {
				t.Fatalf("step %s gave %q", s, v)
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
		}
		return r.Finish(ctx)
	}
	if err := work("after two"); !errors.Is(err, context.Canceled) {
		t.Fatalf("first run: %v", err)
	}
	if err := work("three"); !errors.Is(err, context.Canceled) {
		t.Fatalf("second run: %v", err)
	}
	if err := work(""); err != nil {
		t.Fatal(err)
	}
	for s, n := range calls {
		if n != 1 {
			t.Errorf("step %s ran %d times", s, n)
		}
	}

	db, err := store.Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if l, err := Unfinished(context.Background(), db, "prj", "fix"); err != nil || len(l) != 0 {
		t.Fatalf("a finished job is still listed: %v %v", l, err)
	}
}

// TestChangedInputStartsOver: results for old code are not used on new code.
func TestChangedInputStartsOver(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	r, _ := Open(ctx, db, Job{Kind: "verify", ProjectID: "p", Subject: "KST-1", Fingerprint: "old"})
	if err := r.Save(ctx, "test", "x"); err != nil {
		t.Fatal(err)
	}
	again, _ := Open(ctx, db, Job{Kind: "verify", ProjectID: "p", Subject: "KST-1", Fingerprint: "old"})
	if !again.Resumed {
		t.Fatal("the unfinished job was not found")
	}
	r2, err := Open(ctx, db, Job{Kind: "verify", ProjectID: "p", Subject: "KST-1", Fingerprint: "new"})
	if err != nil {
		t.Fatal(err)
	}
	var s string
	if ok, _ := r2.Load(ctx, "test", &s); ok || r2.Resumed {
		t.Fatal("a result for the old code was reused")
	}
	var none *Run
	if ok, err := none.Load(ctx, "x", &s); ok || err != nil || none.Save(ctx, "x", 1) != nil || none.Finish(ctx) != nil {
		t.Fatal("a nil run must do nothing")
	}
}
