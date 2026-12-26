// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/codefreex/kestiro/pkg/store"
)

// fakeStore is a store API with idempotency keys and injected failures.
type fakeStore struct {
	objects map[string]Row
	seen    map[string]string // idempotency key -> created id
	nextID  int
	calls   int
	// failAt fails the nth call (1-based); afterSend says whether the
	// store had already done the work when it failed (lost response).
	failAt    int
	afterSend bool
	creates   int
}

func newFakeStore() *fakeStore {
	return &fakeStore{objects: map[string]Row{}, seen: map[string]string{}, nextID: 1000}
}

func (f *fakeStore) fail() (bool, error) {
	f.calls++
	if f.failAt > 0 && f.calls == f.failAt {
		f.failAt = 0
		return f.afterSend, errors.New("store API timed out")
	}
	return false, nil
}

func (f *fakeStore) Get(_ context.Context, object, id string) (Row, bool, error) {
	r, ok := f.objects[object+"/"+id]
	return r, ok, nil
}

func (f *fakeStore) Put(_ context.Context, object, id string, fields Row, key string) error {
	after, err := f.fail()
	if err != nil && !after {
		return err
	}
	r := f.objects[object+"/"+id].Clone()
	if r == nil {
		r = Row{}
	}
	for k, v := range fields {
		r[k] = v
	}
	f.objects[object+"/"+id] = r
	return err
}

func (f *fakeStore) Create(_ context.Context, object string, fields Row, key string) (string, error) {
	if id, ok := f.seen[key]; ok {
		return id, nil // idempotent replay
	}
	after, err := f.fail()
	if err != nil && !after {
		return "", err
	}
	f.nextID++
	f.creates++
	id := fmt.Sprint(f.nextID)
	f.objects[object+"/"+id] = fields.Clone()
	f.seen[key] = id
	return id, err
}

func (f *fakeStore) Delete(_ context.Context, object, id, key string) error {
	after, err := f.fail()
	if err != nil && !after {
		return err
	}
	delete(f.objects, object+"/"+id)
	return err
}

func newJournal(t *testing.T) Journal {
	t.Helper()
	db, err := store.Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	l, err := OpenLocal(context.Background(), db)
	if err != nil {
		t.Fatal(err)
	}
	return l.Journal()
}

func storeSteps() []BatchStep {
	return []BatchStep{
		{Seq: 1, Object: "orders", ID: "1", Op: BatchUpdate, Fields: Row{"status": "pending"}, Before: Row{"status": "cancelled"}},
		{Seq: 2, Object: "orders", ID: "2", Op: BatchUpdate, Fields: Row{"status": "pending"}, Before: Row{"status": "cancelled"}},
		{Seq: 3, Object: "customers", Op: BatchCreate, Fields: Row{"email": "c3@example.com"}},
		{Seq: 4, Object: "orders", ID: "9", Op: BatchDelete, Before: Row{"status": "draft"}},
		{Seq: 5, Object: "orders", ID: "3", Op: BatchUpdate, Fields: Row{"status": "pending"}, Before: Row{"status": "cancelled"}},
	}
}

func seedStore(f *fakeStore) {
	for _, id := range []string{"1", "2", "3"} {
		f.objects["orders/"+id] = Row{"status": "cancelled"}
	}
	f.objects["orders/9"] = Row{"status": "draft"}
}

// B4: the store API fails halfway: the recovery resumes from the last
// confirmed step and nothing is duplicated, whether the failed call was
// lost before or after the store did the work.
func TestREQ_REC006_StoreBatchResumesWithoutDuplicates(t *testing.T) {
	for _, c := range []struct {
		name      string
		failAt    int
		afterSend bool
	}{
		{"fails before the create", 3, false},
		{"create done but answer lost", 3, true},
		{"fails on the last step", 5, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			f := newFakeStore()
			seedStore(f)
			f.failAt, f.afterSend = c.failAt, c.afterSend
			j := newJournal(t)
			first, err := RunBatch(ctx, f, j, "rec_store", storeSteps())
			if !errors.Is(err, ErrBatchStopped) || first.FailedSeq != c.failAt {
				t.Fatalf("first run = %+v, %v", first, err)
			}
			res, err := RunBatch(ctx, f, j, "rec_store", storeSteps())
			if err != nil {
				t.Fatal(err)
			}
			if res.Resumed != first.FailedSeq-1 || res.Done != 5-res.Resumed {
				t.Fatalf("second run did not resume from the last confirmed step: %+v", res)
			}
			if f.creates != 1 {
				t.Fatalf("customer created %d times", f.creates)
			}
			for _, id := range []string{"1", "2", "3"} {
				if f.objects["orders/"+id]["status"] != "pending" {
					t.Fatalf("order %s = %v", id, f.objects["orders/"+id])
				}
			}
			if _, ok := f.objects["orders/9"]; ok {
				t.Fatal("order 9 was not removed")
			}
			// A third run does nothing.
			before, _ := json.Marshal(f.objects)
			res, err = RunBatch(ctx, f, j, "rec_store", storeSteps())
			after, _ := json.Marshal(f.objects)
			if err != nil || res.Done != 0 || res.Resumed != 5 || string(before) != string(after) {
				t.Fatalf("third run = %+v, %v", res, err)
			}
		})
	}
}

// B4 for stores: verification fails after apply: every confirmed step is
// compensated and the recovery is marked failed.
func TestREQ_REC012_StoreVerifyFailureCompensates(t *testing.T) {
	ctx := context.Background()
	f := newFakeStore()
	seedStore(f)
	j := newJournal(t)
	res, err := ApplyStore(ctx, f, j, "rec_bad", storeSteps(), func(context.Context) []string { return []string{"stock went negative"} })
	if !errors.Is(err, ErrVerifyFailed) || res.Status != StatusFailed || res.Compensated != 5 {
		t.Fatalf("result = %+v, %v", res, err)
	}
	// Compensation re-creates the deleted order under a new id (stores
	// assign ids), so compare the original objects and the order count.
	for _, id := range []string{"1", "2", "3"} {
		if f.objects["orders/"+id]["status"] != "cancelled" {
			t.Fatalf("order %s not compensated: %v", id, f.objects["orders/"+id])
		}
	}
	n := 0
	for k := range f.objects {
		if len(k) > 9 && k[:9] == "customers" {
			n++
		}
	}
	if n != 0 {
		t.Fatalf("created customer not removed (%d)", n)
	}
	ok, err := ApplyStore(ctx, newFakeStore(), newJournal(t), "rec_ok", nil, func(context.Context) []string { return nil })
	if err != nil || ok.Status != StatusVerified {
		t.Fatalf("empty batch = %+v, %v", ok, err)
	}
}
