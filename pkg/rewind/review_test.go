// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/store"
)

// Regression: a row the agent added is kept because a person's row now
// depends on it. It still holds its unique values, so putting back the
// agent-deleted row that used the same value must be shown as a blocking
// conflict in the preview, not fail at apply with a database error.
func TestREQ_REC005_UniqueCollisionWithKeptRowBlocks(t *testing.T) {
	eachEngine(t, func(t *testing.T, x *h) {
		x.schema()
		x.seed(3, 0, 0)
		x.capture(nil)
		x.agent("ses_swap",
			st(`DELETE FROM customers WHERE id = 3`),
			st(`INSERT INTO customers(id, email, name, tier) VALUES (50, 'c3@example.com', 'Impostor', 'basic')`))
		x.exec(`INSERT INTO orders(id, customer_id, status, total_cents, currency, note) VALUES (900, 50, 'pending', 100, 'USD', '')`)
		before := x.dumpAll()
		p := x.preview([]string{"ses_swap"}, nil)
		if s := stepByRef(t, p, "customers/50"); s.Kind != StepKeep || !has(s.Flags, FlagHasDependents) {
			t.Fatalf("customers/50 = %s %v", s.Kind, s.Flags)
		}
		s := stepByRef(t, p, "customers/3")
		if !p.Blocked || !s.Blocking || !has(s.Flags, FlagUniqueCollision) || !strings.Contains(s.Note, "customers/50") {
			t.Fatalf("plan blocked=%v customers/3=%+v", p.Blocked, s)
		}
		if _, err := x.tg.Apply(x.ctx, []string{"ses_swap"}, ApplyOptions{Digest: p.Digest, ApprovedBy: "owner"}); !errors.Is(err, ErrBlocked) {
			t.Fatalf("apply = %v", err)
		}
		if x.dumpAll() != before {
			t.Fatal("a blocked recovery wrote data")
		}
	})
}

// Regression: restoring a unique field the agent changed must not collide
// with a value a person gave another row since; the preview blocks it.
func TestREQ_REC005_RestoredUniqueFieldCollisionBlocks(t *testing.T) {
	eachEngine(t, func(t *testing.T, x *h) {
		x.schema()
		x.seed(3, 0, 0)
		x.capture(nil)
		x.agent("ses_mail", st(`UPDATE customers SET email = 'new1@example.com', tier = 'gold' WHERE id = 1`))
		x.exec(`UPDATE customers SET email = 'c1@example.com' WHERE id = 2`)
		before := x.dumpAll()
		p := x.preview([]string{"ses_mail"}, nil)
		s := stepByRef(t, p, "customers/1")
		if !p.Blocked || !s.Blocking || !has(s.Flags, FlagUniqueCollision) || !strings.Contains(s.Note, "customers/2") {
			t.Fatalf("plan blocked=%v customers/1=%+v", p.Blocked, s)
		}
		if _, err := x.tg.Apply(x.ctx, []string{"ses_mail"}, ApplyOptions{Digest: p.Digest, ApprovedBy: "owner"}); !errors.Is(err, ErrBlocked) {
			t.Fatalf("apply = %v", err)
		}
		if x.dumpAll() != before {
			t.Fatal("a blocked recovery wrote data")
		}
		// Once the person frees the value, the field restores normally.
		x.exec(`UPDATE customers SET email = 'other@example.com' WHERE id = 2`)
		x.apply([]string{"ses_mail"}, nil)
		if x.text(`SELECT email FROM customers WHERE id = 1`) != "c1@example.com" {
			t.Fatal("email not restored")
		}
	})
}

// Regression: rows that swapped unique values cannot be written back one
// at a time (each needs the other's value first). The preview blocks them
// with a plain reason instead of promising a plan that fails at apply.
func TestREQ_REC004_UniqueSwapCycleBlockedInPreview(t *testing.T) {
	eachEngine(t, func(t *testing.T, x *h) {
		x.schema()
		x.seed(3, 0, 0)
		x.capture(nil)
		x.agent("ses_swap",
			st(`UPDATE customers SET email = 'tmp@example.com' WHERE id = 3`),
			st(`UPDATE customers SET email = 'c3@example.com' WHERE id = 2`),
			st(`UPDATE customers SET email = 'c2@example.com' WHERE id = 3`))
		before := x.dumpAll()
		p := x.preview([]string{"ses_swap"}, nil)
		cyc := 0
		for _, s := range p.Steps {
			if has(s.Flags, FlagWriteCycle) {
				cyc++
				if !s.Blocking || s.Write {
					t.Fatalf("cycle step = %+v", s)
				}
			}
		}
		if !p.Blocked || cyc == 0 {
			t.Fatalf("swap not blocked: blocked=%v steps=%+v", p.Blocked, p.Steps)
		}
		if _, err := x.tg.Apply(x.ctx, []string{"ses_swap"}, ApplyOptions{Digest: p.Digest, ApprovedBy: "owner"}); !errors.Is(err, ErrBlocked) {
			t.Fatalf("apply = %v", err)
		}
		if x.dumpAll() != before {
			t.Fatal("a blocked recovery wrote data")
		}
	})
}

func writeFile(path, s string) error { return os.WriteFile(path, []byte(s), 0o600) }

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Regression (REC-011): a customer whose own row and whose orders were both
// changed is one affected customer, not two.
func TestREQ_REC011_CustomerCountedOnce(t *testing.T) {
	eachEngine(t, func(t *testing.T, x *h) {
		x.schema()
		x.seed(4, 8, 0) // order i belongs to customer (i % 4) + 1
		x.capture(nil)
		x.agent("ses_one",
			st(`UPDATE customers SET tier = 'gold' WHERE id = 2`),
			st(`UPDATE orders SET status = 'void' WHERE customer_id = 2`),
			st(`UPDATE customers SET tier = 'gold' WHERE id = 4`))
		p := x.preview([]string{"ses_one"}, nil)
		if p.Impact.Customers != 2 {
			t.Fatalf("customers affected = %d, want 2 (customers 2 and 4)", p.Impact.Customers)
		}
		if p.Impact.Orders != 2 {
			t.Fatalf("orders affected = %d, want 2", p.Impact.Orders)
		}
	})
}

// Regression: compensating a delete that was sent but never confirmed must
// not create a second copy of an object that still exists.
func TestREQ_REC012_StoreCompensationNoDuplicateForUnconfirmedDelete(t *testing.T) {
	ctx := context.Background()
	f := newFakeStore()
	seedStore(f)
	f.failAt = 4 // the delete of orders/9 fails before the store acts
	j := newJournal(t)
	if _, err := RunBatch(ctx, f, j, "rec_unconf", storeSteps()); !errors.Is(err, ErrBatchStopped) {
		t.Fatalf("run = %v", err)
	}
	res, err := CompensateBatch(ctx, f, j, "rec_unconf", storeSteps())
	if err != nil {
		t.Fatal(err)
	}
	drafts := 0
	for k, v := range f.objects {
		if strings.HasPrefix(k, "orders/") && v["status"] == "draft" {
			drafts++
		}
	}
	if drafts != 1 {
		t.Fatalf("draft orders after compensation = %d, want exactly the original one", drafts)
	}
	if _, ok := f.objects["orders/9"]; !ok {
		t.Fatal("the original order disappeared")
	}
	for _, id := range []string{"1", "2"} {
		if f.objects["orders/"+id]["status"] != "cancelled" {
			t.Fatalf("order %s not compensated: %v", id, f.objects["orders/"+id])
		}
	}
	if res.Compensated != 4 {
		t.Fatalf("compensated = %d, want 4 (steps 1-4)", res.Compensated)
	}

	// A create whose answer was lost is reported for a person to check.
	f2 := newFakeStore()
	seedStore(f2)
	j2 := newJournal(t)
	f2.failAt = 3
	if _, err := RunBatch(ctx, f2, j2, "rec_lost", storeSteps()); !errors.Is(err, ErrBatchStopped) {
		t.Fatalf("run = %v", err)
	}
	res2, err := CompensateBatch(ctx, f2, j2, "rec_lost", storeSteps())
	if err != nil {
		t.Fatal(err)
	}
	if len(res2.Reasons) != 1 || !strings.Contains(res2.Reasons[0], "never confirmed") {
		t.Fatalf("reasons = %v", res2.Reasons)
	}
}

// Regression: processes starting at once agree on one sealing key, and an
// existing key is never replaced.
func TestLocalKeyCreatedOnceAndKept(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys", "recovery_sources.key")
	const n = 16
	keys := make([][]byte, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			keys[i], errs[i] = loadOrCreateKey(path)
		}(i)
	}
	wg.Wait()
	for i := 0; i < n; i++ {
		if errs[i] != nil {
			t.Fatalf("loader %d: %v", i, errs[i])
		}
		if string(keys[i]) != string(keys[0]) {
			t.Fatal("concurrent loaders created different keys")
		}
	}
	again, err := loadOrCreateKey(path)
	if err != nil || string(again) != string(keys[0]) {
		t.Fatalf("reload = %v", err)
	}
	// A damaged key is reported, not silently replaced.
	bad := filepath.Join(t.TempDir(), "bad.key")
	if err := writeFile(bad, "not a key"); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateKey(bad); err == nil || !strings.Contains(err.Error(), "damaged") {
		t.Fatalf("damaged key = %v", err)
	}
	if b := readFile(t, bad); b != "not a key" {
		t.Fatal("a damaged key file was overwritten")
	}
}

// Regression: recording the same recovery twice does not duplicate its
// owner tasks.
func TestRecordRecoveryTwiceKeepsOneTaskEach(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	l, err := OpenLocal(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	rec := &Recovery{ID: "rec_2", Source: "shop", Sessions: []string{"s"}, Status: StatusVerified, Digest: "d",
		Plan: &Plan{OwnerTasks: []OwnerTask{
			{Kind: "review_payment", Table: "orders", Ref: "orders/1", AmountMinor: 100, Currency: "USD", Text: "a"},
			{Kind: "review_payment", Table: "orders", Ref: "orders/2", AmountMinor: 200, Currency: "USD", Text: "b"},
		}}}
	for i := 0; i < 2; i++ {
		if err := l.RecordRecovery(ctx, rec); err != nil {
			t.Fatal(err)
		}
	}
	tasks, err := l.Tasks(ctx, true)
	if err != nil || len(tasks) != 2 {
		t.Fatalf("tasks = %d, %v", len(tasks), err)
	}
}

// SQLite cannot hold schema changes, so approving a hold code there is
// refused with a plain reason instead of silently doing nothing.
func TestREQ_REC018_ApproveHeldRefusedOnSQLite(t *testing.T) {
	x := newSQLite(t, "shop")
	x.schema()
	x.capture(nil)
	err := x.tg.ApproveHeld(x.ctx, "KST-H-0000000000", "owner", time.Minute)
	if err == nil || !strings.Contains(err.Error(), "cannot hold schema changes") {
		t.Fatalf("approve on SQLite = %v", err)
	}
}

// GAP-079 (REC-020 lock-time limit): a recovery does not hang behind a
// transaction that holds the rows it needs; it gives up after the lock
// timeout with ErrRowsBusy and writes nothing.
func TestREQ_REC020_ApplyGivesUpOnLockedRows(t *testing.T) {
	x := newPostgres(t, "shop")
	x.schema()
	x.seed(2, 4, 0)
	x.capture(nil)
	x.agent("ses_lock", st(`UPDATE orders SET status = 'void' WHERE id <= 2`))
	p := x.preview([]string{"ses_lock"}, nil)

	blocker, err := x.tg.DB.BeginTx(x.ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := blocker.ExecContext(x.ctx, `SELECT id FROM orders WHERE id = 1 FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err = x.tg.Apply(x.ctx, []string{"ses_lock"}, ApplyOptions{Digest: p.Digest, ApprovedBy: "owner", LockTimeout: 300 * time.Millisecond})
	if !errors.Is(err, ErrRowsBusy) {
		t.Fatalf("apply behind a lock = %v", err)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("apply waited %v", d)
	}
	if n := x.scalar(`SELECT COUNT(*) FROM orders WHERE status = 'void'`); n != 2 {
		t.Fatalf("a refused recovery wrote data (%d void left)", n)
	}
	_ = blocker.Rollback()
	x.apply([]string{"ses_lock"}, nil)
}
