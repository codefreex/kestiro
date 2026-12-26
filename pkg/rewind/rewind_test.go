// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/autonomy"
	"github.com/codefreex/kestiro/pkg/guard/policy"
)

// REC-001: every change is captured with before and after images and the
// right session and actor.
func TestREQ_REC001_CaptureAttributesEveryChange(t *testing.T) {
	eachEngine(t, func(t *testing.T, x *h) {
		x.schema()
		x.seed(3, 3, 0)
		rep := x.capture(nil)
		if len(rep.Tables) != 6 {
			t.Fatalf("tables recorded = %v", rep.Tables)
		}
		x.agent("ses_a",
			st(`UPDATE orders SET status = ? WHERE id = ?`, "cancelled", 1),
			st(`INSERT INTO notes(id, body) VALUES (?, ?)`, 9, "agent note"),
			st(`DELETE FROM order_items WHERE id = ?`, 3))
		x.exec(`UPDATE orders SET note = ? WHERE id = ?`, "human edit", 2)
		x.agent("ses_b", st(`UPDATE customers SET tier = ? WHERE id = ?`, "gold", 1))
		// A no-op update is not a change.
		x.exec(`UPDATE customers SET tier = tier WHERE id = 2`)

		cs, err := x.tg.Changes(x.ctx, ChangeFilter{})
		if err != nil {
			t.Fatal(err)
		}
		type want struct {
			table, op, session string
			actor              Actor
		}
		wants := []want{
			{"orders", "update", "ses_a", ActorAgent},
			{"notes", "insert", "ses_a", ActorAgent},
			{"order_items", "delete", "ses_a", ActorAgent},
			{"orders", "update", "", ActorHuman},
			{"customers", "update", "ses_b", ActorAgent},
		}
		if len(cs) != len(wants) {
			t.Fatalf("got %d changes, want %d: %+v", len(cs), len(wants), cs)
		}
		for i, w := range wants {
			c := cs[i]
			if displayTable(c.Table) != w.table || string(c.Op) != w.op || c.SessionID != w.session || c.Actor != w.actor {
				t.Errorf("change %d = %s %s %q %s, want %+v", i, c.Table, c.Op, c.SessionID, c.Actor, w)
			}
			if c.CommittedAt.IsZero() {
				t.Errorf("change %d has no commit time", i)
			}
			if w.session != "" && c.TxID == 0 {
				t.Errorf("change %d has no transaction id", i)
			}
		}
		if cs[0].Before["status"] != "pending" || cs[0].After["status"] != "cancelled" {
			t.Errorf("update images = %v -> %v", cs[0].Before, cs[0].After)
		}
		if cs[1].Before != nil || cs[1].After["body"] != "agent note" {
			t.Errorf("insert images = %v -> %v", cs[1].Before, cs[1].After)
		}
		if cs[2].After != nil || cs[2].Before["sku"] == nil {
			t.Errorf("delete images = %v -> %v", cs[2].Before, cs[2].After)
		}
		if cs[0].TxID != cs[1].TxID || cs[0].TxID == cs[4].TxID {
			t.Errorf("transaction ids %d %d %d", cs[0].TxID, cs[1].TxID, cs[4].TxID)
		}
		sess, err := x.tg.Sessions(x.ctx, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if len(sess) != 2 || sess[0].SessionID != "ses_b" || sess[1].Changes != 3 {
			t.Fatalf("sessions = %+v", sess)
		}
		hl, err := x.tg.Health(x.ctx)
		if err != nil {
			t.Fatal(err)
		}
		if !hl.OK() {
			t.Fatalf("health problems: %v", hl.Problems)
		}
	})
}

// REC-002: an application using its own SQLite connection records agent
// changes through the SDK attribution helper.
func TestREQ_REC002_SDKCaptureOnApplicationSQLite(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "app.db")
	app, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path)+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	if _, err := app.ExecContext(ctx, `CREATE TABLE todo(id INTEGER PRIMARY KEY, title TEXT, done INTEGER, data BLOB)`); err != nil {
		t.Fatal(err)
	}
	tg, err := NewTarget(app, SQLite, "app")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tg.Capture(ctx, CaptureOptions{Tables: []string{"todo"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := app.ExecContext(ctx, `INSERT INTO todo VALUES (1, 'write tests', 0, x'00ff10')`); err != nil {
		t.Fatal(err)
	}
	tx, err := tg.BeginAttributed(ctx, Attribution{SessionID: "ses_sdk"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE todo SET done = 1, data = x'0102' WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, err := app.ExecContext(ctx, `UPDATE todo SET title = 'write more tests' WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	cs, err := tg.Changes(ctx, ChangeFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(cs) != 3 || cs[1].SessionID != "ses_sdk" || cs[1].Actor != ActorAgent || cs[2].SessionID != "" || cs[2].Actor != ActorHuman {
		t.Fatalf("changes = %+v", cs)
	}
	p, err := tg.Preview(ctx, []string{"ses_sdk"}, PlanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	rec, err := tg.Apply(ctx, []string{"ses_sdk"}, ApplyOptions{Digest: p.Digest, ApprovedBy: "owner"})
	if err != nil {
		t.Fatal(err)
	}
	var done int
	var title string
	var data []byte
	if err := app.QueryRowContext(ctx, `SELECT done, title, data FROM todo WHERE id = 1`).Scan(&done, &title, &data); err != nil {
		t.Fatal(err)
	}
	if done != 0 || title != "write more tests" || fmt.Sprintf("%x", data) != "00ff10" || rec.Status != StatusVerified {
		t.Fatalf("after recovery done=%d title=%q data=%x status=%s", done, title, data, rec.Status)
	}
}

// B4: agent updates 1,000 rows and nobody else touches them: all restored,
// and the database matches the preview exactly (REC-004).
func TestREQ_REC004_AgentUpdates1000RowsAllRestored(t *testing.T) {
	eachEngine(t, func(t *testing.T, x *h) {
		x.schema()
		x.seed(1, 0, 1000)
		x.capture(nil)
		before := x.dump("products")
		x.agent("ses_bulk", st(`UPDATE products SET stock = 0, price_cents = price_cents * 2`))
		p, rec := x.apply([]string{"ses_bulk"}, nil)
		if p.Summary.Restore != 1000 || p.Summary.RowsWritten != 1000 || p.Blocked {
			t.Fatalf("summary = %+v", p.Summary)
		}
		if got := x.dump("products"); got != before {
			t.Fatal("products were not restored exactly")
		}
		if rec.Checksum == "" || len(rec.Plan.Steps) != 1000 {
			t.Fatalf("recovery = %+v", rec)
		}
	})
}

// REC-004: the preview is a deterministic document.
func TestREQ_REC004_PreviewIsDeterministic(t *testing.T) {
	eachEngine(t, func(t *testing.T, x *h) {
		x.schema()
		x.seed(5, 10, 10)
		x.capture(nil)
		x.agent("ses_a",
			st(`UPDATE orders SET status = 'refunded' WHERE id <= 5`),
			st(`DELETE FROM order_items WHERE id = 7`),
			st(`INSERT INTO notes(id, body) VALUES (1, 'x')`))
		a := x.preview([]string{"ses_a"}, nil)
		time.Sleep(5 * time.Millisecond)
		b := x.preview([]string{"ses_a"}, nil)
		if a.Digest != b.Digest || len(a.Digest) != 64 {
			t.Fatalf("digests %s %s", a.Digest, b.Digest)
		}
		a.GeneratedAt, b.GeneratedAt = time.Time{}, time.Time{}
		ja, _ := json.Marshal(a)
		jb, _ := json.Marshal(b)
		if string(ja) != string(jb) {
			t.Fatal("two previews of the same state differ")
		}
		if a.computeDigest() != a.Digest {
			t.Fatal("digest does not cover the document")
		}
	})
}

// B4: agent updates field A, a person later updates field B on the same
// rows: A restored, B kept (REC-005).
func TestREQ_REC005_MergeKeepsLaterHumanFields(t *testing.T) {
	eachEngine(t, func(t *testing.T, x *h) {
		x.schema()
		x.seed(5, 20, 0)
		x.capture(nil)
		x.agent("ses_a", st(`UPDATE orders SET status = 'cancelled' WHERE id <= 10`))
		x.exec(`UPDATE orders SET note = 'called customer' WHERE id <= 10`)
		p, _ := x.apply([]string{"ses_a"}, nil)
		if k := kinds(p); k[StepMerge] != 10 || len(p.Steps) != 10 {
			t.Fatalf("kinds = %v", k)
		}
		if n := x.scalar(`SELECT COUNT(*) FROM orders WHERE id <= 10 AND status = 'pending' AND note = 'called customer'`); n != 10 {
			t.Fatalf("restored with kept notes = %d", n)
		}
	})
}

// B4: agent and a person both update field A: conflict shown with the
// three-way view, current value kept by default (REC-005).
func TestREQ_REC005_ConflictKeepsCurrentValue(t *testing.T) {
	eachEngine(t, func(t *testing.T, x *h) {
		x.schema()
		x.seed(5, 10, 0)
		x.capture(nil)
		x.agent("ses_a", st(`UPDATE orders SET status = 'cancelled' WHERE id <= 5`))
		x.exec(`UPDATE orders SET status = 'shipped' WHERE id <= 2`)
		p := x.preview([]string{"ses_a"}, nil)
		if k := kinds(p); k[StepConflict] != 2 || k[StepRestore] != 3 {
			t.Fatalf("kinds = %v", k)
		}
		c := stepByRef(t, p, "orders/1")
		if len(c.Fields) != 1 {
			t.Fatalf("fields = %+v", c.Fields)
		}
		f := c.Fields[0]
		if f.Field != "status" || f.Original != "pending" || f.Agent != "cancelled" || f.Current != "shipped" || f.Choice != "keep" || !f.Later {
			t.Fatalf("three-way view = %+v", f)
		}
		if c.Write {
			t.Fatal("a conflict with the default choice must not write")
		}
		// The owner picks the original value for order 2 only.
		res := map[string]Resolution{"orders/2": ResolveOriginal}
		x.apply([]string{"ses_a"}, res)
		got := map[int]string{}
		for i := 1; i <= 5; i++ {
			got[i] = x.text(`SELECT status FROM orders WHERE id = ?`, i)
		}
		want := map[int]string{1: "shipped", 2: "pending", 3: "pending", 4: "pending", 5: "pending"}
		for i, w := range want {
			if got[i] != w {
				t.Errorf("order %d status = %s, want %s", i, got[i], w)
			}
		}
	})
}

// B4: agent deletes parents and children: parents are put back before
// children, with foreign keys enforced.
func TestREQ_REC004_ParentsPutBackBeforeChildren(t *testing.T) {
	eachEngine(t, func(t *testing.T, x *h) {
		x.schema()
		x.seed(3, 6, 0)
		x.exec(`INSERT INTO order_items(id, order_id, sku, qty) VALUES (101, 1, 'extra', 2), (102, 2, 'extra', 3)`)
		x.capture(nil)
		before := x.dumpAll()
		x.agent("ses_del",
			st(`DELETE FROM order_items WHERE order_id IN (1, 2)`),
			st(`DELETE FROM orders WHERE id IN (1, 2)`))
		p, _ := x.apply([]string{"ses_del"}, nil)
		if p.Summary.Reinserts != 6 {
			t.Fatalf("summary = %+v", p.Summary)
		}
		firstItem, lastOrder := 1<<30, 0
		for _, s := range p.Steps {
			switch displayTable(s.Table) {
			case "orders":
				lastOrder = max(lastOrder, s.Seq)
			case "order_items":
				firstItem = min(firstItem, s.Seq)
			}
		}
		if lastOrder > firstItem {
			t.Fatalf("an order is put back after one of its items (order seq %d, item seq %d)", lastOrder, firstItem)
		}
		if got := x.dumpAll(); got != before {
			t.Fatalf("state after recovery differs:\n%s\nwant\n%s", got, before)
		}
	})
}

// Agent inserts are removed (children first); a row a person added under
// an agent's row keeps that row; primary key changes are undone.
func TestREQ_REC004_AgentInsertsRemovedUnlessDependedOn(t *testing.T) {
	eachEngine(t, func(t *testing.T, x *h) {
		x.schema()
		x.seed(4, 3, 0) // customer 1 has no orders
		x.capture(nil)
		before := x.dump("customers")
		x.agent("ses_ins",
			st(`INSERT INTO orders(id, customer_id, status, total_cents, currency) VALUES (50, 2, 'draft', 0, 'USD'), (51, 2, 'draft', 0, 'USD')`),
			st(`INSERT INTO order_items(id, order_id, sku, qty) VALUES (500, 50, 'a', 1), (501, 51, 'b', 1)`),
			st(`UPDATE customers SET id = 300 WHERE id = 1`))
		x.exec(`INSERT INTO order_items(id, order_id, sku, qty) VALUES (502, 51, 'human', 1)`)
		p, _ := x.apply([]string{"ses_ins"}, nil)
		if s := stepByRef(t, p, "orders/51"); s.Kind != StepKeep || !has(s.Flags, FlagHasDependents) {
			t.Fatalf("orders/51 = %s %v", s.Kind, s.Flags)
		}
		if s := stepByRef(t, p, "orders/50"); s.Kind != StepDelete {
			t.Fatalf("orders/50 = %s", s.Kind)
		}
		if n := x.scalar(`SELECT COUNT(*) FROM orders WHERE id IN (50, 51)`); n != 1 {
			t.Fatalf("agent orders left = %d", n)
		}
		if n := x.scalar(`SELECT COUNT(*) FROM order_items WHERE id IN (500, 501, 502)`); n != 1 {
			t.Fatalf("items left = %d (want only the person's item)", n)
		}
		if got := x.dump("customers"); got != before {
			t.Fatalf("customer key change not undone:\n%s", got)
		}
	})
}

// B4 and B3: agent inserts orders that customers then paid: flagged, not
// deleted, and an owner task with the exact amount is created. Kestiro
// never moves money.
func TestREQ_REC011_PaidAgentOrdersKeptWithOwnerTask(t *testing.T) {
	eachEngine(t, func(t *testing.T, x *h) {
		x.schema()
		x.seed(3, 0, 0)
		x.capture(nil)
		x.agent("ses_shop",
			st(`INSERT INTO orders(id, customer_id, status, total_cents, currency) VALUES (100, 1, 'pending', 12000, 'USD')`),
			st(`INSERT INTO orders(id, customer_id, status, total_cents, currency) VALUES (101, 2, 'pending', 4500, 'USD')`))
		x.exec(`UPDATE orders SET status = 'paid' WHERE id = 100`)
		p, rec := x.apply([]string{"ses_shop"}, nil)
		s := stepByRef(t, p, "orders/100")
		if s.Kind != StepKeep || !has(s.Flags, FlagInsertedThenChanged) {
			t.Fatalf("paid order step = %s %v", s.Kind, s.Flags)
		}
		if len(p.OwnerTasks) != 1 {
			t.Fatalf("owner tasks = %+v", p.OwnerTasks)
		}
		task := p.OwnerTasks[0]
		if task.Ref != "orders/100" || task.AmountMinor != 12000 || task.Currency != "USD" || !strings.Contains(task.Text, "USD 120.00") || task.Customer != "1" {
			t.Fatalf("task = %+v", task)
		}
		if !p.TouchesMoney {
			t.Fatal("plan should touch money")
		}
		if n := x.scalar(`SELECT COUNT(*) FROM orders WHERE id = 100 AND status = 'paid'`); n != 1 {
			t.Fatal("the paid order was removed")
		}
		if n := x.scalar(`SELECT COUNT(*) FROM orders WHERE id = 101`); n != 0 {
			t.Fatal("the unpaid agent order was not removed")
		}
		if rec.Plan.OwnerTasks[0].Text == "" {
			t.Fatal("recovery lost its owner task")
		}
	})
}

// B4: recovery applied then undone returns the exact prior state; undo is
// refused when rows changed after the recovery (REC-006).
func TestREQ_REC006_ApplyThenUndoExactPriorState(t *testing.T) {
	eachEngine(t, func(t *testing.T, x *h) {
		x.schema()
		x.seed(4, 8, 5)
		x.capture(nil)
		x.agent("ses_mix",
			st(`UPDATE orders SET status = 'void', total_cents = 0 WHERE id <= 4`),
			st(`DELETE FROM order_items WHERE order_id = 5`),
			st(`DELETE FROM orders WHERE id = 5`),
			st(`INSERT INTO orders(id, customer_id, status, total_cents, currency) VALUES (60, 1, 'draft', 1, 'USD')`),
			st(`UPDATE products SET stock = stock + 5`))
		x.exec(`UPDATE orders SET note = 'person' WHERE id = 1`)
		damaged := x.dumpAll()
		_, rec := x.apply([]string{"ses_mix"}, nil)
		if x.dumpAll() == damaged {
			t.Fatal("recovery changed nothing")
		}
		if _, err := x.tg.Undo(x.ctx, rec.ID, UndoOptions{}); !errors.Is(err, ErrApprovalRequired) {
			t.Fatalf("undo without approval: %v", err)
		}
		u, err := x.tg.Undo(x.ctx, rec.ID, UndoOptions{ApprovedBy: "owner"})
		if err != nil {
			t.Fatal(err)
		}
		if u.Status != StatusUndone {
			t.Fatalf("status = %s", u.Status)
		}
		if got := x.dumpAll(); got != damaged {
			t.Fatalf("undo did not return the exact prior state:\n%s\nwant\n%s", got, damaged)
		}
		if _, err := x.tg.Undo(x.ctx, rec.ID, UndoOptions{ApprovedBy: "owner"}); err == nil {
			t.Fatal("a second undo should be refused")
		}
		// Recover again, then a person edits a recovered row: undo refuses.
		_, rec2 := x.apply([]string{"ses_mix"}, nil)
		x.exec(`UPDATE orders SET status = 'shipped' WHERE id = 2`)
		before := x.dumpAll()
		if _, err := x.tg.Undo(x.ctx, rec2.ID, UndoOptions{ApprovedBy: "owner"}); !errors.Is(err, ErrChangedSince) {
			t.Fatalf("undo after a later edit: %v", err)
		}
		if x.dumpAll() != before {
			t.Fatal("a refused undo changed data")
		}
	})
}

// B4: an invariant fails after apply: everything is rolled back and the
// recovery is marked failed with reasons (REC-012).
func TestREQ_REC012_InvariantFailureRollsBack(t *testing.T) {
	eachEngine(t, func(t *testing.T, x *h) {
		x.schema()
		x.seed(1, 0, 3)
		x.exec(`UPDATE products SET stock = -2 WHERE id = 1`) // bad data from before
		x.capture(&Settings{Checks: []Check{{Name: "stock never negative", SQL: `SELECT id FROM products WHERE stock < 0`}}})
		x.agent("ses_fix", st(`UPDATE products SET stock = 3 WHERE id = 1`), st(`UPDATE products SET stock = 99 WHERE id = 2`))
		before := x.dumpAll()
		p := x.preview([]string{"ses_fix"}, nil)
		rec, err := x.tg.Apply(x.ctx, []string{"ses_fix"}, ApplyOptions{Digest: p.Digest, ApprovedBy: "owner"})
		if !errors.Is(err, ErrVerifyFailed) {
			t.Fatalf("apply error = %v", err)
		}
		if rec == nil || rec.Status != StatusFailed || len(rec.Reasons) == 0 || !strings.Contains(rec.Reasons[0], "stock never negative") {
			t.Fatalf("recovery = %+v", rec)
		}
		if x.dumpAll() != before {
			t.Fatal("a failed recovery left changes behind")
		}
		stored, err := x.tg.Recovery(x.ctx, rec.ID)
		if err != nil || stored.Status != StatusFailed || len(stored.Reasons) == 0 {
			t.Fatalf("stored = %+v, %v", stored, err)
		}
		// A check that cannot run also fails the recovery.
		x.capture(&Settings{Checks: []Check{{Name: "broken", SQL: `SELECT nope FROM missing_table`}}})
		p = x.preview([]string{"ses_fix"}, nil)
		if _, err := x.tg.Apply(x.ctx, []string{"ses_fix"}, ApplyOptions{Digest: p.Digest, ApprovedBy: "owner"}); !errors.Is(err, ErrVerifyFailed) {
			t.Fatalf("broken check: %v", err)
		}
		if x.dumpAll() != before {
			t.Fatal("a failed recovery left changes behind")
		}
	})
}

// B4: a unique key collision on re-insert is shown as a conflict and
// nothing is written; skipping the row resolves it.
func TestREQ_REC005_UniqueCollisionWritesNothing(t *testing.T) {
	eachEngine(t, func(t *testing.T, x *h) {
		x.schema()
		x.seed(5, 0, 0)
		x.capture(nil)
		x.agent("ses_c", st(`DELETE FROM customers WHERE id IN (4, 5)`), st(`UPDATE customers SET tier = 'gold' WHERE id = 1`))
		x.exec(`INSERT INTO customers(id, email, name, tier) VALUES (99, 'c5@example.com', 'New', 'basic')`)
		before := x.dumpAll()
		p := x.preview([]string{"ses_c"}, nil)
		s := stepByRef(t, p, "customers/5")
		if !p.Blocked || !s.Blocking || !has(s.Flags, FlagUniqueCollision) || !strings.Contains(s.Note, "customers/99") {
			t.Fatalf("plan blocked=%v step=%+v", p.Blocked, s)
		}
		if _, err := x.tg.Apply(x.ctx, []string{"ses_c"}, ApplyOptions{Digest: p.Digest, ApprovedBy: "owner"}); !errors.Is(err, ErrBlocked) {
			t.Fatalf("apply = %v", err)
		}
		if x.dumpAll() != before {
			t.Fatal("a blocked recovery wrote data")
		}
		x.apply([]string{"ses_c"}, map[string]Resolution{"customers/5": ResolveSkip})
		if x.scalar(`SELECT COUNT(*) FROM customers WHERE id IN (4, 5)`) != 1 || x.text(`SELECT tier FROM customers WHERE id = 1`) != "basic" {
			t.Fatal("resolved recovery did not apply")
		}
	})
}

// Append-only tables: rows the agent added are marked void, not deleted.
func TestREQ_REC005_AppendOnlyRowsVoided(t *testing.T) {
	eachEngine(t, func(t *testing.T, x *h) {
		x.schema()
		x.capture(&Settings{AppendOnly: map[string]VoidSpec{"ledger": {Column: "voided", Value: json.Number("1")}, "notes": {}}})
		x.agent("ses_l", st(`INSERT INTO ledger(id, account, amount_cents, voided) VALUES (1, 'cash', -500, 0)`), st(`INSERT INTO notes(id, body) VALUES (1, 'x')`))
		p, _ := x.apply([]string{"ses_l"}, nil)
		if k := kinds(p); k[StepVoid] != 1 || k[StepKeep] != 1 {
			t.Fatalf("kinds = %v", k)
		}
		if x.scalar(`SELECT voided FROM ledger WHERE id = 1`) != 1 || x.scalar(`SELECT COUNT(*) FROM notes`) != 1 {
			t.Fatal("append-only rows were removed or not voided")
		}
	})
}

// REC-007: money, personal data and row counts make a recovery a human
// gate; nothing applies without a person's approval of the exact plan; a
// row edited after the preview aborts the apply.
func TestREQ_REC007_ApprovalRequired(t *testing.T) {
	cases := []struct {
		name   string
		money  bool
		pii    bool
		rows   int
		limit  int
		gate   bool
		reason string
	}{
		{"money", true, false, 1, 100, true, "Recovery that touches money"},
		{"personal data", false, true, 1, 100, true, "Recovery that touches money, personal data"},
		{"over row limit", false, false, 500, 100, true, "Recovery that touches"},
		{"small and plain", false, false, 5, 100, false, ""},
		{"no limit set", false, false, 5, 0, true, "Recovery that touches"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := &Plan{TouchesMoney: c.money, TouchesPII: c.pii, Summary: Summary{RowsWritten: c.rows}}
			d := ApprovalDecision(p, autonomy.Config{RecoveryRowLimit: c.limit}, "production")
			if d.Outcome.Runs() {
				t.Fatalf("a recovery ran without a person: %+v", d)
			}
			if IsGate(d) != c.gate {
				t.Fatalf("gate = %v, want %v (%v)", IsGate(d), c.gate, d.Reasons)
			}
			if c.reason != "" && !strings.Contains(strings.Join(d.Reasons, " "), c.reason) {
				t.Fatalf("reasons = %v", d.Reasons)
			}
		})
	}
	eachEngine(t, func(t *testing.T, x *h) {
		x.schema()
		x.seed(3, 6, 0)
		x.capture(nil)
		x.agent("ses_a", st(`UPDATE orders SET total_cents = 0 WHERE id <= 3`), st(`UPDATE customers SET email = 'x@evil.test' WHERE id = 1`))
		p := x.preview([]string{"ses_a"}, nil)
		if !p.TouchesMoney || !p.TouchesPII {
			t.Fatalf("money=%v pii=%v", p.TouchesMoney, p.TouchesPII)
		}
		before := x.dumpAll()
		if _, err := x.tg.Apply(x.ctx, []string{"ses_a"}, ApplyOptions{Digest: p.Digest}); !errors.Is(err, ErrApprovalRequired) {
			t.Fatalf("apply without approval = %v", err)
		}
		if _, err := x.tg.Apply(x.ctx, []string{"ses_a"}, ApplyOptions{Digest: "", ApprovedBy: "owner"}); err == nil {
			t.Fatal("apply without a previewed plan should fail")
		}
		x.exec(`UPDATE orders SET note = 'edited after preview' WHERE id = 2`)
		before = x.dumpAll()
		if _, err := x.tg.Apply(x.ctx, []string{"ses_a"}, ApplyOptions{Digest: p.Digest, ApprovedBy: "owner"}); !errors.Is(err, ErrPlanChanged) {
			t.Fatalf("apply of a stale plan = %v", err)
		}
		if x.dumpAll() != before {
			t.Fatal("a refused recovery wrote data")
		}
		p2 := x.preview([]string{"ses_a"}, nil)
		if _, err := x.tg.Apply(x.ctx, []string{"ses_a"}, ApplyOptions{Digest: p2.ShortDigest(), ApprovedBy: "owner"}); err != nil {
			t.Fatalf("apply of the fresh plan by its short fingerprint: %v", err)
		}
	})
}

// REC-011: the customer and revenue impact matches seeded truth.
func TestREQ_REC011_ImpactMatchesSeededTruth(t *testing.T) {
	eachEngine(t, func(t *testing.T, x *h) {
		x.schema()
		x.seed(10, 40, 0)
		x.capture(nil)
		x.agent("ses_z", st(`UPDATE orders SET total_cents = 0 WHERE customer_id IN (1, 2, 3)`))
		// Truth from the seed: order i belongs to customer (i % 10) + 1.
		var orders, sum int64
		for i := 1; i <= 40; i++ {
			if c := (i % 10) + 1; c <= 3 {
				orders++
				sum += int64(1000 + i)
			}
		}
		p := x.preview([]string{"ses_z"}, nil)
		if p.Impact.Customers != 3 || int64(p.Impact.Orders) != orders {
			t.Fatalf("impact = %+v, want 3 customers and %d orders", p.Impact, orders)
		}
		if len(p.Impact.Money) != 1 {
			t.Fatalf("money = %+v", p.Impact.Money)
		}
		m := p.Impact.Money[0]
		if m.Currency != "USD" || m.ChangedMinor != sum || m.NetMinor != sum || m.AgentMinor != -sum || int64(m.Rows) != orders {
			t.Fatalf("money = %+v, want %d", m, sum)
		}
	})
}

// REC-013: every recovery proposes a Guard rule that passes the policy
// linter.
func TestREQ_REC013_RuleProposalForEachRecovery(t *testing.T) {
	eachEngine(t, func(t *testing.T, x *h) {
		x.schema()
		x.seed(2, 30, 0)
		x.capture(nil)
		x.agent("ses_r", st(`DELETE FROM order_items WHERE id > 5`), st(`UPDATE orders SET status = 'x' WHERE id > 5`))
		_, rec := x.apply([]string{"ses_r"}, nil)
		pr := rec.Proposal
		if pr == nil || pr.RecoveryID != rec.ID {
			t.Fatalf("proposal = %+v", pr)
		}
		for _, is := range policy.Lint([]byte(pr.YAML)) {
			if is.Severity == policy.SevError {
				t.Fatalf("proposal does not lint: %v\n%s", is, pr.YAML)
			}
		}
		pol, err := policy.Parse([]byte(pr.YAML))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := policy.Compile(pol, []byte(pr.YAML), "proposal"); err != nil {
			t.Fatalf("proposal does not compile: %v", err)
		}
		for _, want := range []string{"agent: billing-bot", "require_approval", "delete", "update", "sql.rows_estimate_gt: 10"} {
			if !strings.Contains(pr.YAML, want) {
				t.Errorf("proposal lacks %q:\n%s", want, pr.YAML)
			}
		}
		stored, err := x.tg.Recovery(x.ctx, rec.ID)
		if err != nil || stored.Proposal == nil || stored.Proposal.YAML != pr.YAML {
			t.Fatalf("stored proposal = %+v, %v", stored, err)
		}
	})
}

// REC-015: change history older than the retention period is purged on
// schedule; the undo window ends with it.
func TestREQ_REC015_RetentionPurgesOldHistory(t *testing.T) {
	eachEngine(t, func(t *testing.T, x *h) {
		now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
		x.tg.SetClock(func() time.Time { return now })
		x.schema()
		x.seed(2, 4, 0)
		rep := x.capture(nil)
		if rep.Retention != DefaultRetention {
			t.Fatalf("default retention = %v", rep.Retention)
		}
		x.agent("ses_old", st(`UPDATE orders SET status = 'old' WHERE id = 1`))
		x.agent("ses_new", st(`UPDATE orders SET status = 'new' WHERE id = 2`))
		old := now.Add(-31 * 24 * time.Hour)
		x.exec(`UPDATE kestiro_changes SET committed_at = ? WHERE session_id = 'ses_old'`, x.tg.d.timeArg(old))
		pr, err := x.tg.Purge(x.ctx)
		if err != nil {
			t.Fatal(err)
		}
		if pr.Changes != 1 {
			t.Fatalf("purged %d changes", pr.Changes)
		}
		if _, err := x.tg.Preview(x.ctx, []string{"ses_old"}, PlanOptions{}); !errors.Is(err, ErrNoChanges) {
			t.Fatalf("old session still recoverable: %v", err)
		}
		if n := x.scalar(`SELECT COUNT(*) FROM kestiro_changes WHERE session_id = 'ses_new'`); n != 1 {
			t.Fatal("recent history was purged")
		}
		// Not due again within the hour.
		if r, err := x.tg.PurgeIfDue(x.ctx, time.Hour); err != nil || r != nil {
			t.Fatalf("PurgeIfDue = %+v, %v", r, err)
		}
		// Configurable: 7 days.
		x.capture(&Settings{Retention: 7 * 24 * time.Hour})
		x.exec(`UPDATE kestiro_changes SET committed_at = ? WHERE session_id = 'ses_new'`, x.tg.d.timeArg(now.Add(-8*24*time.Hour)))
		now = now.Add(2 * time.Hour)
		if r, err := x.tg.PurgeIfDue(x.ctx, time.Hour); err != nil || r == nil || r.Changes != 1 {
			t.Fatalf("PurgeIfDue = %+v, %v", r, err)
		}
		// The undo window ends with the retention period.
		x.agent("ses_u", st(`UPDATE orders SET status = 'u' WHERE id = 3`))
		_, rec := x.apply([]string{"ses_u"}, nil)
		now = now.Add(8 * 24 * time.Hour)
		if _, err := x.tg.Undo(x.ctx, rec.ID, UndoOptions{ApprovedBy: "owner"}); !errors.Is(err, ErrUndoWindowOver) {
			t.Fatalf("undo after the window = %v", err)
		}
	})
}

// B4: a session that spans two databases gets one preview per database
// and is applied per database with a clear partial-state warning.
func TestREQ_REC004_SessionSpansTwoDatabases(t *testing.T) {
	setup := func(t *testing.T, a, b *h) {
		for _, x := range []*h{a, b} {
			x.schema()
			x.seed(2, 4, 3)
			x.capture(nil)
		}
		a.agent("ses_two", st(`UPDATE orders SET status = 'gone' WHERE id = 1`))
		b.agent("ses_two", st(`UPDATE products SET stock = 0`))
	}
	run := func(t *testing.T, a, b *h) {
		setup(t, a, b)
		ctx := context.Background()
		targets := []*Target{b.tg, a.tg}
		mp, err := PreviewAll(ctx, targets, []string{"ses_two"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(mp.Plans) != 2 || mp.Plans[0].Source != a.tg.Name || !strings.Contains(mp.Warning, "own transaction") {
			t.Fatalf("multi plan = %+v", mp)
		}
		// Approve both, but the second database changes before apply:
		// the first is recovered, the second fails, and the result says so.
		opts := map[string]ApplyOptions{}
		for _, p := range mp.Plans {
			opts[p.Source] = ApplyOptions{Digest: p.Digest, ApprovedBy: "owner"}
		}
		b.exec(`UPDATE products SET price_cents = 1 WHERE id = 1`)
		res, err := ApplyAll(ctx, targets, []string{"ses_two"}, opts)
		if err == nil || !res.Partial || res.Failed == nil || res.Failed.Source != b.tg.Name || !strings.Contains(res.Warning, "Partly recovered") {
			t.Fatalf("result = %+v, %v", res, err)
		}
		if a.text(`SELECT status FROM orders WHERE id = 1`) != "pending" || b.scalar(`SELECT SUM(stock) FROM products`) != 0 {
			t.Fatal("partial state is not what the warning says")
		}
		// Preview the second again and finish.
		p, err := b.tg.Preview(ctx, []string{"ses_two"}, PlanOptions{})
		if err != nil {
			t.Fatal(err)
		}
		res, err = ApplyAll(ctx, targets, []string{"ses_two"}, map[string]ApplyOptions{b.tg.Name: {Digest: p.Digest, ApprovedBy: "owner"}})
		if err != nil || len(res.Applied) != 1 || b.scalar(`SELECT SUM(stock) FROM products`) != 30 {
			t.Fatalf("finish = %+v, %v", res, err)
		}
	}
	t.Run("sqlite+sqlite", func(t *testing.T) { run(t, newSQLite(t, "shop"), newSQLite(t, "warehouse")) })
	t.Run("sqlite+postgres", func(t *testing.T) { run(t, newSQLite(t, "shop"), newPostgres(t, "warehouse")) })
}

// GAP-078 on SQLite: a dropped table is noticed and the preview says
// plainly what cannot be restored row by row.
func TestREQ_REC018_SQLiteSchemaChangeNoticed(t *testing.T) {
	x := newSQLite(t, "shop")
	x.schema()
	x.seed(2, 3, 0)
	rep := x.capture(nil)
	if rep.SchemaChangesHeld || len(rep.Notes) == 0 {
		t.Fatalf("report = %+v", rep)
	}
	x.agent("ses_d", st(`DELETE FROM notes`), st(`UPDATE orders SET status = 'x' WHERE id = 1`))
	x.agent("ses_d", st(`INSERT INTO notes(id, body) VALUES (5, 'y')`))
	x.exec(`DROP TABLE notes`)
	hl, err := x.tg.Health(x.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if hl.OK() || !strings.Contains(strings.Join(hl.Problems, " "), "notes no longer exists") {
		t.Fatalf("health = %+v", hl)
	}
	p := x.preview([]string{"ses_d"}, nil)
	if !strings.Contains(strings.Join(p.CannotUndo, " "), "Table notes no longer exists") || p.Summary.Restore != 1 {
		t.Fatalf("plan = %+v", p)
	}
}

// Capture skips tables without a primary key with a plain reason.
func TestCaptureSkipsTablesWithoutKey(t *testing.T) {
	eachEngine(t, func(t *testing.T, x *h) {
		x.exec(`CREATE TABLE logs(msg TEXT)`)
		x.exec(`CREATE TABLE items(id INTEGER PRIMARY KEY, name TEXT)`)
		rep := x.capture(nil)
		if len(rep.Tables) != 1 || len(rep.Skipped) != 1 || !strings.Contains(rep.Skipped[0].Reason, "no primary key") {
			t.Fatalf("report = %+v", rep)
		}
		if err := x.tg.Uncapture(x.ctx, nil); err != nil {
			t.Fatal(err)
		}
		x.exec(`INSERT INTO items(id, name) VALUES (1, 'a')`)
		if n := x.scalar(`SELECT COUNT(*) FROM kestiro_changes`); n != 0 {
			t.Fatalf("changes recorded after uncapture: %d", n)
		}
	})
}

func TestResolutionAndHoldParsing(t *testing.T) {
	for in, want := range map[string]Resolution{"keep": ResolveKeep, "current": ResolveKeep, "ORIGINAL": ResolveOriginal, "agent": ResolveAgent, "skip": ResolveSkip} {
		if got, err := ParseResolution(in); err != nil || got != want {
			t.Errorf("ParseResolution(%q) = %v, %v", in, got, err)
		}
	}
	if _, err := ParseResolution("maybe"); err == nil {
		t.Error("bad resolution accepted")
	}
	for in, want := range map[string]HoldMode{"": HoldAgents, "agents": HoldAgents, "all": HoldAll, "off": HoldOff} {
		if got, err := ParseHoldMode(in); err != nil || got != want {
			t.Errorf("ParseHoldMode(%q) = %v, %v", in, got, err)
		}
	}
	for in, want := range map[string]Engine{"mysql": MySQL, "MariaDB": MariaDB, "postgresql": Postgres, "sqlite3": SQLite} {
		if got, err := ParseEngine(in); err != nil || got != want {
			t.Errorf("ParseEngine(%q) = %v, %v", in, got, err)
		}
	}
	if _, err := ParseEngine("oracle"); err == nil {
		t.Error("a database Kestiro cannot recover was accepted")
	}
}

func TestValueEquality(t *testing.T) {
	cases := []struct {
		a, b any
		eq   bool
	}{
		{json.Number("1"), json.Number("1.0"), true},
		{json.Number("9007199254740993"), json.Number("9007199254740992"), false},
		{"a", "a", true},
		{nil, nil, true},
		{nil, "x", false},
		{map[string]any{"a": json.Number("1")}, map[string]any{"a": json.Number("1")}, true},
	}
	for i, c := range cases {
		if got := valueEqual(c.a, c.b); got != c.eq {
			t.Errorf("case %d: valueEqual(%v, %v) = %v", i, c.a, c.b, got)
		}
	}
}
