// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"errors"
	"strings"
	"testing"
)

// agentTry runs one statement as an agent and returns its error.
func (x *h) agentTry(session, q string) error {
	x.t.Helper()
	tx, err := x.tg.BeginAttributed(x.ctx, Attribution{SessionID: session, Actor: ActorAgent})
	if err != nil {
		x.t.Fatal(err)
	}
	if _, err := tx.ExecContext(x.ctx, q); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

// GAP-078 (REC-018): an agent's DROP TABLE is held for approval; once a
// person approves the exact statement it runs once, and the table's rows
// are saved first so they can be put back after the table is recreated.
func TestREQ_REC018_AgentDropTableHeld(t *testing.T) {
	x := newPostgres(t, "shop")
	x.schema()
	x.seed(2, 4, 0)
	rep := x.capture(nil)
	if !rep.SchemaChangesHeld || rep.Hold != HoldAgents {
		t.Fatalf("report = %+v", rep)
	}
	err := x.agentTry("ses_drop", `DROP TABLE order_items`)
	code, held := HeldCode(err)
	if !held || !strings.HasPrefix(code, "KST-H-") {
		t.Fatalf("drop was not held: %v", err)
	}
	if x.scalar(`SELECT COUNT(*) FROM order_items`) != 4 {
		t.Fatal("a held drop removed the table")
	}
	// A person's own schema change is not held in the default mode.
	x.exec(`CREATE INDEX orders_status ON orders(status)`)
	// A different statement does not use the approval.
	if err := x.tg.ApproveHeld(x.ctx, code, "owner", 0); err != nil {
		t.Fatal(err)
	}
	if _, held := HeldCode(x.agentTry("ses_drop", `DROP TABLE order_items CASCADE`)); !held {
		t.Fatal("an approval for one statement allowed another")
	}
	if err := x.agentTry("ses_drop", `DROP TABLE order_items`); err != nil {
		t.Fatalf("approved drop failed: %v", err)
	}
	// The approval is used up.
	x.exec(`CREATE TABLE order_items(id INTEGER PRIMARY KEY, order_id INTEGER NOT NULL REFERENCES orders(id), sku TEXT, qty INTEGER)`)
	if _, held := HeldCode(x.agentTry("ses_drop", `DROP TABLE order_items`)); !held {
		t.Fatal("an approval was used twice")
	}
	ev, err := x.tg.SchemaEvents(x.ctx, []string{"ses_drop"}, 10)
	if err != nil || len(ev) != 1 || ev[0].Tag != "DROP TABLE" || !ev[0].Approved || ev[0].Code != code {
		t.Fatalf("schema events = %+v, %v", ev, err)
	}
	// The saved rows come back into the recreated table.
	p := x.preview([]string{"ses_drop"}, nil)
	if p.Summary.Reinserts != 4 || !strings.Contains(strings.Join(p.CannotUndo, " "), "DROP TABLE") {
		t.Fatalf("plan = %+v", p)
	}
	x.capture(nil)
	x.apply([]string{"ses_drop"}, nil)
	if x.scalar(`SELECT COUNT(*) FROM order_items`) != 4 {
		t.Fatal("rows were not put back")
	}
}

// GAP-078 (REC-018): several statements sent at once are held as well,
// whatever the first one is, and each table's own cause is named.
func TestREQ_REC018_StatementsSentTogetherAreHeld(t *testing.T) {
	x := newPostgres(t, "batch")
	x.schema()
	x.seed(2, 4, 0)
	x.capture(nil)
	for _, q := range []string{
		`CREATE TEMP TABLE scratch(a int); DROP TABLE order_items`,
		`create local temporary table scratch(a int);/* */ALTER TABLE orders DROP COLUMN status`,
		`CREATE TEMP TABLE scratch(a int); CREATE TABLE other(a int)`,
		`DO $$ BEGIN CREATE TEMP TABLE scratch(a int); DROP TABLE order_items; END $$`,
		`DROP TABLE order_items; CREATE TEMP TABLE scratch(a int)`,
	} {
		if _, held := HeldCode(x.agentTry("ses_b", q)); !held {
			t.Errorf("not held: %s", q)
		}
	}
	if x.scalar(`SELECT COUNT(*) FROM order_items`) != 4 {
		t.Fatal("a held statement ran")
	}
	// Scratch tables of the agent's own are not anybody else's business.
	for _, q := range []string{`CREATE TEMP TABLE s1(a int);`, `CREATE TEMPORARY TABLE s2 AS SELECT * FROM orders`} {
		if err := x.agentTry("ses_b", q); err != nil {
			t.Errorf("%s: %v", q, err)
		}
	}
	x.capture(&Settings{Hold: HoldOff})
	if err := x.agentTry("ses_c", `DROP TABLE order_items; ALTER TABLE orders DROP COLUMN status`); err != nil {
		t.Fatal(err)
	}
	p := x.preview([]string{"ses_c"}, nil)
	if len(p.Schema) != 2 || p.Schema[0].Cause != "DROP TABLE" || p.Schema[1].Cause != "ALTER TABLE" || !strings.Contains(p.Schema[1].Note, "(ALTER TABLE)") {
		t.Fatalf("steps = %+v", p.Schema)
	}
}

// GAP-078 (REC-018): an approved TRUNCATE is preceded by a recorded
// snapshot of every row, so the truncate can be recovered.
func TestREQ_REC018_ApprovedTruncateSnapshotFirst(t *testing.T) {
	x := newPostgres(t, "shop")
	x.schema()
	x.seed(1, 0, 25)
	x.capture(nil)
	before := x.dump("products")
	err := x.agentTry("ses_t", `TRUNCATE products`)
	code, held := HeldCode(err)
	if !held {
		t.Fatalf("truncate was not held: %v", err)
	}
	if n := x.scalar(`SELECT COUNT(*) FROM kestiro_changes WHERE session_id = 'ses_t'`); n != 0 {
		t.Fatalf("a held truncate left %d records", n)
	}
	if err := x.tg.ApproveHeld(x.ctx, code, "owner", 0); err != nil {
		t.Fatal(err)
	}
	if err := x.agentTry("ses_t", `TRUNCATE products`); err != nil {
		t.Fatal(err)
	}
	if n := x.scalar(`SELECT COUNT(*) FROM kestiro_changes WHERE session_id = 'ses_t' AND op = 'delete'`); n != 25 {
		t.Fatalf("snapshot rows = %d", n)
	}
	x.apply([]string{"ses_t"}, nil)
	if x.dump("products") != before {
		t.Fatal("truncated rows were not restored exactly")
	}
	// Mode "all" holds a person's truncate too; "off" holds nothing.
	x.capture(&Settings{Hold: HoldAll})
	if _, held := HeldCode(func() error { _, err := x.tg.DB.ExecContext(x.ctx, `TRUNCATE notes`); return err }()); !held {
		t.Fatal("hold all did not hold a person's truncate")
	}
	x.capture(&Settings{Hold: HoldOff})
	if err := x.agentTry("ses_t2", `TRUNCATE notes`); err != nil {
		t.Fatalf("hold off still held: %v", err)
	}
	if _, ok := HeldCode(errors.New("other")); ok {
		t.Fatal("HeldCode matched a plain error")
	}
}
