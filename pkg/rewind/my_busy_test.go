// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"errors"
	"testing"
	"time"
)

// REC-020: a recovery that meets rows somebody else holds gives up in time,
// says so and writes nothing; once they are free it works.
func TestREQ_REC020_MySQLApplyGivesUpOnLockedRows(t *testing.T) {
	x := newMyShop(t)
	all := []string{"suppliers", "Items", "sales"}
	before := x.myState(all...)
	busy := func(session, hold string) {
		t.Helper()
		damaged := x.myState(all...)
		p := x.preview([]string{session}, nil)
		tx, err := x.tg.DB.BeginTx(x.ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.ExecContext(x.ctx, hold); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		_, err = x.tg.Apply(x.ctx, []string{session}, ApplyOptions{Digest: p.Digest, ApprovedBy: "owner", LockTimeout: time.Second})
		if !errors.Is(err, ErrRowsBusy) {
			t.Fatalf("apply behind a lock = %v", err)
		}
		if d := time.Since(start); d > 15*time.Second {
			t.Fatalf("apply waited %v", d)
		}
		if err := tx.Rollback(); err != nil {
			t.Fatal(err)
		}
		x.same("the state after a refused recovery", x.myState(all...), damaged)
		if n := x.scalar(`SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND (TABLE_NAME LIKE 'kestiro\_new%' OR TABLE_NAME LIKE 'kestiro\_old%')`); n != 0 {
			t.Fatalf("%d working tables left behind", n)
		}
	}
	x.agent("ses_1", st(`UPDATE sales SET amount = 0 WHERE id <= 5`))
	busy("ses_1", `SELECT id FROM sales WHERE id = 3 FOR UPDATE`)
	x.apply([]string{"ses_1"}, nil)
	x.same("the recovered state", x.myState(all...), before)

	// The same when a whole table has to be exchanged for its saved copy.
	x.alter(SchemaChange{Tag: "ALTER TABLE", Statement: "ALTER TABLE sales DROP COLUMN amount", SessionID: "ses_2", Tables: []string{"sales"}, Rows: true, ApprovalCode: "apr_1"})
	busy("ses_2", `SELECT id FROM sales WHERE id = 3 FOR UPDATE`)
	x.apply([]string{"ses_2"}, nil)
	x.same("the recovered state", x.myState(all...), before)
}

// GAP-078: a truncate of a large table comes back whole, and a row a person
// added afterwards stays.
func TestREQ_GAP078_MySQLLargeTruncateComesBack(t *testing.T) {
	x := newMySQL(t, "shop")
	x.exec(`CREATE TABLE big(id INTEGER AUTO_INCREMENT PRIMARY KEY, email VARCHAR(40) UNIQUE, v INTEGER)`)
	x.exec(`INSERT INTO big(email, v) WITH RECURSIVE s(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM s WHERE i < 400)
		SELECT CONCAT('e', (a.i - 1) * 400 + b.i), b.i FROM s a CROSS JOIN s b`)
	x.capture(nil)
	want := x.myState("big")
	truncate := func(session string) {
		x.alter(SchemaChange{Tag: "TRUNCATE", Statement: "TRUNCATE TABLE big", SessionID: session, Tables: []string{"big"}, Rows: true, ApprovalCode: "apr_1"})
	}
	x.agent("ses_1", st(`UPDATE big SET v = 0 WHERE email = 'e7'`))
	truncate("ses_1")
	x.myUndoAll("ses_1", want, "big")

	truncate("ses_2")
	x.exec(`INSERT INTO big(id, email, v) VALUES (900001, 'mine', 1)`)
	x.apply([]string{"ses_2"}, nil)
	if n := x.scalar(`SELECT COUNT(*) FROM big`); n != 160_001 {
		t.Fatalf("rows = %d", n)
	}
	if n := x.scalar(`SELECT COUNT(*) FROM big WHERE id = 900001 AND email = 'mine' AND v = 1`); n != 1 {
		t.Fatal("the person's row did not stay")
	}
}
