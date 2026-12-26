// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"strings"
	"testing"
)

// REC-001: PostgreSQL 18 refuses updates to a table when its log is read
// and generated columns are left out. Whatever the customer does with
// generated columns and publications, the application must go on working and
// nothing may be missing from the history.
func TestREQ_REC001_GeneratedColumnsNeverBreakTheApplication(t *testing.T) {
	t.Setenv("KESTIRO_TEST_PG_METHOD", "")
	start := func(t *testing.T, name string) *h {
		x := newPostgres(t, name)
		if v, err := pgVersion(x.ctx, x.tg.DB); err != nil || v < 180000 {
			t.Skipf("needs PostgreSQL 18, this is %d (%v)", v, err)
		}
		x.exec(`CREATE TABLE items(id INT PRIMARY KEY, price INT, twice INT GENERATED ALWAYS AS (price * 2) STORED)`)
		x.exec(`INSERT INTO items SELECT g, g * 10 FROM generate_series(1, 5) g`)
		return x
	}
	// back checks that the session's work can be undone, and only that.
	back := func(x *h, session string) {
		x.t.Helper()
		x.exec(`UPDATE items SET price = 777 WHERE id = 5`)
		x.agent(session, st(`UPDATE items SET price = 0 WHERE id <= 3`), st(`DELETE FROM items WHERE id = 4`))
		x.exec(`UPDATE items SET price = 778 WHERE id = 5`)
		x.apply([]string{session}, nil)
		if got := x.dump("items"); strings.Count(got, "\n") < 1 || x.scalar(`SELECT sum(price) FROM items`) != 10+20+30+40+778 {
			x.t.Fatalf("after the undo: %s", got)
		}
	}
	triggers := func(x *h, why string) {
		x.t.Helper()
		hl, err := x.tg.Health(x.ctx)
		if err != nil {
			x.t.Fatal(err)
		}
		if hl.Method != MethodTriggers || !strings.Contains(hl.MethodNote, why) || !hl.OK() {
			x.t.Fatalf("health: %s %q %v", hl.Method, hl.MethodNote, hl.Problems)
		}
		if n := x.scalar(`SELECT count(*) FROM pg_replication_slots WHERE database = current_database()`) + x.scalar(`SELECT count(*) FROM pg_publication WHERE pubname = 'kestiro_changes'`); n != 0 {
			x.t.Fatal("the place in the log was kept")
		}
	}

	t.Run("stored columns are read from the log", func(t *testing.T) {
		x := start(t, "gen1")
		x.captureLog(nil)
		back(x, "ses_1")
		if m, _ := x.tg.method(x.ctx, x.tg.DB); m != MethodLog {
			t.Fatalf("method %s", m)
		}
	})
	t.Run("a virtual column is there from the start", func(t *testing.T) {
		x := start(t, "gen2")
		x.exec(`ALTER TABLE items ADD COLUMN half INT GENERATED ALWAYS AS (price / 2) VIRTUAL`)
		rep, err := x.tg.Capture(x.ctx, CaptureOptions{Method: MethodLog})
		if err != nil || rep.Method != MethodTriggers || !strings.Contains(rep.MethodNote, "Table items has a virtual generated column") {
			t.Fatalf("%+v %v", rep, err)
		}
		back(x, "ses_1")
	})
	t.Run("a virtual column is added later", func(t *testing.T) {
		x := start(t, "gen3")
		x.exec(`CREATE TABLE sales(id INT, at DATE, n INT, PRIMARY KEY (id, at)) PARTITION BY RANGE (at);
			CREATE TABLE sales_1 PARTITION OF sales FOR VALUES FROM ('2026-01-01') TO ('2026-02-01');
			INSERT INTO sales VALUES (1, '2026-01-05', 1), (2, '2026-01-06', 2)`)
		x.captureLog(nil)
		x.agent("ses_1", st(`UPDATE items SET price = price + 1 WHERE id = 2`), st(`UPDATE sales SET n = 100 WHERE id = 1`))
		x.exec(`ALTER TABLE items ADD COLUMN half INT GENERATED ALWAYS AS (price / 2) VIRTUAL`)
		x.exec(`ALTER TABLE sales ADD COLUMN more INT GENERATED ALWAYS AS (n + 1) VIRTUAL`)
		// The application notices nothing, and nothing is missing.
		x.agent("ses_1", st(`UPDATE items SET price = price + 1 WHERE id = 3`), st(`UPDATE sales SET n = 200 WHERE id = 2`))
		if n := x.scalar(`SELECT count(*) FROM pg_class WHERE relname IN ('items', 'sales', 'sales_1') AND relreplident <> 'd'`); n != 0 {
			t.Fatal("the replica identity was not set back")
		}
		x.apply([]string{"ses_1"}, nil)
		if x.scalar(`SELECT sum(price) FROM items`) != 150 || x.scalar(`SELECT sum(n) FROM sales`) != 3 {
			t.Fatal("the session was not undone")
		}
		// New columns are recorded after the usual second capture.
		x.capture(nil)
		triggers(x, "went back to triggers by itself")
		back(x, "ses_2")
	})
	t.Run("the customer's own publication leaves them out", func(t *testing.T) {
		x := start(t, "gen4")
		x.captureLog(nil)
		x.agent("ses_1", st(`UPDATE items SET price = 1 WHERE id = 1`))
		x.exec(`CREATE PUBLICATION everything FOR ALL TABLES`)
		x.exec(`UPDATE items SET price = 21 WHERE id = 2`)
		x.apply([]string{"ses_1"}, nil)
		if x.scalar(`SELECT sum(price) FROM items`) != 151 {
			t.Fatal("the session was not undone")
		}
		triggers(x, "publication everything")
		// Once that is settled the log can be used again.
		rep, err := x.tg.Capture(x.ctx, CaptureOptions{Method: MethodLog})
		if err != nil || rep.Method != MethodTriggers || !strings.Contains(rep.MethodNote, "ALTER PUBLICATION") {
			t.Fatalf("%+v %v", rep, err)
		}
		x.exec(`ALTER PUBLICATION everything SET (publish_generated_columns = stored)`)
		x.captureLog(nil)
		x.exec(`UPDATE items SET price = 20 WHERE id = 2`)
		back(x, "ses_2")
	})
	t.Run("a new table is recorded", func(t *testing.T) {
		x := start(t, "gen5")
		x.captureLog(nil)
		x.exec(`CREATE TABLE extra(id INT PRIMARY KEY, a INT, b INT GENERATED ALWAYS AS (a + 1) VIRTUAL); INSERT INTO extra VALUES (1, 1)`)
		rep, err := x.tg.Capture(x.ctx, CaptureOptions{})
		if err != nil || rep.Method != MethodTriggers || !strings.Contains(rep.MethodNote, "Table extra has a virtual generated column") {
			t.Fatalf("%+v %v", rep, err)
		}
		x.agent("ses_1", st(`UPDATE extra SET a = 5`))
		x.apply([]string{"ses_1"}, nil)
		if x.scalar(`SELECT a FROM extra`) != 1 {
			t.Fatal("the session was not undone")
		}
		back(x, "ses_2")
	})
}
