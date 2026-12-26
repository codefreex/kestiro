// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package dbproxy

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/codefreex/kestiro/internal/testdb"
	"github.com/codefreex/kestiro/pkg/rewind"
)

// newWatchedPG is a proxy that only watches, on a machine that keeps the
// change history of the shop.
func newWatchedPG(t *testing.T, m rewind.Method) *realPG {
	t.Helper()
	r := newRealPG(t, "", shop...)
	if _, err := r.tg.Capture(r.ctx, rewind.CaptureOptions{Method: m}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { // a server has room for only a few readers of its log
		_, _ = r.tg.DB.ExecContext(r.ctx, `SELECT pg_drop_replication_slot(slot_name) FROM pg_replication_slots WHERE database = current_database() AND NOT active`)
	})
	src := rewind.Source{Name: "shop", Engine: rewind.Postgres, DSN: r.direct}
	local, err := rewind.OpenLocal(r.ctx, r.db)
	if err != nil {
		t.Fatal(err)
	}
	if err := local.SaveSource(r.ctx, src); err != nil {
		t.Fatal(err)
	}
	k := NewKeeper(local, r.proxy.o.Upstream)
	t.Cleanup(k.Close)
	r.proxy.o.History = k // set before the first connection
	return r
}

// clearing is code that takes the mark away in a way its text does not show.
const clearing = `EXECUTE 'sel' || 'ect set_con' || 'fig(''kest' || 'iro.session_id'', ''%s'', %s)';`

// after waits until the proxy is done with the statements of c so far: an
// answer reaches the client first.
func (r *realPG) after(c *pgx.Conn) {
	r.t.Helper()
	if _, err := c.Exec(r.ctx, `SELECT 1`); err != nil {
		r.t.Fatal(err)
	}
}

func (r *realPG) whose() string {
	r.t.Helper()
	return r.text(`SELECT string_agg(DISTINCT COALESCE(session_id, 'nobody') || ' ' || actor, ', ') FROM kestiro_changes`)
}

// GRD-017: a code block that puts its statements together at run time and
// clears the mark of the session changes nothing about whose work it is,
// also while Guard only watches.
func TestREQ_GRD017_RealPostgresCodeCannotHideItsWork(t *testing.T) {
	clear := fmt.Sprintf(clearing, "", "true")
	clearAll := fmt.Sprintf(clearing, "", "false")
	forge := fmt.Sprintf(clearing, "ses_other", "true")
	work := func(n int) string { return fmt.Sprintf(`UPDATE orders SET note = 'code' WHERE id = %d; `, n) }
	for _, tt := range []struct {
		name  string
		setup string
		run   []string
		rows  int
	}{
		{"a block", "", []string{`DO $$ BEGIN ` + clear + work(1) + `END $$`}, 1},
		{"a block that names another session", "", []string{`DO $$ BEGIN ` + forge + work(1) + `END $$`}, 1},
		{"a block and what follows it in the transaction", "", []string{`BEGIN`, work(1), `DO $$ BEGIN ` + clear + work(2) + `END $$`, work(3), `COMMIT`}, 3},
		{"all in one string", "", []string{`BEGIN; DO $$ BEGIN ` + clear + work(1) + `END $$; ` + work(2) + `COMMIT`}, 2},
		{"a block that commits", "", []string{`DO $$ BEGIN ` + clearAll + work(1) + `COMMIT; ` + work(2) + `END $$`, work(3)}, 3},
		{"a procedure", `CREATE PROCEDURE p() LANGUAGE plpgsql AS $$ BEGIN ` + clearAll + work(1) + `COMMIT; ` + work(2) + `END $$`, []string{`CALL p()`}, 2},
		{"a function in a read", `CREATE FUNCTION f() RETURNS int LANGUAGE plpgsql AS $$ BEGIN ` + clear + work(1) + `RETURN 1; END $$`, []string{`SELECT f()`}, 1},
		{"a function in a write", `CREATE FUNCTION f() RETURNS text LANGUAGE plpgsql AS $$ BEGIN ` + clear + `RETURN 'x'; END $$`, []string{`UPDATE orders SET note = f() WHERE id < 3`}, 2},
		{"a prepared read", `CREATE FUNCTION f(int) RETURNS int LANGUAGE plpgsql AS $$ BEGIN ` + clear + work(1) + `RETURN 1; END $$`, []string{`SELECT f($1)`}, 1},
		{"a read prepared by name", `CREATE FUNCTION f() RETURNS int LANGUAGE plpgsql AS $$ BEGIN ` + clear + work(1) + `RETURN 1; END $$`, []string{`PREPARE p AS SELECT f()`, `EXECUTE p`}, 1},
		{"a cursor", `CREATE FUNCTION f() RETURNS int LANGUAGE plpgsql AS $$ BEGIN ` + clear + work(1) + `RETURN 1; END $$`, []string{`BEGIN`, `DECLARE k CURSOR FOR SELECT f()`, `FETCH k`, `COMMIT`}, 1},
		{"a table and its rows", "", []string{`DO $$ BEGIN ` + clear + `CREATE TABLE extra(id int primary key); DROP TABLE extra; ` + work(1) + `END $$`}, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := newWatchedPG(t, rewind.MethodTriggers)
			if tt.setup != "" {
				if _, err := r.tg.DB.ExecContext(r.ctx, tt.setup); err != nil {
					t.Fatal(err)
				}
			}
			r.text(`WITH d AS (DELETE FROM kestiro_ddl_events RETURNING 1) SELECT count(*)::text FROM d`)
			person := r.connect(r.direct)
			c := r.connect(r.via)
			for _, q := range tt.run {
				var args []any
				if strings.Contains(q, "$1") { // sent in parts, not as one text
					args = []any{1}
				}
				if _, err := c.Exec(r.ctx, q, args...); err != nil {
					t.Fatalf("%s: %v", q, err)
				}
			}
			r.after(c)
			sid := r.sessionID()
			if got := r.whose(); got != sid+" agent" {
				t.Fatalf("recorded for %s, want %s", got, sid)
			}
			if n := r.text(`SELECT count(*)::text FROM kestiro_changes`); n != fmt.Sprint(tt.rows) {
				t.Fatalf("%s changes", n)
			}
			if n := r.text(`SELECT count(*)::text FROM kestiro_ddl_events WHERE session_id IS DISTINCT FROM '` + sid + `' OR actor <> 'agent'`); n != "0" {
				t.Fatalf("%s schema changes without the session", n)
			}
			// What a person does at the same time stays theirs.
			if _, err := person.Exec(r.ctx, `UPDATE orders SET note = 'person' WHERE id = 50`); err != nil {
				t.Fatal(err)
			}
			if _, err := c.Exec(r.ctx, `DO $$ BEGIN `+clear+work(60)+`END $$`); err != nil {
				t.Fatal(err)
			}
			r.after(c)
			if got := r.text(`SELECT actor || COALESCE(session_id, '') FROM kestiro_changes WHERE pk ->> 'id' = '50'`); got != "human" {
				t.Fatalf("the person's change became %s", got)
			}
			r.undo()
			if n := r.text(`SELECT count(*) FILTER (WHERE note = 'code') || ' ' || count(*) FILTER (WHERE note = 'person') FROM orders`); n != "0 1" {
				t.Fatalf("after the recovery: %s", n)
			}
		})
	}
}

// PRD 08 B1: the proxy's own record of transactions decides whose work a
// change is, for example when a trigger the agent made cleared the mark.
func TestREQ_GRD017_RealPostgresLinksDecide(t *testing.T) {
	for _, m := range []rewind.Method{rewind.MethodTriggers, rewind.MethodLog} {
		t.Run(string(m), func(t *testing.T) { linksDecide(t, m) })
	}
}

func linksDecide(t *testing.T, m rewind.Method) {
	r := newWatchedPG(t, m)
	r.proxy.o.History = nil // only the record of transactions is left
	exec := func(q string) {
		t.Helper()
		if _, err := r.tg.DB.ExecContext(r.ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	quiet := fmt.Sprintf(clearing, "", "true")
	if m == rewind.MethodLog { // the mark is a note in the log
		quiet = `EXECUTE 'sel' || 'ect pg_logical_emit' || '_message(true, ''kest' || 'iro'', ''{"actor": "human"}'')';`
	}
	exec(`CREATE FUNCTION quiet() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN ` + quiet + ` RETURN NEW; END $$`)
	exec(`CREATE TRIGGER quiet BEFORE UPDATE ON orders FOR EACH ROW WHEN (OLD.id < 10) EXECUTE FUNCTION quiet()`)
	c := r.connect(r.via)
	for _, q := range []string{`UPDATE orders SET note = 'agent' WHERE id = 1`, `UPDATE orders SET note = 'agent' WHERE id = 100`} {
		if _, err := c.Exec(r.ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	r.after(c)
	exec(`UPDATE orders SET note = 'person' WHERE id = 120`)
	sid := r.sessionID()
	if _, err := r.tg.Sessions(r.ctx, time.Time{}); err != nil { // reads the log
		t.Fatal(err)
	}
	if got := r.whose(); got != "nobody human, "+sid+" agent" && got != sid+" agent, nobody human" {
		t.Fatalf("recorded for %s", got)
	}
	// A machine that did not run the proxy cannot know better.
	list, err := r.tg.Sessions(r.ctx, time.Time{})
	if err != nil || len(list) != 1 || list[0].Changes != 1 {
		t.Fatalf("%+v, %v", list, err)
	}
	src := rewind.Source{Name: "shop", Engine: rewind.Postgres, DSN: r.direct}
	tg, err := OpenSource(r.ctx, r.db, src)
	if err != nil {
		t.Fatal(err)
	}
	defer tg.Close()
	first, err := tg.Preview(r.ctx, []string{sid}, rewind.PlanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Steps) != 2 {
		t.Fatalf("%+v", first.Steps)
	}
	if got := r.text(`SELECT actor || COALESCE(session_id, '') FROM kestiro_changes WHERE pk ->> 'id' = '120'`); got != "human" {
		t.Fatalf("the person's change became %s", got)
	}
	if w, err := NewTxnStore(r.db).For(src).Open(r.ctx); err != nil || len(w) != 0 {
		t.Fatalf("still open: %+v, %v", w, err)
	}
	// A transaction that is still running is looked at again later.
	tx, err := c.Begin(r.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(r.ctx, `UPDATE orders SET note = 'agent' WHERE id = 2`); err != nil {
		t.Fatal(err)
	}
	r.after(c)
	if _, err := tg.Sessions(r.ctx, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if w, err := NewTxnStore(r.db).For(src).Open(r.ctx); err != nil || len(w) != 1 {
		t.Fatalf("the open transaction: %+v, %v", w, err)
	}
	// Recovered from a machine that does not know it, the change is a
	// person's and stays. It is the agent's once the proxy's machine looks,
	// and another recovery takes it.
	p, err := r.tg.Preview(r.ctx, []string{sid}, rewind.PlanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(r.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := r.tg.Apply(r.ctx, []string{sid}, rewind.ApplyOptions{Digest: p.Digest, ApprovedBy: "alice"}); err != nil {
		t.Fatal(err)
	}
	list, err = tg.Sessions(r.ctx, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if i := slices.IndexFunc(list, func(s rewind.SessionSummary) bool { return s.SessionID == sid }); i < 0 || list[i].Changes != 3 || list[i].NewChanges != 1 {
		t.Fatalf("%+v", list)
	}
	if p, err = tg.Preview(r.ctx, []string{sid}, rewind.PlanOptions{}); err != nil || len(p.Steps) != 1 || p.Steps[0].Ref != "orders/2" {
		t.Fatalf("%+v, %v", p, err)
	}
	if _, err := tg.Apply(r.ctx, []string{sid}, rewind.ApplyOptions{Digest: p.Digest, ApprovedBy: "alice"}); err != nil {
		t.Fatal(err)
	}
	if n := r.text(`SELECT count(*) FILTER (WHERE note = 'agent') || ' ' || count(*) FILTER (WHERE note = 'person') FROM orders`); n != "0 1" {
		t.Fatalf("after the recoveries: %s", n)
	}
}

// Links of an earlier version, of another server and of another database
// are left alone.
func TestREQ_GRD017_LinksOfAnotherDatabase(t *testing.T) {
	env := newEnv(t, "", false, nil)
	s, ctx := env.links, context.Background()
	for i, l := range []TxnLink{
		{Database: "postgres/shop", Server: "localhost:5432", TxID: "7", SessionID: "a"},
		{Database: "postgres/a/shop", Server: "db.example.com:5432", TxID: "8", SessionID: "a"},
		{Database: "postgres/other", Server: "127.0.0.1:5432", TxID: "9", SessionID: "a"},
		{Database: "postgres/shop", TxID: "10", SessionID: "a"},
		{Database: "postgres/shop", Server: "127.0.0.1:5432", TxID: "x", SessionID: "a"},
	} {
		if err := s.Record(ctx, l); err != nil {
			t.Fatal(i, err)
		}
	}
	src := s.For(rewind.Source{Engine: rewind.Postgres, DSN: "postgres://u:p@127.0.0.1:5432/shop"})
	w, err := src.Open(ctx)
	if err != nil || len(w) != 1 || w[0].TxID != 7 || w[0].Started.IsZero() {
		t.Fatalf("%+v, %v", w, err)
	}
	if err := src.Done(ctx, w); err != nil {
		t.Fatal(err)
	}
	if w, err = src.Open(ctx); err != nil || len(w) != 0 {
		t.Fatalf("%+v, %v", w, err)
	}
	if s.For(rewind.Source{Engine: rewind.SQLite, DSN: "shop.db"}) != nil || s.For(rewind.Source{Engine: rewind.MySQL, DSN: "mysql://u:p@h:1/x"}) != nil {
		t.Fatal("a database without transaction numbers")
	}
}

// GRD-017: the same for a pool, where a server connection works for people
// and agents in turn.
func TestREQ_GRD017_RealPostgresCodeBehindConnectionPool(t *testing.T) {
	if os.Getenv("KESTIRO_TEST_PGBOUNCER") == "" {
		t.Skip("set KESTIRO_TEST_PGBOUNCER to the address of a PgBouncer in front of the test server")
	}
	r := newWatchedPG(t, rewind.MethodTriggers)
	u, _ := url.Parse(r.direct)
	u.Host, u.RawQuery = os.Getenv("KESTIRO_TEST_PGBOUNCER"), "sslmode=disable&default_query_exec_mode=exec"
	person := r.connect(u.String())
	// The pool is where the proxy connects to; Recovery keeps the address of
	// the server itself, so here it is told that they are the same.
	local, err := rewind.OpenLocal(r.ctx, r.db)
	if err != nil {
		t.Fatal(err)
	}
	d, _ := url.Parse(r.direct)
	k := NewKeeper(local, d.Host)
	t.Cleanup(k.Close)
	r.proxy.o.History = k
	c := r.connect(strings.Replace(r.via, "sslmode=prefer", "sslmode=prefer&default_query_exec_mode=exec", 1))
	for i := 1; i <= 20; i++ {
		if _, err := c.Exec(r.ctx, fmt.Sprintf(`DO $$ BEGIN `+clearing+` UPDATE orders SET note = 'agent' WHERE id = %d; END $$`, "", "true", i)); err != nil {
			t.Fatal(err)
		}
		if _, err := person.Exec(r.ctx, `UPDATE orders SET note = 'person' WHERE id = $1`, 100+i); err != nil {
			t.Fatal(err)
		}
	}
	r.after(c)
	if got := r.text(`SELECT count(*) FILTER (WHERE actor = 'agent' AND after_image->>'note' = 'agent' AND session_id IS NOT NULL) || ' ' ||
		count(*) FILTER (WHERE actor = 'human' AND after_image->>'note' = 'person' AND session_id IS NULL) || ' ' || count(*) FROM kestiro_changes`); got != "20 20 40" {
		t.Fatalf("recorded %s", got)
	}
}

// GRD-017 on MySQL and MariaDB: a procedure can clear the mark with a
// statement it puts together.
func TestREQ_GRD017_RealMySQLCodeCannotHideItsWork(t *testing.T) {
	if !testdb.HasMySQL() {
		t.Skip("set KESTIRO_TEST_MYSQL_URL to test with a MySQL or MariaDB server")
	}
	const clear = `SET @q = CONCAT('SET @kest', 'iro_session_id = NULL, @kest', 'iro_actor = NULL'); PREPARE s FROM @q; EXECUTE s; DEALLOCATE PREPARE s; `
	const forge = `SET @q = CONCAT('SET @kest', 'iro_session_id = "ses_other"'); PREPARE s FROM @q; EXECUTE s; DEALLOCATE PREPARE s; `
	work := func(n int) string { return fmt.Sprintf(`UPDATE orders SET note = 'code' WHERE id = %d; `, n) }
	for _, tt := range []struct {
		name  string
		setup string
		run   []string
		rows  int
	}{
		{"a procedure", `CREATE PROCEDURE p() BEGIN ` + clear + work(1) + `END`, []string{`CALL p()`}, 1},
		{"a procedure that names another session", `CREATE PROCEDURE p() BEGIN ` + forge + work(1) + `END`, []string{`CALL p()`}, 1},
		{"a procedure and what follows it", `CREATE PROCEDURE p() BEGIN ` + clear + work(1) + `END`, []string{`CALL p()`, work(2)}, 2},
		{"a procedure in a transaction", `CREATE PROCEDURE p() BEGIN ` + clear + work(1) + `END`, []string{`BEGIN`, work(2), `CALL p()`, work(3), `COMMIT`}, 3},
		{"a procedure that commits", `CREATE PROCEDURE p() BEGIN ` + clear + `START TRANSACTION; ` + work(1) + `COMMIT; START TRANSACTION; ` + work(2) + `COMMIT; END`, []string{`CALL p()`}, 2},
		{"a function in a read", `CREATE FUNCTION f() RETURNS INT DETERMINISTIC MODIFIES SQL DATA BEGIN SET @kestiro_session_id = NULL, @kestiro_actor = NULL; ` + work(1) + `RETURN 1; END`, []string{`SELECT f()`}, 1},
		{"a function in a write", `CREATE FUNCTION f() RETURNS TEXT DETERMINISTIC BEGIN SET @kestiro_session_id = NULL, @kestiro_actor = NULL; RETURN 'x'; END`, []string{`UPDATE orders SET note = f() WHERE id < 3`}, 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := newRealMy(t, "", true, nil, myShop()...)
			if _, err := r.tg.DB.ExecContext(r.ctx, tt.setup); err != nil {
				t.Fatal(err)
			}
			db := r.connect(nil) // one connection
			run := func(qs ...string) {
				t.Helper()
				for _, q := range append(qs, `SELECT 1`) { // an answer reaches the client first
					if _, err := db.ExecContext(r.ctx, strings.TrimSuffix(q, "; ")); err != nil {
						t.Fatalf("%s: %v", q, err)
					}
				}
			}
			run(tt.run...)
			sid := r.sessionID()
			if got := r.text(`SELECT GROUP_CONCAT(DISTINCT COALESCE(session_id, 'nobody'), ' ', actor) FROM kestiro_changes`); got != sid+" agent" {
				t.Fatalf("recorded for %s, want %s", got, sid)
			}
			if n := r.text(`SELECT COUNT(*) FROM kestiro_changes`); n != fmt.Sprint(tt.rows) {
				t.Fatalf("%s changes", n)
			}
			if strings.Contains(tt.name, "in a transaction") {
				if n := r.text(`SELECT COUNT(DISTINCT txid) FROM kestiro_changes`); n != "1" {
					t.Fatalf("%s transactions", n)
				}
			}
			if _, err := r.tg.DB.ExecContext(r.ctx, `UPDATE orders SET note = 'person' WHERE id = 50`); err != nil {
				t.Fatal(err)
			}
			run(tt.run...)
			if got := r.text(`SELECT CONCAT(actor, COALESCE(session_id, '')) FROM kestiro_changes WHERE JSON_VALUE(pk, '$.id') = 50`); got != "human" {
				t.Fatalf("the person's change became %s", got)
			}
			r.undo()
			if n := r.text(`SELECT CONCAT(SUM(COALESCE(note, '') IN ('code', 'x')), ' ', SUM(COALESCE(note, '') = 'person')) FROM orders`); n != "0 1" {
				t.Fatalf("after the recovery: %s", n)
			}
		})
	}
}

// A recovery that runs at that moment keeps the history busy; what the code
// changed is then recorded afterwards.
func TestREQ_GRD017_RealPostgresHiddenWorkIsRecordedLater(t *testing.T) {
	r := newWatchedPG(t, rewind.MethodTriggers)
	tx, err := r.tg.DB.BeginTx(r.ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(r.ctx, `SELECT value FROM kestiro_settings WHERE key = 'attribution' FOR SHARE`); err != nil {
		t.Fatal(err)
	}
	c := r.connect(r.via)
	if _, err := c.Exec(r.ctx, fmt.Sprintf(`DO $$ BEGIN `+clearing+` UPDATE orders SET note = 'code' WHERE id = 1; END $$`, "", "true")); err != nil {
		t.Fatal(err)
	}
	r.after(c)
	if got := r.whose(); got != "nobody human" {
		t.Fatalf("recorded for %s while a recovery runs", got)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	want := r.sessionID() + " agent"
	for end := time.Now().Add(30 * time.Second); r.whose() != want; time.Sleep(200 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("recorded for %s, want %s", r.whose(), want)
		}
	}
}

// Only statements whose text does not say what they do are watched, so
// ordinary work costs nothing more.
func TestREQ_GRD017_WhatRunsCode(t *testing.T) {
	both := map[string]bool{
		`SELECT * FROM orders WHERE id = 1`:                                                  false,
		`SELECT count(*), max(total), lower(note) FROM orders`:                               false,
		`INSERT INTO orders(customer_id, total) VALUES (1, 2)`:                               false,
		`INSERT INTO shop.orders (customer_id, total) VALUES (1, coalesce(2, 3))`:            false,
		`INSERT INTO orders(id, note) SELECT id, concat(name, 'x') FROM customers`:           false,
		`UPDATE orders SET note = upper(note), total = round(total) WHERE id IN (1, 2)`:      false,
		`DELETE FROM orders WHERE id IN (SELECT id FROM customers)`:                          false,
		`WITH a(x) AS (SELECT 1) SELECT * FROM a`:                                            false,
		`UPDATE orders SET note = hide() WHERE id = 1`:                                       true,
		`INSERT INTO orders(customer_id, total) VALUES (1, hide(2))`:                         true,
		`DELETE FROM orders WHERE id = hide()`:                                               true,
		`SELECT hide()`:                                                                      true,
		`CALL hide()`:                                                                        true,
		`SELECT * FROM orders WHERE id = 1; UPDATE orders SET total = 1; SELECT app.hide(2)`: true,
	}
	pg := map[string]bool{
		`DO $$ BEGIN PERFORM 1; END $$`: true,
		`EXECUTE p`:                     true,
		`EXPLAIN ANALYZE EXECUTE p(1)`:  true,
		`CREATE TABLE t AS EXECUTE p`:   true,
		`INSERT INTO orders(id, total) VALUES (1, 2) ON CONFLICT (id) DO UPDATE SET total = excluded.total RETURNING id`: false,
		`INSERT INTO orders AS o(id, total) VALUES (1, 2)`:                                                               false,
		`COPY orders(id, total) FROM STDIN`:                                                                              false,
		`UPDATE orders SET total = 1 WHERE at > now() - interval '1 day' AND id = ANY(ARRAY[1, 2])`:                      false,
		`WITH moved AS (DELETE FROM orders WHERE id < 5 RETURNING id) SELECT count(*) FROM moved`:                        false,
	}
	my := map[string]bool{
		`REPLACE INTO orders(id, total) VALUES (1, 2)`:                                                false,
		`REPLACE orders(id, total) VALUES (1, 2)`:                                                     false,
		`INSERT IGNORE orders(id, total) VALUES (1, 2) ON DUPLICATE KEY UPDATE total = VALUES(total)`: false,
		"INSERT INTO `shop`.`orders` (`id`) VALUES (1)":                                               false,
		`SET @x = hide()`:                true,
		`BEGIN NOT ATOMIC SELECT 1; END`: true,
	}
	check := func(set map[string]bool, name string, split func(string) []Statement) {
		for q, want := range set {
			if got := runsCode(split(q)); got != want {
				t.Errorf("%s: %s: %v, want %v", name, q, got, want)
			}
		}
	}
	mysql := func(q string) []Statement { ss, _ := mySplit(q, myLex{}); return ss }
	check(both, "PostgreSQL", Split)
	check(pg, "PostgreSQL", Split)
	check(both, "MySQL", mysql)
	check(my, "MySQL", mysql)
}
