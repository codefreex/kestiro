// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package dbproxy

import (
	"bytes"
	"context"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/codefreex/kestiro/internal/testdb"
	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/rewind"
)

func TestMain(m *testing.M) {
	code := m.Run()
	testdb.Stop()
	os.Exit(code)
}

// realPG is a proxy in front of a real PostgreSQL with a captured shop.
type realPG struct {
	*testEnv
	ctx    context.Context
	direct string // the server itself
	via    string // the proxy
	tg     *rewind.Target
}

func newRealPG(t *testing.T, pol string, schema ...string) *realPG {
	t.Helper()
	direct := testdb.NewPostgres(t)
	u, err := url.Parse(direct)
	if err != nil {
		t.Fatal(err)
	}
	r := &realPG{ctx: context.Background(), direct: direct}
	upstream := u.Host
	if a := os.Getenv("KESTIRO_TEST_PGBOUNCER"); a != "" && strings.Contains(t.Name(), "Pool") {
		upstream = a
	}
	r.testEnv = newEnv(t, pol, true, func(o *Options) { o.Upstream = upstream })
	p := *u
	p.Host, p.RawQuery = r.addr, "sslmode=prefer"
	r.via = p.String()
	if r.tg, err = rewind.Open(r.ctx, rewind.Postgres, direct, "shop"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.tg.Close() })
	for _, s := range schema {
		if _, err := r.tg.DB.ExecContext(r.ctx, s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
	return r
}

func (r *realPG) capture() {
	r.t.Helper()
	if _, err := r.tg.Capture(r.ctx, rewind.CaptureOptions{}); err != nil {
		r.t.Fatal(err)
	}
}

func (r *realPG) connect(uri string) *pgx.Conn {
	r.t.Helper()
	c, err := pgx.Connect(r.ctx, uri)
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() { c.Close(r.ctx) })
	return c
}

func (r *realPG) text(q string) string {
	r.t.Helper()
	var s *string
	if err := r.tg.DB.QueryRowContext(r.ctx, q).Scan(&s); err != nil {
		r.t.Fatalf("%s: %v", q, err)
	}
	if s == nil {
		return "null"
	}
	return *s
}

// approve approves the newest waiting statement and returns its id and
// what the approver saw.
func (r *realPG) approve() (string, string) {
	r.t.Helper()
	list, err := r.rt.Approvals.List(r.ctx, approvals.Filter{Status: approvals.StatusPending})
	if err != nil || len(list) != 1 {
		r.t.Fatalf("waiting approvals: %d %v", len(list), err)
	}
	if _, err := r.rt.Approvals.Decide(r.ctx, list[0].ID, approvals.Decision{Approve: true, By: "alice"}); err != nil {
		r.t.Fatal(err)
	}
	return list[0].ID, list[0].What
}

var shop = []string{
	`CREATE TABLE customers(id INTEGER PRIMARY KEY, name TEXT)`,
	`CREATE TABLE orders(id SERIAL PRIMARY KEY, customer_id INTEGER REFERENCES customers(id), total INTEGER NOT NULL, note TEXT)`,
	`INSERT INTO customers SELECT i, 'Customer ' || i FROM generate_series(1, 20) i`,
	`INSERT INTO orders(customer_id, total) SELECT (i % 20) + 1, i FROM generate_series(1, 200) i`,
}

// GRD-017 on a real server: whatever way a driver sends its statements,
// every change it makes carries the agent session.
func TestREQ_GRD017_RealPostgresEveryChangeCarriesSession(t *testing.T) {
	r := newRealPG(t, enforcePolicy, shop...)
	r.capture()
	c := r.connect(r.via)
	want := 0
	step := func(name string, rows int, fn func() error) {
		t.Helper()
		if err := fn(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		want += rows
		var bad, n int
		if err := r.tg.DB.QueryRowContext(r.ctx, `SELECT count(*), count(*) FILTER (WHERE session_id IS DISTINCT FROM $1 OR actor <> 'agent') FROM kestiro_changes`, r.sessionID()).Scan(&n, &bad); err != nil {
			t.Fatal(err)
		}
		if n != want || bad != 0 {
			t.Fatalf("%s: %d changes recorded, %d without the session; want %d and 0", name, n, bad, want)
		}
	}
	exec := func(q string, args ...any) func() error {
		return func() error { _, err := c.Exec(r.ctx, q, args...); return err }
	}
	step("autocommit, prepared", 1, exec(`UPDATE orders SET note = $1 WHERE id = $2`, "a", 1))
	step("autocommit, simple", 1, exec(`UPDATE orders SET note = $1 WHERE id = $2`, pgx.QueryExecModeSimpleProtocol, "b", 2))
	step("autocommit, exec mode", 1, exec(`UPDATE orders SET note = $1 WHERE id = $2`, pgx.QueryExecModeExec, "c", 3))
	step("several statements in one string", 2, exec(`UPDATE orders SET note = 'x' WHERE id = 4; UPDATE orders SET note = 'x' WHERE id = 5`))
	step("a transaction in one string", 1, exec(`BEGIN; UPDATE orders SET note = 'y' WHERE id = 6; COMMIT`))
	step("a data-changing WITH", 2, exec(`WITH moved AS (DELETE FROM orders WHERE id IN (199, 200) RETURNING id) SELECT count(*) FROM moved`))
	step("a prepared statement by name", 1, func() error {
		if _, err := c.Exec(r.ctx, `PREPARE p(int) AS UPDATE orders SET note = 'p' WHERE id = $1`); err != nil {
			return err
		}
		_, err := c.Exec(r.ctx, `EXECUTE p(7)`)
		return err
	})
	step("a transaction of the driver", 2, func() error {
		return pgx.BeginFunc(r.ctx, c, func(tx pgx.Tx) error {
			if _, err := tx.Exec(r.ctx, `INSERT INTO customers VALUES (100, 'new')`); err != nil {
				return err
			}
			_, err := tx.Exec(r.ctx, `UPDATE orders SET customer_id = 100 WHERE id = $1`, 8)
			return err
		})
	})
	step("a batch", 3, func() error {
		b := &pgx.Batch{}
		for i := 10; i < 13; i++ {
			b.Queue(`UPDATE orders SET note = 'batch' WHERE id = $1`, i)
		}
		return c.SendBatch(r.ctx, b).Close()
	})
	step("a pipeline with flushes", 2, func() error {
		p := c.PgConn().StartPipeline(r.ctx)
		p.SendQueryParams(`SELECT count(*) FROM orders`, nil, nil, nil, nil)
		p.SendFlushRequest()
		if err := p.Flush(); err != nil {
			return err
		}
		if res, err := p.GetResults(); err != nil {
			return err
		} else if out := res.(*pgconn.ResultReader).Read(); out.Err != nil || len(out.Rows) != 1 {
			return fmt.Errorf("read in a pipeline: %+v", out)
		}
		for _, id := range []string{"20", "21"} {
			p.SendQueryParams(`UPDATE orders SET note = 'pipe' WHERE id = $1`, [][]byte{[]byte(id)}, nil, nil, nil)
			p.SendFlushRequest()
			if err := p.Flush(); err != nil {
				return err
			}
			res, err := p.GetResults()
			if err != nil {
				return err
			}
			if out := res.(*pgconn.ResultReader).Read(); out.Err != nil || out.CommandTag.String() != "UPDATE 1" {
				return fmt.Errorf("update in a pipeline: %+v", out)
			}
		}
		if err := p.Sync(); err != nil {
			return err
		}
		if _, err := p.GetResults(); err != nil {
			return err
		}
		return p.Close()
	})
	step("COPY in", 5000, func() error {
		var rows [][]any
		for i := 0; i < 5000; i++ {
			rows = append(rows, []any{1000 + i, 1, i, strings.Repeat("n", 200)})
		}
		n, err := c.CopyFrom(r.ctx, pgx.Identifier{"orders"}, []string{"id", "customer_id", "total", "note"}, pgx.CopyFromRows(rows))
		if err == nil && n != 5000 {
			err = fmt.Errorf("%d rows copied", n)
		}
		return err
	})
	step("COPY out", 0, func() error {
		var b bytes.Buffer
		tag, err := c.PgConn().CopyTo(r.ctx, &b, `COPY orders TO STDOUT`)
		if err == nil && (tag.RowsAffected() != 5198 || bytes.Count(b.Bytes(), []byte("\n")) != 5198) {
			err = fmt.Errorf("%s, %d bytes", tag, b.Len())
		}
		return err
	})
	step("a failed statement", 0, func() error {
		if _, err := c.Exec(r.ctx, `INSERT INTO customers VALUES (100, 'again')`); err == nil {
			return fmt.Errorf("a duplicate key was accepted")
		}
		var one int
		return c.QueryRow(r.ctx, `SELECT 1`).Scan(&one)
	})
	step("a rolled back transaction", 0, func() error {
		tx, err := c.Begin(r.ctx)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(r.ctx, `UPDATE orders SET note = 'never'  WHERE id = 1`); err != nil {
			return err
		}
		return tx.Rollback(r.ctx)
	})
	// A person who works on the server directly is not the agent.
	if _, err := r.tg.DB.ExecContext(r.ctx, `UPDATE orders SET note = 'person' WHERE id = 50`); err != nil {
		t.Fatal(err)
	}
	if got := r.text(`SELECT actor || '/' || COALESCE(session_id, '-') FROM kestiro_changes ORDER BY id DESC LIMIT 1`); got != "human/-" {
		t.Fatalf("a direct change is recorded as %s", got)
	}
	// The transactions are linked to the session in Kestiro's own records too.
	links, err := r.links.BySession(r.ctx, r.sessionID())
	if err != nil {
		t.Fatal(err)
	}
	known := map[string]bool{}
	for _, l := range links {
		known[l.TxID] = true
	}
	rows, err := r.tg.DB.QueryContext(r.ctx, `SELECT DISTINCT txid::text FROM kestiro_changes WHERE actor = 'agent'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		_ = rows.Scan(&id)
		if !known[id] {
			t.Errorf("transaction %s is not linked to the session", id)
		}
	}
}

// GRD-017: large results stream through, and many pooled connections work at
// the same time.
func TestREQ_GRD017_RealPostgresLargeResultsAndPooling(t *testing.T) {
	r := newRealPG(t, enforcePolicy, shop...)
	r.capture()
	cfg, err := pgxpool.ParseConfig(r.via)
	if err != nil {
		t.Fatal(err)
	}
	cfg.MaxConns = 8
	pool, err := pgxpool.NewWithConfig(r.ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	start := time.Now()
	rows, err := pool.Query(r.ctx, `SELECT i, repeat('x', 200) FROM generate_series(1, 300000) i`)
	if err != nil {
		t.Fatal(err)
	}
	n, sum := 0, 0
	for rows.Next() {
		var i int
		var s string
		if err := rows.Scan(&i, &s); err != nil {
			t.Fatal(err)
		}
		n++
		sum += len(s)
	}
	if rows.Err() != nil || n != 300000 || sum != 60000000 {
		t.Fatalf("%d rows, %d bytes, %v", n, sum, rows.Err())
	}
	t.Logf("300,000 rows (60 MB) read through the proxy in %s", time.Since(start).Round(time.Millisecond))
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 25; i++ {
				if _, err := pool.Exec(r.ctx, `UPDATE orders SET total = total + 1 WHERE id = $1`, w*25+i+1); err != nil {
					errs <- err
					return
				}
			}
		}()
	}
	wg.Wait()
	select {
	case err := <-errs:
		t.Fatal(err)
	default:
	}
	if got := r.text(`SELECT count(*) || ' ' || count(DISTINCT session_id) || ' ' || count(DISTINCT txid) FROM kestiro_changes WHERE session_id IS NOT NULL`); got != "200 1 200" {
		t.Fatalf("recorded %s", got)
	}
}

// heldThenApproved sends a statement that is held, approves it and sends it
// again.
func (r *realPG) heldThenApproved(c *pgx.Conn, q string, wantUndo string) string {
	r.t.Helper()
	_, err := c.Exec(r.ctx, q)
	pe, ok := err.(*pgconn.PgError)
	if !ok || pe.Code != codePending {
		r.t.Fatalf("%s: %v, want it held", q, err)
	}
	id, args := r.approve()
	if !strings.Contains(args, wantUndo) {
		r.t.Fatalf("the approver sees %s, want %q", args, wantUndo)
	}
	if _, err := c.Exec(r.ctx, q); err != nil {
		r.t.Fatalf("%s after approval: %v", q, err)
	}
	return id
}

func (r *realPG) undo() *rewind.Recovery {
	r.t.Helper()
	sid := []string{r.sessionID()}
	p, err := r.tg.Preview(r.ctx, sid, rewind.PlanOptions{})
	if err != nil {
		r.t.Fatal(err)
	}
	rec, err := r.tg.Apply(r.ctx, sid, rewind.ApplyOptions{Digest: p.Digest, ApprovedBy: "alice"})
	if err != nil {
		r.t.Fatal(err)
	}
	return rec
}

// GAP-078: a schema change is held, runs once a person approved it (the
// database does not ask a second time), is saved first and can be undone.
// It works the same whether or not Kestiro could install the event trigger
// that needs a superuser.
func TestREQ_GAP078_RealPostgresApprovedSchemaChangeCanBeUndone(t *testing.T) {
	const undoable = "Recovery can undo this"
	for _, withTrigger := range []bool{true, false} {
		t.Run(fmt.Sprintf("event trigger %v", withTrigger), func(t *testing.T) {
			for _, q := range []string{
				`DROP TABLE orders`,
				`DROP TABLE customers CASCADE`,
				`TRUNCATE orders`,
				`TRUNCATE customers CASCADE`,
				`ALTER TABLE orders DROP COLUMN note, ALTER COLUMN total TYPE text`,
				`ALTER TABLE orders RENAME TO old_orders`,
				`CREATE INDEX CONCURRENTLY orders_total ON orders(total)`,
			} {
				t.Run(q, func(t *testing.T) {
					r := newRealPG(t, enforcePolicy, shop...)
					r.capture()
					if !withTrigger {
						if _, err := r.tg.DB.ExecContext(r.ctx, `DROP EVENT TRIGGER kestiro_ddl_start`); err != nil {
							t.Fatal(err)
						}
					}
					all := func() string {
						return r.text(`SELECT (SELECT md5(string_agg(o::text, ',' ORDER BY id)) FROM orders o) || (SELECT md5(string_agg(c::text, ',' ORDER BY id)) FROM customers c) ||
							(SELECT count(*) FROM pg_constraint WHERE conrelid = 'orders'::regclass AND contype = 'f') || (SELECT count(*) FROM pg_indexes WHERE tablename = 'orders')`)
					}
					before := all()
					c := r.connect(r.via)
					id := r.heldThenApproved(c, q, undoable)
					if n := r.text(`SELECT count(*) FROM kestiro_ddl_events WHERE session_id = '` + r.sessionID() + `' AND actor = 'agent' AND approval_code = '` + id + `'`); n == "0" {
						t.Fatalf("the change is not recorded under its approval: %s", r.text(`SELECT string_agg(e::text, E'\n') FROM kestiro_ddl_events e`))
					}
					if n := r.text(`SELECT count(*) FROM kestiro_saved`); n == "0" {
						t.Fatal("nothing was saved before the change")
					}
					r.undo()
					if after := all(); after != before {
						t.Fatalf("after undo %s, want %s", after, before)
					}
				})
			}
		})
	}
}

// GAP-078: the same inside the agent's own transaction, together with row
// changes; the approval covers that statement only.
func TestREQ_GAP078_RealPostgresSchemaChangeInTransaction(t *testing.T) {
	r := newRealPG(t, enforcePolicy, shop...)
	r.capture()
	c := r.connect(r.via)
	run := func() error {
		return pgx.BeginFunc(r.ctx, c, func(tx pgx.Tx) error {
			if _, err := tx.Exec(r.ctx, `UPDATE orders SET total = 0 WHERE id < 10`); err != nil {
				return err
			}
			if _, err := tx.Exec(r.ctx, `ALTER TABLE orders DROP COLUMN note`); err != nil {
				return err
			}
			_, err := tx.Exec(r.ctx, `INSERT INTO orders(id, customer_id, total) VALUES (900, 1, 1)`)
			return err
		})
	}
	if err := run(); err == nil {
		t.Fatal("the schema change was not held")
	}
	if n := r.text(`SELECT count(*) FROM kestiro_changes`); n != "0" {
		t.Fatalf("the failed transaction left %s changes", n)
	}
	r.approve()
	if err := run(); err != nil {
		t.Fatal(err)
	}
	r.undo()
	if got := r.text(`SELECT count(*) || ' ' || sum(total) || ' ' || count(note) FROM orders`); got != "200 20100 0" {
		t.Fatalf("after undo: %s", got)
	}
}

// GAP-078: a database without change history says so before anyone approves.
func TestREQ_GAP078_RealPostgresSaysWhenItCannotUndo(t *testing.T) {
	r := newRealPG(t, enforcePolicy, shop...)
	c := r.connect(r.via)
	r.heldThenApproved(c, `DROP TABLE orders`, "cannot be undone")
	if got := r.text(`SELECT to_regclass('orders')::text`); got != "null" {
		t.Fatalf("orders is still there: %s", got)
	}
}

// GRD-017: Kestiro's own records and marks are out of an agent's reach.
func TestREQ_GRD017_RealPostgresHistoryIsProtected(t *testing.T) {
	r := newRealPG(t, enforcePolicy, shop...)
	r.capture()
	c := r.connect(r.via)
	for _, q := range []string{
		`DELETE FROM kestiro_changes WHERE id > 0`,
		`UPDATE public.kestiro_settings SET value = 'off' WHERE key = 'hold_schema_changes'`,
		`SELECT kestiro_tag('someone-else')`,
		`SET kestiro.approved = 'yes'`,
		`DROP TABLE kestiro_saved`,
	} {
		_, err := c.Exec(r.ctx, q)
		pe, ok := err.(*pgconn.PgError)
		if !ok || pe.Code != codeRefused {
			t.Errorf("%s: %v, want it refused", q, err)
		}
	}
	if _, err := c.Exec(r.ctx, `SELECT count(*) FROM kestiro_changes`); err != nil {
		t.Errorf("reading the history: %v", err)
	}
}

// GRD-017: behind PgBouncer in transaction mode the session is set inside a
// transaction only, so it never reaches another client's work.
func TestREQ_GRD017_RealPostgresBehindConnectionPool(t *testing.T) {
	if os.Getenv("KESTIRO_TEST_PGBOUNCER") == "" {
		t.Skip("set KESTIRO_TEST_PGBOUNCER to the address of a PgBouncer in front of the test server")
	}
	r := newRealPG(t, enforcePolicy, shop...)
	r.capture()
	u, _ := url.Parse(r.direct)
	u.Host, u.RawQuery = os.Getenv("KESTIRO_TEST_PGBOUNCER"), "sslmode=disable&default_query_exec_mode=exec"
	person := r.connect(u.String())
	c := r.connect(strings.Replace(r.via, "sslmode=prefer", "sslmode=prefer&default_query_exec_mode=exec", 1))
	for i := 1; i <= 20; i++ {
		if _, err := c.Exec(r.ctx, `UPDATE orders SET note = 'agent' WHERE id = $1`, i); err != nil {
			t.Fatal(err)
		}
		if _, err := person.Exec(r.ctx, `UPDATE orders SET note = 'person' WHERE id = $1`, 100+i); err != nil {
			t.Fatal(err)
		}
	}
	if got := r.text(`SELECT count(*) FILTER (WHERE actor = 'agent' AND after_image->>'note' = 'agent' AND session_id IS NOT NULL) || ' ' ||
		count(*) FILTER (WHERE actor = 'human' AND after_image->>'note' = 'person' AND session_id IS NULL) || ' ' || count(*) FROM kestiro_changes`); got != "20 20 40" {
		t.Fatalf("recorded %s", got)
	}
	r.heldThenApproved(c, `TRUNCATE orders`, "Recovery can undo this")
	if _, err := c.Exec(r.ctx, `CREATE INDEX CONCURRENTLY o_t ON orders(total)`); err == nil {
		t.Fatal("not held")
	}
	r.approve()
	if _, err := c.Exec(r.ctx, `CREATE INDEX CONCURRENTLY o_t ON orders(total)`); err == nil || !strings.Contains(err.Error(), "connection pool") {
		t.Fatalf("a statement that cannot carry the session: %v", err)
	}
}
