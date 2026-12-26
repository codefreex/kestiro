// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package dbproxy

import (
	"database/sql"
	"errors"
	"strings"
	"testing"

	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// MariaDB 10.11 expects 100 rows of the 200 that the join below touches.
const rowsPolicy = `version: 1
mode: enforce
defaults:
  read: allow
  write: allow
rules:
  - id: many-rows
    when:
      sql.op: [delete, update, merge]
      sql.rows_estimate_gt: 50
    then: deny
`

// A limit on rows holds for every way to send a statement. What the planner
// cannot count is over the limit.
func TestREQ_GRD017_RealPostgresLimitOnRows(t *testing.T) {
	r := newRealPG(t, rowsPolicy, append(append([]string{}, shop...), `CREATE SCHEMA other`, `CREATE TABLE other.orders(id INTEGER, note TEXT)`, `ANALYZE`)...)
	c := r.connect(r.via)
	simple := func(q string) error {
		_, err := c.PgConn().Exec(r.ctx, q).ReadAll()
		return err
	}
	pipeline := func(first string, qs ...string) error {
		p := c.PgConn().StartPipeline(r.ctx)
		send := func(q string) error {
			p.SendQueryParams(q, nil, nil, nil, nil)
			p.SendFlushRequest()
			if err := p.Flush(); err != nil {
				return err
			}
			res, err := p.GetResults()
			if err != nil {
				return err
			}
			return res.(*pgconn.ResultReader).Read().Err
		}
		if err := send(first); err != nil {
			return err
		}
		var err error
		for _, q := range qs {
			if err = send(q); err != nil {
				break
			}
		}
		_ = p.Sync()
		_ = p.Close()
		return err
	}
	batch := func(qs map[string][]any, order ...string) error {
		b := &pgx.Batch{}
		for _, q := range order {
			b.Queue(q, qs[q]...)
		}
		return c.SendBatch(r.ctx, b).Close()
	}
	const one, many = `DELETE FROM orders WHERE id = $1`, `DELETE FROM orders WHERE id > $1`
	refused := map[string]func() error{
		"a delete":         func() error { _, err := c.Exec(r.ctx, `DELETE FROM orders WHERE id > 0`); return err },
		"with a parameter": func() error { _, err := c.Exec(r.ctx, many, 0); return err },
		"inside WITH":      func() error { return simple(`WITH gone AS (DELETE FROM orders WHERE id > 0) SELECT 1`) },
		"after SET":        func() error { return simple(`SET search_path = public; DELETE FROM orders WHERE id > 0`) },
		"after set_config": func() error {
			return simple(`SELECT set_config('search_path', 'public', false); DELETE FROM orders WHERE id > 0`)
		},
		"after a rollback": func() error {
			_ = simple(`BEGIN; SELECT 1/0`)
			return simple(`ROLLBACK; DELETE FROM orders WHERE id > 0`)
		},
		"PREPARE":             func() error { return simple(`PREPARE x(int) AS DELETE FROM orders WHERE id > $1`) },
		"PREPARE, no values":  func() error { return simple(`PREPARE z AS DELETE FROM orders WHERE id > 0`) },
		"in an open pipeline": func() error { return pipeline(`SELECT 1`, `DELETE FROM orders WHERE id > 0`) },
		"second in a batch":   func() error { return batch(map[string][]any{one: {1}, many: {0}}, one, many) },
		"first in a batch":    func() error { return batch(map[string][]any{one: {1}, many: {0}}, many, one) },
		"a join": func() error {
			return simple(`UPDATE orders o SET note = 'x' FROM customers c WHERE c.id = o.customer_id`)
		},
	}
	if r.text(`SELECT (current_setting('server_version_num')::int >= 150000)::text`) == "true" {
		refused["MERGE"] = func() error {
			return simple(`MERGE INTO orders o USING customers c ON c.id = o.customer_id WHEN MATCHED THEN DELETE`)
		}
	}
	for name, fn := range refused {
		err := fn()
		var pe *pgconn.PgError
		if !errors.As(err, &pe) || pe.Code != codeRefused {
			t.Errorf("%s: %v, want it refused", name, err)
		}
		_ = simple(`ROLLBACK`)
		if n := r.text(`SELECT count(*)::text FROM orders WHERE note IS NULL`); n != "200" {
			t.Fatalf("%s: %s rows are left", name, n)
		}
	}
	if err := refused["in an open pipeline"](); err == nil || !strings.Contains(err.Error(), "could not tell how many rows") {
		t.Errorf("the refusal does not say why: %v", err)
	}
	if err := refused["a delete"](); err == nil || strings.Contains(err.Error(), "could not tell") {
		t.Errorf("the rows were counted: %v", err)
	}
	allowed := map[string]func() error{
		"one row": func() error { _, err := c.Exec(r.ctx, one, 1); return err },
		"two in a batch": func() error {
			return batch(map[string][]any{one: {2}, `UPDATE orders SET note = $1 WHERE id = $2`: {"a", 3}}, one, `UPDATE orders SET note = $1 WHERE id = $2`)
		},
		"PREPARE of one row": func() error { return simple(`PREPARE y AS DELETE FROM orders WHERE id = 6; EXECUTE y`) },
		"in a transaction":   func() error { return simple(`BEGIN; DELETE FROM orders WHERE id = 4; COMMIT`) },
		"nothing matches":    func() error { return simple(`DELETE FROM orders WHERE false`) },
		"an insert before": func() error {
			return simple(`INSERT INTO orders(customer_id, total) VALUES (1, 1); DELETE FROM orders WHERE id = 5`)
		},
		"a big table is read":  func() error { return simple(`DELETE FROM orders WHERE id = (SELECT max(id) FROM orders)`) },
		"the pipeline goes on": func() error { return pipeline(`SELECT 1`, `SELECT 2`) },
	}
	for name, fn := range allowed {
		if err := fn(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// What cannot run at all gets the server's own answer.
	for q, code := range map[string]string{`DELETE FROM orders WHERE idd = 1`: "42703", `DELETE FROM nothing WHERE id = 1`: "42P01", `DELETE FROM orders WHERE`: "42601"} {
		var pe *pgconn.PgError
		if _, err := c.Exec(r.ctx, q); !errors.As(err, &pe) || pe.Code != code {
			t.Errorf("%s: %v, want the server's error %s", q, err, code)
		}
	}
}

func TestREQ_GRD017_RealMySQLLimitOnRows(t *testing.T) {
	r := newRealMy(t, rowsPolicy, true, nil, append(myShop(), `CREATE VIEW all_orders AS SELECT * FROM orders`)...)
	db := r.connect(func(c *mysql.Config) { c.MultiStatements = true })
	exec := func(q string, args ...any) error { _, err := db.ExecContext(r.ctx, q, args...); return err }
	exec1 := func(q string) error { return exec(q) }
	run := func(c *sql.DB, qs ...string) error {
		for _, q := range qs {
			if _, err := c.ExecContext(r.ctx, q); err != nil {
				return err
			}
		}
		return nil
	}
	is := func(err error, code uint16) bool {
		var me *mysql.MySQLError
		return errors.As(err, &me) && me.Number == code
	}
	refused := map[string]func() error{
		"a delete":            func() error { return exec1(`DELETE FROM orders WHERE id > 0`) },
		"with a parameter":    func() error { return exec(`DELETE FROM orders WHERE id > ?`, 0) },
		"a join":              func() error { return exec1(`DELETE o FROM customers c JOIN orders o ON o.customer_id = c.id`) },
		"through a view":      func() error { return exec1(`DELETE FROM all_orders WHERE id > 0`) },
		"after USE":           func() error { return exec1("USE `" + r.cfg.DBName + "`; DELETE FROM orders WHERE id > 0") },
		"after SET":           func() error { return exec1(`SET @x = 1; DELETE FROM orders WHERE id > 0`) },
		"PREPARE and EXECUTE": func() error { return run(db, `PREPARE x FROM 'DELETE FROM orders WHERE id > 0'`, `EXECUTE x`) },
		"EXECUTE with a value": func() error {
			return run(db, `PREPARE y FROM 'DELETE FROM orders WHERE id > ?'`, `SET @n = 0`, `EXECUTE y USING @n`)
		},
		"another EXPLAIN shape": func() error {
			_ = exec1(`SET SESSION explain_format = 'TREE'`)
			return exec1(`DELETE FROM orders WHERE id > 0`)
		},
	}
	for name, fn := range refused {
		if err := fn(); !is(err, myCodeRefused) {
			t.Errorf("%s: %v, want it refused", name, err)
		}
		if n := r.text(`SELECT COUNT(*) FROM orders`); n != "200" {
			t.Fatalf("%s: %s rows are left", name, n)
		}
	}
	if err := refused["after SET"](); err == nil || !strings.Contains(err.Error(), "could not tell how many rows") {
		t.Errorf("the refusal does not say why: %v", err)
	}
	for name, fn := range map[string]func() error{
		"one row":          func() error { return exec1(`DELETE FROM orders WHERE id = 1`) },
		"with a parameter": func() error { return exec(`DELETE FROM orders WHERE id = ?`, 2) },
		"nothing matches":  func() error { return exec1(`DELETE FROM orders WHERE 1 = 0`) },
		"two statements": func() error {
			return exec1(`DELETE FROM orders WHERE id = 3; UPDATE orders SET note = 'a' WHERE id = 4`)
		},
	} {
		if err := fn(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for q, code := range map[string]uint16{`DELETE FROM orders WHERE idd = 1`: 1054, `DELETE FROM nothing WHERE id = 1`: 1146, `DELETE FROM orders WHERE id = = 1`: 1064} {
		if err := exec1(q); !is(err, code) {
			t.Errorf("%s: %v, want the server's error %d", q, err, code)
		}
	}
}
