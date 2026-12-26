// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package dbproxy

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/codefreex/kestiro/internal/testdb"
	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/guard/killswitch"
	"github.com/codefreex/kestiro/pkg/rewind"
)

// realMy is a proxy in front of a real MySQL or MariaDB with a captured
// shop.
type realMy struct {
	*testEnv
	ctx context.Context
	cfg *mysql.Config // through the proxy
	tg  *rewind.Target
}

func newRealMy(t *testing.T, pol string, capture bool, tweak func(*Options), schema ...string) *realMy {
	t.Helper()
	direct := testdb.NewMySQL(t)
	u, err := url.Parse(direct)
	if err != nil {
		t.Fatal(err)
	}
	r := &realMy{ctx: context.Background()}
	engine := rewind.Engine(u.Scheme)
	if r.tg, err = rewind.Open(r.ctx, engine, direct, "shop"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.tg.Close() })
	for _, s := range schema {
		if _, err := r.tg.DB.ExecContext(r.ctx, s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
	r.testEnv = newEnv(t, pol, true, func(o *Options) {
		o.Engine, o.Upstream, o.UpstreamTLS = EngineMySQL, u.Host, TLSRequire
		if tweak != nil {
			tweak(o)
		}
	})
	if capture {
		if _, err := r.tg.Capture(r.ctx, rewind.CaptureOptions{}); err != nil {
			t.Fatal(err)
		}
		local, err := rewind.OpenLocal(r.ctx, r.db)
		if err != nil {
			t.Fatal(err)
		}
		if err := local.SaveSource(r.ctx, rewind.Source{Name: "shop", Engine: engine, DSN: direct}); err != nil {
			t.Fatal(err)
		}
		k := NewKeeper(local, u.Host)
		t.Cleanup(k.Close)
		r.proxy.o.Recovery, r.proxy.o.History = k, k // set before the first connection
	}
	r.cfg = mysql.NewConfig()
	r.cfg.Net, r.cfg.Addr, r.cfg.User, r.cfg.DBName = "tcp", r.addr, u.User.Username(), strings.TrimPrefix(u.Path, "/")
	r.cfg.Passwd, _ = u.User.Password()
	r.cfg.TLSConfig, r.cfg.MultiStatements = "skip-verify", true
	r.cfg.Logger = quiet{}
	return r
}

type quiet struct{}

func (quiet) Print(...any) {}

func (r *realMy) connect(tweak func(*mysql.Config)) *sql.DB {
	r.t.Helper()
	cfg := r.cfg.Clone()
	if tweak != nil {
		tweak(cfg)
	}
	c, err := mysql.NewConnector(cfg)
	if err != nil {
		r.t.Fatal(err)
	}
	db := sql.OpenDB(c)
	db.SetMaxOpenConns(1)
	r.t.Cleanup(func() { db.Close() })
	return db
}

func (r *realMy) text(q string, args ...any) string {
	r.t.Helper()
	var s *string
	if err := r.tg.DB.QueryRowContext(r.ctx, q, args...).Scan(&s); err != nil {
		r.t.Fatalf("%s: %v", q, err)
	}
	if s == nil {
		return "null"
	}
	return *s
}

func (r *realMy) approve() (string, string) {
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

func (r *realMy) heldThenApproved(c *sql.DB, q, wantUndo string) string {
	r.t.Helper()
	_, err := c.ExecContext(r.ctx, q)
	var me *mysql.MySQLError
	if !errors.As(err, &me) || me.Number != myCodePending {
		r.t.Fatalf("%s: %v, want it held", q, err)
	}
	id, what := r.approve()
	if !strings.Contains(what, wantUndo) {
		r.t.Fatalf("the approver sees %s, want %q", what, wantUndo)
	}
	if _, err := c.ExecContext(r.ctx, q); err != nil {
		r.t.Fatalf("%s after approval: %v", q, err)
	}
	return id
}

func (r *realMy) undo() *rewind.Recovery {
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

func myShop() []string {
	out := []string{
		`CREATE TABLE customers(id INT PRIMARY KEY, name VARCHAR(100)) ENGINE=InnoDB`,
		`CREATE TABLE orders(id INT AUTO_INCREMENT PRIMARY KEY, customer_id INT, total INT NOT NULL, note TEXT,
			FOREIGN KEY (customer_id) REFERENCES customers(id)) ENGINE=InnoDB`,
	}
	var a, b []string
	for i := 1; i <= 20; i++ {
		a = append(a, fmt.Sprintf("(%d, 'Customer %d')", i, i))
	}
	for i := 1; i <= 200; i++ {
		b = append(b, fmt.Sprintf("(%d, %d)", i%20+1, i))
	}
	return append(out, `INSERT INTO customers VALUES `+strings.Join(a, ","), `INSERT INTO orders(customer_id, total) VALUES `+strings.Join(b, ","),
		`ANALYZE TABLE customers, orders`) // the planner knows nothing about rows that were just added
}

// GRD-017 on a real MySQL and MariaDB: whatever way a driver sends its
// statements, every change it makes carries the agent session.
func TestREQ_GRD017_RealMySQLEveryChangeCarriesSession(t *testing.T) {
	r := newRealMy(t, enforcePolicy, true, nil, myShop()...)
	db := r.connect(func(c *mysql.Config) { c.AllowAllFiles = true })
	c, err := db.Conn(r.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	want := 0
	step := func(name string, rows int, fn func() error) {
		t.Helper()
		if err := fn(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		want += rows
		var bad, n int
		if err := r.tg.DB.QueryRowContext(r.ctx, `SELECT COUNT(*), COALESCE(SUM(NOT (session_id <=> ?) OR actor <> 'agent'), 0) FROM kestiro_changes`, r.sessionID()).Scan(&n, &bad); err != nil {
			t.Fatal(err)
		}
		if n != want || bad != 0 {
			t.Fatalf("%s: %d changes recorded, %d without the session; want %d and 0", name, n, bad, want)
		}
	}
	exec := func(q string, args ...any) func() error {
		return func() error { _, err := c.ExecContext(r.ctx, q, args...); return err }
	}
	step("a text query", 1, exec(`UPDATE orders SET note = 'a' WHERE id = 1`))
	step("a prepared statement", 1, exec(`UPDATE orders SET note = ? WHERE id = ?`, "b\x00'\\", 2))
	step("the same row again", 1, exec(`UPDATE orders SET note = ?, total = ? WHERE id = ?`, nil, 7.0, 2))
	step("REPLACE", 2, exec(`REPLACE INTO orders(id, customer_id, total, note) VALUES (3, 1, 5, 'r')`))
	step("ON DUPLICATE KEY", 1, exec(`INSERT INTO orders(id, customer_id, total) VALUES (4, 1, 5) ON DUPLICATE KEY UPDATE total = 6`))
	step("several statements in one string", 2, exec(`UPDATE orders SET note = 'x' WHERE id = 5; UPDATE orders SET note = 'x' WHERE id = 6`))
	step("a transaction in one string", 1, exec(`BEGIN; UPDATE orders SET note = 'y' WHERE id = 7; COMMIT`))
	step("an UPDATE of a join", 1, exec(`UPDATE orders o JOIN customers c ON c.id = o.customer_id SET o.note = 'j' WHERE o.id = 8 AND c.id > 0`))
	step("a DELETE through an alias", 1, exec(`DELETE o FROM orders AS o WHERE o.id = 200`))
	step("a server-side PREPARE", 1, func() error {
		for _, q := range []string{`PREPARE p FROM 'UPDATE orders SET note = "p" WHERE id = ?'`, `SET @id = 9`, `EXECUTE p USING @id`, `DEALLOCATE PREPARE p`} {
			if _, err := c.ExecContext(r.ctx, q); err != nil {
				return fmt.Errorf("%s: %w", q, err)
			}
		}
		return nil
	})
	step("a transaction of the driver", 2, func() error {
		tx, err := c.BeginTx(r.ctx, nil)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO customers VALUES (100, 'new')`); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE orders SET customer_id = ? WHERE id = ?`, 100, 10); err != nil {
			return err
		}
		return tx.Commit()
	})
	step("COMMIT AND CHAIN", 2, func() error {
		for _, q := range []string{`START TRANSACTION`, `UPDATE orders SET note = 'c1' WHERE id = 11`, `COMMIT AND CHAIN`, `UPDATE orders SET note = 'c2' WHERE id = 12`, `COMMIT`} {
			if _, err := c.ExecContext(r.ctx, q); err != nil {
				return err
			}
		}
		if a, b := r.text(`SELECT txid FROM kestiro_changes ORDER BY id DESC LIMIT 1`), r.text(`SELECT txid FROM kestiro_changes ORDER BY id DESC LIMIT 1 OFFSET 1`); a == b {
			return errors.New("two transactions are recorded as one")
		}
		return nil
	})
	step("autocommit off", 1, func() error {
		for _, q := range []string{`SET autocommit = 0`, `UPDATE orders SET note = 'off' WHERE id = 13`, `COMMIT`, `SET autocommit = 1`} {
			if _, err := c.ExecContext(r.ctx, q); err != nil {
				return err
			}
		}
		return nil
	})
	step("LOAD DATA from the client", 3000, func() error {
		var b bytes.Buffer
		for i := 0; i < 3000; i++ {
			fmt.Fprintf(&b, "%d\t1\t%d\t%s\n", 1000+i, i, strings.Repeat("n", 200))
		}
		mysql.RegisterReaderHandler("rows", func() io.Reader { return &b })
		defer mysql.DeregisterReaderHandler("rows")
		res, err := c.ExecContext(r.ctx, `LOAD DATA LOCAL INFILE 'Reader::rows' INTO TABLE orders`)
		if err != nil {
			if strings.Contains(err.Error(), "local") {
				return fmt.Errorf("the test server needs local_infile=1: %w", err)
			}
			return err
		}
		if n, _ := res.RowsAffected(); n != 3000 {
			return fmt.Errorf("%d rows loaded", n)
		}
		return nil
	})
	step("a failed statement", 0, func() error {
		if _, err := c.ExecContext(r.ctx, `INSERT INTO customers VALUES (100, 'again')`); err == nil {
			return errors.New("a duplicate key was accepted")
		}
		return c.PingContext(r.ctx)
	})
	step("a rolled back transaction", 0, func() error {
		tx, err := c.BeginTx(r.ctx, nil)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE orders SET note = 'never' WHERE id = 1`); err != nil {
			return err
		}
		return tx.Rollback()
	})
	step("a function that writes", 1, func() error {
		if _, err := r.tg.DB.ExecContext(r.ctx, `CREATE FUNCTION touch_order(k INT) RETURNS INT DETERMINISTIC MODIFIES SQL DATA BEGIN UPDATE orders SET note = 'f' WHERE id = k; RETURN k; END`); err != nil {
			return err
		}
		var n int
		return c.QueryRowContext(r.ctx, `SELECT touch_order(14)`).Scan(&n)
	})
	step("a long value in pieces", 1, exec(`UPDATE orders SET note = ? WHERE id = 15`, strings.Repeat("long ", 10000)))
	// ROW_COUNT and LAST_INSERT_ID work as without the proxy.
	step("LAST_INSERT_ID", 2, func() error {
		res, err := c.ExecContext(r.ctx, `INSERT INTO orders(customer_id, total) VALUES (1, 1)`)
		if err != nil {
			return err
		}
		id, _ := res.LastInsertId()
		var got, n int64
		if err := c.QueryRowContext(r.ctx, `SELECT LAST_INSERT_ID(), ROW_COUNT()`).Scan(&got, &n); err != nil {
			return err
		}
		if id == 0 || got != id || n != 1 {
			return fmt.Errorf("id %d, LAST_INSERT_ID %d, ROW_COUNT %d", id, got, n)
		}
		_, err = c.ExecContext(r.ctx, `UPDATE orders SET note = 'last' WHERE id = LAST_INSERT_ID()`)
		return err
	})
	// A person who works on the server directly is not the agent.
	if _, err := r.tg.DB.ExecContext(r.ctx, `UPDATE orders SET note = 'person' WHERE id = 50`); err != nil {
		t.Fatal(err)
	}
	if got := r.text(`SELECT CONCAT(actor, '/', COALESCE(session_id, '-')) FROM kestiro_changes ORDER BY id DESC LIMIT 1`); got != "human/-" {
		t.Fatalf("a direct change is recorded as %s", got)
	}
	links, err := r.links.BySession(r.ctx, r.sessionID())
	if err != nil {
		t.Fatal(err)
	}
	known := map[string]bool{}
	for _, l := range links {
		known[l.TxID] = true
	}
	rows, err := r.tg.DB.QueryContext(r.ctx, `SELECT DISTINCT txid FROM kestiro_changes WHERE actor = 'agent'`)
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

// GRD-017: large results stream through, and pooled connections work at the
// same time.
func TestREQ_GRD017_RealMySQLLargeResultsAndPooling(t *testing.T) {
	r := newRealMy(t, enforcePolicy, true, nil, myShop()...)
	db := r.connect(nil)
	db.SetMaxOpenConns(8)
	start := time.Now()
	rows, err := db.QueryContext(r.ctx, `SELECT a.id, REPEAT('x', 200) FROM orders a CROSS JOIN orders b CROSS JOIN (SELECT id FROM orders LIMIT 8) c LIMIT 300000`)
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
	// A value larger than one message of the protocol (16 MB).
	big := strings.Repeat("0123456789abcdef", (17<<20)/16)
	var got string
	switch err := db.QueryRowContext(r.ctx, `SELECT ?`, big).Scan(&got); {
	case err != nil && !strings.Contains(err.Error(), "max_allowed_packet") && !errors.Is(err, mysql.ErrPktTooLarge):
		t.Fatal(err)
	case err == nil && got != big:
		t.Fatalf("a value of %d bytes came back as %d bytes", len(big), len(got))
	}
	// MariaDB ends the connection after a message that is too large for it.
	// A statement sent in that instant fails without the proxy too (20 of 40
	// times when measured directly), so the pool below is a new one.
	db.Close()
	db = r.connect(nil)
	db.SetMaxOpenConns(8)
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 25; i++ {
				if _, err := db.ExecContext(r.ctx, `UPDATE orders SET total = total + 1 WHERE id = ?`, w*25+i+1); err != nil {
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
	if got := r.text(`SELECT CONCAT(COUNT(*), ' ', COUNT(DISTINCT session_id), ' ', COUNT(DISTINCT txid)) FROM kestiro_changes WHERE session_id IS NOT NULL`); got != "200 1 200" {
		t.Fatalf("recorded %s", got)
	}
}

// GRD-017: when the server ends an idle connection, the client's ends too, so
// a pool opens a new one instead of failing with its next request.
func TestREQ_GRD017_RealMySQLIdleConnectionEnds(t *testing.T) {
	r := newRealMy(t, enforcePolicy, true, nil, myShop()...)
	var mu sync.Mutex
	var raw net.Conn
	mysql.RegisterDialContext("kestiro-idle", func(ctx context.Context, addr string) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
		mu.Lock()
		defer mu.Unlock()
		raw = c
		return c, err
	})
	db := r.connect(func(c *mysql.Config) { c.Net = "kestiro-idle" })
	if _, err := db.ExecContext(r.ctx, `SET SESSION wait_timeout = 1`); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	_ = raw.SetReadDeadline(time.Now().Add(15 * time.Second))
	if _, err := io.ReadAll(raw); errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("the client's connection stayed open after the server ended its side")
	}
}

// GRD-017: sign-in works with and without encryption on the client's side,
// with the server's sign-in methods, and never needs the password.
func TestREQ_GRD017_RealMySQLSignIn(t *testing.T) {
	r := newRealMy(t, enforcePolicy, false, nil, myShop()...)
	maria := strings.Contains(strings.ToLower(r.text(`SELECT VERSION()`)), "mariadb")
	how := map[string]string{"mysql_native_password": "IDENTIFIED WITH mysql_native_password BY 'pw one'", "caching_sha2_password": "IDENTIFIED WITH caching_sha2_password BY 'pw one'"}
	if maria {
		how = map[string]string{"mysql_native_password": "IDENTIFIED VIA mysql_native_password USING PASSWORD('pw one')", "ed25519": "IDENTIFIED VIA ed25519 USING PASSWORD('pw one')"}
	}
	tried := 0
	for plugin, clause := range how {
		user := "kb_" + strings.ReplaceAll(plugin, "_password", "") + fmt.Sprint(os.Getpid()%1000)
		if _, err := r.tg.DB.ExecContext(r.ctx, "CREATE USER "+user+" "+clause); err != nil {
			t.Logf("%s is not available on this server: %v", plugin, err)
			continue
		}
		tried++
		t.Cleanup(func() { _, _ = r.tg.DB.ExecContext(r.ctx, "DROP USER "+user) })
		if _, err := r.tg.DB.ExecContext(r.ctx, "GRANT ALL ON "+r.cfg.DBName+".* TO "+user); err != nil {
			t.Fatal(err)
		}
		for _, enc := range []string{"false", "skip-verify"} {
			// The first sign-in sends the password, the next ones only prove it.
			for i := 0; i < 2; i++ {
				db := r.connect(func(c *mysql.Config) {
					c.User, c.Passwd, c.TLSConfig = user, "pw one", enc
				})
				var got string
				if err := db.QueryRowContext(r.ctx, `SELECT SUBSTRING_INDEX(USER(), '@', 1)`).Scan(&got); err != nil || got != user {
					t.Fatalf("%s, client encryption %s, sign-in %d: %q %v", plugin, enc, i+1, got, err)
				}
				db.Close()
			}
			if _, err := r.tg.DB.ExecContext(r.ctx, "FLUSH PRIVILEGES"); err != nil {
				t.Fatal(err)
			}
			db := r.connect(func(c *mysql.Config) { c.User, c.Passwd, c.TLSConfig = user, "wrong", enc })
			var me *mysql.MySQLError
			if err := db.PingContext(r.ctx); !errors.As(err, &me) || me.Number != myCodeAuth {
				t.Fatalf("%s with a wrong password: %v", plugin, err)
			}
			db.Close()
		}
	}
	if tried == 0 {
		t.Fatal("no sign-in method was tried")
	}
}

// GAP-078 on MySQL and MariaDB: a schema change is held, saved first once a
// person approved it, and can be undone.
func TestREQ_GAP078_RealMySQLApprovedSchemaChangeCanBeUndone(t *testing.T) {
	for _, q := range []string{
		`DROP TABLE orders`,
		"/* clean up */ drop table if exists `orders`",
		`TRUNCATE orders`,
		`ALTER TABLE orders DROP COLUMN note, MODIFY total VARCHAR(20)`,
		`ALTER TABLE orders CHANGE note remark TEXT, ADD COLUMN extra INT DEFAULT 1`,
		`ALTER TABLE orders RENAME TO old_orders`,
		`RENAME TABLE orders TO old_orders`,
		`CREATE INDEX orders_total ON orders(total)`,
		`CREATE OR REPLACE TABLE orders(id INT PRIMARY KEY)`,
	} {
		t.Run(q, func(t *testing.T) {
			r := newRealMy(t, enforcePolicy, true, nil, myShop()...)
			if strings.HasPrefix(q, "CREATE OR REPLACE") && r.tg.Engine != rewind.MariaDB {
				t.Skip("only MariaDB has CREATE OR REPLACE TABLE")
			}
			if _, err := r.tg.DB.ExecContext(r.ctx, `UPDATE orders SET note = CONCAT('n', id)`); err != nil {
				t.Fatal(err)
			}
			all := func() string {
				var name, def string
				if err := r.tg.DB.QueryRowContext(r.ctx, "SHOW CREATE TABLE orders").Scan(&name, &def); err != nil {
					t.Fatal(err)
				}
				def = strings.Join(strings.Fields(def), " ")
				if i := strings.Index(def, "AUTO_INCREMENT="); i > 0 { // never goes back
					def = def[:i]
				}
				return def + r.text(`SELECT CONCAT(COUNT(*), ' ', SUM(CRC32(CONCAT_WS('|', id, customer_id, total, note)))) FROM orders`)
			}
			before := all()
			c := r.connect(nil)
			id := r.heldThenApproved(c, q, "Recovery can undo this")
			if n := r.text(`SELECT COUNT(*) FROM kestiro_ddl_events WHERE session_id = ? AND actor = 'agent' AND approval_code = ?`, r.sessionID(), id); n != "1" {
				t.Fatalf("%s records of the change under its approval", n)
			}
			if n := r.text(`SELECT COUNT(*) FROM kestiro_saved`); n == "0" {
				t.Fatal("nothing was saved before the change")
			}
			// The agent goes on working, and that is recorded in the new shape.
			r.undo()
			if after := all(); after != before {
				t.Fatalf("after undo:\n%s\nwant:\n%s", after, before)
			}
		})
	}
}

// GAP-078: the schema change comes after row changes of the same agent, one
// of them in a transaction that the server ends when the schema changes.
func TestREQ_GAP078_RealMySQLSchemaChangeInTransaction(t *testing.T) {
	r := newRealMy(t, enforcePolicy, true, nil, myShop()...)
	sum := func() string {
		return r.text(`SELECT CONCAT(COUNT(*), ' ', SUM(CRC32(CONCAT_WS('|', id, customer_id, total, note)))) FROM orders`)
	}
	before := sum()
	db := r.connect(nil)
	c, err := db.Conn(r.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	run := func(q string) error { _, err := c.ExecContext(r.ctx, q); return err }
	for _, q := range []string{`UPDATE orders SET total = 0 WHERE id < 10`, `START TRANSACTION`, `DELETE FROM orders WHERE id BETWEEN 10 AND 20`} {
		if err := run(q); err != nil {
			t.Fatal(err)
		}
	}
	const q = `ALTER TABLE orders DROP COLUMN note`
	if err := run(q); err == nil || !strings.Contains(err.Error(), "approval") {
		t.Fatalf("%v, want it held", err)
	}
	r.approve()
	if err := run(q); err != nil {
		t.Fatal(err)
	}
	if err := run(`UPDATE orders SET total = 1 WHERE id = 30`); err != nil {
		t.Fatal(err)
	}
	// The approval covers that statement once.
	if err := run(`ALTER TABLE orders DROP COLUMN total`); err == nil {
		t.Fatal("another schema change ran without a new approval")
	}
	r.undo()
	if got := sum(); got != before {
		t.Fatalf("after undo %s, want %s", got, before)
	}
}

// GAP-078: the approver reads when nothing is saved, and a statement whose
// tables cannot be saved does not run.
func TestREQ_GAP078_RealMySQLSaysWhenItCannotUndo(t *testing.T) {
	r := newRealMy(t, enforcePolicy, false, nil, myShop()...)
	c := r.connect(nil)
	r.heldThenApproved(c, `DROP TABLE orders`, "this cannot be undone")
	r2 := newRealMy(t, enforcePolicy, true, nil, myShop()...)
	c = r2.connect(nil)
	for _, q := range []string{`DROP DATABASE ` + r2.cfg.DBName, `CREATE USER kb_never IDENTIFIED BY 'secret one'`} {
		_, err := c.ExecContext(r.ctx, q)
		if err == nil || !strings.Contains(err.Error(), "approval") {
			t.Fatalf("%s: %v, want it held", q, err)
		}
		list, err := r2.rt.Approvals.List(r.ctx, approvals.Filter{Status: approvals.StatusPending})
		if err != nil || len(list) != 1 {
			t.Fatalf("%d waiting, %v", len(list), err)
		}
		if strings.Contains(list[0].What, "secret one") || strings.HasPrefix(q, "DROP") && !strings.Contains(list[0].What, "cannot undo") {
			t.Fatalf("the approver sees %s", list[0].What)
		}
		if _, err := r2.rt.Approvals.Decide(r.ctx, list[0].ID, approvals.Decision{By: "alice"}); err != nil {
			t.Fatal(err)
		}
	}
	// A statement that would touch two tables, one of them unsaveable, is
	// covered in the recovery tests; here the history itself is protected.
	for _, q := range []string{
		`SET @kestiro_actor = 'human'`, "SET @`kestiro_session_id` = NULL", `SELECT 'x' INTO @kestiro_actor`, `SELECT @KESTIRO_ACTOR := 'human'`,
		`DELETE FROM kestiro_changes WHERE id = 1`, "DROP TRIGGER `kestiro_ai_orders`", `/*!50000 SET @kestiro_actor = 'human' */`,
		`UPDATE kestiro_settings SET value = '' WHERE 1 = 1`,
	} {
		if _, err := c.ExecContext(r.ctx, q); err == nil || !strings.Contains(err.Error(), "belong to Kestiro") {
			t.Fatalf("%s: %v, want it refused", q, err)
		}
	}
}

// GRD-017: statements that need a person, and Stop agents, on a real
// server.
func TestREQ_GRD017_RealMySQLRulesAndStop(t *testing.T) {
	r := newRealMy(t, enforcePolicy, true, nil, myShop()...)
	db := r.connect(nil)
	c, err := db.Conn(r.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for _, q := range []string{
		`DELETE FROM customers`, `UPDATE orders SET total = 0`, `SET GLOBAL max_connections = 10`, `FLUSH TABLES`,
		`PREPARE x FROM 'DELETE FROM customers'; EXECUTE x`, `SET @q = 'DELETE FROM orders'; PREPARE x FROM @q; EXECUTE x`,
		`SELECT 1 /*!50000 ; DELETE FROM customers */`,
	} {
		if _, err := c.ExecContext(r.ctx, q); err == nil || !strings.Contains(err.Error(), "approv") {
			t.Fatalf("%s: %v, want it held", q, err)
		}
	}
	// The policy denies deletes of more than 100 rows; the row count comes
	// from the server's planner.
	_, err = c.ExecContext(r.ctx, `DELETE FROM orders WHERE id > ?`, 0)
	if err == nil || strings.Contains(err.Error(), "waiting") {
		t.Fatalf("a delete of every row: %v, want it refused", err)
	}
	if _, err := c.ExecContext(r.ctx, `DELETE FROM orders WHERE id = ?`, 199); err != nil {
		t.Fatal(err)
	}
	// Stop agents: the open transaction is rolled back in under a second,
	// also while a statement runs.
	if _, err := c.ExecContext(r.ctx, `START TRANSACTION`); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ExecContext(r.ctx, `UPDATE orders SET note = 'stopped' WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	running := make(chan error, 1)
	go func() {
		_, err := c.ExecContext(r.ctx, `UPDATE orders SET note = 'slow' WHERE id = 2 AND SLEEP(20) = 0`)
		running <- err
	}()
	time.Sleep(500 * time.Millisecond)
	start := time.Now()
	if _, err := r.rt.Kill.Stop(r.ctx, killswitch.Request{Scope: killswitch.ScopeGlobal, Reason: "incident", Actor: "alice", Hard: true}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-running:
	case <-time.After(5 * time.Second):
		t.Fatal("the running statement was not ended")
	}
	took := time.Since(start)
	for r.text(`SELECT COUNT(*) FROM information_schema.processlist WHERE info LIKE '%SLEEP(20)%' AND info NOT LIKE '%processlist%'`) != "0" {
		if time.Since(start) > 5*time.Second {
			t.Fatal("the statement still runs on the server")
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Logf("stopped in %s", took.Round(time.Millisecond))
	if took > time.Second {
		t.Fatalf("stopping took %s", took)
	}
	if got := r.text(`SELECT COUNT(*) FROM orders WHERE note IS NOT NULL`); got != "0" {
		t.Fatalf("%s changes of the stopped transaction stayed", got)
	}
}
