// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/codefreex/kestiro/internal/testdb"
)

// The test matrix runs every case against SQLite and, when an embedded
// PostgreSQL 17 can start on this machine, against PostgreSQL too. Set
// KESTIRO_TEST_NO_POSTGRES=1 to skip PostgreSQL.

var pgSeq atomic.Int64

func TestMain(m *testing.M) {
	home, err := os.MkdirTemp("", "kestiro-rewind-home-")
	if err == nil {
		os.Setenv("KESTIRO_HOME", home)
	}
	code := m.Run()
	testdb.Stop()
	if home != "" {
		_ = os.RemoveAll(home)
	}
	os.Exit(code)
}

// pgMethod lets the whole suite run with changes read from PostgreSQL's log:
// KESTIRO_TEST_PG_METHOD=log
func pgMethod(x *h) Method {
	if x.tg.Engine != Postgres {
		return ""
	}
	return Method(os.Getenv("KESTIRO_TEST_PG_METHOD"))
}

// h is a test database with helpers.
type h struct {
	t   *testing.T
	ctx context.Context
	tg  *Target
	url string // the address of a real server's database
}

func newSQLite(t *testing.T, name string) *h {
	t.Helper()
	ctx := context.Background()
	tg, err := Open(ctx, SQLite, newFile(t, filepath.Join(t.TempDir(), name+".db")), name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tg.Close() })
	return &h{t: t, ctx: ctx, tg: tg}
}

// newFile makes a database file, because Open never does.
func newFile(t *testing.T, path string) string {
	t.Helper()
	if err := CreateSQLite(context.Background(), path); err != nil {
		t.Fatal(err)
	}
	return path
}

func newPostgres(t *testing.T, name string) *h {
	t.Helper()
	ctx := context.Background()
	u := testdb.NewPostgres(t)
	tg, err := Open(ctx, Postgres, u, name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// A server has room for only a few readers of its log.
		_, _ = tg.DB.ExecContext(ctx, `SELECT pg_drop_replication_slot(slot_name) FROM pg_replication_slots WHERE database = current_database() AND NOT active`)
		tg.Close()
	})
	return &h{t: t, ctx: ctx, tg: tg, url: u}
}

// eachEngine runs fn against SQLite and PostgreSQL.
func eachEngine(t *testing.T, fn func(t *testing.T, x *h)) {
	t.Run("sqlite", func(t *testing.T) { fn(t, newSQLite(t, "shop")) })
	t.Run("postgres", func(t *testing.T) { fn(t, newPostgres(t, "shop")) })
	if os.Getenv("KESTIRO_TEST_MYSQL_URL") != "" {
		t.Run("mysql", func(t *testing.T) { fn(t, newMySQL(t, "shop")) })
	}
}

// newMySQL makes a database on a real MySQL or MariaDB server:
// KESTIRO_TEST_MYSQL_URL=mysql://root:password@host:port/%s?sslmode=require
func newMySQL(t *testing.T, name string) *h {
	t.Helper()
	ctx := context.Background()
	u := testdb.NewMySQL(t)
	engine := MySQL
	if strings.HasPrefix(u, "mariadb") {
		engine = MariaDB
	}
	tg, err := Open(ctx, engine, u, name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tg.Close() })
	return &h{t: t, ctx: ctx, tg: tg, url: u}
}

const schemaSQL = `
CREATE TABLE customers(id INTEGER PRIMARY KEY, email TEXT UNIQUE, name TEXT, tier TEXT);
CREATE TABLE orders(id INTEGER PRIMARY KEY, customer_id INTEGER REFERENCES customers(id), status TEXT, total_cents INTEGER, currency TEXT, note TEXT);
CREATE TABLE order_items(id INTEGER PRIMARY KEY, order_id INTEGER NOT NULL REFERENCES orders(id), sku TEXT, qty INTEGER);
CREATE TABLE products(id INTEGER PRIMARY KEY, sku TEXT UNIQUE, stock INTEGER, price_cents INTEGER);
CREATE TABLE ledger(id INTEGER PRIMARY KEY, account TEXT, amount_cents INTEGER, voided INTEGER DEFAULT 0);
CREATE TABLE notes(id INTEGER PRIMARY KEY, body TEXT)`

var inlineRef = regexp.MustCompile(`(\w+) INTEGER( NOT NULL)? REFERENCES (\w+)\(id\)`)

// mySchema writes a CREATE TABLE the way MySQL needs it: it ignores
// REFERENCES in a column and cannot index TEXT.
func mySchema(s string) string {
	s = strings.ReplaceAll(s, "TEXT UNIQUE", "VARCHAR(100) UNIQUE")
	for _, m := range inlineRef.FindAllStringSubmatch(s, -1) {
		s = strings.Replace(s, m[0], m[1]+" INTEGER"+m[2], 1)
		s = strings.TrimSuffix(strings.TrimSpace(s), ")") + ", FOREIGN KEY (" + m[1] + ") REFERENCES " + m[3] + "(id))"
	}
	return s
}

// follow has changes that are read from the log recorded before a test looks
// at the history itself.
func (x *h) follow(q string) {
	x.t.Helper()
	if x.tg.Engine == Postgres && strings.Contains(q, "kestiro_") && os.Getenv("KESTIRO_TEST_PG_METHOD") == "log" {
		if err := x.tg.catchUp(x.ctx); err != nil {
			x.t.Fatal(err)
		}
	}
}

func (x *h) exec(q string, args ...any) {
	x.t.Helper()
	x.follow(q)
	if _, err := x.tg.DB.ExecContext(x.ctx, x.tg.d.rebind(q), args...); err != nil {
		x.t.Fatalf("%s: %v", q, err)
	}
}

func (x *h) schema() {
	x.t.Helper()
	for _, s := range strings.Split(schemaSQL, ";") {
		if strings.TrimSpace(s) != "" {
			if _, ok := x.tg.d.(*mysqlDialect); ok {
				s = mySchema(s)
			}
			x.exec(s)
		}
	}
}

// seed creates customers 1..nc and orders 1..no (customer (i%nc)+1,
// status pending, total 1000+i cents) with one item each, and products.
func (x *h) seed(nc, no, np int) {
	x.t.Helper()
	tx, err := x.tg.DB.BeginTx(x.ctx, nil)
	if err != nil {
		x.t.Fatal(err)
	}
	ex := func(q string, args ...any) {
		if _, err := tx.ExecContext(x.ctx, x.tg.d.rebind(q), args...); err != nil {
			x.t.Fatalf("%s: %v", q, err)
		}
	}
	for i := 1; i <= nc; i++ {
		ex(`INSERT INTO customers(id, email, name, tier) VALUES (?,?,?,?)`, i, fmt.Sprintf("c%d@example.com", i), fmt.Sprintf("Customer %d", i), "basic")
	}
	for i := 1; i <= no; i++ {
		ex(`INSERT INTO orders(id, customer_id, status, total_cents, currency, note) VALUES (?,?,?,?,?,?)`, i, (i%nc)+1, "pending", 1000+i, "USD", "")
		ex(`INSERT INTO order_items(id, order_id, sku, qty) VALUES (?,?,?,?)`, i, i, fmt.Sprintf("sku-%d", i%7), 1)
	}
	for i := 1; i <= np; i++ {
		ex(`INSERT INTO products(id, sku, stock, price_cents) VALUES (?,?,?,?)`, i, fmt.Sprintf("p-%d", i), 10, 500+i)
	}
	if err := tx.Commit(); err != nil {
		x.t.Fatal(err)
	}
}

func (x *h) capture(s *Settings) *CaptureReport {
	x.t.Helper()
	rep, err := x.tg.Capture(x.ctx, CaptureOptions{Settings: s, Method: pgMethod(x)})
	if err != nil {
		x.t.Fatal(err)
	}
	return rep
}

type stmt struct {
	q    string
	args []any
}

func st(q string, args ...any) stmt { return stmt{q, args} }

// agent runs statements in one transaction attributed to session.
func (x *h) agent(session string, stmts ...stmt) {
	x.t.Helper()
	tx, err := x.tg.BeginAttributed(x.ctx, Attribution{SessionID: session, Actor: ActorAgent})
	if err != nil {
		x.t.Fatal(err)
	}
	for _, s := range stmts {
		if _, err := tx.ExecContext(x.ctx, x.tg.d.rebind(s.q), s.args...); err != nil {
			tx.Rollback()
			x.t.Fatalf("%s: %v", s.q, err)
		}
	}
	if err := tx.Commit(); err != nil {
		x.t.Fatal(err)
	}
}

// dump renders a table's rows in id order.
func (x *h) dump(table string) string {
	x.t.Helper()
	rows, err := x.tg.DB.QueryContext(x.ctx, `SELECT * FROM `+table+` ORDER BY id`)
	if err != nil {
		x.t.Fatal(err)
	}
	defer rows.Close()
	cols, _ := rows.Columns()
	var b strings.Builder
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			x.t.Fatal(err)
		}
		for i, v := range vals {
			if bs, ok := v.([]byte); ok {
				v = string(bs)
			}
			fmt.Fprintf(&b, "%s=%v|", cols[i], v)
		}
		b.WriteByte('\n')
	}
	return b.String()
}

// dumpAll renders every application table.
func (x *h) dumpAll() string {
	var parts []string
	for _, tb := range []string{"customers", "orders", "order_items", "products", "ledger", "notes"} {
		parts = append(parts, tb+":\n"+x.dump(tb))
	}
	return strings.Join(parts, "\n")
}

func (x *h) scalar(q string, args ...any) int64 {
	x.t.Helper()
	x.follow(q)
	var n int64
	if err := x.tg.DB.QueryRowContext(x.ctx, x.tg.d.rebind(q), args...).Scan(&n); err != nil {
		x.t.Fatalf("%s: %v", q, err)
	}
	return n
}

func (x *h) text(q string, args ...any) string {
	x.t.Helper()
	x.follow(q)
	var s sql.NullString
	if err := x.tg.DB.QueryRowContext(x.ctx, x.tg.d.rebind(q), args...).Scan(&s); err != nil {
		x.t.Fatalf("%s: %v", q, err)
	}
	return s.String
}

func (x *h) preview(sessions []string, res map[string]Resolution) *Plan {
	x.t.Helper()
	p, err := x.tg.Preview(x.ctx, sessions, PlanOptions{Resolutions: res})
	if err != nil {
		x.t.Fatal(err)
	}
	return p
}

// apply previews and applies with approval, then checks that the database
// holds exactly what the plan showed (REC-004).
func (x *h) apply(sessions []string, res map[string]Resolution) (*Plan, *Recovery) {
	x.t.Helper()
	p := x.preview(sessions, res)
	rec, err := x.tg.Apply(x.ctx, sessions, ApplyOptions{Digest: p.Digest, ApprovedBy: "owner", Resolutions: res, Agent: "billing-bot"})
	if err != nil {
		x.t.Fatalf("apply: %v", err)
	}
	if rec.Status != StatusVerified {
		x.t.Fatalf("status %s", rec.Status)
	}
	x.assertMatches(p)
	return p, rec
}

// assertMatches checks every step's Result against the database now.
func (x *h) assertMatches(p *Plan) {
	x.t.Helper()
	// The engine reads with fixed settings (time zone and friends).
	tx, err := x.tg.d.begin(x.ctx, x.tg.DB, 0, true)
	if err != nil {
		x.t.Fatal(err)
	}
	defer tx.Rollback()
	sc := newSchemaCache(x.tg.d, tx)
	for _, s := range p.Steps {
		tbl, err := sc.get(x.ctx, s.Table)
		if err != nil {
			x.t.Fatal(err)
		}
		got, err := x.tg.d.readRow(x.ctx, tx, tbl, s.Key, false)
		if err != nil {
			x.t.Fatal(err)
		}
		if !rowsMatch(tbl, got, s.Result) {
			x.t.Fatalf("%s after apply = %v, plan showed %v (%v)", s.Ref, got, s.Result, changedFields(writableOnly(tbl, got), writableOnly(tbl, s.Result)))
		}
	}
}

func kinds(p *Plan) map[StepKind]int {
	m := map[StepKind]int{}
	for _, s := range p.Steps {
		m[s.Kind]++
	}
	return m
}

func stepByRef(t *testing.T, p *Plan, ref string) Step {
	t.Helper()
	for _, s := range p.Steps {
		if s.Ref == ref {
			return s
		}
	}
	var refs []string
	for _, s := range p.Steps {
		refs = append(refs, s.Ref)
	}
	sort.Strings(refs)
	t.Fatalf("no step %s in %v", ref, refs)
	return Step{}
}
