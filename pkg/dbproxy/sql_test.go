// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package dbproxy

import (
	"reflect"
	"testing"

	"github.com/codefreex/kestiro/pkg/guard/policy"
)

func TestSplit(t *testing.T) {
	tests := []struct {
		name string
		q    string
		want []string
	}{
		{"single", "SELECT 1", []string{"SELECT 1"}},
		{"trailing semicolon", "SELECT 1;", []string{"SELECT 1"}},
		{"two", "BEGIN; UPDATE t SET a=1 WHERE id=2; COMMIT", []string{"BEGIN", "UPDATE t SET a=1 WHERE id=2", "COMMIT"}},
		{"empty statements skipped", ";; SELECT 1 ;;", []string{"SELECT 1"}},
		{"semicolon in string", "SELECT 'a;b'; SELECT 2", []string{"SELECT 'a;b'", "SELECT 2"}},
		{"doubled quote", "SELECT 'it''s;'; SELECT 2", []string{"SELECT 'it''s;'", "SELECT 2"}},
		{"escape string", `SELECT E'a\';b'; SELECT 2`, []string{`SELECT E'a\';b'`, "SELECT 2"}},
		{"dollar quote", "DO $$ BEGIN PERFORM 1; END $$; SELECT 2", []string{"DO $$ BEGIN PERFORM 1; END $$", "SELECT 2"}},
		{"tagged dollar quote", "CREATE FUNCTION f() RETURNS int AS $fn$ SELECT 1; $fn$ LANGUAGE sql; SELECT 2",
			[]string{"CREATE FUNCTION f() RETURNS int AS $fn$ SELECT 1; $fn$ LANGUAGE sql", "SELECT 2"}},
		{"line comment", "SELECT 1 -- ; not a split\n; SELECT 2", []string{"SELECT 1", "SELECT 2"}},
		{"block comment nested", "SELECT /* a /* ; */ ; */ 1; SELECT 2", []string{"SELECT /* a /* ; */ ; */ 1", "SELECT 2"}},
		{"comment only skipped", "-- nothing here\n", nil},
		{"quoted identifier", `SELECT "a;b" FROM t; SELECT 2`, []string{`SELECT "a;b" FROM t`, "SELECT 2"}},
		{"begin atomic", "CREATE FUNCTION f() RETURNS int LANGUAGE sql BEGIN ATOMIC SELECT 1; SELECT CASE WHEN true THEN 1 END; END; SELECT 3",
			[]string{"CREATE FUNCTION f() RETURNS int LANGUAGE sql BEGIN ATOMIC SELECT 1; SELECT CASE WHEN true THEN 1 END; END", "SELECT 3"}},
		{"parameter", "SELECT $1; SELECT $2", []string{"SELECT $1", "SELECT $2"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got []string
			for _, s := range Split(tt.q) {
				got = append(got, s.Text)
				if tt.q[s.Start:s.End] != s.Text {
					t.Fatalf("offsets do not match text")
				}
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("Split(%q) = %q, want %q", tt.q, got, tt.want)
			}
		})
	}
}

func TestInspect(t *testing.T) {
	tests := []struct {
		q        string
		op       string
		class    Class
		hasWhere bool
		tables   []string
		temp     bool
	}{
		{"SELECT * FROM users", "select", ClassRead, false, nil, false},
		{"select count(*) from orders where id = 3", "select", ClassRead, false, nil, false},
		{"DELETE FROM orders", "delete", ClassWrite, false, []string{"orders"}, false},
		{"delete from public.orders where id = 1", "delete", ClassWrite, true, []string{"public.orders"}, false},
		{"DELETE FROM ONLY \"Orders\" WHERE id IN (SELECT id FROM x)", "delete", ClassWrite, true, []string{"Orders"}, false},
		{"DELETE FROM orders USING x", "delete", ClassWrite, false, []string{"orders"}, false},
		{"UPDATE accounts SET balance = 0", "update", ClassWrite, false, []string{"accounts"}, false},
		{"UPDATE accounts SET balance = (SELECT 1 WHERE true)", "update", ClassWrite, false, []string{"accounts"}, false},
		{"update accounts set balance = 0 where id = $1", "update", ClassWrite, true, []string{"accounts"}, false},
		{"INSERT INTO logs(a) VALUES (1)", "insert", ClassWrite, false, []string{"logs"}, false},
		{"MERGE INTO t USING s ON t.id = s.id WHEN MATCHED THEN DELETE", "merge", ClassWrite, true, []string{"t"}, false},
		{"TRUNCATE TABLE a, b CASCADE", "truncate", ClassSchema, false, []string{"a", "b"}, false},
		{"DROP TABLE IF EXISTS users", "drop", ClassSchema, false, []string{"users"}, false},
		{"ALTER TABLE users ADD COLUMN x int", "alter", ClassSchema, false, []string{"users"}, false},
		{"CREATE TABLE t (id int)", "create", ClassSchema, false, []string{"t"}, false},
		{"CREATE TEMP TABLE scratch (id int)", "create", ClassSchema, false, []string{"scratch"}, true},
		{"CREATE INDEX CONCURRENTLY i ON orders (id)", "create", ClassSchema, false, []string{"orders"}, false},
		{"SELECT * INTO backup FROM orders", "create", ClassSchema, false, []string{"backup"}, false},
		{"GRANT ALL ON t TO bob", "grant", ClassSchema, false, nil, false},
		{"WITH d AS (DELETE FROM orders RETURNING *) SELECT count(*) FROM d", "delete", ClassWrite, false, []string{"orders"}, false},
		{"WITH d AS (DELETE FROM orders WHERE id = 1 RETURNING *) SELECT * FROM d", "delete", ClassWrite, true, []string{"orders"}, false},
		{"WITH x AS (SELECT 1) SELECT * FROM x", "select", ClassRead, false, nil, false},
		{"WITH x AS (SELECT 1) UPDATE t SET a = 1 FROM x", "update", ClassWrite, false, []string{"t"}, false},
		{"(SELECT 1) UNION (SELECT 2)", "select", ClassRead, false, nil, false},
		{"EXPLAIN DELETE FROM orders", "explain", ClassRead, false, nil, false},
		{"EXPLAIN ANALYZE DELETE FROM orders", "delete", ClassWrite, false, []string{"orders"}, false},
		{"EXPLAIN (ANALYZE, FORMAT JSON) UPDATE t SET a = 1", "update", ClassWrite, false, []string{"t"}, false},
		{"COPY orders FROM STDIN", "copy", ClassWrite, false, []string{"orders"}, false},
		{"COPY orders TO STDOUT", "copy", ClassRead, false, []string{"orders"}, false},
		// Programs and files on the database server need a person.
		{"COPY (SELECT 1) TO PROGRAM 'sh'", "admin", ClassSchema, false, nil, false},
		{"COPY orders FROM PROGRAM 'sh'", "admin", ClassSchema, false, []string{"orders"}, false},
		{"copy orders (id) from '/etc/passwd'", "admin", ClassSchema, false, []string{"orders"}, false},
		{"BEGIN", "begin", ClassTransaction, false, nil, false},
		{"START TRANSACTION ISOLATION LEVEL SERIALIZABLE", "begin", ClassTransaction, false, nil, false},
		{"COMMIT", "commit", ClassTransaction, false, nil, false},
		{"END", "commit", ClassTransaction, false, nil, false},
		{"ROLLBACK TO SAVEPOINT a", "rollback", ClassTransaction, false, nil, false},
		{"SET search_path = x", "set", ClassSession, false, nil, false},
		{"SHOW server_version", "show", ClassRead, false, nil, false},
		{"VACUUM orders", "vacuum", ClassWrite, false, nil, false},
		{"CALL do_things()", "call", ClassWrite, false, nil, false},
		{"frobnicate everything", "other", ClassWrite, false, nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.q, func(t *testing.T) {
			s := Inspect(tt.q)
			if s.Op != tt.op || s.Class != tt.class || s.HasWhere != tt.hasWhere || s.Temporary != tt.temp {
				t.Fatalf("Inspect(%q) = op %s class %s where %v temp %v; want %s %s %v %v", tt.q, s.Op, s.Class, s.HasWhere, s.Temporary,
					tt.op, tt.class, tt.hasWhere, tt.temp)
			}
			if !reflect.DeepEqual(s.Tables, tt.tables) {
				t.Fatalf("Inspect(%q).Tables = %q, want %q", tt.q, s.Tables, tt.tables)
			}
		})
	}
}

func TestInspectBatchJudgedByRiskiest(t *testing.T) {
	s := Inspect("SELECT 1; DELETE FROM a WHERE id = 1; DELETE FROM b; UPDATE c SET x = 1")
	if s.Op != "delete" || s.HasWhere || s.Tables[0] != "b" {
		t.Fatalf("got %+v, want the DELETE without WHERE", s)
	}
}

func TestMaskStatement(t *testing.T) {
	tests := []struct{ in, want string }{
		{"CREATE ROLE bob PASSWORD 'hunter2'", "CREATE ROLE bob PASSWORD '[hidden]'"},
		{"alter user bob with password 'it''s secret' valid until 'x'", "alter user bob with password '[hidden]' valid until 'x'"},
		{"SELECT 'password'", "SELECT 'password'"},
	}
	for _, tt := range tests {
		if got := MaskStatement(tt.in); got != tt.want {
			t.Errorf("MaskStatement(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestPlanRows(t *testing.T) {
	const scan = `{"Node Type": "Seq Scan", "Parent Relationship": "Outer", "Plan Rows": 5000}`
	tests := []struct {
		in   string
		want int64
	}{
		{`[{"Plan": {"Node Type": "ModifyTable", "Plan Rows": 0, "Plans": [{"Node Type": "Seq Scan", "Plan Rows": 5000}]}}]`, 5000},
		{`[{"Plan": {"Node Type": "Seq Scan", "Plan Rows": 12}}]`, 12},
		{`not json`, rowsUnknown},
		{`[]`, rowsUnknown},
		// WITH x AS (DELETE FROM orders) SELECT 1
		{`[{"Plan": {"Node Type": "Result", "Plan Rows": 1, "Plans": [{"Node Type": "ModifyTable", "Parent Relationship": "InitPlan", "Plan Rows": 0, "Plans": [` + scan + `]}]}}]`, 5000},
		// Two inputs add up; a subquery that only looks something up does not count.
		{`[{"Plan": {"Node Type": "ModifyTable", "Plan Rows": 0, "Plans": [` + scan + `, ` + scan + `, {"Node Type": "Aggregate", "Parent Relationship": "InitPlan", "Plan Rows": 90000}]}}]`, 10000},
		// A rule on the table made two statements out of one.
		{`[{"Plan": {"Node Type": "ModifyTable", "Plan Rows": 0, "Plans": []}}, {"Plan": {"Node Type": "ModifyTable", "Plan Rows": 0, "Plans": [` + scan + `]}}]`, 5000},
	}
	for _, tt := range tests {
		if got := planRows([]byte(tt.in)); got != tt.want {
			t.Errorf("planRows(%s) = %d, want %d", tt.in, got, tt.want)
		}
	}
}

func TestPlannedRowsMySQL(t *testing.T) {
	columns := func(names ...string) (out []myColumn) {
		for _, n := range names {
			out = append(out, myColumn{name: n})
		}
		return out
	}
	table := columns("id", "table", "rows", "filtered", "Extra")
	tests := []struct {
		name string
		in   myReader
		want int64
	}{
		{"one table", myReader{cols: table, rows: [][]string{{"1", "o", "200", "33.33", ""}}}, 67},
		{"a join multiplies", myReader{cols: table, rows: [][]string{{"1", "c", "10", "100.00", ""}, {"1", "o", "50", "100.00", ""}}}, 500},
		{"a subquery is a query of its own", myReader{cols: table, rows: [][]string{{"1", "o", "50", "100.00", ""}, {"2", "c", "300", "100.00", ""}}}, 300},
		{"nothing matches", myReader{cols: table, rows: [][]string{{"1", "", "", "", "Impossible WHERE"}}}, 0},
		{"every row, without a number", myReader{cols: table, rows: [][]string{{"1", "", "", "", "Deleting all rows"}}}, rowsUnknown},
		{"MySQL 9 shows a tree", myReader{cols: columns("EXPLAIN"), rows: [][]string{{"-> <not executable by iterator executor>"}}}, rowsUnknown},
	}
	for _, tt := range tests {
		if got := planned(tt.in); got != tt.want {
			t.Errorf("%s: %d, want %d", tt.name, got, tt.want)
		}
	}
}

func TestBuiltinRules(t *testing.T) {
	b, err := BuiltinRules()
	if err != nil {
		t.Fatal(err)
	}
	set := policy.NewSet(b)
	tests := []struct {
		name string
		q    string
		want policy.Action
	}{
		{"drop held", "DROP TABLE users", policy.RequireApproval},
		{"truncate held", "TRUNCATE orders", policy.RequireApproval},
		{"temp table passes", "CREATE TEMP TABLE x (a int)", policy.Allow},
		{"delete without where held", "DELETE FROM orders", policy.RequireApproval},
		{"update without where held", "UPDATE orders SET x = 1", policy.RequireApproval},
		{"delete with where passes", "DELETE FROM orders WHERE id = 1", policy.Allow},
		{"select passes", "SELECT * FROM orders", policy.Allow},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := Inspect(tt.q)
			f := &policy.Facts{Tool: "sql." + s.Op, Kind: policy.KindWrite, HasSQL: true, SQLOp: s.Op,
				Args: map[string]any{"has_where": s.HasWhere, "temporary": s.Temporary, "op": s.Op}}
			if got := set.Evaluate(f).Action; got != tt.want {
				t.Fatalf("%s: got %s, want %s", tt.q, got, tt.want)
			}
		})
	}
}

func TestLayerFollowsPolicyMode(t *testing.T) {
	if got := Layer(policy.NewSet()); got.Mode() != policy.Monitor || len(got.Layers) != 1 {
		t.Fatalf("no policy: got %d layers in %s mode", len(got.Layers), got.Mode())
	}
	enf := &policy.Compiled{Policy: &policy.Policy{Version: 1}, Mode: policy.Enforce, Source: "local"}
	got := Layer(policy.NewSet(enf))
	if len(got.Layers) != 2 || got.Layers[1].Mode != policy.Enforce {
		t.Fatalf("enforcing policy: built-in layer should enforce, got %+v", got.Layers)
	}
	mon := &policy.Compiled{Policy: &policy.Policy{Version: 1}, Mode: policy.Monitor, Source: "local"}
	if got := Layer(policy.NewSet(mon)); got.Layers[1].Mode != policy.Monitor {
		t.Fatalf("monitor policy: built-in layer should only watch")
	}
}
