// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package dbproxy

import (
	"reflect"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/guard/policy"
)

// TestInspectReadsThatCallFunctions: a read that calls a function not known
// to be read-only is a write; known read-only functions, type modifiers and
// alias column lists keep it a read.
func TestInspectReadsThatCallFunctions(t *testing.T) {
	tests := []struct {
		q     string
		op    string
		class Class
		funcs []string
	}{
		{"SELECT refund_order(42)", "select", ClassWrite, []string{"refund_order"}},
		{"select nextval('orders_id_seq')", "select", ClassWrite, []string{"nextval"}},
		{"SELECT pg_terminate_backend(123)", "select", ClassWrite, []string{"pg_terminate_backend"}},
		{"SELECT public.do_refund(1), lower('A')", "select", ClassWrite, []string{"public.do_refund"}},
		{`SELECT "MyFunc"(1)`, "select", ClassWrite, []string{"MyFunc"}},
		// A quoted name keeps its case: "Lower" is not the built-in lower,
		// and a quoted schema other than pg_catalog is not pg_catalog.
		{`SELECT "Lower"(name) FROM users`, "select", ClassWrite, []string{"Lower"}},
		{`SELECT "PG_CATALOG".lower('A')`, "select", ClassWrite, []string{"PG_CATALOG.lower"}},
		{`SELECT "lower"(name), "pg_catalog"."count"(*) FROM users`, "select", ClassRead, nil},
		{"SELECT * FROM my_report(2026)", "select", ClassWrite, []string{"my_report"}},
		{"WITH r AS (SELECT refund_order(1)) SELECT * FROM r", "select", ClassWrite, []string{"refund_order"}},
		{"EXPLAIN ANALYZE SELECT refund_order(1)", "select", ClassWrite, []string{"refund_order"}},
		{"COPY (SELECT refund_order(1)) TO STDOUT", "copy", ClassWrite, []string{"refund_order"}},
		{"SELECT set_config('search_path', 'x', false)", "select", ClassWrite, []string{"set_config"}},
		// Reads.
		{"SELECT count(*), max(total), coalesce(note, '') FROM orders WHERE id = $1", "select", ClassRead, nil},
		{"SELECT lower(name), now(), date_trunc('day', created_at) FROM users", "select", ClassRead, nil},
		{"SELECT pg_catalog.lower('A')", "select", ClassRead, nil},
		{"SELECT * FROM generate_series(1, 3) AS g(x)", "select", ClassRead, nil},
		{"SELECT * FROM generate_series(1, 3) g(x)", "select", ClassRead, nil},
		{"SELECT x::numeric(10,2), CAST(y AS varchar(10)) FROM t", "select", ClassRead, nil},
		{"SELECT left(name, 3), right(name, 2) FROM users", "select", ClassRead, nil},
		{"SELECT * FROM orders WHERE id IN (1, 2) AND EXISTS (SELECT 1 FROM t WHERE a = ANY (ARRAY[1]))", "select", ClassRead, nil},
		{"SELECT count(*) FILTER (WHERE paid) OVER (PARTITION BY c) FROM t", "select", ClassRead, nil},
		{"SELECT a FROM t1 JOIN t2 USING (id) WHERE (a > 1)", "select", ClassRead, nil},
		{"SELECT current_setting('kestiro.session_id')", "select", ClassRead, nil},
		{"EXPLAIN SELECT refund_order(1)", "explain", ClassRead, nil},
		// WITH column lists are not calls; a column definition list after a
		// function does not hide the call.
		{"WITH t(a) AS (SELECT 1) SELECT * FROM t", "select", ClassRead, nil},
		{"WITH RECURSIVE t(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM t WHERE n < 3) SELECT * FROM t", "select", ClassRead, nil},
		{"WITH a(x) AS MATERIALIZED (SELECT 1), b(y) AS (VALUES (2)) SELECT * FROM a, b", "select", ClassRead, nil},
		{"WITH a(x) AS (SELECT refund_order(1)) SELECT * FROM a", "select", ClassWrite, []string{"refund_order"}},
		{"SELECT * FROM orders, refund_all(id) AS (n int)", "select", ClassWrite, []string{"refund_all"}},
	}
	for _, tt := range tests {
		t.Run(tt.q, func(t *testing.T) {
			s := Inspect(tt.q)
			if s.Op != tt.op || s.Class != tt.class || !reflect.DeepEqual(s.Functions, tt.funcs) {
				t.Fatalf("Inspect(%q) = op %s class %s functions %q; want %s %s %q", tt.q, s.Op, s.Class, s.Functions, tt.op, tt.class, tt.funcs)
			}
		})
	}
	// A batch is judged by the statement that writes.
	if s := Inspect("SELECT 1; SELECT refund_order(42)"); s.Class != ClassWrite {
		t.Fatalf("batch: %+v", s)
	}
}

// TestInspectKestiroSettings: setting or clearing a kestiro.* setting is
// marked, however it is written.
func TestInspectKestiroSettings(t *testing.T) {
	sets := []string{
		"SET kestiro.session_id = 'sess_other'",
		"SET LOCAL kestiro.actor TO 'ana'",
		`set session "kestiro.session_id" = 'x'`,
		"SET Kestiro.Session_ID = 'x'",
		"RESET kestiro.session_id",
		"SELECT set_config('kestiro.session_id', 'x', true)",
		"SELECT pg_catalog.set_config(E'kestiro.actor', 'x', false)",
		"SELECT set_config($1, 'x', true)",
		"UPDATE t SET a = set_config('kestiro.actor', 'x', true)",
		"PREPARE p AS SELECT set_config('kestiro.session_id', $1, true)",
		// Updating the pg_settings view is SET by another name.
		"UPDATE pg_settings SET setting = 'sess_other' WHERE name = 'kestiro.session_id'",
		"update only pg_catalog.pg_settings set setting = $1 where name = $2",
		`WITH u AS (UPDATE "pg_settings" SET setting = 'x' WHERE name = 'kestiro.actor' RETURNING 1) SELECT * FROM u`,
		// The server builds these names differently from how they read here.
		"SELECT set_config('kestiro' || '.actor', 'x', false)",
		"SELECT set_config(E'kestiro\\x2eactor', 'x', false)",
		"SELECT set_config('kes'\n'tiro.actor', 'x', false)",
		"SELECT set_config('kestiro.actor'::text, 'x', false)",
		// The log that changes may be read from.
		"SELECT pg_logical_emit_message(true, 'kestiro', 'x')",
		"SELECT pg_logical_emit_message((1 = 1), 'kestiro', 'x')",
		"SELECT pg_catalog.pg_logical_emit_message($1, $2, 'x')",
		"SELECT pg_logical_emit_message(coalesce(true, 'app'), 'kestiro', 'x')",
		"SELECT pg_drop_replication_slot('kestiro_1')",
		"SELECT pg_drop_replication_slot(slot_name) FROM pg_replication_slots",
		"SELECT pg_replication_slot_advance('kestiro_1', '0/0')",
		"SELECT * FROM pg_logical_slot_get_changes('kestiro_1', NULL, NULL)",
		"DROP PUBLICATION kestiro_changes",
		// Work done with triggers switched off is missing from the history.
		"SET session_replication_role = replica",
		"set local Session_Replication_Role to 'replica'",
		"RESET session_replication_role",
		"SELECT set_config('session_replication_role', 'replica', true)",
		"ALTER ROLE app SET session_replication_role = replica",
		`ALTER DATABASE shop SET "session_replication_role" = 'replica'`,
		"ALTER SYSTEM SET session_replication_role = replica",
		"ALTER ROLE app SET kestiro.session_id = 'sess_other'",
		"DELETE FROM pg_trigger WHERE tgname LIKE 'kes%'",
		"UPDATE ONLY pg_catalog.pg_trigger SET tgenabled = 'D'",
		"INSERT INTO pg_catalog.pg_db_role_setting VALUES (0, 1, '{}')",
		"WITH d AS (DELETE FROM pg_event_trigger RETURNING 1) SELECT * FROM d",
		// The same inside a code block.
		"DO $$BEGIN PERFORM set_config('kestiro.session_id', '', true); DELETE FROM orders; END$$",
		"DO $x$BEGIN PERFORM set_config('kes' || 'tiro.session_id', '', true); END$x$",
		"DO 'BEGIN SET LOCAL kestiro.session_id = ''''; END'",
		"DO LANGUAGE plpgsql $$BEGIN SET session_replication_role = replica; END$$",
		"CREATE FUNCTION f() RETURNS void LANGUAGE sql AS $$SELECT set_config('kestiro.actor', 'human', true)$$",
		"SELECT kestiro_tag('x', 'human')",
	}
	for _, q := range sets {
		if s := Inspect(q); !s.SetsKestiro {
			t.Errorf("%q: not marked", q)
		}
	}
	for _, q := range []string{"SET search_path = app", "RESET search_path", "SELECT set_config('search_path', 'app', false)",
		"SELECT set_config('search_path'::text, 'app', false)",
		"SELECT pg_logical_emit_message(true, 'app', 'kestiro')", "SELECT pg_drop_replication_slot('mine')",
		"SELECT current_setting('kestiro.session_id')", "SELECT 'kestiro.session_id'",
		"SELECT name, setting FROM pg_settings", "UPDATE app_settings SET v = 1", `UPDATE "PG_SETTINGS" SET v = 1`,
		"SELECT count(*) FROM pg_trigger", "UPDATE orders SET note = 'session_replication_role'", "SHOW session_replication_role",
		"DO $$BEGIN PERFORM set_config('search_path', 'app', true); UPDATE orders SET paid = true WHERE id = 1; END$$",
		"ALTER ROLE app SET search_path = app", "ALTER TABLE kes.tiro ADD COLUMN a int"} {
		if s := Inspect(q); s.SetsKestiro || s.ResetsAll {
			t.Errorf("%q: marked", q)
		}
	}
	if s := Inspect("RESET ALL"); !s.ResetsAll || s.SetsKestiro {
		t.Fatalf("RESET ALL: %+v", s)
	}
}

// TestBuiltinRulesHoldCodeBlocks: DO blocks, CALL and direct function calls
// are held for approval like schema changes.
func TestBuiltinRulesHoldCodeBlocks(t *testing.T) {
	b, err := BuiltinRules()
	if err != nil {
		t.Fatal(err)
	}
	set := policy.NewSet(b)
	for _, q := range []string{"DO $$ BEGIN DELETE FROM orders; END $$", "CALL archive_orders(2025)"} {
		s := Inspect(q)
		f := &policy.Facts{Tool: "sql." + s.Op, Kind: policy.KindWrite, HasSQL: true, SQLOp: s.Op, Args: map[string]any{"op": s.Op}}
		if d := set.Evaluate(f); d.Action != policy.RequireApproval || d.Deciding.RuleID != RuleCodeBlock {
			t.Fatalf("%s: %+v", q, d)
		}
	}
	f := &policy.Facts{Tool: "sql.function_call", Kind: policy.KindWrite, HasSQL: true, SQLOp: "function_call"}
	if d := set.Evaluate(f); d.Action != policy.RequireApproval {
		t.Fatalf("fast-path function call: %+v", d)
	}
}

// writesNeedApprovalPolicy declares plain SELECTs as reads, so only reads
// that Kestiro judges as writes are held.
const writesNeedApprovalPolicy = `version: 1
mode: enforce
defaults:
  read: allow
  write: require_approval
tools:
  sql.select:
    kind: read
`

const monitorOnlyPolicy = `version: 1
mode: monitor
defaults:
  read: allow
  write: allow
`

// TestREQ_GRD017_DoAndCallHeldForApproval: DO blocks and CALL wait for a
// person and never reach the database first.
func TestREQ_GRD017_DoAndCallHeldForApproval(t *testing.T) {
	env := newEnv(t, enforcePolicy, true, nil)
	cl := env.client(nil)
	for _, q := range []string{"DO $$ BEGIN UPDATE orders SET paid = true; END $$", "CALL archive_orders(2025)"} {
		r := cl.query(q)
		if r.err == nil || r.err['C'] != codePending || !strings.Contains(r.err['M'], "runs code inside the database") {
			t.Fatalf("%s: %+v, want held", q, r)
		}
		if _, ok := env.pg.ran("^" + strings.Fields(q)[0]); ok {
			t.Fatalf("%s reached the database", q)
		}
	}
}

// TestREQ_GRD017_SelectCallingFunctionJudgedAsWrite: with writes needing
// approval, a SELECT that calls an unknown function is held; a plain read
// passes.
func TestREQ_GRD017_SelectCallingFunctionJudgedAsWrite(t *testing.T) {
	env := newEnv(t, writesNeedApprovalPolicy, true, nil)
	cl := env.client(nil)
	if r := cl.query("SELECT count(*) FROM orders"); r.err != nil {
		t.Fatalf("plain read refused: %+v", r)
	}
	r := cl.query("SELECT refund_order(42)")
	if r.err == nil || r.err['C'] != codePending {
		t.Fatalf("SELECT calling a function: %+v, want held", r)
	}
	if _, ok := env.pg.ran(`refund_order`); ok {
		t.Fatal("the held SELECT reached the database")
	}
	recs := env.callRecords(2)
	found := false
	for _, rec := range recs {
		if strings.Contains(string(rec.Args), "refund_order") && strings.Contains(string(rec.Args), `"functions"`) {
			found = true
		}
	}
	if !found {
		t.Fatal("the record does not name the function")
	}
}

// TestREQ_GRD017_ClientCannotSetKestiroSettings: SET, RESET and set_config
// of kestiro.* are refused in enforce and in monitor mode, over both
// protocols, and RESET ALL inside a transaction too.
func TestREQ_GRD017_ClientCannotSetKestiroSettings(t *testing.T) {
	for _, pol := range []string{enforcePolicy, monitorOnlyPolicy} {
		env := newEnv(t, pol, pol == enforcePolicy, nil)
		cl := env.client(nil)
		for _, q := range []string{"SET kestiro.session_id = 'sess_forged'", "SET LOCAL kestiro.actor = 'ana'", "RESET kestiro.session_id",
			"SELECT set_config('kestiro.session_id', 'sess_forged', false)",
			"UPDATE pg_settings SET setting = 'sess_forged' WHERE name = 'kestiro.session_id'"} {
			r := cl.query(q)
			if r.err == nil || r.err['C'] != codeRefused || !strings.Contains(r.err['M'], "kestiro.*") || r.status != 'I' {
				t.Fatalf("%s (%s mode): %+v, want refused", q, strings.Fields(pol)[3], r)
			}
		}
		if r := cl.prepared("p1", "SELECT set_config($1, $2, true)", "kestiro.session_id", "sess_forged"); r.err == nil || r.err['C'] != codeRefused {
			t.Fatalf("extended set_config: %+v", r)
		}
		if _, ok := env.pg.ran(`(?i)kestiro\.|set_config|pg_settings`); ok {
			t.Fatal("a forged setting reached the database")
		}
		// RESET ALL is fine outside a transaction, refused inside one.
		if r := cl.query("RESET ALL"); r.err != nil {
			t.Fatalf("RESET ALL outside a transaction: %+v", r)
		}
		if r := cl.query("BEGIN"); r.err != nil {
			t.Fatal(r.err)
		}
		if r := cl.query("RESET ALL"); r.err == nil || r.err['C'] != codeRefused {
			t.Fatalf("RESET ALL inside a transaction: %+v", r)
		}
		cl.query("ROLLBACK")
		// A batch runs in a tagged transaction (the proxy's or its own), so
		// RESET ALL in a batch would clear the tag for the statements after
		// it.
		for _, q := range []string{"UPDATE orders SET note = 'a' WHERE id = 1; RESET ALL; DELETE FROM orders WHERE id = 2",
			"BEGIN; RESET ALL; DELETE FROM orders WHERE id = 2; COMMIT"} {
			if r := cl.query(q); r.err == nil || r.err['C'] != codeRefused || r.status != 'I' {
				t.Fatalf("%s: %+v, want refused", q, r)
			}
		}
		if _, ok := env.pg.ran(`(?i)reset all;\s*delete`); ok {
			t.Fatal("RESET ALL in a batch reached the database")
		}
		// Ordinary settings still pass.
		if r := cl.query("SET search_path = app"); r.err != nil {
			t.Fatalf("SET search_path: %+v", r)
		}
	}
}

func TestSearchPathChangeDistrustsUnqualifiedFunctions(t *testing.T) {
	if s := Inspect("SET search_path = evil, public"); !s.SetsSearchPath {
		t.Fatalf("SET search_path not marked: %+v", s)
	}
	if s := Inspect("RESET ALL"); !s.SetsSearchPath {
		t.Fatalf("RESET ALL not marked: %+v", s)
	}
	if s := Inspect("SELECT current_setting('search_path')"); s.SetsSearchPath {
		t.Fatalf("reading search_path marked as a change: %+v", s)
	}
	read := Inspect("SELECT lower(name) FROM users")
	if read.Class != ClassRead {
		t.Fatalf("before a path change lower() should stay a read: %+v", read)
	}
	got := distrustUnqualifiedReads(read)
	if got.Class != ClassWrite {
		t.Fatalf("after a path change lower() must be a write: %+v", got)
	}
	safe := distrustUnqualifiedReads(Inspect("SELECT pg_catalog.lower(name) FROM users"))
	if safe.Class != ClassRead {
		t.Fatalf("pg_catalog.lower stays a read: %+v", safe)
	}
	ss := applyPathShift(Split("SET search_path = evil; SELECT lower('A')"), false)
	if len(ss) != 2 || ss[1].Class != ClassWrite {
		t.Fatalf("same-batch SELECT after SET: %+v", ss)
	}
}

// A temporary table in a batch must not stand for a lasting change next to
// it: the policy is asked about the lasting one.
func TestREQ_GRD017_ScratchTableDoesNotHideALastingOne(t *testing.T) {
	for _, q := range []string{
		"CREATE TEMP TABLE a(x int); CREATE TABLE b(x int)",
		"CREATE TABLE b(x int); CREATE TEMP TABLE a(x int)",
	} {
		ss := Split(q)
		judge := ss[0]
		for _, s := range ss {
			if Riskier(s, judge) {
				judge = s
			}
		}
		if judge.Temporary {
			t.Errorf("judged by the scratch table: %s", q)
		}
	}
}
