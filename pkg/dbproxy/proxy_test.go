// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package dbproxy

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"net"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/gateway"
	"github.com/codefreex/kestiro/pkg/guard/killswitch"
	"github.com/codefreex/kestiro/pkg/guard/recorder"
)

var sessionRe = regexp.MustCompile(`^sess_|^[a-z]+_[0-9a-f]+`)

// callRecords waits until at least n calls are recorded (the record is
// written just after the client gets its results) and returns the records.
func (e *testEnv) callRecords(n int) []recorder.Record {
	e.t.Helper()
	var recs []recorder.Record
	waitFor(e.t, 3*time.Second, func() bool {
		ss, err := e.rt.Recorder.Sessions(context.Background(), recorder.Filter{})
		if err != nil || len(ss) == 0 {
			return false
		}
		recs, _ = e.rt.Recorder.Records(context.Background(), ss[0].ID)
		c := 0
		for _, r := range recs {
			if r.Kind == recorder.KindCall {
				c++
			}
		}
		return c >= n
	}, "recorded calls")
	return recs
}

// records returns the records of the proxy's session.
func (e *testEnv) records() []recorder.Record {
	e.t.Helper()
	ss, err := e.rt.Recorder.Sessions(context.Background(), recorder.Filter{})
	if err != nil || len(ss) == 0 {
		e.t.Fatalf("no recorded session: %v", err)
	}
	recs, err := e.rt.Recorder.Records(context.Background(), ss[0].ID)
	if err != nil {
		e.t.Fatal(err)
	}
	return recs
}

// links waits for n transaction links of a session (written just after the
// client gets its answer).
func (e *testEnv) linksOf(sid string, n int) []TxnLink {
	e.t.Helper()
	var ls []TxnLink
	waitFor(e.t, 3*time.Second, func() bool {
		ls, _ = e.links.BySession(context.Background(), sid)
		return len(ls) >= n
	}, "transaction links")
	return ls
}

func (e *testEnv) sessionID() string {
	e.t.Helper()
	ss, err := e.rt.Recorder.Sessions(context.Background(), recorder.Filter{})
	if err != nil || len(ss) == 0 {
		e.t.Fatalf("no recorded session: %v", err)
	}
	return ss[0].ID
}

func TestREQ_GRD017_ExplicitTransactionCarriesSessionID(t *testing.T) {
	env := newEnv(t, enforcePolicy, true, nil)
	cl := env.client(nil)
	if r := cl.query("BEGIN"); r.err != nil || !reflect.DeepEqual(r.tags, []string{"BEGIN"}) || r.status != 'T' {
		t.Fatalf("BEGIN: %+v", r)
	}
	if r := cl.query("UPDATE orders SET status = 'paid' WHERE id = 7"); r.err != nil || r.tags[0] != "UPDATE 3" {
		t.Fatalf("UPDATE: %+v", r)
	}
	if r := cl.query("COMMIT"); r.err != nil || r.status != 'I' {
		t.Fatalf("COMMIT: %+v", r)
	}
	sid := env.sessionID()
	rec, ok := env.pg.ran(`^UPDATE orders`)
	if !ok || rec.Session != sid || !rec.InTxn {
		t.Fatalf("UPDATE ran with session %q in txn %v, want %q", rec.Session, rec.InTxn, sid)
	}
	links := env.linksOf(sid, 1)
	var err error
	if len(links) != 1 || links[0].TxID == "" || links[0].Database != "postgres/shop" || links[0].Agent != "orders-bot" {
		t.Fatalf("transaction link: %+v %v", links, err)
	}
}

func TestREQ_GRD017_AutocommitChangeCarriesSessionID(t *testing.T) {
	env := newEnv(t, enforcePolicy, true, nil)
	cl := env.client(nil)
	r := cl.query("DELETE FROM sessions WHERE expires < now()")
	if r.err != nil || !reflect.DeepEqual(r.tags, []string{"DELETE 3"}) || r.status != 'I' {
		t.Fatalf("client saw %+v, want only DELETE 3 and an idle connection", r)
	}
	rec, ok := env.pg.ran(`^DELETE FROM sessions`)
	if !ok || rec.Session != env.sessionID() || !rec.InTxn {
		t.Fatalf("DELETE ran with session %q in txn %v", rec.Session, rec.InTxn)
	}
	if _, ok := env.pg.ran(`^COMMIT$`); !ok {
		t.Fatal("the proxy's transaction was not committed")
	}
	// Reads are not wrapped.
	if r := cl.query("SELECT * FROM orders"); r.err != nil || len(r.rows) != 2 {
		t.Fatalf("SELECT: %+v", r)
	}
	if rec, _ := env.pg.ran(`^SELECT \* FROM orders`); rec.InTxn {
		t.Fatal("a plain read was put in a transaction")
	}
}

func TestREQ_GRD017_QueryStringWithTransactionTagged(t *testing.T) {
	env := newEnv(t, enforcePolicy, true, nil)
	cl := env.client(nil)
	r := cl.query("BEGIN; INSERT INTO audit(a) VALUES (1); COMMIT")
	if r.err != nil || !reflect.DeepEqual(r.tags, []string{"BEGIN", "INSERT 0 1", "COMMIT"}) || len(r.rows) != 0 {
		t.Fatalf("client saw %+v, want exactly its own three results", r)
	}
	rec, ok := env.pg.ran(`^INSERT INTO audit`)
	if !ok || rec.Session != env.sessionID() {
		t.Fatalf("INSERT ran with session %q", rec.Session)
	}
	links := env.linksOf(env.sessionID(), 1)
	if len(links) != 1 {
		t.Fatalf("links: %+v", links)
	}
}

func TestREQ_GRD017_ExtendedProtocolTagged(t *testing.T) {
	env := newEnv(t, enforcePolicy, true, nil)
	cl := env.client(nil)
	if r := cl.prepared("", "BEGIN"); r.err != nil || r.status != 'T' {
		t.Fatalf("BEGIN: %+v", r)
	}
	if r := cl.prepared("s1", "UPDATE orders SET note = $1 WHERE id = $2", "hello", "9"); r.err != nil || r.tags[0] != "UPDATE 3" {
		t.Fatalf("UPDATE: %+v", r)
	}
	if r := cl.prepared("", "COMMIT"); r.err != nil || r.status != 'I' {
		t.Fatalf("COMMIT: %+v", r)
	}
	rec, ok := env.pg.ran(`^UPDATE orders SET note`)
	if !ok || rec.Session != env.sessionID() || !reflect.DeepEqual(rec.Params, []string{"hello", "9"}) {
		t.Fatalf("UPDATE ran as %+v", rec)
	}
	// Autocommit change with the extended protocol.
	if r := cl.prepared("", "DELETE FROM carts WHERE id = $1", "3"); r.err != nil || r.status != 'I' {
		t.Fatalf("DELETE: %+v", r)
	}
	if rec, _ := env.pg.ran(`^DELETE FROM carts`); rec.Session != env.sessionID() {
		t.Fatalf("autocommit DELETE ran without the session: %+v", rec)
	}
}

func TestREQ_GRD017_EveryStatementRecorded(t *testing.T) {
	env := newEnv(t, enforcePolicy, true, nil)
	cl := env.client(nil)
	cl.query("SELECT id FROM orders")
	cl.query("UPDATE orders SET a = 1 WHERE id = 2")
	cl.prepared("", "INSERT INTO logs(m) VALUES ($1)", "x")
	var tools []string
	for _, r := range env.callRecords(3) {
		if r.Kind == recorder.KindCall {
			tools = append(tools, r.Server+":"+r.Tool)
		}
	}
	want := []string{"postgres:sql.select", "postgres:sql.update", "postgres:sql.insert"}
	if !reflect.DeepEqual(tools, want) {
		t.Fatalf("recorded %q, want %q", tools, want)
	}
	rep, err := env.rt.Recorder.Verify(context.Background(), env.sessionID())
	if err != nil || !rep.OK {
		t.Fatalf("session chain does not verify: %+v %v", rep, err)
	}
}

func TestREQ_GRD017_ChangeEveryRowHeldForApproval(t *testing.T) {
	env := newEnv(t, enforcePolicy, true, nil)
	cl := env.client(nil)
	r := cl.query("DELETE FROM carts")
	if r.err == nil || r.err['C'] != codePending || r.status != 'I' {
		t.Fatalf("DELETE without WHERE: %+v, want a pending error", r)
	}
	if !strings.Contains(r.err['M'], "no WHERE clause") || !strings.Contains(r.err['M'], "kestiro guard approvals approve") {
		t.Fatalf("message %q does not explain what to do", r.err['M'])
	}
	if _, ok := env.pg.ran(`^DELETE FROM carts$`); ok {
		t.Fatal("the held statement reached the database")
	}
	list, err := env.rt.Approvals.List(context.Background(), approvals.Filter{Status: approvals.StatusPending})
	if err != nil || len(list) != 1 {
		t.Fatalf("pending approvals: %d %v", len(list), err)
	}
	if _, err := env.rt.Approvals.Decide(context.Background(), list[0].ID, approvals.Decision{Approve: true, By: "alice"}); err != nil {
		t.Fatal(err)
	}
	if r := cl.query("DELETE FROM carts"); r.err != nil || r.tags[0] != "DELETE 3" {
		t.Fatalf("after approval: %+v", r)
	}
	if _, ok := env.pg.ran(`^DELETE FROM carts$`); !ok {
		t.Fatal("approved statement did not run")
	}
}

func TestREQ_GRD017_SchemaChangeHeldForApproval(t *testing.T) {
	env := newEnv(t, enforcePolicy, true, nil)
	cl := env.client(nil)
	for _, q := range []string{"DROP TABLE customers", "TRUNCATE orders", "ALTER TABLE orders DROP COLUMN total"} {
		r := cl.query(q)
		if r.err == nil || r.err['C'] != codePending {
			t.Fatalf("%s: %+v, want held", q, r)
		}
		if _, ok := env.pg.ran("^" + regexp.QuoteMeta(q) + "$"); ok {
			t.Fatalf("%s reached the database", q)
		}
	}
	if r := cl.query("CREATE TEMP TABLE scratch (id int)"); r.err != nil {
		t.Fatalf("temporary table refused: %+v", r)
	}
}

func TestREQ_GRD017_RowEstimateFromExplain(t *testing.T) {
	env := newEnv(t, enforcePolicy, true, nil)
	env.pg.rows["orders"] = 5000
	env.pg.rows["carts"] = 4
	cl := env.client(nil)
	r := cl.query("DELETE FROM orders WHERE created < '2020-01-01'")
	if r.err == nil || r.err['C'] != codeRefused {
		t.Fatalf("big DELETE: %+v, want refused by the policy", r)
	}
	if r := cl.query("DELETE FROM carts WHERE created < '2020-01-01'"); r.err != nil {
		t.Fatalf("small DELETE: %+v", r)
	}
	var rows []int64
	for _, rec := range env.callRecords(2) {
		var a map[string]any
		_ = json.Unmarshal(rec.Args, &a)
		if v, ok := a["rows_estimate"].(float64); ok {
			rows = append(rows, int64(v))
		}
	}
	if !reflect.DeepEqual(rows, []int64{5000, 4}) {
		t.Fatalf("recorded estimates %v", rows)
	}
	// The estimate inside a transaction is taken under a savepoint.
	cl.query("BEGIN")
	cl.query("DELETE FROM carts WHERE id = 1")
	if _, ok := env.pg.ran(`^RELEASE SAVEPOINT kestiro_estimate`); !ok {
		t.Fatal("no savepoint around the estimate in a transaction")
	}
}

func TestREQ_GRD017_RefusalInsideTransactionFailsIt(t *testing.T) {
	env := newEnv(t, enforcePolicy, true, nil)
	cl := env.client(nil)
	cl.query("BEGIN")
	cl.query("INSERT INTO orders(id) VALUES (1)")
	r := cl.query("DROP TABLE orders")
	if r.err == nil || r.status != 'E' {
		t.Fatalf("refused statement in a transaction: %+v, want the transaction failed", r)
	}
	if r := cl.query("COMMIT"); !reflect.DeepEqual(r.tags, []string{"ROLLBACK"}) {
		t.Fatalf("COMMIT after refusal: %+v, want ROLLBACK as the server would", r)
	}
}

func TestREQ_GRD017_MonitorModeRecordsWouldBe(t *testing.T) {
	env := newEnv(t, strings.Replace(enforcePolicy, "mode: enforce", "mode: monitor", 1), false, nil)
	cl := env.client(nil)
	if r := cl.query("DELETE FROM carts"); r.err != nil {
		t.Fatalf("monitor mode blocked: %+v", r)
	}
	var found bool
	for _, rec := range env.callRecords(1) {
		if rec.Tool == "sql.delete" {
			found = true
			if rec.WouldBe != "require_approval" || rec.RuleID != RuleNoWhere {
				t.Fatalf("recorded would_be %q rule %q", rec.WouldBe, rec.RuleID)
			}
		}
	}
	if !found {
		t.Fatal("statement not recorded")
	}
}

func TestREQ_GRD007_DatabaseStopRollsBackOpenTransaction(t *testing.T) {
	env := newEnv(t, enforcePolicy, true, nil)
	cl := env.client(nil)
	cl.query("BEGIN")
	cl.query("UPDATE accounts SET balance = 0 WHERE id = 1")
	start := time.Now()
	if _, err := env.rt.Kill.Stop(context.Background(), killswitch.Request{Scope: killswitch.ScopeAgent, Target: "orders-bot", Reason: "drill", Actor: "alice"}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, func() bool { _, ok := env.pg.ran(`^ROLLBACK$`); return ok }, "the open transaction to be rolled back")
	if d := time.Since(start); d > time.Second {
		t.Fatalf("rollback took %s, want under 1s", d)
	}
	r := cl.query("COMMIT")
	if r.err == nil || r.err['C'] != codeStopped || r.status != 'I' {
		t.Fatalf("statement after stop: %+v, want refused", r)
	}
	if _, ok := env.pg.ran(`^COMMIT$`); ok {
		t.Fatal("COMMIT reached the database after the stop")
	}
}

func TestREQ_GRD007_DatabaseHardStopClosesConnection(t *testing.T) {
	env := newEnv(t, enforcePolicy, true, nil)
	cl := env.client(nil)
	cl.query("BEGIN")
	waitFor(t, time.Second, func() bool { return env.proxy.Connections() == 1 }, "connection")
	if _, err := env.rt.Kill.Stop(context.Background(), killswitch.Request{Scope: killswitch.ScopeGlobal, Reason: "incident", Actor: "alice", Hard: true}); err != nil {
		t.Fatal(err)
	}
	m, err := cl.read()
	if err != nil || m.typ != 'E' || errorFields(m.payload)['S'] != "FATAL" {
		t.Fatalf("expected a FATAL error, got %q %v", m.typ, err)
	}
	if _, err := cl.read(); err == nil {
		t.Fatal("connection still open after a hard stop")
	}
	waitFor(t, 2*time.Second, func() bool { return env.pg.conns.Load() == 0 }, "the server connection to close")
}

func TestDBProxyPassesResultsThrough(t *testing.T) {
	env := newEnv(t, enforcePolicy, true, nil)
	env.pg.notice = "heads up"
	cl := env.client(nil)
	r := cl.query("SELECT a FROM t")
	if !reflect.DeepEqual(r.rows, []string{"1", "2"}) || !reflect.DeepEqual(r.tags, []string{"SELECT 2"}) || len(r.notices) != 1 {
		t.Fatalf("results: %+v", r)
	}
	r = cl.copyIn("COPY items FROM STDIN", "1\ta\n2\tb\n3\tc\n")
	if r.err != nil || r.tags[0] != "COPY 3" {
		t.Fatalf("COPY: %+v", r)
	}
	if rec, _ := env.pg.ran(`^COPY items`); rec.Session != env.sessionID() {
		t.Fatal("COPY FROM STDIN ran without the session id")
	}
	// Server errors reach the client unchanged.
	r = cl.query("SELECT * FROM fail_here")
	if r.err == nil || r.err['C'] != "42P01" {
		t.Fatalf("server error: %+v", r)
	}
	if r := cl.query(""); r.err != nil || r.status != 'I' {
		t.Fatalf("empty query: %+v", r)
	}
}

func TestDBProxyCancelRequestForwarded(t *testing.T) {
	env := newEnv(t, enforcePolicy, true, nil)
	c, err := net.Dial("tcp", env.addr)
	if err != nil {
		t.Fatal(err)
	}
	body := make([]byte, 12)
	binary.BigEndian.PutUint32(body, codeCancel)
	binary.BigEndian.PutUint32(body[4:], 42)
	binary.BigEndian.PutUint32(body[8:], 7)
	_, _ = c.Write(startupBytes(body))
	c.Close()
	waitFor(t, 2*time.Second, func() bool { return env.pg.cancels.Load() == 1 }, "the cancel request")
}

func TestDBProxyPasswordSignInPassesThrough(t *testing.T) {
	env := newEnv(t, enforcePolicy, true, nil)
	env.pg.password = "s3cret"
	if _, err := dialPG(t, env.addr, nil, "wrong"); err == nil {
		t.Fatal("wrong password accepted")
	}
	cl, err := dialPG(t, env.addr, nil, "s3cret")
	if err != nil {
		t.Fatal(err)
	}
	if r := cl.query("SELECT 1"); r.err != nil {
		t.Fatalf("%+v", r)
	}
}

func TestDBProxyEncryptsClientHop(t *testing.T) {
	env := newEnv(t, enforcePolicy, true, nil)
	cl := env.tlsClient()
	if r := cl.query("SELECT 1"); r.err != nil || len(r.rows) != 2 {
		t.Fatalf("%+v", r)
	}
}

func TestDBProxyAccessTokenNamesAgent(t *testing.T) {
	var auth gateway.MultiAuth
	env := newEnv(t, enforcePolicy, true, func(o *Options) {
		o.Identity = gateway.Identity{}
		o.Auth = &auth
	})
	tokens := gateway.NewTokenStore(env.db)
	_, secret, err := tokens.Create(context.Background(), "billing-bot", "finance", "", "", "alice")
	if err != nil {
		t.Fatal(err)
	}
	auth = append(auth, &gateway.StoreAuth{Tokens: tokens})
	if _, err := dialPG(t, env.addr, nil, ""); err == nil || !strings.Contains(err.Error(), "access token") {
		t.Fatalf("connection without a token: %v", err)
	}
	if _, err := dialPG(t, env.addr, map[string]string{"kestiro_token": "kgt_nope"}, ""); err == nil {
		t.Fatal("unknown token accepted")
	}
	cl, err := dialPG(t, env.addr, map[string]string{"kestiro_token": secret}, "")
	if err != nil {
		t.Fatal(err)
	}
	cl.query("SELECT 1")
	env.pg.mu.Lock()
	_, leaked := env.pg.startup["kestiro_token"]
	env.pg.mu.Unlock()
	if leaked {
		t.Fatal("the access token reached the database server")
	}
	ss, _ := env.rt.Recorder.Sessions(context.Background(), recorder.Filter{})
	if len(ss) == 0 || ss[0].Agent != "billing-bot" {
		t.Fatalf("sessions: %+v", ss)
	}
}

func TestParseTLSMode(t *testing.T) {
	tests := []struct {
		in   string
		want TLSMode
		bad  bool
	}{
		{"", TLSPrefer, false}, {"disable", TLSDisable, false}, {"REQUIRE", TLSRequire, false},
		{"verify-ca", TLSVerifyFull, false}, {"verify-full", TLSVerifyFull, false}, {"nope", "", true},
	}
	for _, tt := range tests {
		got, err := ParseTLSMode(tt.in)
		if (err != nil) != tt.bad || got != tt.want {
			t.Errorf("ParseTLSMode(%q) = %q, %v", tt.in, got, err)
		}
	}
}

func TestNewRejectsBadOptions(t *testing.T) {
	be := gateway.Backend(nil)
	tests := []struct {
		name string
		o    Options
	}{
		{"no backend", Options{Upstream: "db:5432", Identity: gateway.Identity{Agent: "a"}}},
		{"no upstream", Options{Backend: &gateway.Client{}, Identity: gateway.Identity{Agent: "a"}}},
		{"bad upstream", Options{Backend: &gateway.Client{}, Upstream: "db", Identity: gateway.Identity{Agent: "a"}}},
		{"no agent", Options{Backend: &gateway.Client{}, Upstream: "db:5432"}},
	}
	_ = be
	for _, tt := range tests {
		if _, err := New(tt.o); err == nil {
			t.Errorf("%s: accepted", tt.name)
		}
	}
}

var _ = sessionRe
