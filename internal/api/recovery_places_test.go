// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codefreex/kestiro/internal/testdb"
	"github.com/codefreex/kestiro/pkg/rewind"
)

// miniWoo answers the part of the WooCommerce REST API that a recovery of
// products needs. down makes writes fail like a store that is not there.
type miniWoo struct {
	mu   sync.Mutex
	rows map[string]map[string]any
	down bool
	// answers are the HTTP statuses of the next writes; 0 lets one through.
	answers []int
}

func (f *miniWoo) price(id string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return fmt.Sprint(f.rows[id]["regular_price"])
}

func (f *miniWoo) setDown(v bool) { f.mu.Lock(); f.down = v; f.mu.Unlock() }

func (f *miniWoo) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if u, p, ok := r.BasicAuth(); !ok || u != "ck_test" || p != "cs_test" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/wp-json/wc/v3/"), "/")
	switch {
	case len(parts) == 1 && r.Method == http.MethodGet:
		list := []map[string]any{}
		if parts[0] == "products" {
			for _, id := range []string{"1", "2"} {
				list = append(list, f.rows[id])
			}
		}
		w.Header().Set("X-WP-TotalPages", "1")
		_ = json.NewEncoder(w).Encode(list)
	case parts[0] != "products" || len(parts) != 2 || f.rows[parts[1]] == nil:
		w.WriteHeader(http.StatusNotFound)
	case r.Method == http.MethodPut && f.down:
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"code":"closed","message":"The shop is closed."}`))
	default:
		if r.Method == http.MethodPut && len(f.answers) > 0 {
			code := f.answers[0]
			if f.answers = f.answers[1:]; code != 0 {
				w.WriteHeader(code)
				return
			}
		}
		if r.Method == http.MethodPut {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			for k, v := range body {
				f.rows[parts[1]][k] = v
			}
		}
		_ = json.NewEncoder(w).Encode(f.rows[parts[1]])
	}
}

// seedStore connects a WooCommerce store and lets the agent's session
// change both prices.
func (e *testEnv) seedStore(session string) *miniWoo {
	t, ctx := e.t, context.Background()
	shop := &miniWoo{rows: map[string]map[string]any{
		"1": {"id": 1, "name": "Mug", "regular_price": "10.00", "status": "publish"},
		"2": {"id": 2, "name": "Cap", "regular_price": "15.00", "status": "publish"},
	}}
	srv := httptest.NewServer(shop)
	t.Cleanup(srv.Close)
	local, err := rewind.OpenLocal(ctx, e.db)
	if err != nil {
		t.Fatal(err)
	}
	if err := local.SaveStore(ctx, rewind.StoreSource{Name: "webshop", Kind: rewind.StoreWooCommerce, URL: srv.URL, Key: "ck_test", Secret: "cs_test", Env: "lab", Currency: "USD", RetentionDays: 30}); err != nil {
		t.Fatal(err)
	}
	c, err := local.StoreCapture(ctx, "webshop")
	if err != nil {
		t.Fatal(err)
	}
	conn, err := c.Src.Connector(srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Snapshot(ctx, conn, nil); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"1", "2"} {
		before, _, _ := conn.Get(ctx, "products", id)
		if err := conn.Put(ctx, "products", id, rewind.Row{"regular_price": "0.01"}, ""); err != nil {
			t.Fatal(err)
		}
		after, _, _ := conn.Get(ctx, "products", id)
		if err := c.RecordAgentWrite(ctx, session, "products", id, before, after, false); err != nil {
			t.Fatal(err)
		}
	}
	return shop
}

// shopDB opens the database seedCapture made.
func (e *testEnv) shopDB() *sql.DB {
	local, err := rewind.OpenLocal(context.Background(), e.db)
	if err != nil {
		e.t.Fatal(err)
	}
	src, err := local.Source(context.Background(), "shop")
	if err != nil {
		e.t.Fatal(err)
	}
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(src.DSN)+"?_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)")
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { db.Close() })
	return db
}

func (e *testEnv) one(db *sql.DB, q string) string {
	e.t.Helper()
	var s sql.NullString
	if err := db.QueryRow(q).Scan(&s); err != nil {
		e.t.Fatalf("%s: %v", q, err)
	}
	return s.String
}

func (e *testEnv) exec(db *sql.DB, qs ...string) {
	e.t.Helper()
	for _, q := range qs {
		if _, err := db.Exec(q); err != nil {
			e.t.Fatalf("%s: %v", q, err)
		}
	}
}

// draft builds a preview for a session and returns it.
func (e *testEnv) draft(session string) (Recovery, RecoveryPreview) {
	e.t.Helper()
	var rc Recovery
	if r := e.send("POST", "/api/v1/recoveries", map[string]any{"session_ids": []string{session}}); r.StatusCode != 202 {
		e.t.Fatalf("create: %d %s", r.StatusCode, r.body)
	} else {
		r.json(e.t, &rc)
	}
	rc = waitRecovery(e.t, e, rc.ID, "draft")
	return rc, e.preview(rc.ID)
}

func (e *testEnv) preview(id string) RecoveryPreview {
	e.t.Helper()
	var pv RecoveryPreview
	r := e.get("/api/v1/recoveries/" + id + "/preview?limit=100")
	if r.StatusCode != 200 {
		e.t.Fatalf("preview: %d %s", r.StatusCode, r.body)
	}
	r.json(e.t, &pv)
	return pv
}

// approve asks to apply and approves.
func (e *testEnv) approve(id string, body map[string]any) Approval {
	e.t.Helper()
	var rc Recovery
	r := e.send("POST", "/api/v1/recoveries/"+id+"/apply", body)
	if r.StatusCode != 202 {
		e.t.Fatalf("apply: %d %s", r.StatusCode, r.body)
	}
	r.json(e.t, &rc)
	var a Approval
	e.get("/api/v1/approvals/"+rc.ApprovalID).json(e.t, &a)
	if r := e.approveWithDevice(rc.ApprovalID); r.StatusCode != 200 {
		e.t.Fatalf("approve: %d %s", r.StatusCode, r.body)
	}
	return a
}

// One session changed a database and a store: one recovery covers both, and
// so does its undo.
func TestREQ_REC003_ConsoleRecoversDatabaseAndStore(t *testing.T) {
	e := newTestEnv(t)
	sess := e.seedCapture()
	shop := e.seedStore(sess)
	db := e.shopDB()

	var sources ItemList[CaptureSource]
	e.get("/api/v1/recovery/sources").json(t, &sources)
	if len(sources.Items) != 2 {
		t.Fatalf("sources: %+v", sources.Items)
	}
	for _, s := range sources.Items {
		if s.Method == "" || s.MethodNote == "" || s.Changes24h == nil || *s.Changes24h == 0 || s.LastChangeAt == nil {
			t.Fatalf("source without method or changes: %+v", s)
		}
	}
	var sessions Page[RecoverySession]
	e.get("/api/v1/recovery/sessions").json(t, &sessions)
	if len(sessions.Items) != 1 || sessions.Items[0].Changes != 6 || len(sessions.Items[0].Sources) != 2 || !slices.Contains(sessions.Items[0].Tables, "products") {
		t.Fatalf("sessions: %+v", sessions.Items)
	}

	rc, pv := e.draft(sess)
	if len(rc.Notes) != 1 || !strings.Contains(rc.Notes[0], "2 places") {
		t.Fatalf("notes: %q", rc.Notes)
	}
	seen := map[int]bool{}
	from := map[string]int{}
	for _, op := range pv.Operations {
		if seen[op.Seq] {
			t.Fatalf("number %d is used twice: %+v", op.Seq, pv.Operations)
		}
		seen[op.Seq] = true
		from[op.Source]++
	}
	if from["shop"] != 3 || from["webshop"] != 2 {
		t.Fatalf("operations: %v", from)
	}
	a := e.approve(rc.ID, map[string]any{"plan_hash": pv.PlanHash})
	if !strings.Contains(a.Title, "write 5 rows in orders, products") {
		t.Fatalf("approval text %q", a.Title)
	}
	rc = waitRecovery(t, e, rc.ID, "verified")
	if !slices.Equal(rc.RecoveredIn, []string{"shop", "webshop"}) || rc.CanContinue || rc.VerifiedAt == nil {
		t.Fatalf("recovered: %+v", rc)
	}
	if shop.price("1") != "10.00" || shop.price("2") != "15.00" {
		t.Fatal("the store's prices did not come back")
	}
	if got := e.one(db, `SELECT group_concat(id || status || total_cents) FROM orders`); got != "1pending1500,2pending2500,3pending900" {
		t.Fatalf("orders: %s", got)
	}
	var chk RecoveryCheckResult
	e.send("POST", "/api/v1/recoveries/"+rc.ID+"/verify", nil).json(t, &chk)
	if chk.Result != "passed" {
		t.Fatalf("check: %+v", chk)
	}
	e.get("/api/v1/recovery/sessions").json(t, &sessions)
	if sessions.Items[0].RecoveryID != rc.ID || !sessions.Items[0].Recovered {
		t.Fatalf("the session does not point at its recovery: %+v", sessions.Items[0])
	}
	if r := e.sendConfirmed("POST", "/api/v1/recoveries/"+rc.ID+"/undo", map[string]any{"reason": "the agent was right"}); r.StatusCode != 202 {
		t.Fatalf("undo: %d %s", r.StatusCode, r.body)
	}
	waitRecovery(t, e, rc.ID, "undone")
	if shop.price("1") != "0.01" || e.one(db, `SELECT COUNT(*) FROM orders WHERE status = 'cancelled'`) != "2" {
		t.Fatal("the undo did not bring back what was there before the recovery")
	}
}

// The store fails after the database is done: the console says where it
// stands, and the same approval covers the rest.
func TestREQ_REC005_ConsoleContinuesARecoveryThatStopped(t *testing.T) {
	e := newTestEnv(t)
	sess := e.seedCapture()
	shop := e.seedStore(sess)
	db := e.shopDB()
	rc, pv := e.draft(sess)
	shop.setDown(true)
	e.approve(rc.ID, map[string]any{"plan_hash": pv.PlanHash})
	rc = waitRecovery(t, e, rc.ID, "failed")
	if !rc.CanContinue || !slices.Equal(rc.RecoveredIn, []string{"shop"}) || !strings.HasPrefix(rc.FailureReasons[0], "webshop: ") {
		t.Fatalf("stopped: %+v", rc)
	}
	if e.one(db, `SELECT COUNT(*) FROM orders WHERE status = 'pending'`) != "3" || shop.price("1") != "0.01" {
		t.Fatal("the database should be done and the store untouched")
	}
	shop.setDown(false)
	if r := e.send("POST", "/api/v1/recoveries/"+rc.ID+"/continue", nil); r.StatusCode != 202 {
		t.Fatalf("continue: %d %s", r.StatusCode, r.body)
	}
	rc = waitRecovery(t, e, rc.ID, "verified")
	if rc.CanContinue || len(rc.RecoveredIn) != 2 || len(rc.FailureReasons) != 0 || shop.price("1") != "10.00" || shop.price("2") != "15.00" {
		t.Fatalf("continued: %+v", rc)
	}
	if r := e.send("POST", "/api/v1/recoveries/"+rc.ID+"/continue", nil); r.StatusCode != 409 {
		t.Fatalf("a finished recovery was continued: %d", r.StatusCode)
	}
}

// The store refuses a step and then goes away while the first one is
// reversed. The console says that something still stands, and continuing
// finishes that before anything else is written.
func TestREQ_REC005_ConsoleContinuesAReversalThatStopped(t *testing.T) {
	e := newTestEnv(t)
	sess := e.seedCapture()
	shop := e.seedStore(sess)
	rc, pv := e.draft(sess)
	shop.mu.Lock()
	shop.answers = []int{0, 400, 503}
	shop.mu.Unlock()
	e.approve(rc.ID, map[string]any{"plan_hash": pv.PlanHash})
	rc = waitRecovery(t, e, rc.ID, "failed")
	if !rc.CanContinue || !strings.Contains(rc.FailureReasons[0], "some of them still stand") || !strings.Contains(rc.FailureReasons[0], "products/") {
		t.Fatalf("stopped: %+v", rc)
	}
	if r := e.send("POST", "/api/v1/recoveries/"+rc.ID+"/continue", nil); r.StatusCode != 202 {
		t.Fatalf("continue: %d %s", r.StatusCode, r.body)
	}
	rc = waitRecovery(t, e, rc.ID, "verified")
	if len(rc.FailureReasons) != 0 || shop.price("1") != "10.00" || shop.price("2") != "15.00" {
		t.Fatalf("continued: %+v", rc)
	}
}

// What is finished of a recovery that stopped can be undone.
func TestREQ_REC006_ConsoleUndoesAPartialRecovery(t *testing.T) {
	e := newTestEnv(t)
	sess := e.seedCapture()
	shop := e.seedStore(sess)
	db := e.shopDB()
	rc, pv := e.draft(sess)
	shop.setDown(true)
	e.approve(rc.ID, map[string]any{"plan_hash": pv.PlanHash})
	waitRecovery(t, e, rc.ID, "failed")
	if r := e.sendConfirmed("POST", "/api/v1/recoveries/"+rc.ID+"/undo", map[string]any{"reason": "start over"}); r.StatusCode != 202 {
		t.Fatalf("undo: %d %s", r.StatusCode, r.body)
	}
	waitRecovery(t, e, rc.ID, "undone")
	if e.one(db, `SELECT COUNT(*) FROM orders WHERE status = 'cancelled'`) != "2" {
		t.Fatal("the database part was not undone")
	}
}

// Kestiro was stopped while a recovery ran. After a start the console finds
// out what really happened, from the database itself.
func TestREQ_REC005_ConsoleSettlesAfterARestart(t *testing.T) {
	e := newTestEnv(t)
	sess := e.seedCapture()
	shop := e.seedStore(sess)
	rc, pv := e.draft(sess)
	shop.setDown(true)
	e.approve(rc.ID, map[string]any{"plan_hash": pv.PlanHash})
	rc = waitRecovery(t, e, rc.ID, "failed")
	// As if the program had ended before it noted anything.
	_, st, err := e.srv.loadRecovery(context.Background(), rc.ID)
	if err != nil {
		t.Fatal(err)
	}
	rc.Status, rc.FailureReasons, rc.RecoveredIn, rc.CanContinue = "applying", nil, nil, false
	st.Applied = nil
	e.srv.saveRecovery(rc, st)
	half := Recovery{ID: "rcv_half", SessionIDs: []string{sess}, Status: "building", CreatedAt: time.Now()}
	e.srv.saveRecovery(half, &recoveryState{})
	e.srv.settleRecoveries(context.Background())

	rc = waitRecovery(t, e, rc.ID, "failed")
	if !slices.Equal(rc.RecoveredIn, []string{"shop"}) || !rc.CanContinue || !strings.Contains(rc.FailureReasons[0], "stopped before this was finished") {
		t.Fatalf("settled: %+v", rc)
	}
	if got := waitRecovery(t, e, "rcv_half", "failed"); !strings.Contains(got.FailureReasons[0], "Nothing was changed") {
		t.Fatalf("half built: %+v", got)
	}
	shop.setDown(false)
	if r := e.send("POST", "/api/v1/recoveries/"+rc.ID+"/continue", nil); r.StatusCode != 202 {
		t.Fatalf("continue: %d %s", r.StatusCode, r.body)
	}
	waitRecovery(t, e, rc.ID, "verified")
	if shop.price("1") != "10.00" {
		t.Fatal("the rest was not done")
	}
}

// Conflicts are decided field by field, and rows that block the recovery
// can be left as they are.
func TestREQ_REC007_ConsoleChoices(t *testing.T) {
	e := newTestEnv(t)
	db := e.shopDBWith(func(db *sql.DB, agent func(...string)) {
		agent(`UPDATE orders SET status = 'cancelled', total_cents = 0 WHERE id = 1`,
			`DELETE FROM orders WHERE id = 3`,
			`DELETE FROM customers WHERE id = 3`)
		// People go on: both fields of order 1, and the address of the
		// deleted customer is taken by a new one.
		e.exec(db, `UPDATE orders SET status = 'on hold', total_cents = 1400 WHERE id = 1`,
			`INSERT INTO customers VALUES (9, 'c@example.com', 'New C')`)
	})
	rc, pv := e.draft("ses_choice")
	if pv.Undecided != 1 || !pv.Operations[0].NeedsChoice || pv.Operations[0].Table != "customers" || pv.Operations[0].CanGoBack || !strings.Contains(pv.Operations[0].Note, "already uses the same email") {
		t.Fatalf("the blocked row is not first: %+v", pv.Operations)
	}
	var conflict RecoveryOperation
	for _, op := range pv.Operations {
		if op.Action == "conflict" {
			conflict = op
		}
	}
	if len(conflict.Conflicts) != 2 {
		t.Fatalf("conflict: %+v", conflict)
	}
	// Nothing is written while something is undecided, and a choice for a
	// field that is not in conflict is refused.
	if r := e.send("POST", "/api/v1/recoveries/"+rc.ID+"/apply", map[string]any{"plan_hash": pv.PlanHash}); r.StatusCode != 409 || problemOf(t, r).Code != "conflict" {
		t.Fatalf("blocked: %d %s", r.StatusCode, r.body)
	}
	for _, c := range []map[string]any{{"seq": conflict.Seq, "field": "customer_id", "keep": "original"}, {"seq": 999, "field": "", "keep": "current"}, {"seq": conflict.Seq, "field": "status", "keep": "agent"}} {
		if r := e.send("POST", "/api/v1/recoveries/"+rc.ID+"/apply", map[string]any{"plan_hash": pv.PlanHash, "conflict_choices": []any{c}}); r.StatusCode != 422 {
			t.Fatalf("%v: %d %s", c, r.StatusCode, r.body)
		}
	}
	e.approve(rc.ID, map[string]any{"plan_hash": pv.PlanHash, "leave_blocked": true, "conflict_choices": []any{
		map[string]any{"seq": conflict.Seq, "field": "total_cents", "keep": "original"},
		map[string]any{"seq": conflict.Seq, "field": "status", "keep": "current"}}})
	waitRecovery(t, e, rc.ID, "verified")
	if got := e.one(db, `SELECT status || ' ' || total_cents FROM orders WHERE id = 1`); got != "on hold 1500" {
		t.Fatalf("order 1 is %q; the amount goes back, the status stays", got)
	}
	if e.one(db, `SELECT COUNT(*) FROM orders WHERE id = 3`) != "1" || e.one(db, `SELECT name FROM customers WHERE email = 'c@example.com'`) != "New C" {
		t.Fatal("the rest was not recovered, or the blocked row was touched")
	}
}

// Choices belong to the plan that was reviewed: when the data moves on in
// between, the new preview has to be looked at first.
func TestREQ_REC004_ConsoleChoicesNeedTheReviewedPlan(t *testing.T) {
	e := newTestEnv(t)
	db := e.shopDBWith(func(db *sql.DB, agent func(...string)) {
		agent(`UPDATE orders SET total_cents = 0`)
		e.exec(db, `UPDATE orders SET total_cents = 1400 WHERE id = 1`)
	})
	rc, pv := e.draft("ses_choice")
	e.exec(db, `UPDATE orders SET total_cents = 7 WHERE id = 2`)
	r := e.send("POST", "/api/v1/recoveries/"+rc.ID+"/apply", map[string]any{"plan_hash": pv.PlanHash, "conflict_choices": []any{map[string]any{"seq": pv.Operations[0].Seq, "field": "total_cents", "keep": "original"}}})
	if r.StatusCode != 409 || problemOf(t, r).Code != "plan_changed" {
		t.Fatalf("a plan nobody saw was accepted: %d %s", r.StatusCode, r.body)
	}
	now := e.preview(rc.ID)
	if now.PlanHash == pv.PlanHash || now.Totals.Conflict != 2 {
		t.Fatalf("the preview was not renewed: %+v", now.Totals)
	}
}

// Reading a large history again takes longer than a browser waits: the
// answer comes at once and the work goes on.
func TestREQ_REC005_ConsoleDoesNotWaitForALongPlan(t *testing.T) {
	defer func(d time.Duration) { recoveryWait = d }(recoveryWait)
	recoveryWait = 0
	e := newTestEnv(t)
	db := e.shopDBWith(func(db *sql.DB, agent func(...string)) {
		agent(`UPDATE orders SET total_cents = 0`)
		e.exec(db, `UPDATE orders SET total_cents = 1400 WHERE id = 1`)
	})
	rc, pv := e.draft("ses_choice")
	body := map[string]any{"plan_hash": pv.PlanHash, "conflict_choices": []any{map[string]any{"seq": pv.Operations[0].Seq, "field": "total_cents", "keep": "original"}}}
	path := "/api/v1/recoveries/" + rc.ID + "/apply"
	// The data moved on: the person is told on the page.
	e.exec(db, `UPDATE orders SET total_cents = 7 WHERE id = 2`)
	if r := e.send("POST", path, body); r.StatusCode != 202 || !strings.Contains(string(r.body), `"building"`) {
		t.Fatalf("apply: %d %s", r.StatusCode, r.body)
	}
	now := waitRecovery(t, e, rc.ID, "draft")
	if len(now.FailureReasons) != 1 || !strings.Contains(now.FailureReasons[0], "The data changed since you reviewed the plan") {
		t.Fatalf("recovery: %+v", now)
	}
	pv = e.preview(rc.ID)
	i := slices.IndexFunc(pv.Operations, func(op RecoveryOperation) bool { return op.Action == "conflict" })
	body = map[string]any{"plan_hash": pv.PlanHash, "conflict_choices": []any{map[string]any{"seq": pv.Operations[i].Seq, "field": "total_cents", "keep": "original"}}}
	if r := e.send("POST", path, body); r.StatusCode != 202 {
		t.Fatalf("apply: %d %s", r.StatusCode, r.body)
	}
	// Meanwhile it cannot be applied a second time.
	if r := e.send("POST", path, body); r.StatusCode != 409 {
		t.Fatalf("applied twice: %d %s", r.StatusCode, r.body)
	}
	waitRecovery(t, e, rc.ID, "waiting_for_approval")
	var asked ItemList[Approval]
	e.get("/api/v1/approvals").json(t, &asked)
	if len(asked.Items) == 0 || !strings.HasPrefix(asked.Items[0].Summary, "It writes to ") {
		t.Fatalf("the approval does not say why it is needed: %+v", asked.Items)
	}
	if e.one(db, `SELECT total_cents FROM orders WHERE id = 1`) != "1400" {
		t.Fatal("something was written before the approval")
	}
}

// A database that cannot be read is named, not left out silently.
func TestREQ_REC004_ConsoleNamesUnreachableSources(t *testing.T) {
	e := newTestEnv(t)
	sess := e.seedCapture()
	local, err := rewind.OpenLocal(context.Background(), e.db)
	if err != nil {
		t.Fatal(err)
	}
	gone := filepath.Join(t.TempDir(), "gone.db")
	if err := os.WriteFile(gone, []byte("this is not a database, only text that is long enough to be read as a header"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := local.SaveSource(context.Background(), rewind.Source{Name: "archive", Engine: rewind.SQLite, DSN: gone, Env: "lab"}); err != nil {
		t.Fatal(err)
	}
	rc, _ := e.draft(sess)
	if len(rc.Notes) != 1 || !strings.HasPrefix(rc.Notes[0], "archive is not part of this recovery: ") {
		t.Fatalf("notes: %q", rc.Notes)
	}
}

// An approved DROP TABLE on PostgreSQL: the preview names the table, and
// applying brings it back.
func TestREQ_GAP078_ConsoleBringsBackADroppedTable(t *testing.T) {
	url := testdb.NewPostgres(t)
	t.Cleanup(testdb.Stop)
	e := newTestEnv(t)
	ctx := context.Background()
	tg, err := rewind.Open(ctx, rewind.Postgres, url, "books")
	if err != nil {
		t.Fatal(err)
	}
	defer tg.Close()
	e.exec(tg.DB, `CREATE TABLE invoices(id INTEGER PRIMARY KEY, total INTEGER NOT NULL CHECK (total >= 0))`,
		`CREATE INDEX invoices_total ON invoices(total)`, `INSERT INTO invoices SELECT g, g * 10 FROM generate_series(1, 50) g`)
	if _, err := tg.Capture(ctx, rewind.CaptureOptions{}); err != nil {
		t.Fatal(err)
	}
	local, err := rewind.OpenLocal(ctx, e.db)
	if err != nil {
		t.Fatal(err)
	}
	if err := local.SaveSource(ctx, rewind.Source{Name: "books", Engine: rewind.Postgres, DSN: url, Env: "lab"}); err != nil {
		t.Fatal(err)
	}
	drop := func() error {
		tx, err := tg.BeginAttributed(ctx, rewind.Attribution{SessionID: "ses_drop"})
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if _, err := tx.Exec(`DROP TABLE invoices`); err != nil {
			return err
		}
		return tx.Commit()
	}
	code, held := rewind.HeldCode(drop())
	if !held {
		t.Fatal("the agent's DROP TABLE was not held")
	}
	if err := tg.ApproveHeld(ctx, code, "owner", time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := drop(); err != nil {
		t.Fatal(err)
	}
	rc, pv := e.draft("ses_drop")
	if len(pv.Tables) != 1 || pv.Tables[0].Table != "invoices" || pv.Tables[0].RowsBack != 50 || pv.Tables[0].Statement != "DROP TABLE invoices" || len(pv.Tables[0].Steps) == 0 || pv.Totals.Tables != 1 || pv.Impact.Rows != 50 {
		t.Fatalf("preview: %+v totals %+v impact %+v", pv.Tables, pv.Totals, pv.Impact)
	}
	a := e.approve(rc.ID, map[string]any{"plan_hash": pv.PlanHash})
	if !strings.Contains(a.Title, "bring back invoices") {
		t.Fatalf("approval text %q", a.Title)
	}
	waitRecovery(t, e, rc.ID, "verified")
	if e.one(tg.DB, `SELECT COUNT(*) || ' ' || SUM(total) FROM invoices`) != "50 12750" || e.one(tg.DB, `SELECT COUNT(*) FROM pg_indexes WHERE tablename = 'invoices'`) != "2" {
		t.Fatal("the table did not come back complete")
	}
}

// shopDBWith records changes to a small shop: agent runs statements in the
// session ses_choice.
func (e *testEnv) shopDBWith(do func(db *sql.DB, agent func(...string))) *sql.DB {
	t, ctx := e.t, context.Background()
	path := filepath.Join(t.TempDir(), "shop.db")
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path)+"?_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	e.exec(db, `CREATE TABLE customers(id INTEGER PRIMARY KEY, email TEXT UNIQUE, name TEXT)`,
		`CREATE TABLE orders(id INTEGER PRIMARY KEY, customer_id INTEGER REFERENCES customers(id), status TEXT, total_cents INTEGER, currency TEXT)`,
		`INSERT INTO customers VALUES (1, 'a@example.com', 'A'), (2, 'b@example.com', 'B'), (3, 'c@example.com', 'C')`,
		`INSERT INTO orders VALUES (1, 1, 'pending', 1500, 'USD'), (2, 2, 'pending', 2500, 'USD'), (3, 1, 'pending', 900, 'USD')`)
	tg, err := rewind.NewTarget(db, rewind.SQLite, "shop")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tg.Capture(ctx, rewind.CaptureOptions{}); err != nil {
		t.Fatal(err)
	}
	local, err := rewind.OpenLocal(ctx, e.db)
	if err != nil {
		t.Fatal(err)
	}
	if err := local.SaveSource(ctx, rewind.Source{Name: "shop", Engine: rewind.SQLite, DSN: path, Env: "lab"}); err != nil {
		t.Fatal(err)
	}
	do(db, func(qs ...string) {
		tx, err := tg.BeginAttributed(ctx, rewind.Attribution{SessionID: "ses_choice"})
		if err != nil {
			t.Fatal(err)
		}
		for _, q := range qs {
			if _, err := tx.Exec(q); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	})
	return db
}

// The agent goes on after its session was recovered: the console offers the
// rest, and the first recovery can be undone only after the second.
func TestREQ_REC001_ConsoleRecoversTheRestOfASession(t *testing.T) {
	e := newTestEnv(t)
	var work func(qs ...string)
	db := e.shopDBWith(func(_ *sql.DB, agent func(...string)) {
		work = agent
		agent(`UPDATE orders SET status = 'cancelled' WHERE id = 1`)
	})
	recover := func() Recovery {
		rc, pv := e.draft("ses_choice")
		e.approve(rc.ID, map[string]any{"plan_hash": pv.PlanHash})
		return waitRecovery(t, e, rc.ID, "verified")
	}
	session := func() RecoverySession {
		var l Page[RecoverySession]
		e.get("/api/v1/recovery/sessions").json(t, &l)
		if len(l.Items) != 1 {
			t.Fatalf("%+v", l.Items)
		}
		return l.Items[0]
	}
	first := recover()
	if s := session(); s.RecoveryID != first.ID || s.NewChanges != 0 {
		t.Fatalf("%+v", s)
	}
	work(`UPDATE orders SET status = 'cancelled' WHERE id = 2`, `UPDATE orders SET status = 'lost' WHERE id = 1`)
	if s := session(); s.RecoveryID != first.ID || !s.Recovered || s.NewChanges != 2 {
		t.Fatalf("%+v", s)
	}
	second := recover()
	if s := session(); s.RecoveryID != second.ID || s.NewChanges != 0 {
		t.Fatalf("%+v", s)
	}
	states := func() string {
		return e.one(db, `SELECT group_concat(status) FROM (SELECT status FROM orders ORDER BY id)`)
	}
	if got := states(); got != "pending,pending,pending" {
		t.Fatal(got)
	}
	undo := func(id, status string) Recovery {
		if r := e.sendConfirmed("POST", "/api/v1/recoveries/"+id+"/undo", map[string]any{"reason": "the agent was right"}); r.StatusCode != 202 {
			t.Fatalf("undo: %d %s", r.StatusCode, r.body)
		}
		return waitRecovery(t, e, id, status)
	}
	if rc := undo(first.ID, "verified"); len(rc.FailureReasons) != 2 || !strings.Contains(rc.FailureReasons[1], "has to be undone first") {
		t.Fatalf("%q", rc.FailureReasons)
	}
	if got := states(); got != "pending,pending,pending" {
		t.Fatal(got)
	}
	undo(second.ID, "undone")
	if got := states(); got != "lost,cancelled,pending" {
		t.Fatal(got)
	}
	if s := session(); s.RecoveryID != first.ID || s.NewChanges != 2 {
		t.Fatalf("%+v", s)
	}
}

// A database file that is gone is named with its full path, and looking at
// it does not put an empty database in its place.
func TestREQ_REC002_ConsoleNamesAMissingDatabaseFile(t *testing.T) {
	e := newTestEnv(t)
	e.seedCapture()
	local, err := rewind.OpenLocal(context.Background(), e.db)
	if err != nil {
		t.Fatal(err)
	}
	gone := filepath.Join(t.TempDir(), "gone.db")
	if err := local.SaveSource(context.Background(), rewind.Source{Name: "archive", Engine: rewind.SQLite, DSN: gone, Env: "lab"}); err != nil {
		t.Fatal(err)
	}
	var sources ItemList[CaptureSource]
	e.get("/api/v1/recovery/sources").json(t, &sources)
	found := false
	for _, s := range sources.Items {
		if s.ID != "archive" {
			continue
		}
		found = true
		if s.Status != "error" || len(s.Checks) != 1 || !strings.Contains(s.Checks[0].Message, gone) || !strings.Contains(s.Checks[0].Message, "does not exist") {
			t.Errorf("%+v", s)
		}
	}
	if !found {
		t.Fatalf("%+v", sources.Items)
	}
	if _, err := os.Stat(gone); err == nil {
		t.Error("the missing database was created")
	}
}

// REC-014: the agent changed rows of a database and files in the folder it
// lies in. Recovering the database first does not stop the folder, and the
// folder leaves the database alone.
func TestREQ_REC014_ConsoleRecoversADatabaseAndItsFolder(t *testing.T) {
	e, ctx := newTestEnv(t), context.Background()
	dir := ""
	db := e.shopDBWith(func(db *sql.DB, agent func(...string)) {
		dir = filepath.Dir(e.one(db, `SELECT file FROM pragma_database_list WHERE name = 'main'`))
		write := func(text string) {
			if err := os.WriteFile(filepath.Join(dir, "readme.txt"), []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		write("mine")
		local, err := rewind.OpenLocal(ctx, e.db)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := local.AddFolder(ctx, dir, 14); err != nil {
			t.Fatal(err)
		}
		if err := local.BeforeCall(ctx, rewind.FileCall{Session: "ses_choice", Key: "1", What: "x", Folder: dir, Whole: true}); err != nil {
			t.Fatal(err)
		}
		agent(`DELETE FROM orders WHERE id = 3`)
		write("agent")
		if n, err := local.AfterCall(ctx, "ses_choice", "1"); err != nil || n != 2 {
			t.Fatalf("%d changes, %v", n, err)
		}
	})
	e.exec(db, `INSERT INTO orders VALUES (4, 1, 'pending', 700, 'USD')`)

	rc, pv := e.draft("ses_choice")
	for _, op := range pv.Operations {
		if op.Source != "shop" && op.PK["id"] != "readme.txt" {
			t.Errorf("the folder's plan has %+v", op)
		}
	}
	if !slices.ContainsFunc(pv.Notes, func(n RecoveryNote) bool {
		return strings.HasPrefix(n.Source, "files-") && strings.Contains(n.Text, "shop.db is a database") && strings.Contains(n.Text, "--source shop")
	}) {
		t.Errorf("notes: %+v", pv.Notes)
	}
	e.approve(rc.ID, map[string]any{"plan_hash": pv.PlanHash})
	rc = waitRecovery(t, e, rc.ID, "verified")
	if len(rc.RecoveredIn) != 2 {
		t.Fatalf("recovered: %+v", rc)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "readme.txt")); string(b) != "mine" {
		t.Errorf("readme.txt = %q", b)
	}
	if got := e.one(db, `SELECT group_concat(id) FROM orders`); got != "1,2,3,4" {
		t.Errorf("orders: %s", got)
	}
}
