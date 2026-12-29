// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/approvals/approvalstest"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/rewind"
	"github.com/codefreex/kestiro/pkg/store"
)

// rcvNoJargon fails when human output uses the internal name instead of
// "recovery" (command names such as "kestiro rewind apply" are fine).
var rcvJargon = regexp.MustCompile(`(?i)(^|[^a-z])rewind`)

func rcvCheckWords(t *testing.T, out string) {
	t.Helper()
	cleaned := strings.ReplaceAll(out, "kestiro rewind", "kestiro-cmd")
	if rcvJargon.MatchString(cleaned) {
		t.Fatalf("output uses an internal name:\n%s", out)
	}
	for _, w := range []string{"CDC", "replication slot", "DSSE", "tenant"} {
		if strings.Contains(cleaned, w) {
			t.Fatalf("output uses %q:\n%s", w, out)
		}
	}
}

func rcvSetupDB(t *testing.T) (string, *sql.DB) {
	t.Helper()
	t.Setenv("KESTIRO_HOME", t.TempDir())
	path := filepath.Join(t.TempDir(), "shop.db")
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path)+"?_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	for _, s := range []string{
		`CREATE TABLE customers(id INTEGER PRIMARY KEY, email TEXT UNIQUE, name TEXT)`,
		`CREATE TABLE orders(id INTEGER PRIMARY KEY, customer_id INTEGER REFERENCES customers(id), status TEXT, total_cents INTEGER, currency TEXT)`,
		`INSERT INTO customers VALUES (1, 'a@example.com', 'A'), (2, 'b@example.com', 'B')`,
		`INSERT INTO orders VALUES (1, 1, 'pending', 1500, 'USD'), (2, 2, 'pending', 2500, 'USD'), (3, 1, 'pending', 900, 'USD')`,
	} {
		if _, err := db.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
	return path, db
}

func rcvAgentWrite(t *testing.T, db *sql.DB, session string, stmts ...string) {
	t.Helper()
	tg, err := rewind.NewTarget(db, rewind.SQLite, "shop")
	if err != nil {
		t.Fatal(err)
	}
	tx, err := tg.BeginAttributed(context.Background(), rewind.Attribution{SessionID: session})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range stmts {
		if _, err := tx.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

func TestRecoveryCLIEndToEnd(t *testing.T) {
	path, db := rcvSetupDB(t)
	typePassphrase(t)
	interactive := false
	old := rcvInteractive
	rcvInteractive = func() bool { return interactive }
	t.Cleanup(func() { rcvInteractive = old })

	out, errOut, code := grdRun(t, "rewind", "capture", "--sqlite", path, "--name", "shop", "--keep", "14d",
		"--check", "no negative totals=SELECT id FROM orders WHERE total_cents < 0")
	if code != 0 || !strings.Contains(out, "Recording changes to shop (SQLite): customers, orders") || !strings.Contains(out, "Undo window: 14 days") {
		t.Fatalf("capture: %d %s %s", code, out, errOut)
	}
	// Nothing marks SQLite changes for the program, so capture says so.
	if !strings.Contains(out, "SQLite changes count as a person's work unless the program marks them") {
		t.Errorf("capture does not say whose work SQLite changes are:\n%s", out)
	}
	rcvCheckWords(t, out)

	rcvAgentWrite(t, db, "ses_bad", `UPDATE orders SET status = 'cancelled', total_cents = 0`, `DELETE FROM orders WHERE id = 3`)
	if _, err := db.Exec(`UPDATE orders SET status = 'shipped' WHERE id = 2`); err != nil {
		t.Fatal(err)
	}

	out, _, code = grdRun(t, "rewind", "sessions")
	if code != 0 || !strings.Contains(out, "ses_bad") || !strings.Contains(out, "4 changes (0 added, 3 changed, 1 deleted)") {
		t.Fatalf("sessions: %d %s", code, out)
	}
	rcvCheckWords(t, out)

	out, _, code = grdRun(t, "rewind", "preview", "ses_bad")
	if code != 0 || !strings.Contains(out, "Conflicts") || !strings.Contains(out, `orders/2 status: "pending" / "cancelled" / "shipped" -> keep now`) ||
		!strings.Contains(out, "1  row the agent deleted, put back") || !strings.Contains(out, "Plan fingerprint:") || !strings.Contains(out, "Cannot be undone here") {
		t.Fatalf("preview: %d %s", code, out)
	}
	rcvCheckWords(t, out)
	var pv rcvPreview
	jout, _, _ := grdRun(t, "--json", "rewind", "preview", "ses_bad")
	if err := json.Unmarshal([]byte(jout), &pv); err != nil || len(pv.Plans) != 1 || !pv.StrictGate {
		t.Fatalf("preview json: %v %s", err, jout)
	}

	// An agent (no terminal) cannot approve; it gets an approval request.
	_, errOut, code = grdRun(t, "rewind", "apply", "ses_bad", "--approve")
	if code != core.ExitRefused || !strings.Contains(errOut, "interactive terminal") {
		t.Fatalf("apply --approve without a terminal: %d %s", code, errOut)
	}
	out, _, code = grdRun(t, "--json", "rewind", "apply", "ses_bad")
	var waiting rcvApplyResult
	if code != core.ExitRefused || json.Unmarshal([]byte(out), &waiting) != nil || !waiting.Waiting || waiting.ApprovalID == "" {
		t.Fatalf("apply without approval: %d %s", code, out)
	}
	if n := rcvScalar(t, db, `SELECT COUNT(*) FROM orders WHERE status = 'cancelled'`); n != 1 {
		t.Fatalf("something was written before approval (%d)", n)
	}
	// A wrong plan fingerprint is refused.
	if _, errOut, code := grdRun(t, "rewind", "apply", "ses_bad", "--approval", waiting.ApprovalID, "--plan", "000000000000"); code != core.ExitRefused || !strings.Contains(errOut, "plan changed") {
		t.Fatalf("apply with a wrong fingerprint: %d %s", code, errOut)
	}
	// A person approves the request.
	sdb, err := store.OpenDefault(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	approvalstest.Approve(t, approvals.New(sdb, approvals.Options{}), waiting.ApprovalID, "alice")
	sdb.Close()
	out, errOut, code = grdRun(t, "rewind", "apply", "ses_bad", "--approval", waiting.ApprovalID, "--plan", rcvShortFP(waiting.Fingerprint), "--agent", "shop-bot")
	if code != 0 || !strings.Contains(out, "Applied and checked") || !strings.Contains(out, `Check "no negative totals" passed`) ||
		!strings.Contains(out, "Suggested Guard rule") || !strings.Contains(out, "agent: shop-bot") {
		t.Fatalf("apply: %d %s %s", code, out, errOut)
	}
	rcvCheckWords(t, out)
	if rcvScalar(t, db, `SELECT COUNT(*) FROM orders WHERE status = 'pending'`) != 2 || rcvScalar(t, db, `SELECT total_cents FROM orders WHERE id = 3`) != 900 ||
		rcvScalar(t, db, `SELECT COUNT(*) FROM orders WHERE id = 2 AND status = 'shipped' AND total_cents = 2500`) != 1 {
		t.Fatal("database not recovered as previewed")
	}
	// The approval is used up.
	if _, _, code := grdRun(t, "rewind", "apply", "ses_bad", "--approval", waiting.ApprovalID); code == 0 {
		t.Fatal("an approval was used twice")
	}
	recID := regexp.MustCompile(`recovery (rec_[0-9a-f]+)`).FindStringSubmatch(out)
	if recID == nil {
		t.Fatalf("no recovery id in: %s", out)
	}
	out, _, code = grdRun(t, "rewind", "verify", recID[1])
	if code != 0 || !strings.Contains(out, "Every row still holds") {
		t.Fatalf("verify recovery: %d %s", code, out)
	}
	out, _, code = grdRun(t, "rewind", "verify")
	if code != 0 || !strings.Contains(out, "shop (SQLite): recording") {
		t.Fatalf("verify capture: %d %s", code, out)
	}
	rcvCheckWords(t, out)

	// Undo at an interactive terminal.
	interactive = true
	out, errOut, code = grdRun(t, "--yes", "rewind", "undo", recID[1], "--approve")
	if code != 0 || !strings.Contains(out, "Undone") {
		t.Fatalf("undo: %d %s %s", code, out, errOut)
	}
	if rcvScalar(t, db, `SELECT COUNT(*) FROM orders WHERE status = 'cancelled'`) != 1 || rcvScalar(t, db, `SELECT COUNT(*) FROM orders`) != 2 {
		t.Fatal("undo did not restore the state before the recovery")
	}
	// Apply again at the terminal.
	out, errOut, code = grdRun(t, "--yes", "rewind", "apply", "ses_bad", "--approve")
	if code != 0 || !strings.Contains(out, "Applied and checked") {
		t.Fatalf("apply --approve: %d %s %s", code, out, errOut)
	}
	out, _, code = grdRun(t, "rewind", "tasks")
	if code != 0 || !strings.Contains(out, "No open tasks") {
		t.Fatalf("tasks: %d %s", code, out)
	}
	// Usage errors.
	if _, _, code := grdRun(t, "rewind", "capture"); code != core.ExitUsage {
		t.Fatalf("capture without a database: %d", code)
	}
	if _, _, code := grdRun(t, "rewind", "preview", "ses_none"); code != core.ExitUsage {
		t.Fatalf("preview of an unknown session: %d", code)
	}
	if _, _, code := grdRun(t, "rewind", "held", "approve", "KST-H-0000000000"); code != 0 && code != core.ExitUsage {
		t.Fatalf("held approve on SQLite: %d", code)
	}
}

func TestRecoveryCLIBlockedPlanWritesNothing(t *testing.T) {
	path, db := rcvSetupDB(t)
	if _, _, code := grdRun(t, "rewind", "capture", "--sqlite", path); code != 0 {
		t.Fatal("capture failed")
	}
	rcvAgentWrite(t, db, "ses_x", `DELETE FROM orders WHERE customer_id = 2`, `DELETE FROM customers WHERE id = 2`)
	if _, err := db.Exec(`INSERT INTO customers VALUES (9, 'b@example.com', 'Someone else')`); err != nil {
		t.Fatal(err)
	}
	old := rcvInteractive
	rcvInteractive = func() bool { return true }
	t.Cleanup(func() { rcvInteractive = old })
	typePassphrase(t)
	out, _, code := grdRun(t, "--yes", "rewind", "apply", "ses_x", "--approve")
	if code != core.ExitRefused || !strings.Contains(out, "Must be resolved") || !strings.Contains(out, "customers/9") {
		t.Fatalf("blocked apply: %d %s", code, out)
	}
	if rcvScalar(t, db, `SELECT COUNT(*) FROM orders`) != 2 {
		t.Fatal("a blocked recovery wrote data")
	}
	out, _, code = grdRun(t, "--yes", "rewind", "apply", "ses_x", "--approve", "--choose", "customers/2=skip", "--choose", "orders/2=skip")
	if code != 0 {
		t.Fatalf("apply with choices: %d %s", code, out)
	}
}

func TestRecoveryCLIDurations(t *testing.T) {
	for in, ok := range map[string]bool{"30d": true, "2w": true, "12h": true, "0d": false, "x": false, "-5m": false} {
		if _, err := rcvDuration(in); (err == nil) != ok {
			t.Errorf("rcvDuration(%q) err=%v", in, err)
		}
	}
	m, tbl, err := rcvMoneySpec("orders:amount=total,unit=major,currency=EUR,customer=cid,status=st,paid=paid|done,orders=true")
	if err != nil || tbl != "orders" || m.Amount != "total" || m.Unit != "major" || m.DefaultCurrency != "EUR" || len(m.Paid) != 2 || !m.Orders {
		t.Fatalf("money spec = %+v %q %v", m, tbl, err)
	}
	if _, _, err := rcvMoneySpec("orders:unit=cents"); err == nil {
		t.Fatal("bad money spec accepted")
	}
}

func rcvScalar(t *testing.T, db *sql.DB, q string) int64 {
	t.Helper()
	var n int64
	if err := db.QueryRow(q).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func rcvShortFP(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

// rcvFakeWoo is a minimal WooCommerce products API for the CLI test.
type rcvFakeWoo struct {
	mu       sync.Mutex
	rows     map[string]map[string]any
	currency string
	readOnly bool // the API key may only read
}

func (f *rcvFakeWoo) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if u, p, ok := r.BasicAuth(); !ok || u != "ck_cli" || p != "cs_cli" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/wp-json/wc/v3/")
	parts := strings.Split(rest, "/")
	w.Header().Set("Content-Type", "application/json")
	if rest == "products/batch" && r.Method == http.MethodPost {
		if f.readOnly {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte("[]"))
		return
	}
	if rest == "data/currencies/current" && f.currency != "" {
		_ = json.NewEncoder(w).Encode(map[string]any{"code": f.currency, "name": "Euro"})
		return
	}
	if parts[0] != "products" {
		// Orders and customers are empty in this shop.
		if len(parts) == 1 && r.Method == http.MethodGet {
			w.Header().Set("X-WP-TotalPages", "1")
			_, _ = w.Write([]byte("[]"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if len(parts) == 1 {
		var list []map[string]any
		for _, id := range []string{"1", "2"} {
			if row, ok := f.rows[id]; ok {
				list = append(list, row)
			}
		}
		w.Header().Set("X-WP-TotalPages", "1")
		_ = json.NewEncoder(w).Encode(list)
		return
	}
	row, ok := f.rows[parts[1]]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if r.Method == http.MethodPut {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		for k, v := range body {
			row[k] = v
		}
	}
	_ = json.NewEncoder(w).Encode(row)
}

// REC-003: Shopify says what an access token may do, so a token that cannot
// write everything back is named when the store is added, not during a
// recovery.
func TestREQ_REC003_ShopifyAccessIsChecked(t *testing.T) {
	t.Setenv("KESTIRO_HOME", t.TempDir())
	t.Setenv("KESTIRO_STORE_TOKEN", "shpat_cli")
	scopes := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		name := strings.TrimSuffix(r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:], ".json")
		switch {
		case r.Header.Get("X-Shopify-Access-Token") != "shpat_cli":
			http.Error(w, `{"errors":"no"}`, http.StatusUnauthorized)
		case r.URL.Path == "/admin/oauth/access_scopes.json" && scopes == "":
			http.NotFound(w, r)
		case r.URL.Path == "/admin/oauth/access_scopes.json":
			var list []map[string]string
			for _, s := range strings.Fields(scopes) {
				list = append(list, map[string]string{"handle": s})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"access_scopes": list})
		case name == "shop":
			fmt.Fprint(w, `{"shop":{"currency":"INR"}}`)
		default:
			fmt.Fprintf(w, `{%q:[]}`, name)
		}
	}))
	defer srv.Close()
	add := func() (string, string, int) {
		return grdRun(t, "recover", "store", "add", "shop", "--platform", "shopify", "--url", srv.URL)
	}
	const all = "read_all_orders write_orders write_products write_customers write_inventory"
	for _, tt := range []struct {
		scopes   string
		code     int
		has, not []string
	}{
		{"", 0, nil, []string{"access token"}}, // the store does not say
		{all, 0, []string{"Recording changes to shop (Shopify)", "counted in INR"}, []string{"access token"}},
		{"read_orders read_products", core.ExitUsage, []string{"Add read_customers to"}, []string{"read_orders"}},
		{"read_all_orders read_orders read_products read_customers write_products", 0, []string{"a recovery needs write_orders, write_customers, write_inventory."}, []string{"60 days"}},
		{strings.TrimPrefix(all, "read_all_orders "), 0, []string{"last 60 days"}, []string{"cannot write"}},
	} {
		scopes = tt.scopes
		out, errOut, code := add()
		if code != tt.code {
			t.Fatalf("%q: exit %d: %s%s", tt.scopes, code, out, errOut)
		}
		for _, s := range tt.has {
			if !strings.Contains(out+errOut, s) {
				t.Errorf("%q: %q is missing in: %s%s", tt.scopes, s, out, errOut)
			}
		}
		for _, s := range tt.not {
			if strings.Contains(out+errOut, s) {
				t.Errorf("%q: %q is in: %s%s", tt.scopes, s, out, errOut)
			}
		}
		rcvCheckWords(t, out+errOut)
	}
}

func TestRecoveryCLIStore(t *testing.T) {
	t.Setenv("KESTIRO_HOME", t.TempDir())
	shop := &rcvFakeWoo{rows: map[string]map[string]any{
		"1": {"id": 1, "name": "Mug", "regular_price": "10.00", "status": "publish"},
		"2": {"id": 2, "name": "Cap", "regular_price": "15.00", "status": "publish"},
	}}
	srv := httptest.NewServer(shop)
	defer srv.Close()
	typePassphrase(t)
	interactive := true
	old := rcvInteractive
	rcvInteractive = func() bool { return interactive }
	t.Cleanup(func() { rcvInteractive = old })

	// Credentials only come from the environment.
	if _, errOut, code := grdRun(t, "rewind", "store", "add", "shop", "--platform", "woocommerce", "--url", srv.URL); code != core.ExitUsage ||
		!strings.Contains(errOut, "KESTIRO_STORE_KEY") {
		t.Fatalf("add without credentials: %d %s", code, errOut)
	}
	t.Setenv("KESTIRO_STORE_KEY", "ck_cli")
	t.Setenv("KESTIRO_STORE_SECRET", "cs_cli")
	if _, errOut, code := grdRun(t, "rewind", "store", "add", "shop", "--platform", "woocommerce", "--url", "http://shop.example.com"); code != core.ExitUsage ||
		!strings.Contains(errOut, "https") {
		t.Fatalf("add over plain http: %d %s", code, errOut)
	}
	if _, _, code := grdRun(t, "rewind", "store", "add", "shop", "--platform", "magento", "--url", srv.URL); code != core.ExitUsage {
		t.Fatalf("unknown platform: %d", code)
	}
	out, errOut, code := grdRun(t, "rewind", "store", "add", "shop", "--platform", "woocommerce", "--url", srv.URL, "--keep", "14d")
	if code != 0 || !strings.Contains(out, "Recording changes to shop (WooCommerce)") || !strings.Contains(out, "2 products") ||
		!strings.Contains(out, "Undo window: 14 days") || strings.Contains(out, "cs_cli") {
		t.Fatalf("add: %d %s %s", code, out, errOut)
	}
	// Refunds do not name their currency, so the store is asked for it.
	if !strings.Contains(out, "did not say which currency") {
		t.Fatalf("the assumed currency is not said: %s", out)
	}
	shop.currency = "eur"
	if out, errOut, code := grdRun(t, "rewind", "store", "add", "shop", "--platform", "woocommerce", "--url", srv.URL, "--keep", "14d", "--no-snapshot"); code != 0 ||
		!strings.Contains(out, "counted in EUR") {
		t.Fatalf("the store's own currency is not used: %d %s %s", code, out, errOut)
	}
	if strings.Contains(out, "can only read") {
		t.Fatalf("a key that may write is called read-only: %s", out)
	}
	shop.readOnly = true
	if out, _, code := grdRun(t, "rewind", "store", "add", "shop", "--platform", "woocommerce", "--url", srv.URL, "--keep", "14d", "--no-snapshot"); code != 0 ||
		!strings.Contains(out, "This API key can only read") {
		t.Fatalf("a read-only key is not said: %d %s", code, out)
	}
	shop.readOnly = false
	if _, _, code := grdRun(t, "rewind", "store", "add", "shop", "--platform", "woocommerce", "--url", srv.URL, "--currency", "euros"); code != core.ExitUsage {
		t.Fatalf("an unknown currency is accepted: %d", code)
	}
	rcvCheckWords(t, out)

	// The agent changes both prices through Kestiro's gateway.
	sdb, err := store.OpenDefault(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	local, err := rewind.OpenLocal(context.Background(), sdb)
	if err != nil {
		t.Fatal(err)
	}
	c, err := local.StoreCapture(context.Background(), "shop")
	if err != nil {
		t.Fatal(err)
	}
	conn, err := c.Src.Connector(srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"1", "2"} {
		before, _, _ := conn.Get(context.Background(), "products", id)
		if err := conn.Put(context.Background(), "products", id, rewind.Row{"regular_price": "0.01"}, ""); err != nil {
			t.Fatal(err)
		}
		after, _, _ := conn.Get(context.Background(), "products", id)
		if err := c.RecordAgentWrite(context.Background(), "ses_shopbot", "products", id, before, after, false); err != nil {
			t.Fatal(err)
		}
	}
	sdb.Close()

	out, _, code = grdRun(t, "rewind", "store", "sessions", "shop")
	if code != 0 || !strings.Contains(out, "ses_shopbot") || !strings.Contains(out, "2 changes (0 added, 2 changed, 0 deleted)") {
		t.Fatalf("sessions: %d %s", code, out)
	}
	out, _, code = grdRun(t, "rewind", "store", "preview", "shop", "ses_shopbot")
	if code != 0 || !strings.Contains(out, "Store shop (WooCommerce)") || !strings.Contains(out, "2  objects restored") || !strings.Contains(out, "Plan fingerprint:") {
		t.Fatalf("preview: %d %s", code, out)
	}
	rcvCheckWords(t, out)

	// An agent without a terminal cannot approve.
	interactive = false
	if _, errOut, code := grdRun(t, "rewind", "store", "apply", "shop", "ses_shopbot", "--approve"); code != core.ExitRefused || !strings.Contains(errOut, "interactive terminal") {
		t.Fatalf("apply --approve without a terminal: %d %s", code, errOut)
	}
	if shop.rows["1"]["regular_price"] != "0.01" {
		t.Fatal("something was written before approval")
	}
	interactive = true
	out, errOut, code = grdRun(t, "--yes", "rewind", "store", "apply", "shop", "ses_shopbot", "--approve", "--agent", "shop-bot")
	if code != 0 || !strings.Contains(out, "Applied and checked") || !strings.Contains(out, "Suggested Guard rule") {
		t.Fatalf("apply: %d %s %s", code, out, errOut)
	}
	rcvCheckWords(t, out)
	if shop.rows["1"]["regular_price"] != "10.00" || shop.rows["2"]["regular_price"] != "15.00" {
		t.Fatalf("store not recovered: %v", shop.rows)
	}
	recID := regexp.MustCompile(`recovery (rec_[0-9a-f]+)`).FindStringSubmatch(out)
	if recID == nil {
		t.Fatalf("no recovery id in %s", out)
	}
	if _, errOut, code := grdRun(t, "rewind", "undo", recID[1], "--approve"); code != core.ExitUsage || !strings.Contains(errOut, "kestiro recover store undo shop") {
		t.Fatalf("generic undo of a store recovery: %d %s", code, errOut)
	}
	out, errOut, code = grdRun(t, "--yes", "rewind", "store", "undo", "shop", recID[1], "--approve")
	if code != 0 || !strings.Contains(out, "Undone") {
		t.Fatalf("undo: %d %s %s", code, out, errOut)
	}
	if shop.rows["1"]["regular_price"] != "0.01" {
		t.Fatalf("undo did not restore the state before the recovery: %v", shop.rows)
	}
	out, _, code = grdRun(t, "rewind", "store", "list")
	if code != 0 || !strings.Contains(out, "shop  WooCommerce") || strings.Contains(out, "cs_cli") {
		t.Fatalf("list: %d %s", code, out)
	}
	if _, _, code := grdRun(t, "rewind", "store", "preview", "nope", "ses_x"); code != core.ExitUsage {
		t.Fatalf("unknown store: %d", code)
	}
}

// The preview shows bytes as bytes, not in the form Kestiro keeps them in.
func TestRecoverPreviewShowsBytes(t *testing.T) {
	for in, want := range map[string]string{
		"kst:blob:0900FF":        "0x0900FF (3 bytes)",
		"kst:text:kst:blob:0900": `"kst:blob:0900"`,
		"paid":                   `"paid"`,
	} {
		if got := rcvVal(in); got != want {
			t.Errorf("%s is shown as %s, want %s", in, got, want)
		}
	}
	if got := rcvVal("kst:blob:" + strings.Repeat("AB", 500)); got != "0x"+strings.Repeat("AB", 32)+"... (500 bytes)" {
		t.Errorf("a long value is shown as %s", got)
	}
}

func TestRecoverStoreListenSchedule(t *testing.T) {
	for in, want := range map[string]time.Duration{"0": 0, "15m": 15 * time.Minute, "1d": 24 * time.Hour} {
		if d, err := rcvEvery(in); err != nil || d != want {
			t.Errorf("--every %s: %v %v", in, d, err)
		}
	}
	for _, in := range []string{"-5m", "0d", "often"} {
		if _, err := rcvEvery(in); err == nil {
			t.Errorf("--every %s is accepted", in)
		}
	}
}
