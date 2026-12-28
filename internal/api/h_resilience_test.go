// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"archive/tar"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/extensions/connectors"
	"github.com/codefreex/kestiro/pkg/resilience"
	"github.com/codefreex/kestiro/pkg/rewind"
	"github.com/codefreex/kestiro/pkg/rewind/placetest"
)

const recBase = "/api/v1/resilience"

type recEnv struct {
	*testEnv
	l *rewind.Local
}

func recoveryEnv(t *testing.T, opts ...func(*Options)) *recEnv {
	t.Helper()
	t.Setenv("KESTIRO_KEY_PASSPHRASE", "correct horse battery staple")
	was := resilienceEvery
	resilienceEvery = 60 * time.Millisecond
	t.Cleanup(func() { resilienceEvery = was })
	e := newTestEnv(t, opts...)
	l, err := rewind.OpenLocal(context.Background(), e.db)
	if err != nil {
		t.Fatal(err)
	}
	return &recEnv{testEnv: e, l: l}
}

// want sends a request, checks the status and that nothing is null that the
// console does not expect.
func want[T any](e *recEnv, method, path string, body any, status int) T {
	e.t.Helper()
	var r resp
	if method == "GET" {
		r = e.get(path)
	} else {
		r = e.send(method, path, body)
	}
	if r.StatusCode != status {
		e.t.Fatalf("%s %s: %d, want %d: %s", method, path, r.StatusCode, status, r.body)
	}
	var v T
	if len(r.body) > 0 {
		r.json(e.t, &v)
	}
	if status < 300 {
		e.noNullsIn(path, r.body)
	}
	return v
}

func (e *recEnv) noNullsIn(what string, body []byte) {
	e.t.Helper()
	may := map[string]bool{"next_cursor": true, "subject": true, "error": true, "result": true}
	for _, m := range regexp.MustCompile(`(?m)^\s*(\w+)\??: [^;]*\| null`).FindAllStringSubmatch(recTypes(e.t), -1) {
		may[m[1]] = true
	}
	for _, m := range regexp.MustCompile(`"(\w+)": ?null`).FindAllStringSubmatch(string(body), -1) {
		if !may[m[1]] {
			e.t.Errorf("%s sends %s as null", what, m[1])
		}
	}
}

func recTypes(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "web", "console", "src", "features", "recovery", "types.ts"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func (e *recEnv) check(id string) ResilienceCheck {
	e.t.Helper()
	return want[ResilienceCheck](e, "GET", recBase+"/checks/"+id, nil, 200)
}

// add sets a check up and waits for its first result.
func (e *recEnv) add(kind, name string, cfg any) ResilienceCheck {
	e.t.Helper()
	c := want[ResilienceCheck](e, "POST", recBase+"/checks", map[string]any{"kind": kind, "name": name, "every_minutes": 0, "config": cfg}, 201)
	if kind == "watch" {
		return c
	}
	return e.until(c.ID, func(c ResilienceCheck) bool { return c.Last != nil && !c.Running })
}

func (e *recEnv) until(id string, ok func(ResilienceCheck) bool) ResilienceCheck {
	e.t.Helper()
	end := time.Now().Add(50 * time.Second)
	for {
		c := e.check(id)
		if ok(c) {
			return c
		}
		if time.Now().After(end) {
			b, _ := json.Marshal(c)
			e.t.Fatalf("it did not happen: %s", b)
		}
		time.Sleep(40 * time.Millisecond)
	}
}

func (e *recEnv) decide(id, decision string) {
	e.t.Helper()
	if decision == "approve" {
		// What changes the world needs the person's device as well.
		if r := e.send("POST", "/api/v1/approvals/"+id+"/decide", map[string]any{"decision": decision}); problemOf(e.t, r).Code != "device_confirmation" {
			e.t.Fatalf("it was approved without a device: %d %s", r.StatusCode, r.body)
		}
		if r := e.approveWithDevice(id); r.StatusCode != 200 {
			e.t.Fatalf("approve: %d %s", r.StatusCode, r.body)
		}
		return
	}
	want[Approval](e, "POST", "/api/v1/approvals/"+id+"/decide", map[string]any{"decision": decision, "reason": "looked at it"}, 200)
}

func (e *recEnv) lite(name, script string) *sql.DB {
	e.t.Helper()
	p := filepath.Join(e.t.TempDir(), "shop.db")
	if err := e.l.SaveSource(context.Background(), rewind.Source{Name: name, Engine: rewind.SQLite, DSN: p, Display: p, Env: "dev"}); err != nil {
		e.t.Fatal(err)
	}
	if err := rewind.CreateSQLite(context.Background(), p); err != nil {
		e.t.Fatal(err)
	}
	x, err := rewind.Open(context.Background(), rewind.SQLite, p, name)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { x.Close() })
	if _, err := x.DB.Exec(script); err != nil {
		e.t.Fatal(err)
	}
	return x.DB
}

func resultOf[T any](t *testing.T, r *resilience.Run) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(r.Result, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// From the page: compare payments, shop and database, plan the repair, have
// it approved, and take it back. A refund stays a step for a person.
func TestREQ_REC008_ConsoleComparesAndRepairsAfterApproval(t *testing.T) {
	e := recoveryEnv(t)
	st, shop := placetest.NewStripe(t), placetest.NewWooCommerce(t)
	for _, s := range []rewind.StoreSource{{Name: "Stripe", Kind: rewind.StoreStripe, URL: st.URL, Key: st.Key}, {Name: "Shop", Kind: rewind.StoreWooCommerce, URL: shop.URL, Key: shop.Key, Secret: shop.Secret}} {
		if err := e.l.SaveStore(context.Background(), s); err != nil {
			t.Fatal(err)
		}
	}
	db := e.lite("Billing", `CREATE TABLE orders(id INTEGER PRIMARY KEY, order_number TEXT, payment_intent_id TEXT, total_cents INTEGER, currency TEXT, status TEXT, refunded_cents INTEGER DEFAULT 0, created_at TEXT)`)
	at := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Second)
	put := func(n, row int64) string {
		id := shop.Add("orders", at, map[string]any{"status": "processing", "total": "49.00", "currency": "EUR", "payment_method": "stripe"})
		pi := fmt.Sprintf("pi_%d", n)
		ch := st.Add("charges", at, map[string]any{"amount": 4900, "amount_captured": 4900, "currency": "eur", "status": "succeeded", "captured": true, "paid": true, "payment_intent": pi, "customer": fmt.Sprintf("cus_%d", n), "metadata": map[string]any{"order_id": id}})
		shop.Edit("orders", id, map[string]any{"transaction_id": ch})
		if _, err := db.Exec(`INSERT INTO orders(order_number, payment_intent_id, total_cents, currency, status, created_at) VALUES (?,?,?,?,?,?)`, id, pi, row, "EUR", "paid", at.Format("2006-01-02 15:04:05")); err != nil {
			t.Fatal(err)
		}
		return id
	}
	for n := range int64(5) {
		put(n+10, 4900)
	}
	wrong := put(1, 490)
	put(2, 4900)
	st.Add("charges", at.Add(20*time.Second), map[string]any{"amount": 4900, "currency": "eur", "status": "succeeded", "captured": true, "customer": "cus_2", "payment_intent": "pi_again"})

	places := want[ResiliencePlaces](e, "GET", recBase+"/places", nil, 200)
	if len(places.Databases) < 1 || len(places.Shops) != 1 || len(places.Stripe) != 1 {
		t.Fatalf("places: %+v", places)
	}
	if r := e.send("POST", recBase+"/checks", map[string]any{"kind": "compare", "name": "Money", "config": map[string]any{"stripe": "Nothing"}}); r.StatusCode != 422 {
		t.Fatalf("an unknown account: %d %s", r.StatusCode, r.body)
	}
	c := e.add("compare", "Money", map[string]any{"stripe": "Stripe", "store": "Shop", "database": "Billing"})
	if r := e.send("POST", recBase+"/checks", map[string]any{"kind": "compare", "name": "Money", "config": map[string]any{"stripe": "Stripe", "store": "Shop"}}); r.StatusCode != 422 {
		t.Fatalf("the same name twice: %d", r.StatusCode)
	}
	res := resultOf[resilience.CompareResult](t, c.Last)
	picks, money := map[string]string{}, ""
	for _, x := range res.Cases {
		switch x.Rule {
		case "amount-database":
			picks[x.ID] = "amount"
		case "paid-twice":
			picks[x.ID], money = "refund", x.ID
		}
		if x.FindingUID == "" {
			t.Errorf("%s has no finding", x.ID)
		}
	}
	if len(res.Cases) != 2 || len(picks) != 2 {
		t.Fatalf("cases: %+v", res.Cases)
	}
	total := func() (n int) {
		if err := db.QueryRow(`SELECT total_cents FROM orders WHERE order_number = ?`, wrong).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return
	}
	p := want[resilience.Repair](e, "POST", recBase+"/checks/"+c.ID+"/repairs", map[string]any{"choices": picks}, 201)
	if p.Status != "draft" || len(p.Steps) != 2 {
		t.Fatalf("plan: %+v", p)
	}
	apply := recBase + "/repairs/" + p.ID + "/apply"
	// A denied repair writes nothing and can be asked for again.
	w := want[resilience.Repair](e, "POST", apply, nil, 202)
	e.decide(w.Approval, "deny")
	repair := func(status string) resilience.Repair {
		t.Helper()
		var r resilience.Repair
		for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(30 * time.Millisecond) {
			if r = want[resilience.Repair](e, "GET", recBase+"/repairs/"+p.ID, nil, 200); r.Status == status {
				return r
			}
		}
		t.Fatalf("the repair is %s, want %s: %+v", r.Status, status, r)
		return r
	}
	if r := repair("draft"); !strings.Contains(r.Note, "denied") || total() != 490 {
		t.Fatalf("after a no: %+v %d", r, total())
	}
	w = want[resilience.Repair](e, "POST", apply, nil, 202)
	if w.Status != "waiting" || total() != 490 {
		t.Fatalf("it was written before the approval: %+v", w)
	}
	e.decide(w.Approval, "approve")
	r := repair("applied")
	if total() != 4900 || r.ApprovedBy != "pat" {
		t.Fatalf("after a yes: %+v %d", r, total())
	}
	for i, s := range r.Steps {
		if s.Case != money {
			continue
		}
		if s.Kind != resilience.StepTask || s.State == "done" {
			t.Fatalf("a refund must stay with a person: %+v", s)
		}
		done := want[resilience.Repair](e, "POST", fmt.Sprintf("%s/repairs/%s/steps/%d/done", recBase, p.ID, i), nil, 200)
		if done.Steps[i].State != "done" {
			t.Fatalf("step: %+v", done.Steps[i])
		}
	}
	if len(st.Writes) != 0 {
		t.Fatalf("Kestiro wrote to Stripe: %v", st.Writes)
	}
	back := want[resilience.Repair](e, "POST", recBase+"/repairs/"+p.ID+"/undo", nil, 201)
	if back.Status != "draft" || len(back.Steps) != 1 {
		t.Fatalf("undo: %+v", back)
	}
	if l := want[Page[resilience.Repair]](e, "GET", recBase+"/checks/"+c.ID+"/repairs", nil, 200); len(l.Items) != 2 {
		t.Fatalf("%d repairs", len(l.Items))
	}
}

// A backup of files is restored and timed; a restore that a person did counts
// as well, and Stop agents holds new tests.
func TestREQ_EID010_ConsoleProvesARestore(t *testing.T) {
	e := recoveryEnv(t)
	dir := t.TempDir()
	f, err := os.Create(filepath.Join(dir, "invoices.tar"))
	if err != nil {
		t.Fatal(err)
	}
	w := tar.NewWriter(f)
	text := strings.Repeat("invoice ", 60)
	for i := range 6 {
		_ = w.WriteHeader(&tar.Header{Name: fmt.Sprintf("invoice-%d.txt", i), Mode: 0o600, Size: int64(len(text)), ModTime: time.Now()})
		_, _ = w.Write([]byte(text))
	}
	if w.Close() != nil || f.Close() != nil {
		t.Fatal("the backup was not made")
	}
	c := e.add("backup", "Invoices", map[string]any{"holds": "files", "folder": dir})
	if c.ProvenMS != 0 || c.Last.Status == resilience.StatusOK {
		t.Fatalf("a backup that was never restored: %+v", c)
	}
	j := want[Job](e, "POST", recBase+"/checks/"+c.ID+"/restore-test", nil, 202)
	if j = e.waitJob(j.ID); j.Status != "done" {
		t.Fatalf("restore: %+v", j)
	}
	c = e.check(c.ID)
	if c.Restore == nil || c.Restore.What != "restore" {
		t.Fatalf("no restore: %+v", c)
	}
	res := resultOf[resilience.RestoreResult](t, c.Restore)
	if !res.Passed || res.TotalMS <= 0 {
		t.Fatalf("restore: %+v", res)
	}
	j = want[Job](e, "POST", recBase+"/checks/"+c.ID+"/run", nil, 202)
	e.waitJob(j.ID)
	if c = e.check(c.ID); c.ProvenMS != res.TotalMS || c.ProvenAt == nil {
		t.Fatalf("proven %d, measured %d", c.ProvenMS, res.TotalMS)
	}
	if r := e.send("POST", recBase+"/checks/"+c.ID+"/tested", map[string]any{"minutes": 0, "passed": true}); r.StatusCode != 422 {
		t.Fatalf("no time: %d", r.StatusCode)
	}
	want[ResilienceCheck](e, "POST", recBase+"/checks/"+c.ID+"/tested", map[string]any{"minutes": 42, "passed": true, "note": "Whole server"}, 200)
	if l := want[Page[resilience.Run]](e, "GET", recBase+"/checks/"+c.ID+"/runs?what=restore", nil, 200); len(l.Items) != 2 {
		t.Fatalf("%d restores", len(l.Items))
	}
	if r := e.send("POST", "/api/v1/guard/kill", map[string]any{"scope": "global", "reason": "test"}); r.StatusCode >= 300 {
		t.Fatalf("stop: %d %s", r.StatusCode, r.body)
	}
	if r := e.send("POST", recBase+"/checks/"+c.ID+"/restore-test", nil); r.StatusCode != 409 {
		t.Fatalf("while stopped: %d", r.StatusCode)
	}
	want[any](e, "DELETE", recBase+"/checks/"+c.ID, nil, 204)
	want[any](e, "GET", recBase+"/checks/"+c.ID, nil, 404)
}

// The console itself notices an encryption burst, saves the state from
// before and asks a person whether to cut the computer off.
func TestREQ_EID010_ConsoleNoticesABurst(t *testing.T) {
	e := recoveryEnv(t)
	docs := t.TempDir()
	name := func(i int) string { return filepath.Join(docs, fmt.Sprintf("report%d.txt", i)) }
	old := time.Now().Add(-time.Hour)
	for i := range 25 {
		if err := os.WriteFile(name(i), []byte(strings.Repeat("A line of the report. ", 200)), 0o600); err != nil {
			t.Fatal(err)
		}
		_ = os.Chtimes(name(i), old, old)
	}
	c := e.add("watch", "Documents", map[string]any{"folder": docs, "action": "alert"})
	if c = e.until(c.ID, func(c ResilienceCheck) bool { return c.LookedAt != nil }); c.Files != 25 || c.Problem != "" || c.Last != nil {
		t.Fatalf("first look: %+v", c)
	}
	start := time.Now()
	for i := range 25 {
		b := make([]byte, 6000)
		_, _ = rand.Read(b)
		if err := os.WriteFile(name(i), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c = e.until(c.ID, func(c ResilienceCheck) bool { return c.Last != nil && c.Last.Status == resilience.StatusAttention })
	b := resultOf[resilience.Burst](t, c.Last)
	t.Logf("noticed and asked: state safe after %d ms, person asked after %d ms", b.SafeMS, b.AskedMS)
	if b.Kind != resilience.BurstEncryption || b.Approval == "" || b.SafeMS > 60000 || b.AskedMS > 60000 || time.Since(start) > 60*time.Second {
		t.Fatalf("burst: %+v", b)
	}
	e.decide(b.Approval, "deny")
	c = e.until(c.ID, func(c ResilienceCheck) bool { return resultOf[resilience.Burst](t, c.Last).Answered })
	c = want[ResilienceCheck](e, "POST", recBase+"/checks/"+c.ID+"/close", nil, 200)
	if x := resultOf[resilience.Burst](t, c.Last); x.HandledBy != "pat" {
		t.Fatalf("closed: %+v", x)
	}
	// What the attack wrote can be taken back in one go.
	rc := want[Recovery](e, "POST", "/api/v1/recoveries", map[string]any{"session_ids": []string{b.Session}}, 202)
	rc = waitRecovery(t, e.testEnv, rc.ID, "draft")
	if rc.Totals == nil || rc.Totals.Restore != 25 {
		t.Fatalf("the preview: %+v", rc.Totals)
	}
}

func TestREQ_DET026_ConsoleShowsFaultsInData(t *testing.T) {
	e := recoveryEnv(t)
	e.lite("Shop data", `CREATE TABLE customers(id INTEGER PRIMARY KEY, email TEXT);
CREATE TABLE orders(id INTEGER PRIMARY KEY, customer_id INTEGER REFERENCES customers(id));
INSERT INTO customers VALUES (1,'a@example.com'),(2,'b@example.com');
PRAGMA foreign_keys=OFF;
INSERT INTO orders VALUES (1,1),(2,2),(3,77);`)
	c := e.add("health", "Shop data", map[string]any{"place": "Shop data"})
	res := resultOf[resilience.HealthResult](t, c.Last)
	if len(res.Faults) != 1 || !res.Faults[0].Sure || res.Faults[0].Rows != 1 || res.Faults[0].FindingUID == "" {
		t.Fatalf("faults: %+v", res.Faults)
	}
	if r := e.get("/api/v1/findings/" + res.Faults[0].FindingUID); r.StatusCode != 200 {
		t.Fatalf("finding: %d", r.StatusCode)
	}
	if l := want[Page[ResilienceCheck]](e, "GET", recBase+"/checks?kind=health", nil, 200); len(l.Items) != 1 {
		t.Fatalf("%d checks", len(l.Items))
	}
	if r := e.get(recBase + "/checks?kind=other"); r.StatusCode != 422 {
		t.Fatalf("an unknown kind: %d", r.StatusCode)
	}
}

func TestREQ_CON007_ConsoleReadsAndRecordsASite(t *testing.T) {
	e := recoveryEnv(t)
	shop := placetest.NewWooCommerce(t)
	shop.Pages["system_status"] = map[string]any{"environment": map[string]any{"version": "9.0", "wp_version": "6.1", "php_version": "7.4.3", "site_url": shop.URL}, "security": map[string]any{"secure_connection": true, "hide_errors": false}, "active_plugins": []any{}, "inactive_plugins": []any{}}
	want[any](e, "POST", "/api/v1/connectors/woocommerce/connect", map[string]any{"token": shop.Key + ":" + shop.Secret, "base_url": shop.URL}, 200)
	l := want[Page[connectors.SiteState]](e, "GET", "/api/v1/sites", nil, 200)
	if len(l.Items) != 1 || !l.Items[0].Connected || l.Items[0].Report != nil {
		t.Fatalf("sites: %+v", l.Items)
	}
	id := l.Items[0].ID
	j := want[Job](e, "POST", "/api/v1/sites/"+id+"/look", nil, 202)
	if j = e.waitJob(j.ID); j.Status != "done" {
		t.Fatalf("look: %+v", j)
	}
	s := want[connectors.SiteState](e, "GET", "/api/v1/sites/"+id, nil, 200)
	if s.Report == nil || len(s.Report.Issues) == 0 || s.LookedAt == nil {
		t.Fatalf("report: %+v", s)
	}
	if b := e.get("/api/v1/findings?limit=100").body; !strings.Contains(string(b), s.Report.Issues[0].Title) {
		t.Fatalf("no finding: %s", b)
	}
	s = want[connectors.SiteState](e, "POST", "/api/v1/sites/"+id+"/record", nil, 200)
	if s.Recorded == "" {
		t.Fatalf("not recorded: %+v", s)
	}
	want[any](e, "GET", "/api/v1/sites/site_none", nil, 404)
}

// Only a person at the console sets checks up, asks for a repair or closes a
// warning.
func TestResilience_ChangesNeedAPerson(t *testing.T) {
	e := recoveryEnv(t, func(o *Options) { o.Interactive = false })
	for _, p := range []string{"/resilience/checks", "/resilience/checks/x/tested", "/resilience/checks/x/close", "/resilience/repairs/x/apply", "/resilience/repairs/x/steps/0/done", "/sites/x/record"} {
		if r := e.send("POST", "/api/v1"+p, map[string]any{}); r.StatusCode != 403 {
			t.Errorf("%s: %d", p, r.StatusCode)
		}
	}
}

// TestResilience_GoTypesMatchConsoleTypes keeps the console's types in step
// with these Go types.
func TestResilience_GoTypesMatchConsoleTypes(t *testing.T) {
	src := recTypes(t)
	field := regexp.MustCompile(`(?m)^\s*(\w+)(\?)?\s*:`)
	for name, v := range map[string]any{"CheckRun": resilience.Run{}, "RecoveryCheck": ResilienceCheck{}, "RecoveryCheckInput": ResilienceCheckInput{}, "OwnRule": resilience.Rule{}, "BackupConfig": resilience.Backup{},
		"BackupCopy": resilience.Copy{}, "BackupQuestion": resilience.Test{}, "BackupResult": resilience.BackupResult{}, "RestoredTable": resilience.TableRows{}, "RestoreResult": resilience.RestoreResult{},
		"WatchConfig": resilience.Watch{}, "WarningStep": resilience.Step{}, "WarningResult": resilience.Burst{}, "CompareConfig": resilience.Compare{}, "OrderColumns": resilience.Columns{}, "CompareResult": resilience.CompareResult{},
		"JobStage": resilience.JobStep{}, "JobWay": resilience.Way{}, "JobsConfig": resilience.Jobs{}, "JobsResult": resilience.JobsResult{}, "HealthConfig": resilience.Health{}, "DataFault": resilience.Fault{}, "HealthResult": resilience.HealthResult{},
		"CaseRef": resilience.Ref{}, "CaseOption": resilience.Option{}, "RecoveryCase": resilience.Case{}, "RepairStep": resilience.RepairStep{}, "Repair": resilience.Repair{}, "RecoveryPlace": ResiliencePlace{}, "RecoveryPlaces": ResiliencePlaces{},
		"Site": connectors.SiteState{}, "SiteReport": connectors.SiteReport{}, "SiteItem": connectors.SiteItem{}, "SiteIssue": connectors.SiteIssue{}} {
		m := regexp.MustCompile(`export interface ` + name + `\s*\{([^}]*)\}`).FindStringSubmatch(src)
		if m == nil {
			t.Errorf("the console type %s is missing", name)
			continue
		}
		ts := map[string]bool{}
		for _, fm := range field.FindAllStringSubmatch(m[1], -1) {
			ts[fm[1]] = fm[2] == "?"
		}
		gf := goFields(reflect.TypeOf(v))
		for k, omit := range gf {
			if opt, ok := ts[k]; !ok || omit && !opt {
				t.Errorf("%s.%s: in the console %v, may be absent %v, in Go it may be absent %v", name, k, ok, opt, omit)
			}
		}
		for k := range ts {
			if _, ok := gf[k]; !ok {
				t.Errorf("%s.%s is not sent by the server", name, k)
			}
		}
	}
}
