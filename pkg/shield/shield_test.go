// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package shield

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/store"
)

// ---------------------------------------------------------------------------
// helpers

type memSink struct {
	mu  sync.Mutex
	evs []Event
}

func (m *memSink) Record(e Event) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.evs = append(m.evs, e)
}

func (m *memSink) all() []Event {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Event(nil), m.evs...)
}

type upstream struct {
	srv  *httptest.Server
	hits atomic.Int64
	last atomic.Value // *http.Request headers
	body atomic.Value // string
}

func newUpstream(t *testing.T) *upstream {
	u := &upstream{}
	u.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.hits.Add(1)
		b, _ := io.ReadAll(r.Body)
		u.body.Store(string(b))
		u.last.Store(r.Header.Clone())
		fmt.Fprint(w, "app says hello")
	}))
	t.Cleanup(u.srv.Close)
	return u
}

func newTestProxy(t *testing.T, eng *Engine, sink Sink) (*Proxy, *upstream) {
	up := newUpstream(t)
	u, _ := url.Parse(up.srv.URL)
	p, err := NewProxy(ProxyConfig{Upstream: u, Engine: eng, Sink: sink})
	if err != nil {
		t.Fatal(err)
	}
	return p, up
}

func do(t *testing.T, h http.Handler, method, target, body, ctype string) *httptest.ResponseRecorder {
	t.Helper()
	var r *http.Request
	if body != "" {
		r = httptest.NewRequest(method, target, strings.NewReader(body))
		r.Header.Set("Content-Type", ctype)
	} else {
		r = httptest.NewRequest(method, target, nil)
	}
	r.Header.Set("User-Agent", "Mozilla/5.0 test")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func policy(mode Mode) Policy {
	p := DefaultPolicy()
	p.Mode = mode
	p.RateLimit.Enabled = false
	return p
}

func openDB(t *testing.T) *store.DB {
	t.Helper()
	db, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "k.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

// attacks used across mode tests: one per category.
var modeAttacks = []struct {
	name, method, target, body, ctype string
	cat                               Category
}{
	{"sqli", "GET", "/items?id=1%27%20OR%20%271%27%3D%271", "", "", CatSQLi},
	{"xss", "POST", "/comment", "text=%3Cscript%3Ealert(1)%3C%2Fscript%3E", "application/x-www-form-urlencoded", CatXSS},
	{"traversal", "GET", "/download?file=..%2F..%2Fetc%2Fhosts", "", "", CatTraversal},
	{"cmdi", "POST", "/ping", `{"host":"127.0.0.1; cat /etc/passwd"}`, "application/json", CatCmdi},
	{"ssrf", "POST", "/fetch", `{"url":"http://169.254.169.254/latest/meta-data/"}`, "application/json", CatSSRF},
	{"xxe", "POST", "/import", `<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><r>&x;</r>`, "application/xml", CatXXE},
}

var benignRequests = []struct{ method, target, body, ctype string }{
	{"GET", "/items?id=42&sort=price", "", ""},
	{"GET", "/search?q=Tom%20%26%20Jerry%3B%20cat%20food", "", ""},
	{"POST", "/comment", "text=I+%3C3+this+O%27Reilly+book+--+great", "application/x-www-form-urlencoded"},
	{"POST", "/profile", `{"name":"O'Brien","bio":"I love javascript: it's fun","avatar_url":"https://cdn.example.org/a.png"}`, "application/json"},
	{"GET", "/docs/release-1..2/notes", "", ""},
}

// ---------------------------------------------------------------------------
// MON-003: monitor first, block by policy, switch without redeploy

func TestREQ_MON003_MonitorVsBlock(t *testing.T) {
	for _, mode := range []Mode{ModeMonitor, ModeBlock} {
		for _, a := range modeAttacks {
			t.Run(string(mode)+"/"+a.name, func(t *testing.T) {
				sink := &memSink{}
				p, up := newTestProxy(t, NewEngine(policy(mode), nil), sink)
				w := do(t, p, a.method, a.target, a.body, a.ctype)
				evs := sink.all()
				if len(evs) != 1 {
					t.Fatalf("want 1 event, got %d", len(evs))
				}
				e := evs[0]
				if e.Category != a.cat {
					t.Errorf("category %s, want %s", e.Category, a.cat)
				}
				if e.RequestID == "" || e.RequestID != w.Header().Get(RequestIDHeader) {
					t.Errorf("event and response request IDs differ")
				}
				switch mode {
				case ModeMonitor:
					if w.Code != 200 || up.hits.Load() != 1 || e.Action != ActionLogged {
						t.Errorf("monitor: code %d, upstream hits %d, action %s", w.Code, up.hits.Load(), e.Action)
					}
					if a.body != "" && up.body.Load() != a.body {
						t.Errorf("body not forwarded intact")
					}
				case ModeBlock:
					if w.Code != http.StatusForbidden || up.hits.Load() != 0 || e.Action != ActionBlocked {
						t.Errorf("block: code %d, upstream hits %d, action %s", w.Code, up.hits.Load(), e.Action)
					}
					if strings.Contains(w.Body.String(), e.RuleID) {
						t.Errorf("block page reveals the rule")
					}
				}
			})
		}
		for i, b := range benignRequests {
			t.Run(fmt.Sprintf("%s/benign-%d", mode, i), func(t *testing.T) {
				sink := &memSink{}
				p, up := newTestProxy(t, NewEngine(policy(mode), nil), sink)
				w := do(t, p, b.method, b.target, b.body, b.ctype)
				if w.Code != 200 || up.hits.Load() != 1 {
					t.Fatalf("benign request refused: %d", w.Code)
				}
				if evs := sink.all(); len(evs) != 0 {
					t.Fatalf("benign request recorded: %+v", evs[0])
				}
			})
		}
	}
}

func TestREQ_MON003_PerRouteAndPerRuleModes(t *testing.T) {
	p := policy(ModeMonitor)
	if err := SetMode(&p, "/admin", "", ModeBlock); err != nil {
		t.Fatal(err)
	}
	if err := SetMode(&p, "xss", "", ModeBlock); err != nil {
		t.Fatal(err)
	}
	if err := SetMode(&p, "/legacy", "", ModeMonitor); err != nil {
		t.Fatal(err)
	}
	if err := SetMode(&p, "/health", "", ModeOff); err != nil {
		t.Fatal(err)
	}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		target string
		code   int
	}{
		{"/admin/users?id=1%20union%20select%201", 403}, // route block
		{"/adminx?id=1%20union%20select%201", 200},      // not under /admin
		{"/shop?id=1%20union%20select%201", 200},        // default monitor
		{"/shop?q=%3Cscript%3E", 403},                   // xss rule set to block
		{"/legacy/page?q=%3Cscript%3E", 200},            // route monitor wins over the rule
		{"/health?q=%3Cscript%3Ex", 200},                // route off
		{"/admin/users?id=42", 200},                     // benign under a blocking route
		{"/shop?file=..%2F..%2F..%2Fetc%2Fpasswd", 200}, // other categories stay monitor
	}
	for _, c := range cases {
		sink := &memSink{}
		px, _ := newTestProxy(t, NewEngine(p, nil), sink)
		if w := do(t, px, "GET", c.target, "", ""); w.Code != c.code {
			t.Errorf("%s: got %d, want %d", c.target, w.Code, c.code)
		}
	}
}

func TestREQ_MON003_ModeSwitchNeedsNoRestart(t *testing.T) {
	ctx := context.Background()
	db := openDB(t)
	ps := &PolicyStore{DB: db.DB}
	rs := &RuleStore{DB: db.DB}
	start, err := ps.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if start.Mode != ModeMonitor {
		t.Fatalf("default mode is %s, want monitor (monitor first)", start.Mode)
	}
	start.RateLimit.Enabled = false
	if _, err := ps.Save(ctx, start, "test"); err != nil {
		t.Fatal(err)
	}
	eng := NewEngine(DefaultPolicy(), nil)
	live := &Live{Engine: eng, Policies: ps, Rules: rs, Every: 10 * time.Millisecond}
	if err := live.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	px, up := newTestProxy(t, eng, &memSink{})
	srv := httptest.NewServer(px)
	defer srv.Close()
	attack := srv.URL + "/items?id=1%20union%20select%20password%20from%20users"
	get := func() int {
		req, _ := http.NewRequest("GET", attack, nil)
		req.Header.Set("User-Agent", "test")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := get(); code != 200 {
		t.Fatalf("monitor mode refused: %d", code)
	}
	lctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go live.Run(lctx, nil)
	if _, err := ps.Update(ctx, "test", func(p *Policy) error { return SetMode(p, "", "", ModeBlock) }); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for get() != http.StatusForbidden {
		if time.Now().After(deadline) {
			t.Fatal("the running proxy did not pick up block mode")
		}
		time.Sleep(10 * time.Millisecond)
	}
	before := up.hits.Load()
	if code := get(); code != 403 || up.hits.Load() != before {
		t.Fatal("block mode let the attack through")
	}
	hist := 0
	_ = db.QueryRow(`SELECT COUNT(*) FROM shield_policy_history`).Scan(&hist)
	if hist < 2 {
		t.Fatalf("policy changes are not kept in the history (%d)", hist)
	}
}

func TestPolicyValidation(t *testing.T) {
	bad := []Policy{
		{Mode: "loud"},
		{Mode: ModeBlock, Routes: []RouteMode{{Path: "admin", Mode: ModeBlock}}},
		{Mode: ModeBlock, Rules: map[string]Mode{"no.such.rule": ModeBlock}},
		{Mode: ModeBlock, RateLimit: RateLimit{Enabled: true}},
		{Mode: ModeBlock, TrustedProxies: []string{"not-an-ip"}},
	}
	for i, p := range bad {
		if err := p.Validate(); err == nil {
			t.Errorf("policy %d should be refused", i)
		}
	}
	if err := SetMode(&Policy{}, "nonsense", "", ModeBlock); err == nil {
		t.Error("unknown scope accepted")
	}
}

// ---------------------------------------------------------------------------
// MON-004: temporary block rules from confirmed findings

type findingFixture struct {
	st      *findings.Store
	project *findings.Project
	signer  *evidence.Signer
	db      *store.DB
}

func newFindingFixture(t *testing.T) *findingFixture {
	t.Helper()
	db := openDB(t)
	signer, err := evidence.NewSigner()
	if err != nil {
		t.Fatal(err)
	}
	st := findings.New(db, findings.Options{Trusted: []ed25519.PublicKey{signer.Pub}})
	prj, err := st.EnsureProject(context.Background(), t.TempDir(), "shop")
	if err != nil {
		t.Fatal(err)
	}
	return &findingFixture{st: st, project: prj, signer: signer, db: db}
}

func (f *findingFixture) add(t *testing.T, in findings.Input) string {
	t.Helper()
	ctx := context.Background()
	sc, err := f.st.StartScan(ctx, f.project.ID, findings.ScanStart{Kinds: []string{"pentest"}, Source: "kestiro"})
	if err != nil {
		t.Fatal(err)
	}
	res, err := f.st.Ingest(ctx, f.project.ID, sc.ID, []findings.Input{in}, findings.IngestOptions{Actor: "test"})
	if err != nil || len(res.IDs) != 1 {
		t.Fatalf("ingest: %v %+v", err, res)
	}
	return res.IDs[0]
}

func (f *findingFixture) verify(t *testing.T, ref string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "request.txt"), []byte("GET /api/items?id=1' OR '1'='1 -> 500 rows"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := evidence.Bundle(dir, evidence.Predicate{Kind: "finding-proof", ToolVersion: core.Version}, f.signer); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.st.Verify(context.Background(), f.project.ID, ref, dir, "test"); err != nil {
		t.Fatal(err)
	}
}

func sqliFinding() findings.Input {
	return findings.Input{Finding: core.Finding{Kind: "pentest", RuleID: "web.sqli", CWE: "CWE-89",
		Title:       "SQL injection in GET /api/items parameter id",
		Description: "The id parameter is concatenated into a query.",
		Severity:    core.SevCritical, Location: core.Location{File: "http://shop.test/api/items?id=1"}}}
}

func TestREQ_MON004_ConfirmedFindingBlockedWithinFiveMinutes(t *testing.T) {
	ctx := context.Background()
	fx := newFindingFixture(t)
	ref := fx.add(t, sqliFinding())
	rs := &RuleStore{DB: fx.db.DB}
	ps := &PolicyStore{DB: fx.db.DB}

	// An unconfirmed finding gets no rule.
	res, err := rs.SyncFindings(ctx, fx.st, fx.project.ID, ModeBlock, "test")
	if err != nil || len(res.Created) != 0 {
		t.Fatalf("unconfirmed finding made a rule: %v %+v", err, res)
	}

	// The proxy is running in monitor mode with every built-in rule off for
	// SQL injection, so only the temporary rule can stop the exploit.
	pol := policy(ModeMonitor)
	pol.Rules = map[string]Mode{string(CatSQLi): ModeOff}
	if _, err := ps.Save(ctx, pol, "test"); err != nil {
		t.Fatal(err)
	}
	eng := NewEngine(DefaultPolicy(), nil)
	live := &Live{Engine: eng, Policies: ps, Rules: rs, Every: 20 * time.Millisecond}
	if err := live.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	lctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go live.Run(lctx, nil)
	sink := &memSink{}
	px, up := newTestProxy(t, eng, sink)
	exploit := "/api/items?id=1-sleep(3)"
	if w := do(t, px, "GET", exploit, "", ""); w.Code != 200 {
		t.Fatalf("exploit should pass before the finding is confirmed, got %d", w.Code)
	}

	confirmedAt := time.Now()
	fx.verify(t, ref)
	res, err = rs.SyncFindings(ctx, fx.st, fx.project.ID, ModeBlock, "test")
	if err != nil || len(res.Created) != 1 {
		t.Fatalf("sync: %v %+v", err, res)
	}
	r := res.Created[0]
	if r.Path != "/api/items" || r.Param != "id" || r.Attack != CatSQLi || r.FindingRef != ref {
		t.Fatalf("rule built wrongly: %+v", r)
	}
	for {
		if w := do(t, px, "GET", exploit, "", ""); w.Code == http.StatusForbidden {
			break
		}
		if time.Since(confirmedAt) > 5*time.Minute {
			t.Fatal("exploit still not blocked 5 minutes after the finding was confirmed")
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Logf("exploit blocked %v after confirmation", time.Since(confirmedAt).Round(time.Millisecond))
	evs := sink.all()
	last := evs[len(evs)-1]
	if last.Category != CatTempRule || last.FindingRef != ref || last.Action != ActionBlocked {
		t.Fatalf("event does not name the temporary rule and finding: %+v", last)
	}
	// Ordinary use of the same route still works.
	hits := up.hits.Load()
	if w := do(t, px, "GET", "/api/items?id=42", "", ""); w.Code != 200 || up.hits.Load() != hits+1 {
		t.Fatalf("benign request refused by the temporary rule: %d", w.Code)
	}
	// Second sync keeps the rule.
	res, _ = rs.SyncFindings(ctx, fx.st, fx.project.ID, ModeBlock, "test")
	if res.Kept != 1 || len(res.Created) != 0 {
		t.Fatalf("second sync: %+v", res)
	}

	// The fix ships: the rule is retired and traffic flows again.
	if _, err := fx.st.UpdateStatus(ctx, fx.project.ID, ref, findings.StatusChange{To: core.StatusFixed, Actor: "test"}); err != nil {
		t.Fatal(err)
	}
	res, err = rs.SyncFindings(ctx, fx.st, fx.project.ID, ModeBlock, "test")
	if err != nil || len(res.Removed) != 1 {
		t.Fatalf("fixed finding kept its rule: %v %+v", err, res)
	}
	deadline := time.Now().Add(5 * time.Second)
	for do(t, px, "GET", exploit, "", "").Code != 200 {
		if time.Now().After(deadline) {
			t.Fatal("retired rule still applies")
		}
		time.Sleep(20 * time.Millisecond)
	}
	all, _ := rs.List(ctx, true)
	if len(all) != 1 || all[0].RemovedAt == nil || !strings.Contains(all[0].RemovedReason, "fixed") {
		t.Fatalf("removed rule not kept in history: %+v", all)
	}
}

func TestTemporaryRuleRefusals(t *testing.T) {
	now := time.Now()
	f := &findings.Finding{Finding: core.Finding{ID: "KST-3", Title: "x", Label: core.LabelLikely, Status: core.StatusOpen, CWE: "CWE-89"}}
	if _, err := RuleFromFinding(f, FromFinding{Path: "/x"}, now); err == nil || !strings.Contains(err.Error(), "not confirmed") {
		t.Fatalf("unconfirmed finding accepted: %v", err)
	}
	f.Label = core.LabelVerified
	f.CWE = "CWE-798"
	if _, err := RuleFromFinding(f, FromFinding{Path: "/x"}, now); err == nil {
		t.Fatal("hard-coded secret finding accepted without --block-all")
	}
	r, err := RuleFromFinding(f, FromFinding{Path: "/x", BlockAll: true}, now)
	if err != nil || r.Attack != AttackAll {
		t.Fatalf("block-all: %v %+v", err, r)
	}
	f.CWE = "CWE-89"
	if _, err := RuleFromFinding(f, FromFinding{}, now); err == nil || !strings.Contains(err.Error(), "--route") {
		t.Fatalf("missing route not reported: %v", err)
	}
	f.Status = core.StatusFixed
	if _, err := RuleFromFinding(f, FromFinding{Path: "/x"}, now); err == nil {
		t.Fatal("fixed finding accepted")
	}
	bad := TempRule{Path: "x", Attack: "weird", Mode: "loud", AllowPattern: "("}
	if err := bad.Validate(); err == nil {
		t.Fatal("bad rule accepted")
	}
}

func TestTemporaryRuleStrictMatching(t *testing.T) {
	cases := []struct {
		attack Category
		param  string
		allow  string
		target string
		block  bool
	}{
		{CatSQLi, "id", "", "/p?id=7", false},
		{CatSQLi, "id", "", "/p?id=7%27", true},
		{CatSQLi, "id", "", "/p?other=7%27", false},
		{CatXSS, "name", "", "/p?name=Ann%20Lee", false},
		{CatXSS, "name", "", "/p?name=%22%3E%3Cb", true},
		{CatTraversal, "file", "", "/p?file=report.pdf", false},
		{CatTraversal, "file", "", "/p?file=%2Fetc%2Fhosts", true},
		{CatCmdi, "host", "", "/p?host=example.com", false},
		{CatCmdi, "host", "", "/p?host=example.com%7Cid", true},
		{CatSSRF, "url", "", "/p?url=https%3A%2F%2Fexample.com%2Fa.png", false},
		{CatSSRF, "url", "", "/p?url=http%3A%2F%2Fredis%3A6379%2F", true},
		{CatSQLi, "id", `\d+`, "/p?id=12", false},
		{CatSQLi, "id", `\d+`, "/p?id=12abc", true},
		{AttackAll, "", "", "/p?id=1", true},
		{CatSQLi, "", "", "/p?q=1%20union%20select%201", true},
		{CatSQLi, "", "", "/p?q=hello", false},
	}
	for _, c := range cases {
		r := TempRule{ID: "tbr_test", Attack: c.attack, Path: "/p", Param: c.param, AllowPattern: c.allow, Mode: ModeBlock}
		if err := r.Validate(); err != nil {
			t.Fatal(err)
		}
		pol := policy(ModeMonitor)
		eng := NewEngine(pol, []TempRule{r})
		px, _ := newTestProxy(t, eng, &memSink{})
		w := do(t, px, "GET", c.target, "", "")
		if (w.Code == 403) != c.block {
			t.Errorf("%s %s param=%s allow=%s: code %d, want block=%v", c.attack, c.target, c.param, c.allow, w.Code, c.block)
		}
	}
	// Method and exact path matching.
	r := TempRule{ID: "tbr_x", Attack: AttackAll, Path: "/a", PathMatch: "exact", Method: "POST", Mode: ModeBlock}
	eng := NewEngine(policy(ModeMonitor), []TempRule{r})
	px, _ := newTestProxy(t, eng, &memSink{})
	if do(t, px, "GET", "/a", "", "").Code != 200 || do(t, px, "POST", "/a/b", "x=1", "application/x-www-form-urlencoded").Code != 200 {
		t.Error("rule matched the wrong method or path")
	}
	if do(t, px, "POST", "/a", "x=1", "application/x-www-form-urlencoded").Code != 403 {
		t.Error("exact rule did not match")
	}
	// Expired rules no longer apply.
	past := time.Now().Add(-time.Minute)
	r2 := TempRule{ID: "tbr_y", Attack: AttackAll, Path: "/", Mode: ModeBlock, ExpiresAt: &past}
	eng = NewEngine(policy(ModeMonitor), []TempRule{r2})
	px, _ = newTestProxy(t, eng, &memSink{})
	if do(t, px, "GET", "/z", "", "").Code != 200 {
		t.Error("expired rule still applies")
	}
}

func TestInferRoute(t *testing.T) {
	cases := []struct {
		f                   findings.Finding
		method, path, param string
	}{
		{findings.Finding{Finding: core.Finding{Location: core.Location{File: "https://shop.test/api/v1/orders?order_id=5&x=1%27"}}}, "", "/api/v1/orders", "x"},
		{findings.Finding{Finding: core.Finding{Title: "SQL injection in POST /login", Description: `the "username" parameter is unsanitised`}}, "POST", "/login", "username"},
		{findings.Finding{Finding: core.Finding{Title: "XSS", Description: "Reflected at https://app.test/search?q=x via param q"}}, "", "/search", "q"},
		{findings.Finding{Finding: core.Finding{Title: "Path traversal", Location: core.Location{File: "src/files.go"}}}, "", "", ""},
		{findings.Finding{Finding: core.Finding{Title: "SQL built from user input", Location: core.Location{File: "src/db.go"},
			Description: "See https://cwe.mitre.org/data/definitions/89.html", References: []string{"https://owasp.org/www-community/attacks/SQL_Injection"}}}, "", "", ""},
	}
	for i, c := range cases {
		h := InferRoute(&c.f)
		if h.Method != c.method || h.Path != c.path || h.Param != c.param {
			t.Errorf("case %d: got %+v", i, h)
		}
	}
}

// ---------------------------------------------------------------------------
// MON-005: a detected attack becomes a finding

func TestREQ_MON005_AttackBecomesFinding(t *testing.T) {
	ctx := context.Background()
	fx := newFindingFixture(t)
	prom := &Promoter{Findings: fx.st, ProjectID: fx.project.ID, Window: time.Hour}
	db := fx.db
	es := &EventStore{DB: db.DB}
	var mu sync.Mutex
	var ids []string
	rec := NewRecorder(es, 16, func(e Event) {
		id, err := prom.Promote(ctx, e)
		if err != nil {
			t.Error(err)
		}
		if id != "" {
			mu.Lock()
			ids = append(ids, id)
			mu.Unlock()
		}
	})
	px, _ := newTestProxy(t, NewEngine(policy(ModeBlock), nil), rec)
	do(t, px, "GET", "/api/items?id=1%20union%20select%20password%20from%20users", "", "")
	do(t, px, "GET", "/api/items?id=2%20union%20select%20password%20from%20users", "", "")
	do(t, px, "GET", "/healthz", "", "")
	rec.Close()
	if err := prom.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if len(ids) != 1 {
		t.Fatalf("want one finding for two attempts on one route, got %v", ids)
	}
	f, err := fx.st.Get(ctx, fx.project.ID, ids[0])
	if err != nil {
		t.Fatal(err)
	}
	if f.Kind != "runtime" || f.Label != core.LabelLead || f.CWE != "CWE-89" || f.Status != core.StatusOpen {
		t.Fatalf("finding fields: kind=%s label=%s cwe=%s status=%s", f.Kind, f.Label, f.CWE, f.Status)
	}
	if !strings.Contains(f.Title, "GET /api/items") || !strings.Contains(f.Location.File, "/api/items") {
		t.Fatalf("finding does not name the route: %q %q", f.Title, f.Location.File)
	}
	evs, _ := es.List(ctx, EventFilter{})
	if len(evs) != 2 {
		t.Fatalf("want 2 stored events, got %d", len(evs))
	}
	// A new window records the same route as seen again, not a new finding.
	prom2 := &Promoter{Findings: fx.st, ProjectID: fx.project.ID}
	id2, err := prom2.Promote(ctx, evs[0])
	if err != nil || id2 != ids[0] {
		t.Fatalf("repeat created a new finding: %s vs %s (%v)", id2, ids[0], err)
	}
	// Bots and rate limits are not findings.
	if id, _ := prom2.Promote(ctx, Event{Category: CatBot, Action: ActionLogged, RuleID: "bot.scanner"}); id != "" {
		t.Fatal("bot event became a finding")
	}
}

// ---------------------------------------------------------------------------
// Request smuggling basics

func startServer(t *testing.T, eng *Engine, sink Sink) (string, *upstream, func()) {
	t.Helper()
	px, up := newTestProxy(t, eng, sink)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	srv := &Server{Handler: px, OnMalformed: func(remote string, problems []string) {
		if sink != nil {
			sink.Record(MalformedEvent(remote, problems, eng.Policy().Mode))
		}
	}}
	done := make(chan struct{})
	go func() { _ = srv.Serve(ctx, ln); close(done) }()
	return ln.Addr().String(), up, func() { cancel(); <-done }
}

func rawRequest(t *testing.T, addr, req string) string {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(c, req); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return "error: " + err.Error()
	}
	defer resp.Body.Close()
	return resp.Status
}

func TestSmugglingDetection(t *testing.T) {
	clte := "POST /submit HTTP/1.1\r\nHost: x\r\nUser-Agent: t\r\nContent-Length: 13\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nSMUGGLED"
	for _, mode := range []Mode{ModeMonitor, ModeBlock} {
		t.Run("cl-te/"+string(mode), func(t *testing.T) {
			sink := &memSink{}
			addr, up, stop := startServer(t, NewEngine(policy(mode), nil), sink)
			defer stop()
			status := rawRequest(t, addr, clte)
			evs := sink.all()
			if len(evs) != 1 || evs[0].Category != CatSmuggling || !strings.Contains(evs[0].Sample, "both Content-Length and Transfer-Encoding") {
				t.Fatalf("smuggling not recorded: %+v", evs)
			}
			if mode == ModeBlock && (!strings.HasPrefix(status, "400") || up.hits.Load() != 0) {
				t.Fatalf("block mode: %s, upstream %d", status, up.hits.Load())
			}
			if mode == ModeMonitor && !strings.HasPrefix(status, "200") {
				t.Fatalf("monitor mode: %s", status)
			}
		})
	}
	t.Run("conflicting-lengths", func(t *testing.T) {
		sink := &memSink{}
		addr, up, stop := startServer(t, NewEngine(policy(ModeMonitor), nil), sink)
		defer stop()
		status := rawRequest(t, addr, "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\nContent-Length: 30\r\n\r\nabc")
		if !strings.HasPrefix(status, "400") || up.hits.Load() != 0 {
			t.Fatalf("server accepted conflicting lengths: %s", status)
		}
		time.Sleep(50 * time.Millisecond)
		evs := sink.all()
		if len(evs) != 1 || evs[0].RuleID != ruleSmugglingConn.ID || evs[0].Action != ActionBlocked {
			t.Fatalf("refused request not recorded: %+v", evs)
		}
	})
	t.Run("obfuscated-te", func(t *testing.T) {
		sink := &memSink{}
		addr, _, stop := startServer(t, NewEngine(policy(ModeMonitor), nil), sink)
		defer stop()
		rawRequest(t, addr, "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: xchunked\r\n\r\n")
		time.Sleep(50 * time.Millisecond)
		evs := sink.all()
		if len(evs) != 1 || !strings.Contains(evs[0].Sample, "xchunked") {
			t.Fatalf("obfuscated transfer coding not recorded: %+v", evs)
		}
	})
	t.Run("keep-alive-benign", func(t *testing.T) {
		// Several framed requests on one connection: the parser must stay in
		// step and report nothing.
		sink := &memSink{}
		addr, up, stop := startServer(t, NewEngine(policy(ModeBlock), nil), sink)
		defer stop()
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		br := bufio.NewReader(c)
		reqs := []string{
			"POST /a HTTP/1.1\r\nHost: x\r\nUser-Agent: t\r\nContent-Length: 5\r\n\r\nhello",
			"POST /b HTTP/1.1\r\nHost: x\r\nUser-Agent: t\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\nhello\r\n0\r\nX-Trailer: y\r\n\r\n",
			"GET /c HTTP/1.1\r\nHost: x\r\nUser-Agent: t\r\n\r\n",
		}
		for _, r := range reqs {
			if _, err := io.WriteString(c, r); err != nil {
				t.Fatal(err)
			}
			resp, err := http.ReadResponse(br, nil)
			if err != nil {
				t.Fatal(err)
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode != 200 {
				t.Fatalf("benign keep-alive request refused: %d", resp.StatusCode)
			}
		}
		if up.hits.Load() != 3 || len(sink.all()) != 0 {
			t.Fatalf("hits %d, events %+v", up.hits.Load(), sink.all())
		}
	})
}

func TestFramerUnits(t *testing.T) {
	var f framer
	f.feed([]byte("GET / HTTP/1.1\r\nHost: a\r\n\r\nPOST /x HTTP/1.1\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n"))
	f.feed([]byte("4\r\nab"))
	f.feed([]byte("cd\r\n0\r\n\r\nGET /y HTTP/1.1\r\n Folded: yes\r\n\r\n"))
	if len(f.queue) != 3 {
		t.Fatalf("want 3 heads, got %d (state %d)", len(f.queue), f.state)
	}
	if len(f.queue[0].problems) != 0 || len(f.queue[1].problems) != 1 || len(f.queue[2].problems) != 1 {
		t.Fatalf("problems: %+v", f.queue)
	}
	var g framer
	g.feed([]byte("POST / HTTP/1.1\r\nContent-Length: abc\r\n\r\n"))
	if len(g.malformed) != 1 || g.state != stBroken {
		t.Fatalf("bad length not refused: %+v", g)
	}
}

// ---------------------------------------------------------------------------
// Bots and rate limits

func TestRateLimitMonitorVsBlock(t *testing.T) {
	for _, mode := range []Mode{ModeMonitor, ModeBlock} {
		p := policy(mode)
		p.RateLimit = RateLimit{Enabled: true, PerSecond: 1, Burst: 3}
		sink := &memSink{}
		eng := NewEngine(p, nil)
		fixed := time.Now()
		eng.now = func() time.Time { return fixed }
		px, up := newTestProxy(t, eng, sink)
		codes := []int{}
		for i := 0; i < 6; i++ {
			codes = append(codes, do(t, px, "GET", "/", "", "").Code)
		}
		rateEvents := 0
		for _, e := range sink.all() {
			if e.Category == CatRate {
				rateEvents++
			}
		}
		if rateEvents != 1 {
			t.Errorf("%s: want 1 throttled rate event, got %d", mode, rateEvents)
		}
		switch mode {
		case ModeMonitor:
			if up.hits.Load() != 6 {
				t.Errorf("monitor: %v", codes)
			}
		case ModeBlock:
			if fmt.Sprint(codes) != "[200 200 200 429 429 429]" || up.hits.Load() != 3 {
				t.Errorf("block: %v", codes)
			}
			w := do(t, px, "GET", "/", "", "")
			if w.Header().Get("Retry-After") == "" {
				t.Error("no Retry-After header")
			}
		}
		// Another client still gets through.
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = "198.51.100.9:1234"
		r.Header.Set("User-Agent", "x")
		w := httptest.NewRecorder()
		px.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Errorf("%s: other client limited", mode)
		}
	}
}

func TestBotRules(t *testing.T) {
	sink := &memSink{}
	px, up := newTestProxy(t, NewEngine(policy(ModeBlock), nil), sink)
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("User-Agent", "sqlmap/1.7")
	w := httptest.NewRecorder()
	px.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatalf("scanner allowed in block mode: %d", w.Code)
	}
	// No user agent is only recorded, never blocked.
	r = httptest.NewRequest("GET", "/", nil)
	w = httptest.NewRecorder()
	px.ServeHTTP(w, r)
	if w.Code != 200 || up.hits.Load() != 1 {
		t.Fatalf("missing user agent was blocked: %d", w.Code)
	}
	evs := sink.all()
	if len(evs) != 2 || evs[1].RuleID != "bot.no_user_agent" || evs[1].Action != ActionLogged {
		t.Fatalf("events: %+v", evs)
	}
}

func TestClientIPTrustedProxies(t *testing.T) {
	p := policy(ModeMonitor)
	p.TrustedProxies = []string{"10.0.0.0/8"}
	eng := NewEngine(p, nil)
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "10.1.1.1:5000"
	r.Header.Set("X-Forwarded-For", "203.0.113.7, 10.2.2.2")
	if ip := eng.ClientIP(r); ip != "203.0.113.7" {
		t.Fatalf("got %s", ip)
	}
	r.RemoteAddr = "198.51.100.1:5000" // not trusted: header ignored
	if ip := eng.ClientIP(r); ip != "198.51.100.1" {
		t.Fatalf("spoofed header believed: %s", ip)
	}
}

func TestBodyLimitFailClosed(t *testing.T) {
	big := "text=" + strings.Repeat("a", 2048)
	for _, fc := range []bool{false, true} {
		p := policy(ModeBlock)
		p.MaxBodyInspect = 1024
		p.FailClosed = fc
		px, up := newTestProxy(t, NewEngine(p, nil), &memSink{})
		w := do(t, px, "POST", "/c", big, "application/x-www-form-urlencoded")
		if fc && w.Code != http.StatusRequestEntityTooLarge {
			t.Errorf("fail closed: %d", w.Code)
		}
		if !fc && (w.Code != 200 || up.body.Load() != big) {
			t.Errorf("fail open: %d, body intact=%v", w.Code, up.body.Load() == big)
		}
	}
}

// ---------------------------------------------------------------------------
// Tripwires in the proxy

type fakeTrip struct{}

func (fakeTrip) MatchRequest(r *http.Request, values []string) (TripwireHit, bool) {
	if r.URL.Path == "/backup-2024.zip" {
		return TripwireHit{ID: "cny_1", Name: "decoy backup", Kind: "url_route", How: "route"}, true
	}
	for _, v := range values {
		if strings.Contains(v, "AKIAFAKEFAKEFAKE1234") {
			return TripwireHit{ID: "cny_2", Name: "decoy key", Kind: "aws_key", How: "token"}, true
		}
	}
	return TripwireHit{}, false
}

func TestTripwiresInProxy(t *testing.T) {
	sink := &memSink{}
	eng := NewEngine(policy(ModeMonitor), nil)
	eng.SetTripwires(fakeTrip{})
	var touched []string
	up := newUpstream(t)
	u, _ := url.Parse(up.srv.URL)
	px, _ := NewProxy(ProxyConfig{Upstream: u, Engine: eng, Sink: sink,
		OnTripwire: func(h TripwireHit, r *http.Request, ip string) { touched = append(touched, h.ID) }})
	w := do(t, px, "GET", "/backup-2024.zip", "", "")
	if w.Code != 401 || up.hits.Load() != 0 {
		t.Fatalf("decoy route: %d, upstream %d", w.Code, up.hits.Load())
	}
	w = do(t, px, "GET", "/api?key=AKIAFAKEFAKEFAKE1234", "", "")
	if w.Code != 200 {
		t.Fatalf("token tripwire should not change the response: %d", w.Code)
	}
	do(t, px, "GET", "/normal", "", "")
	if fmt.Sprint(touched) != "[cny_1 cny_2]" {
		t.Fatalf("touched: %v", touched)
	}
	evs := sink.all()
	if len(evs) != 2 || evs[0].Category != CatTripwire || evs[0].Severity != core.SevCritical {
		t.Fatalf("events: %+v", evs)
	}
}

// ---------------------------------------------------------------------------
// Events: storage and streaming

func TestEventStoreAndStream(t *testing.T) {
	ctx := context.Background()
	db := openDB(t)
	es := &EventStore{DB: db.DB}
	rec := NewRecorder(es, 8, nil)
	px, _ := newTestProxy(t, NewEngine(policy(ModeBlock), nil), rec)
	do(t, px, "GET", "/x?token=AKIAABCDEFGHIJKLMNOP%27%20or%20%271%27=%271", "", "")
	rec.Close()
	evs, err := es.List(ctx, EventFilter{})
	if err != nil || len(evs) != 1 {
		t.Fatalf("%v %d", err, len(evs))
	}
	if strings.Contains(evs[0].Sample+evs[0].Path, "AKIAABCDEFGHIJKLMNOP") {
		t.Fatal("secret stored in the event")
	}
	sum, _ := es.Summary(ctx, time.Now().Add(-time.Hour))
	if len(sum) != 1 || sum[0].N != 1 {
		t.Fatalf("summary: %+v", sum)
	}

	// Follow sees events stored later (as another process would).
	fctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	got := make(chan Event, 1)
	go es.Follow(fctx, evs[0].ID, 10*time.Millisecond, EventFilter{}, func(e Event) error { got <- e; return io.EOF })
	time.Sleep(30 * time.Millisecond)
	if _, err := es.Insert(ctx, Event{Source: SourceLog, Category: CatAbuse, RuleID: "logs.brute_force", Title: "t", Severity: core.SevHigh, Action: ActionAlert}); err != nil {
		t.Fatal(err)
	}
	select {
	case e := <-got:
		if e.RuleID != "logs.brute_force" {
			t.Fatalf("followed %+v", e)
		}
	case <-fctx.Done():
		t.Fatal("follow did not see the new event")
	}

	// Server-sent events.
	srv := httptest.NewServer(StreamHandler(es, 10*time.Millisecond))
	defer srv.Close()
	req, _ := http.NewRequestWithContext(fctx, "GET", srv.URL+"?after=0", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("content type %s", ct)
	}
	br := bufio.NewReader(resp.Body)
	seen := 0
	for seen < 2 {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("stream ended after %d events: %v", seen, err)
		}
		if strings.HasPrefix(line, "data: ") {
			seen++
		}
	}
	n, err := es.Prune(ctx, time.Now().Add(time.Hour))
	if err != nil || n != 2 {
		t.Fatalf("prune: %d %v", n, err)
	}
}

func TestMiddleware(t *testing.T) {
	sink := &memSink{}
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "ok") })
	h := Middleware(NewEngine(policy(ModeBlock), nil), sink)(app)
	if w := do(t, h, "GET", "/a?q=%3Cscript%3E", "", ""); w.Code != 403 {
		t.Fatalf("attack passed: %d", w.Code)
	}
	if w := do(t, h, "GET", "/a?q=hello", "", ""); w.Code != 200 {
		t.Fatalf("benign refused: %d", w.Code)
	}
	if evs := sink.all(); len(evs) != 1 || evs[0].Source != SourceApp {
		t.Fatalf("events: %+v", evs)
	}
}

func TestProxyUpstreamDown(t *testing.T) {
	u, _ := url.Parse("http://127.0.0.1:1")
	var logged []string
	px, err := NewProxy(ProxyConfig{Upstream: u, Engine: NewEngine(policy(ModeMonitor), nil),
		ErrorLog: func(m string) { logged = append(logged, m) }})
	if err != nil {
		t.Fatal(err)
	}
	w := do(t, px, "GET", "/", "", "")
	if w.Code != 502 || !strings.Contains(w.Body.String(), "not answering") || len(logged) != 1 {
		t.Fatalf("got %d %q %v", w.Code, w.Body.String(), logged)
	}
	if _, err := NewProxy(ProxyConfig{Upstream: &url.URL{Scheme: "ftp", Host: "x"}, Engine: NewEngine(policy(ModeMonitor), nil)}); err == nil {
		t.Fatal("ftp upstream accepted")
	}
}
