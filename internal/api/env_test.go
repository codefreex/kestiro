// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/approvals/approvalstest"
	"github.com/codefreex/kestiro/pkg/assets"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/guard/policy"
	"github.com/codefreex/kestiro/pkg/guard/recorder"
	"github.com/codefreex/kestiro/pkg/incident"
	"github.com/codefreex/kestiro/pkg/rewind"
	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/shield"
	"github.com/codefreex/kestiro/pkg/store"
)

// testEnv is a running API over a fresh Kestiro home with real engines and
// a little real data written through the engines' own APIs.
type testEnv struct {
	t      *testing.T
	home   string
	db     *store.DB
	srv    *Server
	ts     *httptest.Server
	addr   string // 127.0.0.1:port
	origin string
	client *http.Client

	projectID  string
	projectDir string
	scanID     string
	findingUID string
	sessionID  string
	approvalID string
	incidentID string
	deadlineID string
	ruleID     string
	assetID    string
	playbookID string

	passkey *approvalstest.Browser // set by browser()
}

const testPlaybook = `name: contain-bad-login
description: Block the source and suspend the account after a confirmed bad sign-in.
environment: production
level: act and tell me
trigger:
  events: [identity.suspicious_login]
  min_severity: high
steps:
  - action: block_ip
    adapter: cloudflare
    target: "{{event.source_ip}}"
    ttl: 12h
`

const testControls = `controls:
  - name: Kestiro Guard
    domain: agents
    mode: owned
  - name: Cloudflare WAF
    domain: apps
    mode: commanded
    healthy: true
    verified_at: VERIFIED_AT
`

func newTestEnv(t *testing.T, opts ...func(*Options)) *testEnv {
	t.Helper()
	home := t.TempDir()
	t.Setenv("KESTIRO_HOME", home)
	for _, k := range []string{"ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY", "MISTRAL_API_KEY"} {
		t.Setenv(k, "")
	}
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(home, "kestiro.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	// Keys live in a file in the test home, never in this machine's keychain.
	if err := os.WriteFile(filepath.Join(home, "config.yaml"), []byte("keys:\n  backend: file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e := &testEnv{t: t, home: home, db: db}
	e.seed(ctx)

	static := fstest.MapFS{
		"index.html":               {Data: []byte("<!doctype html><title>Kestiro</title>")},
		"assets/index-AbC123.js":   {Data: []byte("console.log(1)")},
		"assets/index-AbC123.css":  {Data: []byte("body{}")},
		"manifest.webmanifest":     {Data: []byte("{}")},
		"illustrations/empty.webp": {Data: []byte("RIFF")},
	}
	o := Options{
		DB: db, Home: home, ConfigPath: filepath.Join(home, "config.yaml"), Actor: "pat",
		SandboxProbe: func(context.Context) []sandbox.Status {
			return []sandbox.Status{{Name: "basic", Isolation: sandbox.LevelNone, Available: true}, {Name: "docker", Isolation: sandbox.LevelContainer, Reason: "Docker is not running"}}
		},
		PingInterval: 100 * time.Millisecond,
		Static:       static,
		Runners:      Runners{Scan: e.fakeScan},
		// A person started kestiro ui from a terminal (the usual case).
		Interactive: true,
	}
	for _, f := range opts {
		f(&o)
	}
	srv, err := New(ctx, o)
	if err != nil {
		t.Fatal(err)
	}
	e.srv = srv
	e.ts = httptest.NewServer(srv.Handler())
	t.Cleanup(func() {
		srv.Close()
		e.ts.Close()
	})
	e.addr = strings.TrimPrefix(e.ts.URL, "http://")
	if err := srv.SetAddr(e.addr); err != nil {
		t.Fatal(err)
	}
	e.origin = "http://" + e.addr
	e.client = e.login()
	return e
}

// fakeScan stands in for the CLI's scan runner (the seam `kestiro ui`
// wires to runScan): it records a real scan with one finding in the store.
func (e *testEnv) fakeScan(ctx context.Context, job ScanJob) (*ScanOutcome, error) {
	st := findings.New(e.db, findings.Options{})
	sc, err := st.StartScan(ctx, job.ProjectID, findings.ScanStart{Kinds: job.Kinds, Source: findings.SystemActor})
	if err != nil {
		return nil, err
	}
	in := findings.Input{Finding: core.Finding{Kind: "secrets", RuleID: "aws-key", CWE: "CWE-798", Title: "AWS access key in code",
		Description: "A key is committed.", Severity: core.SevHigh, Label: core.LabelLikely, Confidence: 0.9,
		Location: core.Location{File: "config.py", StartLine: 3}}}
	if _, err := st.Ingest(ctx, job.ProjectID, sc.ID, []findings.Input{in}, findings.IngestOptions{}); err != nil {
		return nil, err
	}
	if _, err := st.FinishScan(ctx, sc.ID, findings.ScanFinish{Status: findings.ScanComplete, CoveragePct: 100}); err != nil {
		return nil, err
	}
	return &ScanOutcome{ScanID: sc.ID}, nil
}

func (e *testEnv) seed(ctx context.Context) {
	t := e.t
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	// A project with a scan and a finding.
	e.projectDir = t.TempDir()
	must(os.WriteFile(filepath.Join(e.projectDir, "app.py"), []byte("q = 'SELECT * FROM t WHERE id=' + id\n"), 0o600))
	must(os.WriteFile(filepath.Join(e.projectDir, "requirements.txt"), []byte("flask==3.0.0\n"), 0o600))
	st := findings.New(e.db, findings.Options{})
	p, err := st.EnsureProject(ctx, e.projectDir, "shop")
	must(err)
	e.projectID = p.ID
	sc, err := st.StartScan(ctx, p.ID, findings.ScanStart{Kinds: []string{"code"}, Source: findings.SystemActor})
	must(err)
	e.scanID = sc.ID
	res, err := st.Ingest(ctx, p.ID, sc.ID, []findings.Input{{Finding: core.Finding{Kind: "code", RuleID: "sql-concat", CWE: "CWE-89",
		Title: "SQL query built from untrusted input", Description: "User input reaches a SQL query.", Severity: core.SevMedium,
		Label: core.LabelLead, Confidence: 0.6, Location: core.Location{File: "app.py", StartLine: 1, Snippet: "q = ..."}}}}, findings.IngestOptions{})
	must(err)
	_, err = st.FinishScan(ctx, sc.ID, findings.ScanFinish{Status: findings.ScanComplete, CoveragePct: 100})
	must(err)
	list, err := st.List(ctx, findings.Filter{ProjectID: p.ID})
	must(err)
	if len(list) != 1 || res.Created != 1 {
		t.Fatalf("seed: %d findings", len(list))
	}
	e.findingUID = list[0].UID

	// A Guard session with recorded calls.
	rec := recorder.New(e.db)
	ss, err := rec.StartSession(ctx, recorder.SessionStart{Agent: "billing-bot", Team: "finance", Source: "gateway", Mode: "monitor"})
	must(err)
	e.sessionID = ss.ID
	_, err = rec.Append(ctx, recorder.Record{SessionID: ss.ID, Kind: recorder.KindCall, Time: time.Now().UTC(), Server: "db", Tool: "db.query",
		Args: json.RawMessage(`{"sql":"select 1"}`), Result: json.RawMessage(`{"rows":1}`), Decision: "allow", WouldBe: "allow", RuleID: "default-read",
		Data: json.RawMessage(`{"step":"policy","status":"ok","kind":"read"}`)})
	must(err)
	_, err = rec.Append(ctx, recorder.Record{SessionID: ss.ID, Kind: recorder.KindCall, Time: time.Now().UTC(), Server: "db", Tool: "db.delete_rows",
		Args: json.RawMessage(`{"table":"orders","count":1204}`), Decision: "deny", WouldBe: "deny", RuleID: "no-bulk-delete", Reason: "Bulk delete",
		Data: json.RawMessage(`{"step":"policy","status":"denied","kind":"write"}`)})
	must(err)

	// An approval request from the agent.
	ap := approvals.New(e.db, approvals.Options{})
	ar, err := ap.Request(ctx, approvals.Request{Source: approvals.SourceGuard, Kind: "tool_call", What: "Refund USD 120.00 to customer cus_42",
		Target: "stripe (production)", Who: "billing-bot", Timeout: time.Hour, Data: map[string]any{"tool": "stripe.refund", "rule_id": "money-needs-ok"}})
	must(err)
	e.approvalID = ar.ID

	// An incident with a GDPR clock.
	inc := incident.New(e.db)
	in, err := inc.Open(ctx, incident.OpenRequest{Title: "Refunds sent twice", Severity: core.SevHigh, Regimes: []string{"gdpr"}, Actor: "pat", Source: "person"})
	must(err)
	e.incidentID = in.ID
	fl, _ := inc.Filings(ctx, in.ID)
	for _, c := range incident.Clocks(in, fl, time.Now()) {
		if !c.DueAt.IsZero() && c.State != incident.ClockWaiting {
			e.deadlineID = deadlineID(c)
			break
		}
	}

	// A temporary block rule.
	rs := &shield.RuleStore{DB: e.db.DB}
	tr, err := rs.Add(ctx, shield.TempRule{Title: "Stop SQL injection on /search", Attack: shield.CatSQLi, Path: "/search", PathMatch: "prefix",
		Mode: shield.ModeBlock, Source: "manual", CreatedBy: "pat"})
	must(err)
	e.ruleID = tr.ID

	// A registered (unverified) target.
	reg := assets.New(e.db)
	a, err := reg.Add(ctx, assets.AddRequest{Target: "localhost:5173", Env: assets.EnvLab})
	must(err)
	e.assetID = a.ID

	// Coverage: declared controls and one playbook.
	// Written where `kestiro coverage map --init` writes them.
	pdir := filepath.Join(e.home, "coverage", "playbooks")
	must(os.MkdirAll(pdir, 0o700))
	must(os.WriteFile(filepath.Join(e.home, "coverage", "controls.yaml"), []byte(strings.Replace(testControls, "VERIFIED_AT", time.Now().UTC().Add(-time.Hour).Format(time.RFC3339), 1)), 0o600))
	must(os.WriteFile(filepath.Join(pdir, "contain-bad-login.yaml"), []byte(testPlaybook), 0o600))
	e.playbookID = "contain-bad-login"

	// A local Guard policy (the starter, which lints clean).
	gdir := filepath.Join(e.home, "guard")
	must(os.MkdirAll(gdir, 0o700))
	must(os.WriteFile(filepath.Join(gdir, "policy.yaml"), policy.Starter(policy.StarterOptions{Source: "test"}), 0o600))
}

// login exchanges a fresh one-time token for a session cookie.
func (e *testEnv) login() *http.Client {
	e.t.Helper()
	jar, _ := cookiejar.New(nil)
	bt := &bindTransport{}
	c := &http.Client{Jar: jar, Timeout: 20 * time.Second, Transport: bt}
	tok := e.srv.IssueLoginToken()
	res := e.do(c, "POST", "/api/v1/auth/session", map[string]string{"token": tok}, nil)
	if res.StatusCode != http.StatusNoContent {
		e.t.Fatalf("login: %d %s", res.StatusCode, res.body)
	}
	bt.bind = res.Header.Get(SessionHeader)
	if bt.bind == "" {
		e.t.Fatal("login: no session header")
	}
	return c
}

// bindTransport sends the session header the way the console page does
// (it keeps the secret from sign-in and adds it to every API request).
type bindTransport struct{ bind string }

func (b *bindTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if b.bind != "" && r.Header.Get(SessionHeader) == "" {
		r = r.Clone(r.Context())
		r.Header.Set(SessionHeader, b.bind)
	}
	return http.DefaultTransport.RoundTrip(r)
}

type resp struct {
	*http.Response
	body []byte
}

func (r resp) json(t *testing.T, v any) {
	t.Helper()
	if err := json.Unmarshal(r.body, v); err != nil {
		t.Fatalf("decode %s: %v\n%s", r.Request.URL.Path, err, r.body)
	}
}

// do sends a request the way the console does: same origin, the write
// header on writes, JSON bodies.
func (e *testEnv) do(c *http.Client, method, path string, body any, hdr map[string]string) resp {
	e.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, e.ts.URL+path, rd)
	if err != nil {
		e.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if method != "GET" && method != "HEAD" {
		req.Header.Set("X-Kestiro-Request", "1")
		req.Header.Set("Origin", e.origin)
		// What a browser adds to a fetch from the console page.
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Sec-Fetch-Mode", "cors")
	}
	for k, v := range hdr {
		if k == "Host" {
			req.Host = v
			continue
		}
		if v == "" {
			req.Header.Del(k)
		} else {
			req.Header.Set(k, v)
		}
	}
	res, err := c.Do(req)
	if err != nil {
		e.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return resp{res, b}
}

func (e *testEnv) get(path string) resp { return e.do(e.client, "GET", path, nil, nil) }

func (e *testEnv) send(method, path string, body any) resp {
	return e.do(e.client, method, path, body, nil)
}

// waitJob polls a job until it ends.
func (e *testEnv) waitJob(id string) Job {
	e.t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		var j Job
		e.get("/api/v1/jobs/"+url.PathEscape(id)).json(e.t, &j)
		if j.FinishedAt != nil {
			return j
		}
		time.Sleep(20 * time.Millisecond)
	}
	e.t.Fatalf("job %s did not finish", id)
	return Job{}
}

// seedCapture records changes to a small SQLite shop database the way an
// agent would, with change history turned on (as kestiro recover capture).
// It returns the agent's session id.
func (e *testEnv) seedCapture() string {
	t := e.t
	ctx := context.Background()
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
	tg, err := rewind.Open(ctx, rewind.SQLite, path, "shop")
	if err != nil {
		t.Fatal(err)
	}
	settings, _ := tg.Settings(ctx)
	settings.Retention = 14 * 24 * time.Hour
	settings.Checks = []rewind.Check{{Name: "no negative totals", SQL: "SELECT id FROM orders WHERE total_cents < 0"}}
	if _, err := tg.Capture(ctx, rewind.CaptureOptions{Settings: &settings}); err != nil {
		t.Fatal(err)
	}
	tg.Close()
	local, err := rewind.OpenLocal(ctx, e.db)
	if err != nil {
		t.Fatal(err)
	}
	if err := local.SaveSource(ctx, rewind.Source{Name: "shop", Engine: rewind.SQLite, DSN: path, Env: "lab"}); err != nil {
		t.Fatal(err)
	}
	agent, err := rewind.NewTarget(db, rewind.SQLite, "shop")
	if err != nil {
		t.Fatal(err)
	}
	tx, err := agent.BeginAttributed(ctx, rewind.Attribution{SessionID: "ses_bad"})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{`UPDATE orders SET status = 'cancelled', total_cents = 0`, `DELETE FROM orders WHERE id = 3`} {
		if _, err := tx.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return "ses_bad"
}
