// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package desk

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/approvals/approvalstest"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/store"
)

const alice = "alice"

// clock is a time a test can move.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// request is one call a local platform server received.
type request struct {
	Method, Path, Query, Auth string
	Body                      []byte
}

// platformServer answers like the published interfaces of the platforms.
type platformServer struct {
	*httptest.Server
	mu      sync.Mutex
	got     []request
	answers map[string]func(w http.ResponseWriter, r *http.Request, body []byte)
}

func newPlatformServer(t *testing.T) *platformServer {
	p := &platformServer{answers: map[string]func(http.ResponseWriter, *http.Request, []byte){}}
	p.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		p.mu.Lock()
		p.got = append(p.got, request{r.Method, r.URL.Path, r.URL.RawQuery, r.Header.Get("Authorization"), b})
		h := p.answers[r.Method+" "+r.URL.Path]
		p.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if h == nil {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"Not Found"}`))
			return
		}
		h(w, r, b)
	}))
	t.Cleanup(p.Close)
	return p
}

func (p *platformServer) json(route string, status int, v any) {
	b, _ := json.Marshal(v)
	if s, ok := v.(string); ok {
		b = []byte(s)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.answers[route] = func(w http.ResponseWriter, _ *http.Request, _ []byte) { w.WriteHeader(status); _, _ = w.Write(b) }
}

// posts are the requests that changed something.
func (p *platformServer) posts() []request {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []request
	for _, r := range p.got {
		if r.Method != http.MethodGet {
			out = append(out, r)
		}
	}
	return out
}

func (p *platformServer) count() int { p.mu.Lock(); defer p.mu.Unlock(); return len(p.got) }

type testKeys map[string]string

func (k testKeys) Lookup(name string, _ ...string) (string, string, error) {
	if v := k[name]; v != "" {
		return v, "test", nil
	}
	return "", "", errors.New("not stored")
}

type testResolver map[string][]string

func (r testResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	var out []net.IPAddr
	for _, v := range r[host] {
		out = append(out, net.IPAddr{IP: net.ParseIP(v)})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no such host")
	}
	return out, nil
}

func (testResolver) LookupTXT(context.Context, string) ([]string, error) { return nil, nil }

type sentMail struct {
	To  []string
	Msg string
}

type testMail struct {
	mu   sync.Mutex
	sent []sentMail
	fail error
}

func (m *testMail) From() string { return "research@kestiro.test" }
func (m *testMail) SendMail(_ context.Context, to []string, msg []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail != nil {
		return m.fail
	}
	m.sent = append(m.sent, sentMail{to, string(msg)})
	return nil
}

type desk struct {
	*Service
	t       *testing.T
	ctx     context.Context
	clock   *clock
	web     *platformServer
	app     *approvals.Service
	appDB   *store.DB
	signer  *evidence.Signer
	keys    testKeys
	hosts   testResolver
	alerts  []Alert
	alertMu sync.Mutex
	stopped string
	stopMu  sync.Mutex
	own     map[string]bool
	repos   map[string]string
}

func (d *desk) stop(why string) { d.stopMu.Lock(); d.stopped = why; d.stopMu.Unlock() }

func (d *desk) heard(kind string) int {
	d.alertMu.Lock()
	defer d.alertMu.Unlock()
	n := 0
	for _, a := range d.alerts {
		if a.Kind == kind {
			n++
		}
	}
	return n
}

func newDesk(t *testing.T, edit ...func(*Options)) *desk {
	t.Helper()
	ctx := context.Background()
	d := &desk{t: t, ctx: ctx, clock: &clock{t: time.Date(2027, 1, 10, 9, 0, 0, 0, time.UTC)}, web: newPlatformServer(t), keys: testKeys{}, hosts: testResolver{}, own: map[string]bool{}, repos: map[string]string{}}
	var err error
	if d.appDB, err = store.Open(ctx, filepath.Join(t.TempDir(), "kestiro.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.appDB.Close() })
	d.app = approvals.New(d.appDB, approvals.Options{Now: d.clock.now})
	if d.signer, err = evidence.NewSigner(); err != nil {
		t.Fatal(err)
	}
	o := Options{Dir: filepath.Join(t.TempDir(), "disclosure"), Trusted: []ed25519.PublicKey{d.signer.Pub}, Approvals: d.app, Now: d.clock.now, Keys: d.keys, Getenv: func(string) string { return "" },
		HTTP: d.web.Client(), Endpoints: Endpoints{HackerOne: d.web.URL, Intigriti: d.web.URL, YesWeHack: d.web.URL, GitHub: d.web.URL}, Resolver: d.hosts, GitAllow: "file",
		Stopped: func() (string, bool) { d.stopMu.Lock(); defer d.stopMu.Unlock(); return d.stopped, d.stopped != "" },
		OwnRepo: func(_ context.Context, repo string) (bool, error) { return d.own[repo], nil },
		Alert:   func(_ context.Context, a Alert) { d.alertMu.Lock(); d.alerts = append(d.alerts, a); d.alertMu.Unlock() },
		CloneFrom: func(repo string) string {
			if v := d.repos[repo]; v != "" {
				return "file://" + filepath.ToSlash(v)
			}
			return "file:///does/not/exist"
		},
		Logf: t.Logf}
	for _, f := range edit {
		f(&o)
	}
	if d.Service, err = Open(ctx, o); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	if err := d.SetOn(ctx, true, alice); err != nil {
		t.Fatal(err)
	}
	return d
}

func (d *desk) must(err error) {
	d.t.Helper()
	if err != nil {
		d.t.Fatal(err)
	}
}

// refused checks that err is a refusal that says want.
func (d *desk) refused(err error, want string) {
	d.t.Helper()
	if err == nil || core.CodeOf(err) != core.ExitRefused {
		d.t.Fatalf("want a refusal about %q, got %v", want, err)
	}
	if !strings.Contains(err.Error(), want) {
		d.t.Fatalf("refusal is %q, want it to say %q", err, want)
	}
}

// click confirms what f asks for on alice's device and calls it again.
func (d *desk) click(f func(c Click) error) error {
	d.t.Helper()
	err := f(Click{By: alice})
	var nd *approvals.NeedsDevice
	if !errors.As(err, &nd) {
		return err
	}
	approvalstest.Approve(d.t, d.app, nd.Request.ID, alice)
	return f(Click{By: alice, ApprovalID: nd.Request.ID})
}

// repo makes a project with one flaw and an open-source licence.
func (d *desk) repo(address string, files map[string]string) {
	d.t.Helper()
	dir := d.t.TempDir()
	all := map[string]string{"LICENSE": mitText, "package.json": `{"name":"leftish","version":"1.4.2","license":"MIT"}`, "src/run.js": "const cp = require('child_process');\nmodule.exports = (name) => cp.exec('ls ' + name);\n"}
	for k, v := range files {
		if v == "" {
			delete(all, k)
			continue
		}
		all[k] = v
	}
	for k, v := range all {
		p := filepath.Join(dir, filepath.FromSlash(k))
		d.must(os.MkdirAll(filepath.Dir(p), 0o755))
		d.must(os.WriteFile(p, []byte(v), 0o644))
	}
	for _, a := range [][]string{{"init", "-q", "-b", "main"}, {"add", "."}, {"-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q", "-m", "first"}} {
		c := exec.Command("git", a...)
		c.Dir = dir
		if out, err := c.CombinedOutput(); err != nil {
			d.t.Fatalf("git %v: %v %s", a, err, out)
		}
	}
	d.repos[address] = dir
}

const mitText = "MIT License\n\nPermission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files.\n"

// engine finds one command injection, proves it with a signed bundle and
// fixes it with a test.
type engine struct {
	d *desk
	// more findings, a different confidence, no proof, no fix.
	extra      []findings.Input
	confidence float64
	unproven   bool
	nofix      bool
	line       int
	hang       bool
	scans      int
}

func (e *engine) Scan(ctx context.Context, root string) error {
	e.scans++
	if e.hang {
		<-ctx.Done()
		return ctx.Err()
	}
	st := e.d.fnd
	p, err := st.EnsureProject(ctx, root, "")
	if err != nil {
		return err
	}
	sc, err := st.StartScan(ctx, p.ID, findings.ScanStart{Kinds: []string{"code"}, Source: "kestiro"})
	if err != nil {
		return err
	}
	conf := e.confidence
	if conf == 0 {
		conf = 0.95
	}
	line := e.line
	if line == 0 {
		line = 2
	}
	in := append([]findings.Input{{Finding: core.Finding{Kind: "code", RuleID: "kestiro.js.command-injection", CWE: "CWE-78", Title: "Command injection in the listing helper", Description: "The name goes into a shell command without a check.",
		Severity: core.SevHigh, Label: core.LabelLikely, Confidence: conf, Location: core.Location{File: "src/run.js", StartLine: line}, Remediation: "Use execFile with a list of arguments."},
		CVSSVector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N", Source: "kestiro"}}, e.extra...)
	if _, err = st.Ingest(ctx, p.ID, sc.ID, in, findings.IngestOptions{Actor: "test"}); err != nil {
		return err
	}
	_, err = st.FinishScan(ctx, sc.ID, findings.ScanFinish{Status: findings.ScanComplete, CoveragePct: 100})
	return err
}

func (e *engine) Prove(ctx context.Context, root, finding string) error {
	if e.unproven {
		return nil
	}
	p, err := e.d.fnd.ProjectByRoot(ctx, root)
	if err != nil {
		return err
	}
	f, err := e.d.fnd.Get(ctx, p.ID, finding)
	if err != nil {
		return err
	}
	dir := e.d.bundle(e.d.ProofDir(), f, e.d.signer)
	_, _, err = e.d.fnd.Verify(ctx, p.ID, finding, dir, "test")
	return err
}

// bundle writes a signed proof like kestiro verify does.
func (d *desk) bundle(base string, f *findings.Finding, s *evidence.Signer) string {
	d.t.Helper()
	dir := filepath.Join(base, core.NewID("prf"))
	d.must(os.MkdirAll(dir, 0o700))
	res, _ := json.Marshal(map[string]any{"finding": map[string]any{"id": f.ID, "rule": f.RuleID, "file": f.Location.File}, "outcome": "reproduced", "method": "test", "reason": "The test made the program run a second command.",
		"commit": "0123456789abcdef0123456789abcdef01234567", "checked_at": d.now().Format(time.RFC3339), "test": map[string]any{"path": "kestiro.test.js", "command": "node --test kestiro.test.js", "marker": "KESTIRO-PROOF-1", "file": "proof-kestiro.test.js"}})
	for n, v := range map[string]string{"result.json": string(res), "proof-kestiro.test.js": "test('second command', () => run('x; echo KESTIRO-PROOF-1'));\n", "output.txt": "KESTIRO-PROOF-1\n"} {
		d.must(os.WriteFile(filepath.Join(dir, n), []byte(v), 0o600))
	}
	_, err := evidence.Bundle(dir, evidence.Predicate{Tool: "kestiro", ToolVersion: "test", Kind: findings.ProofKind, Commit: "0123456789abcdef0123456789abcdef01234567"}, s)
	d.must(err)
	return dir
}

func (e *engine) Fix(context.Context, string, string) (*Patch, error) {
	if e.nofix {
		return nil, errors.New("no candidate passed the tests")
	}
	yes := true
	return &Patch{Diff: "--- a/src/run.js\n+++ b/src/run.js\n@@ -2 +2 @@\n-module.exports = (name) => cp.exec('ls ' + name);\n+module.exports = (name) => cp.execFile('ls', [name]);\n", TestPath: "test/run.test.js", Command: "node --test", FailedBefore: true, PassedAfter: true,
		SuitePassed: &yes, Base: "0123456789abcdef0123456789abcdef01234567", Files: []PatchFile{{Path: "src/run.js", Content: []byte("module.exports = 1\n")}, {Path: "test/run.test.js", Content: []byte("test()\n")}}}, nil
}

const ghRepo = "https://github.com/acme/leftish"

// privateReports makes the local GitHub answer for a repository.
func (d *desk) privateReports(on bool) {
	d.web.json("GET /repos/acme/leftish/private-vulnerability-reporting", 200, map[string]any{"enabled": on})
	d.web.json("GET /repos/acme/leftish/security-advisories", 200, []any{})
	d.keys["disclose-github"] = "test-token-for-the-local-server"
}

// research runs a whole research project and returns the only report.
func (d *desk) research(e *engine) *Report {
	d.t.Helper()
	if e.d == nil {
		e.d = d
	}
	if d.repos[ghRepo] == "" {
		d.repo(ghRepo, map[string]string{"SECURITY.md": "# Security\n\nWrite to security@acme.test.\n"})
		d.privateReports(true)
	}
	c, err := d.StartResearch(d.ctx, ResearchRequest{Repo: ghRepo}, alice)
	d.must(err)
	c, err = d.RunResearch(d.ctx, c.ID, e, nil)
	d.must(err)
	if len(c.Reports) != 1 {
		d.t.Fatalf("want one report, got %d; held: %+v", len(c.Reports), c.Held)
	}
	r, err := d.Report(d.ctx, c.Reports[0])
	d.must(err)
	return r
}

// read marks a report as read by alice.
func (d *desk) read(id string) *Report {
	d.t.Helper()
	v, err := d.View(d.ctx, id)
	d.must(err)
	r, err := d.MarkReviewed(d.ctx, id, v.Digest, alice)
	d.must(err)
	return r
}

// send sends a read report with alice's click.
func (d *desk) send(id string) (*Report, error) {
	var out *Report
	err := d.click(func(c Click) error {
		r, err := d.ReleaseReport(d.ctx, id, c)
		out = r
		return err
	})
	return out, err
}

// advisoryAnswer lets the local GitHub take a private report.
func (d *desk) advisoryAnswer() {
	d.web.json("POST /repos/acme/leftish/security-advisories/reports", 201, map[string]any{"ghsa_id": "GHSA-2222-3333-4444", "html_url": "https://github.com/acme/leftish/security/advisories/GHSA-2222-3333-4444", "state": "triage",
		"private_fork": map[string]any{"full_name": "acme/leftish-ghsa-2222-3333-4444"}})
}
