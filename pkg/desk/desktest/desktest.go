// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package desktest runs the disclosure service against servers on this
// computer that answer like the published interfaces of GitHub, HackerOne
// and YesWeHack. No test contacts a real platform.
package desktest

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
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/desk"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/pentest"
)

// The projects the local GitHub knows.
const (
	// Repo takes private reports.
	Repo = "https://github.com/acme/leftish"
	// OwnRepo is one of the user's own projects.
	OwnRepo = "https://github.com/me/shop"

	fork = "acme/leftish-ghsa-2222-3333-4444"
	base = "0123456789abcdef0123456789abcdef01234567"
)

// Lab is a disclosure service and the servers around it.
type Lab struct {
	*desk.Service
	t      testing.TB
	Web    *httptest.Server
	Signer *evidence.Signer
	Engine *Engine
	Live   *Live

	mu      sync.Mutex
	answers map[string]answer
	sent    []string
	alerts  []desk.Alert
	repo    string
	now     func() time.Time
}

type answer struct {
	status int
	body   []byte
}

type keys map[string]string

func (k keys) Lookup(name string, _ ...string) (string, string, error) {
	if v := k[name]; v != "" {
		return v, "test", nil
	}
	return "", "", errors.New("not stored")
}

type resolver struct{}

func (resolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	if strings.HasSuffix(host, ".example") {
		return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
	}
	return nil, fmt.Errorf("no such host")
}

func (resolver) LookupTXT(context.Context, string) ([]string, error) { return nil, nil }

// New opens the service. appr is the approvals service of the program that
// uses it; now may be nil.
func New(t testing.TB, appr *approvals.Service, now func() time.Time) *Lab {
	t.Helper()
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	l := &Lab{t: t, answers: map[string]answer{}, now: now}
	l.Web = httptest.NewServer(http.HandlerFunc(l.serve))
	t.Cleanup(l.Web.Close)
	var err error
	if l.Signer, err = evidence.NewSigner(); err != nil {
		t.Fatal(err)
	}
	l.repo = project(t)
	l.Engine, l.Live = &Engine{l: l}, &Live{l: l}
	l.github()
	l.Service, err = desk.Open(context.Background(), desk.Options{Dir: filepath.Join(t.TempDir(), "disclosure"), Trusted: []ed25519.PublicKey{l.Signer.Pub}, Approvals: appr, Now: now,
		Keys: keys{"disclose-github": "token-for-the-local-server", "disclose-hackerone": "me:token-for-the-local-server"}, Getenv: func(string) string { return "" }, HTTP: l.Web.Client(),
		Endpoints: desk.Endpoints{HackerOne: l.Web.URL, Intigriti: l.Web.URL, YesWeHack: l.Web.URL, GitHub: l.Web.URL}, Resolver: resolver{}, GitAllow: "file",
		OwnRepo: func(_ context.Context, repo string) (bool, error) { return desk.SameRepo(repo, OwnRepo), nil },
		Alert:   func(_ context.Context, a desk.Alert) { l.mu.Lock(); l.alerts = append(l.alerts, a); l.mu.Unlock() },
		CloneFrom: func(repo string) string {
			if desk.SameRepo(repo, Repo) {
				return "file://" + filepath.ToSlash(l.repo)
			}
			return "file:///does/not/exist"
		}, Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Service.Close() })
	return l
}

func (l *Lab) serve(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	l.mu.Lock()
	if r.Method != http.MethodGet {
		l.sent = append(l.sent, r.Method+" "+r.URL.Path+" "+string(b))
	}
	a, ok := l.answers[r.Method+" "+r.URL.Path]
	l.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if !ok {
		a = answer{http.StatusNotFound, []byte(`{"message":"Not Found"}`)}
	}
	w.WriteHeader(a.status)
	_, _ = w.Write(a.body)
}

// Answer sets what a route answers. body is JSON text or a value.
func (l *Lab) Answer(route string, status int, body any) {
	b, ok := body.(string)
	raw := []byte(b)
	if !ok {
		raw, _ = json.Marshal(body)
	}
	l.mu.Lock()
	l.answers[route] = answer{status, raw}
	l.mu.Unlock()
}

// Sent lists every request that changed something at a platform.
func (l *Lab) Sent() []string { l.mu.Lock(); defer l.mu.Unlock(); return append([]string{}, l.sent...) }

// Alerts counts the alerts of one kind.
func (l *Lab) Alerts(kind string) (n int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, a := range l.alerts {
		if a.Kind == kind {
			n++
		}
	}
	return n
}

func (l *Lab) github() {
	const r = "/repos/acme/leftish"
	l.Answer("GET "+r+"/private-vulnerability-reporting", 200, map[string]any{"enabled": true})
	l.Answer("GET "+r+"/security-advisories", 200, []any{})
	advisory := map[string]any{"ghsa_id": "GHSA-2222-3333-4444", "html_url": "https://github.com/acme/leftish/security/advisories/GHSA-2222-3333-4444", "state": "triage", "private_fork": map[string]any{"full_name": fork}}
	l.Answer("POST "+r+"/security-advisories/reports", 201, advisory)
	l.Answer("GET "+r+"/security-advisories/GHSA-2222-3333-4444", 200, advisory)
	l.Answer("GET /repos/"+fork, 200, map[string]any{"full_name": fork, "default_branch": "main"})
	l.Answer("GET /repos/"+fork+"/git/commits/"+base, 200, map[string]any{"sha": base, "tree": map[string]any{"sha": strings.Repeat("a", 40)}})
	for i, p := range []string{"blobs", "trees", "commits"} {
		l.Answer("POST /repos/"+fork+"/git/"+p, 201, map[string]any{"sha": strings.Repeat(string(rune('b'+i)), 40)})
	}
	l.Answer("POST /repos/"+fork+"/git/refs", 201, map[string]any{"ref": "refs/heads/kestiro/ghsa-2222-3333-4444"})
	l.Answer("POST /repos/"+fork+"/pulls", 201, map[string]any{"number": 1, "html_url": "https://github.com/" + fork + "/pull/1"})
}

// HackerOne lets the local HackerOne answer for the programme acme.
func (l *Lab) HackerOne(extra ...string) {
	l.Answer("GET /v1/hackers/programs/acme", 200, `{"id":"9","type":"program","attributes":{"handle":"acme","name":"Acme","policy":"Rules.\nAutomated scanning with a declared user agent is welcome.\nSafe harbor: we will not pursue legal action for good faith research.","submission_state":"open"}}`)
	items := []string{`{"id":"101","attributes":{"asset_type":"WILDCARD","asset_identifier":"*.acme.example","eligible_for_submission":true,"eligible_for_bounty":true,"max_severity":"critical"}}`,
		`{"id":"102","attributes":{"asset_type":"URL","asset_identifier":"pay.acme.example","eligible_for_submission":false}}`}
	l.Answer("GET /v1/hackers/programs/acme/structured_scopes", 200, `{"data":[`+strings.Join(append(items, extra...), ",")+`],"links":{}}`)
	l.Answer("GET /v1/hackers/hacktivity", 200, `{"data":[]}`)
	l.Answer("POST /v1/hackers/reports", 201, `{"data":{"id":"77001","type":"report","attributes":{"state":"new"}}}`)
}

const mit = "MIT License\n\nPermission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files.\n"

func project(t testing.TB) string {
	t.Helper()
	dir := t.TempDir()
	for k, v := range map[string]string{"LICENSE": mit, "package.json": `{"name":"leftish","version":"1.4.2","license":"MIT"}`, "SECURITY.md": "# Security\n\nWrite to security@acme.test.\n",
		"src/run.js":    "const cp = require('child_process');\nmodule.exports = (name) => cp.exec('ls ' + name);\n",
		"src/export.js": "const fs = require('fs');\nmodule.exports = (file) => fs.readFileSync('exports/' + file);\n",
		"src/merge.js":  "module.exports = (a, b) => { for (const k in b) a[k] = b[k]; };\n",
		"src/fetch.js":  "module.exports = (address) => fetch(address);\n"} {
		p := filepath.Join(dir, filepath.FromSlash(k))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, a := range [][]string{{"init", "-q", "-b", "main"}, {"add", "."}, {"-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q", "-m", "first"}} {
		c := exec.Command("git", a...)
		c.Dir = dir
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", a, err, out)
		}
	}
	return dir
}

// flaws are what the runs find, one each.
var flaws = []findings.Input{
	flaw("command-injection", "CWE-78", "Command injection in the listing helper", "The name goes into a shell command without a check.", "src/run.js", 2, core.SevHigh, "Use execFile with a list of arguments."),
	flaw("path-traversal", "CWE-22", "The export reader opens files outside its folder", "The file name can hold ../ and is joined to the folder unchanged.", "src/export.js", 2, core.SevMedium, "Resolve the path and check that it stays in the folder."),
	flaw("prototype-pollution", "CWE-1321", "The merge helper changes the base object of every value", "Keys such as __proto__ are copied without a check.", "src/merge.js", 1, core.SevHigh, "Skip __proto__, constructor and prototype."),
	flaw("ssrf", "CWE-918", "The download helper reaches addresses inside the network", "The address is fetched without a check of the host.", "src/fetch.js", 1, core.SevMedium, "Allow only the hosts that are needed."),
}

func flaw(rule, cwe, title, text, file string, line int, sev core.Severity, fix string) findings.Input {
	v := "VC:H"
	if sev == core.SevMedium {
		v = "VC:L"
	}
	return findings.Input{Finding: core.Finding{Kind: "code", RuleID: "kestiro.js." + rule, CWE: cwe, Title: title, Description: text, Severity: sev, Label: core.LabelLikely, Confidence: 0.95,
		Location: core.Location{File: file, StartLine: line}, Remediation: fix}, CVSSVector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/" + v + "/VI:N/VA:N/SC:N/SI:N/SA:N", Source: "kestiro"}
}

// Engine finds one flaw in the project, proves it with a signed bundle and
// fixes it with a test. Each run finds the next flaw of the list.
type Engine struct {
	l *Lab
	// Hang keeps the scan running until it is stopped.
	Hang bool
	runs int
}

func (e *Engine) store() *findings.Store {
	return findings.New(e.l.DB(), findings.Options{Trusted: []ed25519.PublicKey{e.l.Signer.Pub}, Now: e.l.now})
}

func ingest(ctx context.Context, st *findings.Store, root, kind string, in ...findings.Input) error {
	p, err := st.EnsureProject(ctx, root, "")
	if err != nil {
		return err
	}
	sc, err := st.StartScan(ctx, p.ID, findings.ScanStart{Kinds: []string{kind}, Source: "kestiro"})
	if err != nil {
		return err
	}
	if _, err := st.Ingest(ctx, p.ID, sc.ID, in, findings.IngestOptions{Actor: "test"}); err != nil {
		return err
	}
	_, err = st.FinishScan(ctx, sc.ID, findings.ScanFinish{Status: findings.ScanComplete, CoveragePct: 100})
	return err
}

// Scan stores one flaw.
func (e *Engine) Scan(ctx context.Context, root string) error {
	if e.Hang {
		<-ctx.Done()
		return ctx.Err()
	}
	in := flaws[e.runs%len(flaws)]
	e.runs++
	return ingest(ctx, e.store(), root, "code", in)
}

// Prove signs a proof like kestiro verify does.
func (e *Engine) Prove(ctx context.Context, root, finding string) error {
	st := e.store()
	p, err := st.ProjectByRoot(ctx, root)
	if err != nil {
		return err
	}
	f, err := st.Get(ctx, p.ID, finding)
	if err != nil {
		return err
	}
	dir := filepath.Join(e.l.ProofDir(), core.NewID("prf"))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	res, _ := json.Marshal(map[string]any{"finding": map[string]any{"id": f.ID, "rule": f.RuleID, "file": f.Location.File}, "outcome": "reproduced", "method": "test", "reason": "The test made the program run a second command.",
		"commit": base, "checked_at": e.l.now().Format(time.RFC3339), "test": map[string]any{"path": "kestiro.test.js", "command": "node --test kestiro.test.js", "marker": "KESTIRO-PROOF-1", "file": "proof-kestiro.test.js"}})
	for n, v := range map[string]string{"result.json": string(res), "proof-kestiro.test.js": "const run = require('./src/run.js');\n\ntest('a second command runs', (done) => {\n  run('x; echo KESTIRO-PROOF-1').stdout.on('data', (d) => {\n    assert.ok(String(d).includes('KESTIRO-PROOF-1'));\n    done();\n  });\n});\n", "output.txt": "KESTIRO-PROOF-1\n1 test ran, the flaw was reproduced\n"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(v), 0o600); err != nil {
			return err
		}
	}
	if _, err := evidence.Bundle(dir, evidence.Predicate{Tool: "kestiro", ToolVersion: "test", Kind: findings.ProofKind, Commit: base}, e.l.Signer); err != nil {
		return err
	}
	_, _, err = st.Verify(ctx, p.ID, finding, dir, "test")
	return err
}

// Fix returns a change and the test that fails without it.
func (e *Engine) Fix(context.Context, string, string) (*desk.Patch, error) {
	yes := true
	return &desk.Patch{Diff: "--- a/src/run.js\n+++ b/src/run.js\n@@ -1,2 +1,2 @@\n const cp = require('child_process');\n-module.exports = (name) => cp.exec('ls ' + name);\n+module.exports = (name) => cp.execFile('ls', [name]);\n", TestPath: "test/run.test.js", Command: "node --test",
		FailedBefore: true, PassedAfter: true, SuitePassed: &yes, Base: base, Files: []desk.PatchFile{{Path: "src/run.js", Content: []byte("module.exports = 1\n")}, {Path: "test/run.test.js", Content: []byte("test()\n")}}}, nil
}

// Live answers a live test with one confirmed flaw and its signed record. It
// sends nothing.
type Live struct {
	l     *Lab
	Calls int
}

// Test stores the record of a run the way kestiro pentest does.
func (v *Live) Test(ctx context.Context, p *desk.Permission, root string) error {
	v.Calls++
	target := strings.TrimSuffix(p.Decision.Target.String(), "/") + "/"
	at := v.l.now()
	rep := &pentest.Report{Format: "https://kestiro.io/pentest-run/v1", Target: target, Env: "production", Mode: "black", StartedAt: at.Add(-time.Minute), FinishedAt: at, Requests: 2, Checks: []pentest.CheckStatus{{Check: "xss", Ran: true}},
		Transcript: []pentest.Exchange{{N: 1, At: at, Method: "GET", URL: target + "search?q=kestiro", Status: 200, Excerpt: "<p>kestiro</p>"}, {N: 2, At: at, Method: "GET", URL: target + "search?q=kestiro<svg", Status: 200, Excerpt: "<p>kestiro<svg</p>"}},
		Results:    []pentest.Result{{Check: "xss", RuleID: "xss.reflected", Title: "The search page repeats input as page code", Severity: core.SevHigh, Label: core.LabelVerified, URL: target + "search", Locator: "q", Detail: "The value of q came back unchanged.", CWE: "CWE-79", Remediation: "Escape the value.", Exchanges: []int{1, 2}}}}
	dir := filepath.Join(v.l.ProofDir(), core.NewID("live"))
	if err := pentest.SaveBundle(dir, rep, v.l.Signer); err != nil {
		return err
	}
	return ingest(ctx, v.l.Engine.store(), root, "web", pentest.FindingInputs(rep, dir)...)
}
