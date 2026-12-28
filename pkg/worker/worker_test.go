// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package worker

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/worker/wire"
)

// ---------------------------------------------------------- fake Cloud

type fakeCloud struct {
	t        *testing.T
	mu       sync.Mutex
	enroll   string
	worker   string
	queue    []*wire.ClaimResponse
	started  map[string]string // job -> public key
	logs     map[string][]wire.LogLine
	results  map[string]wire.ResultRequest
	released map[string]bool
	cancel   map[string]string
	clone    string
	status   string
	srv      *httptest.Server

	// model answers a thread's model calls; it runs without the lock.
	model    func(r *http.Request, req wire.ModelRequest) (int, any)
	asked    []wire.ModelRequest
	activity map[string][]wire.ThreadEvent
	noEvents int // refuse this many event requests first
	// answered runs, with the lock, when a job has asked whether it goes on.
	answered func(id string)
	busy     int // answer 429 to this many results and hand-backs first
}

func newFakeCloud(t *testing.T) *fakeCloud {
	f := &fakeCloud{t: t, enroll: "kwe_enroll_once", started: map[string]string{}, logs: map[string][]wire.LogLine{}, results: map[string]wire.ResultRequest{},
		released: map[string]bool{}, cancel: map[string]string{}, status: "active", activity: map[string][]wire.ThreadEvent{}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeCloud) add(job wire.Job) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	tok := "khj_" + job.ID
	if job.DeadlineAt.IsZero() {
		job.DeadlineAt = time.Now().Add(time.Minute)
	}
	f.queue = append(f.queue, &wire.ClaimResponse{Job: job, JobToken: tok})
	return tok
}

func problem(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"code": code, "detail": code})
}

func (f *fakeCloud) serve(w http.ResponseWriter, r *http.Request) {
	if id, ok := strings.CutSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/workers/jobs/"), "/model"); ok {
		f.serveModel(w, r, id)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	ok := func(v any) { w.Header().Set("Content-Type", "application/json"); _ = json.NewEncoder(w).Encode(v) }
	switch {
	case r.URL.Path == "/api/v1/workers/enroll":
		var req wire.EnrollRequest
		_ = json.Unmarshal(body, &req)
		if req.Token != f.enroll || f.worker != "" {
			problem(w, 401, "enroll_token_invalid")
			return
		}
		f.worker = "kwt_worker_secret"
		w.WriteHeader(201)
		ok(wire.EnrollResponse{WorkerToken: f.worker, HostID: "h1", HostName: "test", HeartbeatSeconds: 1})
		return
	case strings.HasPrefix(r.URL.Path, "/api/v1/workers/jobs/"):
		rest := strings.TrimPrefix(r.URL.Path, "/api/v1/workers/jobs/")
		id, action, _ := strings.Cut(rest, "/")
		if r.Header.Get(wire.HeaderJobToken) != "khj_"+id {
			problem(w, 401, "job_token_invalid")
			return
		}
		if _, done := f.results[id]; done || f.released[id] {
			problem(w, 401, "job_token_invalid")
			return
		}
		switch action {
		case "":
			reason, c := f.cancel[id]
			ok(wire.StatusResponse{State: "running", Cancel: c, Reason: reason})
			if f.answered != nil {
				f.answered(id)
			}
		case "start":
			var req wire.StartRequest
			_ = json.Unmarshal(body, &req)
			f.started[id] = req.PublicKey
			ok(wire.StartResponse{CloneToken: f.clone})
		case "logs":
			var req wire.LogsRequest
			_ = json.Unmarshal(body, &req)
			f.logs[id] = append(f.logs[id], req.Lines...)
			ok(map[string]int{"accepted": len(req.Lines)})
		case "events":
			if f.noEvents > 0 {
				f.noEvents--
				problem(w, 503, "unavailable")
				return
			}
			var req wire.EventsRequest
			_ = json.Unmarshal(body, &req)
			f.activity[id] = append(f.activity[id], req.Events...)
			w.WriteHeader(204)
		case "result", "release":
			if f.busy > 0 {
				f.busy--
				w.Header().Set("Retry-After", "1")
				problem(w, 429, "rate_limited")
				return
			}
			if action == "release" {
				f.released[id] = true
				ok(map[string]string{"state": "queued"})
				return
			}
			var req wire.ResultRequest
			if err := json.Unmarshal(body, &req); err != nil {
				problem(w, 400, "bad")
				return
			}
			f.results[id] = req
			ok(map[string]string{"state": req.Status})
		default:
			problem(w, 404, "not_found")
		}
		return
	}
	if r.Header.Get(wire.HeaderWorkerToken) != f.worker || f.worker == "" {
		problem(w, 401, "worker_token_invalid")
		return
	}
	switch r.URL.Path {
	case "/api/v1/workers/heartbeat":
		ok(wire.HeartbeatResponse{HeartbeatSeconds: 1, Status: f.status, MaxJobs: 2})
	case "/api/v1/workers/claim":
		if len(f.queue) == 0 {
			w.WriteHeader(204)
			return
		}
		c := f.queue[0]
		f.queue = f.queue[1:]
		ok(c)
	default:
		problem(w, 404, "not_found")
	}
}

func (f *fakeCloud) result(id string) (wire.ResultRequest, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.results[id]
	return r, ok
}

// ---------------------------------------------------------- fake runner

type fakeRunner struct {
	name  string
	level sandbox.Level
	mu    sync.Mutex
	specs []sandbox.Spec
	seen  []map[string]string // files in the work folder during each run
	run   func(ctx context.Context, s sandbox.Spec) (sandbox.Result, error)
}

func (r *fakeRunner) Name() string                    { return r.name }
func (r *fakeRunner) Isolation() sandbox.Level        { return r.level }
func (r *fakeRunner) Available(context.Context) error { return nil }
func (r *fakeRunner) Run(ctx context.Context, s sandbox.Spec) (sandbox.Result, error) {
	files := map[string]string{}
	if s.WorkDir.HostPath != "" {
		_ = filepath.Walk(s.WorkDir.HostPath, func(p string, info os.FileInfo, err error) error {
			if err == nil && !info.IsDir() {
				b, _ := os.ReadFile(p)
				rel, _ := filepath.Rel(s.WorkDir.HostPath, p)
				files[filepath.ToSlash(rel)] = string(b)
			}
			return nil
		})
	}
	r.mu.Lock()
	r.specs = append(r.specs, s)
	r.seen = append(r.seen, files)
	r.mu.Unlock()
	if r.run != nil {
		return r.run(ctx, s)
	}
	return sandbox.Result{Runner: r.name, Isolation: r.level, ExitCode: 0, Stdout: []byte(`{"findings":[{"title":"Weak hash","severity":"medium","rule_id":"md5","fingerprint":"f1","location":{"file":"a.py","start_line":3}}]}`),
		Network: s.Network}, nil
}

// fakeCloner writes a repository with the ownership file.
type fakeCloner struct {
	mu     sync.Mutex
	code   string
	tokens []string
}

func (c *fakeCloner) Clone(_ context.Context, _, _, token, dest string) (string, error) {
	c.mu.Lock()
	c.tokens = append(c.tokens, token)
	c.mu.Unlock()
	if err := os.MkdirAll(filepath.Join(dest, ".kestiro"), 0o700); err != nil {
		return "", err
	}
	_ = os.WriteFile(filepath.Join(dest, ".kestiro", "hosted-proof.txt"), []byte(c.code+"\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dest, "app.py"), []byte("print('hi')\n"), 0o600)
	return "0123456789abcdef0123456789abcdef01234567", nil
}

// ---------------------------------------------------------------- setup

func newTestWorker(t *testing.T, f *fakeCloud, runners []sandbox.Runner, cl Cloner) (*Worker, string) {
	t.Helper()
	state := t.TempDir()
	enroll := filepath.Join(t.TempDir(), "enroll-token")
	if err := os.WriteFile(enroll, []byte(f.enroll+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	w, err := New(Config{CloudURL: f.srv.URL, StateDir: state, EnrollTokenFile: enroll, Version: "test", Runners: runners, Cloner: cl,
		StatusEvery: 20 * time.Millisecond, ClaimEvery: 20 * time.Millisecond, ShutdownGrace: 200 * time.Millisecond,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	return w, state
}

const proofCode = "kestiro-repository-proof-abc"

func scanJob(id string) wire.Job {
	return wire.Job{ID: id, Kind: wire.KindScan, Purpose: "verify", RequiredIsolation: 1, Image: "ghcr.io/kestiro/worker@sha256:" + strings.Repeat("a", 64),
		Command: []string{"kestiro", "scan", "--json"}, TimeoutSeconds: 60, OutputLimitBytes: 1 << 20, CloneHosts: []string{"github.com"},
		Repo: &wire.Repo{URL: "https://github.com/acme/app", Ref: "main", NeedsToken: true, ProofPath: ".kestiro/hosted-proof.txt", ProofSHA256: sha256hex(proofCode)}}
}

// ---------------------------------------------------------------- tests

// TestWorkerFreshSandboxPerJob: two jobs get two different, freshly made
// folders that are wiped afterwards; the sandbox gets no host environment,
// no network and never the repository token; the enroll token is used once
// and the worker token is saved privately.
func TestWorkerFreshSandboxPerJob(t *testing.T) {
	f := newFakeCloud(t)
	f.clone = "ghp_customer_repo_token_123456"
	run := &fakeRunner{name: "gvisor", level: sandbox.LevelUserKernel}
	cl := &fakeCloner{code: proofCode}
	w, state := newTestWorker(t, f, []sandbox.Runner{run}, cl)
	f.add(scanJob("j1"))
	f.add(scanJob("j2"))
	for range 2 {
		if ran, err := w.RunOnce(context.Background()); err != nil || !ran {
			t.Fatalf("run once: %v %v", ran, err)
		}
	}
	if len(run.specs) != 2 {
		t.Fatalf("runs: %d", len(run.specs))
	}
	a, b := run.specs[0], run.specs[1]
	if a.WorkDir.HostPath == b.WorkDir.HostPath || a.WorkDir.HostPath == "" {
		t.Fatalf("jobs shared a folder: %q %q", a.WorkDir.HostPath, b.WorkDir.HostPath)
	}
	for i, s := range run.specs {
		if s.Purpose != sandbox.PurposeVerify || s.Network != sandbox.NetworkNone || len(s.Env) != 0 || len(s.PassEnv) != 0 || s.WorkDir.Mode != sandbox.MountCopy {
			t.Fatalf("spec %d: %+v", i, s)
		}
		if _, err := os.Stat(s.WorkDir.HostPath); !os.IsNotExist(err) {
			t.Fatalf("job folder %s was not wiped", s.WorkDir.HostPath)
		}
		if run.seen[i]["app.py"] == "" {
			t.Fatalf("run %d did not see the clone", i)
		}
		for name, content := range run.seen[i] {
			if strings.Contains(content, f.clone) || strings.Contains(name, "token") {
				t.Fatal("the repository token reached the sandbox")
			}
		}
	}
	if len(cl.tokens) != 2 || cl.tokens[0] != f.clone {
		t.Fatalf("clone tokens: %v", cl.tokens)
	}
	if entries, _ := os.ReadDir(filepath.Join(state, "jobs")); len(entries) != 0 {
		t.Fatalf("job folders left: %d", len(entries))
	}
	for _, id := range []string{"j1", "j2"} {
		r, ok := f.result(id)
		if !ok || r.Status != "done" || r.Outcome != wire.OutcomeFindings || len(r.Findings) != 1 || r.Findings[0].File != "a.py" || r.Commit == "" {
			t.Fatalf("result %s: %+v", id, r)
		}
		for _, l := range f.logs[id] {
			if strings.Contains(l.Text, f.clone) || strings.Contains(l.Text, f.worker) {
				t.Fatal("a secret is in the job log")
			}
		}
	}
	st, err := os.Stat(filepath.Join(state, tokenFile))
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
		t.Fatalf("worker token file mode %v", st.Mode())
	}
	if _, err := os.Stat(w.cfg.EnrollTokenFile); !os.IsNotExist(err) {
		t.Fatal("the enroll token file was kept")
	}
}

// TestWorkerVerifySignsReproduction: a reproduced proof (failing test that
// printed this run's marker) is uploaded as evidence signed with the key
// registered at start; a passing test is "not reproduced".
func TestWorkerVerifySignsReproduction(t *testing.T) {
	f := newFakeCloud(t)
	var marker string
	run := &fakeRunner{name: "gvisor", level: sandbox.LevelUserKernel, run: func(_ context.Context, s sandbox.Spec) (sandbox.Result, error) {
		b, _ := os.ReadFile(filepath.Join(s.WorkDir.HostPath, "tests", "test_proof.py"))
		marker = strings.TrimSpace(strings.TrimPrefix(string(b), "print:"))
		if strings.Contains(marker, wire.MarkerPlaceholder) || !strings.HasPrefix(marker, "KESTIRO-PROOF-") {
			t.Errorf("marker not filled in: %q", marker)
		}
		return sandbox.Result{Runner: "gvisor", Isolation: sandbox.LevelUserKernel, ExitCode: 1, Stdout: []byte("FAILED " + marker + "\n"), Network: s.Network}, nil
	}}
	w, _ := newTestWorker(t, f, []sandbox.Runner{run}, &fakeCloner{code: proofCode})
	job := scanJob("v1")
	job.Kind, job.RequiredIsolation, job.Command = wire.KindVerify, 2, nil
	job.Proof = &wire.ProofTest{Path: "tests/test_proof.py", Content: "print:" + wire.MarkerPlaceholder, Command: []string{"python", "tests/test_proof.py"}}
	job.Finding = &wire.FindingRef{ID: "f-123", Title: "SQL injection"}
	f.add(job)
	if _, err := w.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	r, _ := f.result("v1")
	if r.Status != "done" || r.Outcome != wire.OutcomeReproduced || len(r.Evidence) == 0 {
		t.Fatalf("result: %+v", r)
	}
	dir := t.TempDir()
	for n, b := range r.Evidence {
		_ = os.WriteFile(filepath.Join(dir, n), b, 0o600)
	}
	pub, _ := base64.StdEncoding.DecodeString(f.started["v1"])
	rep := evidence.Verify(dir, []ed25519.PublicKey{pub})
	if rep.Result != evidence.Valid || rep.Statement.Predicate.Kind != "finding-proof" {
		t.Fatalf("evidence: %+v", rep)
	}
	var vr wire.VerifyResult
	_ = json.Unmarshal(r.Evidence[wire.EvidenceResult], &vr)
	if vr.JobID != "v1" || vr.FindingID != "f-123" || vr.Marker != marker || vr.ExitCode != 1 {
		t.Fatalf("verify result: %+v", vr)
	}

	// A test that passes did not show the flaw.
	run.run = func(_ context.Context, s sandbox.Spec) (sandbox.Result, error) {
		return sandbox.Result{Runner: "gvisor", Isolation: sandbox.LevelUserKernel, ExitCode: 0, Network: s.Network}, nil
	}
	job.ID = "v2"
	f.add(job)
	_, _ = w.RunOnce(context.Background())
	if r, _ := f.result("v2"); r.Outcome != wire.OutcomeNotReproduced || len(r.Evidence) != 0 {
		t.Fatalf("passing test: %+v", r)
	}

	// A test that could not run, or a command that ran none, says nothing.
	for id, res := range map[string]sandbox.Result{
		"v3": {ExitCode: 1, Stderr: []byte("Error: Cannot find module 'express'")},
		"v4": {ExitCode: 0, Stdout: []byte("ok  \texample.com/x\t0.01s [no tests to run]")},
	} {
		run.run = func(_ context.Context, s sandbox.Spec) (sandbox.Result, error) {
			res.Runner, res.Isolation, res.Network = "gvisor", sandbox.LevelUserKernel, s.Network
			return res, nil
		}
		job.ID = id
		f.add(job)
		_, _ = w.RunOnce(context.Background())
		if r, _ := f.result(id); r.Outcome != wire.OutcomeError || !strings.Contains(r.Error, "says nothing about the flaw") || r.Sandbox == nil {
			t.Fatalf("%s: %+v", id, r)
		}
	}
}

// TestREQ_ENT010_HostedProofRunsTwice: a hosted proof is only reported as
// reproduced when a second run, in which the program ends before the reported
// line, shows that the proof goes through that line.
func TestREQ_ENT010_HostedProofRunsTwice(t *testing.T) {
	for _, tc := range []struct {
		name, first, second string // what the two runs print; "@" is the marker
		exit1, exit2        int
		line                int
		file                string
		outcome, says       string
		runs                int
	}{
		{"goes through the line", "FAILED @", "", 1, 97, 1, "app.py", wire.OutcomeReproduced, "", 2},
		{"shows another flaw", "FAILED @", "FAILED @", 1, 1, 1, "app.py", wire.OutcomeError, "never gets to line 1 of app.py, so it shows something else", 2},
		{"the second run says nothing", "FAILED @", "SyntaxError", 1, 1, 1, "app.py", wire.OutcomeError, "could not show whether the test goes through line 1 of app.py", 2},
		{"passes without the line", "ok", "ok", 0, 0, 1, "app.py", wire.OutcomeError, "passed without getting to line 1 of app.py", 2},
		{"passes through the line", "ok", "", 0, 97, 1, "app.py", wire.OutcomeNotReproduced, "", 2},
		{"no such line", "FAILED @", "", 1, 0, 90, "app.py", wire.OutcomeError, "no code on line 90 of app.py", 1},
		{"no line in the finding", "FAILED @", "", 1, 0, 0, "", wire.OutcomeReproduced, "", 1},
		{"a file outside the project", "FAILED @", "", 1, 0, 1, "../app.py", wire.OutcomeError, "the finding's file cannot be used", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeCloud(t)
			var marker string
			run := &fakeRunner{name: "gvisor", level: sandbox.LevelUserKernel}
			run.run = func(_ context.Context, s sandbox.Spec) (sandbox.Result, error) {
				out, exit := tc.first, tc.exit1
				if len(run.specs) == 2 {
					out, exit = tc.second, tc.exit2
				} else {
					b, _ := os.ReadFile(filepath.Join(s.WorkDir.HostPath, "test_proof.py"))
					marker = strings.TrimPrefix(string(b), "print:")
				}
				return sandbox.Result{Runner: "gvisor", Isolation: sandbox.LevelUserKernel, ExitCode: exit, Stdout: []byte(strings.ReplaceAll(out, "@", marker)), Network: s.Network}, nil
			}
			w, _ := newTestWorker(t, f, []sandbox.Runner{run}, &fakeCloner{code: proofCode})
			job := scanJob("v1")
			job.Kind, job.RequiredIsolation, job.Command = wire.KindVerify, 2, nil
			job.Proof = &wire.ProofTest{Path: "test_proof.py", Content: "print:" + wire.MarkerPlaceholder, Command: []string{"python", "test_proof.py"}}
			job.Finding = &wire.FindingRef{ID: "f-123", Title: "SQL injection", File: tc.file, Line: tc.line}
			f.add(job)
			if _, err := w.RunOnce(context.Background()); err != nil {
				t.Fatal(err)
			}
			r, _ := f.result("v1")
			if r.Outcome != tc.outcome || !strings.Contains(r.Error, tc.says) || len(run.specs) != tc.runs || (len(r.Evidence) > 0) != (tc.outcome == wire.OutcomeReproduced) {
				t.Fatalf("%d runs, result: %+v", len(run.specs), r)
			}
			if tc.runs == 2 {
				a, b := run.specs[0], run.specs[1]
				if run.seen[0]["app.py"] != "print('hi')\n" || !strings.HasSuffix(run.seen[1]["app.py"], "\nprint('hi')\n") {
					t.Fatalf("the program was not made to end before the line: %q", run.seen[1]["app.py"])
				}
				if b.Network != sandbox.NetworkNone || b.Purpose != a.Purpose || b.Ref != "v1" || b.Timeout > a.Timeout || b.WorkDir != a.WorkDir || len(b.Env) != 0 {
					t.Fatalf("the second run is not as isolated as the first: %+v", b)
				}
			}
			if tc.outcome != wire.OutcomeReproduced {
				return
			}
			var vr wire.VerifyResult
			_ = json.Unmarshal(r.Evidence[wire.EvidenceResult], &vr)
			if tc.runs == 1 && vr.Control != nil || tc.runs == 2 && (vr.Control == nil || !vr.Control.Reached || vr.Control.StillShown || vr.Control.Line != 1) {
				t.Fatalf("signed second run: %+v", vr.Control)
			}
		})
	}
}

// TestWorkerRefusesWeakSandboxAndUnprovenRepo: a verify job never runs on a
// container-only server, and nothing runs when the ownership file is wrong.
func TestWorkerRefusesWeakSandboxAndUnprovenRepo(t *testing.T) {
	f := newFakeCloud(t)
	run := &fakeRunner{name: "docker", level: sandbox.LevelContainer}
	w, _ := newTestWorker(t, f, []sandbox.Runner{run, &fakeRunner{name: "basic", level: sandbox.LevelNone}}, &fakeCloner{code: proofCode})
	job := scanJob("weak")
	job.RequiredIsolation = 2
	f.add(job)
	_, _ = w.RunOnce(context.Background())
	if r, _ := f.result("weak"); r.Status != "failed" || !strings.Contains(r.Error, "weaker") {
		t.Fatalf("weak: %+v", r)
	}
	if len(run.specs) != 0 {
		t.Fatal("a job ran on a too-weak sandbox")
	}
	f3 := newFakeCloud(t)
	w3, _ := newTestWorker(t, f3, []sandbox.Runner{run}, &fakeCloner{code: "someone-else"})
	f3.add(scanJob("unproven"))
	_, _ = w3.RunOnce(context.Background())
	if r, _ := f3.result("unproven"); r.Outcome != wire.OutcomeNotVerified {
		t.Fatalf("unproven: %+v", r)
	}
	if len(run.specs) != 0 {
		t.Fatal("a job ran without repository ownership")
	}
	// Clone hosts outside the list are refused before cloning.
	f4 := newFakeCloud(t)
	cl := &fakeCloner{code: proofCode}
	w4, _ := newTestWorker(t, f4, []sandbox.Runner{run}, cl)
	j := scanJob("evil")
	j.Repo.URL = "https://169.254.169.254/latest"
	f4.add(j)
	_, _ = w4.RunOnce(context.Background())
	if r, _ := f4.result("evil"); r.Status != "failed" || len(cl.tokens) != 0 {
		t.Fatalf("evil host: %+v", r)
	}
}

// TestWorkerHonoursCancelAndShutdown: a cancel from Kestiro Cloud (a
// member, or Stop agents) stops the sandbox and is reported; on shutdown a
// running job is handed back to the queue after the grace period.
func TestWorkerHonoursCancelAndShutdown(t *testing.T) {
	f := newFakeCloud(t)
	started := make(chan struct{}, 2)
	run := &fakeRunner{name: "gvisor", level: sandbox.LevelUserKernel, run: func(ctx context.Context, s sandbox.Spec) (sandbox.Result, error) {
		started <- struct{}{}
		<-ctx.Done()
		return sandbox.Result{}, ctx.Err()
	}}
	w, _ := newTestWorker(t, f, []sandbox.Runner{run}, &fakeCloner{code: proofCode})
	f.add(scanJob("c1"))
	done := make(chan struct{})
	go func() { _, _ = w.RunOnce(context.Background()); close(done) }()
	<-started
	f.mu.Lock()
	f.cancel["c1"] = "\"Stop agents\" is on for this organization."
	f.mu.Unlock()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the job did not stop after cancel")
	}
	if r, _ := f.result("c1"); r.Outcome != wire.OutcomeCancelled || !strings.Contains(r.Error, "Stop agents") {
		t.Fatalf("cancel: %+v", r)
	}

	// Shutdown with a running job: handed back after the grace period.
	f.add(scanJob("s1"))
	ctx, stop := context.WithCancel(context.Background())
	runDone := make(chan error)
	go func() { runDone <- w.Run(ctx) }()
	<-started
	stop()
	select {
	case <-runDone:
	case <-time.After(5 * time.Second):
		t.Fatal("the worker did not stop")
	}
	f.mu.Lock()
	released := f.released["s1"]
	f.mu.Unlock()
	if !released {
		t.Fatal("the running job was not handed back on shutdown")
	}
	if _, ok := f.result("s1"); ok {
		t.Fatal("a stopped job was reported as finished")
	}
}

// TestWorkerWaitsForApproval: a connected but not yet approved server does
// not ask for jobs.
func TestWorkerWaitsForApproval(t *testing.T) {
	f := newFakeCloud(t)
	f.status = "pending"
	run := &fakeRunner{name: "gvisor", level: sandbox.LevelUserKernel}
	w, _ := newTestWorker(t, f, []sandbox.Runner{run}, &fakeCloner{code: proofCode})
	f.add(scanJob("p1"))
	ctx, stop := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer stop()
	_ = w.Run(ctx)
	if len(run.specs) != 0 {
		t.Fatal("a pending server ran a job")
	}
	if len(f.queue) != 1 {
		t.Fatal("a pending server claimed a job")
	}
}

func TestParseFindingsAndSafeJoin(t *testing.T) {
	list, err := parseFindings([]byte(`[{"title":"x","severity":"low","file":"a","start_line":2}]`))
	if err != nil || len(list) != 1 || list[0].File != "a" || list[0].StartLine != 2 {
		t.Fatalf("%v %+v", err, list)
	}
	if _, err := parseFindings([]byte(`{"files": 3}`)); err == nil {
		t.Fatal("report without findings accepted")
	}
	root := t.TempDir()
	for _, bad := range []string{"../x", "/etc/passwd", `a\..\..\x`, ""} {
		if _, err := safeJoin(root, bad); err == nil {
			t.Fatalf("safeJoin accepted %q", bad)
		}
	}
	if !allowedClone("https://github.com/a/b", []string{"github.com"}) || allowedClone("http://github.com/a/b", []string{"github.com"}) ||
		allowedClone("https://user:pw@github.com/a/b", []string{"github.com"}) {
		t.Fatal("allowedClone")
	}
}

// linkCloner writes a repository with the ownership file and a symbolic
// link tests -> outside (a folder outside the job, like the worker's own
// state folder).
type linkCloner struct {
	fakeCloner
	outside string
}

func (c *linkCloner) Clone(ctx context.Context, u, ref, token, dest string) (string, error) {
	commit, err := c.fakeCloner.Clone(ctx, u, ref, token, dest)
	if err != nil {
		return "", err
	}
	return commit, os.Symlink(c.outside, filepath.Join(dest, "tests"))
}

// TestWorkerProofPathRefusesSymlinks: a repository cannot use a symbolic
// link to make the worker write the proof test outside the job folder (for
// example over the worker token or into another job's folder).
func TestWorkerProofPathRefusesSymlinks(t *testing.T) {
	outside := t.TempDir()
	probe := filepath.Join(t.TempDir(), "probe")
	if err := os.Symlink(outside, probe); err != nil {
		t.Skipf("symbolic links are not available here: %v", err)
	}
	f := newFakeCloud(t)
	run := &fakeRunner{name: "gvisor", level: sandbox.LevelUserKernel}
	w, _ := newTestWorker(t, f, []sandbox.Runner{run}, &linkCloner{fakeCloner: fakeCloner{code: proofCode}, outside: outside})
	job := scanJob("v-link")
	job.Kind, job.RequiredIsolation, job.Command = wire.KindVerify, 2, nil
	job.Proof = &wire.ProofTest{Path: "tests/worker-token", Content: "print:" + wire.MarkerPlaceholder, Command: []string{"python", "tests/worker-token"}}
	job.Finding = &wire.FindingRef{ID: "f-1"}
	f.add(job)
	if _, err := w.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(outside, "worker-token")); !os.IsNotExist(err) {
		t.Fatal("the proof test was written through a symbolic link, outside the job folder")
	}
	r, _ := f.result("v-link")
	if r.Status != "failed" || r.Outcome != wire.OutcomeError || len(run.specs) != 0 {
		t.Fatalf("result %+v, runs %d", r, len(run.specs))
	}
	if _, err := safeRepoPath(outside, "a/b"); err != nil {
		t.Fatalf("a path that does not exist yet is fine: %v", err)
	}
}

// TestWorkerRefusesPlainHTTPCloud: tokens and customers' repository tokens
// travel on every call, so a Cloud address must be https (plain http only
// for this machine).
func TestWorkerRefusesPlainHTTPCloud(t *testing.T) {
	for _, u := range []string{"http://api.kestiro.example", "http://10.0.0.5:8080", "ftp://api.kestiro.example"} {
		if _, err := New(Config{CloudURL: u, StateDir: t.TempDir()}); err == nil {
			t.Errorf("%s was accepted", u)
		}
	}
	for _, u := range []string{"https://api.kestiro.example", "http://127.0.0.1:8080", "http://localhost:8080", "http://[::1]:8080"} {
		if _, err := New(Config{CloudURL: u, StateDir: t.TempDir()}); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
}

// TestWorkerReportsWhenCloudIsBusy: "too many requests" is not a refusal. The
// result of a job, which may have been paid for, is sent again.
func TestWorkerReportsWhenCloudIsBusy(t *testing.T) {
	f := newFakeCloud(t)
	run := &fakeRunner{name: "gvisor", level: sandbox.LevelUserKernel, run: func(context.Context, sandbox.Spec) (sandbox.Result, error) {
		return sandbox.Result{Stdout: []byte(`{"findings":[]}`)}, nil
	}}
	w, _ := newTestWorker(t, f, []sandbox.Runner{run}, &fakeCloner{code: proofCode})
	f.add(scanJob("b1"))
	f.busy = 2
	if _, err := w.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if r, ok := f.result("b1"); !ok || r.Status != "done" {
		t.Fatalf("result %+v, reported %v", r, ok)
	}

	// Handing a job back on shutdown is not lost either.
	started := make(chan struct{})
	run.run = func(ctx context.Context, _ sandbox.Spec) (sandbox.Result, error) {
		close(started)
		<-ctx.Done()
		return sandbox.Result{}, ctx.Err()
	}
	f.add(scanJob("b2"))
	f.mu.Lock()
	f.busy = 1
	f.mu.Unlock()
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan error)
	go func() { done <- w.Run(ctx) }()
	<-started
	stop()
	<-done
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.released["b2"] {
		t.Fatal("the job was not handed back")
	}
}

// TestWorkerStopsWithinASecond: a job stops within a second with the
// worker's own settings, also when Stop comes right after the job asked.
func TestWorkerStopsWithinASecond(t *testing.T) {
	f := newFakeCloud(t)
	run := &fakeRunner{name: "gvisor", level: sandbox.LevelUserKernel, run: func(ctx context.Context, _ sandbox.Spec) (sandbox.Result, error) {
		<-ctx.Done()
		return sandbox.Result{}, ctx.Err()
	}}
	var stopped time.Time
	f.answered = func(id string) {
		if _, already := f.cancel[id]; !already && f.started[id] != "" {
			f.cancel[id], stopped = "Stopped.", time.Now()
		}
	}
	w, _ := newTestWorker(t, f, []sandbox.Runner{run}, &fakeCloner{code: proofCode})
	usual, err := New(Config{CloudURL: f.srv.URL, StateDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	w.cfg.StatusEvery = usual.cfg.StatusEvery
	f.add(scanJob("j1"))
	if _, err := w.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(stopped); took > time.Second {
		t.Errorf("stopping took %v", took)
	}
	if r, _ := f.result("j1"); r.Outcome != wire.OutcomeCancelled {
		t.Errorf("result %+v", r)
	}
}
