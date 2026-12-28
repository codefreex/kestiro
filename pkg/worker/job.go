// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package worker

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/verify"
	"github.com/codefreex/kestiro/pkg/worker/wire"
)

// jobLog sends a job's log lines to Kestiro Cloud (best effort).
type jobLog struct {
	w   *Worker
	ctx context.Context
	job string
	tok string
	// events also gets the worker's own lines when the job answers a thread.
	events *threadEvents
}

func (l *jobLog) send(lines []wire.LogLine) {
	for len(lines) > 0 {
		n := min(len(lines), 500)
		if err := l.w.api.logs(l.ctx, l.job, l.tok, lines[:n]); err != nil {
			l.w.cfg.Log.Warn("sending job output failed", "job", l.job, "error", err.Error())
			return
		}
		lines = lines[n:]
	}
}

func (l *jobLog) worker(msg string) {
	l.send([]wire.LogLine{{Stream: "worker", Text: msg}})
	if l.events != nil {
		l.events.add(wire.ThreadEvent{Kind: wire.EventWorking, Text: msg})
	}
}

func (l *jobLog) output(stream string, b []byte) {
	if len(b) == 0 {
		return
	}
	var lines []wire.LogLine
	for _, s := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		lines = append(lines, wire.LogLine{Stream: stream, Text: redact.String(s)})
	}
	l.send(lines)
}

// runJob runs one claimed job from start to its reported result.
func (w *Worker) runJob(ctx context.Context, c *wire.ClaimResponse) {
	job, tok := c.Job, c.JobToken
	log := w.cfg.Log.With("job", job.ID, "kind", job.Kind)
	log.Info("job claimed", "attempt", job.Attempt)
	// Reports must go out even when the job's own context was cancelled.
	report := context.WithoutCancel(ctx)
	lg := &jobLog{w: w, ctx: report, job: job.ID, tok: tok}

	dir, err := os.MkdirTemp(filepath.Join(w.cfg.StateDir, "jobs"), "job-")
	if err != nil {
		w.post(report, log, job.ID, tok, failed(wire.OutcomeError, "The worker could not create the job folder."))
		return
	}
	defer func() {
		if err := os.RemoveAll(dir); err != nil {
			log.Warn("could not wipe the job folder", "error", err.Error())
		}
	}()
	if !job.DeadlineAt.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, job.DeadlineAt)
		defer cancel()
	}
	jctx, jcancel := context.WithCancelCause(ctx)
	defer jcancel(nil)
	if job.Kind == wire.KindThread {
		lg.events = newThreadEvents(jctx, w, job.ID, tok, dir)
	}
	reason := make(chan string, 1)
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		t := time.NewTicker(w.cfg.StatusEvery)
		defer t.Stop()
		for {
			select {
			case <-jctx.Done():
				return
			case <-t.C:
			}
			st, err := w.api.status(jctx, job.ID, tok)
			if err == nil && st.Cancel {
				reason <- st.Reason
				jcancel(errCanceled)
				return
			}
			if IsCode(err, "job_token_invalid") {
				jcancel(errLost)
				return
			}
		}
	}()

	res := w.execute(jctx, job, tok, dir, lg)
	jcancel(nil)
	<-watchDone
	cause := context.Cause(jctx)
	switch {
	case errors.Is(cause, errShutdown), errors.Is(cause, errRevoked):
		if err := again(func() error { return w.api.release(report, job.ID, tok) }); err != nil {
			log.Warn("handing the job back failed", "error", err.Error())
		}
		log.Info("job handed back to the queue")
		return
	case errors.Is(cause, errLost):
		log.Warn("Kestiro Cloud no longer accepts this job (it was handed to another server or ended)")
		return
	case errors.Is(cause, errCanceled) && res.Outcome != wire.OutcomeReproduced && res.Outcome != wire.OutcomeNotReproduced:
		why := "Cancelled."
		select {
		case r := <-reason:
			if r != "" {
				why = r
			}
		default:
		}
		lg.worker("Stopped: " + why)
		res = failed(wire.OutcomeCancelled, why)
	case errors.Is(ctx.Err(), context.DeadlineExceeded) && res.Status != "done":
		res = failed(wire.OutcomeTimedOut, "The job ran longer than its time limit and was stopped.")
	}
	w.post(report, log, job.ID, tok, res)
}

var errLost = errors.New("job lost")

func failed(outcome, msg string) wire.ResultRequest {
	return wire.ResultRequest{Status: "failed", Outcome: outcome, Error: msg}
}

func (w *Worker) post(ctx context.Context, log interface{ Warn(string, ...any) }, job, tok string, res wire.ResultRequest) {
	if err := again(func() error { return w.api.result(ctx, job, tok, res) }); err != nil {
		log.Warn("reporting the result failed", "error", err.Error())
		return
	}
	w.cfg.Log.Info("job finished", "job", job, "status", res.Status, "outcome", res.Outcome)
}

// again sends a job's last report up to four times while Kestiro Cloud is
// busy or out of reach.
func again(send func() error) error {
	for wait := time.Second; ; wait *= 2 {
		err := send()
		if err == nil || !passing(err) || wait > 4*time.Second {
			return err
		}
		time.Sleep(wait)
	}
}

func allowedClone(raw string, hosts []string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil {
		return false
	}
	h := strings.ToLower(u.Hostname())
	for _, x := range hosts {
		if h == strings.ToLower(x) {
			return true
		}
	}
	return false
}

// safeJoin joins a relative path inside root, refusing escapes.
func safeJoin(root, rel string) (string, error) {
	if rel == "" || filepath.IsAbs(rel) || strings.HasPrefix(rel, "/") || strings.Contains(rel, `\`) {
		return "", errors.New("the path must be relative")
	}
	p := filepath.Join(root, filepath.FromSlash(rel))
	r, err := filepath.Rel(root, p)
	if err != nil || r == ".." || strings.HasPrefix(r, ".."+string(filepath.Separator)) {
		return "", errors.New("the path leaves the repository")
	}
	return p, nil
}

// safeRepoPath is safeJoin plus a check that no part of the path that
// already exists is a symbolic link. The repository is the customer's, and
// the worker reads and writes these paths outside the sandbox: a link such
// as tests -> /var/lib/kestiro-worker must never let a job read or
// overwrite the worker's own files or another job's folder.
func safeRepoPath(root, rel string) (string, error) {
	p, err := safeJoin(root, rel)
	if err != nil {
		return "", err
	}
	r, _ := filepath.Rel(root, p)
	cur := root
	for _, part := range strings.Split(r, string(filepath.Separator)) {
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if errors.Is(err, os.ErrNotExist) {
			break
		}
		if err != nil {
			return "", err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return "", errors.New("the path goes through a symbolic link")
		}
	}
	return p, nil
}

func newMarker() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return "KESTIRO-PROOF-" + hex.EncodeToString(b)
}

func sha256hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// purposes a hosted job may ask for: all untrusted.
var purposes = map[string]sandbox.Purpose{"verify": sandbox.PurposeVerify, "fix": sandbox.PurposeFix, "exploit": sandbox.PurposeExploit}

// execute prepares the job folder, runs the job and builds the result.
func (w *Worker) execute(ctx context.Context, job wire.Job, tok, dir string, lg *jobLog) wire.ResultRequest {
	if _, ok := purposes[job.Purpose]; !ok {
		return failed(wire.OutcomeError, "The job asked for an unknown kind of run; it was not run.")
	}
	signer, err := evidence.NewSigner()
	if err != nil {
		return failed(wire.OutcomeError, "The worker could not create the job's signing key.")
	}
	st, err := w.api.start(ctx, job.ID, tok, wire.StartRequest{PublicKey: base64.StdEncoding.EncodeToString(signer.Pub)})
	if err != nil {
		return failed(wire.OutcomeError, "The job could not start: "+err.Error())
	}
	var src, commit string
	if job.Repo != nil {
		if !allowedClone(job.Repo.URL, job.CloneHosts) {
			return failed(wire.OutcomeError, "The repository host is not on the allowed list; nothing was cloned.")
		}
		src = filepath.Join(dir, "src")
		lg.worker("Cloning the repository.")
		commit, err = w.cfg.Cloner.Clone(ctx, job.Repo.URL, job.Repo.Ref, st.CloneToken, src)
		st.CloneToken = ""
		if err != nil {
			return failed(wire.OutcomeError, "Cloning the repository failed: "+err.Error())
		}
		proof, err := safeRepoPath(src, job.Repo.ProofPath)
		var b []byte
		if err == nil {
			b, err = os.ReadFile(proof)
		}
		if err != nil || sha256hex(strings.TrimSpace(string(b))) != job.Repo.ProofSHA256 {
			res := failed(wire.OutcomeNotVerified, "The repository does not contain your organization's ownership file ("+job.Repo.ProofPath+") with the right code, so nothing was run.")
			res.Commit = commit
			return res
		}
		lg.worker("Repository ownership confirmed at commit " + commit + ".")
	}
	if job.Kind == wire.KindThread {
		return w.answerThread(ctx, job, tok, src, commit, lg, func(ctx context.Context, scan wire.Job) wire.ResultRequest {
			return w.runIsolated(ctx, scan, src, commit, dir, signer, lg)
		})
	}
	return w.runIsolated(ctx, job, src, commit, dir, signer, lg)
}

// runIsolated runs one job in a fresh sandbox and builds the result. src is
// the checked clone, or empty for a job without a repository.
func (w *Worker) runIsolated(ctx context.Context, job wire.Job, src, commit, dir string, signer *evidence.Signer, lg *jobLog) (out wire.ResultRequest) {
	purpose := purposes[job.Purpose]
	required := max(job.RequiredIsolation, wire.IsolationContainer)
	timeout := time.Duration(job.TimeoutSeconds) * time.Second
	if dl, ok := ctx.Deadline(); ok {
		timeout = min(timeout, time.Until(dl)-5*time.Second)
	}
	if timeout < time.Second {
		return failed(wire.OutcomeTimedOut, "No time was left to run the job.")
	}
	spec := sandbox.Spec{Purpose: purpose, Image: job.Image, Network: sandbox.NetworkNone, Timeout: timeout,
		OutputLimit: max(job.OutputLimitBytes/2, 4096)}
	if len(job.Egress) > 0 {
		spec.Network, spec.Egress = sandbox.NetworkEgressAllowlist, append([]string(nil), job.Egress...)
	}
	if src != "" {
		spec.WorkDir = sandbox.Mount{HostPath: src, Mode: sandbox.MountCopy}
	}
	var marker, testContent string
	switch job.Kind {
	case wire.KindVerify:
		if job.Proof == nil || src == "" {
			return failed(wire.OutcomeError, "A verify job needs a repository and a proof test.")
		}
		marker = newMarker()
		testContent = strings.ReplaceAll(job.Proof.Content, wire.MarkerPlaceholder, marker)
		p, err := safeRepoPath(src, job.Proof.Path)
		if err != nil || strings.HasPrefix(filepath.ToSlash(job.Proof.Path), ".git/") {
			return failed(wire.OutcomeError, "The proof test path is not allowed.")
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return failed(wire.OutcomeError, "The proof test could not be written.")
		}
		// Check again after creating the folders (nothing else writes the
		// job folder, so this closes the gap between check and write).
		if _, err := safeRepoPath(src, job.Proof.Path); err != nil {
			return failed(wire.OutcomeError, "The proof test path is not allowed.")
		}
		if err := os.WriteFile(p, []byte(testContent), 0o600); err != nil {
			return failed(wire.OutcomeError, "The proof test could not be written.")
		}
		spec.Cmd = append([]string(nil), job.Proof.Command...)
	case wire.KindScan, wire.KindBenchmark:
		spec.Cmd = append([]string(nil), job.Command...)
	default:
		return failed(wire.OutcomeError, "Unknown job kind; it was not run.")
	}
	runner, err := sandbox.SelectSpec(ctx, w.cfg.Runners, spec, sandbox.PreferAuto)
	if err != nil {
		return failed(wire.OutcomeError, "This server cannot isolate the job, so it was not run: "+err.Error())
	}
	if int(runner.Isolation()) < required {
		return failed(wire.OutcomeError, fmt.Sprintf("This server's strongest isolation (%s) is weaker than the job needs, so it was not run.", runner.Isolation()))
	}
	var packages *wire.PackagesInfo
	misused := "" // the worst seen in any step of this job
	defer func() { out.Misuse = misused }()
	if job.Kind == wire.KindVerify && job.InstallPackages {
		var why string
		packages, misused, why = w.installPackages(ctx, job, src, runner, &spec, lg)
		defer spec.Prepared.Discard(context.WithoutCancel(ctx))
		if ctx.Err() != nil {
			return failed(wire.OutcomeCancelled, "Stopped.")
		}
		if why != "" {
			return failed(wire.OutcomeError, why)
		}
	}
	lg.worker(fmt.Sprintf("Running in fresh isolation: %s (%s), network %s.", runner.Name(), runner.Isolation(), spec.Network))
	rctx, misuse := w.watchAbuse(ctx, job.ID, &spec)
	r, err := runner.Run(rctx, spec)
	seen := misuse()
	misused = worse(misused, seen)
	if seen == wire.MisuseMining && ctx.Err() == nil {
		lg.worker("Stopped: this job ran a mining program.")
		return failed(wire.OutcomeError, "This job ran a program that mines cryptocurrency, which the Acceptable Use Policy forbids. It was stopped.")
	}
	if err != nil {
		if ctx.Err() != nil {
			return failed(wire.OutcomeCancelled, "Stopped.")
		}
		return failed(wire.OutcomeError, "The isolated run failed: "+err.Error())
	}
	lg.output("stdout", r.Stdout)
	lg.output("stderr", r.Stderr)
	info := &wire.SandboxInfo{Runner: r.Runner, Isolation: int(r.Isolation), Image: r.Image, ExitCode: r.ExitCode, TimedOut: r.TimedOut,
		Truncated: r.Truncated, Network: string(r.Network), DurationMS: r.Duration.Milliseconds(), Packages: packages}
	if info.Network == "" {
		info.Network = string(spec.Network)
	}
	if info.Runner == "" {
		info.Runner = runner.Name()
	}
	if info.Isolation == 0 {
		info.Isolation = int(runner.Isolation())
	}
	if r.TimedOut {
		res := failed(wire.OutcomeTimedOut, "The job ran longer than its time limit and was stopped.")
		res.Sandbox, res.Commit = info, commit
		return res
	}
	switch job.Kind {
	case wire.KindVerify:
		out := string(r.Stdout) + string(r.Stderr)
		res := wire.ResultRequest{Status: "done", Outcome: wire.OutcomeNotReproduced, Sandbox: info, Commit: commit}
		shown := r.ExitCode != 0 && strings.Contains(out, marker)
		why := ""
		if !shown {
			if r.ExitCode != 0 {
				why = fmt.Sprintf("The proof test stopped with exit code %d without showing the flaw, for example because a package is missing. This says nothing about the flaw; the log shows what happened.", r.ExitCode)
			} else if verify.NoTestsRan(spec.Cmd, r) {
				why = "The command of the proof ran no test, so it says nothing about the flaw."
			}
		}
		var ctl *verify.Control
		if why == "" {
			ctl, seen, err = w.secondRun(ctx, job, src, marker, !shown, runner, spec, r.Duration, lg)
			misused = worse(misused, seen)
			if err != nil {
				if ctx.Err() != nil {
					return failed(wire.OutcomeCancelled, "Stopped.")
				}
				return failed(wire.OutcomeError, "The second run of the proof failed: "+err.Error())
			}
			if ctl != nil && !ctl.Goes() {
				why = "The proof decides nothing about this finding: " + ctl.Why() + "."
			}
		}
		if why != "" {
			res = failed(wire.OutcomeError, why)
			res.Sandbox, res.Commit = info, commit
		}
		if why != "" || !shown {
			return res
		}
		files, err := buildEvidence(filepath.Join(dir, "evidence"), job, marker, commit, testContent, info, r.Stdout, r.Stderr, ctl, signer)
		if err != nil {
			return failed(wire.OutcomeError, "The proof was reproduced, but the signed evidence could not be written.")
		}
		res.Outcome, res.Evidence = wire.OutcomeReproduced, files
		return res
	case wire.KindScan:
		list, err := parseFindings(r.Stdout)
		if err != nil {
			res := failed(wire.OutcomeError, "The scan did not finish with a readable report (exit "+fmt.Sprint(r.ExitCode)+").")
			res.Sandbox, res.Commit = info, commit
			return res
		}
		return wire.ResultRequest{Status: "done", Outcome: wire.OutcomeFindings, Findings: list, Sandbox: info, Commit: commit}
	default:
		if r.ExitCode != 0 {
			res := failed(wire.OutcomeError, fmt.Sprintf("The benchmark stopped with exit code %d.", r.ExitCode))
			res.Sandbox = info
			return res
		}
		res := wire.ResultRequest{Status: "done", Outcome: wire.OutcomeCompleted, Sandbox: info}
		if s := strings.TrimSpace(string(r.Stdout)); s != "" && len(s) <= 256<<10 && json.Valid([]byte(s)) {
			res.Summary = json.RawMessage(s)
		}
		return res
	}
}

// secondRun runs the proof again on a copy whose program ends just before the
// reported line, so a proof of another flaw is not taken for this one. It
// returns nil when the finding names no line of code.
func (w *Worker) secondRun(ctx context.Context, job wire.Job, src, marker string, clean bool, runner sandbox.Runner, spec sandbox.Spec, first time.Duration, lg *jobLog) (ctl *verify.Control, misuse string, err error) {
	if job.Finding == nil || job.Finding.File == "" || job.Finding.Line < 1 {
		return nil, "", nil
	}
	// The change is made outside the isolation, so never through a link.
	if _, err := safeRepoPath(src, job.Finding.File); err != nil {
		return nil, "", fmt.Errorf("the finding's file cannot be used: %w", err)
	}
	ctl, err = verify.SecondRun{Dir: src, Location: core.Location{File: job.Finding.File, StartLine: job.Finding.Line}, Path: job.Proof.Path, Command: job.Proof.Command, Marker: marker,
		First: first, Limit: spec.Timeout, Clean: clean, Log: func(s string) { lg.worker(s + ".") },
		Run: func(ctx context.Context, cmd []string, timeout time.Duration) (sandbox.Result, error) {
			again := spec
			again.Cmd, again.Timeout = cmd, timeout
			if dl, ok := ctx.Deadline(); ok {
				again.Timeout = min(timeout, time.Until(dl)-5*time.Second)
			}
			if again.Timeout < time.Second {
				return sandbox.Result{}, errors.New("no time was left for it")
			}
			rctx, seen := w.watchAbuse(ctx, job.ID, &again)
			r, err := runner.Run(rctx, again)
			now := seen()
			misuse = worse(misuse, now)
			if now == wire.MisuseMining && ctx.Err() == nil {
				return r, errors.New("the job ran a program that mines cryptocurrency, which the Acceptable Use Policy forbids")
			}
			return r, err
		}}.Do(ctx)
	if ctl != nil {
		lg.output("stdout", []byte(ctl.Output))
	}
	return ctl, misuse, err
}

// buildEvidence writes the flat evidence folder and signs it with the job's
// one-time key; it returns the files by name.
func buildEvidence(dir string, job wire.Job, marker, commit, test string, info *wire.SandboxInfo, stdout, stderr []byte, ctl *verify.Control, s *evidence.Signer) (map[string][]byte, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	fid := ""
	if job.Finding != nil {
		fid = job.Finding.ID
	}
	out := wire.VerifyResult{JobID: job.ID, FindingID: fid, Outcome: wire.OutcomeReproduced, Marker: marker, ExitCode: info.ExitCode, Commit: commit}
	if ctl != nil {
		out.Control = &wire.SecondRun{File: ctl.File, Line: ctl.Line, StopLine: ctl.StopLine, StillShown: ctl.StillShown, Reached: ctl.Reached, ExitCode: ctl.ExitCode}
	}
	res, _ := json.MarshalIndent(out, "", "  ")
	sb, _ := json.MarshalIndent(info, "", "  ")
	files := map[string][]byte{
		wire.EvidenceResult:  res,
		wire.EvidenceSandbox: sb,
		wire.EvidenceStdout:  stdout,
		wire.EvidenceStderr:  stderr,
		wire.EvidenceTest:    []byte(test),
	}
	if ctl != nil {
		files[wire.EvidenceSecondRun] = []byte(ctl.Output)
	}
	for n, b := range files {
		if err := os.WriteFile(filepath.Join(dir, n), b, 0o600); err != nil {
			return nil, err
		}
	}
	repo := ""
	if job.Repo != nil {
		repo = job.Repo.URL
	}
	if _, err := evidence.Bundle(dir, evidence.Predicate{Kind: "finding-proof", Repository: repo, Commit: commit, ScanIDs: []string{job.ID}}, s); err != nil {
		return nil, err
	}
	env, err := os.ReadFile(filepath.Join(dir, evidence.EnvelopeFile))
	if err != nil {
		return nil, err
	}
	files[evidence.EnvelopeFile] = env
	return files, nil
}

// parseFindings reads a scan report: {"findings": [...]} or a bare list,
// with Kestiro's finding shape.
func parseFindings(b []byte) ([]wire.Finding, error) {
	type loc struct {
		File      string `json:"file"`
		StartLine int    `json:"start_line"`
		EndLine   int    `json:"end_line"`
	}
	type item struct {
		Title       string `json:"title"`
		Severity    string `json:"severity"`
		Kind        string `json:"kind"`
		RuleID      string `json:"rule_id"`
		CWE         string `json:"cwe"`
		Fingerprint string `json:"fingerprint"`
		Description string `json:"description"`
		Label       string `json:"label"`
		Location    loc    `json:"location"`
		File        string `json:"file"`
		StartLine   int    `json:"start_line"`
		EndLine     int    `json:"end_line"`
	}
	b = []byte(strings.TrimSpace(string(b)))
	var items []item
	if len(b) > 0 && b[0] == '[' {
		if err := json.Unmarshal(b, &items); err != nil {
			return nil, err
		}
	} else {
		var doc struct {
			Findings *[]item `json:"findings"`
		}
		if err := json.Unmarshal(b, &doc); err != nil {
			return nil, err
		}
		if doc.Findings == nil {
			return nil, errors.New("no findings list in the report")
		}
		items = *doc.Findings
	}
	out := make([]wire.Finding, 0, len(items))
	for _, it := range items {
		f := wire.Finding{Title: it.Title, Severity: it.Severity, Kind: it.Kind, RuleID: it.RuleID, CWE: it.CWE, Fingerprint: it.Fingerprint,
			Description: it.Description, Label: it.Label, File: it.Location.File, StartLine: it.Location.StartLine, EndLine: it.Location.EndLine}
		if f.File == "" {
			f.File, f.StartLine, f.EndLine = it.File, it.StartLine, it.EndLine
		}
		out = append(out, f)
	}
	return out, nil
}
