// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package worker is `kestiro worker`: the program on a Kestiro sandbox
// server that takes hosted jobs from Kestiro Cloud and runs each one in a
// fresh sandbox.
//
// Rules:
//   - Every job gets a new temporary folder (wiped afterwards) and a new
//     sandbox chosen with sandbox.SelectSpec for the job's purpose; nothing
//     (container, folder, cache) is reused between jobs.
//   - The sandbox gets only what the job carries: no host environment, no
//     host credentials, no network unless the job lists allowed
//     destinations. The repository is cloned outside the sandbox, with the
//     customer's one-job token, which never enters the sandbox.
//   - A job needing more isolation than the strongest runner here is
//     refused, never run weaker.
//   - Each job has a one-time signing key; a reproduction is uploaded as a
//     signed evidence bundle.
//   - A thread job (thread.go) reads the clone in this process through
//     checked paths, never through a link, and never writes to it. Its only
//     run of repository content is a scan, isolated like a scan job.
//   - Cancel and "Stop agents" are checked twice a second while a job runs.
//   - On shutdown the worker stops claiming, lets running jobs finish for a
//     grace period, then stops them and hands them back to the queue.
package worker

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/worker/wire"
)

// Config configures a worker.
type Config struct {
	// CloudURL is Kestiro Cloud's address.
	CloudURL string
	// StateDir keeps the worker token (mode 0600) and the job folders.
	StateDir string
	// EnrollTokenFile holds the one-time enroll token from the install.
	EnrollTokenFile string
	// Name and Version describe this worker to Kestiro staff.
	Name, Version string
	// Runners are the sandbox backends (default sandbox.DefaultRunners()).
	Runners []sandbox.Runner
	// Cloner fetches repositories (default GitCloner).
	Cloner Cloner
	// HTTP is the client for Kestiro Cloud.
	HTTP *http.Client
	// StatusEvery is how often a running job asks whether it has to stop (0.5 s).
	StatusEvery time.Duration
	// ClaimEvery is how often an idle worker asks for work (2 s).
	ClaimEvery time.Duration
	// ShutdownGrace is how long running jobs may finish after a stop (90 s).
	ShutdownGrace time.Duration
	// Log receives progress (never secrets).
	Log *slog.Logger

	usage      usageSource // see abuse.go; replaced in tests
	usageEvery time.Duration
	modelRetry time.Duration // wait before a failed model call is tried again
}

// Worker runs hosted jobs.
type Worker struct {
	cfg     Config
	api     *client
	token   string
	beat    time.Duration
	maxJobs int
	status  string

	mu      sync.Mutex
	running map[string]*runningJob
	runners []wire.Runner
	probed  time.Time
}

type runningJob struct {
	cancel context.CancelCauseFunc
	token  string
}

// New checks the configuration.
func New(cfg Config) (*Worker, error) {
	if cfg.StateDir == "" {
		return nil, errors.New("worker: a state folder is required")
	}
	api, err := newClient(cfg.CloudURL, cfg.HTTP)
	if err != nil {
		return nil, err
	}
	if cfg.Runners == nil {
		cfg.Runners = sandbox.DefaultRunners()
	}
	if cfg.Cloner == nil {
		cfg.Cloner = GitCloner{}
	}
	if cfg.StatusEvery <= 0 {
		cfg.StatusEvery = time.Second / 2 // stopping takes less than a second
	}
	if cfg.ClaimEvery <= 0 {
		cfg.ClaimEvery = 2 * time.Second
	}
	if cfg.ShutdownGrace <= 0 {
		cfg.ShutdownGrace = 90 * time.Second
	}
	if cfg.modelRetry <= 0 {
		cfg.modelRetry = 2 * time.Second
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.NewTextHandler(os.Stderr, nil))
	}
	if cfg.Name == "" {
		cfg.Name, _ = os.Hostname()
	}
	if err := os.MkdirAll(filepath.Join(cfg.StateDir, "jobs"), 0o700); err != nil {
		return nil, fmt.Errorf("worker: create state folder: %w", err)
	}
	return &Worker{cfg: cfg, api: api, beat: 15 * time.Second, maxJobs: 1, running: map[string]*runningJob{}}, nil
}

const tokenFile = "worker-token"

// connect loads the saved worker token or enrolls with the enroll token.
func (w *Worker) connect(ctx context.Context) error {
	if b, err := os.ReadFile(filepath.Join(w.cfg.StateDir, tokenFile)); err == nil {
		if t := strings.TrimSpace(string(b)); strings.HasPrefix(t, wire.PrefixWorker) {
			w.token = t
			return nil
		}
	}
	if w.cfg.EnrollTokenFile == "" {
		return errors.New("this worker is not enrolled and no enroll token file was given")
	}
	b, err := os.ReadFile(w.cfg.EnrollTokenFile)
	if err != nil {
		return fmt.Errorf("read the enroll token: %w", err)
	}
	res, err := w.api.enroll(ctx, wire.EnrollRequest{Token: strings.TrimSpace(string(b)), Name: w.cfg.Name, Version: w.cfg.Version,
		OS: runtime.GOOS, Arch: runtime.GOARCH, Runners: w.probe(ctx)})
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(w.cfg.StateDir, tokenFile), []byte(res.WorkerToken+"\n"), 0o600); err != nil {
		return fmt.Errorf("save the worker token: %w", err)
	}
	w.token = res.WorkerToken
	if res.HeartbeatSeconds > 0 {
		w.beat = time.Duration(res.HeartbeatSeconds) * time.Second
	}
	// The enroll token is single use; remove it when the folder allows.
	_ = os.Remove(w.cfg.EnrollTokenFile)
	w.cfg.Log.Info("enrolled with Kestiro Cloud", "server", res.HostName)
	return nil
}

// probe reports the sandbox runners (cached for a minute).
func (w *Worker) probe(ctx context.Context) []wire.Runner {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.runners != nil && time.Since(w.probed) < time.Minute {
		return w.runners
	}
	var out []wire.Runner
	for _, s := range sandbox.Probe(ctx, w.cfg.Runners) {
		out = append(out, wire.Runner{Name: s.Name, Isolation: int(s.Isolation), Available: s.Available, Reason: s.Reason})
	}
	w.runners, w.probed = out, time.Now()
	return out
}

func (w *Worker) runningIDs() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	ids := make([]string, 0, len(w.running))
	for id := range w.running {
		ids = append(ids, id)
	}
	return ids
}

func (w *Worker) heartbeat(ctx context.Context) error {
	res, err := w.api.heartbeat(ctx, w.token, wire.HeartbeatRequest{Version: w.cfg.Version, Running: w.runningIDs(), Runners: w.probe(ctx)})
	if err != nil {
		return err
	}
	if res.HeartbeatSeconds > 0 {
		w.beat = time.Duration(res.HeartbeatSeconds) * time.Second
	}
	if res.MaxJobs > 0 {
		w.maxJobs = res.MaxJobs
	}
	if res.Status != w.status {
		w.status = res.Status
		if res.Status == "pending" {
			w.cfg.Log.Info("connected; waiting for Kestiro staff to approve this server before it takes jobs")
		} else {
			w.cfg.Log.Info("this server takes jobs", "max_jobs", w.maxJobs)
		}
	}
	return nil
}

// Run works until ctx ends.
func (w *Worker) Run(ctx context.Context) error {
	for {
		err := w.connect(ctx)
		if err == nil {
			err = w.heartbeat(ctx)
		}
		if err == nil {
			break
		}
		if IsCode(err, "worker_token_invalid") {
			// Revoked (server turned off or reinstalled): forget the token and
			// enroll again if a new enroll token was installed.
			_ = os.Remove(filepath.Join(w.cfg.StateDir, tokenFile))
			w.token = ""
		}
		w.cfg.Log.Warn("cannot connect to Kestiro Cloud; retrying", "error", err.Error())
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(10 * time.Second):
		}
	}
	jobsWG := &sync.WaitGroup{}
	jobCtx, stopJobs := context.WithCancelCause(context.WithoutCancel(ctx))
	defer stopJobs(nil)
	lastBeat := time.Now()
	tick := time.NewTicker(w.cfg.ClaimEvery)
	defer tick.Stop()
	for {
		if time.Since(lastBeat) >= w.beat {
			if err := w.heartbeat(ctx); err != nil && ctx.Err() == nil {
				w.cfg.Log.Warn("heartbeat failed", "error", err.Error())
				if IsCode(err, "worker_token_invalid") {
					w.cfg.Log.Error("this worker was disconnected by Kestiro staff; stopping its jobs")
					stopJobs(errRevoked)
					jobsWG.Wait()
					return errors.New("the worker token was revoked")
				}
			}
			lastBeat = time.Now()
		}
		for ctx.Err() == nil && w.status == "active" && len(w.runningIDs()) < w.maxJobs {
			c, err := w.api.claim(ctx, w.token, wire.ClaimRequest{Runners: w.probe(ctx)})
			if err != nil {
				if ctx.Err() == nil {
					w.cfg.Log.Warn("asking for work failed", "error", err.Error())
				}
				break
			}
			if c == nil {
				break
			}
			w.launch(jobCtx, jobsWG, c)
		}
		select {
		case <-ctx.Done():
			w.shutdown(jobsWG, stopJobs)
			return nil
		case <-tick.C:
		}
	}
}

var (
	errShutdown = errors.New("the worker is shutting down")
	errRevoked  = errors.New("the worker was disconnected")
	errCanceled = errors.New("cancelled")
)

func (w *Worker) launch(parent context.Context, wg *sync.WaitGroup, c *wire.ClaimResponse) {
	ctx, cancel := context.WithCancelCause(parent)
	w.mu.Lock()
	w.running[c.Job.ID] = &runningJob{cancel: cancel, token: c.JobToken}
	w.mu.Unlock()
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer func() {
			w.mu.Lock()
			delete(w.running, c.Job.ID)
			w.mu.Unlock()
			cancel(nil)
		}()
		w.runJob(ctx, c)
	}()
}

// shutdown lets running jobs finish for the grace period, then stops them.
func (w *Worker) shutdown(wg *sync.WaitGroup, stop context.CancelCauseFunc) {
	if n := len(w.runningIDs()); n > 0 {
		w.cfg.Log.Info("stopping: waiting for running jobs", "jobs", n, "grace", w.cfg.ShutdownGrace.String())
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(w.cfg.ShutdownGrace):
		stop(errShutdown)
		<-done
	}
}

// RunOnce claims and runs at most one job (for tests and diagnostics). It
// reports whether a job ran.
func (w *Worker) RunOnce(ctx context.Context) (bool, error) {
	if err := w.connect(ctx); err != nil {
		return false, err
	}
	if err := w.heartbeat(ctx); err != nil {
		return false, err
	}
	c, err := w.api.claim(ctx, w.token, wire.ClaimRequest{Runners: w.probe(ctx)})
	if err != nil || c == nil {
		return false, err
	}
	wg := &sync.WaitGroup{}
	w.launch(ctx, wg, c)
	wg.Wait()
	return true, nil
}
