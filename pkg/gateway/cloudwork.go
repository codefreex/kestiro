// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/cloudclient"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/guard"
	"github.com/codefreex/kestiro/pkg/guard/killswitch"
	"github.com/codefreex/kestiro/pkg/guard/recorder"
	"github.com/codefreex/kestiro/pkg/store"
)

// A linked computer keeps in step with Kestiro Cloud through a CloudWorker.
// Every program that can hold or stop agents runs one (a gateway, the local
// console, the background program started by kestiro cloud link). All of
// them follow stops, so no single program is needed for that. The rest
// (held actions, central policies, session history) is done by one of them
// at a time, chosen with a lease in the local database; when it ends,
// another takes over within seconds.

func init() {
	store.Register("cloud_worker", 1, `
CREATE TABLE cloud_lease(
	id     INTEGER PRIMARY KEY CHECK(id=1),
	holder TEXT NOT NULL,
	until  TEXT NOT NULL
);
INSERT INTO cloud_lease(id,holder,until) VALUES(1,'','');
CREATE TABLE cloud_workers(
	holder     TEXT PRIMARY KEY,
	name       TEXT NOT NULL,
	pid        INTEGER NOT NULL,
	always     INTEGER NOT NULL DEFAULT 0,
	started_at TEXT NOT NULL,
	seen_at    TEXT NOT NULL
);
CREATE TABLE cloud_approvals(
	local_id   TEXT PRIMARY KEY,
	cloud_id   TEXT NOT NULL DEFAULT '',
	digest     TEXT NOT NULL,
	state      TEXT NOT NULL,
	statement  TEXT NOT NULL DEFAULT '',
	problem    TEXT NOT NULL DEFAULT '',
	updated_at TEXT NOT NULL
);
CREATE INDEX cloud_approvals_state ON cloud_approvals(state);
CREATE TABLE cloud_phones(
	id         TEXT PRIMARY KEY,
	name       TEXT NOT NULL DEFAULT '',
	person     TEXT NOT NULL DEFAULT '',
	public_key TEXT NOT NULL,
	first_seen TEXT NOT NULL,
	last_seen  TEXT NOT NULL,
	trusted_at TEXT,
	trusted_by TEXT NOT NULL DEFAULT ''
);
CREATE TABLE cloud_uploads(
	session_id TEXT PRIMARY KEY,
	seq        INTEGER NOT NULL,
	ended      INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE cloud_facts(
	name  TEXT PRIMARY KEY,
	value TEXT NOT NULL
);`)
}

const cloudTime = "2006-01-02T15:04:05.000000000Z"

// Lease timing: the holder renews every leaseRenew and is replaced when it
// has not for leaseLength.
const (
	leaseRenew  = 2 * time.Second
	leaseLength = 6 * time.Second
	// workerFresh is how recent a worker's sign of life must be to count.
	workerFresh = 8 * time.Second
)

// CloudWorker keeps one linked computer in step with Kestiro Cloud.
type CloudWorker struct {
	DB       *store.DB
	Kill     *killswitch.Switch
	Recorder *recorder.Recorder
	// Paths are Guard's files; central policies are kept there.
	Paths guard.Paths
	// Home is the Kestiro folder with the Cloud profile and the sharing
	// settings.
	Home string
	Link CloudLink
	// Name says which program this is: gateway, console or background.
	Name string
	// Always marks the background program, which runs without an agent.
	Always bool
	Follow CloudFollowOptions
	// Poll is how often held actions are looked for (default 300 ms).
	Poll time.Duration
	// History is how often steps are sent (default 5 s).
	History time.Duration
	Logf    func(format string, args ...any)

	holder  string
	appr    *approvals.Service
	policy  chan struct{}
	problem map[string]string
	mu      sync.Mutex
	said    sync.WaitGroup // reports to Cloud that are under way
	// recovery is what Recovery records here (nil until it was checked).
	recovery atomic.Pointer[cloudclient.RecoveryReport]
}

// fill checks the worker and sets defaults, once.
func (w *CloudWorker) fill() error {
	if w.holder != "" {
		return nil
	}
	if w.DB == nil || w.Kill == nil || w.Link.Client == nil || w.Link.Client.MachineToken == "" {
		return errors.New("this computer is not linked to Kestiro Cloud")
	}
	if w.Recorder == nil {
		w.Recorder = recorder.New(w.DB)
	}
	if w.Poll <= 0 {
		w.Poll = 300 * time.Millisecond
	}
	if w.History <= 0 {
		w.History = 5 * time.Second
	}
	if w.Name == "" {
		w.Name = "gateway"
	}
	if w.Paths.CentralDir == "" {
		w.Paths.CentralDir = filepath.Join(w.Paths.Dir, "central")
	}
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	w.holder = hex.EncodeToString(b)
	w.appr = approvals.New(w.DB, approvals.Options{Presence: PhoneVerifier{DB: w.DB, Home: w.Home}})
	w.policy = make(chan struct{}, 1)
	w.problem = map[string]string{}
	return nil
}

func (w *CloudWorker) logf(format string, args ...any) {
	if w.Logf != nil {
		w.Logf(format, args...)
	}
}

// note logs a problem of one kind once, until it changes or is cleared.
func (w *CloudWorker) note(kind string, err error) {
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	w.mu.Lock()
	same := w.problem[kind] == msg
	w.problem[kind] = msg
	w.mu.Unlock()
	if !same && msg != "" {
		w.logf("%s", msg)
	}
}

// wakePolicy asks for the central policies to be read again.
func (w *CloudWorker) wakePolicy() {
	select {
	case w.policy <- struct{}{}:
	default:
	}
}

// Run works until ctx ends or the computer is disconnected in Cloud (then
// it returns why).
func (w *CloudWorker) Run(ctx context.Context) error {
	if err := w.fill(); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	fo := w.Follow
	if fo.Logf == nil {
		fo.Logf = w.Logf
	}
	fo.DB = w.DB
	fo.OnEvent = func(typ string) {
		switch typ {
		case evState, evPolicyPublished, evPolicyWithdrawn, evPolicyKey, evTeam:
			w.wakePolicy()
		}
	}
	ended := make(chan error, 1)
	go func() {
		ended <- followCloud(ctx, w.Kill, w.Link, fo)
		cancel()
	}()
	w.sign(ctx)
	defer w.leave()
	var background sync.WaitGroup
	if w.Always {
		background.Add(1)
		go func() {
			defer background.Done()
			for ctx.Err() == nil {
				if done, why := w.outdated(ctx); done {
					if why != nil {
						w.logf("%s", why.Error())
					}
					cancel()
				}
				sleep(ctx, leaseRenew)
			}
		}()
	}
	for ctx.Err() == nil {
		if w.takeLease(ctx) {
			w.lead(ctx)
			continue
		}
		select {
		case <-ctx.Done():
		case <-time.After(leaseRenew):
			w.sign(ctx)
		}
	}
	err := <-ended
	background.Wait()
	w.said.Wait()
	return err
}

// lead does the shared work while this worker holds the lease.
func (w *CloudWorker) lead(ctx context.Context) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	for _, f := range []func(context.Context){w.relayApprovals, w.followPolicies, w.followRecovery, w.sendHistory} {
		wg.Add(1)
		go func() { defer wg.Done(); f(ctx) }()
	}
	renewed := time.Now()
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
		case <-time.After(leaseRenew):
			w.sign(ctx)
			if w.takeLease(ctx) {
				renewed = time.Now()
			} else if time.Since(renewed) >= leaseLength-leaseRenew {
				cancel() // stop before another worker may start
			}
		}
	}
	wg.Wait()
	w.said.Wait()
}

func (w *CloudWorker) takeLease(ctx context.Context) bool {
	now := time.Now().UTC()
	res, err := w.DB.ExecContext(ctx, `UPDATE cloud_lease SET holder=?, until=? WHERE id=1 AND (holder=? OR until<=?)`,
		w.holder, now.Add(leaseLength).Format(cloudTime), w.holder, now.Format(cloudTime))
	if err != nil {
		return false
	}
	n, _ := res.RowsAffected()
	return n == 1
}

// sign records that this worker is alive.
func (w *CloudWorker) sign(ctx context.Context) {
	now := time.Now().UTC().Format(cloudTime)
	_, _ = w.DB.ExecContext(ctx, `INSERT INTO cloud_workers(holder,name,pid,always,started_at,seen_at) VALUES(?,?,?,?,?,?)
		ON CONFLICT(holder) DO UPDATE SET seen_at=excluded.seen_at`, w.holder, w.Name, os.Getpid(), w.Always, now, now)
	_, _ = w.DB.ExecContext(ctx, `DELETE FROM cloud_workers WHERE seen_at<?`, time.Now().UTC().Add(-time.Hour).Format(cloudTime))
}

// leave gives the lease back so another worker takes over at once.
func (w *CloudWorker) leave() {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, _ = w.DB.ExecContext(ctx, `UPDATE cloud_lease SET holder='', until='' WHERE id=1 AND holder=?`, w.holder)
	_, _ = w.DB.ExecContext(ctx, `DELETE FROM cloud_workers WHERE holder=?`, w.holder)
}

// CloudFollowerInfo is one program that follows Kestiro Cloud now.
type CloudFollowerInfo struct {
	Name      string    `json:"name"`
	PID       int       `json:"pid"`
	Always    bool      `json:"always"`
	StartedAt time.Time `json:"started_at"`
	SeenAt    time.Time `json:"seen_at"`
}

// CloudFollowers lists the programs on this computer that follow Kestiro
// Cloud now, the background program first.
func CloudFollowers(ctx context.Context, db *store.DB) ([]CloudFollowerInfo, error) {
	rows, err := db.QueryContext(ctx, `SELECT name,pid,always,started_at,seen_at FROM cloud_workers WHERE seen_at>? ORDER BY always DESC, started_at`,
		time.Now().UTC().Add(-workerFresh).Format(cloudTime))
	if err != nil {
		return nil, fmt.Errorf("read what follows Kestiro Cloud: %w", err)
	}
	defer rows.Close()
	out := []CloudFollowerInfo{}
	for rows.Next() {
		var f CloudFollowerInfo
		var started, seen string
		if err := rows.Scan(&f.Name, &f.PID, &f.Always, &started, &seen); err != nil {
			return nil, err
		}
		f.StartedAt, _ = time.Parse(time.RFC3339Nano, started)
		f.SeenAt, _ = time.Parse(time.RFC3339Nano, seen)
		out = append(out, f)
	}
	return out, rows.Err()
}

func setFact(ctx context.Context, db *store.DB, name, value string) error {
	_, err := db.ExecContext(ctx, `INSERT INTO cloud_facts(name,value) VALUES(?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value`, name, value)
	if err != nil {
		return fmt.Errorf("save the Kestiro Cloud state: %w", err)
	}
	return nil
}

func getFact(ctx context.Context, db *store.DB, name string) (string, error) {
	var v string
	err := db.QueryRowContext(ctx, `SELECT value FROM cloud_facts WHERE name=?`, name).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

// ---------------------------------------------------------------------------
// What a linked computer shares

// SharingFile holds the sharing settings inside the Kestiro folder.
const SharingFile = "cloud-sharing.json"

// CloudSharing is what this computer sends to Kestiro Cloud. The person at
// the computer decides; Cloud cannot change it.
type CloudSharing struct {
	// Approvals sends held actions, so they can be answered in Cloud and on
	// paired phones.
	Approvals bool `json:"approvals"`
	// History sends sessions: which agent used which tool when, the
	// decision, the rule and the time it took.
	History bool `json:"history"`
	// Content also sends what the tools were given and returned and what
	// changed, with passwords, keys and personal data masked. Off unless a
	// person turns it on.
	Content bool `json:"content"`
	// Background keeps a small program running that follows Kestiro Cloud
	// while no gateway or console runs, so a stop reaches coding agents that
	// use only hooks.
	Background bool `json:"background"`
	// HookWait is how many seconds a coding agent's held action waits for an
	// answer from elsewhere before the agent asks at the computer.
	HookWait int `json:"hook_wait_seconds"`
}

// MaxHookWait keeps a waiting hook inside the time agents give it.
const MaxHookWait = 120

// DefaultSharing is used until a person changes it.
func DefaultSharing() CloudSharing {
	return CloudSharing{Approvals: true, History: true, Background: true, HookWait: 45}
}

// LoadSharing reads the settings; a missing file is DefaultSharing. A file
// that cannot be read shares no content.
func LoadSharing(home string) (CloudSharing, error) {
	b, err := core.ReadFile(filepath.Join(home, SharingFile))
	if errors.Is(err, os.ErrNotExist) {
		return DefaultSharing(), nil
	}
	s := DefaultSharing()
	if err != nil {
		return s, fmt.Errorf("read the sharing settings: %w", err)
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return DefaultSharing(), fmt.Errorf("the sharing settings in %s are damaged: %w", filepath.Join(home, SharingFile), err)
	}
	s.HookWait = min(max(s.HookWait, 0), MaxHookWait)
	return s, nil
}

// Save writes the settings.
func (s CloudSharing) Save(home string) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(home, SharingFile), append(b, '\n')); err != nil {
		return fmt.Errorf("save the sharing settings: %w", err)
	}
	return nil
}

func writeAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	_ = f.Chmod(0o600)
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = core.ReplaceFile(f.Name(), path)
	}
	if err != nil {
		os.Remove(f.Name())
	}
	return err
}

// profile reads the link; it fails when the computer was linked anew since
// this worker started, because its credential is then another machine's.
func (w *CloudWorker) profile() (*cloudclient.Profile, error) {
	p, err := cloudclient.LoadProfile(w.Home)
	if err != nil {
		return nil, err
	}
	if p.MachineID != w.Link.MachineID {
		return nil, errors.New("this computer was linked to Kestiro Cloud again; restart this program to use the new link")
	}
	return p, nil
}
