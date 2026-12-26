// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

// Package watch holds the checks of Guard that need more than the call in
// front of them: what an agent normally does (baseline.go), what other
// agents changed a moment ago (conflict.go), which ids the agent has really
// seen (seen.go), what is saved in agents' memory (memory.go) and what page
// a browsing agent is on (browser.go).
//
// Everything is kept in the Kestiro database, because an agent's calls can
// come through several programs: coding-agent hooks are one process per
// call, and there can be more than one gateway.
package watch

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/guard/engine"
	"github.com/codefreex/kestiro/pkg/guard/policy"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/store"
)

const tsFormat = "2006-01-02T15:04:05.000000000Z"

func init() {
	store.Register("guard_watch", 1, `
CREATE TABLE guard_notices(
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	at         TEXT NOT NULL,
	last_at    TEXT NOT NULL,
	times      INTEGER NOT NULL DEFAULT 1,
	rule       TEXT NOT NULL,
	agent      TEXT NOT NULL DEFAULT '',
	service    TEXT NOT NULL DEFAULT '',
	session_id TEXT NOT NULL DEFAULT '',
	tool       TEXT NOT NULL DEFAULT '',
	reason     TEXT NOT NULL,
	outcome    TEXT NOT NULL,
	about      TEXT NOT NULL DEFAULT '',
	closed_at  TEXT NOT NULL DEFAULT '',
	closed_by  TEXT NOT NULL DEFAULT '',
	answer     TEXT NOT NULL DEFAULT ''
);
CREATE INDEX guard_notices_agent ON guard_notices(agent, rule, about, last_at);
CREATE TABLE guard_profiles(
	scope        TEXT NOT NULL,
	name         TEXT NOT NULL,
	first_at     TEXT NOT NULL,
	last_at      TEXT NOT NULL,
	last_day     TEXT NOT NULL,
	days         INTEGER NOT NULL DEFAULT 1,
	calls        INTEGER NOT NULL DEFAULT 0,
	hour         TEXT NOT NULL DEFAULT '',
	hour_calls   INTEGER NOT NULL DEFAULT 0,
	hour_refused INTEGER NOT NULL DEFAULT 0,
	peak_calls   INTEGER NOT NULL DEFAULT 0,
	peak_refused INTEGER NOT NULL DEFAULT 0,
	day_money    INTEGER NOT NULL DEFAULT 0,
	peak_money   INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY(scope, name)
);
CREATE TABLE guard_habits(
	scope    TEXT NOT NULL,
	name     TEXT NOT NULL,
	feature  TEXT NOT NULL,
	value    TEXT NOT NULL,
	first_at TEXT NOT NULL,
	last_at  TEXT NOT NULL,
	last_day TEXT NOT NULL,
	days     INTEGER NOT NULL DEFAULT 1,
	weight   REAL NOT NULL DEFAULT 0,
	PRIMARY KEY(scope, name, feature, value)
);
CREATE TABLE guard_changes(
	resource   TEXT NOT NULL,
	agent      TEXT NOT NULL,
	session_id TEXT NOT NULL,
	at         TEXT NOT NULL,
	what       TEXT NOT NULL,
	value      TEXT NOT NULL DEFAULT '',
	PRIMARY KEY(resource, agent, session_id)
);
CREATE INDEX guard_changes_at ON guard_changes(at);
CREATE TABLE guard_seen_ids(
	agent      TEXT NOT NULL,
	token      INTEGER NOT NULL,
	session_id TEXT NOT NULL,
	at         INTEGER NOT NULL,
	PRIMARY KEY(agent, token)
) WITHOUT ROWID;
CREATE TABLE guard_memory(
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	at         TEXT NOT NULL,
	place      TEXT NOT NULL,
	entry      TEXT NOT NULL DEFAULT '',
	agent      TEXT NOT NULL DEFAULT '',
	person     TEXT NOT NULL DEFAULT '',
	session_id TEXT NOT NULL DEFAULT '',
	tool       TEXT NOT NULL DEFAULT '',
	source     TEXT NOT NULL DEFAULT '',
	text       TEXT NOT NULL,
	sha256     TEXT NOT NULL,
	state      TEXT NOT NULL,
	why        TEXT NOT NULL DEFAULT '',
	decided_by TEXT NOT NULL DEFAULT '',
	decided_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX guard_memory_sha ON guard_memory(sha256, state);
CREATE INDEX guard_memory_state ON guard_memory(state, at);
CREATE TABLE guard_pages(
	session_id TEXT PRIMARY KEY,
	at         TEXT NOT NULL,
	page       TEXT NOT NULL
);`)
}

// Rules named in decisions and notices.
const (
	RuleUnusual    = "unusual-behaviour"
	RuleConflict   = "conflicting-change"
	RuleUnseenID   = "id-not-seen"
	RuleMemory     = "memory-poisoned"
	RuleSite       = "browser-site"
	RuleBrowser    = "browser-step"
	RuleScreenshot = "browser-screenshot"
)

// Watch is one engine.Watcher for all of these checks.
type Watch struct {
	db  *store.DB
	now func() time.Time
	ocr OCR

	mu       sync.Mutex
	profiles map[string]*profile
	seen     map[string]map[int64]bool // agent -> tokens written recently
	pages    map[string]*page
	pending  []func(context.Context, *sql.Tx) error
	buffered bool
	errs     int
}

// Option changes a Watch.
type Option func(*Watch)

// WithClock sets the clock, for tests.
func WithClock(now func() time.Time) Option { return func(w *Watch) { w.now = now } }

// WithOCR sets what reads the text in screenshots (default: tesseract when
// it is installed).
func WithOCR(o OCR) Option { return func(w *Watch) { w.ocr = o } }

// New returns the checks on a Kestiro database.
func New(db *store.DB, opts ...Option) *Watch {
	w := &Watch{db: db, now: time.Now, ocr: Tesseract, profiles: map[string]*profile{}, seen: map[string]map[int64]bool{}, pages: map[string]*page{}}
	for _, o := range opts {
		o(w)
	}
	return w
}

// Run writes what was learned about once a second instead of during the
// calls, until ctx ends. Programs that answer many calls use it.
func (w *Watch) Run(ctx context.Context) {
	w.mu.Lock()
	w.buffered = true
	w.mu.Unlock()
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			w.mu.Lock()
			w.buffered = false
			w.mu.Unlock()
			end, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			w.Flush(end)
			cancel()
			return
		case <-t.C:
			w.Flush(ctx)
		}
	}
}

// Flush writes what waits to be written.
func (w *Watch) Flush(ctx context.Context) {
	w.mu.Lock()
	list := w.pending
	w.pending = nil
	w.mu.Unlock()
	if len(list) == 0 {
		return
	}
	if err := w.apply(ctx, list); err != nil {
		w.mu.Lock()
		w.errs++
		if len(w.pending)+len(list) < 20000 && w.errs < 100 {
			w.pending = append(list, w.pending...)
		}
		w.mu.Unlock()
		return
	}
	w.mu.Lock()
	w.errs = 0
	w.mu.Unlock()
}

func (w *Watch) apply(ctx context.Context, list []func(context.Context, *sql.Tx) error) error {
	tx, err := w.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Take the write lock before reading anything.
	if _, err := tx.ExecContext(ctx, `UPDATE guard_profiles SET calls=calls WHERE 0`); err != nil {
		return err
	}
	for _, f := range list {
		if err := f(ctx, tx); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// write runs f now, or with the next Flush. What is learned is never worth
// failing a call for.
func (w *Watch) write(f func(context.Context, *sql.Tx) error) {
	w.mu.Lock()
	w.pending = append(w.pending, f)
	later := w.buffered
	w.mu.Unlock()
	if !later {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		w.Flush(ctx)
	}
}

func (w *Watch) time(t time.Time) time.Time {
	if t.IsZero() {
		return w.now()
	}
	return t
}

func agentOf(c *engine.Call) string {
	if c.AgentID == "" {
		return "unknown"
	}
	return c.AgentID
}

// Look implements engine.Watcher.
func (w *Watch) Look(c *engine.Call, set *policy.Set, f *policy.Facts, now time.Time) []engine.Notice {
	now = w.time(now)
	var out []engine.Notice
	out = append(out, w.lookBrowser(c, set, f)...)
	out = append(out, w.lookMemory(c, set)...)
	out = append(out, w.lookIDs(c, set, f, now)...)
	out = append(out, w.lookConflict(c, set, f, now)...)
	out = append(out, w.lookUnusual(c, set, f, now)...)
	return out
}

// Ran implements engine.RunWatcher.
func (w *Watch) Ran(c *engine.Call, d *engine.Decision, now time.Time) {
	now = w.time(now)
	approved := strings.HasPrefix(d.RuleID, engine.RuleApproved+":")
	w.learn(c, d, now, approved)
	w.changed(c, d, now)
	w.keepMemory(c, d, now, true)
	w.stepped(c)
	for _, n := range d.Notices {
		outcome := OutcomeTold
		if approved && n.Action != policy.Allow {
			outcome = OutcomeApproved
		}
		w.notice(c, n, outcome, now)
	}
}

// Refused implements engine.RefusedWatcher.
func (w *Watch) Refused(c *engine.Call, d *engine.Decision, now time.Time) {
	now = w.time(now)
	w.learnRefused(c, now)
	w.keepMemory(c, d, now, false)
	for _, n := range d.Notices {
		outcome := OutcomeTold
		switch n.Action {
		case policy.RequireApproval:
			outcome = OutcomeHeld
		case policy.Deny:
			outcome = OutcomeBlocked
		}
		w.notice(c, n, outcome, now)
	}
}

// Saw implements engine.ResultWatcher.
func (w *Watch) Saw(ctx context.Context, c *engine.Call, set *policy.Set, result []byte) ([]byte, []engine.Notice) {
	now := w.time(c.Time)
	w.sawIDs(c, set, result, now)
	var out []engine.Notice
	result, ns := w.sawMemory(c, set, result, now)
	out = append(out, ns...)
	result, ns = w.sawPage(ctx, c, set, result, now)
	out = append(out, ns...)
	for _, n := range out {
		outcome := OutcomeTold
		if n.Action != policy.Allow {
			outcome = OutcomeBlocked
		}
		w.notice(c, n, outcome, now)
	}
	return result, out
}

// Outcomes of what was noticed.
const (
	OutcomeTold     = "told"     // the call ran
	OutcomeHeld     = "held"     // it waits or waited for a person
	OutcomeApproved = "approved" // a person let it run
	OutcomeBlocked  = "blocked"
)

// Noted is one thing Guard noticed, as kept in the database.
type Noted struct {
	ID       int64      `json:"id"`
	At       time.Time  `json:"at"`
	LastAt   time.Time  `json:"last_at"`
	Times    int        `json:"times"`
	Rule     string     `json:"rule"`
	Agent    string     `json:"agent"`
	Service  string     `json:"service,omitempty"`
	Session  string     `json:"session_id,omitempty"`
	Tool     string     `json:"tool,omitempty"`
	Reason   string     `json:"reason"`
	Outcome  string     `json:"outcome"`
	ClosedAt *time.Time `json:"closed_at,omitempty"`
	ClosedBy string     `json:"closed_by,omitempty"`
	Answer   string     `json:"answer,omitempty"`

	about string
}

// repeatWithin is how long the same thing counts as one notice.
const repeatWithin = 24 * time.Hour

func (w *Watch) notice(c *engine.Call, n engine.Notice, outcome string, now time.Time) {
	agent, about := agentOf(c), n.About
	if about == "" {
		about = n.Rule
	}
	reason := redact.String(n.Reason)
	at := now.UTC().Format(tsFormat)
	w.write(func(ctx context.Context, tx *sql.Tx) error {
		var id int64
		err := tx.QueryRowContext(ctx, `SELECT id FROM guard_notices WHERE agent=? AND rule=? AND about=? AND last_at>? AND outcome=? AND closed_at='' ORDER BY id DESC LIMIT 1`,
			agent, n.Rule, about, now.Add(-repeatWithin).UTC().Format(tsFormat), outcome).Scan(&id)
		switch {
		case err == nil:
			_, err = tx.ExecContext(ctx, `UPDATE guard_notices SET last_at=?, times=times+1, session_id=? WHERE id=?`, at, c.SessionID, id)
			return err
		case !errors.Is(err, sql.ErrNoRows):
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO guard_notices(at,last_at,rule,agent,service,session_id,tool,reason,outcome,about) VALUES(?,?,?,?,?,?,?,?,?,?)`,
			at, at, n.Rule, agent, c.Server, c.SessionID, c.Tool, reason, outcome, about)
		return err
	})
}

// NoticeFilter selects notices.
type NoticeFilter struct {
	Agent, Rule string
	Open        bool
	Limit       int
}

// Notices lists what was noticed, newest first.
func (w *Watch) Notices(ctx context.Context, f NoticeFilter) ([]Noted, error) {
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 100
	}
	q := `SELECT id,at,last_at,times,rule,agent,service,session_id,tool,reason,outcome,about,closed_at,closed_by,answer FROM guard_notices WHERE 1=1`
	var args []any
	if f.Agent != "" {
		q, args = q+` AND agent=?`, append(args, f.Agent)
	}
	if f.Rule != "" {
		q, args = q+` AND rule=?`, append(args, f.Rule)
	}
	if f.Open {
		q += ` AND closed_at=''`
	}
	rows, err := w.db.QueryContext(ctx, q+` ORDER BY last_at DESC, id DESC LIMIT ?`, append(args, f.Limit)...)
	if err != nil {
		return nil, fmt.Errorf("read what Guard noticed: %w", err)
	}
	defer rows.Close()
	out := []Noted{}
	for rows.Next() {
		n, err := scanNoted(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func scanNoted(scan func(...any) error) (Noted, error) {
	var n Noted
	var at, last, closed string
	if err := scan(&n.ID, &at, &last, &n.Times, &n.Rule, &n.Agent, &n.Service, &n.Session, &n.Tool, &n.Reason, &n.Outcome, &n.about, &closed, &n.ClosedBy, &n.Answer); err != nil {
		return n, err
	}
	n.At, n.LastAt = parseTime(at), parseTime(last)
	if closed != "" {
		t := parseTime(closed)
		n.ClosedAt = &t
	}
	return n, nil
}

func parseTime(s string) time.Time { t, _ := time.Parse(time.RFC3339Nano, s); return t }

// Answers to a notice.
const (
	AnswerNormal  = "normal"  // it is what this agent should do
	AnswerProblem = "problem" // it was a problem; a person dealt with it
)

// ErrNotFound means that there is no such notice, profile or memory entry.
var ErrNotFound = errors.New("not found")

// Close answers a notice. AnswerNormal also teaches Guard that what the
// agent did is normal for it.
func (w *Watch) Close(ctx context.Context, id int64, by, answer string) (Noted, error) {
	if answer != AnswerNormal && answer != AnswerProblem {
		return Noted{}, fmt.Errorf("the answer must be %s or %s", AnswerNormal, AnswerProblem)
	}
	n, err := scanNoted(w.db.QueryRowContext(ctx, `SELECT id,at,last_at,times,rule,agent,service,session_id,tool,reason,outcome,about,closed_at,closed_by,answer FROM guard_notices WHERE id=?`, id).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return n, ErrNotFound
	}
	if err != nil {
		return n, fmt.Errorf("read what Guard noticed: %w", err)
	}
	now := w.now()
	if answer == AnswerNormal && n.Rule == RuleUnusual {
		if err := w.accept(ctx, n.about); err != nil {
			return n, err
		}
	}
	if _, err := w.db.ExecContext(ctx, `UPDATE guard_notices SET closed_at=?, closed_by=?, answer=? WHERE id=?`, now.UTC().Format(tsFormat), by, answer, id); err != nil {
		return n, fmt.Errorf("answer the notice: %w", err)
	}
	n.ClosedAt, n.ClosedBy, n.Answer = &now, by, answer
	return n, nil
}
