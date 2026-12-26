// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package budget keeps the model spending ledger in SQLite and enforces caps
// per job, per day, per month and per team (INT-003).
//
// Every model call first reserves its worst-case cost. If the reservation
// would push any window past its cap, the call is refused before any money is
// spent; work already done is kept by the caller (see Run). When spending in
// a window crosses the alert threshold (80% by default) an Alert is raised
// once per window and period.
package budget

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"sort"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/store"
)

func init() {
	store.Register("budget", 1, `
CREATE TABLE budget_ledger(
  id TEXT PRIMARY KEY,
  at TEXT NOT NULL,
  at_ms INTEGER NOT NULL,
  job_id TEXT NOT NULL DEFAULT '',
  team TEXT NOT NULL DEFAULT '',
  project TEXT NOT NULL DEFAULT '',
  task TEXT NOT NULL DEFAULT '',
  provider TEXT NOT NULL,
  model TEXT NOT NULL,
  input_tokens INTEGER NOT NULL,
  output_tokens INTEGER NOT NULL,
  tokens_estimated INTEGER NOT NULL DEFAULT 0,
  cost_micro_usd INTEGER NOT NULL,
  price_known INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX budget_ledger_at ON budget_ledger(at_ms);
CREATE INDEX budget_ledger_job ON budget_ledger(job_id);
CREATE INDEX budget_ledger_team ON budget_ledger(team, at_ms);
CREATE TABLE budget_alerts(
  scope_kind TEXT NOT NULL,
  scope_key TEXT NOT NULL,
  period TEXT NOT NULL,
  at TEXT NOT NULL,
  ratio REAL NOT NULL,
  PRIMARY KEY(scope_kind, scope_key, period)
);`)
	// Holds are kept in the database, not in memory, so two kestiro
	// processes sharing one ledger cannot each pass a check and together
	// spend past a cap. A hold left by a process that crashed expires.
	store.Register("budget", 2, `
CREATE TABLE budget_holds(
  id TEXT NOT NULL,
  window_key TEXT NOT NULL,
  amount_micro_usd INTEGER NOT NULL,
  expires_ms INTEGER NOT NULL,
  PRIMARY KEY(id, window_key)
);
CREATE INDEX budget_holds_key ON budget_holds(window_key, expires_ms);`)
}

// Window is a spending period a cap applies to.
type Window string

const (
	WindowJob   Window = "job"
	WindowDay   Window = "day"
	WindowMonth Window = "month"
	WindowTeam  Window = "team" // per team, per calendar month
)

// Label is the user-facing name of a window.
func (w Window) Label(team string) string {
	switch w {
	case WindowJob:
		return "this job's budget"
	case WindowDay:
		return "today's budget"
	case WindowMonth:
		return "this month's budget"
	case WindowTeam:
		return fmt.Sprintf("team %s's budget for this month", team)
	}
	return string(w)
}

// Limits are caps in USD. Zero means no cap.
type Limits struct {
	PerJobUSD   float64
	PerDayUSD   float64
	PerMonthUSD float64
	// Teams maps a team name to its monthly cap.
	Teams map[string]float64
	// AlertAt is the share of a cap that raises an alert (default 0.8).
	AlertAt float64
}

// Scope says who is spending.
type Scope struct {
	JobID   string `json:"job_id,omitempty"`
	Team    string `json:"team,omitempty"`
	Project string `json:"project,omitempty"`
	Task    string `json:"task,omitempty"`
}

// Charge is one completed model call.
type Charge struct {
	Scope
	Provider     string
	Model        string
	InputTokens  int64
	OutputTokens int64
	// TokensEstimated is true when the provider did not report usage.
	TokensEstimated bool
	CostUSD         float64
	// PriceKnown is false when the cautious fallback price was used.
	PriceKnown bool
}

// Alert is raised once when a window crosses the alert threshold.
type Alert struct {
	Window   Window  `json:"window"`
	Team     string  `json:"team,omitempty"`
	LimitUSD float64 `json:"limit_usd"`
	SpentUSD float64 `json:"spent_usd"`
	Ratio    float64 `json:"ratio"`
}

// ReachedSuffix ends the scope_key of the budget_alerts row that says a cap
// is used up (100%). The row of the first alert (AlertAt) has no suffix.
const ReachedSuffix = "#reached"

// reached records once that a cap is used up, so people are told even when
// the program that was refused had nobody watching it. ratio is the share
// that is spent.
func (l *Ledger) reached(ctx context.Context, q querier, w window, ratio float64) error {
	if _, err := q.ExecContext(ctx, `INSERT OR IGNORE INTO budget_alerts(scope_kind, scope_key, period, at, ratio) VALUES(?,?,?,?,?)`,
		string(w.kind), w.key+ReachedSuffix, w.period, l.now().UTC().Format(time.RFC3339Nano), ratio); err != nil {
		return fmt.Errorf("write budget alert: %w", err)
	}
	return nil
}

// Message is the user-facing alert text.
func (a Alert) Message() string {
	return fmt.Sprintf("You have used %.0f%% of %s ($%.2f of $%.2f).", a.Ratio*100, a.Window.Label(a.Team), a.SpentUSD, a.LimitUSD)
}

// ExceededError says a call was refused because a cap would be passed.
type ExceededError struct {
	Window   Window
	Team     string
	LimitUSD float64
	SpentUSD float64
	// NeededUSD is the worst-case cost of the refused call.
	NeededUSD float64
	// Partial is true when the job had already spent money (results exist).
	Partial bool
}

func (e *ExceededError) Error() string {
	head := "Stopped before spending more"
	if !e.Partial {
		head = "Not started"
	}
	hint := "raise it with --budget or kestiro config set budget.per_command_usd <usd>"
	switch e.Window {
	case WindowDay:
		hint = "raise it with kestiro config set budget.per_day_usd <usd>, or try again tomorrow"
	case WindowMonth:
		hint = "raise it with kestiro config set budget.per_month_usd <usd>"
	case WindowTeam:
		hint = fmt.Sprintf("raise it with kestiro config set budget.teams.%s <usd>", e.Team)
	}
	tail := ""
	if e.Partial {
		tail = " Results so far are kept."
	}
	return fmt.Sprintf("%s: the next model call could cost up to $%.4f and %s has $%.4f left of $%.2f.%s To continue, %s.",
		head, e.NeededUSD, e.Window.Label(e.Team), math.Max(0, e.LimitUSD-e.SpentUSD), e.LimitUSD, tail, hint)
}

// IsExceeded reports whether err is (or wraps) a budget stop.
func IsExceeded(err error) bool {
	var e *ExceededError
	return errors.As(err, &e)
}

// Ledger records spending and enforces Limits.
type Ledger struct {
	db      *store.DB
	limits  Limits
	now     func() time.Time
	loc     *time.Location
	holdTTL time.Duration

	// mu serialises this process's checks; the database lock (BEGIN
	// IMMEDIATE) serialises them across processes.
	mu sync.Mutex
}

// DefaultHoldTTL bounds how long a hold from a process that died before
// finishing its call keeps budget blocked.
const DefaultHoldTTL = 2 * time.Hour

// Option configures a Ledger.
type Option func(*Ledger)

// WithClock sets the time source (tests).
func WithClock(now func() time.Time) Option { return func(l *Ledger) { l.now = now } }

// WithLocation sets the time zone used for day and month boundaries (default: local).
func WithLocation(loc *time.Location) Option { return func(l *Ledger) { l.loc = loc } }

// WithHoldTTL sets how long a hold lives if its call never finishes (the
// process crashed). Use more than the longest single model call.
func WithHoldTTL(d time.Duration) Option {
	return func(l *Ledger) {
		if d > 0 {
			l.holdTTL = d
		}
	}
}

// New creates a ledger on an open database.
func New(db *store.DB, limits Limits, opts ...Option) *Ledger {
	if limits.AlertAt <= 0 || limits.AlertAt > 1 {
		limits.AlertAt = 0.8
	}
	l := &Ledger{db: db, limits: limits, now: time.Now, loc: time.Local, holdTTL: DefaultHoldTTL}
	for _, o := range opts {
		o(l)
	}
	return l
}

// Limits returns the caps in force.
func (l *Ledger) Limits() Limits { return l.limits }

func toMicro(usd float64) int64 { return int64(math.Ceil(usd * 1e6)) }
func fromMicro(m int64) float64 { return float64(m) / 1e6 }

// window describes one cap that applies to a scope.
type window struct {
	kind    Window
	key     string // reservation and alert key
	period  string // e.g. 2026-12-20, 2026-12, or the job id
	limit   float64
	team    string
	query   string
	args    []any
	startMS int64
}

func (l *Ledger) windows(s Scope) []window {
	now := l.now().In(l.loc)
	dayStart := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, l.loc)
	monthStart := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, l.loc)
	var ws []window
	if l.limits.PerJobUSD > 0 && s.JobID != "" {
		ws = append(ws, window{kind: WindowJob, key: "job:" + s.JobID, period: s.JobID, limit: l.limits.PerJobUSD,
			query: `SELECT COALESCE(SUM(cost_micro_usd),0) FROM budget_ledger WHERE job_id=?`, args: []any{s.JobID}})
	}
	if l.limits.PerDayUSD > 0 {
		p := dayStart.Format("2006-01-02")
		ws = append(ws, window{kind: WindowDay, key: "day:" + p, period: p, limit: l.limits.PerDayUSD, startMS: dayStart.UnixMilli(),
			query: `SELECT COALESCE(SUM(cost_micro_usd),0) FROM budget_ledger WHERE at_ms>=?`, args: []any{dayStart.UnixMilli()}})
	}
	if l.limits.PerMonthUSD > 0 {
		p := monthStart.Format("2006-01")
		ws = append(ws, window{kind: WindowMonth, key: "month:" + p, period: p, limit: l.limits.PerMonthUSD, startMS: monthStart.UnixMilli(),
			query: `SELECT COALESCE(SUM(cost_micro_usd),0) FROM budget_ledger WHERE at_ms>=?`, args: []any{monthStart.UnixMilli()}})
	}
	if s.Team != "" {
		if cap, ok := l.limits.Teams[s.Team]; ok && cap > 0 {
			p := monthStart.Format("2006-01")
			ws = append(ws, window{kind: WindowTeam, key: "team:" + s.Team + ":" + p, period: p, limit: cap, team: s.Team, startMS: monthStart.UnixMilli(),
				query: `SELECT COALESCE(SUM(cost_micro_usd),0) FROM budget_ledger WHERE team=? AND at_ms>=?`, args: []any{s.Team, monthStart.UnixMilli()}})
		}
	}
	return ws
}

// querier is a *store.DB or the *sql.Conn of an open transaction.
type querier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func spent(ctx context.Context, q querier, w window) (int64, error) {
	var m int64
	if err := q.QueryRowContext(ctx, w.query, w.args...).Scan(&m); err != nil {
		return 0, fmt.Errorf("read budget ledger: %w", err)
	}
	return m, nil
}

// held is the money reserved in a window by in-flight calls of every
// process using this ledger.
func held(ctx context.Context, q querier, key string, nowMS int64) (int64, error) {
	var m int64
	if err := q.QueryRowContext(ctx, `SELECT COALESCE(SUM(amount_micro_usd),0) FROM budget_holds WHERE window_key=? AND expires_ms>?`, key, nowMS).Scan(&m); err != nil {
		return 0, fmt.Errorf("read budget holds: %w", err)
	}
	return m, nil
}

// immediate runs fn in a write transaction that other processes wait for,
// so a check and the hold it grants happen as one step.
func (l *Ledger) immediate(ctx context.Context, fn func(q querier) error) error {
	conn, err := l.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("open budget ledger: %w", err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return fmt.Errorf("lock budget ledger: %w", err)
	}
	if err := fn(conn); err != nil {
		_, _ = conn.ExecContext(context.WithoutCancel(ctx), "ROLLBACK")
		return err
	}
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		_, _ = conn.ExecContext(context.WithoutCancel(ctx), "ROLLBACK")
		return fmt.Errorf("write budget ledger: %w", err)
	}
	return nil
}

// Reservation holds the worst-case cost of one in-flight call.
type Reservation struct {
	l      *Ledger
	id     string
	scope  Scope
	amount int64
	done   bool
}

// Reserve checks every cap for s and holds estUSD until Commit or Release.
// It refuses (without spending) when any cap would be passed. Holds are
// shared by every process using the same ledger database.
func (l *Ledger) Reserve(ctx context.Context, s Scope, estUSD float64) (*Reservation, error) {
	if estUSD < 0 {
		estUSD = 0
	}
	amt := toMicro(estUSD)
	l.mu.Lock()
	defer l.mu.Unlock()
	ws := l.windows(s)
	if len(ws) == 0 {
		// Nothing is capped: no hold is needed.
		return &Reservation{l: l, scope: s, amount: amt}, nil
	}
	r := &Reservation{l: l, id: core.NewID("hold"), scope: s, amount: amt}
	now := l.now()
	nowMS := now.UnixMilli()
	var full *window // the cap that refused the call
	var ratio float64
	err := l.immediate(ctx, func(q querier) error {
		if _, err := q.ExecContext(ctx, `DELETE FROM budget_holds WHERE expires_ms<=?`, nowMS); err != nil {
			return fmt.Errorf("clear old budget holds: %w", err)
		}
		for _, w := range ws {
			sp, err := spent(ctx, q, w)
			if err != nil {
				return err
			}
			h, err := held(ctx, q, w.key, nowMS)
			if err != nil {
				return err
			}
			if sp+h+amt > toMicro(w.limit) {
				full, ratio = &w, float64(sp)/float64(toMicro(w.limit))
				partial := false
				if s.JobID != "" {
					var n int
					if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM budget_ledger WHERE job_id=?`, s.JobID).Scan(&n); err == nil && n > 0 {
						partial = true
					}
				}
				ee := &ExceededError{Window: w.kind, Team: w.team, LimitUSD: w.limit, SpentUSD: fromMicro(sp + h), NeededUSD: estUSD, Partial: partial}
				code := core.ExitRefused
				if partial {
					code = core.ExitPartial
				}
				return &core.ExitError{Code: code, Err: ee}
			}
		}
		expires := now.Add(l.holdTTL).UnixMilli()
		for _, w := range ws {
			if _, err := q.ExecContext(ctx, `INSERT INTO budget_holds(id, window_key, amount_micro_usd, expires_ms) VALUES(?,?,?,?)`,
				r.id, w.key, amt, expires); err != nil {
				return fmt.Errorf("write budget hold: %w", err)
			}
		}
		return nil
	})
	if full != nil {
		// The transaction above was rolled back, so this is written on its own.
		_ = l.reached(ctx, l.db, *full, ratio)
	}
	if err != nil {
		return nil, err
	}
	return r, nil
}

// Release drops the hold without recording spend (the call failed and was not billed).
func (r *Reservation) Release() {
	if r == nil {
		return
	}
	r.l.mu.Lock()
	defer r.l.mu.Unlock()
	if r.done {
		return
	}
	r.done = true
	if r.id != "" {
		// If this fails the hold simply expires.
		_, _ = r.l.db.ExecContext(context.Background(), `DELETE FROM budget_holds WHERE id=?`, r.id)
	}
}

// Commit records the real cost, releases the hold and returns any alerts
// newly crossed. Both happen in one transaction, so no other process can
// see the money as neither held nor spent.
func (r *Reservation) Commit(ctx context.Context, c Charge) ([]Alert, error) {
	if r == nil {
		return nil, errors.New("budget: commit without reservation")
	}
	r.l.mu.Lock()
	defer r.l.mu.Unlock()
	if r.done {
		return nil, errors.New("budget: reservation already used")
	}
	c.Scope = r.scope
	var alerts []Alert
	err := r.l.immediate(ctx, func(q querier) error {
		if r.id != "" {
			if _, err := q.ExecContext(ctx, `DELETE FROM budget_holds WHERE id=?`, r.id); err != nil {
				return fmt.Errorf("release budget hold: %w", err)
			}
		}
		var err error
		alerts, err = r.l.record(ctx, q, c)
		return err
	})
	if err != nil {
		return nil, err
	}
	r.done = true
	return alerts, nil
}

// Record adds a charge without a reservation (for spend that happened outside
// the router). Prefer Reserve and Commit.
func (l *Ledger) Record(ctx context.Context, c Charge) ([]Alert, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var alerts []Alert
	err := l.immediate(ctx, func(q querier) error {
		var err error
		alerts, err = l.record(ctx, q, c)
		return err
	})
	return alerts, err
}

// record writes a charge through q (inside a transaction) and returns new alerts.
func (l *Ledger) record(ctx context.Context, q querier, c Charge) ([]Alert, error) {
	now := l.now().UTC()
	ws := l.windows(c.Scope)
	before := make([]int64, len(ws))
	for i, w := range ws {
		sp, err := spent(ctx, q, w)
		if err != nil {
			return nil, err
		}
		before[i] = sp
	}
	cost := toMicro(c.CostUSD)
	if _, err := q.ExecContext(ctx, `INSERT INTO budget_ledger(id, at, at_ms, job_id, team, project, task, provider, model,
		input_tokens, output_tokens, tokens_estimated, cost_micro_usd, price_known) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		core.NewID("spend"), now.Format(time.RFC3339Nano), now.UnixMilli(), c.JobID, c.Team, c.Project, c.Task,
		c.Provider, c.Model, c.InputTokens, c.OutputTokens, boolInt(c.TokensEstimated), cost, boolInt(c.PriceKnown)); err != nil {
		return nil, fmt.Errorf("write budget ledger: %w", err)
	}
	var alerts []Alert
	for i, w := range ws {
		limit := toMicro(w.limit)
		after := before[i] + cost
		threshold := int64(math.Ceil(float64(limit) * l.limits.AlertAt))
		if after < threshold {
			continue
		}
		if after >= limit {
			if err := l.reached(ctx, q, w, float64(after)/float64(limit)); err != nil {
				return nil, err
			}
		}
		res, err := q.ExecContext(ctx, `INSERT OR IGNORE INTO budget_alerts(scope_kind, scope_key, period, at, ratio) VALUES(?,?,?,?,?)`,
			string(w.kind), w.key, w.period, now.Format(time.RFC3339Nano), float64(after)/float64(limit))
		if err != nil {
			return nil, fmt.Errorf("write budget alert: %w", err)
		}
		if n, _ := res.RowsAffected(); n == 1 {
			alerts = append(alerts, Alert{Window: w.kind, Team: w.team, LimitUSD: w.limit, SpentUSD: fromMicro(after), Ratio: float64(after) / float64(limit)})
		}
	}
	return alerts, nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// WindowStatus is spending in one capped window.
type WindowStatus struct {
	Window       Window  `json:"window"`
	Team         string  `json:"team,omitempty"`
	Period       string  `json:"period"`
	LimitUSD     float64 `json:"limit_usd"`
	SpentUSD     float64 `json:"spent_usd"`
	RemainingUSD float64 `json:"remaining_usd"`
}

// Status reports every capped window for s.
func (l *Ledger) Status(ctx context.Context, s Scope) ([]WindowStatus, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []WindowStatus
	nowMS := l.now().UnixMilli()
	for _, w := range l.windows(s) {
		sp, err := spent(ctx, l.db, w)
		if err != nil {
			return nil, err
		}
		h, err := held(ctx, l.db, w.key, nowMS)
		if err != nil {
			return nil, err
		}
		sp += h
		out = append(out, WindowStatus{Window: w.kind, Team: w.team, Period: w.period, LimitUSD: w.limit,
			SpentUSD: fromMicro(sp), RemainingUSD: math.Max(0, w.limit-fromMicro(sp))})
	}
	return out, nil
}

// Remaining is the smallest amount left across every capped window for s
// (math.Inf(1) when nothing is capped).
func (l *Ledger) Remaining(ctx context.Context, s Scope) (float64, error) {
	st, err := l.Status(ctx, s)
	if err != nil {
		return 0, err
	}
	rem := math.Inf(1)
	for _, w := range st {
		rem = math.Min(rem, w.RemainingUSD)
	}
	return rem, nil
}

// Usage sums recorded spend.
type Usage struct {
	Provider     string  `json:"provider"`
	Model        string  `json:"model"`
	Calls        int64   `json:"calls"`
	InputTokens  int64   `json:"input_tokens"`
	OutputTokens int64   `json:"output_tokens"`
	CostUSD      float64 `json:"cost_usd"`
}

// UsageSince totals spending per model since t.
func (l *Ledger) UsageSince(ctx context.Context, t time.Time) ([]Usage, error) {
	rows, err := l.db.QueryContext(ctx, `SELECT provider, model, COUNT(*), SUM(input_tokens), SUM(output_tokens), SUM(cost_micro_usd)
		FROM budget_ledger WHERE at_ms>=? GROUP BY provider, model`, t.UnixMilli())
	if err != nil {
		return nil, fmt.Errorf("read budget ledger: %w", err)
	}
	defer rows.Close()
	var out []Usage
	for rows.Next() {
		var u Usage
		var micro int64
		if err := rows.Scan(&u.Provider, &u.Model, &u.Calls, &u.InputTokens, &u.OutputTokens, &micro); err != nil {
			return nil, err
		}
		u.CostUSD = fromMicro(micro)
		out = append(out, u)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CostUSD > out[j].CostUSD })
	return out, rows.Err()
}
