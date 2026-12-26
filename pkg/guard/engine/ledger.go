// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"database/sql"
	"encoding/json"
	"math"
	"sync/atomic"
	"time"

	"github.com/codefreex/kestiro/pkg/store"
)

func init() {
	// AUTOINCREMENT: an id is never used twice, so a reader that remembers
	// the last one it saw never misses an entry after old ones are removed.
	store.Register("guard_limits", 1, `
CREATE TABLE guard_limit_events(
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	agent      TEXT NOT NULL,
	kind       TEXT NOT NULL,
	at         INTEGER NOT NULL,
	key        TEXT NOT NULL DEFAULT '',
	cost_micro INTEGER NOT NULL DEFAULT 0,
	tokens     INTEGER NOT NULL DEFAULT 0,
	minor      INTEGER,
	currency   TEXT NOT NULL DEFAULT '',
	customer   TEXT NOT NULL DEFAULT '',
	rules      TEXT NOT NULL DEFAULT '',
	reason     TEXT NOT NULL DEFAULT ''
);
CREATE INDEX guard_limit_events_agent ON guard_limit_events(agent, id);
CREATE INDEX guard_limit_events_day ON guard_limit_events(agent, at, cost_micro, tokens);`)
}

// ledgerKeep is how long entries stay. Nothing looks further back than one
// day; the second day keeps "today" whole across time zones.
const ledgerKeep = 48 * time.Hour

// StoreLedger keeps the entries of all agents in the Kestiro database.
type StoreLedger struct {
	db   *store.DB
	adds atomic.Uint64
}

// NewStoreLedger returns a ledger on db.
func NewStoreLedger(db *store.DB) *StoreLedger { return &StoreLedger{db: db} }

// Add implements Ledger.
func (l *StoreLedger) Add(ctx context.Context, agent string, e Entry) (int64, error) {
	var minor sql.NullInt64
	var currency, customer, rules string
	if e.Money != nil {
		minor = sql.NullInt64{Int64: e.Money.AmountMinor, Valid: true}
		currency, customer = e.Money.Currency, e.Money.Customer
	}
	if len(e.Rules) > 0 {
		b, _ := json.Marshal(e.Rules)
		rules = string(b)
	}
	res, err := l.db.ExecContext(ctx, `INSERT INTO guard_limit_events(agent,kind,at,key,cost_micro,tokens,minor,currency,customer,rules,reason)
		VALUES(?,?,?,?,?,?,?,?,?,?,?)`, agent, e.Kind, e.At.UnixNano(), e.Key, int64(math.Ceil(e.CostUSD*1e6)), e.Tokens,
		minor, currency, customer, rules, e.Reason)
	if err != nil {
		return 0, err
	}
	if l.adds.Add(1)%256 == 1 {
		// The breaker of an agent stays until a person resets it.
		_, _ = l.db.ExecContext(ctx, `DELETE FROM guard_limit_events WHERE at < ? AND kind NOT IN ('breaker','reset')`, e.At.Add(-ledgerKeep).UnixNano())
	}
	return res.LastInsertId()
}

// Drop implements Ledger.
func (l *StoreLedger) Drop(ctx context.Context, agent string, id int64) error {
	_, err := l.db.ExecContext(ctx, `DELETE FROM guard_limit_events WHERE id = ? AND agent = ?`, id, agent)
	return err
}

const ledgerCols = `id,kind,at,key,cost_micro,tokens,minor,currency,customer,rules,reason`

// Since implements Ledger.
func (l *StoreLedger) Since(ctx context.Context, agent string, after int64, now time.Time) ([]Entry, int64, error) {
	if after >= 0 {
		es, err := l.rows(ctx, `SELECT `+ledgerCols+` FROM guard_limit_events WHERE agent = ? AND id > ? ORDER BY id`, agent, after)
		if err != nil || len(es) == 0 {
			return nil, after, err
		}
		return es, es[len(es)-1].ID, nil
	}
	tx, err := l.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = tx.Rollback() }()
	day := time.Date(now.Local().Year(), now.Local().Month(), now.Local().Day(), 0, 0, 0, 0, time.Local)
	var last, micro, tokens sql.NullInt64
	var guessed sql.NullString
	if err := tx.QueryRowContext(ctx, `SELECT MAX(id) FROM guard_limit_events WHERE agent = ?`, agent).Scan(&last); err != nil {
		return nil, 0, err
	}
	if !last.Valid {
		return nil, 0, nil
	}
	if err := tx.QueryRowContext(ctx, `SELECT SUM(cost_micro), SUM(tokens), MAX(CASE WHEN kind = 'usage' THEN reason END) FROM guard_limit_events WHERE agent = ? AND at >= ? AND id <= ?`,
		agent, day.UnixNano(), last.Int64).Scan(&micro, &tokens, &guessed); err != nil {
		return nil, 0, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT `+ledgerCols+` FROM guard_limit_events WHERE agent = ?1 AND id <= ?2 AND (
			at > ?3
			OR (at > ?4 AND (minor IS NOT NULL OR rules <> ''))
			OR id = (SELECT MAX(id) FROM guard_limit_events WHERE agent = ?1 AND kind IN ('breaker','reset'))
		) ORDER BY id`, agent, last.Int64, now.Add(-loopWindow).UnixNano(), now.Add(-24*time.Hour).UnixNano())
	if err != nil {
		return nil, 0, err
	}
	es, err := scanEntries(rows)
	if err != nil {
		return nil, 0, err
	}
	for i := range es {
		es[i].CostUSD, es[i].Tokens = 0, 0
	}
	total := Entry{Kind: EntryTotal, At: now, CostUSD: float64(micro.Int64) / 1e6, Tokens: tokens.Int64, Reason: guessed.String}
	return append([]Entry{total}, es...), last.Int64, nil
}

func (l *StoreLedger) rows(ctx context.Context, q string, args ...any) ([]Entry, error) {
	rows, err := l.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	return scanEntries(rows)
}

func scanEntries(rows *sql.Rows) ([]Entry, error) {
	defer rows.Close()
	var out []Entry
	for rows.Next() {
		var e Entry
		var at, micro int64
		var minor sql.NullInt64
		var currency, customer, rules string
		if err := rows.Scan(&e.ID, &e.Kind, &at, &e.Key, &micro, &e.Tokens, &minor, &currency, &customer, &rules, &e.Reason); err != nil {
			return nil, err
		}
		e.At, e.CostUSD = time.Unix(0, at), float64(micro)/1e6
		if minor.Valid {
			e.Money = &Money{AmountMinor: minor.Int64, Currency: currency, Customer: customer}
		}
		if rules != "" {
			_ = json.Unmarshal([]byte(rules), &e.Rules)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// AgentUsage is what one agent used today, for people.
type AgentUsage struct {
	Agent   string  `json:"agent"`
	Calls   int64   `json:"calls"`
	Tokens  int64   `json:"tokens"`
	CostUSD float64 `json:"cost_usd"`
	// Hold is why money calls of the agent wait for approval, or "".
	Hold string `json:"hold,omitempty"`
}

// Usage lists what every agent used today, and the agents whose money calls
// are on hold.
func (l *StoreLedger) Usage(ctx context.Context, now time.Time) ([]AgentUsage, error) {
	day := time.Date(now.Local().Year(), now.Local().Month(), now.Local().Day(), 0, 0, 0, 0, time.Local).UnixNano()
	rows, err := l.db.QueryContext(ctx, `SELECT agent, SUM(CASE WHEN at >= ?1 AND kind = 'call' THEN 1 ELSE 0 END),
			SUM(CASE WHEN at >= ?1 THEN tokens ELSE 0 END), SUM(CASE WHEN at >= ?1 THEN cost_micro ELSE 0 END),
			COALESCE((SELECT CASE WHEN x.kind = 'breaker' THEN x.reason ELSE '' END FROM guard_limit_events x
				WHERE x.agent = e.agent AND x.kind IN ('breaker','reset') ORDER BY x.id DESC LIMIT 1), '')
		FROM guard_limit_events e WHERE agent <> ?2 GROUP BY agent ORDER BY agent`, day, sharedRules)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AgentUsage
	for rows.Next() {
		var u AgentUsage
		var micro int64
		if err := rows.Scan(&u.Agent, &u.Calls, &u.Tokens, &micro, &u.Hold); err != nil {
			return nil, err
		}
		u.CostUSD = float64(micro) / 1e6
		if u.Calls > 0 || u.Tokens > 0 || micro > 0 || u.Hold != "" {
			out = append(out, u)
		}
	}
	return out, rows.Err()
}
