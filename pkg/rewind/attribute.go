// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
)

// The mark that ties a change to an agent session is a setting of the
// agent's own connection. The Guard database proxy sets it and refuses
// statements that touch it, but code that puts a statement together inside
// the database can still clear or change it. The proxy knows what it ran for
// whom, so its word is what counts in the end: Attribute gives such changes
// back to the session, over Recovery's own sign-in, where the agent has no
// say.

// Place is how far the history of a database has got.
type Place struct{ Change, Event, Saved int64 }

// Work is something the proxy ran for an agent session: one transaction
// (TxID), or everything a connection did between two places.
type Work struct {
	SessionID   string
	TxID        int64
	Started     time.Time // by the proxy's clock; with TxID
	Conn        int64
	After, Upto Place
}

// WorkSource knows the transactions the proxy ran on this machine for one
// database.
type WorkSource interface {
	// Open lists transactions nobody has looked at yet.
	Open(ctx context.Context) ([]Work, error)
	// Done notes that they were looked at.
	Done(ctx context.Context, w []Work) error
}

// attributionKey is the settings row that keeps a recovery and Attribute
// out of each other's way.
const attributionKey = "attribution"

func (t *Target) lockAttribution(ctx context.Context, q queryer, change bool) error {
	key, how := t.d.quote("key"), "LOCK IN SHARE MODE"
	switch {
	case t.Engine == SQLite:
		return nil // no proxy, and one writer at a time
	case change:
		how = "FOR UPDATE"
	case t.Engine == Postgres:
		how = "FOR SHARE"
	}
	rows, err := q.QueryContext(ctx, t.d.rebind(`SELECT value FROM kestiro_settings WHERE `+key+` = ? `+how), attributionKey)
	if err != nil {
		return err
	}
	for rows.Next() {
	}
	rows.Close()
	return rows.Err()
}

// Place reads how far the change history has got.
func (t *Target) Place(ctx context.Context) (Place, error) {
	var p Place
	// What an earlier version set up does not record the connection.
	if v, err := getSetting(ctx, t.d, t.DB, "version"); err == nil && v != installVersion {
		if err := t.upgrade(ctx); err != nil {
			return p, err
		}
	}
	q := `SELECT COALESCE((SELECT MAX(id) FROM kestiro_changes), 0), 0, 0`
	if t.Engine == Postgres {
		q = `SELECT (SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM kestiro_changes_id_seq),
			(SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM kestiro_ddl_events_id_seq),
			(SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM kestiro_saved_id_seq)`
	}
	if err := t.DB.QueryRowContext(ctx, q).Scan(&p.Change, &p.Event, &p.Saved); err != nil {
		if isMissingTable(err) {
			return p, ErrNotCaptured
		}
		return p, fmt.Errorf("read change history: %w", err)
	}
	return p, nil
}

// Attribute gives the changes of w to their sessions. It reports the work
// that is settled; a transaction that is still open stays for later. wait
// bounds how long it waits for a recovery that runs right now.
func (t *Target) Attribute(ctx context.Context, w []Work, wait time.Duration) ([]Work, error) {
	if len(w) == 0 || t.Engine == SQLite {
		return w, nil
	}
	if err := t.upgrade(ctx); err != nil {
		return nil, err
	}
	tx, err := t.d.begin(ctx, t.DB, wait, false)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err := t.lockAttribution(ctx, tx, true); err != nil {
		return nil, t.busyErr(err)
	}
	var done, byTx []Work
	moved := map[string]*reachIDs{}
	for _, x := range w {
		if x.TxID != 0 {
			byTx = append(byTx, x)
			continue
		}
		if err := t.attributeSpan(ctx, tx, x, moved); err != nil {
			return nil, t.busyErr(err)
		}
		done = append(done, x)
	}
	if len(byTx) > 0 && t.Engine == Postgres {
		d, err := t.attributeTxns(ctx, tx, byTx, moved)
		if err != nil {
			return nil, t.busyErr(err)
		}
		done = append(done, d...)
	}
	if err := t.uncover(ctx, tx, moved); err != nil {
		return nil, t.busyErr(err)
	}
	return done, tx.Commit()
}

// reachIDs are changes and schema changes that got another session.
type reachIDs struct{ rows, schema []int64 }

func (m *reachIDs) add(table string, id int64) {
	if table == "kestiro_changes" {
		m.rows = append(m.rows, id)
	} else {
		m.schema = append(m.schema, id)
	}
}

func reachOf(m map[string]*reachIDs, sid string) *reachIDs {
	if m[sid] == nil {
		m[sid] = &reachIDs{}
	}
	return m[sid]
}

const notYet = `(session_id IS NULL OR session_id <> ? OR actor IS NULL OR actor <> 'agent')`

func (t *Target) attributeSpan(ctx context.Context, q queryer, x Work, moved map[string]*reachIDs) error {
	type span struct {
		table       string
		after, upto int64
	}
	spans := []span{{"kestiro_changes", x.After.Change, x.Upto.Change}}
	if t.Engine == Postgres {
		spans = append(spans, span{"kestiro_ddl_events", x.After.Event, x.Upto.Event}, span{"kestiro_saved", x.After.Saved, x.Upto.Saved})
	}
	for _, s := range spans {
		if s.upto <= s.after {
			continue
		}
		where, args := ` WHERE conn = ? AND id > ? AND id <= ? AND `+notYet, []any{x.Conn, s.after, s.upto, x.SessionID}
		if s.table != "kestiro_saved" {
			rows, err := q.QueryContext(ctx, t.d.rebind(`SELECT id FROM `+s.table+where), args...)
			if err != nil {
				return fmt.Errorf("read change history: %w", err)
			}
			n := 0
			for rows.Next() {
				var id int64
				if err := rows.Scan(&id); err != nil {
					rows.Close()
					return err
				}
				n++
				reachOf(moved, x.SessionID).add(s.table, id)
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}
			if n == 0 {
				continue
			}
		}
		if _, err := q.ExecContext(ctx, t.d.rebind(`UPDATE `+s.table+` SET session_id = ?, actor = 'agent'`+where), append([]any{x.SessionID}, args...)...); err != nil {
			return fmt.Errorf("give changes to their session: %w", err)
		}
	}
	return nil
}

// attributeTxns does the same for whole transactions, by the number the
// server gave them (PostgreSQL). It works for history read from the log too.
func (t *Target) attributeTxns(ctx context.Context, q queryer, w []Work, moved map[string]*reachIDs) ([]Work, error) {
	state, err := txnStates(ctx, q, w)
	if err != nil {
		return nil, err
	}
	var done, known []Work
	for _, x := range w {
		if state[x.TxID] == "in progress" {
			continue
		}
		done = append(done, x)
		// A number the server has not given out yet is from another server.
		if state[x.TxID] == "committed" {
			known = append(known, x)
		}
	}
	if len(known) == 0 {
		return done, nil
	}
	txs, sids, ats := make([]int64, len(known)), make([]string, len(known)), make([]time.Time, len(known))
	for i, x := range known {
		txs[i], sids[i], ats[i] = x.TxID, x.SessionID, x.Started
	}
	// The day guards against numbers of a server this database was moved
	// from; the clocks of two machines are never that far apart.
	const from = ` FROM unnest($1::bigint[], $2::text[], $3::timestamptz[]) AS w(x, sid, at) WHERE c.txid = w.x AND (c.session_id IS DISTINCT FROM w.sid OR c.actor IS DISTINCT FROM 'agent') AND c.%s >= w.at - interval '1 day'`
	for _, tb := range [][2]string{{"kestiro_changes", "committed_at"}, {"kestiro_ddl_events", "at"}, {"kestiro_saved", "at"}} {
		rows, err := q.QueryContext(ctx, `UPDATE `+tb[0]+` c SET session_id = w.sid, actor = 'agent'`+fmt.Sprintf(from, tb[1])+` RETURNING c.id, w.sid`, txs, sids, ats)
		if err != nil {
			return nil, fmt.Errorf("give changes to their session: %w", err)
		}
		for rows.Next() {
			var id int64
			var sid string
			if err := rows.Scan(&id, &sid); err != nil {
				rows.Close()
				return nil, err
			}
			if tb[0] != "kestiro_saved" {
				reachOf(moved, sid).add(tb[0], id)
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	return done, nil
}

func txnStates(ctx context.Context, q queryer, w []Work) (map[int64]string, error) {
	ids := make([]int64, len(w))
	for i, x := range w {
		ids[i] = x.TxID
	}
	// This transaction has a number itself, and every number noted before it
	// is lower.
	rows, err := q.QueryContext(ctx, `SELECT x, CASE WHEN x >= txid_current() THEN 'unknown' ELSE COALESCE(txid_status(x), 'committed') END
		FROM unnest($1::bigint[]) AS u(x)`, ids)
	if err != nil {
		return nil, fmt.Errorf("look up transactions: %w", err)
	}
	defer rows.Close()
	state := map[int64]string{}
	for rows.Next() {
		var id int64
		var s string
		if err := rows.Scan(&id, &s); err != nil {
			return nil, err
		}
		state[id] = s
	}
	return state, rows.Err()
}

// uncover takes changes that were somebody else's until now out of the
// recoveries of their session: those recoveries kept them.
func (t *Target) uncover(ctx context.Context, q queryer, moved map[string]*reachIDs) error {
	if len(moved) == 0 {
		return nil
	}
	rows, err := q.QueryContext(ctx, `SELECT id, sessions, covers FROM kestiro_recoveries WHERE covers IS NOT NULL AND status <> 'undone'`)
	if err != nil {
		return fmt.Errorf("read recoveries: %w", err)
	}
	set := map[string]string{}
	for rows.Next() {
		var id, ss, covers string
		if err := rows.Scan(&id, &ss, &covers); err != nil {
			rows.Close()
			return err
		}
		var list []string
		var r reach
		if json.Unmarshal([]byte(ss), &list) != nil || json.Unmarshal([]byte(covers), &r) != nil {
			continue
		}
		changed := false
		for _, s := range list {
			if m := moved[s]; m != nil {
				a, b := r.Rows.without(m.rows), r.Schema.without(m.schema)
				changed = changed || a || b
			}
		}
		if changed {
			b, err := json.Marshal(r)
			if err != nil {
				rows.Close()
				return err
			}
			set[id] = string(b)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for id, covers := range set {
		if _, err := q.ExecContext(ctx, t.d.rebind(`UPDATE kestiro_recoveries SET covers = ? WHERE id = ?`), covers, id); err != nil {
			return fmt.Errorf("record recovery: %w", err)
		}
	}
	return nil
}

// without adds ids to the gaps of a range.
func (r *idRange) without(ids []int64) bool {
	ids = slices.DeleteFunc(slices.Clone(ids), func(id int64) bool { return !r.has(id) })
	if len(ids) == 0 {
		return false
	}
	all := append(slices.Clone(r.Gaps), newIDSet(ids)...)
	slices.SortFunc(all, func(a, b [2]int64) int { return int(a[0] - b[0]) })
	var out idSet
	for _, g := range all {
		if n := len(out); n > 0 && g[0] <= out[n-1][1]+1 {
			out[n-1][1] = max(out[n-1][1], g[1])
			continue
		}
		out = append(out, g)
	}
	r.Gaps = out
	return true
}

// endedWork lists what the proxy on this machine noted and that is over.
func (t *Target) endedWork(ctx context.Context) ([]Work, error) {
	if t.Work == nil || t.Engine != Postgres {
		return nil, nil
	}
	w, err := t.Work.Open(ctx)
	if err != nil || len(w) == 0 {
		return nil, err
	}
	state, err := txnStates(ctx, t.DB, w)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(w, func(x Work) bool { return state[x.TxID] == "in progress" }), nil
}

// attributeKnown settles it.
func (t *Target) attributeKnown(ctx context.Context, w []Work) error {
	const most = 10_000
	for len(w) > 0 {
		n := min(len(w), most)
		done, err := t.Attribute(ctx, w[:n], DefaultLockTimeout)
		if err != nil {
			return fmt.Errorf("look up which agent made each change: %w", err)
		}
		if err := t.Work.Done(ctx, done); err != nil {
			return err
		}
		w = w[n:]
	}
	return nil
}

// addColumn adds a column that history tables of an earlier version lack.
func (d *mysqlDialect) addColumn(ctx context.Context, q queryer, table, column, typ string) error {
	var n int
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ?`, table, column).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	if _, err := q.ExecContext(ctx, `ALTER TABLE `+table+` ADD COLUMN `+column+` `+typ); err != nil && !strings.Contains(err.Error(), "1060") {
		return fmt.Errorf("set up change history: %w", err)
	}
	return nil
}
