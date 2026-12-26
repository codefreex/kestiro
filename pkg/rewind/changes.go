// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ChangeFilter selects recorded changes.
type ChangeFilter struct {
	Sessions []string
	Tables   []string // stored names
	FromID   int64    // id >= FromID
	Limit    int
}

const changeCols = `id, table_name, op, pk, before_image, after_image, txid, session_id, actor, committed_at`

// changesWhere reads the changes a condition selects, in order.
func (t *Target) changesWhere(ctx context.Context, q queryer, where string, args ...any) ([]Change, error) {
	return t.readChanges(ctx, q, `SELECT `+changeCols+` FROM kestiro_changes WHERE `+where+` ORDER BY id`, args)
}

func (t *Target) changes(ctx context.Context, q queryer, f ChangeFilter) ([]Change, error) {
	var where []string
	var args []any
	if len(f.Sessions) > 0 {
		where = append(where, `session_id IN (`+marks(len(f.Sessions))+`)`)
		for _, s := range f.Sessions {
			args = append(args, s)
		}
	}
	if len(f.Tables) > 0 {
		where = append(where, `table_name IN (`+marks(len(f.Tables))+`)`)
		for _, s := range f.Tables {
			args = append(args, s)
		}
	}
	if f.FromID > 0 {
		where = append(where, `id >= ?`)
		args = append(args, f.FromID)
	}
	query := `SELECT ` + changeCols + ` FROM kestiro_changes`
	if len(where) > 0 {
		query += ` WHERE ` + strings.Join(where, " AND ")
	}
	query += ` ORDER BY id`
	if f.Limit > 0 {
		query += fmt.Sprintf(` LIMIT %d`, f.Limit)
	}
	return t.readChanges(ctx, q, query, args)
}

func (t *Target) readChanges(ctx context.Context, q queryer, query string, args []any) ([]Change, error) {
	if t.Engine == Postgres {
		query = strings.Replace(query, `pk, before_image, after_image`, `pk::text, before_image::text, after_image::text`, 1)
	}
	rows, err := q.QueryContext(ctx, t.d.rebind(query), args...)
	if err != nil {
		if isMissingTable(err) {
			return nil, ErrNotCaptured
		}
		return nil, fmt.Errorf("read change history: %w", err)
	}
	defer rows.Close()
	var out []Change
	for rows.Next() {
		var c Change
		var pk string
		var before, after, sid, actor sql.NullString
		var txid sql.NullInt64
		var at any
		if err := rows.Scan(&c.ID, &c.Table, &c.Op, &pk, &before, &after, &txid, &sid, &actor, &at); err != nil {
			return nil, err
		}
		if c.Key, err = decodeRow([]byte(pk)); err != nil {
			return nil, err
		}
		if before.Valid {
			if c.Before, err = decodeRow([]byte(before.String)); err != nil {
				return nil, err
			}
		}
		if after.Valid {
			if c.After, err = decodeRow([]byte(after.String)); err != nil {
				return nil, err
			}
		}
		c.TxID = txid.Int64
		c.SessionID = nullString(sid)
		c.Actor = Actor(nullString(actor))
		c.CommittedAt = scanTime(at)
		out = append(out, c)
	}
	return out, rows.Err()
}

// Changes returns recorded changes.
func (t *Target) Changes(ctx context.Context, f ChangeFilter) ([]Change, error) {
	if err := t.catchUp(ctx); err != nil {
		return nil, err
	}
	for i, tb := range f.Tables {
		f.Tables[i] = t.d.normalizeTable(tb)
	}
	return t.changes(ctx, t.DB, f)
}

func isMissingTable(err error) bool {
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "no such table") || strings.Contains(s, "does not exist") || strings.Contains(s, "doesn't exist")
}

// SessionSummary describes what one session changed.
type SessionSummary struct {
	Source     string         `json:"source"`
	SessionID  string         `json:"session_id"`
	Actor      Actor          `json:"actor"`
	First      time.Time      `json:"first"`
	Last       time.Time      `json:"last"`
	Changes    int64          `json:"changes"`
	Tables     map[string]int `json:"tables"`
	Inserts    int64          `json:"inserts"`
	Updates    int64          `json:"updates"`
	Deletes    int64          `json:"deletes"`
	Schema     int            `json:"schema_changes,omitempty"`
	RecoveryID string         `json:"recovery_id,omitempty"`
	// NewChanges counts what the session changed after that recovery, rows
	// and schema changes: another recovery puts these back.
	NewChanges int64 `json:"new_changes,omitempty"`
	// Unfinished is true while that recovery waits to be resumed (stores).
	Unfinished bool `json:"recovery_unfinished,omitempty"`
}

// Sessions summarises sessions with changes at or after since, newest
// first. Kestiro's own recoveries are included with actor "system".
func (t *Target) Sessions(ctx context.Context, since time.Time) ([]SessionSummary, error) {
	if err := t.upgrade(ctx); err != nil {
		return nil, err
	}
	if err := t.catchUp(ctx); err != nil {
		return nil, err
	}
	rows, err := t.DB.QueryContext(ctx, t.d.rebind(`SELECT session_id, actor, table_name, op, COUNT(*), MIN(committed_at), MAX(committed_at)
		FROM kestiro_changes WHERE session_id IS NOT NULL AND committed_at >= ?
		GROUP BY session_id, actor, table_name, op`), t.d.timeArg(since))
	if err != nil {
		if isMissingTable(err) {
			return nil, ErrNotCaptured
		}
		return nil, fmt.Errorf("read change history: %w", err)
	}
	by := map[string]*SessionSummary{}
	for rows.Next() {
		var sid, actor, table, op string
		var n int64
		var first, last any
		if err := rows.Scan(&sid, &actor, &table, &op, &n, &first, &last); err != nil {
			rows.Close()
			return nil, err
		}
		s := by[sid]
		if s == nil {
			s = &SessionSummary{Source: t.Name, SessionID: sid, Actor: Actor(actor), Tables: map[string]int{}}
			by[sid] = s
		}
		if Actor(actor) == ActorAgent {
			s.Actor = ActorAgent
		}
		f, l := scanTime(first), scanTime(last)
		if s.First.IsZero() || f.Before(s.First) {
			s.First = f
		}
		if l.After(s.Last) {
			s.Last = l
		}
		s.Changes += n
		s.Tables[displayTable(table)] += int(n)
		switch Op(op) {
		case OpInsert:
			s.Inserts += n
		case OpUpdate:
			s.Updates += n
		case OpDelete:
			s.Deletes += n
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := t.schemaSessions(ctx, since, by); err != nil {
		return nil, err
	}
	held, err := t.holders(ctx, t.DB)
	if err != nil {
		return nil, err
	}
	out := make([]SessionSummary, 0, len(by))
	for _, s := range by {
		if h := held[s.SessionID]; h != nil {
			s.RecoveryID = h.id
			if err := t.newChanges(ctx, t.DB, s.SessionID, h, func(string, int64) { s.NewChanges++ }); err != nil {
				return nil, err
			}
			n, err := t.newEvents(ctx, t.DB, s.SessionID, h)
			if err != nil {
				return nil, err
			}
			s.NewChanges += int64(n)
		}
		out = append(out, *s)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Last.Equal(out[j].Last) {
			return out[i].Last.After(out[j].Last)
		}
		return out[i].SessionID < out[j].SessionID
	})
	return out, nil
}

// schemaSessions adds the schema changes of each session, and sessions that
// made nothing else.
func (t *Target) schemaSessions(ctx context.Context, since time.Time, by map[string]*SessionSummary) error {
	rows, err := t.DB.QueryContext(ctx, t.d.rebind(`SELECT session_id, actor, COUNT(*), MIN(at), MAX(at) FROM kestiro_ddl_events
		WHERE session_id IS NOT NULL AND session_id <> '' AND at >= ? GROUP BY session_id, actor`), t.d.timeArg(since))
	if err != nil {
		return fmt.Errorf("read schema changes: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var sid string
		var actor sql.NullString
		var n int
		var first, last any
		if err := rows.Scan(&sid, &actor, &n, &first, &last); err != nil {
			return err
		}
		if Actor(actor.String) == ActorSystem {
			continue
		}
		f, l := scanTime(first), scanTime(last)
		s := by[sid]
		if s == nil {
			s = &SessionSummary{Source: t.Name, SessionID: sid, Actor: Actor(actor.String), First: f, Last: l, Tables: map[string]int{}}
			by[sid] = s
		}
		s.Schema += n
		if f.Before(s.First) {
			s.First = f
		}
		if l.After(s.Last) {
			s.Last = l
		}
	}
	return rows.Err()
}

// PurgeReport says what Purge removed.
type PurgeReport struct {
	Cutoff        time.Time `json:"cutoff"`
	Changes       int64     `json:"changes"`
	SchemaEvents  int64     `json:"schema_events"`
	UndoSnapshots int64     `json:"undo_snapshots"`
	SavedTables   int64     `json:"saved_tables"`
}

// Total is the number of records removed.
func (r *PurgeReport) Total() int64 {
	return r.Changes + r.SchemaEvents + r.UndoSnapshots + r.SavedTables
}

// purgeRows is how many records are removed in one transaction, so that a
// clean-up never holds up the application for long.
var purgeRows = 20000

func (t *Target) deleteOld(ctx context.Context, table, column string, cut time.Time) (int64, error) {
	q := `DELETE FROM ` + table + ` WHERE id IN (SELECT id FROM ` + table + ` WHERE ` + column + ` < ? LIMIT ` + strconv.Itoa(purgeRows) + `)`
	if isMySQL(t.d) {
		q = `DELETE FROM ` + table + ` WHERE ` + column + ` < ? LIMIT ` + strconv.Itoa(purgeRows)
	}
	var total int64
	for {
		res, err := t.DB.ExecContext(ctx, t.d.rebind(q), t.d.timeArg(cut))
		if err != nil {
			return total, fmt.Errorf("remove old change history: %w", err)
		}
		n, _ := res.RowsAffected()
		total += n
		if n < int64(purgeRows) {
			return total, nil
		}
	}
}

// expiredPlan replaces the plan of a recovery whose undo window is over: a
// plan holds the values of the rows it changed.
const expiredPlan = `{"version":1,"expired":true}`

// Purge deletes change history older than the retention period (REC-015).
// Snapshots of recoveries applied before the cutoff go too, which ends
// their undo window; that the recovery happened stays on record.
func (t *Target) Purge(ctx context.Context) (*PurgeReport, error) {
	if err := t.upgrade(ctx); err != nil {
		return nil, err
	}
	if err := t.catchUp(ctx); err != nil {
		return nil, err
	}
	s, err := loadSettings(ctx, t.d, t.DB)
	if err != nil {
		return nil, err
	}
	now := t.now()
	cut := now.Add(-s.Retention)
	rep := &PurgeReport{Cutoff: cut.UTC()}
	if rep.Changes, err = t.deleteOld(ctx, "kestiro_changes", "committed_at", cut); err != nil {
		return nil, err
	}
	if rep.SchemaEvents, err = t.deleteOld(ctx, "kestiro_ddl_events", "at", cut); err != nil {
		return nil, err
	}
	tx, err := t.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	old := cut.UTC().Format(timeFormat)
	res, err := tx.ExecContext(ctx, t.d.rebind(`DELETE FROM kestiro_snapshots WHERE recovery_id IN
		(SELECT id FROM kestiro_recoveries WHERE created_at < ?)`), old)
	if err != nil {
		return nil, err
	}
	rep.UndoSnapshots, _ = res.RowsAffected()
	if _, err := tx.ExecContext(ctx, t.d.rebind(`UPDATE kestiro_recoveries SET plan = ? WHERE created_at < ? AND plan <> ?`), expiredPlan, old, expiredPlan); err != nil {
		return nil, err
	}
	if _, ok := t.d.(schemaEngine); ok {
		if err := t.d.attribute(ctx, tx, Attribution{SessionID: "kestiro-cleanup", Actor: ActorSystem}); err != nil {
			return nil, err
		}
		if rep.SavedTables, err = t.dropSavedCopies(ctx, tx, `at < ?`, t.d.timeArg(cut)); err != nil {
			return nil, err
		}
	}
	var expArg any = t.d.timeArg(now)
	if t.Engine == SQLite {
		expArg = now.UTC().Format(timeFormat)
	}
	if _, err := tx.ExecContext(ctx, t.d.rebind(`DELETE FROM kestiro_ddl_approvals WHERE expires_at < ?`), expArg); err != nil {
		return nil, err
	}
	if err := t.forgetGaps(ctx, tx, cut); err != nil {
		return nil, err
	}
	if err := setSetting(ctx, t.d, tx, "last_purge", now.UTC().Format(timeFormat)); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return rep, nil
}

// forgetGaps removes notes about changes that were not recorded, once the
// history around them is gone.
func (t *Target) forgetGaps(ctx context.Context, q queryer, cut time.Time) error {
	key := t.d.quote("key")
	rows, err := q.QueryContext(ctx, `SELECT `+key+`, value FROM kestiro_settings WHERE `+key+` LIKE 'gap:%'`)
	if err != nil {
		return err
	}
	var old []string
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			rows.Close()
			return err
		}
		if _, to, ok := strings.Cut(v, "|"); ok {
			if at := parseTimeText(to); !at.IsZero() && at.Before(cut) {
				old = append(old, k)
			}
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, k := range old {
		if _, err := q.ExecContext(ctx, t.d.rebind(`DELETE FROM kestiro_settings WHERE key = ?`), k); err != nil {
			return err
		}
	}
	return nil
}

// PurgeIfDue runs Purge when the last run was more than every ago. The
// Janitor calls it on schedule, and each command that opens a database does
// too.
func (t *Target) PurgeIfDue(ctx context.Context, every time.Duration) (*PurgeReport, error) {
	var last string
	err := t.DB.QueryRowContext(ctx, t.d.rebind(`SELECT value FROM kestiro_settings WHERE key = ?`), "last_purge").Scan(&last)
	if err != nil && err != sql.ErrNoRows {
		return nil, ErrNotCaptured
	}
	if err == nil {
		if ts := parseTimeText(last); every > 0 && !ts.IsZero() && t.now().Sub(ts) < every {
			return nil, nil
		}
	}
	return t.Purge(ctx)
}

// undoneRecoveries lists the ids of recoveries that were undone.
func (t *Target) undoneRecoveries(ctx context.Context, q queryer) (map[string]bool, error) {
	rows, err := q.QueryContext(ctx, `SELECT id FROM kestiro_recoveries WHERE status = 'undone'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}
