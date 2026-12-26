// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
)

// A session can go on after it was recovered: the agent still runs, or its
// session id is used again. Each recovery therefore keeps how far it went,
// and the next one takes only what the session changed after that. Undoing
// goes the other way round, the newest recovery first.

// ErrUndoLaterFirst means a later recovery put back newer changes of the
// same session.
var ErrUndoLaterFirst = errors.New("a later recovery put back newer changes of the same session, so that one has to be undone first")

// maxGaps is how many gaps a recovery keeps, newest first. A gap matters
// only while the transaction that took the number is still open.
const maxGaps = 20_000

// idRange says which recorded changes a recovery saw. Databases hand out
// ids before a transaction ends, so a change can turn up later with an id in
// the middle: the ids nobody could see yet are kept as gaps.
type idRange struct {
	From int64 `json:"from,omitempty"`
	Upto int64 `json:"upto,omitempty"`
	Gaps idSet `json:"gaps,omitempty"`
}

func (r idRange) has(id int64) bool {
	return r.Upto != 0 && id >= r.From && id <= r.Upto && !r.Gaps.has(id)
}

// idSet is a set of ids as runs of ids in a row, in order.
type idSet [][2]int64

func (s idSet) has(id int64) bool {
	i := sort.Search(len(s), func(i int) bool { return s[i][1] >= id })
	return i < len(s) && id >= s[i][0]
}

func newIDSet(ids []int64) idSet {
	ids = slices.Clone(ids)
	slices.Sort(ids)
	var s idSet
	for _, id := range ids {
		if n := len(s); n > 0 && id <= s[n-1][1]+1 {
			s[n-1][1] = id
			continue
		}
		s = append(s, [2]int64{id, id})
	}
	return s
}

// beyond is a condition for the ids that may be outside the range; has
// decides for each.
func (r idRange) beyond() (string, []any) {
	if r.Upto == 0 {
		return `1 = 1`, nil
	}
	if len(r.Gaps) == 0 {
		return `(id < ? OR id > ?)`, []any{r.From, r.Upto}
	}
	return `(id < ? OR id > ? OR id BETWEEN ? AND ?)`, []any{r.From, r.Upto, r.Gaps[0][0], r.Gaps[len(r.Gaps)-1][1]}
}

// reach is how far one recovery went.
type reach struct {
	Rows   idRange `json:"rows"`
	Schema idRange `json:"schema"`
}

// holder is the newest recovery that put a session back. One without a
// reach was applied by an earlier version and counts for the whole session.
type holder struct {
	id    string
	reach *reach
}

func (h *holder) row(id int64) bool   { return h != nil && (h.reach == nil || h.reach.Rows.has(id)) }
func (h *holder) event(id int64) bool { return h != nil && (h.reach == nil || h.reach.Schema.has(id)) }

// readRange finds the ids of table that belong to sessions, and which ids
// between them cannot be seen yet.
func (t *Target) readRange(ctx context.Context, q queryer, table string, sessions []string) (idRange, error) {
	var r idRange
	args := make([]any, len(sessions))
	for i, s := range sessions {
		args[i] = s
	}
	var from, upto sql.NullInt64
	if err := q.QueryRowContext(ctx, t.d.rebind(`SELECT MIN(id), MAX(id) FROM `+table+` WHERE session_id IN (`+marks(len(sessions))+`)`), args...).Scan(&from, &upto); err != nil {
		return r, fmt.Errorf("read change history: %w", err)
	}
	if !upto.Valid {
		return r, nil
	}
	r.From, r.Upto = from.Int64, upto.Int64
	if t.Engine == SQLite {
		return r, nil // one writer at a time: nothing turns up later
	}
	var n int64
	if err := q.QueryRowContext(ctx, t.d.rebind(`SELECT COUNT(*) FROM `+table+` WHERE id BETWEEN ? AND ?`), r.From, r.Upto).Scan(&n); err != nil {
		return r, fmt.Errorf("read change history: %w", err)
	}
	if n == r.Upto-r.From+1 {
		return r, nil
	}
	rows, err := q.QueryContext(ctx, t.d.rebind(`SELECT id FROM `+table+` WHERE id BETWEEN ? AND ? ORDER BY id`), r.From, r.Upto)
	if err != nil {
		return r, fmt.Errorf("read change history: %w", err)
	}
	defer rows.Close()
	last := r.From - 1
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return r, err
		}
		if id > last+1 {
			r.Gaps = append(r.Gaps, [2]int64{last + 1, id - 1})
			if len(r.Gaps) >= 2*maxGaps {
				r.Gaps = append(r.Gaps[:0], r.Gaps[maxGaps:]...)
			}
		}
		last = id
	}
	if len(r.Gaps) > maxGaps {
		r.Gaps = slices.Clone(r.Gaps[len(r.Gaps)-maxGaps:])
	}
	return r, rows.Err()
}

// readReach notes how far a recovery of sessions goes. It runs before the
// plan is made again: a change that turns up in between is in that plan, so
// it no longer has the fingerprint somebody approved.
func (t *Target) readReach(ctx context.Context, q queryer, sessions []string) (string, error) {
	var r reach
	var err error
	if r.Rows, err = t.readRange(ctx, q, "kestiro_changes", sessions); err != nil {
		return "", err
	}
	if r.Schema, err = t.readRange(ctx, q, "kestiro_ddl_events", sessions); err != nil {
		return "", err
	}
	b, err := json.Marshal(r)
	return string(b), err
}

// holders maps sessions to the newest recovery in effect (applied, not
// undone) that put them back.
func (t *Target) holders(ctx context.Context, q queryer) (map[string]*holder, error) {
	rows, err := q.QueryContext(ctx, `SELECT id, sessions, created_at, covers FROM kestiro_recoveries WHERE status IN ('applied','verified') ORDER BY created_at, id`)
	if err != nil {
		if isMissingTable(err) {
			return nil, ErrNotCaptured
		}
		return nil, fmt.Errorf("read recoveries: %w", err)
	}
	defer rows.Close()
	out := map[string]*holder{}
	at := map[*holder]string{}
	for rows.Next() {
		h := &holder{}
		var ss, created string
		var covers sql.NullString
		if err := rows.Scan(&h.id, &ss, &created, &covers); err != nil {
			return nil, err
		}
		if covers.String != "" {
			h.reach = &reach{}
			if err := json.Unmarshal([]byte(covers.String), h.reach); err != nil {
				return nil, fmt.Errorf("read how far recovery %s went: %w", h.id, err)
			}
		}
		at[h] = created
		var list []string
		_ = json.Unmarshal([]byte(ss), &list)
		for _, s := range list {
			// Two recoveries within one tick of the clock: the one that saw
			// more changes is the newer one.
			if o := out[s]; o == nil || at[o] != created || o.reach == nil || h.reach != nil && h.reach.Rows.Upto+h.reach.Schema.Upto >= o.reach.Rows.Upto+o.reach.Schema.Upto {
				out[s] = h
			}
		}
	}
	return out, rows.Err()
}

// MayUndo refuses an undo out of order, so nobody is asked to approve it.
// Undo checks this and the rest again.
func (t *Target) MayUndo(ctx context.Context, rec *Recovery) error {
	return outOfOrder(t.laterHolder(ctx, t.DB, rec.ID, rec.Sessions))
}

// MayUndo is the same for a store.
func (c *StoreCapture) MayUndo(ctx context.Context, rec *Recovery) error {
	held, err := c.held(ctx)
	if err != nil {
		return err
	}
	for _, s := range rec.Sessions {
		if h := held[s]; h != nil && h.id != rec.ID {
			return outOfOrder(h.id, nil)
		}
	}
	return nil
}

func outOfOrder(later string, err error) error {
	if err == nil && later != "" {
		err = fmt.Errorf("%w (recovery %s)", ErrUndoLaterFirst, later)
	}
	return err
}

// laterHolder names a newer recovery of one of the sessions of recovery id.
func (t *Target) laterHolder(ctx context.Context, q queryer, id string, sessions []string) (string, error) {
	all, err := t.holders(ctx, q)
	if err != nil {
		return "", err
	}
	for _, s := range sessions {
		if h := all[s]; h != nil && h.id != id {
			return h.id, nil
		}
	}
	return "", nil
}

// scope is what one plan is about: the changes of its sessions that no
// earlier recovery put back.
type scope struct {
	in   map[string]bool
	held map[string]*holder // sessions that were recovered before
	// ids are the changes by table, read only when a session is held.
	ids  map[string][]int64
	from int64 // the first of them
}

func (s *scope) row(sid string, id int64) bool   { return s.in[sid] && !s.held[sid].row(id) }
func (s *scope) event(sid string, id int64) bool { return s.in[sid] && !s.held[sid].event(id) }

// readScope finds what is new for each session. A session with nothing new
// is refused, so nobody recovers the same work twice.
func (t *Target) readScope(ctx context.Context, q queryer, sessions []string) (*scope, error) {
	all, err := t.holders(ctx, q)
	if err != nil {
		return nil, err
	}
	s := &scope{in: map[string]bool{}, held: map[string]*holder{}}
	for _, x := range sessions {
		s.in[x] = true
		if h := all[x]; h != nil {
			s.held[x] = h
		}
	}
	if len(s.held) == 0 {
		return s, nil
	}
	s.ids = map[string][]int64{}
	for _, x := range sessions {
		n := 0
		if err := t.newChanges(ctx, q, x, s.held[x], func(table string, id int64) {
			n++
			if s.ids[table] = append(s.ids[table], id); s.from == 0 || id < s.from {
				s.from = id
			}
		}); err != nil {
			return nil, err
		}
		if h := s.held[x]; h != nil && n == 0 {
			if n, err = t.newEvents(ctx, q, x, h); err != nil {
				return nil, err
			}
			if n == 0 {
				why := "nothing changed since"
				if h.reach == nil {
					why = "applied by an earlier version, which did not note how far it went"
				}
				return nil, fmt.Errorf("%w (session %s, recovery %s: %s)", ErrAlreadyRecovered, x, h.id, why)
			}
		}
	}
	for _, ids := range s.ids {
		slices.Sort(ids)
	}
	return s, nil
}

// newChanges hands out the changes of a session that h did not put back.
func (t *Target) newChanges(ctx context.Context, q queryer, session string, h *holder, fn func(table string, id int64)) error {
	where, args := `1 = 1`, []any(nil)
	if h != nil && h.reach == nil {
		return nil
	}
	if h != nil {
		where, args = h.reach.Rows.beyond()
	}
	rows, err := q.QueryContext(ctx, t.d.rebind(`SELECT table_name, id FROM kestiro_changes WHERE session_id = ? AND `+where+` ORDER BY id`), append([]any{session}, args...)...)
	if err != nil {
		return fmt.Errorf("read change history: %w", err)
	}
	defer rows.Close()
	names := map[string]string{} // one copy of each name
	for rows.Next() {
		var tb string
		var id int64
		if err := rows.Scan(&tb, &id); err != nil {
			return err
		}
		if h.row(id) {
			continue
		}
		name, ok := names[tb]
		if !ok {
			name, names[tb] = tb, tb
		}
		fn(name, id)
	}
	return rows.Err()
}

// newEvents counts the schema changes of a session that h did not put back.
func (t *Target) newEvents(ctx context.Context, q queryer, session string, h *holder) (int, error) {
	if h != nil && h.reach == nil {
		return 0, nil
	}
	rows, err := q.QueryContext(ctx, t.d.rebind(`SELECT id FROM kestiro_ddl_events WHERE session_id = ?`), session)
	if err != nil {
		return 0, fmt.Errorf("read schema changes: %w", err)
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return 0, err
		}
		if !h.event(id) {
			n++
		}
	}
	return n, rows.Err()
}

// notes says in the plan which sessions were recovered before.
func (s *scope) notes(sessions []string) []string {
	var out []string
	for _, x := range sessions {
		if h := s.held[x]; h != nil {
			out = append(out, heldNote(x, h.id))
		}
	}
	return out
}

func heldNote(session, recovery string) string {
	return fmt.Sprintf("Session %s was recovered before (recovery %s). This plan covers only what the session changed after that.", session, recovery)
}

// scopeChanges reads the sessions' changes of some tables, or of all.
func (t *Target) scopeChanges(ctx context.Context, q queryer, s *scope, sessions, tables []string) ([]Change, error) {
	if s.ids == nil {
		return t.changes(ctx, q, ChangeFilter{Sessions: sessions, Tables: tables})
	}
	if tables == nil {
		for tb := range s.ids {
			tables = append(tables, tb)
		}
	}
	var ids []int64
	for _, tb := range tables {
		ids = append(ids, s.ids[tb]...)
	}
	slices.Sort(ids)
	out := make([]Change, 0, len(ids))
	for i := 0; i < len(ids); i += bigPiece {
		part := ids[i:min(len(ids), i+bigPiece)]
		got, err := t.changesByID(ctx, q, part)
		if err != nil {
			return nil, err
		}
		for _, id := range part {
			if c := got[id]; c != nil {
				out = append(out, *c)
			}
		}
	}
	return out, nil
}
