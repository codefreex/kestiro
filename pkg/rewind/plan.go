// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"container/heap"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"sort"
	"strings"
	"time"
)

// StepKind classifies what a recovery does to one row (08 B2 step 4).
type StepKind string

const (
	StepRestore  StepKind = "restore"  // put the agent's changes back; nobody else touched the row
	StepMerge    StepKind = "merge"    // put the agent's fields back, keep other people's fields
	StepConflict StepKind = "conflict" // someone changed the same field later; current value kept unless chosen
	StepDelete   StepKind = "delete"   // remove a row the agent added
	StepVoid     StepKind = "void"     // mark a row the agent added as void (append-only table)
	StepReinsert StepKind = "reinsert" // put back a row the agent deleted
	StepKeep     StepKind = "keep"     // leave as it is (flagged for review)
)

// Label is the customer-facing name.
func (k StepKind) Label() string {
	switch k {
	case StepRestore:
		return "Restore"
	case StepMerge:
		return "Restore, keep later changes"
	case StepConflict:
		return "Conflict"
	case StepDelete:
		return "Remove (added by the agent)"
	case StepVoid:
		return "Mark void (added by the agent)"
	case StepReinsert:
		return "Put back (deleted by the agent)"
	case StepKeep:
		return "Leave as it is"
	}
	return string(k)
}

// Resolution is the owner's choice for a row.
type Resolution string

const (
	ResolveKeep     Resolution = "keep"     // keep the current value (default for conflicts)
	ResolveOriginal Resolution = "original" // take the value from before the session
	ResolveAgent    Resolution = "agent"    // take the agent's value
	ResolveSkip     Resolution = "skip"     // do not touch this row at all
)

// FieldChoice is the key of a choice for one field of a row, in
// PlanOptions.Resolutions. A choice for the whole row stands under Step.Ref.
func FieldChoice(ref, field string) string { return ref + "\x00" + field }

// fieldChoice is what somebody chose for a field: for the field itself, or
// for its row.
func fieldChoice(res map[string]Resolution, ref, field string) Resolution {
	if r, ok := res[FieldChoice(ref, field)]; ok {
		return r
	}
	return res[ref]
}

// chosenNote says how conflicting fields of a row were decided.
func chosenNote(fields []FieldView) string {
	n := map[string]int{}
	for _, f := range fields {
		if f.Later {
			n[f.Choice]++
		}
	}
	switch {
	case n["original"]+n["agent"] == 0:
		return ""
	case n["keep"] == 0 && n["agent"] == 0:
		return "using the original value as you chose."
	case n["keep"] == 0 && n["original"] == 0:
		return "using the agent value as you chose."
	}
	return "each field is handled as you chose."
}

// ParseResolution accepts keep, original, agent or skip.
func ParseResolution(s string) (Resolution, error) {
	switch r := Resolution(strings.ToLower(strings.TrimSpace(s))); r {
	case ResolveKeep, ResolveOriginal, ResolveAgent, ResolveSkip:
		return r, nil
	case "current":
		return ResolveKeep, nil
	}
	return "", fmt.Errorf("%q is not a valid choice (use keep, original, agent or skip)", s)
}

// FieldView is the three-way view of one field the agent changed.
type FieldView struct {
	Field    string `json:"field"`
	Original any    `json:"original"`
	Agent    any    `json:"agent"`
	Current  any    `json:"current"`
	// Later is true when someone else changed the field after the agent.
	Later bool `json:"later"`
	// Choice is what the recovery writes: restore, keep, original or agent.
	Choice string `json:"choice"`
}

// Step is one row of the plan.
type Step struct {
	Seq        int         `json:"seq"`
	Table      string      `json:"table"`
	Ref        string      `json:"ref"`
	Key        Row         `json:"key"`
	Kind       StepKind    `json:"kind"`
	Write      bool        `json:"write"`
	Set        Row         `json:"set,omitempty"`
	Fields     []FieldView `json:"fields,omitempty"`
	Original   Row         `json:"original,omitempty"`
	Current    Row         `json:"current,omitempty"`
	Result     Row         `json:"result,omitempty"`
	Flags      []string    `json:"flags,omitempty"`
	Blocking   bool        `json:"blocking,omitempty"`
	Note       string      `json:"note"`
	Changes    []int64     `json:"changes"`
	Resolution Resolution  `json:"resolution,omitempty"`

	table *Table
}

// Flags on steps.
const (
	FlagInsertedThenChanged = "inserted_then_changed"
	FlagDeletedLater        = "deleted_later"
	FlagRecreatedLater      = "recreated_later"
	FlagChangedOutside      = "changed_outside_history"
	FlagUniqueCollision     = "unique_collision"
	FlagMissingParent       = "missing_parent"
	FlagHasDependents       = "has_dependents"
	FlagAppendOnly          = "append_only"
	FlagMoney               = "money"
	FlagWriteCycle          = "write_order_cycle"
	FlagNoCopy              = "no_copy"
)

// Summary counts steps by kind.
type Summary struct {
	Restore     int `json:"restore"`
	Merge       int `json:"merge"`
	Conflicts   int `json:"conflicts"`
	Deletes     int `json:"deletes"`
	Voids       int `json:"voids"`
	Reinserts   int `json:"reinserts"`
	Kept        int `json:"kept"`
	RowsWritten int `json:"rows_written"`
	RowsTouched int `json:"rows_touched"`
}

// TableActivity is what the sessions did to one table (used to learn).
type TableActivity struct {
	Table           string `json:"table"`
	Inserts         int    `json:"inserts"`
	Updates         int    `json:"updates"`
	Deletes         int    `json:"deletes"`
	MaxRowsOneWrite int    `json:"max_rows_one_transaction"`
}

// Plan is the deterministic recovery document (REC-004). Digest covers
// everything except GeneratedAt, so a plan can be approved by digest and
// applying it writes exactly what it shows.
type Plan struct {
	Version  int      `json:"version"`
	Source   string   `json:"source"`
	Engine   Engine   `json:"engine"`
	Sessions []string `json:"sessions"`
	// Schema lists tables that come back before the rows are handled.
	Schema []SchemaStep `json:"schema_steps,omitempty"`
	Steps  []Step       `json:"steps"`
	// Bulk lists what happens to tables where the sessions changed so many
	// rows that Steps only shows the ones that need a look.
	Bulk    []BulkPart `json:"bulk,omitempty"`
	Summary Summary    `json:"summary"`
	Impact  Impact     `json:"impact"`
	// SchemaChanges are the sessions' schema changes and truncates, each as
	// "DROP TABLE at <time>".
	SchemaChanges []string        `json:"schema_changes,omitempty"`
	OwnerTasks    []OwnerTask     `json:"owner_tasks,omitempty"`
	CannotUndo    []string        `json:"cannot_undo,omitempty"`
	Warnings      []string        `json:"warnings,omitempty"`
	Blocked       bool            `json:"blocked"`
	BlockReasons  []string        `json:"block_reasons,omitempty"`
	TouchesMoney  bool            `json:"touches_money"`
	TouchesPII    bool            `json:"touches_personal_data"`
	Activity      []TableActivity `json:"activity"`
	Digest        string          `json:"digest"`
	GeneratedAt   time.Time       `json:"generated_at"`

	big *bigWork
}

// computeDigest hashes the plan without Digest and GeneratedAt.
func (p *Plan) computeDigest() string {
	c := *p
	c.Digest = ""
	c.GeneratedAt = time.Time{}
	b, _ := json.Marshal(c)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// ShortDigest is the first 12 characters, shown to people.
func (p *Plan) ShortDigest() string {
	if len(p.Digest) < 12 {
		return p.Digest
	}
	return p.Digest[:12]
}

// PlanOptions tune a plan.
type PlanOptions struct {
	// Resolutions by row reference (Step.Ref), e.g. "orders/17": "original",
	// or by FieldChoice for a single field.
	Resolutions map[string]Resolution

	// undo plans the way back from a recovery: exactly what was there, and
	// nothing when anybody changed a row since. without lists tables that
	// come back as a whole.
	undo    bool
	without map[string]bool
}

// Preview builds the recovery plan for sessions without writing anything.
func (t *Target) Preview(ctx context.Context, sessions []string, o PlanOptions) (*Plan, error) {
	if err := t.upgrade(ctx); err != nil {
		return nil, err
	}
	if err := t.catchUp(ctx); err != nil {
		return nil, err
	}
	tx, err := t.d.begin(ctx, t.DB, DefaultLockTimeout, true)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	p, err := t.buildPlan(ctx, tx, sessions, o, false)
	if err != nil {
		return nil, t.busyErr(err)
	}
	return p, nil
}

type rowEvent struct {
	change *Change
	op     Op
	before Row
	after  Row
	sess   bool
}

type rowWork struct {
	table   *Table
	key     Row
	keyText string
	events  []rowEvent // from the first session event on
	current Row        // what the row holds now
}

func keyText(table string, key Row) string { return table + "\x00" + canonical(key) }

func (t *Target) buildPlan(ctx context.Context, q queryer, sessions []string, o PlanOptions, lock bool) (*Plan, error) {
	sessions = uniqSorted(sessions)
	if len(sessions) == 0 {
		return nil, errors.New("name at least one session")
	}
	var big *bigWork
	for {
		// A plan in pieces is made again when more of its rows turn out to
		// need a look.
		p, err := t.planOnce(ctx, q, sessions, o, lock, &big)
		if p != nil || err != nil {
			return p, err
		}
	}
}

// sessionTables counts the sessions' changes by table and returns the id of
// the first one.
func (t *Target) sessionTables(ctx context.Context, q queryer, sessions []string, s *scope) (map[string]int, int64, error) {
	if s.ids != nil {
		out := map[string]int{}
		for tb, ids := range s.ids {
			out[tb] = len(ids)
		}
		return out, s.from, nil
	}
	args := make([]any, len(sessions))
	for i, s := range sessions {
		args[i] = s
	}
	rows, err := q.QueryContext(ctx, t.d.rebind(`SELECT table_name, COUNT(*), MIN(id) FROM kestiro_changes WHERE session_id IN (`+marks(len(sessions))+`) GROUP BY table_name`), args...)
	if err != nil {
		if isMissingTable(err) {
			return nil, 0, ErrNotCaptured
		}
		return nil, 0, fmt.Errorf("read change history: %w", err)
	}
	defer rows.Close()
	out, from := map[string]int{}, int64(0)
	for rows.Next() {
		var tb string
		var n int
		var first int64
		if err := rows.Scan(&tb, &n, &first); err != nil {
			return nil, 0, err
		}
		if out[tb] = n; from == 0 || first < from {
			from = first
		}
	}
	return out, from, rows.Err()
}

// large reports whether the changes to look at are too many to hold at once.
func (t *Target) large(ctx context.Context, q queryer, counts map[string]int, from int64) (bool, error) {
	n := 0
	args := []any{from}
	for tb, c := range counts {
		n += c
		args = append(args, tb)
	}
	if n >= bigFrom || n == 0 {
		return n > 0, nil
	}
	err := q.QueryRowContext(ctx, t.d.rebind(`SELECT COUNT(*) FROM kestiro_changes WHERE id >= ? AND table_name IN (`+marks(len(counts))+`)`), args...).Scan(&n)
	return n >= bigFrom, err
}

// planOnce makes the plan, or returns nil when it has to be made again.
func (t *Target) planOnce(ctx context.Context, q queryer, sessions []string, o PlanOptions, lock bool, again **bigWork) (*Plan, error) {
	settings, err := loadSettings(ctx, t.d, q)
	if err != nil {
		return nil, err
	}
	if o.undo {
		settings.AppendOnly = nil
	}
	mine, err := t.readScope(ctx, q, sessions)
	if err != nil {
		return nil, err
	}
	p := &Plan{Version: 1, Source: t.Name, Engine: t.Engine, Sessions: sessions, GeneratedAt: t.now().UTC(), Warnings: mine.notes(sessions)}
	var schema map[string]*restoreWork
	var gone []Change
	var events []DDLEvent
	if !o.undo {
		if schema, gone, err = t.planSchema(ctx, q, p, sessions, mine, o.Resolutions); err != nil {
			return nil, err
		}
		if events, err = t.scopeEvents(ctx, q, sessions, mine, 1000); err != nil {
			return nil, err
		}
	}
	sc := newSchemaCache(t.d, q)
	for name, w := range schema {
		sc.tables[name] = w.virtual
	}
	undone, err := t.undoneRecoveries(ctx, q)
	if err != nil {
		return nil, err
	}
	// 1. Collect the sessions' changes in commit order.
	counts, from, err := t.sessionTables(ctx, q, sessions, mine)
	if err != nil {
		return nil, err
	}
	for tb := range o.without {
		delete(counts, tb)
	}
	if len(counts) == 0 && len(events) == 0 {
		return nil, ErrNoChanges
	}
	var only []string // tables read here; nil means all
	large, err := t.large(ctx, q, counts, from)
	if err != nil {
		return nil, err
	}
	big := *again
	var plain []string // tables handled in pieces
	if large || o.undo {
		var whole []string
		if plain, whole, err = t.splitTables(ctx, sc, schema, counts); err != nil {
			return nil, err
		}
		if only = whole; len(whole) == 0 {
			only = []string{""}
		}
	}
	sess, err := t.scopeChanges(ctx, q, mine, sessions, only)
	if err != nil {
		return nil, err
	}
	// Changes made under a name the table got meanwhile belong to it.
	alias := map[string]*restoreWork{}
	for _, w := range schema {
		for _, n := range w.names {
			if n != w.name {
				alias[n] = w
			}
		}
	}
	realName := func(c *Change) {
		if w := alias[c.Table]; w != nil && c.ID > w.since {
			c.Table = w.name
		}
	}
	for i := range sess {
		realName(&sess[i])
	}
	tableSet := map[string]bool{}
	fromID := int64(0)
	for i, c := range append(sess[:len(sess):len(sess)], gone...) {
		tableSet[c.Table] = true
		if i == 0 || c.ID < fromID {
			fromID = c.ID
		}
	}
	var tables []string
	for tb := range tableSet {
		tables = append(tables, tb)
	}
	sort.Strings(tables)
	var all []Change
	if len(tables) > 0 {
		names := tables[:len(tables):len(tables)]
		for n, w := range alias {
			if tableSet[w.name] && !tableSet[n] {
				names = append(names, n)
			}
		}
		if all, err = t.changes(ctx, q, ChangeFilter{Tables: names, FromID: fromID}); err != nil {
			return nil, err
		}
		kept := all[:0]
		for _, c := range all {
			realName(&c)
			if tableSet[c.Table] {
				kept = append(kept, c)
			}
		}
		all = kept
	}
	if isMySQL(t.d) {
		all = joinReplaced(all)
	}
	// A recovery that was undone and its undo cancel out exactly (undo
	// refuses when anything changed in between), so both are ignored.
	if len(undone) > 0 {
		kept := all[:0]
		for _, c := range all {
			if !undone[c.SessionID] && !undone[strings.TrimSuffix(c.SessionID, "-undo")] {
				kept = append(kept, c)
			}
		}
		all = kept
	}

	if len(gone) > 0 { // rows of a dropped table follow what was recorded before the drop
		all = append(all, gone...)
		sort.SliceStable(all, func(i, j int) bool { return all[i].ID < all[j].ID })
	}

	for _, tb := range plain {
		tableSet[tb] = true
		tables = append(tables, tb)
	}
	sort.Strings(tables)
	missing := map[string]bool{}
	for _, tb := range tables {
		if _, err := sc.get(ctx, tb); errors.Is(err, errNoTable) {
			missing[tb] = true
			if schemaStepFor(p, tb) != nil {
				continue // says itself why the table does not come back
			}
			p.CannotUndo = append(p.CannotUndo, fmt.Sprintf("Table %s no longer exists, so its rows cannot be put back row by row. Create the table again (from your migrations or a backup), then preview again: the saved rows will be put back.", displayTable(tb)))
		} else if err != nil {
			return nil, err
		}
	}
	if tr, err := t.tracked(ctx, q); err == nil {
		for _, x := range tr {
			if !tableSet[x.Table] || missing[x.Table] {
				continue
			}
			if tbl, _ := sc.get(ctx, x.Table); tbl != nil && tbl.Signature() != x.Signature {
				p.Warnings = append(p.Warnings, fmt.Sprintf("Table %s changed shape since recording started; columns added later were not recorded.", displayTable(x.Table)))
			}
		}
	}

	holes, err := t.gaps(ctx, q)
	if err != nil {
		return nil, err
	}
	for _, tb := range tables {
		if when, ok := holes[tb]; ok {
			p.Warnings = append(p.Warnings, fmt.Sprintf("Some changes to table %s were not recorded %s, because its columns changed without the Guard database proxy. Rows that changed then are marked as changed outside.", displayTable(tb), when))
		}
	}

	// 2-3. Group events by row; keep only rows the sessions touched, from
	// the sessions' first change on that row.
	activity := map[string]*TableActivity{}
	if len(plain) > 0 {
		if big == nil {
			big = &bigWork{t: t, mine: mine.row, skip: undone, index: map[string]int32{}, byKey: map[rowHash]int32{}, settings: settings, res: o.Resolutions, activity: map[string]*TableActivity{}}
			for _, tb := range plain {
				if missing[tb] {
					continue
				}
				tbl, err := sc.get(ctx, tb)
				if err != nil {
					return nil, err
				}
				big.index[tb] = int32(len(big.tables))
				big.tables = append(big.tables, tbl)
			}
			if err := big.scan(ctx, q, from); err != nil {
				return nil, err
			}
			*again = big
		}
		p.big, big.pulled = big, 0
		more, err := big.carefulChanges(ctx, q)
		if err != nil {
			return nil, err
		}
		if isMySQL(t.d) {
			more = joinReplaced(more)
		}
		all = append(all, more...)
		sort.SliceStable(all, func(i, j int) bool { return all[i].ID < all[j].ID })
		for tb, a := range big.activity {
			x := *a
			activity[tb] = &x
		}
	}
	works := map[string]*rowWork{}
	var order []string
	txRows := map[string]map[int64]int{}
	for i := range all {
		c := &all[i]
		if missing[c.Table] {
			continue
		}
		tbl, err := sc.get(ctx, c.Table)
		if err != nil {
			return nil, err
		}
		isSess := c.saved || mine.row(c.SessionID, c.ID)
		if w := tbl.work; w != nil {
			c.Key, c.Before, c.After = w.image(c.Key, c.ID, isSess), w.image(c.Before, c.ID, isSess), w.image(c.After, c.ID, isSess)
		}
		if _, counted := p.big.table(c.Table); isSess && !counted {
			a := activity[c.Table]
			if a == nil {
				a = &TableActivity{Table: displayTable(c.Table)}
				activity[c.Table] = a
				txRows[c.Table] = map[int64]int{}
			}
			switch c.Op {
			case OpInsert:
				a.Inserts++
			case OpUpdate:
				a.Updates++
			case OpDelete:
				a.Deletes++
			}
			txRows[c.Table][c.TxID]++
		}
		for _, ev := range splitChange(c, tbl.PK, isSess) {
			var key Row
			if ev.before != nil {
				key = keyOf(ev.before, tbl.PK)
			} else {
				key = keyOf(ev.after, tbl.PK)
			}
			kt := keyText(c.Table, key)
			w := works[kt]
			if w == nil {
				if !ev.sess {
					continue // not touched by the sessions (yet)
				}
				w = &rowWork{table: tbl, key: key, keyText: kt}
				works[kt] = w
				order = append(order, kt)
			}
			w.events = append(w.events, ev)
		}
	}
	for tb, a := range activity {
		for _, n := range txRows[tb] {
			if n > a.MaxRowsOneWrite {
				a.MaxRowsOneWrite = n
			}
		}
		p.Activity = append(p.Activity, *a)
	}
	sort.Slice(p.Activity, func(i, j int) bool { return p.Activity[i].Table < p.Activity[j].Table })
	for i := len(events) - 1; i >= 0; i-- {
		e := events[i]
		at := e.At.Format("2 Jan 2006 15:04 UTC")
		p.SchemaChanges = append(p.SchemaChanges, e.Tag+" at "+at)
		if !t.schemaUndone(p, e) {
			p.CannotUndo = append(p.CannotUndo, fmt.Sprintf("Schema change by the session (%s at %s): %s. Kestiro does not undo this kind of change; put it back by hand if you need it.", e.Tag, at, shorten(e.Statement, 160)))
		}
	}

	// 4. Classify every row.
	list := make([]*rowWork, len(order))
	for i, kt := range order {
		list[i] = works[kt]
	}
	if err := t.readWorks(ctx, q, list, lock); err != nil {
		return nil, err
	}
	for _, w := range list {
		st, err := t.classify(ctx, q, w, settings, o.Resolutions)
		if err != nil {
			return nil, err
		}
		if st != nil {
			p.Steps = append(p.Steps, *st)
		}
	}
	// Checks that need the whole plan: unique keys, parents, dependents.
	if err := t.checkPlan(ctx, q, sc, p, o.Resolutions); err != nil {
		return nil, err
	}
	// 5. Order for foreign keys.
	orderSteps(p, sc)
	// 6. Impact, money and personal data.
	imp := newImpact(p, settings)
	for i := range p.Steps {
		imp.add(&p.Steps[i])
	}
	if p.big != nil {
		if big.pulled == 0 {
			if err := big.look(ctx, q, sc, p, imp, lock); err != nil {
				return nil, err
			}
		}
		if big.pulled > 0 {
			return nil, nil
		}
	}
	imp.finish()
	// Summary, blocking.
	for i := range p.Steps {
		s := &p.Steps[i]
		p.Summary.RowsTouched++
		if s.Write {
			p.Summary.RowsWritten++
		}
		switch s.Kind {
		case StepRestore:
			p.Summary.Restore++
		case StepMerge:
			p.Summary.Merge++
		case StepConflict:
			p.Summary.Conflicts++
		case StepDelete:
			p.Summary.Deletes++
		case StepVoid:
			p.Summary.Voids++
		case StepReinsert:
			p.Summary.Reinserts++
		case StepKeep:
			p.Summary.Kept++
		}
		if s.Blocking {
			p.Blocked = true
			p.BlockReasons = append(p.BlockReasons, s.Ref+": "+s.Note)
		}
	}
	for _, b := range p.Bulk {
		p.Summary.RowsTouched += b.Rows
		p.Summary.RowsWritten += b.Rows
		switch b.Kind {
		case StepRestore:
			p.Summary.Restore += b.Rows
		case StepReinsert:
			p.Summary.Reinserts += b.Rows
		case StepDelete:
			p.Summary.Deletes += b.Rows
		case StepVoid:
			p.Summary.Voids += b.Rows
		}
	}
	if err := t.warnTriggers(ctx, q, p); err != nil {
		return nil, err
	}
	if err := t.warnSlow(ctx, q, sc, p); err != nil {
		return nil, err
	}
	// 7. The deterministic document.
	p.Digest = p.computeDigest()
	return p, nil
}

// splitTables tells tables that are handled in pieces from those whose rows
// are always planned one by one: tables a schema step brings back, and
// tables other rows refer to by something else than the primary key.
func (t *Target) splitTables(ctx context.Context, sc *schemaCache, schema map[string]*restoreWork, counts map[string]int) (plain, whole []string, err error) {
	special := map[string]bool{}
	for n, w := range schema {
		special[n] = true
		for _, n := range w.names {
			special[n] = true
		}
	}
	n := 0
	for tb, c := range counts {
		if !special[tb] {
			tbl, err := sc.get(ctx, tb)
			if err != nil && !errors.Is(err, errNoTable) {
				return nil, nil, err
			}
			if tbl != nil {
				refs, err := sc.referencing(ctx, tb)
				if err != nil {
					return nil, nil, err
				}
				for _, r := range refs {
					if !slices.Equal(refColumns(r.FK, tbl), tbl.PK) {
						special[tb] = true
					}
				}
			}
		}
		if special[tb] {
			whole = append(whole, tb)
			n += c
		} else {
			plain = append(plain, tb)
		}
	}
	if n > 2*bigCareful {
		return nil, nil, (*bigWork)(nil).tooCareful(n)
	}
	sort.Strings(plain)
	sort.Strings(whole)
	return plain, whole, nil
}

func schemaStepFor(p *Plan, table string) *SchemaStep {
	for i := range p.Schema {
		if p.Schema[i].Table == table {
			return &p.Schema[i]
		}
	}
	return nil
}

// schemaUndone reports whether a schema change belongs to the kinds a
// recovery puts back (or shows as a step that needs a choice).
func (t *Target) schemaUndone(p *Plan, e DDLEvent) bool {
	switch e.Tag {
	case "TRUNCATE", "DROP TABLE", "ALTER TABLE", "DROP SCHEMA", "CREATE INDEX", "DROP INDEX", "CREATE TRIGGER", "DROP TRIGGER", "CREATE POLICY", "ALTER POLICY", "DROP POLICY":
		return e.Saved
	}
	return false
}

func shorten(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "..."
	}
	return s
}

// splitChange turns one change into row events. An update that changes the
// primary key becomes a delete of the old row and an insert of the new one.
func splitChange(c *Change, pk []string, sess bool) []rowEvent {
	if c.Op == OpUpdate && c.Before != nil && c.After != nil && !rowsEqual(keyOf(c.Before, pk), keyOf(c.After, pk)) {
		return []rowEvent{
			{change: c, op: OpDelete, before: c.Before, sess: sess},
			{change: c, op: OpInsert, after: c.After, sess: sess},
		}
	}
	return []rowEvent{{change: c, op: c.Op, before: c.Before, after: c.After, sess: sess}}
}

// readWorks reads the present state of every row, table by table.
func (t *Target) readWorks(ctx context.Context, q queryer, list []*rowWork, lock bool) error {
	byTable := map[*Table][]*rowWork{}
	var tables []*Table
	for _, w := range list {
		if byTable[w.table] == nil {
			tables = append(tables, w.table)
		}
		byTable[w.table] = append(byTable[w.table], w)
	}
	for _, tbl := range tables {
		ws := byTable[tbl]
		keys := make([]Row, len(ws))
		for i, w := range ws {
			keys[i] = w.key
		}
		got, err := t.readRows(ctx, q, tbl, keys, lock)
		if err != nil {
			return err
		}
		for i, w := range ws {
			w.current = got[i]
		}
	}
	return nil
}

func (t *Target) classify(ctx context.Context, q queryer, w *rowWork, s Settings, res map[string]Resolution) (*Step, error) {
	tbl := w.table
	st := &Step{Table: tbl.Name, Key: w.key, Ref: RowRef(tbl.Name, tbl.PK, w.key), table: tbl}
	first := w.events[0]
	original := first.before
	existedBefore := original != nil
	if first.op == OpInsert {
		original = nil
		existedBefore = false
	}
	agentFields := map[string]bool{}
	agentVal := map[string]any{}
	laterFields := map[string]bool{}
	laterRow := false
	others := 0
	sessLastDeleted := false
	var lastLogged Row
	for _, ev := range w.events {
		if !ev.change.saved {
			st.Changes = appendUnique(st.Changes, ev.change.ID)
		}
		switch ev.op {
		case OpDelete:
			lastLogged = nil
		default:
			lastLogged = ev.after
		}
		if ev.sess {
			sessLastDeleted = ev.op == OpDelete
			switch ev.op {
			case OpInsert:
				for f, v := range ev.after {
					agentFields[f] = true
					agentVal[f] = v
				}
			case OpUpdate:
				for _, f := range changedFields(ev.before, ev.after) {
					agentFields[f] = true
					agentVal[f] = ev.after[f]
				}
			}
			continue
		}
		others++
		switch ev.op {
		case OpUpdate:
			for _, f := range changedFields(ev.before, ev.after) {
				laterFields[f] = true
			}
		default:
			laterRow = true
		}
	}
	current := w.current
	st.Original, st.Current = original, current
	drift := false
	if current == nil || lastLogged == nil {
		if (current == nil) != (lastLogged == nil) {
			drift, laterRow = true, true
		}
	} else {
		for _, f := range changedFields(lastLogged, current) {
			// A column the history does not know (added since, or put back by
			// a schema step) says nothing about who changed the row.
			_, a := lastLogged[f]
			_, b := current[f]
			if a && b && !isGenerated(tbl, f) && !(tbl.work != nil && tbl.work.resolved[f] > 0) {
				drift, laterFields[f] = true, true
			}
		}
	}
	if drift {
		st.Flags = append(st.Flags, FlagChangedOutside)
	}
	someoneElse := others > 0 || drift
	r := res[st.Ref]

	switch {
	case !existedBefore && current == nil:
		if !someoneElse {
			return nil, nil // added and removed by the sessions: nothing to do
		}
		st.Kind = StepKeep
		st.Flags = append(st.Flags, FlagDeletedLater)
		st.Note = "Added by the agent and already removed by someone else."
	case !existedBefore:
		if someoneElse && r != ResolveOriginal {
			st.Kind = StepKeep
			st.Flags = append(st.Flags, FlagInsertedThenChanged)
			st.Note = "Added by the agent, then changed by someone else, so it is kept for you to review."
			break
		}
		if v, ok := s.AppendOnly[tbl.Name]; ok {
			if v.Column != "" && tbl.HasColumn(v.Column) {
				st.Kind = StepVoid
				st.Set = Row{v.Column: v.Value}
				st.Note = fmt.Sprintf("Added by the agent; this table only takes new entries, so it is marked void (%s = %s) instead of removed.", v.Column, displayValue(v.Value))
			} else {
				st.Kind = StepKeep
				st.Flags = append(st.Flags, FlagAppendOnly)
				st.Note = "Added by the agent; this table only takes new entries, so nothing is removed. Add a reversing entry if needed."
			}
			break
		}
		st.Kind = StepDelete
		st.Note = "Added by the agent; nobody else changed it."
		if someoneElse {
			st.Note = "Added by the agent and later changed; removed because you chose the original state."
		}
	case current == nil:
		if sessLastDeleted && !someoneElse {
			st.Kind = StepReinsert
			st.Note = "Deleted by the agent; put back as it was."
			break
		}
		if r == ResolveOriginal {
			st.Kind = StepReinsert
			st.Note = "Deleted after the agent's changes; put back as it was before the session because you chose the original state."
			break
		}
		st.Kind = StepKeep
		st.Flags = append(st.Flags, FlagDeletedLater)
		st.Note = "Deleted by someone else after the agent's changes; left deleted."
	case sessLastDeleted:
		st.Kind = StepKeep
		st.Flags = append(st.Flags, FlagRecreatedLater)
		st.Note = "Deleted by the agent and created again by someone else; left as it is."
		if r == ResolveOriginal {
			st.Set = Row{}
			for _, f := range changedFields(current, original) {
				if tbl.HasColumn(f) && !isPK(tbl, f) {
					st.Set[f] = original[f]
				}
			}
			st.Kind = StepConflict
			st.Note = "Created again by someone else; set back to how it was before the session because you chose the original state."
		}
	default:
		// The update path: field by field (merge and three-way conflicts).
		st.Set = Row{}
		conflicts := 0
		fields := make([]string, 0, len(agentFields))
		for f := range agentFields {
			fields = append(fields, f)
		}
		sort.Strings(fields)
		for _, f := range fields {
			if isPK(tbl, f) || !tbl.HasColumn(f) || isGenerated(tbl, f) {
				continue
			}
			orig, cur, ag := original[f], current[f], agentVal[f]
			if valueEqual(orig, cur) {
				continue
			}
			v := FieldView{Field: f, Original: orig, Agent: ag, Current: cur}
			if laterFields[f] || laterRow {
				v.Later = true
				conflicts++
				switch fieldChoice(res, st.Ref, f) {
				case ResolveOriginal:
					v.Choice = "original"
					st.Set[f] = orig
				case ResolveAgent:
					v.Choice = "agent"
					if !valueEqual(ag, cur) {
						st.Set[f] = ag
					}
				default:
					v.Choice = "keep"
				}
			} else {
				v.Choice = "restore"
				st.Set[f] = orig
			}
			st.Fields = append(st.Fields, v)
		}
		if len(st.Fields) == 0 {
			return nil, nil // already back to how it was
		}
		switch {
		case conflicts > 0:
			st.Kind = StepConflict
			st.Note = fmt.Sprintf("Someone else changed %s after the agent; the current value is kept unless you choose otherwise.", plural(conflicts, "field", "fields"))
			if chosen := chosenNote(st.Fields); chosen != "" {
				st.Note = fmt.Sprintf("Someone else changed %s after the agent; %s", plural(conflicts, "field", "fields"), chosen)
			}
		case len(laterFields) > 0 || laterRow:
			st.Kind = StepMerge
			st.Note = "Restores the agent's changes and keeps later changes to other fields."
		default:
			st.Kind = StepRestore
			st.Note = "Changed only by the agent; restored."
		}
	}
	if r == ResolveSkip {
		st.Kind, st.Set, st.Resolution = StepKeep, nil, ResolveSkip
		st.Note = "Left as it is, as you chose."
	} else if r != "" {
		st.Resolution = r
	}
	if st.Kind == StepReinsert && tbl.work != nil {
		// Columns the agent had removed before it deleted the row.
		if err := t.fillSaved(ctx, q, tbl, st); err != nil {
			return nil, err
		}
	}
	finishStep(st)
	return st, nil
}

func (t *Target) fillSaved(ctx context.Context, q queryer, tbl *Table, st *Step) error {
	for _, c := range tbl.work.copies {
		saved, err := t.d.readRow(ctx, q, c, st.Key, false)
		if err != nil {
			return err
		}
		for f, v := range saved {
			if _, ok := st.Original[f]; !ok {
				st.Original = st.Original.Clone()
				st.Original[f] = v
			}
		}
	}
	return nil
}

// finishStep fills Write and Result from Kind and Set.
func finishStep(st *Step) {
	if len(st.Set) == 0 {
		st.Set = nil
	}
	switch st.Kind {
	case StepDelete:
		st.Write, st.Result, st.Set = true, nil, nil
	case StepReinsert:
		st.Write, st.Result, st.Set = true, st.Original.Clone(), nil
	case StepKeep:
		st.Write, st.Result, st.Set = false, st.Current.Clone(), nil
	default:
		st.Write = len(st.Set) > 0
		st.Result = st.Current.Clone()
		for k, v := range st.Set {
			st.Result[k] = v
		}
	}
}

// keepStep turns a step into "leave as it is" with a reason.
func keepStep(st *Step, flag, note string, blocking bool) {
	st.Flags = append(st.Flags, flag)
	st.Kind = StepKeep
	st.Note = note
	st.Blocking = blocking
	finishStep(st)
}

func isPK(t *Table, f string) bool {
	for _, c := range t.PK {
		if c == f {
			return true
		}
	}
	return false
}

func isGenerated(t *Table, f string) bool {
	for _, c := range t.Columns {
		if c.Name == f {
			return c.Generated
		}
	}
	return false
}

// checkPlan checks unique keys and parents for rows put back, parents for
// restored foreign keys, and dependents for rows removed. Each check can
// turn a write into "leave as it is", which can invalidate a check that
// already passed (a row kept because others depend on it still holds its
// unique values), so the checks repeat until no step changes. Steps only
// ever stop writing, so this ends.
func (t *Target) checkPlan(ctx context.Context, q queryer, sc *schemaCache, p *Plan, res map[string]Resolution) error {
	look, err := t.lookAhead(ctx, q, sc, p)
	if err != nil {
		return err
	}
	for {
		before := writeCount(p)
		if err := t.checkPlanOnce(ctx, look, sc, p); err != nil {
			return err
		}
		if writeCount(p) == before {
			return nil
		}
	}
}

func writeCount(p *Plan) int {
	n := 0
	for i := range p.Steps {
		if p.Steps[i].Write {
			n++
		}
	}
	return n
}

// lookAhead asks for everything checkPlanOnce is about to look up.
func (t *Target) lookAhead(ctx context.Context, q queryer, sc *schemaCache, p *Plan) (*finder, error) {
	look := newFinder(t, q)
	var list []want
	for i := range p.Steps {
		s := &p.Steps[i]
		if !s.Write {
			continue
		}
		if s.Kind == StepDelete {
			refs, err := sc.referencing(ctx, s.Table)
			if err != nil {
				return nil, err
			}
			for _, rb := range refs {
				list = append(list, want{rb.Child, rb.FK.Columns, childVals(rb, s)})
			}
			continue
		}
		for _, u := range s.table.Uniques {
			if s.Kind == StepReinsert || anyKey(s.Set, u) {
				list = append(list, want{s.table, u, s.Result})
			}
		}
		for _, fk := range s.table.FKs {
			if s.Kind != StepReinsert && !anyKey(s.Set, fk.Columns) {
				continue
			}
			if parent, err := sc.get(ctx, fk.RefTable); err == nil {
				rc := refColumns(fk, parent)
				list = append(list, want{parent, rc, parentVals(fk, rc, s.Result)})
			}
		}
	}
	return look, look.load(ctx, list)
}

// childVals is what rows that depend on the row of s hold in the key rb.
func childVals(rb refBy, s *Step) Row {
	rc := refColumns(rb.FK, s.table)
	vals := Row{}
	for j, c := range rb.FK.Columns {
		vals[c] = s.Current[rc[j]]
	}
	return vals
}

// parentVals is what the row that row refers to holds in rc.
func parentVals(fk ForeignKey, rc []string, row Row) Row {
	vals := Row{}
	for i, c := range fk.Columns {
		vals[rc[i]] = row[c]
	}
	return vals
}

func (t *Target) checkPlanOnce(ctx context.Context, look *finder, sc *schemaCache, p *Plan) error {
	ix := newPlanIndex(p)
	ix.big = p.big
	keep := func(s *Step, flag, note string, blocking bool) {
		keepStep(s, flag, note, blocking)
		ix.dirty = true
	}
	// Unique keys: rows put back, and rows whose restored fields include a
	// unique column, must not take a value another row holds after the
	// recovery (in the database now, or written by this plan).
	for i := range p.Steps {
		s := &p.Steps[i]
		if !s.Write || s.Result == nil || (s.Kind != StepReinsert && len(s.Set) == 0) {
			continue
		}
		verb := "Cannot put back"
		if s.Kind != StepReinsert {
			verb = "Cannot restore"
		}
		collide := func(otherKey Row, u []string, vals Row) {
			keep(s, FlagUniqueCollision, fmt.Sprintf("%s: %s already uses the same %s (%s). Nothing is written until you resolve it: choose skip for this row, or change the other row.",
				verb, RowRef(s.Table, s.table.PK, otherKey), strings.Join(u, ", "), describeVals(vals, u)), true)
		}
	uniques:
		for _, u := range s.table.Uniques {
			if s.Kind != StepReinsert && !anyKey(s.Set, u) {
				continue
			}
			if anyNil(s.Result, u) {
				continue // NULLs never collide
			}
			found, err := look.find(ctx, s.table, u, s.Result)
			if err != nil {
				return err
			}
			for _, other := range found {
				ok := keyOf(other, s.table.PK)
				if rowsEqual(ok, s.Key) {
					continue // the row itself
				}
				ix.big.pull(keyText(s.Table, ok)) // the order matters now
				o := ix.step(keyText(s.Table, ok))
				if o != nil && o.Write && (o.Result == nil || !valuesEqualOn(o.Result, other, u)) {
					continue // that row is removed or changed by this recovery
				}
				collide(ok, u, other)
				break uniques
			}
			for _, o := range ix.withResult(s.Table, u, s.Result) {
				if o != s && !rowsEqual(o.Key, s.Key) {
					collide(o.Key, u, s.Result)
					break uniques
				}
			}
		}
	}
	// Parents of rows written (put back, or with restored foreign keys).
	for i := range p.Steps {
		s := &p.Steps[i]
		if !s.Write || s.Result == nil {
			continue
		}
		for _, fk := range s.table.FKs {
			if s.Kind != StepReinsert && !anyKey(s.Set, fk.Columns) {
				continue
			}
			parent, err := sc.get(ctx, fk.RefTable)
			if errors.Is(err, errNoTable) {
				keep(s, FlagMissingParent, fmt.Sprintf("Cannot write it: the table it refers to (%s) no longer exists.", displayTable(fk.RefTable)), true)
				break
			}
			if err != nil {
				return err
			}
			ok, err := t.parentPresent(ctx, look, ix, parent, fk, s.Result)
			if err != nil {
				return err
			}
			if !ok {
				rc := refColumns(fk, parent)
				vals := parentVals(fk, rc, s.Result)
				keep(s, FlagMissingParent, fmt.Sprintf("Cannot write it: it refers to %s/%s, which no longer exists and is not being put back.",
					displayTable(parent.Name), describeVals(vals, rc)), true)
				break
			}
		}
	}
	// Rows removed: rows that still depend on them keep them. Repeat until
	// stable, because keeping a child can keep its parent too.
	for changed := true; changed; {
		changed = false
		for i := range p.Steps {
			s := &p.Steps[i]
			if !s.Write || s.Kind != StepDelete {
				continue
			}
			refs, err := sc.referencing(ctx, s.Table)
			if err != nil {
				return err
			}
			blocker := ""
			for _, rb := range refs {
				kids, err := look.find(ctx, rb.Child, rb.FK.Columns, childVals(rb, s))
				if err != nil {
					return err
				}
				for _, kid := range kids {
					if ix.leaves(rb.Child, kid, rb.FK.Columns) {
						continue // removed or re-pointed by this recovery
					}
					blocker = RowRef(rb.Child.Name, rb.Child.PK, keyOf(kid, rb.Child.PK))
					break
				}
				if blocker != "" {
					break
				}
			}
			if blocker != "" {
				keep(s, FlagHasDependents, fmt.Sprintf("Added by the agent, but other rows depend on it (%s), so it is kept for you to review.", blocker), false)
				changed = true
			}
		}
	}
	return nil
}

// parentPresent reports whether the parent row a foreign key points at
// exists after the recovery.
func (t *Target) parentPresent(ctx context.Context, look *finder, ix *planIndex, parent *Table, fk ForeignKey, row Row) (bool, error) {
	if anyNil(row, fk.Columns) {
		return true, nil // NULL refers to nothing
	}
	rc := refColumns(fk, parent)
	vals := parentVals(fk, rc, row)
	if len(ix.withResult(parent.Name, rc, vals)) > 0 || ix.big.brings(parent, rc, vals) {
		return true, nil
	}
	found, err := look.find(ctx, parent, rc, vals)
	if err != nil {
		return false, err
	}
	for _, f := range found {
		if !ix.leaves(parent, f, rc) {
			return true, nil
		}
	}
	return false, nil
}

// planIndex finds steps by row key and by column values of their result.
type planIndex struct {
	p      *Plan
	byKey  map[string]*Step
	byVals map[string]map[string][]*Step
	dirty  bool
	big    *bigWork
}

// leaves reports whether a row no longer holds what it holds now in cols
// once the recovery is done.
func (ix *planIndex) leaves(tbl *Table, row Row, cols []string) bool {
	kt := keyText(tbl.Name, keyOf(row, tbl.PK))
	if o := ix.step(kt); o != nil {
		return o.Write && (o.Result == nil || !valuesEqualOn(o.Result, row, cols))
	}
	return ix.big.leaves(tbl, kt, cols)
}

func newPlanIndex(p *Plan) *planIndex {
	ix := &planIndex{p: p, byKey: map[string]*Step{}, byVals: map[string]map[string][]*Step{}}
	for i := range p.Steps {
		s := &p.Steps[i]
		ix.byKey[keyText(s.Table, s.Key)] = s
	}
	return ix
}

func (ix *planIndex) step(kt string) *Step { return ix.byKey[kt] }

// withResult lists written steps of table whose result has vals in cols.
func (ix *planIndex) withResult(table string, cols []string, vals Row) []*Step {
	if ix.dirty {
		ix.byVals = map[string]map[string][]*Step{}
		ix.dirty = false
	}
	k := table + "\x00" + strings.Join(cols, "\x00")
	m, ok := ix.byVals[k]
	if !ok {
		m = map[string][]*Step{}
		for i := range ix.p.Steps {
			s := &ix.p.Steps[i]
			if s.Table == table && s.Write && s.Result != nil {
				vk := valsKey(s.Result, cols)
				m[vk] = append(m[vk], s)
			}
		}
		ix.byVals[k] = m
	}
	return m[valsKey(vals, cols)]
}

func valsKey(r Row, cols []string) string {
	parts := make([]string, len(cols))
	for i, c := range cols {
		v := r[c]
		if n, ok := v.(json.Number); ok {
			if _, err := n.Int64(); err != nil { // 1.0 and 1 are the same value
				if f, err := n.Float64(); err == nil {
					v = f
					if f == math.Trunc(f) && math.Abs(f) < 1<<53 {
						v = int64(f)
					}
				}
			}
		}
		parts[i] = canonical(v)
	}
	return strings.Join(parts, "\x00")
}

func valuesEqualOn(a, b Row, cols []string) bool {
	if a == nil || b == nil {
		return false
	}
	for _, c := range cols {
		if !valueEqual(a[c], b[c]) {
			return false
		}
	}
	return true
}

func anyNil(r Row, cols []string) bool {
	for _, c := range cols {
		if r[c] == nil {
			return true
		}
	}
	return false
}

func anyKey(r Row, cols []string) bool {
	for _, c := range cols {
		if _, ok := r[c]; ok {
			return true
		}
	}
	return false
}

func describeVals(r Row, cols []string) string {
	parts := make([]string, len(cols))
	for i, c := range cols {
		parts[i] = displayValue(r[c])
	}
	return strings.Join(parts, ",")
}

// orderSteps orders written rows so that every statement is valid when it
// runs (08 B2 step 5): a parent row is put back before rows that refer to
// it, rows stop referring to a row before it is removed, and a row giving
// up a unique value goes before the row that takes it. Without such a
// dependency, rows are put back first (parents first), then updated, then
// removed (children first); ties break by table and key, so the order is
// deterministic.
func orderSteps(p *Plan, sc *schemaCache) {
	rank := tableRanks(sc)
	group := func(s *Step) int {
		switch s.Kind {
		case StepReinsert:
			return 0
		case StepDelete:
			return 2
		}
		return 1
	}
	less := func(a, b *Step) bool {
		if ga, gb := group(a), group(b); ga != gb {
			return ga < gb
		}
		if rank[a.Table] != rank[b.Table] {
			if group(a) == 2 {
				return rank[a.Table] > rank[b.Table]
			}
			return rank[a.Table] < rank[b.Table]
		}
		if a.Table != b.Table {
			return a.Table < b.Table
		}
		return compareKeys(a.Key, b.Key, a.table.PK) < 0
	}
	var w, keep []*Step
	for i := range p.Steps {
		s := &p.Steps[i]
		if s.Write {
			w = append(w, s)
		} else {
			keep = append(keep, s)
		}
	}
	sort.SliceStable(w, func(i, j int) bool { return less(w[i], w[j]) })
	sort.SliceStable(keep, func(i, j int) bool { return less(keep[i], keep[j]) })
	var cycle []*Step
	w, cycle = topoOrder(w, sc)
	// Rows that wait on each other (they swap unique values, or refer to
	// each other) cannot be written one at a time without breaking a
	// constraint, so applying would fail. Say so in the preview instead.
	for _, s := range cycle {
		keepStep(s, FlagWriteCycle, "This row and others swap values that must stay unique, or refer to each other, so they cannot be written one at a time. Nothing is written until you resolve it: choose skip for this row and fix it by hand afterwards.", true)
	}
	out := make([]Step, 0, len(p.Steps))
	for _, group := range [][]*Step{w, keep} {
		for _, s := range group {
			out = append(out, *s)
		}
	}
	for i := range out {
		out[i].Seq = i + 1
	}
	p.Steps = out
}

// topoOrder keeps the given order except where a dependency (see
// orderSteps) needs another. When rows depend on each other in a cycle it
// falls back to that order and returns the rows it had to place early.
func topoOrder(w []*Step, sc *schemaCache) ([]*Step, []*Step) {
	n := len(w)
	if n < 2 {
		return w, nil
	}
	type idxKey struct{ table, cols string }
	cur := map[idxKey]map[string][]int{}
	res := map[idxKey]map[string][]int{}
	lookup := func(m map[idxKey]map[string][]int, useResult bool, table string, cols []string, vals Row) []int {
		k := idxKey{table, strings.Join(cols, "\x00")}
		ix, ok := m[k]
		if !ok {
			ix = map[string][]int{}
			for i, s := range w {
				r := s.Current
				if useResult {
					r = s.Result
				}
				if s.Table == table && r != nil {
					vk := valsKey(r, cols)
					ix[vk] = append(ix[vk], i)
				}
			}
			m[k] = ix
		}
		return ix[valsKey(vals, cols)]
	}
	project := func(r Row, from, to []string) (Row, bool) {
		out := Row{}
		for i, c := range from {
			if r[c] == nil {
				return nil, false
			}
			out[to[i]] = r[c]
		}
		return out, true
	}
	edges := make([][]int, n)
	indeg := make([]int, n)
	seen := map[[2]int]bool{}
	edge := func(before, after int) {
		if before == after || seen[[2]int{before, after}] {
			return
		}
		seen[[2]int{before, after}] = true
		edges[before] = append(edges[before], after)
		indeg[after]++
	}
	// Tables that refer to each table.
	children := map[string][]refBy{}
	for _, t := range sc.tables {
		for _, fk := range t.FKs {
			children[fk.RefTable] = append(children[fk.RefTable], refBy{Child: t, FK: fk})
		}
	}
	for ai, a := range w {
		if a.Result != nil {
			// Parents it refers to must exist first.
			for _, fk := range a.table.FKs {
				parent := sc.tables[fk.RefTable]
				if parent == nil {
					continue
				}
				rc := refColumns(fk, parent)
				vals, ok := project(a.Result, fk.Columns, rc)
				if !ok {
					continue
				}
				for _, bi := range lookup(res, true, fk.RefTable, rc, vals) {
					if b := w[bi]; b.Current == nil || !valuesEqualOn(b.Current, vals, rc) {
						edge(bi, ai)
					}
				}
			}
			// Unique values it takes must be given up first.
			for _, u := range append([][]string{a.table.PK}, a.table.Uniques...) {
				vals, ok := project(a.Result, u, u)
				if !ok {
					continue
				}
				if a.Current != nil && valuesEqualOn(a.Current, vals, u) {
					continue
				}
				for _, bi := range lookup(cur, false, a.Table, u, vals) {
					if b := w[bi]; b.Result == nil || !valuesEqualOn(b.Result, vals, u) {
						edge(bi, ai)
					}
				}
			}
		}
		// Rows that stop referring to it must change before it goes.
		if a.Current != nil {
			for _, rb := range children[a.Table] {
				rc := refColumns(rb.FK, a.table)
				if a.Result != nil && valuesEqualOn(a.Result, a.Current, rc) {
					continue
				}
				vals, ok := project(a.Current, rc, rb.FK.Columns)
				if !ok {
					continue
				}
				for _, ci := range lookup(cur, false, rb.Child.Name, rb.FK.Columns, vals) {
					if c := w[ci]; c.Result == nil || !valuesEqualOn(c.Result, vals, rb.FK.Columns) {
						edge(ci, ai)
					}
				}
			}
		}
	}
	h := &intHeap{}
	for i := 0; i < n; i++ {
		if indeg[i] == 0 {
			heap.Push(h, i)
		}
	}
	done := make([]bool, n)
	out := make([]*Step, 0, n)
	var cycle []*Step
	next := 0
	for len(out) < n {
		var pick int
		if h.Len() > 0 {
			pick = heap.Pop(h).(int)
		} else { // a cycle: take the next row in plain order
			for next < n && done[next] {
				next++
			}
			pick = next
			cycle = append(cycle, w[pick])
		}
		if done[pick] {
			continue
		}
		done[pick] = true
		out = append(out, w[pick])
		for _, a := range edges[pick] {
			indeg[a]--
			if indeg[a] == 0 && !done[a] {
				heap.Push(h, a)
			}
		}
	}
	return out, cycle
}

type intHeap []int

func (h intHeap) Len() int           { return len(h) }
func (h intHeap) Less(i, j int) bool { return h[i] < h[j] }
func (h intHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *intHeap) Push(x any)        { *h = append(*h, x.(int)) }
func (h *intHeap) Pop() any {
	old := *h
	x := old[len(old)-1]
	*h = old[:len(old)-1]
	return x
}

// tableRanks orders tables parents first by their foreign keys.
func tableRanks(sc *schemaCache) map[string]int {
	names := make([]string, 0, len(sc.tables))
	for n := range sc.tables {
		names = append(names, n)
	}
	sort.Strings(names)
	rank := map[string]int{}
	visiting := map[string]bool{}
	var depth func(n string) int
	depth = func(n string) int {
		if r, ok := rank[n]; ok {
			return r
		}
		if visiting[n] {
			return 0
		}
		visiting[n] = true
		d := 0
		if t := sc.tables[n]; t != nil {
			for _, fk := range t.FKs {
				if fk.RefTable == n {
					continue
				}
				if _, ok := sc.tables[fk.RefTable]; ok {
					if x := depth(fk.RefTable) + 1; x > d {
						d = x
					}
				}
			}
		}
		visiting[n] = false
		rank[n] = d
		return d
	}
	for _, n := range names {
		depth(n)
	}
	return rank
}

// compareKeys compares primary keys column by column, numbers numerically.
func compareKeys(a, b Row, pk []string) int {
	for _, c := range pk {
		x, y := a[c], b[c]
		nx, okx := x.(json.Number)
		ny, oky := y.(json.Number)
		if okx && oky {
			fx, _ := nx.Float64()
			fy, _ := ny.Float64()
			if fx != fy {
				if fx < fy {
					return -1
				}
				return 1
			}
			continue
		}
		sx, sy := displayValue(x), displayValue(y)
		if sx != sy {
			if sx < sy {
				return -1
			}
			return 1
		}
	}
	return 0
}

func appendUnique(list []int64, v int64) []int64 {
	if len(list) > 0 && list[len(list)-1] == v {
		return list
	}
	return append(list, v)
}

func uniqSorted(in []string) []string {
	set := map[string]bool{}
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s != "" && !set[s] {
			set[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}
