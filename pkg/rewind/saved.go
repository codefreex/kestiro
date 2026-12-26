// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Undoing schema changes (GAP-078, REC-018).
//
// Before a DROP, ALTER or large TRUNCATE runs, Kestiro saves the table: its
// complete definition and, when the statement can lose values, a copy of
// every row. On PostgreSQL an event trigger does this inside the same
// transaction; on MySQL and MariaDB the Guard database proxy does it just
// before it lets the statement through.
//
// A recovery brings the table back first and then handles the rows one by
// one as usual: rows and values that exist now win over the saved ones, so
// what people did after the statement stays.

// TableDef is the complete definition of a saved table.
type TableDef struct {
	OID             int64          `json:"oid,omitempty"`
	Schema          string         `json:"schema"`
	Name            string         `json:"name"`
	Kind            string         `json:"kind,omitempty"` // r or p (partitioned)
	Unlogged        bool           `json:"unlogged,omitempty"`
	Owner           string         `json:"owner,omitempty"`
	Options         []string       `json:"options,omitempty"`
	Comment         string         `json:"comment,omitempty"`
	RLS             bool           `json:"rls,omitempty"`
	ForceRLS        bool           `json:"force_rls,omitempty"`
	ReplicaIdentity string         `json:"replica_identity,omitempty"`
	ReplicaIndex    string         `json:"replica_index,omitempty"`
	PartitionKey    string         `json:"partition_key,omitempty"`
	PartitionOf     string         `json:"partition_of,omitempty"`
	PartitionBound  string         `json:"partition_bound,omitempty"`
	Partitions      []PartitionDef `json:"partitions,omitempty"`
	Inherited       bool           `json:"inherited,omitempty"`
	Columns         []ColumnDef    `json:"columns"`
	Constraints     []ObjectDef    `json:"constraints,omitempty"`
	Indexes         []ObjectDef    `json:"indexes,omitempty"`
	Triggers        []ObjectDef    `json:"triggers,omitempty"`
	Policies        []PolicyDef    `json:"policies,omitempty"`
	Grants          []GrantDef     `json:"grants,omitempty"`
	Inbound         []InboundDef   `json:"inbound,omitempty"`
	Views           []ViewDef      `json:"views,omitempty"`
	Sequences       []SequenceDef  `json:"sequences,omitempty"`
	// Create is the server's own CREATE TABLE text (MySQL and MariaDB).
	Create string `json:"create,omitempty"`
}

// ColumnDef is one column of a saved table.
type ColumnDef struct {
	Name      string `json:"name"`
	Num       int    `json:"num,omitempty"`
	Type      string `json:"type"`
	NotNull   bool   `json:"not_null,omitempty"`
	Default   string `json:"default,omitempty"`
	Generated string `json:"generated,omitempty"` // s (stored) or v (virtual)
	Expr      string `json:"expr,omitempty"`
	Identity  string `json:"identity,omitempty"` // a (always) or d (by default)
	Collation string `json:"collation,omitempty"`
	Comment   string `json:"comment,omitempty"`
	ACL       string `json:"acl,omitempty"`
	// Def is the column's own line of CREATE TABLE (MySQL and MariaDB).
	Def string `json:"def,omitempty"`
}

// ObjectDef is a constraint, index or trigger.
type ObjectDef struct {
	Name     string   `json:"name"`
	Kind     string   `json:"kind,omitempty"` // constraints: p, u, x, c or f
	Def      string   `json:"def"`
	Cols     []string `json:"cols,omitempty"`
	RefTable string   `json:"ref_table,omitempty"`
	RefCols  []string `json:"ref_cols,omitempty"`
	Comment  string   `json:"comment,omitempty"`
	Enabled  string   `json:"enabled,omitempty"`
}

// PartitionDef is one partition.
type PartitionDef struct {
	Name   string `json:"name"`
	Bound  string `json:"bound"`
	Key    string `json:"key,omitempty"`
	Parent string `json:"parent"`
}

// PolicyDef is one row security policy.
type PolicyDef struct {
	Name       string   `json:"name"`
	Permissive bool     `json:"permissive"`
	Cmd        string   `json:"cmd"`
	Roles      []string `json:"roles"`
	Using      string   `json:"using,omitempty"`
	Check      string   `json:"check,omitempty"`
}

// GrantDef is one granted privilege.
type GrantDef struct {
	To        string `json:"to"`
	Privilege string `json:"privilege"`
	Grantable bool   `json:"grantable,omitempty"`
}

// InboundDef is a foreign key of another table that points at this one.
type InboundDef struct {
	Table string `json:"table"`
	Name  string `json:"name"`
	Def   string `json:"def"`
}

// ViewDef is a view built on the table, which DROP ... CASCADE removes.
type ViewDef struct {
	Name         string     `json:"name"`
	Materialized bool       `json:"materialized,omitempty"`
	Def          string     `json:"def"`
	Owner        string     `json:"owner,omitempty"`
	Options      []string   `json:"options,omitempty"`
	Comment      string     `json:"comment,omitempty"`
	Indexes      []string   `json:"indexes,omitempty"`
	Grants       []GrantDef `json:"grants,omitempty"`
}

// SequenceDef is a sequence that belongs to a column.
type SequenceDef struct {
	Column    string      `json:"column"`
	Name      string      `json:"name"`
	Identity  bool        `json:"identity,omitempty"`
	Type      string      `json:"type"`
	Start     json.Number `json:"start"`
	Increment json.Number `json:"increment"`
	Max       json.Number `json:"max"`
	Min       json.Number `json:"min"`
	Cache     json.Number `json:"cache"`
	Cycle     bool        `json:"cycle,omitempty"`
	Last      json.Number `json:"last"`
	Called    bool        `json:"called"`
}

func decodeDef(s string) (*TableDef, error) {
	if strings.TrimSpace(s) == "" || s == "null" {
		return nil, nil
	}
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()
	var d TableDef
	if err := dec.Decode(&d); err != nil {
		return nil, fmt.Errorf("read the saved table definition: %w", err)
	}
	return &d, nil
}

// column finds a column by name.
func (d *TableDef) column(name string) *ColumnDef {
	for i := range d.Columns {
		if d.Columns[i].Name == name {
			return &d.Columns[i]
		}
	}
	return nil
}

func (d *TableDef) pk() []string {
	for _, c := range d.Constraints {
		if c.Kind == "p" {
			return c.Cols
		}
	}
	return nil
}

// stored is the table's name in Kestiro's records.
func (d *TableDef) stored() string {
	if d.Schema == "" {
		return d.Name
	}
	return d.Schema + "." + d.Name
}

// table turns a definition into the shape the row planner works with.
func (d *TableDef) table() *Table {
	t := &Table{Name: d.stored(), PK: d.pk()}
	for _, c := range d.Columns {
		t.Columns = append(t.Columns, Column{Name: c.Name, Type: c.Type, NotNull: c.NotNull, Generated: c.Generated != ""})
	}
	for _, c := range d.Constraints {
		switch c.Kind {
		case "u":
			t.Uniques = append(t.Uniques, c.Cols)
		case "f":
			t.FKs = append(t.FKs, ForeignKey{Columns: c.Cols, RefTable: c.RefTable, RefColumns: c.RefCols})
		}
	}
	for _, i := range d.Indexes {
		if len(i.Cols) > 0 {
			t.Uniques = append(t.Uniques, i.Cols)
		}
	}
	return t
}

// shape is a fingerprint of everything a person would call the table's
// definition. Object ids, sequence positions, owners and grants are left
// out: they do not change what the table is.
func (d *TableDef) shape() string {
	if d == nil {
		return "absent"
	}
	c := *d
	c.OID, c.Owner, c.Grants, c.Views, c.Inbound, c.Sequences = 0, "", nil, nil, nil, nil
	c.Columns = append([]ColumnDef(nil), d.Columns...)
	for i := range c.Columns {
		c.Columns[i].Num, c.Columns[i].ACL = 0, ""
	}
	b, _ := json.Marshal(c)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// SavedTable is a table kept before it was changed.
type SavedTable struct {
	ID         int64
	Reason     string // schema_change or recovery
	EventID    int64
	RecoveryID string
	Table      string
	Tag        string
	SessionID  string
	Actor      Actor
	Def        *TableDef // nil: the table did not exist
	Copy       string    // table holding the rows, empty when none were copied
	Rows       int64
	LastChange int64 // change history id at the time of saving
	At         time.Time
	// After is the table's name and fingerprint after the recovery that
	// saved it, so an undo notices later changes.
	After savedAfter
}

type savedAfter struct {
	Table       string `json:"table"`
	Fingerprint string `json:"fingerprint,omitempty"`
	// Columns maps old to new names of columns the statement renamed.
	Columns map[string]string `json:"columns,omitempty"`
}

const savedCols = `id, reason, event_id, recovery_id, table_name, tag, session_id, actor, definition, copy_table, saved_rows, last_change, at, after_state`

// savedTables lists saved tables, oldest first.
func (t *Target) savedTables(ctx context.Context, q queryer, where string, args ...any) ([]SavedTable, error) {
	cols := savedCols
	if t.Engine == Postgres {
		cols = strings.Replace(cols, "definition", "definition::text", 1)
	}
	rows, err := q.QueryContext(ctx, t.d.rebind(`SELECT `+cols+` FROM kestiro_saved WHERE `+where+` ORDER BY id`), args...)
	if err != nil {
		if isMissingTable(err) {
			return nil, nil // history set up before tables were saved
		}
		return nil, fmt.Errorf("read saved tables: %w", err)
	}
	defer rows.Close()
	var out []SavedTable
	for rows.Next() {
		var s SavedTable
		var ev, n sql.NullInt64
		var rec, sid, actor, def, cp, after sql.NullString
		var at any
		if err := rows.Scan(&s.ID, &s.Reason, &ev, &rec, &s.Table, &s.Tag, &sid, &actor, &def, &cp, &n, &s.LastChange, &at, &after); err != nil {
			return nil, err
		}
		if s.Def, err = decodeDef(def.String); err != nil {
			return nil, err
		}
		s.EventID, s.Rows, s.RecoveryID, s.SessionID, s.Actor, s.Copy = ev.Int64, n.Int64, rec.String, sid.String, Actor(actor.String), cp.String
		s.At = scanTime(at)
		if after.String != "" {
			if err := json.Unmarshal([]byte(after.String), &s.After); err != nil {
				return nil, fmt.Errorf("read a saved table: %w", err)
			}
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// SchemaStepKind says how a table comes back.
type SchemaStepKind string

const (
	SchemaRecreate SchemaStepKind = "recreate" // the table is gone: create it again with its rows
	SchemaAlter    SchemaStepKind = "alter"    // the table changed shape: change it back
	SchemaRefill   SchemaStepKind = "refill"   // the rows are gone: put them back
	SchemaKeep     SchemaStepKind = "keep"     // leave it (flagged for review)
)

// Label is the customer-facing name.
func (k SchemaStepKind) Label() string {
	switch k {
	case SchemaRecreate:
		return "Create the table again"
	case SchemaAlter:
		return "Change the table back"
	case SchemaRefill:
		return "Put the rows back"
	case SchemaKeep:
		return "Leave as it is"
	}
	return string(k)
}

// SchemaStep brings one table back before the rows are handled.
type SchemaStep struct {
	Table string         `json:"table"`
	Ref   string         `json:"ref"` // the name to use with a choice
	Kind  SchemaStepKind `json:"kind"`
	Write bool           `json:"write"`
	// Cause is the kind of statement that made this necessary, and
	// Statement its text.
	Cause     string    `json:"cause"`
	Statement string    `json:"statement,omitempty"`
	At        time.Time `json:"at"`
	// Actions say in plain words what happens to the table.
	Actions []string `json:"actions,omitempty"`
	// Kept lists what stays as it is now, and why.
	Kept       []string   `json:"kept,omitempty"`
	RowsBack   int64      `json:"rows_back"`
	Blocking   bool       `json:"blocking,omitempty"`
	Note       string     `json:"note"`
	Resolution Resolution `json:"resolution,omitempty"`
	// Fingerprint changes when the table's definition changes, so an
	// approved plan never runs against another table shape.
	Fingerprint string `json:"fingerprint"`

	work *restoreWork
}

// OffersOriginal is true for a blocked table that somebody can still put
// back as a whole, by choosing original.
func (s *SchemaStep) OffersOriginal() bool {
	return s.Blocking && s.Resolution != ResolveOriginal && strings.Contains(strings.ToLower(s.Note), "choose original")
}

// restoreStmt is one statement of a schema step. Phases run across all
// tables: 1 create and fill, 2 keys and indexes, then the rows are handled,
// then 3 foreign keys, triggers, views and rights.
type restoreStmt struct {
	SQL   string
	Phase int
	// Fill marks the statement that writes the rows.
	Fill bool
	// Optional statements may fail without failing the recovery; the
	// reason is reported (for example a role that no longer exists).
	Optional string
	// Once skips the statement when another one with the same key ran.
	Once string
}

// restoreWork is what a schema step does, built by the engine.
type restoreWork struct {
	name  string    // stored name after the step
	have  string    // the table's name now ("" when it is gone)
	want  *TableDef // the definition after the step
	stmts []restoreStmt
	// rows says that the step replaces rows, so the table as it is now is
	// copied for the undo.
	rows bool
	// virtual reads the table as it will be after the step.
	virtual *Table
	// resolved maps a column whose values come from the saved copy to the
	// change history id at saving time: later changes of the sessions to
	// that column are already undone by the step.
	resolved map[string]int64
	expect   int64 // rows the fill must write, -1 when unknown
	// since is the change history id when the first change to the table was
	// saved; renames maps column names used after it to the wanted ones.
	since   int64
	renames map[string]string
	copies  []*Table // saved copies the resolved columns are read from
	// names are the names the table had since the first change.
	names []string

	// For engines that swap tables: the definition now, where the rows of
	// the new table come from, and a finished table to use instead.
	haveDef *TableDef
	fills   []myFill
	take    string
	mark    int64 // change history id when the undo checked the table
}

// image translates a recorded row to the definition the table goes back
// to: renamed columns get their old names, and what a session wrote to a
// column that the step already puts back is left out.
func (w *restoreWork) image(r Row, id int64, sess bool) Row {
	if r == nil || w == nil || id <= w.since {
		return r
	}
	out := Row{}
	for k, v := range r {
		if to, ok := w.renames[k]; ok {
			k = to
		}
		if at, ok := w.resolved[k]; ok && sess && id > at {
			continue
		}
		out[k] = v
	}
	return out
}

// schemaEngine is what a dialect needs to undo schema changes.
type schemaEngine interface {
	// tableDef describes a table; nil when it does not exist.
	tableDef(ctx context.Context, q queryer, name string) (*TableDef, error)
	// currentName finds the table a saved definition describes: under its
	// old name, or under a new one after a rename. fresh reports that the
	// name exists but is another table (created again).
	currentName(ctx context.Context, q queryer, s SavedTable) (name string, fresh bool, err error)
	// lockTables keeps everyone else out until the transaction ends.
	lockTables(ctx context.Context, q queryer, names []string) error
	fingerprint(ctx context.Context, q queryer, name string) (string, error)
	saveTable(ctx context.Context, q queryer, name, reason, tag string, event int64, recovery string, rows bool) (int64, error)
	// buildRestore fills in how the table comes back.
	buildRestore(ctx context.Context, q queryer, r *restoreRequest) (*restoreResult, error)
	// runRestore runs the statements of one phase.
	runRestore(ctx context.Context, q queryer, w *restoreWork, phase int, done map[string]bool) (rows int64, notes []string, err error)
	// checkRestore compares the table with what the step promised.
	checkRestore(ctx context.Context, q queryer, w *restoreWork) ([]string, error)
}

// restoreRequest asks for a table to be brought back.
type restoreRequest struct {
	Name     string       // stored name to bring back
	Want     *TableDef    // definition to go back to
	Have     *TableDef    // definition now, nil when the table is gone
	HaveName string       // its name now
	Fresh    bool         // the name now belongs to a table created again
	Saved    []SavedTable // what was saved, oldest first
	Sessions []string     // whose changes are undone
	// Replace puts the saved state back as a whole and drops later changes
	// (the owner's choice "original", and the undo of a recovery).
	Replace bool
	Names   []string // names the table had since the first change

	nums map[int]int // column numbers after rebuilds (PostgreSQL)
}

// restoreResult is the engine's answer.
type restoreResult struct {
	Kind     SchemaStepKind
	Work     *restoreWork
	Actions  []string
	Kept     []string
	RowsBack int64
	Blocking string
}

// ErrNoSaved means a table could not be saved before a schema change.
var ErrNoSaved = errors.New("Kestiro could not save the table before the change")

// planSchema plans how the tables the sessions dropped, altered or emptied
// come back. It returns the work per table (whose virtual tables the row
// planner reads) and, for small tables that somebody created again, the
// saved rows as deletes, so each row is handled on its own.
func (t *Target) planSchema(ctx context.Context, q queryer, p *Plan, sessions []string, in *scope, res map[string]Resolution) (map[string]*restoreWork, []Change, error) {
	se, ok := t.d.(schemaEngine)
	if !ok {
		return nil, nil, nil
	}
	var gone []Change
	args := make([]any, len(sessions))
	for i, s := range sessions {
		args[i] = s
	}
	mine, err := t.savedTables(ctx, q, `reason = 'schema_change' AND session_id IN (`+marks(len(sessions))+`)`, args...)
	if err != nil {
		return nil, nil, err
	}
	mine = slices.DeleteFunc(mine, func(s SavedTable) bool { return !in.event(s.SessionID, s.EventID) })
	if len(mine) == 0 {
		return nil, nil, nil
	}
	events := map[int64]DDLEvent{}
	evs, err := t.scopeEvents(ctx, q, sessions, in, 10000)
	if err != nil {
		return nil, nil, err
	}
	for _, e := range evs {
		events[e.ID] = e
	}
	// Group what was saved by table. PostgreSQL knows a table by its id
	// even after a rename; elsewhere the name decides.
	type group struct {
		saved []SavedTable
		names []string
	}
	var groups []*group
	byKey := map[string]*group{}
	for _, s := range mine {
		if s.Def == nil {
			continue
		}
		k := "name:" + s.Table
		if s.Def.OID != 0 {
			k = fmt.Sprintf("oid:%d", s.Def.OID)
		}
		g := byKey[k]
		if g == nil {
			g = &group{}
			byKey[k] = g
			groups = append(groups, g)
		}
		g.saved = append(g.saved, s)
		if !slices.Contains(g.names, s.Table) {
			g.names = append(g.names, s.Table)
		}
		if s.Def.OID == 0 { // the next statement knows the table by its new name
			switch {
			case s.Tag == "DROP TABLE":
				delete(byKey, k)
			case s.After.Table != "" && s.After.Table != s.Table:
				delete(byKey, k)
				byKey["name:"+s.After.Table] = g
			}
		}
	}
	others, err := t.savedTables(ctx, q, `reason = 'schema_change' AND id > ?`, mine[0].ID)
	if err != nil {
		return nil, nil, err
	}
	works := map[string]*restoreWork{}
	for _, g := range groups {
		first := g.saved[0]
		if first.Def.PartitionOf != "" && first.Tag == "DROP SCHEMA" {
			continue
		}
		st := SchemaStep{Table: first.Table, Ref: displayTable(first.Table), Cause: first.Tag, At: first.At}
		if e, ok := events[first.EventID]; ok {
			st.Statement = e.Statement
		}
		haveName, fresh, err := se.currentName(ctx, q, first)
		if err != nil {
			return nil, nil, err
		}
		var have *TableDef
		if haveName != "" {
			if have, err = se.tableDef(ctx, q, haveName); err != nil {
				return nil, nil, err
			}
			if have == nil {
				haveName = ""
			}
		}
		if have != nil && !fresh && strings.HasPrefix(first.Tag, "DROP") {
			// Several statements sent at once save every table they name
			// before the first one runs; a later one changed this table.
			for _, s := range g.saved {
				if s.Tag != first.Tag {
					st.Cause = s.Tag
					break
				}
			}
		}
		if works[first.Table] != nil {
			p.CannotUndo = append(p.CannotUndo, fmt.Sprintf("Table %s was removed and created again by the session, and changed once more after that (%s at %s). The table goes back to what it was before all of this.",
				st.Ref, first.Tag, first.At.Format("2 Jan 2006 15:04 UTC")))
			continue
		}
		if haveName != "" && !slices.Contains(g.names, haveName) {
			g.names = append(g.names, haveName)
		}
		h := sha256.Sum256([]byte(first.Def.shape() + "\x00" + have.shape() + "\x00" + haveName))
		st.Fingerprint = hex.EncodeToString(h[:12])
		r := res[st.Ref]
		// The agent itself dropped the table and made a new one: the table
		// goes back as a whole, unless somebody else uses the new one.
		again := false
		if fresh && r == "" {
			if again, err = t.madeAgain(ctx, q, first, g.names, evs, in); err != nil {
				return nil, nil, err
			}
		}
		if fresh && !again && r != ResolveOriginal && r != ResolveSkip && r != ResolveKeep {
			if c := lastCopy(g.saved); c.Copy != "" && c.Rows <= truncateRowLimit && len(have.pk()) > 0 && slices.Equal(have.pk(), c.Def.pk()) {
				rows, err := t.savedAsDeletes(ctx, q, c, sessions[0])
				if err != nil {
					return nil, nil, err
				}
				gone = append(gone, rows...)
				p.CannotUndo = append(p.CannotUndo, fmt.Sprintf("Table %s was removed by the session (%s at %s) and created again since. Its new definition stays as it is; the saved rows are put back one by one.",
					st.Ref, first.Tag, first.At.Format("2 Jan 2006 15:04 UTC")))
				continue
			}
		}
		req := &restoreRequest{Name: first.Table, Want: first.Def, Have: have, HaveName: haveName, Fresh: fresh,
			Saved: g.saved, Sessions: sessions, Replace: r == ResolveOriginal || again, Names: g.names}
		out, err := se.buildRestore(ctx, q, req)
		if err != nil {
			return nil, nil, err
		}
		if out == nil {
			continue // the table is already how it was
		}
		st.Kind, st.Actions, st.Kept, st.RowsBack, st.work = out.Kind, out.Actions, out.Kept, out.RowsBack, out.Work
		laterBy := ""
		for _, o := range others {
			mineToo := slices.Contains(g.names, o.Table)
			if first.Def.OID != 0 {
				mineToo = o.Def != nil && o.Def.OID == first.Def.OID
			}
			if o.ID > first.ID && mineToo && !in.in[o.SessionID] && !strings.HasPrefix(o.SessionID, "rec_") {
				laterBy = o.Tag
			}
		}
		if laterBy != "" {
			// Who added what cannot be told apart from here.
			for i, a := range st.Actions {
				st.Actions[i] = strings.TrimSuffix(a, ", which the agent added") + map[bool]string{true: ", added since"}[strings.HasSuffix(a, ", which the agent added")]
			}
		}
		switch {
		case r == ResolveSkip || r == ResolveKeep:
			st.Kind, st.Resolution, st.Note, st.work = SchemaKeep, r, "Left as it is, as you chose.", nil
			st.Actions, st.RowsBack = nil, 0
		case out.Blocking != "" && r != ResolveOriginal:
			st.Blocking, st.Note = true, out.Blocking
		case out.Blocking != "":
			st.Blocking, st.Resolution, st.Note = true, r, out.Blocking
		case laterBy != "" && r != ResolveOriginal:
			st.Blocking = true
			st.Note = fmt.Sprintf("Someone else changed this table's definition afterwards (%s), and going back would undo that too. Choose original to go back anyway, or skip to leave the table as it is.", laterBy)
		default:
			st.Write, st.Resolution = true, r
			st.Note = schemaNote(st.Kind, st.Cause, fresh)
			if again {
				st.Note = "Removed by the agent and created again with another definition. The table goes back to what it was, with every row it held at that moment."
			}
		}
		if st.Blocking {
			st.work = nil
			p.Blocked = true
			p.BlockReasons = append(p.BlockReasons, st.Ref+": "+st.Note)
		}
		if st.Write {
			st.work.since, st.work.names = first.LastChange, g.names
			st.work.virtual.work = st.work
			works[first.Table] = st.work
		}
		p.Schema = append(p.Schema, st)
	}
	sort.SliceStable(p.Schema, func(i, j int) bool { return p.Schema[i].Table < p.Schema[j].Table })
	return works, gone, nil
}

var replacesTable = regexp.MustCompile(`(?i)\bcreate\s+or\s+replace\s+table\b`)

// madeAgain reports whether the sessions created a table again that they
// had dropped, and nobody else changed rows in the new one.
func (t *Target) madeAgain(ctx context.Context, q queryer, first SavedTable, names []string, events []DDLEvent, in *scope) (bool, error) {
	bare := first.Def.Name
	named := regexp.MustCompile(`(?i)(^|[^a-z0-9_$])` + regexp.QuoteMeta(bare) + `($|[^a-z0-9_$])`)
	made := false
	for _, e := range events {
		switch {
		case !in.in[e.SessionID]:
		case e.ID == first.EventID && replacesTable.MatchString(e.Statement),
			e.ID > first.EventID && (strings.HasPrefix(e.Tag, "CREATE TABLE") || e.Tag == "SELECT INTO") && named.MatchString(e.Statement):
			made = true
		}
	}
	if !made {
		return false, nil
	}
	list, err := t.changes(ctx, q, ChangeFilter{Tables: names, FromID: first.LastChange + 1})
	if err != nil {
		return false, err
	}
	for _, c := range list {
		if !in.in[c.SessionID] {
			return false, nil
		}
	}
	return true, nil
}

func schemaNote(k SchemaStepKind, cause string, fresh bool) string {
	switch k {
	case SchemaRecreate:
		return "Removed by the agent (" + cause + "). The table comes back with its definition, keys, indexes, rights and every row it held at that moment."
	case SchemaAlter:
		return "Changed by the agent (" + cause + "). The definition goes back to what it was; rows and values people changed since stay."
	case SchemaRefill:
		if fresh {
			return "The table was created again after " + cause + ". Its new definition stays; saved rows that are not in it are put back."
		}
		return "Emptied by the agent (" + cause + "). Saved rows that are not in the table are put back; rows added since stay."
	}
	return ""
}

// savedAsDeletes reads a saved copy as rows the session deleted.
func (t *Target) savedAsDeletes(ctx context.Context, q queryer, s SavedTable, session string) ([]Change, error) {
	src := s.Def.table()
	src.source = t.d.quote(s.Copy)
	rows, err := t.d.allRows(ctx, q, src)
	if err != nil {
		return nil, err
	}
	out := make([]Change, 0, len(rows))
	for _, r := range rows {
		out = append(out, Change{ID: s.LastChange, Table: s.Table, Op: OpDelete, Key: keyOf(r, src.PK), Before: r, SessionID: session, Actor: ActorAgent, CommittedAt: s.At, saved: true})
	}
	return out, nil
}

// works lists the schema steps that change something.
func (p *Plan) works() []*restoreWork {
	var out []*restoreWork
	for i := range p.Schema {
		if s := &p.Schema[i]; s.Write && s.work != nil {
			out = append(out, s.work)
		}
	}
	return out
}

// saveForUndo keeps every table as it is now, so the recovery itself can be
// undone.
func (t *Target) saveForUndo(ctx context.Context, q queryer, se schemaEngine, p *Plan, recoveryID string) error {
	for i := range p.Schema {
		w := p.Schema[i].work
		if !p.Schema[i].Write || w == nil {
			continue
		}
		if w.have != "" {
			if _, err := se.saveTable(ctx, q, w.have, "recovery", p.Schema[i].Cause, 0, recoveryID, w.rows); err != nil {
				return fmt.Errorf("save %s before the recovery: %w", displayTable(w.have), err)
			}
			continue
		}
		if _, err := q.ExecContext(ctx, t.d.rebind(`INSERT INTO kestiro_saved(reason, recovery_id, table_name, tag, session_id, actor, last_change, at)
			VALUES ('recovery', ?, ?, ?, ?, 'system', (SELECT COALESCE(MAX(id), 0) FROM kestiro_changes), ?)`),
			recoveryID, w.name, p.Schema[i].Cause, recoveryID, t.d.timeArg(t.now())); err != nil {
			return fmt.Errorf("record that %s did not exist: %w", displayTable(w.name), err)
		}
	}
	return nil
}

// schemaRun carries what has been done across the phases of a recovery.
type schemaRun struct {
	se     schemaEngine
	id     string // of the recovery
	undo   bool
	swap   *swapped // set once tables were swapped (MySQL and MariaDB)
	works  []*restoreWork
	done   map[string]bool
	notes  []string
	failed []string
}

func (t *Target) newSchemaRun(works []*restoreWork, id string, undo bool) *schemaRun {
	se, _ := t.d.(schemaEngine)
	return &schemaRun{se: se, id: id, undo: undo, works: works, done: map[string]bool{}}
}

func (r *schemaRun) phase(ctx context.Context, q queryer, phase int) error {
	for _, w := range r.works {
		rows, notes, err := r.se.runRestore(ctx, q, w, phase, r.done)
		r.notes = append(r.notes, notes...)
		if err != nil {
			r.failed = append(r.failed, fmt.Sprintf("%s: %v", displayTable(w.name), err))
			return nil
		}
		if phase == 1 && w.expect >= 0 && rows != w.expect {
			r.failed = append(r.failed, fmt.Sprintf("%s: expected to put back %d rows but wrote %d", displayTable(w.name), w.expect, rows))
			return nil
		}
	}
	return nil
}

// before brings the tables and their rows back, and records changes to
// them again.
func (r *schemaRun) before(ctx context.Context, t *Target, q queryer) error {
	if sw, ok := r.se.(swapEngine); ok {
		if len(r.works) == 0 {
			return nil
		}
		s, err := sw.swapTables(ctx, t, q, r.works, r.id, r.undo)
		if err != nil {
			if t.d.busy(err) {
				return err
			}
			r.failed = append(r.failed, err.Error())
			return nil
		}
		r.swap, r.notes = s, append(r.notes, s.notes...)
		return nil
	}
	for phase := 1; phase <= 2 && len(r.failed) == 0; phase++ {
		if err := r.phase(ctx, q, phase); err != nil {
			return err
		}
	}
	if len(r.failed) > 0 || len(r.works) == 0 {
		return nil
	}
	tr, err := t.tracked(ctx, q)
	if err != nil {
		return err
	}
	tracked := map[string]bool{}
	for _, x := range tr {
		tracked[x.Table] = true
	}
	for _, w := range r.works {
		if !tracked[w.name] || w.want == nil {
			continue
		}
		tbl, err := t.d.describe(ctx, q, w.name)
		if err != nil {
			return err
		}
		if len(tbl.PK) == 0 {
			continue
		}
		if err := t.d.installTable(ctx, q, tbl); err != nil {
			return err
		}
	}
	return nil
}

// after adds foreign keys, triggers, views and rights, and compares every
// table with what the plan promised.
func (r *schemaRun) after(ctx context.Context, q queryer) error {
	if err := r.phase(ctx, q, 3); err != nil || len(r.failed) > 0 {
		return err
	}
	// An undo puts back what was there, also rows that already pointed at
	// nothing because the agent had turned the check off.
	if sw, ok := r.se.(swapEngine); ok && !r.undo {
		bad, err := sw.orphans(ctx, q, r.works)
		if err != nil {
			return err
		}
		r.failed = append(r.failed, bad...)
	}
	for _, w := range r.works {
		bad, err := r.se.checkRestore(ctx, q, w)
		if err != nil {
			return err
		}
		for _, b := range bad {
			r.failed = append(r.failed, displayTable(w.name)+": "+b)
		}
	}
	return nil
}

// markAfter remembers what the tables look like after the recovery.
func (t *Target) markAfter(ctx context.Context, q queryer, r *schemaRun, recoveryID string) error {
	for _, w := range r.works {
		fp, err := r.se.fingerprint(ctx, q, w.name)
		if err != nil {
			return err
		}
		b, _ := json.Marshal(savedAfter{Table: w.name, Fingerprint: fp})
		before := w.have
		if before == "" {
			before = w.name
		}
		if _, err := q.ExecContext(ctx, t.d.rebind(`UPDATE kestiro_saved SET after_state = ? WHERE recovery_id = ? AND table_name = ?`), string(b), recoveryID, before); err != nil {
			return fmt.Errorf("record the recovered table: %w", err)
		}
	}
	return nil
}

// undoSchema plans putting the tables back to how they were before the
// recovery. changed lists tables that changed since; replaced names tables
// whose rows come back as a whole.
func (t *Target) undoSchema(ctx context.Context, q queryer, recoveryID string) (run *schemaRun, replaced map[string]bool, changed []string, err error) {
	replaced = map[string]bool{}
	run = t.newSchemaRun(nil, recoveryID, true)
	if run.se == nil {
		return run, replaced, nil, nil
	}
	saved, err := t.savedTables(ctx, q, `reason = 'recovery' AND recovery_id = ?`, recoveryID)
	if err != nil || len(saved) == 0 {
		return run, replaced, nil, err
	}
	var names []string
	for _, s := range saved {
		names = append(names, s.After.Table)
	}
	if err := run.se.lockTables(ctx, q, names); err != nil {
		if isMissingTable(err) {
			return run, replaced, []string{"a table was removed"}, nil
		}
		return nil, nil, nil, err
	}
	var mark int64
	if err := q.QueryRowContext(ctx, `SELECT COALESCE(MAX(id), 0) FROM kestiro_changes`).Scan(&mark); err != nil {
		return nil, nil, nil, err
	}
	for i := len(saved) - 1; i >= 0; i-- {
		s := saved[i]
		fp, err := run.se.fingerprint(ctx, q, s.After.Table)
		if err != nil {
			return nil, nil, nil, err
		}
		if fp != s.After.Fingerprint {
			changed = append(changed, displayTable(s.After.Table))
			continue
		}
		have, err := run.se.tableDef(ctx, q, s.After.Table)
		if err != nil {
			return nil, nil, nil, err
		}
		if s.Def == nil || s.Copy != "" {
			replaced[s.After.Table] = true
		}
		out, err := run.se.buildRestore(ctx, q, &restoreRequest{Name: s.Table, Want: s.Def, Have: have, HaveName: s.After.Table,
			Saved: []SavedTable{s}, Sessions: []string{recoveryID}, Replace: true, Names: []string{s.Table}})
		if err != nil {
			return nil, nil, nil, err
		}
		if out == nil {
			continue
		}
		if out.Blocking != "" {
			return nil, nil, nil, fmt.Errorf("undo %s: %s", displayTable(s.Table), out.Blocking)
		}
		if _, ok := run.se.(swapEngine); ok && s.Def != nil {
			out.Work.take = s.Copy // the earlier table itself, kept aside
		}
		out.Work.mark = mark
		run.works = append(run.works, out.Work)
	}
	return run, replaced, changed, nil
}

// dropSavedCopies removes the copies of saved tables that match where.
func (t *Target) dropSavedCopies(ctx context.Context, q queryer, where string, args ...any) (int64, error) {
	saved, err := t.savedTables(ctx, q, where, args...)
	if err != nil {
		return 0, err
	}
	var n int64
	for _, s := range saved {
		if s.Copy != "" {
			if _, err := q.ExecContext(ctx, `DROP TABLE IF EXISTS `+t.d.quote(s.Copy)); err != nil {
				return n, fmt.Errorf("remove a saved copy of %s: %w", displayTable(s.Table), err)
			}
		}
		if _, err := q.ExecContext(ctx, t.d.rebind(`DELETE FROM kestiro_saved WHERE id = ?`), s.ID); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

func plural64(n int64, one, many string) string { return plural(int(n), one, many) }

func itoa(n int) string { return strconv.Itoa(n) }
