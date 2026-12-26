// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// Planning how a PostgreSQL table goes back to a saved definition.

func (d pgDialect) buildRestore(ctx context.Context, q queryer, r *restoreRequest) (*restoreResult, error) {
	var user string
	if err := q.QueryRowContext(ctx, `SELECT current_user`).Scan(&user); err != nil {
		return nil, err
	}
	// The recovery of a table that did not exist is undone by removing it.
	if r.Want == nil {
		if r.Have == nil {
			return nil, nil
		}
		w := &restoreWork{name: r.HaveName, have: r.HaveName, expect: -1, rows: true,
			stmts: []restoreStmt{{SQL: "DROP TABLE " + quoteQualified(r.HaveName) + " CASCADE", Phase: 1}}}
		return &restoreResult{Kind: SchemaRecreate, Work: w}, nil
	}
	if r.Have != nil && r.Have.shape() == r.Want.shape() && !r.Replace && !hasTruncate(r.Saved) {
		if s, _ := pgInPlace(r, r.Want, r.Have, colMap(r.Want, r.Have, nil), nil, user); len(s) == 0 {
			return nil, nil
		}
	}
	if r.Want.Inherited {
		return &restoreResult{Kind: SchemaKeep, Blocking: "This table inherits from another table (or another one inherits from it), and Kestiro cannot bring such tables back by itself. The saved rows are in table " + lastCopy(r.Saved).Copy + ". Restore it by hand, then choose skip."}, nil
	}
	switch {
	case r.Have == nil:
		return d.pgRecreate(r, user), nil
	case r.Replace:
		return d.pgReplace(ctx, q, r, user)
	case r.Fresh:
		return d.pgRefill(ctx, q, r, lastCopy(r.Saved))
	}
	return d.pgAlter(ctx, q, r, user)
}

func hasTruncate(saved []SavedTable) bool {
	for _, s := range saved {
		if s.Tag == "TRUNCATE" && s.Copy != "" {
			return true
		}
	}
	return false
}

// lastCopy is the newest saved copy that holds rows.
func lastCopy(saved []SavedTable) SavedTable {
	for i := len(saved) - 1; i >= 0; i-- {
		if saved[i].Copy != "" {
			return saved[i]
		}
	}
	return SavedTable{}
}

func pgWorkName(s SavedTable) string { return "kestiro_new_" + strconv.FormatInt(s.ID, 10) }

// virtualOf reads want's columns from src.
func virtualOf(want *TableDef, src string) *Table {
	t := want.table()
	t.source = src
	return t
}

// pgRecreate brings a dropped table back. The rows come from the copy made
// right before the drop; columns the sessions had removed or retyped before
// that come from the earlier copy that still had them.
func (d pgDialect) pgRecreate(r *restoreRequest, user string) *restoreResult {
	want, last := r.Want, lastCopy(r.Saved)
	if last.Copy == "" {
		return &restoreResult{Kind: SchemaKeep, Blocking: "The table is gone and no copy of its rows was saved, so Kestiro cannot bring it back. Restore it from a backup, then choose skip."}
	}
	m := pgMerged(r, quoteIdent(last.Copy), last.Def)
	w := &restoreWork{name: r.Name, want: want, expect: last.Rows, rows: true, resolved: m.resolved, renames: renames(want, last.Def, nil), copies: m.copies,
		virtual: virtualOf(want, "("+m.all+")")}
	def := *want
	def.Sequences = furthest(want.Sequences, last.Def.Sequences)
	w.stmts = pgBuildTable(&def, m.writable, "", pgWorkName(r.Saved[0]), user)
	acts := append([]string{"Create the table with its " + inventory(want), "Put back " + plural64(last.Rows, "row", "rows")}, m.actions...)
	return &restoreResult{Kind: SchemaRecreate, Work: w, Actions: acts, RowsBack: last.Rows}
}

// furthest keeps the later position of each sequence.
func furthest(want, have []SequenceDef) []SequenceDef {
	out := append([]SequenceDef(nil), want...)
	for i := range out {
		for _, h := range have {
			a, _ := out[i].Last.Int64()
			b, _ := h.Last.Int64()
			step, _ := out[i].Increment.Int64()
			if h.Column == out[i].Column && h.Called && ((b-a)*step > 0 || !out[i].Called) {
				out[i].Last, out[i].Called = h.Last, true
			}
		}
	}
	return out
}

// renames maps names a column has now to the names it goes back to.
func renames(want, have *TableDef, nums map[int]int) map[string]string {
	out := map[string]string{}
	for w, h := range colMap(want, have, nums) {
		if h.Name != w {
			out[h.Name] = w
		}
	}
	return out
}

func inventory(d *TableDef) string {
	parts := []string{plural(len(d.Columns), "column", "columns")}
	add := func(n int, one, many string) {
		if n > 0 {
			parts = append(parts, plural(n, one, many))
		}
	}
	keys := 0
	for _, c := range d.Constraints {
		if c.Kind == "f" {
			keys++
		}
	}
	add(len(d.Constraints)-keys, "key or check", "keys and checks")
	add(keys+len(d.Inbound), "foreign key", "foreign keys")
	add(len(d.Indexes), "index", "indexes")
	add(len(d.Triggers), "trigger", "triggers")
	add(len(d.Policies), "access policy", "access policies")
	add(len(d.Partitions), "partition", "partitions")
	add(len(d.Views), "view", "views")
	if len(parts) == 1 {
		return parts[0]
	}
	return strings.Join(parts[:len(parts)-1], ", ") + " and " + parts[len(parts)-1]
}

// pgReplace puts the saved state back as a whole.
func (d pgDialect) pgReplace(ctx context.Context, q queryer, r *restoreRequest, user string) (*restoreResult, error) {
	first := r.Saved[0]
	if first.Copy == "" { // only the definition was saved
		return d.pgAlter(ctx, q, r, user)
	}
	want := r.Want
	src := quoteIdent(first.Copy)
	w := &restoreWork{name: r.Name, have: r.HaveName, want: want, expect: first.Rows, rows: true, resolved: map[string]int64{},
		renames: renames(want, r.Have, nil), virtual: virtualOf(want, src)}
	for _, c := range want.Columns {
		w.resolved[c.Name] = first.LastChange
	}
	def := *want
	def.Views, def.Inbound = unionViews(want.Views, r.Have.Views), unionInbound(want.Inbound, r.Have.Inbound)
	w.stmts = pgBuildTable(&def, "SELECT "+pgCols(want.table().Writable(), "")+" FROM "+src, r.HaveName, pgWorkName(first), user)
	return &restoreResult{Kind: SchemaRecreate, Work: w, RowsBack: first.Rows,
		Actions: []string{fmt.Sprintf("Replace the whole table with the saved one: %s and %s", inventory(want), plural64(first.Rows, "row", "rows")),
			"Later changes to this table are lost"}}, nil
}

// colMap finds, for each wanted column, the column that holds it in def.
func colMap(want, def *TableDef, nums map[int]int) map[string]*ColumnDef {
	out := map[string]*ColumnDef{}
	byNum := map[int]*ColumnDef{}
	for i := range def.Columns {
		byNum[def.Columns[i].Num] = &def.Columns[i]
	}
	for _, w := range want.Columns {
		if want.OID != 0 && (want.OID == def.OID || nums != nil) {
			n := w.Num
			if want.OID != def.OID {
				n = nums[w.Num]
			}
			if c := byNum[n]; c != nil {
				out[w.Name] = c
			}
			continue
		}
		if c := def.column(w.Name); c != nil {
			out[w.Name] = c
		}
	}
	return out
}

// mergedRows reads the wanted table from what exists now plus saved copies.
type mergedRows struct {
	// all returns every column of the wanted table, writable only those a
	// row can be written with; both in the table's column order.
	all, writable string
	resolved      map[string]int64
	copies        []*Table // one per saved copy used: key and columns taken from it
	actions       []string
}

// pgMerged builds the query that returns the wanted table from base (a
// table or subquery shaped like baseDef). Columns that base lost, or holds
// in another type, are read from the newest saved copy that still had them
// right; values other people changed since win over saved ones.
func pgMerged(r *restoreRequest, base string, baseDef *TableDef) *mergedRows {
	want, pk := r.Want, r.Want.pk()
	out := &mergedRows{resolved: map[string]int64{}}
	have := colMap(want, baseDef, r.nums)
	var joins []string
	alias := map[int64]string{}
	byCopy := map[int64]*Table{}
	join := func(s SavedTable, m map[string]*ColumnDef) string {
		if a, ok := alias[s.ID]; ok {
			return a
		}
		var on, keys []string
		a := "s" + strconv.Itoa(len(alias))
		for _, k := range pk {
			if m[k] == nil || have[k] == nil {
				return ""
			}
			on = append(on, a+"."+quoteIdent(m[k].Name)+" = b."+quoteIdent(have[k].Name))
			keys = append(keys, quoteIdent(m[k].Name)+" AS "+quoteIdent(k))
		}
		alias[s.ID] = a
		joins = append(joins, " LEFT JOIN "+quoteIdent(s.Copy)+" AS "+a+" ON "+strings.Join(on, " AND "))
		t := &Table{Name: want.stored(), PK: pk, source: "SELECT " + strings.Join(keys, ", ")}
		for _, k := range pk {
			t.Columns = append(t.Columns, Column{Name: k, Type: want.column(k).Type})
		}
		byCopy[s.ID] = t
		return a
	}
	exprs := map[string]string{}
	for _, c := range want.Columns {
		h := have[c.Name]
		if h != nil && h.Type == c.Type && (h.Generated == "" || c.Generated != "") {
			exprs[c.Name] = "b." + quoteIdent(h.Name)
			continue
		}
		fallback := "NULL::" + c.Type
		if c.Default != "" && c.Generated == "" && c.Identity == "" {
			fallback = "(" + c.Default + ")::" + c.Type
		}
		if h != nil {
			fallback = "b." + quoteIdent(h.Name) + "::text::" + c.Type
		}
		exprs[c.Name] = fallback
		// The newest copy that has this column in its wanted form.
		var from *SavedTable
		var m map[string]*ColumnDef
		for i := len(r.Saved) - 1; i >= 0 && from == nil; i-- {
			if s := r.Saved[i]; s.Copy != "" {
				m = colMap(want, s.Def, nil)
				if x := m[c.Name]; x != nil && x.Type == c.Type && (x.Generated == "" || c.Generated != "") {
					from = &r.Saved[i]
				}
			}
		}
		if from == nil || len(pk) == 0 {
			continue
		}
		a := join(*from, m)
		if a == "" {
			continue
		}
		cond := a + "." + quoteIdent(m[pk[0]].Name) + " IS NULL"
		switch {
		case h != nil: // values other people set after the change win
			l := "l" + strconv.Itoa(len(joins))
			var keyArgs, sess []string
			for _, k := range pk {
				keyArgs = append(keyArgs, sqlString(k), "b."+quoteIdent(have[k].Name))
			}
			for _, s := range r.Sessions {
				sess = append(sess, sqlString(s))
			}
			joins = append(joins, " LEFT JOIN (SELECT DISTINCT pk FROM kestiro_changes WHERE table_name IN ("+sqlStrings(r.Names, sqlString)+")"+
				" AND id > "+strconv.FormatInt(from.LastChange, 10)+" AND COALESCE(session_id, '') NOT IN ("+strings.Join(sess, ", ")+") AND op = 'update'"+
				" AND (before_image -> "+sqlString(h.Name)+") IS DISTINCT FROM (after_image -> "+sqlString(h.Name)+")) AS "+l+
				" ON "+l+".pk = jsonb_build_object("+strings.Join(keyArgs, ", ")+")")
			cond += " OR " + l + ".pk IS NOT NULL"
			out.actions = append(out.actions, fmt.Sprintf("Change column %s back to %s with its saved values", c.Name, c.Type))
		case c.Generated == "":
			out.actions = append(out.actions, fmt.Sprintf("Put column %s back with its saved values", c.Name))
		default:
			out.actions = append(out.actions, fmt.Sprintf("Put computed column %s back", c.Name))
		}
		exprs[c.Name] = "CASE WHEN " + cond + " THEN " + fallback + " ELSE " + a + "." + quoteIdent(m[c.Name].Name) + " END"
		out.resolved[c.Name] = from.LastChange
		if c.Generated == "" {
			t := byCopy[from.ID]
			t.Columns = append(t.Columns, Column{Name: c.Name, Type: c.Type})
			t.source += ", " + quoteIdent(m[c.Name].Name) + " AS " + quoteIdent(c.Name)
		}
	}
	for _, s := range r.Saved {
		if t := byCopy[s.ID]; t != nil {
			t.source = "(" + t.source + " FROM " + quoteIdent(s.Copy) + ")"
			out.copies = append(out.copies, t)
		}
	}
	list := func(all bool) string {
		var parts []string
		for _, c := range want.Columns {
			if all || c.Generated == "" {
				parts = append(parts, exprs[c.Name]+" AS "+quoteIdent(c.Name))
			}
		}
		return "SELECT " + strings.Join(parts, ", ") + " FROM " + base + " AS b" + strings.Join(joins, "")
	}
	out.all, out.writable = list(true), list(false)
	return out
}

// pgTry runs a counting query; a failure (a value that does not convert)
// comes back as a message without breaking the transaction.
func pgTry(ctx context.Context, q queryer, query string) (n int64, failure string, err error) {
	if _, err := q.ExecContext(ctx, `SAVEPOINT kestiro_try`); err != nil {
		return 0, "", err
	}
	if e := q.QueryRowContext(ctx, query).Scan(&n); e != nil {
		if _, err := q.ExecContext(ctx, `ROLLBACK TO SAVEPOINT kestiro_try`); err != nil {
			return 0, "", err
		}
		failure = pgMessage(e)
	}
	_, err = q.ExecContext(ctx, `RELEASE SAVEPOINT kestiro_try`)
	return n, failure, err
}

const noKeyNote = " Choose original to put the whole saved table back (later changes to it are lost), or skip to leave it."

// pgAlter changes a table back. Removed or retyped columns mean the table
// is built again from the rows it has now plus the saved values; anything
// else is changed in place.
func (d pgDialect) pgAlter(ctx context.Context, q queryer, r *restoreRequest, user string) (*restoreResult, error) {
	want, have := r.Want, r.Have
	if have.OID != want.OID {
		_, nums, err := pgLineage(ctx, q, want.OID)
		if err != nil {
			return nil, err
		}
		r.nums = nums
	}
	m := colMap(want, have, r.nums)
	inCopies := func(c ColumnDef) bool {
		for _, s := range r.Saved {
			if s.Copy != "" {
				if x := colMap(want, s.Def, nil)[c.Name]; x != nil && x.Type == c.Type {
					return true
				}
			}
		}
		return false
	}
	rebuild := false
	var retyped []string
	for _, c := range want.Columns {
		h := m[c.Name]
		if h != nil && h.Type == c.Type && h.Generated == c.Generated && h.Expr == c.Expr && h.Collation == c.Collation {
			continue
		}
		rebuild = true
		if h != nil && h.Type != c.Type {
			retyped = append(retyped, c.Name)
		}
		lost := h == nil || h.Type != c.Type || h.Generated != ""
		if c.Generated == "" && lost && !inCopies(c) {
			return &restoreResult{Kind: SchemaAlter, Blocking: fmt.Sprintf("Column %s changed, and its earlier values were not saved. Restore it from a backup, then choose skip.", c.Name)}, nil
		}
	}
	var truncated *SavedTable // rows emptied by a large truncate
	for i := range r.Saved {
		if r.Saved[i].Tag == "TRUNCATE" && r.Saved[i].Copy != "" {
			truncated = &r.Saved[i]
		}
	}
	extra, kept, err := pgExtraColumns(ctx, q, r, m)
	if err != nil {
		return nil, err
	}
	target := *want
	target.Columns = append([]ColumnDef(nil), want.Columns...)
	var keptNotes []string
	for _, k := range kept { // columns people have used since stay at the end
		target.Columns = append(target.Columns, k)
		keptNotes = append(keptNotes, fmt.Sprintf("Column %s was added by the agent and holds values other people wrote, so it stays. Choose original for %s to remove it with its values.", k.Name, displayTable(r.Name)))
	}
	ren := map[string]string{}
	for w, h := range m {
		if h.Name != w {
			ren[h.Name] = w
		}
	}
	if !rebuild {
		stmts, actions := pgInPlace(r, &target, have, m, extra, user)
		if truncated != nil {
			res, err := d.pgRefill(ctx, q, r, *truncated)
			if err != nil || res != nil && res.Blocking != "" {
				return res, err
			}
			if res != nil {
				// Refill first, while the names are the ones it was built with.
				res.Work.stmts = append(res.Work.stmts, stmts...)
				res.Work.name, res.Work.want, res.Work.renames = r.Name, &target, ren
				res.Work.virtual = pgRenamed(&target, m, res.Work.virtual.source)
				res.Actions, res.Kept = append(actions, res.Actions...), append(res.Kept, keptNotes...)
				return res, nil
			}
		}
		if len(stmts) == 0 {
			return nil, nil
		}
		// The rows stay; read them through the old column names.
		// A column that goes takes values with it, so keep the rows for the
		// undo of the recovery.
		w := &restoreWork{name: r.Name, have: r.HaveName, want: &target, expect: -1, stmts: stmts, resolved: map[string]int64{}, renames: ren, rows: len(extra) > 0,
			virtual: pgRenamed(&target, m, quoteQualified(r.HaveName))}
		return &restoreResult{Kind: SchemaAlter, Work: w, Actions: actions, Kept: keptNotes}, nil
	}
	if len(want.pk()) == 0 {
		return &restoreResult{Kind: SchemaAlter, Blocking: "This table has no primary key, so Kestiro cannot match the rows it holds now with the saved ones." + noKeyNote}, nil
	}
	for _, k := range want.pk() {
		if h := m[k]; h == nil || h.Type != want.column(k).Type {
			return &restoreResult{Kind: SchemaAlter, Blocking: "The primary key of this table changed, so Kestiro cannot match the rows it holds now with the saved ones." + noKeyNote}, nil
		}
	}
	base := quoteQualified(r.HaveName)
	if truncated != nil {
		if base, err = pgUnion(r, *truncated, have); err != nil {
			return nil, err
		}
	}
	rr := *r
	rr.Want = &target
	rows := pgMerged(&rr, base, have)
	for _, c := range retyped {
		if _, failure, err := pgTry(ctx, q, `SELECT COUNT(x.`+quoteIdent(c)+`) FROM (`+rows.all+`) x`); err != nil {
			return nil, err
		} else if failure != "" {
			return &restoreResult{Kind: SchemaAlter, Blocking: fmt.Sprintf("Values written to column %s since do not fit its earlier type (%s). Change those values, or choose original to put the whole saved table back, or skip.", c, failure)}, nil
		}
	}
	// A column that must have a value but was removed: rows added since have
	// none.
	for i := range target.Columns {
		c := &target.Columns[i]
		if m[c.Name] != nil || !c.NotNull || c.Generated != "" || c.Identity != "" || c.Default != "" || want.column(c.Name) == nil {
			continue
		}
		n, failure, err := pgTry(ctx, q, `SELECT COUNT(*) FROM (`+rows.all+`) x WHERE `+quoteIdent(c.Name)+` IS NULL`)
		if err != nil || failure != "" {
			return nil, fmt.Errorf("check column %s: %s%w", c.Name, failure, err)
		}
		if n > 0 {
			c.NotNull = false
			keptNotes = append(keptNotes, fmt.Sprintf("Column %s comes back without its \"must have a value\" rule, because %s added since have no value for it.", c.Name, plural64(n, "row", "rows")))
		}
	}
	var n int64
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+base+` AS b`).Scan(&n); err != nil {
		return nil, err
	}
	for _, e := range extra {
		rows.actions = append(rows.actions, fmt.Sprintf("Remove column %s, which the agent added", e.Name))
	}
	w := &restoreWork{name: r.Name, have: r.HaveName, want: &target, expect: n, rows: true, resolved: rows.resolved, renames: ren, copies: rows.copies,
		virtual: virtualOf(&target, "("+rows.all+")")}
	def := target
	def.Views, def.Inbound = unionViews(want.Views, have.Views), unionInbound(want.Inbound, have.Inbound)
	def.Sequences = furthest(want.Sequences, have.Sequences)
	w.stmts = pgBuildTable(&def, rows.writable, r.HaveName, pgWorkName(r.Saved[0]), user)
	res := &restoreResult{Kind: SchemaAlter, Work: w, Actions: rows.actions, Kept: keptNotes}
	if truncated != nil {
		res.RowsBack = truncated.Rows
		res.Actions = append(res.Actions, "Put back "+plural64(truncated.Rows, "saved row", "saved rows"))
	}
	return res, nil
}

// pgRenamed reads src, whose columns have the names they have now, through
// the wanted names.
func pgRenamed(want *TableDef, m map[string]*ColumnDef, src string) *Table {
	var parts []string
	same := true
	for _, c := range want.Columns {
		h := c.Name
		if x := m[c.Name]; x != nil {
			h = x.Name
		}
		same = same && h == c.Name
		parts = append(parts, "b."+quoteIdent(h)+" AS "+quoteIdent(c.Name))
	}
	if same && strings.HasPrefix(src, `"`) {
		return virtualOf(want, src)
	}
	return virtualOf(want, "(SELECT "+strings.Join(parts, ", ")+" FROM "+src+" AS b)")
}

func unionViews(a, b []ViewDef) []ViewDef {
	out, seen := append([]ViewDef(nil), a...), map[string]bool{}
	for _, v := range a {
		seen[v.Name] = true
	}
	for _, v := range b {
		if !seen[v.Name] {
			out = append(out, v)
		}
	}
	return out
}

func unionInbound(a, b []InboundDef) []InboundDef {
	out, seen := append([]InboundDef(nil), a...), map[string]bool{}
	for _, v := range a {
		seen[v.Table+"."+v.Name] = true
	}
	for _, v := range b {
		if !seen[v.Table+"."+v.Name] {
			out = append(out, v)
		}
	}
	return out
}

// pgExtraColumns splits columns the agent added into those that can go and
// those other people have written values into since.
func pgExtraColumns(ctx context.Context, q queryer, r *restoreRequest, m map[string]*ColumnDef) (extra, kept []ColumnDef, err error) {
	used := map[string]bool{}
	for _, c := range m {
		used[c.Name] = true
	}
	for _, c := range r.Have.Columns {
		if used[c.Name] {
			continue
		}
		if r.Replace || c.Generated != "" {
			extra = append(extra, c)
			continue
		}
		args := []any{c.Name, c.Name, c.Name, r.Saved[0].LastChange}
		for _, s := range r.Sessions {
			args = append(args, s)
		}
		// An insert without the column stores its default; only an update
		// of the column, or an insert with another value than most rows
		// have, is something a person wrote.
		var n int64
		if err := q.QueryRowContext(ctx, rebindDollar(`SELECT COUNT(*) FROM (SELECT 1 FROM kestiro_changes
			WHERE ((op = 'update' AND (after_image -> ?::text) IS DISTINCT FROM (before_image -> ?::text)) OR (op = 'insert' AND NOT COALESCE(after_image -> ?::text = 'null'::jsonb, true)))
			AND table_name IN (`+sqlStrings(r.Names, sqlString)+`) AND id > ? AND COALESCE(session_id, '') NOT IN (`+marks(len(r.Sessions))+`) LIMIT 1) x`), args...).Scan(&n); err != nil {
			return nil, nil, fmt.Errorf("check column %s: %w", c.Name, err)
		}
		if n > 0 && c.Default != "" {
			// Compare with the default the column has.
			if err := q.QueryRowContext(ctx, rebindDollar(`SELECT COUNT(*) FROM (SELECT 1 FROM kestiro_changes
				WHERE (after_image -> ?::text) IS DISTINCT FROM (before_image -> ?::text) AND op <> 'delete' AND (after_image -> ?::text) IS DISTINCT FROM to_jsonb((`+c.Default+`)::`+c.Type+`)
				AND table_name IN (`+sqlStrings(r.Names, sqlString)+`) AND id > ? AND COALESCE(session_id, '') NOT IN (`+marks(len(r.Sessions))+`) LIMIT 1) x`), args...).Scan(&n); err != nil {
				return nil, nil, fmt.Errorf("check column %s: %w", c.Name, err)
			}
		}
		if n > 0 {
			kept = append(kept, c)
		} else {
			extra = append(extra, c)
		}
	}
	return extra, kept, nil
}

// pgSelectSaved lists the saved values for have's columns, by position.
func pgSelectSaved(have, saved *TableDef, alias string) (all []string, cols []string, vals []string) {
	old := colMap(have, saved, nil)
	for _, c := range have.Columns {
		o := old[c.Name]
		e := "NULL::" + c.Type
		if o != nil {
			e = alias + "." + quoteIdent(o.Name)
			if o.Type != c.Type {
				e += "::text::" + c.Type
			}
		}
		all = append(all, e+" AS "+quoteIdent(c.Name))
		if o != nil && c.Generated == "" {
			cols, vals = append(cols, quoteIdent(c.Name)), append(vals, e)
		}
	}
	return all, cols, vals
}

// pgUnion is the table as it is now plus the saved rows it no longer has.
func pgUnion(r *restoreRequest, s SavedTable, have *TableDef) (string, error) {
	old := colMap(have, s.Def, nil)
	var now, on []string
	for _, c := range have.Columns {
		now = append(now, "n."+quoteIdent(c.Name))
	}
	for _, k := range have.pk() {
		if old[k] == nil {
			return "", errors.New("the primary key changed")
		}
		on = append(on, "n."+quoteIdent(k)+" = c."+quoteIdent(old[k].Name))
	}
	if len(on) == 0 {
		return "", errors.New("the table has no primary key")
	}
	all, _, _ := pgSelectSaved(have, s.Def, "c")
	t := quoteQualified(r.HaveName)
	return "(SELECT " + strings.Join(now, ", ") + " FROM " + t + " AS n UNION ALL SELECT " + strings.Join(all, ", ") + " FROM " + quoteIdent(s.Copy) +
		" AS c WHERE NOT EXISTS (SELECT 1 FROM " + t + " AS n WHERE " + strings.Join(on, " AND ") + "))", nil
}

// pgRefill puts saved rows back into a table that exists. Rows it holds now
// stay as they are.
func (d pgDialect) pgRefill(ctx context.Context, q queryer, r *restoreRequest, s SavedTable) (*restoreResult, error) {
	have := r.Have
	if s.Copy == "" {
		return nil, nil
	}
	t := quoteQualified(r.HaveName)
	pk := have.pk()
	where := ""
	old := colMap(have, s.Def, nil)
	if len(pk) == 0 {
		var n int64
		if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+t).Scan(&n); err != nil {
			return nil, err
		}
		if n > 0 {
			return &restoreResult{Kind: SchemaRefill, Blocking: "This table has no primary key and is not empty, so Kestiro cannot tell which saved rows are missing." + noKeyNote}, nil
		}
	} else {
		var on []string
		for _, k := range pk {
			if old[k] == nil {
				return &restoreResult{Kind: SchemaRefill, Blocking: "The table was created again with another primary key, so Kestiro cannot match the saved rows." + noKeyNote}, nil
			}
			on = append(on, "n."+quoteIdent(k)+" = c."+quoteIdent(old[k].Name))
		}
		where = " WHERE NOT EXISTS (SELECT 1 FROM " + t + " AS n WHERE " + strings.Join(on, " AND ") + ")"
	}
	var kept []string
	if r.Fresh {
		for _, c := range s.Def.Columns {
			if have.column(c.Name) == nil {
				kept = append(kept, fmt.Sprintf("Saved values of column %s have no place in the new table. They stay in the saved copy until it is cleaned up.", c.Name))
			}
		}
	}
	all, cols, vals := pgSelectSaved(have, s.Def, "c")
	from := " FROM " + quoteIdent(s.Copy) + " AS c" + where
	and := " AND "
	if where == "" {
		and = " WHERE "
	}
	var n int64
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*)`+from).Scan(&n); err != nil {
		return nil, fmt.Errorf("count the saved rows of %s: %w", displayTable(r.Name), err)
	}
	if n == 0 {
		return nil, nil
	}
	for _, u := range have.table().Uniques { // unique values another row holds now
		var cond []string
		for _, c := range u {
			if old[c] == nil {
				cond = nil
				break
			}
			cond = append(cond, "n."+quoteIdent(c)+" = c."+quoteIdent(old[c].Name))
		}
		if len(cond) == 0 {
			continue
		}
		bad, failure, err := pgTry(ctx, q, `SELECT COUNT(*)`+from+and+"EXISTS (SELECT 1 FROM "+t+" AS n WHERE "+strings.Join(cond, " AND ")+")")
		if err != nil {
			return nil, err
		}
		if failure != "" {
			return &restoreResult{Kind: SchemaRefill, Blocking: "The saved rows do not fit the table as it is now (" + failure + ")." + noKeyNote}, nil
		}
		if bad > 0 {
			return &restoreResult{Kind: SchemaRefill, Blocking: fmt.Sprintf("%s cannot be put back: other rows now use the same %s. Change those rows, or choose skip to leave the table as it is.", plural64(bad, "saved row", "saved rows"), strings.Join(u, ", "))}, nil
		}
	}
	w := &restoreWork{name: r.HaveName, have: r.HaveName, want: have, expect: n, rows: true, resolved: map[string]int64{}}
	// The rows go back as they were, without setting off the table's own
	// triggers a second time.
	w.stmts = append(w.stmts, restoreStmt{SQL: "ALTER TABLE " + t + " DISABLE TRIGGER USER", Phase: 1},
		restoreStmt{SQL: "INSERT INTO " + t + " (" + strings.Join(cols, ", ") + ") OVERRIDING SYSTEM VALUE SELECT " + strings.Join(vals, ", ") + from, Phase: 1, Fill: true},
		restoreStmt{SQL: "ALTER TABLE " + t + " ENABLE TRIGGER USER", Phase: 1})
	for _, g := range have.Triggers {
		if g.Enabled != "" && g.Enabled != "O" {
			w.stmts = append(w.stmts, restoreStmt{SQL: pgTriggerState(t, g), Phase: 1})
		}
	}
	for _, sq := range s.Def.Sequences {
		for _, hs := range have.Sequences {
			if hs.Column == sq.Column {
				x := sq
				x.Name = hs.Name
				w.stmts = append(w.stmts, restoreStmt{SQL: pgSetval(x), Phase: 2})
			}
		}
	}
	w.virtual = virtualOf(have, "(SELECT * FROM "+t+" UNION ALL SELECT "+strings.Join(all, ", ")+from+")")
	return &restoreResult{Kind: SchemaRefill, Work: w, RowsBack: n, Kept: kept, Actions: []string{"Put back " + plural64(n, "saved row that is", "saved rows that are") + " not in the table"}}, nil
}

// pgInPlace compares two definitions of the same table and returns the
// statements that turn have into want without touching rows.
func pgInPlace(r *restoreRequest, want, have *TableDef, m map[string]*ColumnDef, extra []ColumnDef, user string) ([]restoreStmt, []string) {
	var out []restoreStmt
	var words []string
	cur, name := quoteQualified(have.stored()), quoteQualified(want.stored())
	add := func(phase int, s string) { out = append(out, restoreStmt{SQL: s, Phase: phase}) }
	say := func(f string, a ...any) { words = append(words, fmt.Sprintf(f, a...)) }
	// The server rewrites definitions when a column or table is renamed, so
	// they are compared as they read after the renames.
	ren := map[string]string{}
	for _, c := range want.Columns {
		if h := m[c.Name]; h != nil && h.Name != c.Name {
			ren[h.Name] = c.Name
		}
	}
	renamedTable := have.stored() != want.stored()
	names := map[string]string{}
	for k, v := range ren {
		names[k] = v
	}
	if have.Name != want.Name {
		names[have.Name] = want.Name
	}
	if have.Schema != want.Schema {
		names[have.Schema] = want.Schema
	}
	diff := func(what string, want, have []ObjectDef) (gone, added []ObjectDef) {
		w, h := map[string]ObjectDef{}, map[string]ObjectDef{}
		for _, x := range want {
			w[x.Name] = x
		}
		for _, x := range have {
			h[x.Name] = x
		}
		same := func(a, b ObjectDef) bool {
			return a.Enabled == b.Enabled && (a.Def == b.Def || renamed(a.Def, nil) == renamed(b.Def, names))
		}
		for _, x := range want {
			if y, ok := h[x.Name]; !ok || !same(x, y) {
				gone = append(gone, x)
				if ok {
					say("Change %s %s back", what, x.Name)
				} else {
					say("Add %s %s again", what, x.Name)
				}
			}
		}
		for _, x := range have {
			if y, ok := w[x.Name]; !ok || !same(y, x) {
				added = append(added, x)
				if !ok {
					say("Remove %s %s, which the agent added", what, x.Name)
				}
			}
		}
		return gone, added
	}
	gt, at := diff("trigger", want.Triggers, have.Triggers)
	gc, ac := diff("rule", want.Constraints, have.Constraints)
	gi, ai := diff("index", want.Indexes, have.Indexes)
	// IF EXISTS: when several tables go back at once, dropping one of them
	// can already have taken a rule, column or index of another with it.
	for _, x := range at {
		add(1, "DROP TRIGGER IF EXISTS "+quoteIdent(x.Name)+" ON "+cur)
	}
	pw, ph := map[string]string{}, map[string]string{}
	for _, p := range want.Policies {
		pw[p.Name] = pgPolicy("t", p)
	}
	for _, p := range have.Policies {
		ph[p.Name] = pgPolicy("t", p)
		if pw[p.Name] != renamed(ph[p.Name], names) && pw[p.Name] != ph[p.Name] {
			add(1, "DROP POLICY IF EXISTS "+quoteIdent(p.Name)+" ON "+cur)
			if pw[p.Name] == "" {
				say("Remove access policy %s, which the agent added", p.Name)
			}
		} else {
			ph[p.Name] = pw[p.Name]
		}
	}
	for _, x := range ac {
		add(1, "ALTER TABLE "+cur+" DROP CONSTRAINT IF EXISTS "+quoteIdent(x.Name)+" CASCADE")
	}
	for _, x := range ai {
		add(1, "DROP INDEX IF EXISTS "+quoteIdent(have.Schema)+"."+quoteIdent(x.Name))
	}
	for _, e := range extra {
		add(1, "ALTER TABLE "+cur+" DROP COLUMN IF EXISTS "+quoteIdent(e.Name)+" CASCADE")
		say("Remove column %s, which the agent added", e.Name)
	}
	if renamedTable {
		if have.Name != want.Name {
			add(1, "ALTER TABLE "+cur+" RENAME TO "+quoteIdent(want.Name))
		}
		if have.Schema != want.Schema {
			add(1, "CREATE SCHEMA IF NOT EXISTS "+quoteIdent(want.Schema))
			add(1, "ALTER TABLE "+quoteIdent(have.Schema)+"."+quoteIdent(want.Name)+" SET SCHEMA "+quoteIdent(want.Schema))
		}
		say("Rename the table from %s back to %s", displayTable(have.stored()), displayTable(want.stored()))
	}
	taken := map[string]bool{}
	for _, c := range have.Columns {
		taken[c.Name] = true
	}
	list := make([]string, 0, len(ren))
	for h := range ren {
		list = append(list, h)
	}
	sort.Strings(list)
	var later []string
	for _, h := range list {
		to := ren[h]
		if taken[to] { // two columns swapped names
			tmp := "kestiro_tmp_" + h
			add(1, "ALTER TABLE "+name+" RENAME COLUMN "+quoteIdent(h)+" TO "+quoteIdent(tmp))
			later = append(later, "ALTER TABLE "+name+" RENAME COLUMN "+quoteIdent(tmp)+" TO "+quoteIdent(to))
		} else {
			add(1, "ALTER TABLE "+name+" RENAME COLUMN "+quoteIdent(h)+" TO "+quoteIdent(to))
		}
		say("Rename column %s back to %s", h, to)
	}
	for _, s := range later {
		add(1, s)
	}
	for _, c := range want.Columns {
		h := m[c.Name]
		if h == nil {
			continue
		}
		col := "ALTER TABLE " + name + " ALTER COLUMN " + quoteIdent(c.Name) + " "
		if h.Default != c.Default {
			if c.Default == "" {
				add(2, col+"DROP DEFAULT")
			} else {
				add(2, col+"SET DEFAULT "+c.Default)
			}
			say("Set the default of column %s back", c.Name)
		}
		if h.Identity != "" && h.Identity != c.Identity {
			add(2, col+"DROP IDENTITY")
		}
		if h.NotNull != c.NotNull {
			if c.NotNull {
				add(2, col+"SET NOT NULL")
				say("Require a value in column %s again", c.Name)
			} else {
				add(2, col+"DROP NOT NULL")
				say("Allow empty values in column %s again", c.Name)
			}
		}
		if h.Identity != c.Identity {
			if c.Identity != "" {
				add(2, col+pgIdentity(want, c))
				for _, q := range want.Sequences {
					if q.Identity && q.Column == c.Name {
						add(2, pgSetval(q))
					}
				}
			}
			say("Set the numbering of column %s back", c.Name)
		}
		if h.Comment != c.Comment {
			add(3, "COMMENT ON COLUMN "+name+"."+quoteIdent(c.Name)+" IS "+pgText(c.Comment))
		}
	}
	for _, x := range gc {
		phase := 2
		if x.Kind == "f" {
			phase = 3
		}
		out = append(out, restoreStmt{SQL: pgConstraint(name, x.Name, x.Def), Phase: phase, Once: "constraint:" + want.stored() + ":" + x.Name})
	}
	for _, x := range gi {
		add(2, pgIndex(x.Def))
	}
	for _, x := range gt {
		out = append(out, pgTrigger(name, x)...)
	}
	for _, p := range want.Policies {
		if ph[p.Name] != pw[p.Name] {
			add(3, pgPolicy(name, p))
			say("Set access policy %s back", p.Name)
		}
	}
	flag := func(now, was bool, on, off, word string) {
		if now != was {
			s, w := off, "off"
			if was {
				s, w = on, "on"
			}
			add(3, "ALTER TABLE "+name+" "+s+" ROW LEVEL SECURITY")
			say("Turn %s %s again", word, w)
		}
	}
	flag(have.RLS, want.RLS, "ENABLE", "DISABLE", "row security")
	flag(have.ForceRLS, want.ForceRLS, "FORCE", "NO FORCE", "row security for the owner")
	if pgOptions(have.Options) != pgOptions(want.Options) {
		var reset []string
		for _, o := range have.Options {
			k, _, _ := strings.Cut(o, "=")
			reset = append(reset, k)
		}
		if len(reset) > 0 {
			add(3, "ALTER TABLE "+name+" RESET ("+strings.Join(reset, ", ")+")")
		}
		if o := pgOptions(want.Options); o != "" {
			add(3, "ALTER TABLE "+name+" SET ("+o+")")
		}
		say("Set the storage settings back")
	}
	if have.Unlogged != want.Unlogged {
		s := "LOGGED"
		if want.Unlogged {
			s = "UNLOGGED"
		}
		add(3, "ALTER TABLE "+name+" SET "+s)
		say("Set crash safety back")
	}
	if have.ReplicaIdentity != want.ReplicaIdentity {
		s := pgReplica(want)
		if s == "" {
			s = "DEFAULT"
		}
		add(3, "ALTER TABLE "+name+" REPLICA IDENTITY "+s)
		say("Set the replication identity back")
	}
	if have.Comment != want.Comment {
		add(3, "COMMENT ON TABLE "+name+" IS "+pgText(want.Comment))
	}
	// Foreign keys and views that went with a removed column or key.
	seen := map[string]bool{}
	for _, x := range have.Inbound {
		seen[x.Table+"."+x.Name] = true
	}
	for _, f := range want.Inbound {
		if !seen[f.Table+"."+f.Name] {
			out = append(out, pgInbound(f))
			say("Add foreign key %s of %s again", f.Name, displayTable(f.Table))
		}
	}
	for _, v := range have.Views {
		seen["view "+v.Name] = true
	}
	for _, v := range want.Views {
		if !seen["view "+v.Name] {
			out = append(out, pgView(v, user)...)
			say("Create view %s again", displayTable(v.Name))
		}
	}
	if have.Owner != want.Owner {
		o := pgOwner("TABLE", name, want.Owner)
		o.Phase = 3
		out = append(out, o)
		say("Make %s the owner again", want.Owner)
	}
	gw, gh := map[GrantDef]bool{}, map[GrantDef]bool{}
	for _, g := range want.Grants {
		gw[g] = true
	}
	for _, g := range have.Grants {
		gh[g] = true
		if !gw[g] {
			out = append(out, restoreStmt{SQL: "REVOKE " + g.Privilege + " ON " + name + " FROM " + g.To, Phase: 3, Optional: "take the " + strings.ToLower(g.Privilege) + " right away from " + g.To})
			say("Take the %s right on the table away from %s", strings.ToLower(g.Privilege), g.To)
		}
	}
	var back []GrantDef
	for _, g := range want.Grants {
		if !gh[g] {
			back = append(back, g)
			say("Give %s the %s right on the table again", g.To, strings.ToLower(g.Privilege))
		}
	}
	return append(out, pgGrants(name, back)...), words
}

func pgText(s string) string {
	if s == "" {
		return "NULL"
	}
	return sqlString(s)
}

// renamed replaces whole words (outside string literals) of a definition
// and drops identifier quotes.
func renamed(s string, m map[string]string) string {
	word := func(c byte) bool {
		return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c >= 0x80
	}
	var b strings.Builder
	put := func(w string) {
		if x, ok := m[w]; ok {
			w = x
		}
		b.WriteString(w)
	}
	for i := 0; i < len(s); {
		j := i + 1
		switch c := s[i]; {
		case c == '\'':
			for j < len(s) && s[j] != '\'' {
				j++
			}
			j = min(j+1, len(s))
			b.WriteString(s[i:j])
		case c == '"':
			for j < len(s) && s[j] != '"' {
				j++
			}
			put(s[i+1 : j])
			j = min(j+1, len(s))
		case word(c):
			for j < len(s) && word(s[j]) {
				j++
			}
			put(s[i:j])
		default:
			b.WriteByte(c)
		}
		i = j
	}
	return b.String()
}
