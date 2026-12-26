// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
)

// Bringing a MySQL or MariaDB table back. Both servers end the transaction
// at every schema change, so the wanted table is built and filled under
// another name while everybody keeps working. Rows that change meanwhile are
// carried over from the change history, and one RENAME then puts the new
// table in the place of the old one. The old table is kept: it is the copy
// an undo reads, and until the recovery is finished it can go straight back.

// swapEngine is an engine that brings tables back outside the transaction.
type swapEngine interface {
	swapTables(ctx context.Context, t *Target, q queryer, works []*restoreWork, recoveryID string, undo bool) (*swapped, error)
	// orphans lists rows that point at rows which do not exist, in tables
	// that were swapped.
	orphans(ctx context.Context, q queryer, works []*restoreWork) ([]string, error)
}

// swapped is a finished swap that can still be taken back.
type swapped struct {
	notes []string
	// revert puts the earlier tables back. It fails, and leaves the tables
	// as they are, when other people changed them since.
	revert func(ctx context.Context) error
	// finish removes what is no longer needed.
	finish func(ctx context.Context) error
}

type mySwap struct {
	w       *restoreWork
	fresh   string // the table being built
	old     string // where the present table goes
	keepOld bool
	ready   bool // fresh is a finished table: use it as it is
}

func (d *mysqlDialect) swapTables(ctx context.Context, t *Target, q queryer, works []*restoreWork, recoveryID string, undo bool) (*swapped, error) {
	h := sha256.Sum256([]byte(recoveryID + strconv.FormatBool(undo)))
	tag := hex.EncodeToString(h[:5])
	var list []*mySwap
	for i, w := range works {
		s := &mySwap{w: w, fresh: fmt.Sprintf("kestiro_new_%s_%d", tag, i), old: fmt.Sprintf("kestiro_old_%s_%d", tag, i)}
		if !undo && w.have != "" {
			err := q.QueryRowContext(ctx, `SELECT copy_table FROM kestiro_saved WHERE reason = 'recovery' AND recovery_id = ? AND table_name = ?`, recoveryID, w.have).Scan(&s.old)
			if err != nil {
				return nil, fmt.Errorf("find where to keep %s: %w", w.have, err)
			}
			s.keepOld = true
		}
		if w.take != "" {
			s.fresh, s.ready = w.take, true
		}
		list = append(list, s)
	}
	// The snapshot tells changes that were still open when the copying
	// began from those it already saw.
	snap, err := t.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return nil, err
	}
	defer snap.Rollback()
	var mark int64
	if err := snap.QueryRowContext(ctx, `SELECT COALESCE(MAX(id), 0) FROM kestiro_changes`).Scan(&mark); err != nil {
		return nil, err
	}
	done := false
	defer func() {
		for _, s := range list {
			if !done && !s.ready {
				_, _ = t.DB.ExecContext(context.WithoutCancel(ctx), `DROP TABLE IF EXISTS `+myQuote(s.fresh))
			}
		}
	}()
	if _, err := q.ExecContext(ctx, `SET @kestiro_saving = 1, foreign_key_checks = 0`); err != nil {
		return nil, err
	}
	defer func() {
		_, _ = q.ExecContext(context.WithoutCancel(ctx), `SET @kestiro_saving = NULL, foreign_key_checks = 1`)
	}()
	next := map[*mySwap]int64{}
	for _, s := range list {
		next[s] = mark
		if s.w.want == nil || s.ready {
			next[s] = s.w.mark
			continue
		}
		if err := d.build(ctx, q, s); err != nil {
			return nil, fmt.Errorf("build %s again: %w", s.w.name, err)
		}
		if s.w.have == "" {
			continue
		}
		for round := 0; round < 20; round++ {
			keys, last, err := d.changedKeys(ctx, q, nil, s.w, next[s], mark)
			if err != nil {
				return nil, err
			}
			if err := d.carry(ctx, q, s, s.fresh, s.w.have, keys); err != nil {
				return nil, err
			}
			next[s] = last
			if len(keys) < 20 {
				break
			}
		}
	}
	// Triggers that record changes are in place before anybody can write to
	// the new table.
	var moves []string
	for _, s := range list {
		if s.w.want != nil {
			if tbl, err := d.describe(ctx, q, s.fresh); err != nil {
				return nil, err
			} else if len(tbl.PK) > 0 {
				tbl.Name = s.w.name
				if err := d.installOn(ctx, q, tbl, s.fresh, tag); err != nil {
					return nil, err
				}
			}
		}
		if s.w.have != "" {
			moves = append(moves, myQuote(s.w.have)+" TO "+myQuote(s.old))
		}
	}
	for _, s := range list {
		if s.w.want != nil {
			moves = append(moves, myQuote(s.fresh)+" TO "+myQuote(s.w.name))
		}
	}
	// From here on nothing may be left half done.
	ctx = context.WithoutCancel(ctx)
	if _, err := q.ExecContext(ctx, `RENAME TABLE `+strings.Join(moves, ", ")); err != nil {
		return nil, fmt.Errorf("swap the tables: %w", err)
	}
	done = true
	out := &swapped{}
	var after int64
	if err := q.QueryRowContext(ctx, `SELECT COALESCE(MAX(id), 0) FROM kestiro_changes`).Scan(&after); err != nil {
		return nil, err
	}
	out.revert = func(ctx context.Context) error {
		_, _ = q.ExecContext(ctx, `ROLLBACK`)
		conn, err := t.DB.Conn(ctx) // the old connection may be gone
		if err != nil {
			return err
		}
		defer conn.Close()
		return d.revertSwap(ctx, t, conn, list, after, recoveryID)
	}
	out.finish = func(ctx context.Context) error {
		for _, s := range list {
			if s.w.have != "" && !s.keepOld {
				if _, err := t.DB.ExecContext(ctx, `DROP TABLE IF EXISTS `+myQuote(s.old)); err != nil {
					return err
				}
			}
		}
		return nil
	}
	fail := func(err error) (*swapped, error) {
		if rerr := out.revert(context.WithoutCancel(ctx)); rerr != nil {
			return nil, fmt.Errorf("%w; %w", err, rerr)
		}
		return nil, err
	}
	// Everybody who was writing to the old tables is finished now.
	for _, s := range list {
		if s.w.have == "" {
			continue
		}
		keys, _, err := d.changedKeys(ctx, q, snap, s.w, next[s], mark)
		if err != nil {
			return fail(err)
		}
		if s.w.want == nil || s.ready {
			if len(keys) > 0 {
				return fail(fmt.Errorf("%w: %s", ErrChangedSince, s.w.have))
			}
			continue
		}
		if err := d.carryLast(ctx, q, s, keys); err != nil {
			return fail(err)
		}
	}
	notes, err := d.dress(ctx, q, list, false)
	if err != nil {
		return fail(err)
	}
	out.notes = notes
	if err := t.links(ctx, q); err != nil {
		return fail(err)
	}
	for _, s := range list {
		if s.w.want == nil || len(s.w.want.Triggers) == 0 {
			continue
		}
		var n int64
		if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM kestiro_changes WHERE table_name = ? AND id > ?`, s.w.name, after).Scan(&n); err != nil {
			return fail(err)
		}
		if n > 0 {
			out.notes = append(out.notes, fmt.Sprintf("%s in %s while its triggers were being put back, so the triggers may not have run for %s.", plural64(n, "row changed", "rows changed"), s.w.name, plural64(n, "it", "them")))
		}
	}
	return out, nil
}

// build creates and fills the new version of a table.
func (d *mysqlDialect) build(ctx context.Context, q queryer, s *mySwap) error {
	want := *s.w.want
	bare := want.PartitionKey == ""
	if _, err := q.ExecContext(ctx, `DROP TABLE IF EXISTS `+myQuote(s.fresh)); err != nil {
		return err
	}
	create := d.myCreate(&want, s.fresh, bare)
	if !d.maria && s.w.have == "" { // no other table holds the names of the checks
		var checks []string
		for _, c := range want.Constraints {
			if c.Kind == "c" {
				checks = append(checks, strings.Replace(c.Def, myQuote(want.Name+"_chk_"), myQuote(s.fresh+"_chk_"), 1))
			}
		}
		if len(checks) > 0 {
			i := strings.LastIndex(create, "\n)")
			create = create[:i] + ",\n  " + strings.Join(checks, ",\n  ") + create[i:]
		}
	}
	if _, err := q.ExecContext(ctx, create); err != nil {
		return err
	}
	var cols []string
	for _, c := range want.Columns {
		if c.Generated == "" {
			cols = append(cols, myQuote(c.Name))
		}
	}
	for _, f := range s.w.fills {
		if _, err := q.ExecContext(ctx, `INSERT INTO `+myQuote(s.fresh)+` (`+strings.Join(cols, ", ")+`) `+strings.ReplaceAll(f.query(f.cols), myHave, myQuote(s.w.have))); err != nil {
			return err
		}
	}
	if !bare {
		return nil
	}
	// Indexes are built faster once the rows are there.
	have, err := d.tableDef(ctx, q, s.fresh)
	if err != nil {
		return err
	}
	var adds []string
	for _, i := range want.Indexes {
		if !slices.ContainsFunc(have.Indexes, func(o ObjectDef) bool { return o.Name == i.Name }) {
			adds = append(adds, "ADD "+i.Def)
		}
	}
	if len(adds) > 0 {
		if _, err := q.ExecContext(ctx, `ALTER TABLE `+myQuote(s.fresh)+` `+strings.Join(adds, ", ")); err != nil {
			return err
		}
	}
	return nil
}

// changedKey is a row with its value before the first and after the last
// change.
type changedKey struct{ key, before, after Row }

// changedKeys lists rows of a table that changed after the change history id
// from. With snap, changes that were open when it was taken are listed too.
func (d *mysqlDialect) changedKeys(ctx context.Context, q queryer, snap queryer, w *restoreWork, from, mark int64) ([]changedKey, int64, error) {
	read := func(where string, args ...any) ([]changedKey, int64, error) {
		rows, err := q.QueryContext(ctx, `SELECT id, pk, before_image, after_image FROM kestiro_changes WHERE table_name = ? AND `+where+` ORDER BY id`, append([]any{w.haveName()}, args...)...)
		if err != nil {
			return nil, from, fmt.Errorf("read change history: %w", err)
		}
		defer rows.Close()
		var out []changedKey
		at := map[string]int{}
		last := from
		put := func(k changedKey) {
			c := canonical(k.key)
			if i, ok := at[c]; ok {
				out[i].after = k.after
				return
			}
			at[c] = len(out)
			out = append(out, k)
		}
		for rows.Next() {
			var id int64
			var pk string
			var before, after sql.NullString
			if err := rows.Scan(&id, &pk, &before, &after); err != nil {
				return nil, from, err
			}
			key, err := decodeRow([]byte(pk))
			if err != nil {
				return nil, from, err
			}
			img, err := decodeRow([]byte(after.String))
			if err != nil {
				return nil, from, err
			}
			was, err := decodeRow([]byte(before.String))
			if err != nil {
				return nil, from, err
			}
			moved := img != nil && canonical(keyOf(img, w.haveDef.pk())) != canonical(key)
			if moved { // the row has another key now
				put(changedKey{key: keyOf(img, w.haveDef.pk()), after: img})
				img = nil
			}
			put(changedKey{key: key, before: was, after: img})
			last = max(last, id)
		}
		return out, last, rows.Err()
	}
	if snap == nil {
		return read(`id > ?`, from)
	}
	const span = 1_000_000
	ids := func(q queryer) (map[int64]bool, error) {
		rows, err := q.QueryContext(ctx, `SELECT id FROM kestiro_changes WHERE table_name = ? AND id <= ? AND id > ?`, w.haveName(), mark, mark-span)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		out := map[int64]bool{}
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				return nil, err
			}
			out[id] = true
		}
		return out, rows.Err()
	}
	seen, err := ids(snap)
	if err != nil {
		return nil, from, err
	}
	now, err := ids(q)
	if err != nil {
		return nil, from, err
	}
	where, args := `(id > ?`, []any{from}
	for id := range now {
		if !seen[id] && len(args) < 5000 {
			where += ` OR id = ?`
			args = append(args, id)
		}
	}
	return read(where+`)`, args...)
}

// haveName is the name changes to the present table are recorded under.
func (w *restoreWork) haveName() string { return w.have }

// wantKey translates a key of the present table to the wanted one.
func (s *mySwap) wantKey(want *Table, key Row) Row {
	m := colMap(s.w.want, s.w.haveDef, nil)
	out := Row{}
	for _, c := range want.PK {
		h := c
		if x := m[c]; x != nil {
			h = x.Name
		}
		out[c] = key[h]
	}
	return out
}

// carry writes the present values of keys from the table src into dst.
func (d *mysqlDialect) carry(ctx context.Context, q queryer, s *mySwap, dst, src string, keys []changedKey) error {
	if len(keys) == 0 {
		return nil
	}
	want, hs := s.w.want.table(), s.w.haveDef.table()
	want.Name = dst
	var cols []string
	for _, c := range want.Writable() {
		cols = append(cols, myQuote(c))
	}
	for _, k := range keys {
		where, args := myWhere(want, want.PK, s.wantKey(want, k.key), "")
		if _, err := q.ExecContext(ctx, `DELETE FROM `+myQuote(dst)+` WHERE `+where, args...); err != nil {
			return err
		}
		// The first source is the present table; a row that is gone from it
		// was removed on purpose, so saved copies do not bring it back.
		f := s.w.fills[0]
		cond, args := myWhere(hs, hs.PK, k.key, "b")
		if _, err := q.ExecContext(ctx, `INSERT INTO `+myQuote(dst)+` (`+strings.Join(cols, ", ")+`) `+strings.ReplaceAll(f.query(f.cols, cond), myHave, myQuote(src)), args...); err != nil {
			return fmt.Errorf("carry over a row that changed meanwhile: %w", err)
		}
	}
	return nil
}

// carryLast brings in what was written to the old table right before the
// swap. The new table is in use by now, so a row somebody changed there
// already is merged field by field.
func (d *mysqlDialect) carryLast(ctx context.Context, q queryer, s *mySwap, keys []changedKey) error {
	want, hs := s.w.want.table(), s.w.haveDef.table()
	want.Name, hs.Name = s.w.name, s.old
	for _, k := range keys {
		if err := d.again(ctx, q); err != nil {
			return err
		}
		wk := s.wantKey(want, k.key)
		now, err := d.readRow(ctx, q, want, wk, true)
		if err != nil {
			return err
		}
		last, err := d.readRow(ctx, q, hs, k.key, false)
		if err != nil {
			return err
		}
		was, last := s.w.image(k.before, math.MaxInt64, true), s.w.image(last, math.MaxInt64, true)
		equal := func(a, b Row) bool { // on the columns both know
			if a == nil || b == nil {
				return a == nil && b == nil
			}
			for _, f := range changedFields(a, b) {
				_, x := a[f]
				_, y := b[f]
				if x && y && !isGenerated(want, f) {
					return false
				}
			}
			return true
		}
		switch {
		case equal(now, was):
			err = d.carry(ctx, q, s, s.w.name, s.old, []changedKey{k})
		case now != nil && was != nil && last != nil:
			set := Row{}
			for f, v := range difference(want, was, last) {
				if valueEqual(now[f], was[f]) {
					set[f] = v
				}
			}
			if len(set) > 0 {
				err = d.updateRow(ctx, q, want, wk, set)
			}
		}
		if err != nil {
			return err
		}
		if _, err := q.ExecContext(ctx, `COMMIT`); err != nil {
			return err
		}
	}
	return nil
}

// dress moves triggers, checks and foreign keys from the table that went to
// the one that came. back does the same the other way round.
func (d *mysqlDialect) dress(ctx context.Context, q queryer, list []*mySwap, back bool) ([]string, error) {
	type pair struct {
		in, out     string // the table in place, the table aside ("" none)
		def, outDef *TableDef
	}
	var pairs []pair
	inWork := map[string]bool{}
	for _, s := range list {
		p := pair{in: s.w.name, def: s.w.want, outDef: s.w.haveDef}
		if s.w.have != "" {
			p.out = s.old
		}
		if back {
			p = pair{in: s.w.have, def: s.w.haveDef, outDef: s.w.want}
			if s.w.want != nil {
				p.out = s.fresh
			}
		}
		if p.def != nil {
			inWork[p.in] = true
		}
		pairs = append(pairs, p)
	}
	var notes []string
	for _, p := range pairs { // names must be free before they are used again
		if p.out == "" {
			continue
		}
		now, err := d.tableDef(ctx, q, p.out)
		if err != nil || now == nil {
			return nil, errors.Join(err, errNoTableIf(now == nil, p.out))
		}
		for _, g := range now.Triggers {
			if _, err := q.ExecContext(ctx, `DROP TRIGGER IF EXISTS `+myQuote(g.Name)); err != nil {
				return nil, err
			}
		}
		if err := d.removeTable(ctx, q, p.out); err != nil {
			return nil, err
		}
		var drops []string
		for _, c := range now.Constraints {
			switch {
			case c.Kind == "f":
				drops = append(drops, "DROP FOREIGN KEY "+myQuote(c.Name))
			case c.Kind == "c" && !d.maria:
				drops = append(drops, "DROP CHECK "+myQuote(c.Name))
			}
		}
		if len(drops) > 0 {
			if _, err := q.ExecContext(ctx, `ALTER TABLE `+myQuote(p.out)+` `+strings.Join(drops, ", ")); err != nil {
				return nil, err
			}
		}
		// Keys of other tables followed the table that went.
		for _, f := range now.Inbound {
			if strings.HasPrefix(f.Table, "kestiro_") {
				continue
			}
			if _, err := q.ExecContext(ctx, `ALTER TABLE `+myQuote(f.Table)+` DROP FOREIGN KEY `+myQuote(f.Name)); err != nil {
				return nil, err
			}
		}
	}
	for _, p := range pairs {
		if p.def == nil {
			continue
		}
		now, err := d.tableDef(ctx, q, p.in)
		if err != nil || now == nil {
			return nil, errors.Join(err, errNoTableIf(now == nil, p.in))
		}
		has := map[string]bool{}
		for _, c := range now.Constraints {
			has[c.Name] = true
		}
		var adds []string
		for _, c := range p.def.Constraints {
			if !has[c.Name] && (c.Kind == "f" || c.Kind == "c") {
				adds = append(adds, "ADD "+c.Def)
			}
		}
		if len(adds) > 0 {
			if _, err := q.ExecContext(ctx, `ALTER TABLE `+myQuote(p.in)+` `+strings.Join(adds, ", ")); err != nil {
				return nil, err
			}
		}
		for _, g := range p.def.Triggers {
			note, err := d.addTrigger(ctx, q, p.in, g)
			if err != nil {
				return nil, err
			}
			if note != "" {
				notes = append(notes, note)
			}
		}
	}
	for _, p := range pairs {
		if p.def == nil {
			// Keys of other tables point at the name again, as they did
			// while the table was missing.
			if p.outDef != nil {
				for _, f := range p.outDef.Inbound {
					if !inWork[f.Table] && !strings.HasPrefix(f.Table, "kestiro_") {
						if _, err := q.ExecContext(ctx, `ALTER TABLE `+myQuote(f.Table)+` ADD `+f.Def); err != nil {
							return nil, fmt.Errorf("keep foreign key %s of %s: %w", f.Name, f.Table, err)
						}
					}
				}
			}
			continue
		}
		var outer []InboundDef
		if p.outDef != nil {
			outer = p.outDef.Inbound
		}
		for _, f := range unionInbound(p.def.Inbound, outer) {
			if inWork[f.Table] || strings.HasPrefix(f.Table, "kestiro_") {
				continue // its own definition says it
			}
			var n int
			if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ?`, f.Table).Scan(&n); err != nil {
				return nil, err
			}
			if n == 0 {
				continue
			}
			if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM information_schema.TABLE_CONSTRAINTS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND CONSTRAINT_NAME = ?`, f.Table, f.Name).Scan(&n); err != nil {
				return nil, err
			}
			if n > 0 {
				continue
			}
			def := f.Def
			if _, ref, _ := parseFK(def); ref != p.in {
				def = strings.Replace(def, " REFERENCES "+myQuote(ref)+" ", " REFERENCES "+myQuote(p.in)+" ", 1)
			}
			if _, err := q.ExecContext(ctx, `ALTER TABLE `+myQuote(f.Table)+` ADD `+def); err != nil {
				return nil, fmt.Errorf("point %s.%s at the table again: %w", f.Table, f.Name, err)
			}
		}
	}
	return notes, nil
}

func errNoTableIf(missing bool, name string) error {
	if missing {
		return fmt.Errorf("table %s: %w", name, errNoTable)
	}
	return nil
}

// addTrigger creates a customer's trigger with the settings it had.
func (d *mysqlDialect) addTrigger(ctx context.Context, q queryer, on string, g ObjectDef) (string, error) {
	if _, err := q.ExecContext(ctx, `SET sql_mode = ?`, g.Enabled); err != nil {
		return "", err
	}
	defer func() {
		_, _ = q.ExecContext(context.WithoutCancel(ctx), `SET sql_mode = ?`, mysqlMode)
	}()
	text := myOnTable.ReplaceAllStringFunc(g.Def, func(m string) string { return " ON " + myQuote(on) + " FOR EACH ROW " })
	_, err := q.ExecContext(ctx, text)
	if err != nil && (myErr(err, 1227) || myErr(err, 1449)) {
		// This login may not create triggers in another login's name.
		if m := myDefiner.FindStringSubmatch(text); m != nil {
			if _, err = q.ExecContext(ctx, strings.Replace(text, "DEFINER="+m[1]+" ", "", 1)); err == nil {
				return fmt.Sprintf("Trigger %s runs with the rights of this login now, because it may not create triggers for %s.", g.Name, strings.ReplaceAll(m[1], "`", "")), nil
			}
		}
	}
	if err != nil {
		return "", fmt.Errorf("create trigger %s: %w", g.Name, err)
	}
	return "", nil
}

// revertSwap puts the earlier tables back in place.
func (d *mysqlDialect) revertSwap(ctx context.Context, t *Target, q queryer, list []*mySwap, after int64, recoveryID string) error {
	if _, err := q.ExecContext(ctx, fmt.Sprintf(`SET @kestiro_saving = 1, foreign_key_checks = 0, time_zone = '+00:00', sql_mode = '%s'`, mysqlMode)); err != nil {
		return err
	}
	defer func() {
		_, _ = q.ExecContext(ctx, `SET @kestiro_saving = NULL, foreign_key_checks = 1`)
	}()
	var moves []string
	for _, s := range list {
		if s.w.want == nil {
			continue
		}
		var n int64
		if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM kestiro_changes WHERE table_name = ? AND id > ? AND COALESCE(session_id, '') NOT LIKE ?`, s.w.name, after, recoveryID+"%").Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return fmt.Errorf("table %s is back, and because %s changed in it meanwhile it stays, although the rest of the recovery failed. Preview the recovery again to finish it", s.w.name, plural64(n, "row was", "rows were"))
		}
		moves = append(moves, myQuote(s.w.name)+" TO "+myQuote(s.fresh))
	}
	for _, s := range list {
		if s.w.have != "" {
			moves = append(moves, myQuote(s.old)+" TO "+myQuote(s.w.have))
		}
	}
	if _, err := q.ExecContext(ctx, `RENAME TABLE `+strings.Join(moves, ", ")); err != nil {
		return fmt.Errorf("put the earlier tables back: %w", err)
	}
	if _, err := d.dress(ctx, q, list, true); err != nil {
		return fmt.Errorf("put the earlier tables back: %w", err)
	}
	for _, s := range list {
		if s.w.want != nil && !s.ready {
			if _, err := q.ExecContext(ctx, `DROP TABLE IF EXISTS `+myQuote(s.fresh)); err != nil {
				return err
			}
		}
		if s.w.have != "" && s.w.haveDef != nil && len(s.w.haveDef.pk()) > 0 {
			tbl, err := d.describe(ctx, q, s.w.have)
			if err != nil {
				return err
			}
			if err := d.installTable(ctx, q, tbl); err != nil {
				return err
			}
		}
	}
	return t.links(ctx, q)
}

func (d *mysqlDialect) orphans(ctx context.Context, q queryer, works []*restoreWork) ([]string, error) {
	var out []string
	check := func(child string, o ObjectDef) error {
		cols, ref, refCols := parseFK(o.Def)
		if ref == "" || strings.Contains(ref, ".") {
			return nil
		}
		var on, set []string
		for i, c := range cols {
			on = append(on, "p."+myQuote(refCols[i])+" = c."+myQuote(c))
			set = append(set, "c."+myQuote(c)+" IS NOT NULL")
		}
		var n int64
		if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+myQuote(child)+` AS c WHERE `+strings.Join(set, " AND ")+` AND NOT EXISTS (SELECT 1 FROM `+myQuote(ref)+` AS p WHERE `+strings.Join(on, " AND ")+`)`).Scan(&n); err != nil && isMissingTable(err) {
			out = append(out, fmt.Sprintf("%s needs table %s, which does not exist (foreign key %s)", child, ref, o.Name))
			return nil
		} else if err != nil {
			return fmt.Errorf("check foreign key %s of %s: %w", o.Name, child, err)
		}
		if n > 0 {
			out = append(out, fmt.Sprintf("%s in %s would point at rows of %s that do not exist (foreign key %s)", plural64(n, "row", "rows"), child, ref, o.Name))
		}
		return nil
	}
	for _, w := range works {
		if w.want == nil {
			continue
		}
		now, err := d.tableDef(ctx, q, w.name)
		if err != nil || now == nil {
			return nil, errors.Join(err, errNoTableIf(now == nil, w.name))
		}
		for _, c := range now.Constraints {
			if c.Kind == "f" {
				if err := check(w.name, c); err != nil {
					return nil, err
				}
			}
		}
		for _, f := range now.Inbound {
			if err := check(f.Table, ObjectDef{Name: f.Name, Def: f.Def}); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}
