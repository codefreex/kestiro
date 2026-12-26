// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// SchemaChange is a statement that is about to change the structure of
// tables or empty them. The Guard database proxy reports it, so the tables
// are saved first (GAP-078). It is for MySQL and MariaDB: on PostgreSQL the
// proxy calls kestiro_before_change inside the agent's own transaction.
type SchemaChange struct {
	Tag       string // "DROP TABLE", "ALTER TABLE", "TRUNCATE", "RENAME TABLE" ...
	Statement string
	SessionID string
	Actor     Actor
	// Tables the statement changes; tables that do not exist are ignored.
	Tables []string
	// Rows says that the statement can lose values, so the rows are copied.
	Rows bool
	// Renames maps tables, and Columns columns, to their new names.
	Renames      map[string]string
	Columns      map[string]string
	ApprovalCode string
}

// PendingSchemaChange is a statement whose tables were saved and which has
// not run yet.
type PendingSchemaChange struct {
	t      *Target
	change SchemaChange
	event  int64
	saved  []SavedTable
	// Tables and Rows say what was saved.
	Tables []string
	Rows   int64
}

// BeforeSchemaChange records a schema change and saves the tables it
// touches. The caller runs the statement and then calls Done. When an error
// comes back the statement must not run.
func (t *Target) BeforeSchemaChange(ctx context.Context, c SchemaChange) (*PendingSchemaChange, error) {
	se, ok := t.d.(schemaEngine)
	if !ok || t.Engine == Postgres {
		return nil, fmt.Errorf("%s tables cannot be saved before a schema change", t.Engine.Label())
	}
	if err := t.upgrade(ctx); err != nil {
		return nil, err
	}
	if c.Actor == "" {
		c.Actor = ActorAgent
	}
	conn, err := t.DB.Conn(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	wctx := context.WithoutCancel(ctx)
	p := &PendingSchemaChange{t: t, change: c}
	if err := t.d.attribute(ctx, conn, Attribution{SessionID: c.SessionID, Actor: c.Actor}); err != nil {
		return nil, err
	}
	defer func() { _ = t.d.clearAttribution(wctx, conn) }()
	insert := `INSERT INTO kestiro_ddl_events(tag, statement, session_id, actor, held, approval_code, at) VALUES (?, ?, NULLIF(?, ''), ?, ?, NULLIF(?, ''), ?)`
	args := []any{c.Tag, shorten(c.Statement, 100000), c.SessionID, string(c.Actor), c.ApprovalCode != "", c.ApprovalCode, t.d.timeArg(t.now())}
	res, err := conn.ExecContext(ctx, insert, args...)
	if err == nil {
		p.event, err = res.LastInsertId()
	}
	if err != nil {
		if isMissingTable(err) {
			return nil, ErrNotCaptured
		}
		return nil, fmt.Errorf("record the schema change: %w", err)
	}
	for _, raw := range c.Tables {
		name := t.d.normalizeTable(raw)
		if strings.HasPrefix(strings.TrimPrefix(name, "public."), "kestiro_") || slices.Contains(p.Tables, name) {
			continue
		}
		id, err := se.saveTable(ctx, conn, name, "schema_change", c.Tag, p.event, "", c.Rows)
		if errors.Is(err, errNoTable) {
			continue
		}
		if err != nil {
			p.drop(wctx)
			if errors.Is(err, ErrNoSaved) {
				return nil, err
			}
			return nil, fmt.Errorf("%w: %s: %w", ErrNoSaved, displayTable(name), err)
		}
		s, err := t.savedTables(ctx, conn, `id = ?`, id)
		if err != nil || len(s) != 1 {
			p.drop(wctx)
			return nil, fmt.Errorf("%w: %s: %w", ErrNoSaved, displayTable(name), errors.Join(err, errors.New("the copy cannot be read")))
		}
		p.saved = append(p.saved, s[0])
		p.Tables = append(p.Tables, displayTable(name))
		p.Rows += s[0].Rows
	}
	return p, nil
}

func (p *PendingSchemaChange) drop(ctx context.Context) {
	ids := make([]any, 0, len(p.saved))
	for _, s := range p.saved {
		ids = append(ids, s.ID)
	}
	if len(ids) > 0 {
		_, _ = p.t.dropSavedCopies(ctx, p.t.DB, `id IN (`+marks(len(ids))+`)`, ids...)
	}
	_, _ = p.t.DB.ExecContext(ctx, p.t.d.rebind(`DELETE FROM kestiro_ddl_events WHERE id = ?`), p.event)
}

// Done finishes the record once the statement ran. When it failed, the
// copies are removed. Otherwise rows that changed between the copy and the
// statement are brought into the copy, and recording follows the new shape
// of the tables.
func (p *PendingSchemaChange) Done(ctx context.Context, failed error) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Minute)
	defer cancel()
	if failed != nil {
		p.drop(ctx)
		return nil
	}
	t := p.t
	var errs []error
	for _, s := range p.saved {
		if err := t.patchCopy(ctx, s); err != nil {
			errs = append(errs, fmt.Errorf("bring the saved copy of %s up to date: %w", displayTable(s.Table), err))
		}
		after := savedAfter{Columns: p.change.Columns}
		for from, to := range p.change.Renames {
			if t.d.normalizeTable(from) == s.Table {
				after.Table = t.d.normalizeTable(to)
			}
		}
		if after.Table != "" || len(after.Columns) > 0 {
			b, _ := json.Marshal(after)
			if _, err := t.DB.ExecContext(ctx, t.d.rebind(`UPDATE kestiro_saved SET after_state = ? WHERE id = ?`), string(b), s.ID); err != nil {
				errs = append(errs, err)
			}
		}
	}
	if _, err := t.Renew(ctx); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// patchCopy applies what was recorded after the copy was made.
func (t *Target) patchCopy(ctx context.Context, s SavedTable) error {
	if s.Copy == "" || len(s.Def.pk()) == 0 {
		return nil
	}
	list, err := t.changes(ctx, t.DB, ChangeFilter{Tables: []string{s.Table}, FromID: s.LastChange + 1})
	if err != nil || len(list) == 0 {
		return err
	}
	tbl := s.Def.table()
	tbl.Name = s.Copy
	tx, err := t.d.begin(ctx, t.DB, DefaultLockTimeout, false)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	put := func(key, row Row) error {
		for _, c := range tbl.PK {
			if _, ok := key[c]; !ok {
				return nil // recorded in the new shape of the table
			}
		}
		for _, c := range tbl.Writable() {
			if _, ok := row[c]; row != nil && !ok {
				return nil
			}
		}
		now, err := t.d.readRow(ctx, tx, tbl, key, true)
		if err != nil {
			return err
		}
		if now != nil {
			if err := t.d.deleteRow(ctx, tx, tbl, key); err != nil {
				return err
			}
		}
		if row != nil {
			return t.d.insertRow(ctx, tx, tbl, row)
		}
		return nil
	}
	last := s.LastChange
	for _, c := range list {
		if c.After == nil || canonical(keyOf(c.After, tbl.PK)) != canonical(c.Key) {
			if err := put(c.Key, nil); err != nil {
				return err
			}
		}
		if c.After != nil {
			if err := put(keyOf(c.After, tbl.PK), c.After); err != nil {
				return err
			}
		}
		last = max(last, c.ID)
	}
	if _, err := tx.ExecContext(ctx, t.d.rebind(`UPDATE kestiro_saved SET last_change = ?, saved_rows = (SELECT COUNT(*) FROM `+t.d.quote(s.Copy)+`) WHERE id = ?`), last, s.ID); err != nil {
		return err
	}
	return tx.Commit()
}

type shapeKey struct{ t *Target }

// lockShapes lets one Kestiro process at a time change how a MySQL or
// MariaDB database is recorded: replacing triggers takes several statements
// there, and none of them can be rolled back. The returned context is for
// the calls that follow, so that they do not wait for the caller itself.
func (t *Target) lockShapes(ctx context.Context) (context.Context, func(), error) {
	if !isMySQL(t.d) || ctx.Value(shapeKey{t}) != nil {
		return ctx, func() {}, nil
	}
	conn, err := t.DB.Conn(ctx)
	if err != nil {
		return ctx, nil, err
	}
	const name = `CONCAT('kestiro ', LEFT(DATABASE(), 50))`
	var got *int
	if err := conn.QueryRowContext(ctx, `SELECT GET_LOCK(`+name+`, 60)`).Scan(&got); err != nil {
		conn.Close()
		if ctx.Err() != nil {
			return ctx, nil, ctx.Err()
		}
		// Some clusters do not allow named locks; two processes then only
		// risk an error that the next run repairs.
		return ctx, func() {}, nil
	}
	if got == nil || *got != 1 {
		conn.Close()
		return ctx, nil, errors.New("another Kestiro process is changing how this database is recorded; try again in a minute")
	}
	return context.WithValue(ctx, shapeKey{t}, true), func() {
		_, _ = conn.ExecContext(context.WithoutCancel(ctx), `DO RELEASE_LOCK(`+name+`)`)
		conn.Close()
	}, nil
}

// Renew makes recording follow tables whose columns or names changed since
// it was set up, and returns those tables. Triggers on MySQL, MariaDB and
// SQLite name every column, so after a schema change that did not go through
// the Guard database proxy this must run soon; until then a change to such a
// table is not recorded (it never fails because of Kestiro).
func (t *Target) Renew(ctx context.Context) ([]string, error) {
	if t.Engine == Postgres {
		return nil, nil // its triggers record whatever columns a row has
	}
	ctx, unlock, err := t.lockShapes(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	tr, err := t.tracked(ctx, t.DB)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, x := range tr {
		name := x.Table
		tbl, err := t.d.describe(ctx, t.DB, name)
		if errors.Is(err, errNoTable) {
			if m, ok := t.d.(*mysqlDialect); ok {
				if to, err := m.movedTo(ctx, t.DB, name); err != nil {
					return out, err
				} else if to != "" {
					name = to
					tbl, err = t.d.describe(ctx, t.DB, name)
					if err != nil {
						return out, err
					}
				}
			}
			if tbl == nil {
				continue
			}
		} else if err != nil {
			return out, err
		}
		ok, err := t.d.triggersPresent(ctx, t.DB, name)
		if err != nil {
			return out, err
		}
		if len(tbl.PK) == 0 || ok && name == x.Table && tbl.Signature() == x.Signature {
			continue
		}
		stale, err := getSetting(ctx, t.d, t.DB, "stale:"+x.Table)
		if err != nil {
			return out, err
		}
		if err := t.d.installTable(ctx, t.DB, tbl); err != nil {
			return out, err
		}
		if _, err := t.DB.ExecContext(ctx, t.d.rebind(`DELETE FROM kestiro_tracked WHERE table_name IN (?, ?)`), x.Table, name); err != nil {
			return out, err
		}
		if _, err := t.DB.ExecContext(ctx, t.d.rebind(`INSERT INTO kestiro_tracked(table_name, pk_cols, columns_sig, installed_at) VALUES (?,?,?,?)`),
			name, strings.Join(tbl.PK, pgSep), tbl.Signature(), t.now().UTC().Format(timeFormat)); err != nil {
			return out, err
		}
		if stale != "" { // some changes were missed
			if err := setSetting(ctx, t.d, t.DB, "gap:"+name, stale+"|"+t.now().UTC().Format(timeFormat)); err != nil {
				return out, err
			}
			if _, err := t.DB.ExecContext(ctx, t.d.rebind(`DELETE FROM kestiro_settings WHERE key = ?`), "stale:"+x.Table); err != nil {
				return out, err
			}
		}
		out = append(out, displayTable(name))
	}
	if len(out) > 0 {
		return out, t.links(ctx, t.DB)
	}
	return nil, nil
}

// gaps says for which tables some changes were not recorded, and when.
func (t *Target) gaps(ctx context.Context, q queryer) (map[string]string, error) {
	rows, err := q.QueryContext(ctx, t.d.rebind(`SELECT `+t.d.quote("key")+`, value FROM kestiro_settings WHERE `+t.d.quote("key")+` LIKE 'gap:%' OR `+t.d.quote("key")+` LIKE 'stale:%'`))
	if err != nil {
		return nil, fmt.Errorf("read recovery settings: %w", err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		_, table, _ := strings.Cut(k, ":")
		from, to, _ := strings.Cut(v, "|")
		a, b := parseTimeText(from), parseTimeText(to)
		if b.IsZero() {
			out[table] = fmt.Sprintf("since %s", a.Format("2 Jan 2006 15:04 UTC"))
		} else {
			out[table] = fmt.Sprintf("between %s and %s", a.Format("2 Jan 2006 15:04 UTC"), b.Format("2 Jan 2006 15:04 UTC"))
		}
	}
	return out, rows.Err()
}
