// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// SQLite capture uses AFTER INSERT/UPDATE/DELETE triggers per table. The
// writer's session lives in the one-row table kestiro_session: the SDK (or
// any application) sets it at the start of an agent transaction and clears
// it before commit (see BeginAttributed). SQLite allows one writer at a
// time, so the row always belongs to the transaction that is writing.
//
// SQLite has no hook for DROP TABLE or ALTER TABLE, so schema changes cannot
// be held inside the database. Kestiro notices them afterwards by comparing
// table shapes with the ones recorded at capture time.
type sqliteDialect struct{}

// Row images are JSON, which has no bytes type: a blob is stored as text
// with blobPrefix. Text that itself starts with escapePrefix is stored
// with textPrefix in front, so it can never be read back as a blob.
const (
	blobPrefix   = "kst:blob:"
	textPrefix   = "kst:text:"
	escapePrefix = "kst:"
)

// Blob reports whether a text from a row image stands for bytes, and says
// how many they are and what they are in hexadecimal.
func Blob(s string) (size int, hexText string, ok bool) {
	h, ok := strings.CutPrefix(s, blobPrefix)
	return len(h) / 2, h, ok
}

// PlainText returns a text from a row image as it is in the database.
func PlainText(s string) string { return strings.TrimPrefix(s, textPrefix) }

func (sqliteDialect) engine() Engine                 { return SQLite }
func (sqliteDialect) normalizeTable(n string) string { return strings.TrimSpace(n) }
func (sqliteDialect) rebind(q string) string         { return q }
func (sqliteDialect) timeArg(t time.Time) any {
	return t.UTC().Format("2006-01-02T15:04:05.000Z")
}

func (sqliteDialect) quote(n string) string { return quoteIdent(n) }

func (sqliteDialect) busy(err error) bool {
	s := err.Error()
	return strings.Contains(s, "SQLITE_BUSY") || strings.Contains(s, "database is locked")
}

func (sqliteDialect) begin(ctx context.Context, db *sql.DB, _ time.Duration, _ bool) (*sql.Tx, error) {
	return db.BeginTx(ctx, nil)
}

func (sqliteDialect) userTriggers(ctx context.Context, q queryer, table string) ([]ObjectDef, error) {
	rows, err := q.QueryContext(ctx, `SELECT name, 'O', sql FROM sqlite_master WHERE type = 'trigger' AND tbl_name = ? COLLATE NOCASE AND name NOT LIKE 'kestiro\_%' ESCAPE '\' ORDER BY name`, table)
	return scanTriggers(rows, err, table)
}

// pauseTrigger drops a trigger; resumeTrigger creates it again from its own
// text. SQLite does both inside the transaction.
func (sqliteDialect) pauseTrigger(ctx context.Context, q queryer, _ string, o ObjectDef) error {
	_, err := q.ExecContext(ctx, `DROP TRIGGER `+quoteIdent(o.Name))
	return err
}

func (sqliteDialect) resumeTrigger(ctx context.Context, q queryer, _ string, o ObjectDef) error {
	_, err := q.ExecContext(ctx, o.Def)
	return err
}

func (d sqliteDialect) allRows(ctx context.Context, q queryer, t *Table) ([]Row, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+sqliteRowJSON(t, "r")+` FROM `+t.from(d)+` AS r`)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", t.Name, err)
	}
	return pgRows(rows)
}

func (sqliteDialect) listTables(ctx context.Context, q queryer) ([]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type='table'
		AND name NOT LIKE 'sqlite\_%' ESCAPE '\' AND name NOT LIKE 'kestiro\_%' ESCAPE '\' ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("list tables: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func (sqliteDialect) describe(ctx context.Context, q queryer, name string) (*Table, error) {
	rows, err := q.QueryContext(ctx, `SELECT name, type, "notnull", pk, hidden FROM pragma_table_xinfo(?)`, name)
	if err != nil {
		return nil, fmt.Errorf("describe %s: %w", name, err)
	}
	t := &Table{Name: name}
	type pkc struct {
		name string
		pos  int
	}
	var pks []pkc
	for rows.Next() {
		var cn, ct string
		var nn, pk, hidden int
		if err := rows.Scan(&cn, &ct, &nn, &pk, &hidden); err != nil {
			rows.Close()
			return nil, err
		}
		if hidden == 1 {
			continue
		}
		t.Columns = append(t.Columns, Column{Name: cn, Type: ct, NotNull: nn == 1, Generated: hidden >= 2})
		if pk > 0 {
			pks = append(pks, pkc{cn, pk})
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(t.Columns) == 0 {
		return nil, errNoTable
	}
	for i := 1; i <= len(pks); i++ {
		for _, p := range pks {
			if p.pos == i {
				t.PK = append(t.PK, p.name)
			}
		}
	}
	// Foreign keys.
	frows, err := q.QueryContext(ctx, `SELECT id, "table", "from", "to" FROM pragma_foreign_key_list(?) ORDER BY id, seq`, name)
	if err != nil {
		return nil, fmt.Errorf("read foreign keys of %s: %w", name, err)
	}
	byID := map[int]*ForeignKey{}
	var order []int
	for frows.Next() {
		var id int
		var parent, from string
		var to sql.NullString
		if err := frows.Scan(&id, &parent, &from, &to); err != nil {
			frows.Close()
			return nil, err
		}
		fk, ok := byID[id]
		if !ok {
			fk = &ForeignKey{RefTable: parent}
			byID[id] = fk
			order = append(order, id)
		}
		fk.Columns = append(fk.Columns, from)
		fk.RefColumns = append(fk.RefColumns, nullString(to))
	}
	frows.Close()
	for _, id := range order {
		t.FKs = append(t.FKs, *byID[id])
	}
	// Unique indexes (full, on plain columns).
	irows, err := q.QueryContext(ctx, `SELECT name, "unique", origin, partial FROM pragma_index_list(?) ORDER BY name`, name)
	if err != nil {
		return nil, fmt.Errorf("read indexes of %s: %w", name, err)
	}
	var idx []string
	for irows.Next() {
		var n, origin string
		var uniq, partial int
		if err := irows.Scan(&n, &uniq, &origin, &partial); err != nil {
			irows.Close()
			return nil, err
		}
		if uniq == 1 && origin != "pk" && partial == 0 {
			idx = append(idx, n)
		}
	}
	irows.Close()
	for _, n := range idx {
		crows, err := q.QueryContext(ctx, `SELECT name FROM pragma_index_info(?) ORDER BY seqno`, n)
		if err != nil {
			return nil, err
		}
		var cols []string
		ok := true
		for crows.Next() {
			var c sql.NullString
			if err := crows.Scan(&c); err != nil {
				crows.Close()
				return nil, err
			}
			if !c.Valid {
				ok = false
			}
			cols = append(cols, c.String)
		}
		crows.Close()
		if ok && len(cols) > 0 {
			t.Uniques = append(t.Uniques, cols)
		}
	}
	return t, nil
}

// sqliteRowJSON builds a json_object expression for every column of t read
// through alias (NEW, OLD or a table alias). Blobs become hex text with a
// marker so that JSON can hold them.
func sqliteRowJSON(t *Table, alias string) string {
	cols := make([]string, 0, len(t.Columns))
	for _, c := range t.Columns {
		cols = append(cols, c.Name)
	}
	return sqliteJSONOf(cols, alias)
}

func sqliteJSONOf(cols []string, alias string) string {
	val := func(c string) string {
		ref := alias + "." + quoteIdent(c)
		return fmt.Sprintf("CASE WHEN typeof(%s)='blob' THEN '%s'||hex(%s) WHEN typeof(%s)='text' AND substr(%s,1,%d)='%s' THEN '%s'||%s ELSE %s END",
			ref, blobPrefix, ref, ref, ref, len(escapePrefix), escapePrefix, textPrefix, ref, ref)
	}
	const chunk = 50 // json_object has an argument limit
	var b strings.Builder
	first := cols
	if len(first) > chunk {
		first = cols[:chunk]
	}
	b.WriteString("json_object(")
	for i, c := range first {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(sqlString(c) + ", " + val(c))
	}
	b.WriteString(")")
	expr := b.String()
	for start := chunk; start < len(cols); start += chunk {
		end := start + chunk
		if end > len(cols) {
			end = len(cols)
		}
		var nb strings.Builder
		nb.WriteString("json_insert(" + expr)
		for _, c := range cols[start:end] {
			nb.WriteString(", " + sqlString(`$."`+strings.ReplaceAll(c, `"`, `\"`)+`"`) + ", " + val(c))
		}
		nb.WriteString(")")
		expr = nb.String()
	}
	return expr
}

// sqliteArg converts a JSON value into a driver argument.
func sqliteArg(v any) any {
	switch x := v.(type) {
	case nil:
		return nil
	case json.Number:
		s := x.String()
		if !strings.ContainsAny(s, ".eE") {
			if i, err := strconv.ParseInt(s, 10, 64); err == nil {
				return i
			}
		}
		f, _ := x.Float64()
		return f
	case string:
		if strings.HasPrefix(x, textPrefix) {
			return x[len(textPrefix):]
		}
		if strings.HasPrefix(x, blobPrefix) {
			if b, err := hex.DecodeString(x[len(blobPrefix):]); err == nil {
				return b
			}
		}
		return x
	case bool:
		if x {
			return int64(1)
		}
		return int64(0)
	case float64:
		return x
	}
	b, _ := json.Marshal(v)
	return string(b)
}

func sqliteWhere(cols []string, vals Row, alias string) (string, []any) {
	parts := make([]string, len(cols))
	args := make([]any, len(cols))
	for i, c := range cols {
		ref := quoteIdent(c)
		if alias != "" {
			ref = alias + "." + ref
		}
		parts[i] = ref + " = ?"
		args[i] = sqliteArg(vals[c])
	}
	return strings.Join(parts, " AND "), args
}

func (sqliteDialect) readRow(ctx context.Context, q queryer, t *Table, key Row, _ bool) (Row, error) {
	where, args := sqliteWhere(t.PK, key, "r")
	var s string
	err := q.QueryRowContext(ctx, `SELECT `+sqliteRowJSON(t, "r")+` FROM `+quoteIdent(t.Name)+` AS r WHERE `+where, args...).Scan(&s)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", displayTable(t.Name), err)
	}
	return decodeRow([]byte(s))
}

func (sqliteDialect) findRows(ctx context.Context, q queryer, t *Table, cols []string, vals Row) ([]Row, error) {
	for _, c := range cols {
		if vals[c] == nil {
			return nil, nil // NULLs never collide
		}
	}
	where, args := sqliteWhere(cols, vals, "r")
	rows, err := q.QueryContext(ctx, `SELECT `+sqliteRowJSON(t, "r")+` FROM `+quoteIdent(t.Name)+` AS r WHERE `+where, args...)
	if err != nil {
		return nil, fmt.Errorf("look up %s: %w", displayTable(t.Name), err)
	}
	defer rows.Close()
	var out []Row
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		r, err := decodeRow([]byte(s))
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (sqliteDialect) insertRow(ctx context.Context, q queryer, t *Table, row Row) error {
	var cols, marks []string
	var args []any
	for _, c := range t.Writable() {
		v, ok := row[c]
		if !ok {
			continue
		}
		cols = append(cols, quoteIdent(c))
		marks = append(marks, "?")
		args = append(args, sqliteArg(v))
	}
	_, err := q.ExecContext(ctx, `INSERT INTO `+quoteIdent(t.Name)+` (`+strings.Join(cols, ", ")+`) VALUES (`+strings.Join(marks, ", ")+`)`, args...)
	if err != nil {
		return fmt.Errorf("put back row in %s: %w", displayTable(t.Name), err)
	}
	return nil
}

func (sqliteDialect) updateRow(ctx context.Context, q queryer, t *Table, key Row, set Row) error {
	var sets []string
	var args []any
	for _, c := range t.Writable() {
		v, ok := set[c]
		if !ok {
			continue
		}
		sets = append(sets, quoteIdent(c)+" = ?")
		args = append(args, sqliteArg(v))
	}
	if len(sets) == 0 {
		return nil
	}
	where, wargs := sqliteWhere(t.PK, key, "")
	res, err := q.ExecContext(ctx, `UPDATE `+quoteIdent(t.Name)+` SET `+strings.Join(sets, ", ")+` WHERE `+where, append(args, wargs...)...)
	if err != nil {
		return fmt.Errorf("restore row in %s: %w", displayTable(t.Name), err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return fmt.Errorf("restore row in %s: expected 1 row, changed %d", displayTable(t.Name), n)
	}
	return nil
}

func (sqliteDialect) deleteRow(ctx context.Context, q queryer, t *Table, key Row) error {
	where, args := sqliteWhere(t.PK, key, "")
	res, err := q.ExecContext(ctx, `DELETE FROM `+quoteIdent(t.Name)+` WHERE `+where, args...)
	if err != nil {
		return fmt.Errorf("remove row from %s: %w", displayTable(t.Name), err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return fmt.Errorf("remove row from %s: expected 1 row, removed %d", displayTable(t.Name), n)
	}
	return nil
}

func (sqliteDialect) attribute(ctx context.Context, q queryer, a Attribution) error {
	_, err := q.ExecContext(ctx, `UPDATE kestiro_session SET session_id = ?, actor = ?, txid = txid + 1 WHERE id = 1`, a.SessionID, string(a.Actor))
	if err != nil {
		return fmt.Errorf("mark session: %w", err)
	}
	return nil
}

func (sqliteDialect) clearAttribution(ctx context.Context, q queryer) error {
	_, err := q.ExecContext(ctx, `UPDATE kestiro_session SET session_id = NULL, actor = NULL WHERE id = 1`)
	return err
}

var sqliteBase = []string{
	`CREATE TABLE IF NOT EXISTS kestiro_changes(
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		table_name TEXT NOT NULL, op TEXT NOT NULL, pk TEXT NOT NULL,
		before_image TEXT, after_image TEXT, txid INTEGER, session_id TEXT,
		actor TEXT NOT NULL, committed_at TEXT NOT NULL)`,
	`CREATE INDEX IF NOT EXISTS kestiro_changes_session ON kestiro_changes(session_id, id)`,
	`CREATE INDEX IF NOT EXISTS kestiro_changes_table ON kestiro_changes(table_name, id)`,
	`CREATE INDEX IF NOT EXISTS kestiro_changes_time ON kestiro_changes(committed_at)`,
	`CREATE TABLE IF NOT EXISTS kestiro_session(id INTEGER PRIMARY KEY CHECK (id = 1), session_id TEXT, actor TEXT, txid INTEGER NOT NULL DEFAULT 0)`,
	`INSERT OR IGNORE INTO kestiro_session(id) VALUES (1)`,
	`CREATE TABLE IF NOT EXISTS kestiro_settings(key TEXT PRIMARY KEY, value TEXT NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS kestiro_tracked(table_name TEXT PRIMARY KEY, pk_cols TEXT NOT NULL, columns_sig TEXT NOT NULL, installed_at TEXT NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS kestiro_ddl_events(id INTEGER PRIMARY KEY AUTOINCREMENT, tag TEXT NOT NULL, statement TEXT,
		session_id TEXT, actor TEXT, held INTEGER NOT NULL DEFAULT 0, approval_code TEXT, at TEXT NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS kestiro_ddl_approvals(code TEXT PRIMARY KEY, approved_by TEXT NOT NULL, expires_at TEXT NOT NULL, used_at TEXT)`,
	`CREATE TABLE IF NOT EXISTS kestiro_recoveries(id TEXT PRIMARY KEY, sessions TEXT NOT NULL, status TEXT NOT NULL,
		digest TEXT NOT NULL, plan TEXT NOT NULL, approved_by TEXT, approval_ref TEXT, created_at TEXT NOT NULL,
		applied_at TEXT, undone_at TEXT, reasons TEXT, checksum TEXT, proposal TEXT)`,
	`CREATE TABLE IF NOT EXISTS kestiro_snapshots(recovery_id TEXT NOT NULL, seq INTEGER NOT NULL, table_name TEXT NOT NULL,
		key_json TEXT NOT NULL, row_json TEXT, PRIMARY KEY(recovery_id, seq))`,
}

func (sqliteDialect) installBase(ctx context.Context, q queryer) error {
	for _, s := range sqliteBase {
		if _, err := q.ExecContext(ctx, s); err != nil {
			return fmt.Errorf("set up change history: %w", err)
		}
	}
	// Columns added since the first version.
	for _, c := range [][2]string{{"kestiro_snapshots", "after_json"}, {"kestiro_recoveries", "notes"}, {"kestiro_recoveries", "covers"}} {
		var n int
		if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info(?) WHERE name = ?`, c[0], c[1]).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			if _, err := q.ExecContext(ctx, `ALTER TABLE `+c[0]+` ADD COLUMN `+c[1]+` TEXT`); err != nil {
				return fmt.Errorf("set up change history: %w", err)
			}
		}
	}
	return nil
}

func triggerBase(table string) string {
	h := sha256.Sum256([]byte(table))
	return "kestiro_" + sanitizeName(table) + "_" + hex.EncodeToString(h[:3])
}

func (d sqliteDialect) installTable(ctx context.Context, q queryer, t *Table) error {
	if err := d.removeTable(ctx, q, t.Name); err != nil {
		return err
	}
	base := triggerBase(t.Name)
	qt := quoteIdent(t.Name)
	tn := sqlString(t.Name)
	common := `s.session_id IS NULL THEN NULL ELSE s.txid END, s.session_id,
		COALESCE(s.actor, CASE WHEN s.session_id IS NULL THEN 'human' ELSE 'agent' END),
		strftime('%Y-%m-%dT%H:%M:%fZ','now')
		FROM (SELECT 1) AS one LEFT JOIN kestiro_session AS s ON s.id = 1;`
	ins := `INSERT INTO kestiro_changes(table_name, op, pk, before_image, after_image, txid, session_id, actor, committed_at) SELECT `
	var changed []string
	for _, c := range t.Columns {
		changed = append(changed, "OLD."+quoteIdent(c.Name)+" IS NOT NEW."+quoteIdent(c.Name))
	}
	stmts := []string{
		`CREATE TRIGGER ` + quoteIdent(base+"_ai") + ` AFTER INSERT ON ` + qt + ` BEGIN ` + ins + tn + `, 'insert', ` +
			sqliteJSONOf(t.PK, "NEW") + `, NULL, ` + sqliteRowJSON(t, "NEW") + `, CASE WHEN ` + common + ` END`,
		`CREATE TRIGGER ` + quoteIdent(base+"_au") + ` AFTER UPDATE ON ` + qt + ` WHEN ` + strings.Join(changed, " OR ") + ` BEGIN ` + ins + tn + `, 'update', ` +
			sqliteJSONOf(t.PK, "OLD") + `, ` + sqliteRowJSON(t, "OLD") + `, ` + sqliteRowJSON(t, "NEW") + `, CASE WHEN ` + common + ` END`,
		`CREATE TRIGGER ` + quoteIdent(base+"_ad") + ` AFTER DELETE ON ` + qt + ` BEGIN ` + ins + tn + `, 'delete', ` +
			sqliteJSONOf(t.PK, "OLD") + `, ` + sqliteRowJSON(t, "OLD") + `, NULL, CASE WHEN ` + common + ` END`,
	}
	for _, s := range stmts {
		if _, err := q.ExecContext(ctx, s); err != nil {
			return fmt.Errorf("record changes to %s: %w", t.Name, err)
		}
	}
	return nil
}

func (sqliteDialect) removeTable(ctx context.Context, q queryer, name string) error {
	base := triggerBase(name)
	for _, sfx := range []string{"_ai", "_au", "_ad"} {
		if _, err := q.ExecContext(ctx, `DROP TRIGGER IF EXISTS `+quoteIdent(base+sfx)); err != nil {
			return fmt.Errorf("stop recording %s: %w", name, err)
		}
	}
	return nil
}

func (sqliteDialect) triggersPresent(ctx context.Context, q queryer, name string) (bool, error) {
	base := triggerBase(name)
	var n int
	err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='trigger' AND tbl_name = ? AND name IN (?,?,?)`,
		name, base+"_ai", base+"_au", base+"_ad").Scan(&n)
	return n == 3, err
}

func (sqliteDialect) installHold(context.Context, queryer) error           { return errNoHold }
func (sqliteDialect) holdInstalled(context.Context, queryer) (bool, error) { return false, nil }

func (d sqliteDialect) removeAll(ctx context.Context, q queryer) error {
	rows, err := q.QueryContext(ctx, `SELECT table_name FROM kestiro_tracked`)
	if err != nil {
		return err
	}
	var names []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			rows.Close()
			return err
		}
		names = append(names, n)
	}
	rows.Close()
	for _, n := range names {
		if err := d.removeTable(ctx, q, n); err != nil {
			return err
		}
	}
	return nil
}
