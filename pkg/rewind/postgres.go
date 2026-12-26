// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	_ "github.com/jackc/pgx/v5/stdlib" // database/sql driver "pgx" (MIT)
)

// PostgreSQL capture uses one row trigger function for every tracked table
// plus a BEFORE TRUNCATE statement trigger that saves all rows before a
// truncate runs. Attribution comes from two transaction settings that the
// Guard database proxy (or the SDK) sets with SET LOCAL:
//
//	kestiro.session_id  the agent session id
//	kestiro.actor       agent, human or system (default: agent when a
//	                    session id is set, otherwise human)
//
// An event trigger on ddl_command_start records every schema change and,
// depending on the hold_schema_changes setting, holds DDL from agents (or
// from everyone) until a person approves it once. Holding works by raising
// an error with SQLSTATE KS001; the error text carries the hold code.
//
// Row values travel as JSON: images come from to_jsonb and are written back
// with jsonb_populate_record, so PostgreSQL itself converts every type.
type pgDialect struct{}

// HoldSQLState is the SQLSTATE of a held schema change or truncate.
const HoldSQLState = "KS001"

func (pgDialect) engine() Engine         { return Postgres }
func (pgDialect) rebind(q string) string { return rebindDollar(q) }
func (pgDialect) timeArg(t time.Time) any {
	return t.UTC()
}

func (pgDialect) normalizeTable(n string) string {
	n = strings.TrimSpace(n)
	if !strings.Contains(n, ".") {
		return "public." + n
	}
	return n
}

func (pgDialect) listTables(ctx context.Context, q queryer) ([]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT n.nspname || '.' || c.relname FROM pg_class c
		JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE c.relkind IN ('r','p') AND NOT c.relispartition
		AND n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname NOT LIKE 'pg\_%'
		AND c.relname NOT LIKE 'kestiro\_%' ORDER BY 1`)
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

const pgSep = "\x1f"

func (pgDialect) describe(ctx context.Context, q queryer, name string) (*Table, error) {
	qn := quoteQualified(name)
	rows, err := q.QueryContext(ctx, `SELECT a.attname, format_type(a.atttypid, a.atttypmod), a.attnotnull, a.attgenerated <> ''
		FROM pg_attribute a WHERE a.attrelid = to_regclass($1) AND a.attnum > 0 AND NOT a.attisdropped ORDER BY a.attnum`, qn)
	if err != nil {
		return nil, fmt.Errorf("describe %s: %w", displayTable(name), err)
	}
	t := &Table{Name: name}
	for rows.Next() {
		var c Column
		if err := rows.Scan(&c.Name, &c.Type, &c.NotNull, &c.Generated); err != nil {
			rows.Close()
			return nil, err
		}
		t.Columns = append(t.Columns, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(t.Columns) == 0 {
		return nil, errNoTable
	}
	irows, err := q.QueryContext(ctx, `SELECT i.indisprimary,
		(SELECT string_agg(a.attname, chr(31) ORDER BY k.ord) FROM unnest(i.indkey::int2[]) WITH ORDINALITY k(n, ord)
		 JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = k.n WHERE k.ord <= i.indnkeyatts)
		FROM pg_index i WHERE i.indrelid = to_regclass($1) AND i.indisunique AND i.indpred IS NULL AND i.indexprs IS NULL
		ORDER BY i.indisprimary DESC, i.indexrelid`, qn)
	if err != nil {
		return nil, fmt.Errorf("read keys of %s: %w", displayTable(name), err)
	}
	for irows.Next() {
		var primary bool
		var cols sql.NullString
		if err := irows.Scan(&primary, &cols); err != nil {
			irows.Close()
			return nil, err
		}
		if !cols.Valid {
			continue
		}
		list := strings.Split(cols.String, pgSep)
		if primary {
			t.PK = list
		} else {
			t.Uniques = append(t.Uniques, list)
		}
	}
	irows.Close()
	frows, err := q.QueryContext(ctx, `SELECT n2.nspname || '.' || c2.relname,
		(SELECT string_agg(a.attname, chr(31) ORDER BY k.ord) FROM unnest(c.conkey) WITH ORDINALITY k(n, ord)
		 JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.n),
		(SELECT string_agg(a.attname, chr(31) ORDER BY k.ord) FROM unnest(c.confkey) WITH ORDINALITY k(n, ord)
		 JOIN pg_attribute a ON a.attrelid = c.confrelid AND a.attnum = k.n)
		FROM pg_constraint c JOIN pg_class c2 ON c2.oid = c.confrelid JOIN pg_namespace n2 ON n2.oid = c2.relnamespace
		WHERE c.conrelid = to_regclass($1) AND c.contype = 'f' ORDER BY c.conname`, qn)
	if err != nil {
		return nil, fmt.Errorf("read foreign keys of %s: %w", displayTable(name), err)
	}
	for frows.Next() {
		var parent string
		var from, to sql.NullString
		if err := frows.Scan(&parent, &from, &to); err != nil {
			frows.Close()
			return nil, err
		}
		t.FKs = append(t.FKs, ForeignKey{Columns: strings.Split(from.String, pgSep), RefTable: parent, RefColumns: strings.Split(to.String, pgSep)})
	}
	frows.Close()
	return t, frows.Err()
}

func pgCols(cols []string, alias string) string {
	out := make([]string, len(cols))
	for i, c := range cols {
		out[i] = quoteIdent(c)
		if alias != "" {
			out[i] = alias + "." + out[i]
		}
	}
	return strings.Join(out, ", ")
}

// pgRecord is "jsonb_to_record($n::jsonb) AS x(a integer, b text)", which
// lets PostgreSQL convert each JSON value to its column's type.
func pgRecord(t *Table, cols []string, param string) string {
	list := make([]string, len(cols))
	for i, c := range cols {
		list[i] = quoteIdent(c) + " " + t.typeOf(c)
	}
	return "jsonb_to_record(" + param + "::jsonb) AS x(" + strings.Join(list, ", ") + ")"
}

// pgMatch is "(r.a, r.b) = (SELECT a, b FROM jsonb_to_record(...))".
func pgMatch(t *Table, cols []string, alias, param string) string {
	return "(" + pgCols(cols, alias) + ") = (SELECT " + pgCols(cols, "") + " FROM " + pgRecord(t, cols, param) + ")"
}

func (pgDialect) quote(n string) string { return quoteQualified(n) }

func (pgDialect) busy(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && (pe.Code == "55P03" || pe.Code == "40P01")
}

// pgMessage is the server's own message without driver details.
func pgMessage(err error) string {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		if pe.Detail != "" {
			return pe.Message + ": " + pe.Detail
		}
		return pe.Message
	}
	return err.Error()
}

func (pgDialect) begin(ctx context.Context, db *sql.DB, lockTimeout time.Duration, preview bool) (*sql.Tx, error) {
	var o *sql.TxOptions
	if preview { // every query of a preview sees the same moment
		o = &sql.TxOptions{Isolation: sql.LevelRepeatableRead}
	}
	tx, err := db.BeginTx(ctx, o)
	if err != nil {
		return nil, err
	}
	// Set here and not on the connection, so it also works through a
	// connection pooler. The values match those of kestiro_capture.
	if _, err := tx.ExecContext(ctx, fmt.Sprintf(`SET LOCAL timezone = 'UTC'; SET LOCAL extra_float_digits = 1; SET LOCAL bytea_output = 'hex';
		SET LOCAL intervalstyle = 'postgres'; SET LOCAL statement_timeout = 0; SET LOCAL idle_in_transaction_session_timeout = 0; SET LOCAL lock_timeout = %d`, max(lockTimeout.Milliseconds(), 1))); err != nil {
		_ = tx.Rollback()
		return nil, fmt.Errorf("prepare the connection: %w", err)
	}
	return tx, nil
}

func (pgDialect) userTriggers(ctx context.Context, q queryer, table string) ([]ObjectDef, error) {
	rows, err := q.QueryContext(ctx, `SELECT tgname, tgenabled::text, pg_get_triggerdef(oid) FROM pg_trigger WHERE tgrelid = to_regclass($1) AND NOT tgisinternal
		AND tgenabled <> 'D' AND tgname NOT LIKE 'kestiro\_%' ORDER BY tgname`, quoteQualified(table))
	return scanTriggers(rows, err, table)
}

func scanTriggers(rows *sql.Rows, err error, table string) ([]ObjectDef, error) {
	if err != nil {
		return nil, fmt.Errorf("read triggers of %s: %w", displayTable(table), err)
	}
	defer rows.Close()
	var out []ObjectDef
	for rows.Next() {
		var o ObjectDef
		if err := rows.Scan(&o.Name, &o.Enabled, &o.Def); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

func (pgDialect) pauseTrigger(ctx context.Context, q queryer, table string, o ObjectDef) error {
	_, err := q.ExecContext(ctx, `ALTER TABLE `+quoteQualified(table)+` DISABLE TRIGGER `+quoteIdent(o.Name))
	return err
}

func (pgDialect) resumeTrigger(ctx context.Context, q queryer, table string, o ObjectDef) error {
	_, err := q.ExecContext(ctx, pgTriggerState(quoteQualified(table), o))
	return err
}

func pgRows(rows *sql.Rows) ([]Row, error) {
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

func (d pgDialect) allRows(ctx context.Context, q queryer, t *Table) ([]Row, error) {
	rows, err := q.QueryContext(ctx, `SELECT to_jsonb(r)::text FROM `+t.from(d)+` AS r ORDER BY `+pgCols(t.PK, "r"))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", displayTable(t.Name), err)
	}
	return pgRows(rows)
}

func (d pgDialect) readRow(ctx context.Context, q queryer, t *Table, key Row, lock bool) (Row, error) {
	kj, err := jsonText(key)
	if err != nil {
		return nil, err
	}
	sqlText := `SELECT to_jsonb(r)::text FROM ` + t.from(d) + ` AS r WHERE ` + pgMatch(t, t.PK, "r", "$1")
	if lock && t.source == "" {
		sqlText += " FOR UPDATE OF r"
	}
	var s string
	err = q.QueryRowContext(ctx, sqlText, kj).Scan(&s)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", displayTable(t.Name), err)
	}
	return decodeRow([]byte(s))
}

func (d pgDialect) findRows(ctx context.Context, q queryer, t *Table, cols []string, vals Row) ([]Row, error) {
	for _, c := range cols {
		if vals[c] == nil {
			return nil, nil
		}
	}
	vj, err := jsonText(vals)
	if err != nil {
		return nil, err
	}
	rows, err := q.QueryContext(ctx, `SELECT to_jsonb(r)::text FROM `+t.from(d)+` AS r WHERE `+pgMatch(t, cols, "r", "$1"), vj)
	if err != nil {
		return nil, fmt.Errorf("look up %s: %w", displayTable(t.Name), err)
	}
	return pgRows(rows)
}

func writableIn(t *Table, r Row) []string {
	var cols []string
	for _, c := range t.Writable() {
		if _, ok := r[c]; ok {
			cols = append(cols, c)
		}
	}
	return cols
}

func (pgDialect) insertRow(ctx context.Context, q queryer, t *Table, row Row) error {
	rj, err := jsonText(row)
	if err != nil {
		return err
	}
	cols := writableIn(t, row)
	qt := quoteQualified(t.Name)
	_, err = q.ExecContext(ctx, `INSERT INTO `+qt+` (`+pgCols(cols, "")+`) OVERRIDING SYSTEM VALUE SELECT `+pgCols(cols, "")+
		` FROM `+pgRecord(t, cols, "$1"), rj)
	if err != nil {
		return fmt.Errorf("put back row in %s: %w", displayTable(t.Name), err)
	}
	return nil
}

func (pgDialect) updateRow(ctx context.Context, q queryer, t *Table, key Row, set Row) error {
	cols := writableIn(t, set)
	if len(cols) == 0 {
		return nil
	}
	sj, err := jsonText(set)
	if err != nil {
		return err
	}
	kj, err := jsonText(key)
	if err != nil {
		return err
	}
	qt := quoteQualified(t.Name)
	setSQL := "(" + pgCols(cols, "") + ") = (SELECT " + pgCols(cols, "") + " FROM " + pgRecord(t, cols, "$1") + ")"
	if len(cols) == 1 {
		setSQL = quoteIdent(cols[0]) + " = (SELECT " + quoteIdent(cols[0]) + " FROM " + pgRecord(t, cols, "$1") + ")"
	}
	res, err := q.ExecContext(ctx, `UPDATE `+qt+` AS r SET `+setSQL+` WHERE `+pgMatch(t, t.PK, "r", "$2"), sj, kj)
	if err != nil {
		return fmt.Errorf("restore row in %s: %w", displayTable(t.Name), err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return fmt.Errorf("restore row in %s: expected 1 row, changed %d", displayTable(t.Name), n)
	}
	return nil
}

func (pgDialect) deleteRow(ctx context.Context, q queryer, t *Table, key Row) error {
	kj, err := jsonText(key)
	if err != nil {
		return err
	}
	res, err := q.ExecContext(ctx, `DELETE FROM `+quoteQualified(t.Name)+` AS r WHERE `+pgMatch(t, t.PK, "r", "$1"), kj)
	if err != nil {
		return fmt.Errorf("remove row from %s: %w", displayTable(t.Name), err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return fmt.Errorf("remove row from %s: expected 1 row, removed %d", displayTable(t.Name), n)
	}
	return nil
}

func (pgDialect) attribute(ctx context.Context, q queryer, a Attribution) error {
	var x, y string
	err := q.QueryRowContext(ctx, `SELECT set_config('kestiro.session_id', $1, true), set_config('kestiro.actor', $2, true)`, a.SessionID, string(a.Actor)).Scan(&x, &y)
	if err != nil {
		return fmt.Errorf("mark session: %w", err)
	}
	return nil
}

func (pgDialect) clearAttribution(ctx context.Context, q queryer) error {
	var x, y string
	return q.QueryRowContext(ctx, `SELECT set_config('kestiro.session_id', '', true), set_config('kestiro.actor', '', true)`).Scan(&x, &y)
}

func pgSchema(ctx context.Context, q queryer) (string, error) {
	var schema string
	err := q.QueryRowContext(ctx, `SELECT COALESCE((SELECT n.nspname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.oid = to_regclass('kestiro_changes')), current_schema(), '')`).Scan(&schema)
	if err == nil && schema == "" {
		err = errors.New("this login has no schema to create tables in; set its search_path")
	}
	return schema, err
}

func (pgDialect) installBase(ctx context.Context, q queryer) error {
	schema, err := pgSchema(ctx, q)
	if err != nil {
		return fmt.Errorf("set up change history: %w", err)
	}
	for _, list := range [][]string{pgTables, pgFuncs} {
		for _, s := range list {
			if _, err := q.ExecContext(ctx, pgStatement(s, schema)); err != nil {
				return fmt.Errorf("set up change history: %w", err)
			}
		}
	}
	return nil
}

func (d pgDialect) installTable(ctx context.Context, q queryer, t *Table) error {
	if err := d.removeTable(ctx, q, t.Name); err != nil {
		return err
	}
	// The first argument is the name changes are recorded under: rows of a
	// partitioned table arrive with their partition's name.
	args := []string{sqlString(t.Name)}
	for _, c := range t.PK {
		args = append(args, sqlString(c))
	}
	qt := quoteQualified(t.Name)
	parts, err := pgPartitions(ctx, q, t.Name)
	if err != nil {
		return err
	}
	when := ""
	if m, err := getSetting(ctx, d, q, "method"); err != nil {
		return err
	} else if Method(m) == MethodLog {
		unfit, _, err := pgUnloggableTables(ctx, q, t.Name)
		if err != nil {
			return err
		}
		if len(unfit) > 0 {
			// Triggers from now on, and soon for the whole database.
			if err := setSetting(ctx, d, q, "log_stop", unfit[0]); err != nil {
				return err
			}
		} else if err := pgLogTable(ctx, q, t, parts); err != nil {
			return err
		} else {
			// Only Kestiro's own work is recorded by a trigger then.
			when = `WHEN (COALESCE(current_setting('kestiro.actor', true), '') = 'system') `
		}
	}
	for _, s := range []string{
		`CREATE TRIGGER kestiro_capture AFTER INSERT OR UPDATE OR DELETE ON ` + qt + ` FOR EACH ROW ` + when + `EXECUTE FUNCTION kestiro_capture(` + strings.Join(args, ", ") + `)`,
		`CREATE TRIGGER kestiro_capture_truncate BEFORE TRUNCATE ON ` + qt + ` FOR EACH STATEMENT EXECUTE FUNCTION kestiro_capture(` + strings.Join(args, ", ") + `)`,
	} {
		if _, err := q.ExecContext(ctx, s); err != nil {
			return fmt.Errorf("record changes to %s: %w", displayTable(t.Name), err)
		}
	}
	// A partition can be emptied on its own.
	for _, p := range parts {
		if _, err := q.ExecContext(ctx, `CREATE TRIGGER kestiro_capture_truncate BEFORE TRUNCATE ON `+p+` FOR EACH STATEMENT EXECUTE FUNCTION kestiro_capture(`+strings.Join(args, ", ")+`)`); err != nil {
			return fmt.Errorf("record changes to %s: %w", displayTable(t.Name), err)
		}
	}
	return nil
}

func pgPartitions(ctx context.Context, q queryer, name string) ([]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT relid::regclass::text FROM pg_partition_tree(to_regclass($1)) WHERE level > 0`, quoteQualified(name))
	if err != nil {
		return nil, fmt.Errorf("list partitions of %s: %w", displayTable(name), err)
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

func (pgDialect) removeTable(ctx context.Context, q queryer, name string) error {
	var exists bool
	if err := q.QueryRowContext(ctx, `SELECT to_regclass($1) IS NOT NULL`, quoteQualified(name)).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return nil
	}
	qt := quoteQualified(name)
	parts, err := pgPartitions(ctx, q, name)
	if err != nil {
		return err
	}
	list := []string{`DROP TRIGGER IF EXISTS kestiro_capture ON ` + qt, `DROP TRIGGER IF EXISTS kestiro_capture_truncate ON ` + qt}
	for _, p := range parts {
		list = append(list, `DROP TRIGGER IF EXISTS kestiro_capture_truncate ON `+p)
	}
	for _, s := range list {
		if _, err := q.ExecContext(ctx, s); err != nil {
			return fmt.Errorf("stop recording %s: %w", displayTable(name), err)
		}
	}
	return pgUnlogTable(ctx, q, name, parts)
}

func (pgDialect) triggersPresent(ctx context.Context, q queryer, name string) (bool, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT count(*) FROM pg_trigger WHERE tgrelid = to_regclass($1)
		AND tgname IN ('kestiro_capture','kestiro_capture_truncate') AND NOT tgisinternal AND tgenabled <> 'D'`, quoteQualified(name)).Scan(&n)
	return n == 2, err
}

func (pgDialect) installHold(ctx context.Context, q queryer) error {
	schema, err := pgSchema(ctx, q)
	if err != nil {
		return err
	}
	if _, err := q.ExecContext(ctx, `SAVEPOINT kestiro_hold`); err != nil {
		return err
	}
	list := pgHold
	if v, err := pgVersion(ctx, q); err != nil {
		return err
	} else if v >= 180000 {
		list = append(list[:len(list):len(list)], pgLogGuard...)
	}
	for _, s := range list {
		if _, err := q.ExecContext(ctx, pgStatement(s, schema)); err != nil {
			_, _ = q.ExecContext(ctx, `ROLLBACK TO SAVEPOINT kestiro_hold`)
			var pe *pgconn.PgError
			if errors.As(err, &pe) && (pe.Code == "42501" || strings.Contains(pe.Message, "superuser")) {
				return errNoHold
			}
			return fmt.Errorf("hold schema changes: %w", err)
		}
	}
	_, err = q.ExecContext(ctx, `RELEASE SAVEPOINT kestiro_hold`)
	return err
}

func (pgDialect) holdInstalled(ctx context.Context, q queryer) (bool, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT count(*) FROM pg_event_trigger WHERE evtname = 'kestiro_ddl_start' AND evtenabled <> 'D'`).Scan(&n)
	return n == 1, err
}

func (d pgDialect) removeAll(ctx context.Context, q queryer) error {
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
	for _, n := range []string{"kestiro_ddl_start", "kestiro_ddl_end"} {
		if _, err := q.ExecContext(ctx, `DROP EVENT TRIGGER IF EXISTS `+n); err != nil {
			var pe *pgconn.PgError
			if !(errors.As(err, &pe) && pe.Code == "42501") {
				return err
			}
		}
	}
	return nil
}

// HeldCode returns the hold code when err is a held schema change or
// truncate (SQLSTATE KS001). The Guard database proxy and the SDK use it to
// turn the error into an approval request.
func HeldCode(err error) (string, bool) {
	var pe *pgconn.PgError
	if !errors.As(err, &pe) || pe.Code != HoldSQLState {
		return "", false
	}
	i := strings.Index(pe.Message, "(hold ")
	if i < 0 {
		return "", true
	}
	code := strings.TrimSuffix(strings.TrimSuffix(pe.Message[i+len("(hold "):], "."), ")")
	return code, true
}
