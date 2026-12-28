// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-sql-driver/mysql"
)

// MySQL and MariaDB record changes with AFTER triggers, like SQLite. The
// writer's session is in two user variables of its connection,
// @kestiro_session_id and @kestiro_actor, which the Guard database proxy and
// the helper libraries set.
//
// Why triggers and not the binary log: the log does not hold the session
// that made a change, and rows that go with a deleted parent (ON DELETE
// CASCADE) are missing from it on most versions. Cascades do not fire
// triggers either, so the parent's triggers record the rows that go with it.
//
// Neither server can hold a schema change inside the database, and both end
// the open transaction at every schema change. The database proxy therefore
// holds schema changes and saves the table before one runs, and a recovery
// builds the table again beside the present one and swaps the two.
type mysqlDialect struct {
	mu    sync.Mutex
	known bool
	maria bool
	user  string // the login Kestiro uses, without its host
}

const (
	// mysqlMode keeps strict checks but accepts the zero dates and zero
	// ids that exist in older data, so every row can be put back.
	mysqlMode = "STRICT_TRANS_TABLES,STRICT_ALL_TABLES,NO_AUTO_VALUE_ON_ZERO,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION"
	// mysqlMine is true for Kestiro's own login; {U} is its name.
	mysqlMine = "SUBSTRING_INDEX(USER(), '@', 1) = {U}"
)

// mysqlDSN turns a connection URL (mysql://user:password@host:3306/shop) or
// the Go driver's own form into a driver configuration.
func mysqlDSN(dsn string) (*mysql.Config, error) {
	hint := "the MySQL address is not valid (use mysql://user:password@host:3306/database). " + passwordHint(MySQL)
	c := mysql.NewConfig()
	low := strings.ToLower(dsn)
	if strings.HasPrefix(low, "mysql://") || strings.HasPrefix(low, "mariadb://") {
		u, err := url.Parse(dsn)
		if err != nil {
			return nil, errors.New(hint)
		}
		c.User = u.User.Username()
		c.Passwd, _ = u.User.Password()
		c.Net, c.Addr = "tcp", u.Host
		if u.Port() == "" {
			c.Addr = net.JoinHostPort(u.Hostname(), "3306")
		}
		c.DBName = strings.TrimPrefix(u.Path, "/")
		if s := u.Query().Get("socket"); s != "" {
			c.Net, c.Addr = "unix", s
		}
		if err := mysqlTLS(c, u); err != nil {
			return nil, err
		}
	} else {
		var err error
		if c, err = mysql.ParseDSN(dsn); err != nil {
			return nil, errors.New(hint)
		}
	}
	if c.DBName == "" {
		return nil, errors.New("name the database in the address (mysql://user:password@host:3306/database)")
	}
	c.ParseTime, c.Loc, c.ClientFoundRows, c.MultiStatements = true, time.UTC, true, false
	c.Timeout = 15 * time.Second
	if c.Params == nil {
		c.Params = map[string]string{}
	}
	c.Params["time_zone"] = "'+00:00'"
	c.Params["sql_mode"] = "'" + mysqlMode + "'"
	c.Logger = quietLogger{}
	return c, nil
}

func mysqlTLS(c *mysql.Config, u *url.URL) error {
	qs := u.Query()
	mode := strings.ToLower(strings.ReplaceAll(qs.Get("sslmode")+qs.Get("ssl-mode"), "_", "-"))
	ca := qs.Get("sslrootcert") + qs.Get("ssl-ca")
	switch {
	case mode == "" && ca != "":
		mode = "verify-full"
	case mode == "" && qs.Get("tls") != "":
		mode = map[string]string{"true": "verify-full", "1": "verify-full", "skip-verify": "require", "preferred": "prefer", "false": "disable", "0": "disable"}[strings.ToLower(qs.Get("tls"))]
	}
	switch mode {
	case "", "prefer", "preferred", "allow":
		c.TLSConfig = "preferred"
	case "disable", "disabled":
		c.TLSConfig = "false"
	case "require", "required":
		// "require" encrypts without checking the name, as in PostgreSQL.
		c.TLS = &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12} //nolint:gosec
	case "verify-ca", "verify-full", "verify-identity":
		tc := &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12}
		if ca != "" {
			pem, err := os.ReadFile(ca)
			if err != nil {
				return fmt.Errorf("read the certificate authority file: %w", err)
			}
			tc.RootCAs = x509.NewCertPool()
			if !tc.RootCAs.AppendCertsFromPEM(pem) {
				return fmt.Errorf("%s holds no certificate", ca)
			}
		}
		c.TLS = tc
	default:
		return fmt.Errorf("sslmode %q is not known (use disable, prefer, require or verify-full)", mode)
	}
	return nil
}

// quietLogger drops the driver's own messages; every error is returned.
type quietLogger struct{}

func (quietLogger) Print(...any) {}

func openMySQL(dsn string) (*sql.DB, error) {
	c, err := mysqlDSN(dsn)
	if err != nil {
		return nil, err
	}
	conn, err := mysql.NewConnector(c)
	if err != nil {
		return nil, err
	}
	db := sql.OpenDB(conn)
	db.SetConnMaxLifetime(5 * time.Minute)
	return db, nil
}

func (d *mysqlDialect) info(ctx context.Context, q queryer) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.known {
		return nil
	}
	var v string
	if err := q.QueryRowContext(ctx, `SELECT VERSION(), SUBSTRING_INDEX(USER(), '@', 1)`).Scan(&v, &d.user); err != nil {
		return fmt.Errorf("read the server version: %w", err)
	}
	d.maria, d.known = strings.Contains(strings.ToLower(v), "mariadb"), true
	return nil
}

func (*mysqlDialect) engine() Engine { return MySQL }
func (*mysqlDialect) normalizeTable(n string) string {
	return strings.ReplaceAll(strings.TrimSpace(n), "`", "")
}
func (*mysqlDialect) quote(n string) string { return myQuote(n) }

func myQuote(s string) string { return "`" + strings.ReplaceAll(s, "`", "``") + "`" }

func myQuotes(cols []string, alias string) string {
	out := make([]string, len(cols))
	for i, c := range cols {
		out[i] = myQuote(c)
		if alias != "" {
			out[i] = alias + "." + out[i]
		}
	}
	return strings.Join(out, ", ")
}

// myString quotes a string literal; a backslash is an escape in MySQL.
func myString(s string) string { return sqlString(strings.ReplaceAll(s, `\`, `\\`)) }

// key is a reserved word in MySQL.
var myReserved = strings.NewReplacer("(key, value)", "(`key`, value)", "WHERE key = ?", "WHERE `key` = ?")

func (*mysqlDialect) rebind(q string) string  { return myReserved.Replace(q) }
func (*mysqlDialect) timeArg(t time.Time) any { return t.UTC() }

func (*mysqlDialect) busy(err error) bool {
	var me *mysql.MySQLError
	return errors.As(err, &me) && (me.Number == 1205 || me.Number == 1213 || me.Number == 3572)
}

func myErr(err error, n uint16) bool {
	var me *mysql.MySQLError
	return errors.As(err, &me) && me.Number == n
}

func (d *mysqlDialect) begin(ctx context.Context, db *sql.DB, lockTimeout time.Duration, preview bool) (*sql.Tx, error) {
	if err := d.info(ctx, db); err != nil {
		return nil, err
	}
	// A recovery reads rows after it waited for them, so each statement
	// must see the newest committed state; a preview sees one moment.
	level := sql.LevelReadCommitted
	if preview {
		level = sql.LevelRepeatableRead
	}
	// The caller ends the transaction: after a swap of tables the connection
	// is still needed when ctx is over, to put them back.
	tx, err := db.BeginTx(context.WithoutCancel(ctx), &sql.TxOptions{Isolation: level})
	if err != nil {
		return nil, err
	}
	wait := max(int(math.Ceil(lockTimeout.Seconds())), 1)
	if _, err := tx.ExecContext(ctx, fmt.Sprintf(`SET time_zone = '+00:00', sql_mode = '%s', innodb_lock_wait_timeout = %d, lock_wait_timeout = %d`, mysqlMode, wait, wait)); err != nil {
		_ = tx.Rollback()
		return nil, fmt.Errorf("prepare the connection: %w", err)
	}
	return tx, nil
}

func (*mysqlDialect) userTriggers(ctx context.Context, q queryer, table string) ([]ObjectDef, error) {
	rows, err := q.QueryContext(ctx, `SELECT TRIGGER_NAME, 'O', '' FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = DATABASE() AND EVENT_OBJECT_TABLE = ?
		AND TRIGGER_NAME NOT LIKE 'kestiro\_%' ORDER BY TRIGGER_NAME`, table)
	return scanTriggers(rows, err, table)
}

// Changing a trigger ends the transaction, so the customer's triggers run
// during a recovery; settle repairs what they do.
func (*mysqlDialect) pauseTrigger(context.Context, queryer, string, ObjectDef) error {
	return errNoPause
}
func (*mysqlDialect) resumeTrigger(context.Context, queryer, string, ObjectDef) error { return nil }

func (*mysqlDialect) listTables(ctx context.Context, q queryer) ([]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_TYPE = 'BASE TABLE'
		AND TABLE_NAME NOT LIKE 'kestiro\_%' ORDER BY TABLE_NAME`)
	if err != nil {
		return nil, fmt.Errorf("list tables: %w", err)
	}
	return myStrings(rows)
}

func myStrings(rows *sql.Rows) ([]string, error) {
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// unsupported says why a table cannot be recorded.
func (*mysqlDialect) unsupported(ctx context.Context, q queryer, name string) (string, error) {
	var e sql.NullString
	err := q.QueryRowContext(ctx, `SELECT ENGINE FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ?`, name).Scan(&e)
	if err != nil {
		return "", err
	}
	if !strings.EqualFold(e.String, "InnoDB") {
		return fmt.Sprintf("it uses the %s storage engine, which has no transactions, so an undo could stop halfway; change it to InnoDB and run capture again", e.String), nil
	}
	return "", nil
}

func (d *mysqlDialect) describe(ctx context.Context, q queryer, name string) (*Table, error) {
	rows, err := q.QueryContext(ctx, `SELECT COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE, EXTRA FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? ORDER BY ORDINAL_POSITION`, name)
	if err != nil {
		return nil, fmt.Errorf("describe %s: %w", name, err)
	}
	t := &Table{Name: name}
	for rows.Next() {
		var c Column
		var null, extra string
		if err := rows.Scan(&c.Name, &c.Type, &null, &extra); err != nil {
			rows.Close()
			return nil, err
		}
		extra = strings.ToUpper(extra)
		c.NotNull = null == "NO"
		c.Generated = strings.Contains(extra, "VIRTUAL GENERATED") || strings.Contains(extra, "STORED GENERATED") || strings.Contains(extra, "PERSISTENT")
		c.onUpdate = strings.Contains(extra, "ON UPDATE ")
		t.Columns = append(t.Columns, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(t.Columns) == 0 {
		return nil, errNoTable
	}
	rows, err = q.QueryContext(ctx, `SELECT INDEX_NAME, COLUMN_NAME, SUB_PART FROM information_schema.STATISTICS
		WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND NON_UNIQUE = 0 ORDER BY INDEX_NAME, SEQ_IN_INDEX`, name)
	if err != nil {
		return nil, fmt.Errorf("read indexes of %s: %w", name, err)
	}
	uniq := map[string][]string{}
	var order []string
	partial := map[string]bool{}
	for rows.Next() {
		var idx string
		var col sql.NullString
		var sub sql.NullInt64
		if err := rows.Scan(&idx, &col, &sub); err != nil {
			rows.Close()
			return nil, err
		}
		if _, ok := uniq[idx]; !ok {
			order = append(order, idx)
		}
		uniq[idx] = append(uniq[idx], col.String)
		partial[idx] = partial[idx] || !col.Valid || sub.Valid && idx != "PRIMARY"
	}
	rows.Close()
	for _, idx := range order {
		if idx == "PRIMARY" {
			t.PK = uniq[idx]
		} else if !partial[idx] {
			t.Uniques = append(t.Uniques, uniq[idx])
		}
	}
	rows, err = q.QueryContext(ctx, `SELECT CONSTRAINT_NAME, COLUMN_NAME, REFERENCED_TABLE_NAME, REFERENCED_COLUMN_NAME FROM information_schema.KEY_COLUMN_USAGE
		WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND REFERENCED_TABLE_SCHEMA = DATABASE() ORDER BY CONSTRAINT_NAME, ORDINAL_POSITION`, name)
	if err != nil {
		return nil, fmt.Errorf("read foreign keys of %s: %w", name, err)
	}
	defer rows.Close()
	last := ""
	for rows.Next() {
		var n, c, rt, rc string
		if err := rows.Scan(&n, &c, &rt, &rc); err != nil {
			return nil, err
		}
		if n != last {
			t.FKs = append(t.FKs, ForeignKey{RefTable: rt})
			last = n
		}
		f := &t.FKs[len(t.FKs)-1]
		f.Columns, f.RefColumns = append(f.Columns, c), append(f.RefColumns, rc)
	}
	return t, rows.Err()
}

// myBase is the type name without its size.
func myBase(typ string) string {
	s := strings.ToLower(typ)
	if i := strings.IndexAny(s, "( "); i >= 0 {
		s = s[:i]
	}
	return s
}

// Row images are JSON. Types that JSON has no exact form for become text:
// times and dates, JSON itself (so that an SQL NULL and a JSON null stay
// apart), and binary values as SQLite's hex text.
func myValue(typ, ref string) string {
	switch myBase(typ) {
	case "tinyint", "smallint", "mediumint", "int", "integer", "bigint", "year", "decimal", "numeric", "dec", "fixed", "double", "real":
		return ref
	case "float":
		return "(" + ref + " + 0e0)"
	case "bit":
		return "CAST(" + ref + " AS UNSIGNED)"
	case "timestamp":
		// The stored moment, whatever time zone the writer uses.
		f := "%Y-%m-%d %H:%i:%s"
		if strings.Contains(typ, "(") {
			f += ".%f"
		}
		return "CASE WHEN " + ref + " IS NULL THEN NULL WHEN UNIX_TIMESTAMP(" + ref + ") = 0 THEN '0000-00-00 00:00:00' ELSE DATE_FORMAT(DATE_ADD('1970-01-01 00:00:00.000000', INTERVAL UNIX_TIMESTAMP(" + ref + ") SECOND), '" + f + "') END"
	case "date", "datetime", "time", "json", "uuid", "inet4", "inet6":
		return "CAST(" + ref + " AS CHAR)"
	case "char", "varchar", "tinytext", "text", "mediumtext", "longtext", "enum", "set":
		return "CASE WHEN LEFT(" + ref + ", 4) = '" + escapePrefix + "' THEN CONCAT('" + textPrefix + "', " + ref + ") ELSE " + ref + " END"
	}
	return "CONCAT('" + blobPrefix + "', HEX(" + ref + "))"
}

// myRowJSON is a JSON object of cols read through alias. over replaces the
// value of a column.
func myRowJSON(t *Table, cols []string, alias string, over map[string]string) string {
	var parts []string
	for _, n := range cols {
		v, ok := over[n]
		if !ok {
			v = myValue(t.typeOf(n), alias+"."+myQuote(n))
		}
		parts = append(parts, myString(n)+", "+v)
	}
	return "JSON_OBJECT(" + strings.Join(parts, ", ") + ")"
}

func myAll(t *Table) []string {
	out := make([]string, len(t.Columns))
	for i, c := range t.Columns {
		out[i] = c.Name
	}
	return out
}

// myArg converts a recorded value into a driver argument for column c.
func myArg(t *Table, c string, v any) any {
	b := myBase(t.typeOf(c))
	switch x := v.(type) {
	case nil:
		return nil
	case json.Number:
		s := x.String()
		if i, err := strconv.ParseInt(s, 10, 64); err == nil {
			return i
		}
		if u, err := strconv.ParseUint(s, 10, 64); err == nil {
			return u
		}
		if b == "float" || b == "double" || b == "real" {
			f, _ := x.Float64()
			return f
		}
		return s // exact decimals
	case string:
		if strings.HasPrefix(x, textPrefix) {
			return x[len(textPrefix):]
		}
		if strings.HasPrefix(x, blobPrefix) {
			if raw, err := hex.DecodeString(x[len(blobPrefix):]); err == nil {
				return raw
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
	raw, _ := json.Marshal(v)
	return string(raw)
}

func myWhere(t *Table, cols []string, vals Row, alias string) (string, []any) {
	parts, args := make([]string, len(cols)), make([]any, len(cols))
	for i, c := range cols {
		ref, mark := myQuote(c), "?"
		if alias != "" {
			ref = alias + "." + ref
		}
		switch myBase(t.typeOf(c)) {
		case "decimal", "numeric": // a text argument would be compared as a float
			mark = "CAST(? AS DECIMAL(65,30))"
		case "timestamp", "datetime":
			mark = "CAST(? AS DATETIME(6))"
		case "binary", "varbinary", "blob", "tinyblob", "mediumblob", "longblob":
			mark = "CAST(? AS BINARY)"
		}
		parts[i], args[i] = ref+" = "+mark, myArg(t, c, vals[c])
	}
	return strings.Join(parts, " AND "), args
}

func (d *mysqlDialect) readRow(ctx context.Context, q queryer, t *Table, key Row, lock bool) (Row, error) {
	where, args := myWhere(t, t.PK, key, "r")
	s := `SELECT ` + myRowJSON(t, myAll(t), "r", nil) + ` FROM ` + t.from(d) + ` AS r WHERE ` + where
	if lock && t.source == "" {
		s += " FOR UPDATE"
	}
	var raw []byte
	err := q.QueryRowContext(ctx, s, args...).Scan(&raw)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", t.Name, err)
	}
	return decodeRow(raw)
}

func (d *mysqlDialect) findRows(ctx context.Context, q queryer, t *Table, cols []string, vals Row) ([]Row, error) {
	for _, c := range cols {
		if vals[c] == nil {
			return nil, nil // NULLs never collide
		}
	}
	where, args := myWhere(t, cols, vals, "r")
	rows, err := q.QueryContext(ctx, `SELECT `+myRowJSON(t, myAll(t), "r", nil)+` FROM `+t.from(d)+` AS r WHERE `+where, args...)
	if err != nil {
		return nil, fmt.Errorf("look up %s: %w", t.Name, err)
	}
	return pgRows(rows)
}

func (d *mysqlDialect) allRows(ctx context.Context, q queryer, t *Table) ([]Row, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+myRowJSON(t, myAll(t), "r", nil)+` FROM `+t.from(d)+` AS r ORDER BY `+myQuotes(t.PK, "r"))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", t.Name, err)
	}
	return pgRows(rows)
}

func (*mysqlDialect) insertRow(ctx context.Context, q queryer, t *Table, row Row) error {
	var cols, marks []string
	var args []any
	for _, c := range t.Writable() {
		if v, ok := row[c]; ok {
			cols, marks, args = append(cols, myQuote(c)), append(marks, "?"), append(args, myArg(t, c, v))
		}
	}
	if _, err := q.ExecContext(ctx, `INSERT INTO `+myQuote(t.Name)+` (`+strings.Join(cols, ", ")+`) VALUES (`+strings.Join(marks, ", ")+`)`, args...); err != nil {
		return fmt.Errorf("put back row in %s: %w", t.Name, err)
	}
	return nil
}

func (*mysqlDialect) updateRow(ctx context.Context, q queryer, t *Table, key Row, set Row) error {
	var sets []string
	var args []any
	for _, c := range t.Columns {
		v, ok := set[c.Name]
		switch {
		case c.Generated:
		case ok:
			sets, args = append(sets, myQuote(c.Name)+" = ?"), append(args, myArg(t, c.Name, v))
		case c.onUpdate: // or the server would set it to the present time
			sets = append(sets, myQuote(c.Name)+" = "+myQuote(c.Name))
		}
	}
	if len(args) == 0 {
		return nil
	}
	where, wargs := myWhere(t, t.PK, key, "")
	res, err := q.ExecContext(ctx, `UPDATE `+myQuote(t.Name)+` SET `+strings.Join(sets, ", ")+` WHERE `+where, append(args, wargs...)...)
	if err != nil {
		return fmt.Errorf("restore row in %s: %w", t.Name, err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return fmt.Errorf("restore row in %s: expected 1 row, changed %d", t.Name, n)
	}
	return nil
}

func (*mysqlDialect) deleteRow(ctx context.Context, q queryer, t *Table, key Row) error {
	where, args := myWhere(t, t.PK, key, "")
	res, err := q.ExecContext(ctx, `DELETE FROM `+myQuote(t.Name)+` WHERE `+where, args...)
	if err != nil {
		return fmt.Errorf("remove row from %s: %w", t.Name, err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return fmt.Errorf("remove row from %s: expected 1 row, removed %d", t.Name, n)
	}
	return nil
}

func (*mysqlDialect) attribute(ctx context.Context, q queryer, a Attribution) error {
	if _, err := q.ExecContext(ctx, `SET @kestiro_session_id = ?, @kestiro_actor = ?, @kestiro_txn = `+myNewTxn, a.SessionID, string(a.Actor)); err != nil {
		return fmt.Errorf("mark session: %w", err)
	}
	return nil
}

func (*mysqlDialect) clearAttribution(ctx context.Context, q queryer) error {
	_, err := q.ExecContext(ctx, `SET @kestiro_session_id = NULL, @kestiro_actor = NULL, @kestiro_txn = NULL, @kestiro_saving = NULL`)
	return err
}

// myNewTxn makes a number that tells transactions apart; the server has none
// that a trigger may read. MD5 is not built into MySQL any more.
const myNewTxn = `CONV(LEFT(SHA2(UUID(), 256), 13), 16, 10)`

const myOptions = ` ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin`

var mysqlBase = []string{
	"CREATE TABLE IF NOT EXISTS kestiro_changes(id BIGINT AUTO_INCREMENT PRIMARY KEY, table_name VARCHAR(128) NOT NULL, op VARCHAR(8) NOT NULL, pk TEXT NOT NULL," +
		" before_image LONGTEXT, after_image LONGTEXT, txid BIGINT, session_id VARCHAR(255), actor VARCHAR(16) NOT NULL, committed_at DATETIME(6) NOT NULL," +
		" KEY kestiro_changes_session (session_id, id), KEY kestiro_changes_table (table_name, id), KEY kestiro_changes_time (committed_at))" + myOptions,
	"CREATE TABLE IF NOT EXISTS kestiro_settings(`key` VARCHAR(191) PRIMARY KEY, value LONGTEXT NOT NULL)" + myOptions,
	"CREATE TABLE IF NOT EXISTS kestiro_tracked(table_name VARCHAR(128) PRIMARY KEY, pk_cols TEXT NOT NULL, columns_sig VARCHAR(64) NOT NULL, installed_at VARCHAR(40) NOT NULL)" + myOptions,
	"CREATE TABLE IF NOT EXISTS kestiro_ddl_events(id BIGINT AUTO_INCREMENT PRIMARY KEY, tag VARCHAR(64) NOT NULL, statement LONGTEXT, session_id VARCHAR(255), actor VARCHAR(16)," +
		" held TINYINT NOT NULL DEFAULT 0, approval_code VARCHAR(128), at DATETIME(6) NOT NULL, KEY kestiro_ddl_session (session_id))" + myOptions,
	"CREATE TABLE IF NOT EXISTS kestiro_ddl_approvals(code VARCHAR(64) PRIMARY KEY, approved_by VARCHAR(255) NOT NULL, expires_at DATETIME(6) NOT NULL, used_at DATETIME(6))" + myOptions,
	"CREATE TABLE IF NOT EXISTS kestiro_recoveries(id VARCHAR(64) PRIMARY KEY, sessions LONGTEXT NOT NULL, status VARCHAR(16) NOT NULL, digest VARCHAR(128) NOT NULL, plan LONGTEXT NOT NULL," +
		" approved_by VARCHAR(255), approval_ref VARCHAR(255), created_at VARCHAR(40) NOT NULL, applied_at VARCHAR(40), undone_at VARCHAR(40), reasons LONGTEXT, checksum VARCHAR(128), proposal LONGTEXT, notes LONGTEXT)" + myOptions,
	"CREATE TABLE IF NOT EXISTS kestiro_snapshots(recovery_id VARCHAR(64) NOT NULL, seq BIGINT NOT NULL, table_name VARCHAR(128) NOT NULL, key_json TEXT NOT NULL, row_json LONGTEXT, after_json LONGTEXT, PRIMARY KEY (recovery_id, seq))" + myOptions,
	"CREATE TABLE IF NOT EXISTS kestiro_saved(id BIGINT AUTO_INCREMENT PRIMARY KEY, reason VARCHAR(32) NOT NULL, event_id BIGINT, recovery_id VARCHAR(64), table_name VARCHAR(128) NOT NULL, tag VARCHAR(64) NOT NULL," +
		" session_id VARCHAR(255), actor VARCHAR(16), definition LONGTEXT, copy_table VARCHAR(128), saved_rows BIGINT, last_change BIGINT NOT NULL DEFAULT 0, at DATETIME(6) NOT NULL, after_state TEXT," +
		" KEY kestiro_saved_session (session_id, reason), KEY kestiro_saved_recovery (recovery_id), KEY kestiro_saved_event (event_id))" + myOptions,
}

func (d *mysqlDialect) installBase(ctx context.Context, q queryer) error {
	if err := d.info(ctx, q); err != nil {
		return err
	}
	for _, s := range mysqlBase {
		if _, err := q.ExecContext(ctx, s); err != nil {
			return fmt.Errorf("set up change history: %w", err)
		}
	}
	// Columns added since the first version.
	if err := d.addColumn(ctx, q, "kestiro_recoveries", "covers", "LONGTEXT"); err != nil {
		return err
	}
	if err := d.addColumn(ctx, q, "kestiro_changes", "conn", "BIGINT"); err != nil {
		return err
	}
	if _, err := q.ExecContext(ctx, "INSERT IGNORE INTO kestiro_settings(`key`, value) VALUES (?, '')", attributionKey); err != nil {
		return fmt.Errorf("set up change history: %w", err)
	}
	return nil
}

func (d *mysqlDialect) removeTable(ctx context.Context, q queryer, name string) error {
	return d.createTriggers(ctx, q, name, name, "", nil, []string{"ai", "au", "ad", "bd", "bu"})
}

func (*mysqlDialect) triggersPresent(ctx context.Context, q queryer, name string) (bool, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = DATABASE() AND EVENT_OBJECT_TABLE = ?
		AND TRIGGER_NAME LIKE 'kestiro\_%' AND ACTION_TIMING = 'AFTER'`, name).Scan(&n)
	return n == 3, err
}

func (*mysqlDialect) installHold(context.Context, queryer) error           { return errNoHold }
func (*mysqlDialect) holdInstalled(context.Context, queryer) (bool, error) { return false, nil }

func (d *mysqlDialect) removeAll(ctx context.Context, q queryer) error {
	rows, err := q.QueryContext(ctx, `SELECT table_name FROM kestiro_tracked`)
	if err != nil {
		return err
	}
	names, err := myStrings(rows)
	if err != nil {
		return err
	}
	for _, n := range names {
		if err := d.removeTable(ctx, q, n); err != nil {
			return err
		}
	}
	return nil
}
