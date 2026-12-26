// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Attribution says whose writes a transaction makes.
type Attribution struct {
	SessionID string
	Actor     Actor
}

// dialect hides the differences between database engines.
type dialect interface {
	engine() Engine
	// normalizeTable turns a user-given table name into the stored form.
	normalizeTable(name string) string
	listTables(ctx context.Context, q queryer) ([]string, error)
	describe(ctx context.Context, q queryer, name string) (*Table, error)

	readRow(ctx context.Context, q queryer, t *Table, key Row, lock bool) (Row, error)
	findRows(ctx context.Context, q queryer, t *Table, cols []string, vals Row) ([]Row, error)
	insertRow(ctx context.Context, q queryer, t *Table, row Row) error
	updateRow(ctx context.Context, q queryer, t *Table, key Row, set Row) error
	deleteRow(ctx context.Context, q queryer, t *Table, key Row) error

	attribute(ctx context.Context, q queryer, a Attribution) error
	clearAttribution(ctx context.Context, q queryer) error

	installBase(ctx context.Context, q queryer) error
	installTable(ctx context.Context, q queryer, t *Table) error
	removeTable(ctx context.Context, q queryer, name string) error
	triggersPresent(ctx context.Context, q queryer, name string) (bool, error)
	// installHold installs schema-change holding. It returns errNoHold
	// when the engine or the connected role cannot do it.
	installHold(ctx context.Context, q queryer) error
	holdInstalled(ctx context.Context, q queryer) (bool, error)
	removeAll(ctx context.Context, q queryer) error

	// begin starts a transaction for a preview or a recovery: values read
	// the same whatever the server's defaults are, and waits are bounded.
	begin(ctx context.Context, db *sql.DB, lockTimeout time.Duration, preview bool) (*sql.Tx, error)
	// busy reports that err means another transaction holds the rows.
	busy(err error) bool
	// userTriggers lists the customer's own active triggers on a table.
	userTriggers(ctx context.Context, q queryer, table string) ([]ObjectDef, error)
	// pauseTrigger and resumeTrigger stop and start one of them inside the
	// open transaction. pauseTrigger returns errNoPause when the engine
	// cannot do that.
	pauseTrigger(ctx context.Context, q queryer, table string, o ObjectDef) error
	resumeTrigger(ctx context.Context, q queryer, table string, o ObjectDef) error
	// allRows reads a whole table.
	allRows(ctx context.Context, q queryer, t *Table) ([]Row, error)
	// quote quotes a table name.
	quote(name string) string

	// rebind turns ? placeholders into the engine's form.
	rebind(query string) string
	// timeArg converts a time for comparisons with committed_at.
	timeArg(t time.Time) any
}

// errNoHold means schema changes cannot be held on this database.
var errNoHold = errors.New("schema changes cannot be held on this database")

// tableChecker is a dialect with tables it cannot record safely.
type tableChecker interface {
	unsupported(ctx context.Context, q queryer, name string) (string, error)
}

// linker is a dialect that records rows which go with their parent
// separately, because the server changes them without firing triggers.
type linker interface {
	installLinks(ctx context.Context, q queryer, tables []string) error
}

// errNoPause means the customer's triggers run during a recovery.
var errNoPause = errors.New("triggers cannot be paused on this database")

func dialectFor(e Engine) (dialect, error) {
	switch e {
	case SQLite:
		return sqliteDialect{}, nil
	case Postgres:
		return pgDialect{}, nil
	case MySQL, MariaDB:
		return &mysqlDialect{}, nil
	}
	return nil, fmt.Errorf("database type %q is not supported", e)
}

// quoteIdent quotes one identifier with double quotes (both engines).
func quoteIdent(s string) string { return `"` + strings.ReplaceAll(s, `"`, `""`) + `"` }

// quoteQualified quotes "schema.table" part by part.
func quoteQualified(s string) string {
	parts := strings.SplitN(s, ".", 2)
	for i := range parts {
		parts[i] = quoteIdent(parts[i])
	}
	return strings.Join(parts, ".")
}

// sqlString quotes a string literal.
func sqlString(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

// sqlStrings quotes a list of string literals.
func sqlStrings(list []string, quote func(string) string) string {
	out := make([]string, len(list))
	for i, s := range list {
		out[i] = quote(s)
	}
	return strings.Join(out, ", ")
}

// rebindDollar rewrites ? to $1, $2 ... outside string literals.
func rebindDollar(q string) string {
	var b strings.Builder
	n := 0
	inStr := false
	for i := 0; i < len(q); i++ {
		c := q[i]
		if c == '\'' {
			inStr = !inStr
		}
		if c == '?' && !inStr {
			n++
			b.WriteString("$" + strconv.Itoa(n))
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

// scanTime reads a timestamp stored as text or returned as time.Time.
func scanTime(v any) time.Time {
	switch x := v.(type) {
	case time.Time:
		return x.UTC()
	case string:
		return parseTimeText(x)
	case []byte:
		return parseTimeText(string(x))
	}
	return time.Time{}
}

func parseTimeText(s string) time.Time {
	for _, layout := range []string{timeFormat, "2006-01-02T15:04:05.000Z", time.RFC3339Nano, "2006-01-02 15:04:05.999999999-07:00", "2006-01-02 15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

// jsonText marshals a row for a PostgreSQL jsonb parameter.
func jsonText(r Row) (string, error) {
	b, err := json.Marshal(r)
	if err != nil {
		return "", fmt.Errorf("encode row: %w", err)
	}
	return string(b), nil
}

// nullString scans nullable text.
func nullString(ns sql.NullString) string {
	if ns.Valid {
		return ns.String
	}
	return ""
}

// sanitizeName makes a safe trigger or object name from a table name.
func sanitizeName(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	out := b.String()
	if len(out) > 40 {
		out = out[:40]
	}
	return out
}
