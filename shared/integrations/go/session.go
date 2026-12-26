// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package session marks the work of an AI agent in a database, so that
// Kestiro Recovery can tell it from the work of people and undo only the
// agent's changes.
//
//	err := session.Run(ctx, db, "ses_42", func(tx *sql.Tx) error {
//		_, err := tx.ExecContext(ctx, `UPDATE orders SET status = 'refunded' WHERE id = 7`)
//		return err
//	})
//
// Run takes a database/sql pool or connection, RunPgx one of pgx. For GORM
// see the package gormsession.
package session

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
)

var (
	idPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@/+=-]{0,127}$`)
	engines   = map[string]string{"postgresql": "postgresql", "postgres": "postgresql", "mysql": "mysql", "mariadb": "mysql", "sqlite": "sqlite", "sqlite3": "sqlite"}
)

// sessionID is the id given, or the one Kestiro Guard gave this program.
func sessionID(id string) (string, error) {
	if id == "" {
		id = os.Getenv("KESTIRO_GUARD_SESSION")
	}
	if id == "" {
		return "", errors.New("kestiro: a session id is required; pass one, or set KESTIRO_GUARD_SESSION")
	}
	if !idPattern.MatchString(id) {
		return "", errors.New("kestiro: a session id has letters, digits and . _ : @ / + = - only, and at most 128 of them")
	}
	return id, nil
}

// MarkStatements are the statements that mark the open transaction, for
// libraries this package does not know. engine is postgresql, mysql,
// mariadb or sqlite; an empty id takes the one Kestiro Guard gave this
// program.
func MarkStatements(engine, id string) ([]string, error) {
	e, ok := engines[strings.ToLower(engine)]
	if !ok {
		return nil, fmt.Errorf("kestiro: change history is not available for %s; it works with PostgreSQL, MySQL, MariaDB and SQLite", engine)
	}
	id, err := sessionID(id)
	if err != nil {
		return nil, err
	}
	out := slices.Clone(markText[e])
	for i := range out {
		out[i] = strings.Replace(out[i], "SESSION", id, 1)
	}
	return out, nil
}

// ClearStatements are the statements that end the mark. Run them before the
// transaction ends.
func ClearStatements(engine string) []string {
	return slices.Clone(clearText[engines[strings.ToLower(engine)]])
}

// Marked runs work between the mark and its end, in a transaction that the
// caller has opened; exec runs one statement in it. last says that the
// transaction ends right after: PostgreSQL then ends the mark itself, so
// triggers that wait for the commit are the agent's too.
func Marked(engine, id string, last bool, exec func(query string) error, work func() error) (err error) {
	mark, err := MarkStatements(engine, id)
	if err != nil {
		return err
	}
	e, on := engines[strings.ToLower(engine)], true
	for _, q := range mark {
		if err := exec(q); err != nil {
			// SQLite keeps the mark in Kestiro's own table: without it
			// nothing is recorded, and the work just runs.
			if e == "sqlite" && strings.Contains(err.Error(), "no such table") && strings.Contains(err.Error(), "kestiro_session") {
				on = false
				break
			}
			return fmt.Errorf("kestiro: mark the agent's work: %w", err)
		}
	}
	clear := func() error {
		if !on {
			return nil
		}
		for _, q := range clearText[e] {
			if err := exec(q); err != nil {
				return fmt.Errorf("kestiro: end the mark on the agent's work: %w", err)
			}
		}
		return nil
	}
	done := false
	defer func() {
		// The transaction is about to be undone, or work panicked. Only
		// MySQL variables outlive that.
		if !done && e == "mysql" {
			_ = clear()
		}
	}()
	if err := work(); err != nil {
		return err
	}
	if !last || e != "postgresql" {
		if err := clear(); err != nil {
			return err
		}
	}
	done = true
	return nil
}

// DB is a *sql.DB or a *sql.Conn.
type DB interface {
	BeginTx(ctx context.Context, opts *sql.TxOptions) (*sql.Tx, error)
}

// Run runs work in one transaction that is marked as the agent's. When work
// returns an error or panics, everything in it is undone. An empty id takes
// the one Kestiro Guard gave this program.
func Run(ctx context.Context, db DB, id string, work func(tx *sql.Tx) error) error {
	engine, err := engineOf(db)
	if err != nil {
		return err
	}
	return RunOn(ctx, engine, db, id, work)
}

// RunOn is Run for a driver that Run does not know, such as one wrapped for
// tracing: engine is postgresql, mysql, mariadb or sqlite.
func RunOn(ctx context.Context, engine string, db DB, id string, work func(tx *sql.Tx) error) error {
	if _, err := MarkStatements(engine, id); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// The transaction does not end by itself when ctx does: a MySQL mark
	// would then stay on a connection that others use next.
	tx, err := db.BeginTx(context.WithoutCancel(ctx), nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }() // does nothing after Commit
	if err := Marked(engine, id, true, execSQL(tx), func() error { return work(tx) }); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return tx.Commit()
}

// Within marks a part of a transaction that is open already as the agent's.
// The caller commits, and rolls back when Within returns an error.
func Within(ctx context.Context, engine string, tx *sql.Tx, id string, work func() error) error {
	return Marked(engine, id, false, execSQL(tx), work)
}

func execSQL(tx *sql.Tx) func(string) error {
	return func(q string) error {
		_, err := tx.ExecContext(context.Background(), q)
		return err
	}
}

func engineOf(db DB) (string, error) {
	var d any
	switch x := db.(type) {
	case *sql.DB:
		d = x.Driver()
	case *sql.Conn:
		if err := x.Raw(func(c any) error { d = c; return nil }); err != nil {
			return "", err
		}
	}
	name := ""
	if t := reflect.TypeOf(d); t != nil {
		for t.Kind() == reflect.Pointer {
			t = t.Elem()
		}
		name = t.PkgPath()
	}
	for part, engine := range map[string]string{"pgx": "postgresql", "lib/pq": "postgresql", "go-sql-driver/mysql": "mysql", "sqlite": "sqlite"} {
		if strings.Contains(name, part) {
			return engine, nil
		}
	}
	return "", fmt.Errorf("kestiro: the database driver %q is not known; name the kind of database with RunOn", name)
}

// PgxTx is a transaction of pgx (pgx.Tx).
type PgxTx[Tag any] interface {
	Exec(ctx context.Context, sql string, arguments ...any) (Tag, error)
	Commit(ctx context.Context) error
	Rollback(ctx context.Context) error
}

// RunPgx is Run for pgx: db is a *pgxpool.Pool, a *pgx.Conn, or a pgx.Tx.
// In a pgx.Tx the work becomes a part of that transaction: only that part
// is the agent's, and the caller commits.
func RunPgx[Tx PgxTx[Tag], Tag any](ctx context.Context, db interface {
	Begin(ctx context.Context) (Tx, error)
}, id string, work func(tx Tx) error) error {
	if _, err := sessionID(id); err != nil {
		return err
	}
	_, inner := db.(PgxTx[Tag])
	tx, err := db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }() // does nothing after Commit
	exec := func(q string) error {
		_, err := tx.Exec(ctx, q)
		return err
	}
	if err := Marked("postgresql", id, !inner, exec, func() error { return work(tx) }); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// Recording reports whether Kestiro records changes in this database
// (kestiro recover capture). engine is postgresql, mysql, mariadb or sqlite.
func Recording(ctx context.Context, engine string, db interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}) (bool, error) {
	q, ok := recordingText[engines[strings.ToLower(engine)]]
	if !ok {
		return false, fmt.Errorf("kestiro: change history is not available for %s", engine)
	}
	var n int
	if err := db.QueryRowContext(ctx, q).Scan(&n); err != nil {
		return false, err
	}
	return n > 0, nil
}
