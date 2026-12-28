// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package store opens the local SQLite database (~/.kestiro/kestiro.db) and
// runs migrations. Each engine registers its own migrations in an init()
// function with Register, so engines never edit a shared schema file.
package store

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	_ "modernc.org/sqlite" // pure-Go SQLite driver (BSD-3-Clause)
)

// Migration is one forward-only schema step for a component.
type Migration struct {
	Component string // e.g. "guard"
	Version   int    // 1, 2, 3 ... per component
	SQL       string
}

var (
	mu         sync.Mutex
	migrations []Migration
)

// Register adds a migration. Call from init().
func Register(component string, version int, sqlText string) {
	mu.Lock()
	defer mu.Unlock()
	for _, m := range migrations {
		if m.Component == component && m.Version == version {
			panic(fmt.Sprintf("store: duplicate migration %s/%d", component, version))
		}
	}
	migrations = append(migrations, Migration{component, version, sqlText})
}

// DB wraps *sql.DB.
type DB struct {
	*sql.DB
	Path string
}

// Home returns the Kestiro user folder (~/.kestiro or $KESTIRO_HOME), creating it 0700.
func Home() (string, error) {
	dir := os.Getenv("KESTIRO_HOME")
	if dir == "" {
		h, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("find home folder: %w", err)
		}
		dir = filepath.Join(h, ".kestiro")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("create %s: %w", dir, err)
	}
	return dir, nil
}

// FileURI is the address of a file for the SQLite driver. '?', '#' and '%' in
// a name would otherwise end the name or stand for another character, and
// another file would be opened.
func FileURI(path string) string {
	p := filepath.ToSlash(path)
	uri := "file:"
	if strings.HasPrefix(p, "//") { // a network folder: say that no host follows
		uri = "file://"
	}
	return uri + (&url.URL{Path: p}).EscapedPath()
}

// Open opens (and migrates) the database at path. Use ":memory:" in tests.
func Open(ctx context.Context, path string) (*DB, error) {
	dsn := path
	if path != ":memory:" {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, fmt.Errorf("create db folder: %w", err)
		}
		// WAL with synchronous=NORMAL: a commit survives an application
		// crash and the file never corrupts; only the last commits can be
		// lost on power failure. FULL syncs the WAL on every commit, which
		// costs tens of milliseconds per Guard decision on some disks.
		// Transactions take the write lock when they begin. One that reads first
		// and writes later fails at once with "database is locked" (517) when
		// another connection wrote in between; busy_timeout does not help there.
		dsn = FileURI(path) + "?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_txlock=immediate"
	} else {
		dsn = "file::memory:?_pragma=foreign_keys(1)"
	}
	sdb, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	if path == ":memory:" {
		sdb.SetMaxOpenConns(1) // one shared in-memory database
	}
	db := &DB{DB: sdb, Path: path}
	if err := db.Migrate(ctx); err != nil {
		sdb.Close()
		return nil, err
	}
	if path != ":memory:" {
		_ = os.Chmod(path, 0o600)
	}
	return db, nil
}

// OpenDefault opens ~/.kestiro/kestiro.db.
func OpenDefault(ctx context.Context) (*DB, error) {
	h, err := Home()
	if err != nil {
		return nil, err
	}
	return Open(ctx, filepath.Join(h, "kestiro.db"))
}

// Migrate applies every registered migration not yet applied.
func (db *DB) Migrate(ctx context.Context) error {
	if _, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations(
		component TEXT NOT NULL, version INTEGER NOT NULL,
		applied_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
		PRIMARY KEY(component, version))`); err != nil {
		return fmt.Errorf("create schema_migrations: %w", err)
	}
	mu.Lock()
	ms := append([]Migration(nil), migrations...)
	mu.Unlock()
	sort.Slice(ms, func(i, j int) bool {
		if ms[i].Component != ms[j].Component {
			return ms[i].Component < ms[j].Component
		}
		return ms[i].Version < ms[j].Version
	})
	for _, m := range ms {
		var n int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations WHERE component=? AND version=?`, m.Component, m.Version).Scan(&n); err != nil {
			return fmt.Errorf("read schema_migrations: %w", err)
		}
		if n > 0 {
			continue
		}
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, m.SQL); err != nil {
			tx.Rollback()
			return fmt.Errorf("migration %s/%d: %w", m.Component, m.Version, err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(component, version) VALUES(?,?)`, m.Component, m.Version); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}
