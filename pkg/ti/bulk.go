// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package ti

import (
	"context"
	"database/sql"
	"fmt"
)

// Bulk runs f with a store that is fast for hundreds of thousands of records.
//
// SQLite copies its log into the database after every 4 MB of changes and
// waits each time until the disk has everything. On an ordinary computer that
// waiting was more than half of the time it took to store one large advisory
// list. Here the copying happens a few times only, and more of the database is
// kept in memory meanwhile. What is saved is as safe as before: every Ingest is
// still one transaction in the log.
func (d *DB) Bulk(ctx context.Context, f func(*DB) error) error {
	if d.conn != nil || d.db.Path == ":memory:" { // one shared connection
		return f(d)
	}
	conn, err := d.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("open the advisory store: %w", err)
	}
	defer conn.Close()
	for _, q := range []string{`PRAGMA wal_autocheckpoint=131072`, `PRAGMA cache_size=-65536`} { // 512 MB of log, 64 MB of memory
		if _, err := conn.ExecContext(ctx, q); err != nil {
			return fmt.Errorf("prepare the advisory store: %w", err)
		}
	}
	defer func() {
		// The connection goes back to the others, so give it their settings.
		// The log is copied now, not in the middle of somebody's next command.
		ctx := context.WithoutCancel(ctx)
		for _, q := range []string{`PRAGMA wal_checkpoint(PASSIVE)`, `PRAGMA wal_checkpoint(TRUNCATE)`, `PRAGMA wal_autocheckpoint=1000`, `PRAGMA cache_size=-2000`} {
			_, _ = conn.ExecContext(ctx, q)
		}
	}()
	return f(&DB{db: d.db, Now: d.Now, conn: conn})
}

func (d *DB) begin(ctx context.Context) (*sql.Tx, error) {
	if d.conn != nil {
		return d.conn.BeginTx(ctx, nil)
	}
	return d.db.BeginTx(ctx, nil)
}

// stmtTx prepares each statement of a transaction once: a feed runs the same
// few statements for every record.
type stmtTx struct {
	tx    *sql.Tx
	stmts map[string]*sql.Stmt
}

func (t *stmtTx) stmt(ctx context.Context, q string) (*sql.Stmt, error) {
	if s := t.stmts[q]; s != nil {
		return s, nil
	}
	s, err := t.tx.PrepareContext(ctx, q)
	if err != nil {
		return nil, err
	}
	if t.stmts == nil {
		t.stmts = map[string]*sql.Stmt{}
	}
	t.stmts[q] = s // closed with the transaction
	return s, nil
}

func (t *stmtTx) ExecContext(ctx context.Context, q string, args ...any) (sql.Result, error) {
	s, err := t.stmt(ctx, q)
	if err != nil {
		return nil, err
	}
	return s.ExecContext(ctx, args...)
}

func (t *stmtTx) QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error) {
	s, err := t.stmt(ctx, q)
	if err != nil {
		return nil, err
	}
	return s.QueryContext(ctx, args...)
}

func (t *stmtTx) QueryRowContext(ctx context.Context, q string, args ...any) *sql.Row {
	s, err := t.stmt(ctx, q)
	if err != nil {
		return t.tx.QueryRowContext(ctx, q, args...) // says the same error in Scan
	}
	return s.QueryRowContext(ctx, args...)
}
