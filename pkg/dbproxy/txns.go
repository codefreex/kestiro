// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package dbproxy

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/rewind"
	"github.com/codefreex/kestiro/pkg/store"
)

const tsFormat = "2006-01-02T15:04:05.000000000Z"

func init() {
	store.Register("guard_dbproxy", 1, `
CREATE TABLE guard_db_txns(
	database   TEXT NOT NULL,
	txid       TEXT NOT NULL,
	session_id TEXT NOT NULL,
	agent      TEXT NOT NULL,
	team       TEXT NOT NULL DEFAULT '',
	db_user    TEXT NOT NULL DEFAULT '',
	started_at TEXT NOT NULL,
	PRIMARY KEY(database, txid)
);
CREATE INDEX guard_db_txns_session ON guard_db_txns(session_id);`)
	// settled: Recovery has made sure that the changes of the transaction
	// carry the session.
	store.Register("guard_dbproxy", 2, `
ALTER TABLE guard_db_txns ADD COLUMN server TEXT NOT NULL DEFAULT '';
ALTER TABLE guard_db_txns ADD COLUMN settled INTEGER NOT NULL DEFAULT 0;
UPDATE guard_db_txns SET settled = 1;
CREATE INDEX guard_db_txns_open ON guard_db_txns(server) WHERE settled = 0;`)
}

// TxnLink ties a database transaction to the agent session that ran it, so
// change history can say which agent made each change (08 B1).
type TxnLink struct {
	// Database names the server and database (the proxy's name plus the
	// database the client connected to).
	Database string `json:"database"`
	// Server is the address of the server, host:port.
	Server string `json:"server,omitempty"`
	// TxID is the server's transaction id (txid_current()).
	TxID      string    `json:"txid"`
	SessionID string    `json:"session_id"`
	Agent     string    `json:"agent"`
	Team      string    `json:"team,omitempty"`
	DBUser    string    `json:"db_user,omitempty"`
	StartedAt time.Time `json:"started_at"`
}

// TxnStore keeps transaction links in the local database.
type TxnStore struct{ db *store.DB }

// NewTxnStore opens the link table.
func NewTxnStore(db *store.DB) *TxnStore { return &TxnStore{db: db} }

// Record saves a link. Recording the same transaction twice keeps the
// first link.
func (s *TxnStore) Record(ctx context.Context, l TxnLink) error {
	if l.StartedAt.IsZero() {
		l.StartedAt = time.Now()
	}
	_, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO guard_db_txns(database,txid,session_id,agent,team,db_user,started_at,server) VALUES(?,?,?,?,?,?,?,?)`,
		l.Database, l.TxID, l.SessionID, l.Agent, l.Team, l.DBUser, l.StartedAt.UTC().Format(tsFormat), l.Server)
	if err != nil {
		return fmt.Errorf("save the transaction link: %w", err)
	}
	return nil
}

func (s *TxnStore) query(ctx context.Context, where string, args ...any) ([]TxnLink, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT database,txid,session_id,agent,team,db_user,started_at,server FROM guard_db_txns WHERE `+where+` ORDER BY started_at`, args...)
	if err != nil {
		return nil, fmt.Errorf("read transaction links: %w", err)
	}
	defer rows.Close()
	var out []TxnLink
	for rows.Next() {
		var l TxnLink
		var ts string
		if err := rows.Scan(&l.Database, &l.TxID, &l.SessionID, &l.Agent, &l.Team, &l.DBUser, &ts, &l.Server); err != nil {
			return nil, err
		}
		l.StartedAt, _ = time.Parse(tsFormat, ts)
		out = append(out, l)
	}
	return out, rows.Err()
}

// BySession lists the transactions of an agent session in start order.
func (s *TxnStore) BySession(ctx context.Context, sessionID string) ([]TxnLink, error) {
	return s.query(ctx, `session_id = ?`, sessionID)
}

// ByTxID finds the session behind one transaction.
func (s *TxnStore) ByTxID(ctx context.Context, database, txid string) (TxnLink, bool, error) {
	ls, err := s.query(ctx, `database = ? AND txid = ?`, database, txid)
	if err != nil || len(ls) == 0 {
		return TxnLink{}, false, err
	}
	return ls[0], true, nil
}

// For returns the transactions the proxy ran on the database of a captured
// source, so that Recovery can check whose changes they are. nil: the proxy
// cannot have reached it.
func (s *TxnStore) For(src rewind.Source) rewind.WorkSource {
	server, database, ok := src.Address()
	if !ok || src.Engine != rewind.Postgres {
		return nil // only PostgreSQL gives transactions numbers of its own
	}
	return &sourceTxns{s, server, database}
}

type sourceTxns struct {
	s                *TxnStore
	server, database string
}

// linkKept is how long links are kept after Recovery looked at them. No undo
// window is longer.
const linkKept = 400 * 24 * time.Hour

func (x *sourceTxns) Open(ctx context.Context) ([]rewind.Work, error) {
	ls, err := x.s.query(ctx, `settled = 0 AND server <> ''`)
	if err != nil {
		return nil, err
	}
	var out []rewind.Work
	for _, l := range ls {
		id, err := strconv.ParseInt(l.TxID, 10, 64)
		if err == nil && strings.HasSuffix(l.Database, "/"+x.database) && rewind.SameServer(l.Server, x.server) {
			out = append(out, rewind.Work{SessionID: l.SessionID, TxID: id, Started: l.StartedAt})
		}
	}
	return out, nil
}

func (x *sourceTxns) Done(ctx context.Context, w []rewind.Work) error {
	tx, err := x.s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, l := range w {
		if _, err := tx.ExecContext(ctx, `UPDATE guard_db_txns SET settled = 1 WHERE txid = ? AND session_id = ?`, strconv.FormatInt(l.TxID, 10), l.SessionID); err != nil {
			return fmt.Errorf("save the transaction link: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM guard_db_txns WHERE settled = 1 AND started_at < ?`, time.Now().Add(-linkKept).UTC().Format(tsFormat)); err != nil {
		return err
	}
	return tx.Commit()
}

// OpenSource opens a captured database so that Recovery knows what the
// proxy on this machine ran on it.
func OpenSource(ctx context.Context, db *store.DB, src rewind.Source) (*rewind.Target, error) {
	t, err := rewind.Open(ctx, src.Engine, src.DSN, src.Name)
	if err != nil {
		return nil, err
	}
	if w := NewTxnStore(db).For(src); w != nil {
		t.Work = w
	}
	return t, nil
}
