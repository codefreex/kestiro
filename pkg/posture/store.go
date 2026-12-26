// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package posture

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/store"
)

func init() {
	store.Register("posture", 1, `
CREATE TABLE posture_accounts(
  id TEXT PRIMARY KEY, provider TEXT NOT NULL, name TEXT NOT NULL, ref TEXT NOT NULL,
  config TEXT NOT NULL, owner TEXT NOT NULL DEFAULT '', code TEXT NOT NULL DEFAULT '',
  project_id TEXT NOT NULL DEFAULT '', every_hours INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL, last_check_at TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'never',
  last_error TEXT NOT NULL DEFAULT '', open INTEGER NOT NULL DEFAULT 0, UNIQUE(provider, ref));
CREATE TABLE posture_snapshots(account_id TEXT PRIMARY KEY, taken_at TEXT NOT NULL, data TEXT NOT NULL);
CREATE TABLE posture_grants(
  account_id TEXT NOT NULL, grant_key TEXT NOT NULL, supplier TEXT NOT NULL, first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL, removed_at TEXT NOT NULL DEFAULT '', data TEXT NOT NULL, PRIMARY KEY(account_id, grant_key));
CREATE TABLE posture_grant_changes(
  id INTEGER PRIMARY KEY AUTOINCREMENT, account_id TEXT NOT NULL, grant_key TEXT NOT NULL, supplier TEXT NOT NULL,
  app TEXT NOT NULL, at TEXT NOT NULL, kind TEXT NOT NULL, detail TEXT NOT NULL);
CREATE TABLE posture_supplier_names(match TEXT PRIMARY KEY, name TEXT NOT NULL, at TEXT NOT NULL);
CREATE TABLE posture_breaches(
  id TEXT PRIMARY KEY, supplier TEXT NOT NULL, domain TEXT NOT NULL DEFAULT '', title TEXT NOT NULL, happened TEXT NOT NULL DEFAULT '',
  source TEXT NOT NULL, url TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '', added_at TEXT NOT NULL,
  added_by TEXT NOT NULL, closed_at TEXT NOT NULL DEFAULT '', closed_by TEXT NOT NULL DEFAULT '');
CREATE TABLE posture_agent_hosts(
  account_id TEXT NOT NULL, identity TEXT NOT NULL, host TEXT NOT NULL, first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL, PRIMARY KEY(account_id, identity, host));
CREATE TABLE posture_proofs(
  account_id TEXT NOT NULL, step TEXT NOT NULL, dir TEXT NOT NULL, at TEXT NOT NULL, PRIMARY KEY(account_id, step));
CREATE TABLE posture_checks(
  id TEXT PRIMARY KEY, account_id TEXT NOT NULL, started_at TEXT NOT NULL, finished_at TEXT NOT NULL,
  status TEXT NOT NULL, calls INTEGER NOT NULL, found INTEGER NOT NULL, created INTEGER NOT NULL, fixed INTEGER NOT NULL, note TEXT NOT NULL);
CREATE INDEX posture_checks_account ON posture_checks(account_id, started_at);`)
}

// Store keeps connected accounts and what the checks saw. Secrets are never
// written here.
type Store struct {
	DB  *store.DB
	Now func() time.Time
}

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func ts(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02T15:04:05.000000Z")
}

const accountCols = `id, provider, name, ref, config, owner, code, project_id, every_hours, created_at, last_check_at, status, last_error, open`

func scanAccount(row interface{ Scan(...any) error }) (Account, error) {
	var a Account
	var cfg, created, last string
	if err := row.Scan(&a.ID, &a.Provider, &a.Name, &a.Ref, &cfg, &a.Owner, &a.Code, &a.ProjectID, &a.EveryHours, &created, &last, &a.Status, &a.LastError, &a.Open); err != nil {
		return a, err
	}
	if err := json.Unmarshal([]byte(cfg), &a.Config); err != nil {
		return a, fmt.Errorf("read account settings: %w", err)
	}
	a.CreatedAt, a.LastCheckAt = parseTime(created), parseTime(last)
	return a, nil
}

// Accounts lists the connected accounts.
func (s *Store) Accounts(ctx context.Context) ([]Account, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+accountCols+` FROM posture_accounts ORDER BY provider, name, ref`)
	if err != nil {
		return nil, fmt.Errorf("read accounts: %w", err)
	}
	defer rows.Close()
	out := []Account{}
	for rows.Next() {
		a, err := scanAccount(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ErrNoAccount means that no connected account has that name.
var ErrNoAccount = errors.New("no connected account has that name or id")

// Account finds one account by id, name or the vendor's own id.
func (s *Store) Account(ctx context.Context, ref string) (Account, error) {
	ref = strings.TrimSpace(ref)
	all, err := s.Accounts(ctx)
	if err != nil {
		return Account{}, err
	}
	var hits []Account
	for _, a := range all {
		if a.ID == ref {
			return a, nil
		}
		if strings.EqualFold(a.Ref, ref) || strings.EqualFold(a.Name, ref) || strings.EqualFold(string(a.Provider)+":"+a.Ref, ref) {
			hits = append(hits, a)
		}
	}
	switch len(hits) {
	case 1:
		return hits[0], nil
	case 0:
		return Account{}, ErrNoAccount
	}
	return Account{}, core.Usage("more than one account is called %s; use its id", ref)
}

// valid checks the settings that need no sign-in.
func (a Account) valid() error {
	if len(a.Name) > 200 || len(a.Owner) > 200 {
		return core.Usage("a name can be at most 200 characters")
	}
	if a.EveryHours < 0 || a.EveryHours > 24*31 {
		return core.Usage("the time between checks must be between 1 hour and 31 days, or 0 for only by hand")
	}
	if a.Config.ChangeWindow != "" {
		if _, err := ParseWindow(a.Config.ChangeWindow); err != nil {
			return core.Usage("%v", err)
		}
	}
	return nil
}

// SaveAccount adds or updates an account.
func (s *Store) SaveAccount(ctx context.Context, a Account) (Account, error) {
	if a.ID == "" {
		a.ID = core.NewID("acc")
	}
	if a.CreatedAt.IsZero() {
		a.CreatedAt = s.now()
	}
	a.Status = orElse(a.Status, StatusNever)
	a.Name = orElse(strings.TrimSpace(a.Name), a.Ref)
	if err := a.valid(); err != nil {
		return a, err
	}
	cfg, err := json.Marshal(a.Config)
	if err != nil {
		return a, err
	}
	_, err = s.DB.ExecContext(ctx, `INSERT INTO posture_accounts(`+accountCols+`) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)
ON CONFLICT(id) DO UPDATE SET name=excluded.name, ref=excluded.ref, config=excluded.config, owner=excluded.owner, code=excluded.code,
project_id=excluded.project_id, every_hours=excluded.every_hours`,
		a.ID, string(a.Provider), a.Name, a.Ref, string(cfg), a.Owner, a.Code, a.ProjectID, a.EveryHours, ts(a.CreatedAt), ts(a.LastCheckAt), a.Status, a.LastError, a.Open)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return a, core.Usage("%s %s is already connected", a.Provider.Label(), a.Ref)
		}
		return a, fmt.Errorf("save account: %w", err)
	}
	return a, nil
}

// DeleteAccount forgets an account and everything read from it. Findings stay.
func (s *Store) DeleteAccount(ctx context.Context, id string) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM posture_accounts WHERE id=?`, id); err != nil {
		return err
	}
	for _, t := range []string{"posture_snapshots", "posture_grants", "posture_grant_changes", "posture_agent_hosts", "posture_proofs", "posture_checks"} {
		if _, err := tx.ExecContext(ctx, `DELETE FROM `+t+` WHERE account_id=?`, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// SaveSnapshot replaces what is known about an account.
func (s *Store) SaveSnapshot(ctx context.Context, sn *Snapshot) error {
	b, err := json.Marshal(sn)
	if err != nil {
		return err
	}
	_, err = s.DB.ExecContext(ctx, `INSERT INTO posture_snapshots(account_id, taken_at, data) VALUES(?,?,?)
ON CONFLICT(account_id) DO UPDATE SET taken_at=excluded.taken_at, data=excluded.data`, sn.AccountID, ts(sn.TakenAt), string(b))
	return err
}

// Snapshot returns what the last check saw, or nil when there was none.
func (s *Store) Snapshot(ctx context.Context, accountID string) (*Snapshot, error) {
	var data string
	err := s.DB.QueryRowContext(ctx, `SELECT data FROM posture_snapshots WHERE account_id=?`, accountID).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var sn Snapshot
	if err := json.Unmarshal([]byte(data), &sn); err != nil {
		return nil, fmt.Errorf("read the last check: %w", err)
	}
	for i := range sn.Issues { // the pages expect lists, also when they are empty
		is := &sn.Issues[i]
		is.Facts, is.Fix = append([]string{}, is.Facts...), append([]string{}, is.Fix...)
	}
	return &sn, nil
}

// Snapshots returns the last check of every account.
func (s *Store) Snapshots(ctx context.Context) ([]*Snapshot, error) {
	accs, err := s.Accounts(ctx)
	if err != nil {
		return nil, err
	}
	var out []*Snapshot
	for _, a := range accs {
		sn, err := s.Snapshot(ctx, a.ID)
		if err != nil {
			return nil, err
		}
		if sn != nil {
			out = append(out, sn)
		}
	}
	return out, nil
}

// Check is one run of the checks on an account.
type Check struct {
	ID         string    `json:"id"`
	AccountID  string    `json:"account_id"`
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at"`
	Status     string    `json:"status"`
	Calls      int       `json:"calls"`
	Found      int       `json:"found"`
	Created    int       `json:"created"`
	Fixed      int       `json:"fixed"`
	Note       string    `json:"note"`
}

func (s *Store) saveCheck(ctx context.Context, c Check) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT INTO posture_checks(id, account_id, started_at, finished_at, status, calls, found, created, fixed, note) VALUES(?,?,?,?,?,?,?,?,?,?)`,
		c.ID, c.AccountID, ts(c.StartedAt), ts(c.FinishedAt), c.Status, c.Calls, c.Found, c.Created, c.Fixed, c.Note); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM posture_checks WHERE account_id=? AND id NOT IN (SELECT id FROM posture_checks WHERE account_id=? ORDER BY started_at DESC LIMIT 100)`, c.AccountID, c.AccountID); err != nil {
		return err
	}
	q := `UPDATE posture_accounts SET last_check_at=?, status=?, last_error=?, open=? WHERE id=?`
	args := []any{ts(c.FinishedAt), c.Status, c.Note, c.Found, c.AccountID}
	if c.Status == StatusFailed { // keep the number of the last check that worked
		q = `UPDATE posture_accounts SET last_check_at=?, status=?, last_error=? WHERE id=?`
		args = []any{ts(c.FinishedAt), c.Status, c.Note, c.AccountID}
	}
	if _, err := tx.ExecContext(ctx, q, args...); err != nil {
		return err
	}
	return tx.Commit()
}

// Checks lists the last checks of an account, newest first.
func (s *Store) Checks(ctx context.Context, accountID string, limit int) ([]Check, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT id, account_id, started_at, finished_at, status, calls, found, created, fixed, note FROM posture_checks WHERE account_id=? ORDER BY started_at DESC LIMIT ?`, accountID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Check{}
	for rows.Next() {
		var c Check
		var a, b string
		if err := rows.Scan(&c.ID, &c.AccountID, &a, &b, &c.Status, &c.Calls, &c.Found, &c.Created, &c.Fixed, &c.Note); err != nil {
			return nil, err
		}
		c.StartedAt, c.FinishedAt = parseTime(a), parseTime(b)
		out = append(out, c)
	}
	return out, rows.Err()
}
