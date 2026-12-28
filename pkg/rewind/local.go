// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/guard/recorder"
	"github.com/codefreex/kestiro/pkg/store"
)

// Kestiro's own database (~/.kestiro/kestiro.db) keeps the list of
// captured databases (connection strings sealed with a local key), an
// index of recoveries, owner tasks, learned rule proposals and the journal
// of store batches. Row images never leave the customer's database.
func init() {
	store.Register("rewind", 1, `
CREATE TABLE rewind_sources(
	name TEXT PRIMARY KEY,
	engine TEXT NOT NULL,
	dsn_sealed TEXT NOT NULL,
	dsn_display TEXT NOT NULL,
	env TEXT NOT NULL DEFAULT 'production',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE TABLE rewind_recoveries(
	id TEXT PRIMARY KEY,
	source TEXT NOT NULL,
	sessions TEXT NOT NULL,
	status TEXT NOT NULL,
	digest TEXT NOT NULL,
	approval_ref TEXT,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE TABLE rewind_owner_tasks(
	id TEXT PRIMARY KEY,
	recovery_id TEXT NOT NULL,
	source TEXT NOT NULL,
	kind TEXT NOT NULL,
	table_name TEXT NOT NULL,
	row_ref TEXT NOT NULL,
	amount_minor INTEGER NOT NULL,
	currency TEXT NOT NULL,
	customer TEXT,
	text TEXT NOT NULL,
	status TEXT NOT NULL DEFAULT 'open',
	created_at TEXT NOT NULL,
	closed_by TEXT,
	closed_at TEXT
);
CREATE TABLE rewind_rule_proposals(
	id TEXT PRIMARY KEY,
	recovery_id TEXT NOT NULL,
	source TEXT NOT NULL,
	agent TEXT,
	reason TEXT NOT NULL,
	yaml TEXT NOT NULL,
	created_at TEXT NOT NULL
);
CREATE TABLE rewind_batch_journal(
	batch_id TEXT NOT NULL,
	seq INTEGER NOT NULL,
	state TEXT NOT NULL,
	result_id TEXT,
	at TEXT NOT NULL,
	PRIMARY KEY(batch_id, seq)
);`)
}

// Local is the recovery registry in Kestiro's own database.
type Local struct {
	db  *store.DB
	key []byte
	now func() time.Time
}

// OpenLocal opens the registry. The sealing key lives in
// ~/.kestiro/keys/recovery_sources.key (mode 0600).
func OpenLocal(ctx context.Context, db *store.DB) (*Local, error) {
	home, err := store.Home()
	if err != nil {
		return nil, err
	}
	key, err := loadOrCreateKey(filepath.Join(home, "keys", "recovery_sources.key"))
	if err != nil {
		return nil, err
	}
	return &Local{db: db, key: key, now: time.Now}, nil
}

// loadOrCreateKey reads the sealing key, creating it only when the file does
// not exist. It never replaces an existing key: a key file that cannot be
// read (locked, no permission) is an error, because a new key would make
// every saved connection unreadable. Two processes starting at once agree
// on one key: creation is exclusive and the loser reads the winner's key.
func loadOrCreateKey(path string) ([]byte, error) {
	decode := func(b []byte) ([]byte, error) {
		k, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
		if err != nil || len(k) != 32 {
			return nil, fmt.Errorf("the key at %s is damaged", path)
		}
		return k, nil
	}
	// readExisting waits briefly for a key another process is writing.
	readExisting := func() ([]byte, error) {
		deadline := time.Now().Add(2 * time.Second)
		for {
			b, err := os.ReadFile(path)
			if err != nil {
				return nil, fmt.Errorf("read the key at %s: %w", path, err)
			}
			if len(strings.TrimSpace(string(b))) > 0 || time.Now().After(deadline) {
				return decode(b)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	if _, err := os.Stat(path); err == nil {
		return readExisting()
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read the key at %s: %w", path, err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if errors.Is(err, os.ErrExist) {
		return readExisting()
	}
	if err != nil {
		return nil, fmt.Errorf("save key: %w", err)
	}
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		f.Close()
		_ = os.Remove(path)
		return nil, err
	}
	if _, err := f.WriteString(base64.StdEncoding.EncodeToString(k)); err != nil {
		f.Close()
		_ = os.Remove(path)
		return nil, fmt.Errorf("save key: %w", err)
	}
	if err := f.Close(); err != nil {
		return nil, fmt.Errorf("save key: %w", err)
	}
	return k, nil
}

func (l *Local) seal(plain string) (string, error) {
	block, err := aes.NewCipher(l.key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(gcm.Seal(nonce, nonce, []byte(plain), nil)), nil
}

func (l *Local) open(sealed string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(sealed)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(l.key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize() {
		return "", errors.New("sealed value is too short")
	}
	out, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], nil)
	if err != nil {
		return "", errors.New("the saved connection cannot be opened with this machine's key; run capture again")
	}
	return string(out), nil
}

// Source is a captured database.
type Source struct {
	Name      string    `json:"name"`
	Engine    Engine    `json:"engine"`
	DSN       string    `json:"-"`
	Display   string    `json:"connection"`
	Env       string    `json:"environment"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// ErrNoSource means no captured database has that name.
var ErrNoSource = errors.New("no captured database with that name")

// SaveSource adds or updates a captured database.
func (l *Local) SaveSource(ctx context.Context, s Source) error {
	if strings.TrimSpace(s.Name) == "" {
		return errors.New("a captured database needs a name")
	}
	if s.Env == "" {
		s.Env = "production"
	}
	sealed, err := l.seal(s.DSN)
	if err != nil {
		return err
	}
	now := l.now().UTC().Format(timeFormat)
	_, err = l.db.ExecContext(ctx, `INSERT INTO rewind_sources(name, engine, dsn_sealed, dsn_display, env, created_at, updated_at)
		VALUES (?,?,?,?,?,?,?) ON CONFLICT(name) DO UPDATE SET engine=excluded.engine, dsn_sealed=excluded.dsn_sealed,
		dsn_display=excluded.dsn_display, env=excluded.env, updated_at=excluded.updated_at`,
		s.Name, string(s.Engine), sealed, s.Shown(), s.Env, now, now)
	if err != nil {
		return fmt.Errorf("save captured database: %w", err)
	}
	return nil
}

// Sources lists captured databases by name.
func (l *Local) Sources(ctx context.Context) ([]Source, error) {
	rows, err := l.db.QueryContext(ctx, `SELECT name, engine, dsn_sealed, dsn_display, env, created_at, updated_at FROM rewind_sources ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Source
	old := map[string]string{} // what is shown, as earlier versions saved it
	for rows.Next() {
		var s Source
		var sealed, c, u string
		if err := rows.Scan(&s.Name, &s.Engine, &sealed, &s.Display, &s.Env, &c, &u); err != nil {
			return nil, err
		}
		if s.DSN, err = l.open(sealed); err != nil {
			return nil, err
		}
		if now := s.Shown(); s.Display != now {
			old[s.Name], s.Display = s.Display, now
		}
		s.CreatedAt, s.UpdatedAt = parseTimeText(c), parseTimeText(u)
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	for _, s := range out {
		// It could hold a password. When this fails, the next reading tries
		// again.
		if was, ok := old[s.Name]; ok {
			_, _ = l.db.ExecContext(ctx, `UPDATE rewind_sources SET dsn_display=? WHERE name=? AND dsn_display=?`, s.Display, s.Name, was)
		}
	}
	return out, nil
}

// Source returns one captured database.
func (l *Local) Source(ctx context.Context, name string) (Source, error) {
	all, err := l.Sources(ctx)
	if err != nil {
		return Source{}, err
	}
	for _, s := range all {
		if s.Name == name {
			return s, nil
		}
	}
	return Source{}, ErrNoSource
}

// RemoveSource forgets a captured database.
func (l *Local) RemoveSource(ctx context.Context, name string) error {
	res, err := l.db.ExecContext(ctx, `DELETE FROM rewind_sources WHERE name = ?`, name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNoSource
	}
	return nil
}

// RecordRecovery indexes a recovery so `undo <id>` finds its database, and
// keeps its owner tasks and rule proposal.
func (l *Local) RecordRecovery(ctx context.Context, rec *Recovery) error {
	sess, _ := json.Marshal(rec.Sessions)
	now := l.now().UTC().Format(timeFormat)
	tx, err := l.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT INTO rewind_recoveries(id, source, sessions, status, digest, approval_ref, created_at, updated_at)
		VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET status=excluded.status, updated_at=excluded.updated_at`,
		rec.ID, rec.Source, string(sess), string(rec.Status), rec.Digest, rec.ApprovalRef, now, now); err != nil {
		return fmt.Errorf("record recovery: %w", err)
	}
	if rec.Status == StatusVerified && rec.Plan != nil {
		for i, t := range rec.Plan.OwnerTasks {
			// The id is derived from the recovery, so recording the same
			// recovery again (a retry) never duplicates its tasks.
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO rewind_owner_tasks(id, recovery_id, source, kind, table_name, row_ref, amount_minor, currency, customer, text, created_at)
				VALUES (?,?,?,?,?,?,?,?,?,?,?)`, taskID(rec, i), rec.ID, rec.Source, t.Kind, t.Table, t.Ref, t.AmountMinor, t.Currency, t.Customer, t.Text, now); err != nil {
				return fmt.Errorf("record owner task: %w", err)
			}
		}
	}
	if rec.Status == StatusVerified && rec.Proposal != nil {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO rewind_rule_proposals(id, recovery_id, source, agent, reason, yaml, created_at) VALUES (?,?,?,?,?,?,?)`,
			rec.Proposal.ID+"-"+rec.Source, rec.ID, rec.Source, rec.Proposal.Agent, rec.Proposal.Reason, rec.Proposal.YAML, now); err != nil {
			return fmt.Errorf("record rule proposal: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if rec.Status == StatusVerified {
		// An agent that goes on working gets a new session, so what it does
		// from here on can be recovered as well.
		for _, s := range rec.Sessions {
			if err := recorder.New(l.db).EndSession(ctx, s); err != nil && !errors.Is(err, recorder.ErrNotFound) {
				return fmt.Errorf("end the recovered session: %w", err)
			}
		}
	}
	return nil
}

// taskID is the stable id of the i-th owner task of a recovery.
func taskID(rec *Recovery, i int) string {
	h := sha256.Sum256([]byte(rec.Source + "\x00" + rec.ID + "\x00" + strconv.Itoa(i)))
	return "task_" + hex.EncodeToString(h[:8])
}

// FindRecovery returns the database a recovery belongs to.
func (l *Local) FindRecovery(ctx context.Context, id string) (string, error) {
	var src string
	err := l.db.QueryRowContext(ctx, `SELECT source FROM rewind_recoveries WHERE id = ?`, id).Scan(&src)
	if err == sql.ErrNoRows {
		return "", ErrRecoveryNotFound
	}
	return src, err
}

// StoredTask is an owner task with its state.
type StoredTask struct {
	OwnerTask
	ID         string     `json:"id"`
	RecoveryID string     `json:"recovery_id"`
	Source     string     `json:"source"`
	Status     string     `json:"status"`
	CreatedAt  time.Time  `json:"created_at"`
	ClosedBy   string     `json:"closed_by,omitempty"`
	ClosedAt   *time.Time `json:"closed_at,omitempty"`
}

// Tasks lists owner tasks; open only when all is false.
func (l *Local) Tasks(ctx context.Context, all bool) ([]StoredTask, error) {
	q := `SELECT id, recovery_id, source, kind, table_name, row_ref, amount_minor, currency, customer, text, status, created_at, closed_by, closed_at FROM rewind_owner_tasks`
	if !all {
		q += ` WHERE status = 'open'`
	}
	q += ` ORDER BY created_at, id`
	rows, err := l.db.QueryContext(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []StoredTask
	for rows.Next() {
		var t StoredTask
		var cust, by, closed sql.NullString
		var created string
		if err := rows.Scan(&t.ID, &t.RecoveryID, &t.Source, &t.Kind, &t.Table, &t.Ref, &t.AmountMinor, &t.Currency, &cust, &t.Text, &t.Status, &created, &by, &closed); err != nil {
			return nil, err
		}
		t.Customer, t.ClosedBy = nullString(cust), nullString(by)
		t.CreatedAt = parseTimeText(created)
		if ts := parseTimeText(nullString(closed)); !ts.IsZero() {
			t.ClosedAt = &ts
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// CloseTask marks an owner task done.
func (l *Local) CloseTask(ctx context.Context, id, by string) error {
	res, err := l.db.ExecContext(ctx, `UPDATE rewind_owner_tasks SET status='done', closed_by=?, closed_at=? WHERE id=? AND status='open'`,
		by, l.now().UTC().Format(timeFormat), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errors.New("no open task with that id")
	}
	return nil
}

// Proposals lists learned rule proposals, newest first.
func (l *Local) Proposals(ctx context.Context) ([]RuleProposal, error) {
	rows, err := l.db.QueryContext(ctx, `SELECT id, recovery_id, agent, reason, yaml FROM rewind_rule_proposals ORDER BY created_at DESC, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RuleProposal
	for rows.Next() {
		var p RuleProposal
		var agent sql.NullString
		if err := rows.Scan(&p.ID, &p.RecoveryID, &agent, &p.Reason, &p.YAML); err != nil {
			return nil, err
		}
		p.Agent = nullString(agent)
		out = append(out, p)
	}
	return out, rows.Err()
}

// Journal returns the store-batch journal kept in Kestiro's database.
func (l *Local) Journal() Journal { return localJournal{l} }

type localJournal struct{ l *Local }

func (j localJournal) Load(ctx context.Context, batchID string) (map[int]JournalEntry, error) {
	rows, err := j.l.db.QueryContext(ctx, `SELECT seq, state, result_id, at FROM rewind_batch_journal WHERE batch_id = ?`, batchID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int]JournalEntry{}
	for rows.Next() {
		var e JournalEntry
		var rid sql.NullString
		var at string
		if err := rows.Scan(&e.Seq, &e.State, &rid, &at); err != nil {
			return nil, err
		}
		e.ResultID, e.At = nullString(rid), parseTimeText(at)
		out[e.Seq] = e
	}
	return out, rows.Err()
}

func (j localJournal) Save(ctx context.Context, batchID string, e JournalEntry) error {
	_, err := j.l.db.ExecContext(ctx, `INSERT INTO rewind_batch_journal(batch_id, seq, state, result_id, at) VALUES (?,?,?,?,?)
		ON CONFLICT(batch_id, seq) DO UPDATE SET state=excluded.state,
		result_id=COALESCE(NULLIF(excluded.result_id, ''), rewind_batch_journal.result_id), at=excluded.at`,
		batchID, e.Seq, e.State, e.ResultID, e.At.UTC().Format(timeFormat))
	return err
}

// Seal and Unseal keep results of other checks with the key of the change
// history.
func (l *Local) Seal(plain string) (string, error)    { return l.seal(plain) }
func (l *Local) Unseal(sealed string) (string, error) { return l.open(sealed) }
