// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package ti

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/store"
)

func init() {
	store.Register("ti", 1, `
CREATE TABLE ti_advisories(
	key TEXT PRIMARY KEY,
	data TEXT NOT NULL,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE TABLE ti_aliases(alias TEXT PRIMARY KEY, key TEXT NOT NULL);
CREATE INDEX ti_aliases_key ON ti_aliases(key);
CREATE TABLE ti_affected(key TEXT NOT NULL, ecosystem TEXT NOT NULL, package TEXT NOT NULL, PRIMARY KEY(key, ecosystem, package));
CREATE INDEX ti_affected_pkg ON ti_affected(ecosystem, package);
CREATE TABLE ti_kev(cve TEXT PRIMARY KEY, data TEXT NOT NULL, date_added TEXT, seen_at TEXT NOT NULL);
CREATE TABLE ti_epss(cve TEXT PRIMARY KEY, score REAL NOT NULL, percentile REAL NOT NULL, date TEXT);
CREATE TABLE ti_sources(name TEXT PRIMARY KEY, enabled INTEGER NOT NULL, last_sync TEXT, last_error TEXT, records INTEGER NOT NULL DEFAULT 0);
CREATE TABLE ti_alerts(
	id TEXT PRIMARY KEY,
	dedupe TEXT NOT NULL UNIQUE,
	priority TEXT NOT NULL,
	project TEXT NOT NULL,
	advisory TEXT NOT NULL,
	ecosystem TEXT NOT NULL,
	package TEXT NOT NULL,
	version TEXT NOT NULL,
	title TEXT NOT NULL,
	reason TEXT NOT NULL,
	signal_at TEXT NOT NULL,
	created_at TEXT NOT NULL,
	acked_at TEXT
);
CREATE INDEX ti_alerts_created ON ti_alerts(created_at);
`)
}

// DB is the advisory store over the shared local database.
type DB struct {
	db   *store.DB
	Now  func() time.Time
	conn *sql.Conn // set inside Bulk
}

// Open returns the advisory store.
func Open(db *store.DB) *DB { return &DB{db: db, Now: time.Now} }

func (d *DB) now() time.Time {
	if d.Now != nil {
		return d.Now().UTC()
	}
	return time.Now().UTC()
}

const tsLayout = "2006-01-02T15:04:05.000000000Z07:00"

func fmtTS(t time.Time) string { return t.UTC().Format(tsLayout) }

func parseTS(s string) time.Time {
	t, _ := time.Parse(tsLayout, s)
	return t
}

// IngestStats summarises one feed import.
type IngestStats struct {
	Source  string   `json:"source"`
	New     int      `json:"new"`
	Updated int      `json:"updated"`
	Merged  int      `json:"merged"`
	KEV     int      `json:"known_exploited"`
	EPSS    int      `json:"scores"`
	NewKEV  []string `json:"new_known_exploited,omitempty"`
	Records int      `json:"records_total"`
}

type dbtx interface {
	ExecContext(ctx context.Context, q string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, q string, args ...any) *sql.Row
}

// Ingest stores a parsed feed: advisories are merged with any record that
// shares an identifier, KEV entries mark exploited CVEs, EPSS scores are
// attached by CVE. Disabled sources are refused.
func (d *DB) Ingest(ctx context.Context, f *Feed) (*IngestStats, error) {
	on, err := d.SourceEnabled(ctx, f.Source)
	if err != nil {
		return nil, err
	}
	if !on {
		return nil, core.Refused("the %s source is turned off; turn it on with kestiro coverage intel sources enable %s", f.Source, f.Source)
	}
	st := &IngestStats{Source: f.Source}
	dbTx, err := d.begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin: %w", err)
	}
	defer dbTx.Rollback()
	tx := &stmtTx{tx: dbTx}
	now := d.now()
	for _, a := range f.Advisories {
		res, err := d.upsert(ctx, tx, a, now)
		if err != nil {
			return nil, err
		}
		st.add(res)
	}
	for _, k := range f.KEV {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM ti_kev WHERE cve=?`, k.CVE).Scan(&n); err != nil {
			return nil, fmt.Errorf("read known exploited list: %w", err)
		}
		b, _ := json.Marshal(k)
		if n == 0 {
			if _, err := tx.ExecContext(ctx, `INSERT INTO ti_kev(cve,data,date_added,seen_at) VALUES(?,?,?,?)`, k.CVE, string(b), k.DateAdded, fmtTS(now)); err != nil {
				return nil, fmt.Errorf("save known exploited entry: %w", err)
			}
			st.NewKEV = append(st.NewKEV, k.CVE)
		} else if _, err := tx.ExecContext(ctx, `UPDATE ti_kev SET data=?, date_added=? WHERE cve=?`, string(b), k.DateAdded, k.CVE); err != nil {
			return nil, fmt.Errorf("save known exploited entry: %w", err)
		}
		st.KEV++
		// A KEV entry is a real vulnerability: make sure it has a record.
		res, err := d.upsert(ctx, tx, Advisory{ID: k.CVE, Summary: k.Name, Details: k.ShortDescription, Sources: []string{SourceKEV}}, now)
		if err != nil {
			return nil, err
		}
		st.add(res)
	}
	for _, e := range f.EPSS {
		if _, err := tx.ExecContext(ctx, `INSERT INTO ti_epss(cve,score,percentile,date) VALUES(?,?,?,?)
			ON CONFLICT(cve) DO UPDATE SET score=excluded.score, percentile=excluded.percentile, date=excluded.date`,
			e.CVE, e.Score, e.Percentile, e.Date); err != nil {
			return nil, fmt.Errorf("save exploit score: %w", err)
		}
		st.EPSS++
	}
	records := len(f.Advisories) + len(f.KEV) + len(f.EPSS)
	if _, err := tx.ExecContext(ctx, `INSERT INTO ti_sources(name,enabled,last_sync,last_error,records) VALUES(?,1,?,'',?)
		ON CONFLICT(name) DO UPDATE SET last_sync=excluded.last_sync, last_error='', records=excluded.records`,
		f.Source, fmtTS(now), records); err != nil {
		return nil, fmt.Errorf("record source sync: %w", err)
	}
	if err := dbTx.Commit(); err != nil {
		return nil, fmt.Errorf("save advisories: %w", err)
	}
	if d.conn == nil { // counting takes long in a large store; Bulk saves many parts
		st.Records, _ = d.Count(ctx)
	}
	return st, nil
}

type upsertResult int

const (
	resUnchanged upsertResult = iota
	resNew
	resUpdated
	resMerged
)

func (s *IngestStats) add(r upsertResult) {
	switch r {
	case resNew:
		s.New++
	case resUpdated:
		s.Updated++
	case resMerged:
		s.Merged++
	}
}

// Upsert stores one advisory outside a feed import (tests, bundles).
func (d *DB) Upsert(ctx context.Context, a Advisory) error {
	tx, err := d.begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := d.upsert(ctx, tx, a, d.now()); err != nil {
		return err
	}
	return tx.Commit()
}

func (d *DB) upsert(ctx context.Context, tx dbtx, a Advisory, now time.Time) (upsertResult, error) {
	if a.ID == "" {
		a.ID = PreferredID(a.Aliases)
	}
	a.ID = canonicalID(a.ID)
	for i := range a.Aliases {
		a.Aliases[i] = canonicalID(a.Aliases[i])
	}
	a.KEV, a.EPSS = nil, nil
	ids := a.IDs()
	// Every existing record that shares any identifier.
	type existing struct {
		key   string
		rowid int64
	}
	found := map[string]existing{}
	for _, id := range ids {
		var key string
		err := tx.QueryRowContext(ctx, `SELECT key FROM ti_aliases WHERE alias=?`, id).Scan(&key)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return 0, fmt.Errorf("look up advisory: %w", err)
		}
		if _, ok := found[key]; ok {
			continue
		}
		var rowid int64
		if err := tx.QueryRowContext(ctx, `SELECT rowid FROM ti_advisories WHERE key=?`, key).Scan(&rowid); err != nil {
			return 0, fmt.Errorf("look up advisory %s: %w", key, err)
		}
		found[key] = existing{key, rowid}
	}
	if len(found) == 0 {
		if err := d.write(ctx, tx, a, now, true); err != nil {
			return 0, err
		}
		return resNew, nil
	}
	keys := make([]existing, 0, len(found))
	for _, e := range found {
		keys = append(keys, e)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].rowid < keys[j].rowid })
	target, err := d.load(ctx, tx, keys[0].key)
	if err != nil {
		return 0, err
	}
	before, _ := json.Marshal(target)
	merged := Merge(*target, a)
	res := resUpdated
	for _, k := range keys[1:] {
		other, err := d.load(ctx, tx, k.key)
		if err != nil {
			return 0, err
		}
		merged = Merge(merged, *other)
		for _, q := range []string{`DELETE FROM ti_advisories WHERE key=?`, `DELETE FROM ti_affected WHERE key=?`} {
			if _, err := tx.ExecContext(ctx, q, k.key); err != nil {
				return 0, fmt.Errorf("merge advisories: %w", err)
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE ti_aliases SET key=? WHERE key=?`, target.ID, k.key); err != nil {
			return 0, fmt.Errorf("merge advisories: %w", err)
		}
		res = resMerged
	}
	merged.ID = target.ID
	merged.Aliases = removeString(merged.Aliases, merged.ID)
	after, _ := json.Marshal(merged)
	if res == resUpdated && string(before) == string(after) {
		return resUnchanged, nil
	}
	if err := d.write(ctx, tx, merged, now, false); err != nil {
		return 0, err
	}
	return res, nil
}

func (d *DB) write(ctx context.Context, tx dbtx, a Advisory, now time.Time, insert bool) error {
	sort.Strings(a.Aliases)
	b, err := json.Marshal(a)
	if err != nil {
		return err
	}
	if insert {
		if _, err := tx.ExecContext(ctx, `INSERT INTO ti_advisories(key,data,created_at,updated_at) VALUES(?,?,?,?)`, a.ID, string(b), fmtTS(now), fmtTS(now)); err != nil {
			return fmt.Errorf("save advisory %s: %w", a.ID, err)
		}
	} else if _, err := tx.ExecContext(ctx, `UPDATE ti_advisories SET data=?, updated_at=? WHERE key=?`, string(b), fmtTS(now), a.ID); err != nil {
		return fmt.Errorf("save advisory %s: %w", a.ID, err)
	}
	for _, id := range a.IDs() {
		if _, err := tx.ExecContext(ctx, `INSERT INTO ti_aliases(alias,key) VALUES(?,?) ON CONFLICT(alias) DO UPDATE SET key=excluded.key`, id, a.ID); err != nil {
			return fmt.Errorf("save advisory alias: %w", err)
		}
	}
	if !insert { // a new one has none yet
		if _, err := tx.ExecContext(ctx, `DELETE FROM ti_affected WHERE key=?`, a.ID); err != nil {
			return err
		}
	}
	for _, af := range a.Affected {
		eco := NormalizeEcosystem(af.Ecosystem)
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO ti_affected(key,ecosystem,package) VALUES(?,?,?)`, a.ID, eco, NormalizePackage(eco, af.Package)); err != nil {
			return fmt.Errorf("index advisory: %w", err)
		}
	}
	return nil
}

func (d *DB) load(ctx context.Context, q dbtx, key string) (*Advisory, error) {
	var data string
	if err := q.QueryRowContext(ctx, `SELECT data FROM ti_advisories WHERE key=?`, key).Scan(&data); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("read advisory %s: %w", key, err)
	}
	var a Advisory
	if err := json.Unmarshal([]byte(data), &a); err != nil {
		return nil, fmt.Errorf("advisory %s is damaged: %w", key, err)
	}
	return &a, nil
}

// ErrNotFound means no advisory has that identifier.
var ErrNotFound = errors.New("no advisory with that identifier")

// Get returns the advisory known by any of its identifiers, with KEV and
// EPSS data attached.
func (d *DB) Get(ctx context.Context, id string) (*Advisory, error) {
	var key string
	err := d.db.QueryRowContext(ctx, `SELECT key FROM ti_aliases WHERE alias=?`, canonicalID(id)).Scan(&key)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("look up advisory: %w", err)
	}
	a, err := d.load(ctx, d.db, key)
	if err != nil {
		return nil, err
	}
	return a, d.enrich(ctx, a)
}

func (d *DB) enrich(ctx context.Context, a *Advisory) error {
	for _, cve := range a.CVEs() {
		var data string
		err := d.db.QueryRowContext(ctx, `SELECT data FROM ti_kev WHERE cve=?`, cve).Scan(&data)
		if err == nil && a.KEV == nil {
			var k KEV
			if json.Unmarshal([]byte(data), &k) == nil {
				a.KEV = &k
			}
		} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("read known exploited list: %w", err)
		}
		var e EPSS
		err = d.db.QueryRowContext(ctx, `SELECT cve, score, percentile, COALESCE(date,'') FROM ti_epss WHERE cve=?`, cve).Scan(&e.CVE, &e.Score, &e.Percentile, &e.Date)
		if err == nil && (a.EPSS == nil || e.Score > a.EPSS.Score) {
			ec := e
			a.EPSS = &ec
		} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("read exploit score: %w", err)
		}
	}
	return nil
}

// ForPackage returns every advisory that names the package.
func (d *DB) ForPackage(ctx context.Context, eco, name string) ([]Advisory, error) {
	eco = NormalizeEcosystem(eco)
	rows, err := d.db.QueryContext(ctx, `SELECT a.data FROM ti_affected f JOIN ti_advisories a ON a.key=f.key WHERE f.ecosystem=? AND f.package=?`,
		eco, NormalizePackage(eco, name))
	if err != nil {
		return nil, fmt.Errorf("look up advisories: %w", err)
	}
	var out []Advisory
	for rows.Next() {
		var data string
		if err := rows.Scan(&data); err != nil {
			rows.Close()
			return nil, err
		}
		var a Advisory
		if err := json.Unmarshal([]byte(data), &a); err == nil {
			out = append(out, a)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		if err := d.enrich(ctx, &out[i]); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// All returns every advisory (bundle export), in key order.
func (d *DB) All(ctx context.Context) ([]Advisory, error) {
	rows, err := d.db.QueryContext(ctx, `SELECT data FROM ti_advisories ORDER BY key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Advisory
	for rows.Next() {
		var data string
		if err := rows.Scan(&data); err != nil {
			return nil, err
		}
		var a Advisory
		if err := json.Unmarshal([]byte(data), &a); err != nil {
			return nil, fmt.Errorf("an advisory is damaged: %w", err)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// KEVs returns the stored known-exploited entries.
func (d *DB) KEVs(ctx context.Context) ([]KEV, error) {
	rows, err := d.db.QueryContext(ctx, `SELECT data FROM ti_kev ORDER BY cve`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []KEV
	for rows.Next() {
		var data string
		if err := rows.Scan(&data); err != nil {
			return nil, err
		}
		var k KEV
		if json.Unmarshal([]byte(data), &k) == nil {
			out = append(out, k)
		}
	}
	return out, rows.Err()
}

// KEVSeenAt is when Kestiro first saw a CVE on the KEV list.
func (d *DB) KEVSeenAt(ctx context.Context, cve string) (time.Time, bool) {
	var s string
	if err := d.db.QueryRowContext(ctx, `SELECT seen_at FROM ti_kev WHERE cve=?`, strings.ToUpper(cve)).Scan(&s); err != nil {
		return time.Time{}, false
	}
	return parseTS(s), true
}

// EPSSScores returns the stored exploit scores.
func (d *DB) EPSSScores(ctx context.Context) ([]EPSS, error) {
	rows, err := d.db.QueryContext(ctx, `SELECT cve, score, percentile, COALESCE(date,'') FROM ti_epss ORDER BY cve`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EPSS
	for rows.Next() {
		var e EPSS
		if err := rows.Scan(&e.CVE, &e.Score, &e.Percentile, &e.Date); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// Count is the number of advisory records.
func (d *DB) Count(ctx context.Context) (int, error) {
	var n int
	err := d.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM ti_advisories`).Scan(&n)
	return n, err
}

// SourceState is a source with its local on/off switch and last sync.
type SourceState struct {
	Source
	Enabled   bool      `json:"enabled"`
	LastSync  time.Time `json:"last_sync,omitzero"`
	LastError string    `json:"last_error,omitempty"`
	Records   int       `json:"records"`
}

// SourceEnabled reports the switch of a registered source.
func (d *DB) SourceEnabled(ctx context.Context, name string) (bool, error) {
	s, ok := SourceByName(name)
	if !ok {
		return false, core.Usage("unknown source %q", name)
	}
	var on int
	err := d.db.QueryRowContext(ctx, `SELECT enabled FROM ti_sources WHERE name=?`, name).Scan(&on)
	if errors.Is(err, sql.ErrNoRows) {
		return s.Default, nil
	}
	if err != nil {
		return false, fmt.Errorf("read source settings: %w", err)
	}
	return on == 1, nil
}

// SetSourceEnabled turns a source on or off.
func (d *DB) SetSourceEnabled(ctx context.Context, name string, on bool) error {
	if _, ok := SourceByName(name); !ok {
		return core.Usage("unknown source %q (known: %s)", name, strings.Join(sourceNames(), ", "))
	}
	v := 0
	if on {
		v = 1
	}
	_, err := d.db.ExecContext(ctx, `INSERT INTO ti_sources(name,enabled) VALUES(?,?) ON CONFLICT(name) DO UPDATE SET enabled=excluded.enabled`, name, v)
	return err
}

// MarkSyncError records a failed sync.
func (d *DB) MarkSyncError(ctx context.Context, name string, msg string) {
	on, _ := d.SourceEnabled(ctx, name)
	v := 0
	if on {
		v = 1
	}
	_, _ = d.db.ExecContext(ctx, `INSERT INTO ti_sources(name,enabled,last_error) VALUES(?,?,?) ON CONFLICT(name) DO UPDATE SET last_error=excluded.last_error`, name, v, msg)
}

// SourceStates lists every registered source with its state.
func (d *DB) SourceStates(ctx context.Context) ([]SourceState, error) {
	var out []SourceState
	for _, s := range Sources() {
		st := SourceState{Source: s, Enabled: s.Default}
		var on, recs int
		var last, lerr sql.NullString
		err := d.db.QueryRowContext(ctx, `SELECT enabled, last_sync, last_error, records FROM ti_sources WHERE name=?`, s.Name).Scan(&on, &last, &lerr, &recs)
		if err == nil {
			st.Enabled = on == 1
			st.LastSync = parseTS(last.String)
			st.LastError = lerr.String
			st.Records = recs
		} else if !errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("read source settings: %w", err)
		}
		out = append(out, st)
	}
	return out, nil
}

func sourceNames() []string {
	var n []string
	for _, s := range Sources() {
		n = append(n, s.Name)
	}
	return n
}
