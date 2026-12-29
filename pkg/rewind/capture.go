// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/redact"
)

// DefaultRetention is how long change history is kept (REC-015).
const DefaultRetention = 30 * 24 * time.Hour

// HoldMode says whose schema changes and truncates are held for approval.
type HoldMode string

const (
	HoldOff    HoldMode = "off"    // record only
	HoldAgents HoldMode = "agents" // hold agents' (default, GAP-078)
	HoldAll    HoldMode = "all"    // hold everyone's
)

// ParseHoldMode accepts off, agents or all.
func ParseHoldMode(s string) (HoldMode, error) {
	switch HoldMode(strings.ToLower(strings.TrimSpace(s))) {
	case HoldOff:
		return HoldOff, nil
	case HoldAgents, "":
		return HoldAgents, nil
	case HoldAll:
		return HoldAll, nil
	}
	return "", fmt.Errorf("%q is not a valid choice (use agents, all or off)", s)
}

// Label is the customer-facing description.
func (h HoldMode) Label() string {
	switch h {
	case HoldOff:
		return "recorded, not held"
	case HoldAll:
		return "held for approval (everyone)"
	}
	return "held for approval when an agent makes them"
}

// VoidSpec says how to cancel a row in an append-only table instead of
// deleting it. An empty Column means rows are never removed.
type VoidSpec struct {
	Column string `json:"column,omitempty"`
	Value  any    `json:"value,omitempty"`
}

// MoneySpec says which columns of a table hold money (B3, REC-011).
type MoneySpec struct {
	Amount          string   `json:"amount"`
	Unit            string   `json:"unit,omitempty"` // minor (cents) or major
	Currency        string   `json:"currency,omitempty"`
	DefaultCurrency string   `json:"default_currency,omitempty"`
	Customer        string   `json:"customer,omitempty"`
	Status          string   `json:"status,omitempty"`
	Paid            []string `json:"paid,omitempty"`
	// Orders marks the table as holding orders for the impact count.
	Orders bool `json:"orders,omitempty"`
}

// Check is an invariant run after every recovery (REC-012). SQL lists the
// rows that break the rule; the check passes when it returns no rows.
type Check struct {
	Name string `json:"name"`
	SQL  string `json:"sql"`
}

// Settings live in the kestiro_settings table of the captured database.
type Settings struct {
	Retention   time.Duration        `json:"retention"`
	Hold        HoldMode             `json:"hold_schema_changes"`
	AppendOnly  map[string]VoidSpec  `json:"append_only,omitempty"`
	Money       map[string]MoneySpec `json:"money,omitempty"`
	Checks      []Check              `json:"checks,omitempty"`
	PIIColumns  []string             `json:"pii_columns,omitempty"`
	CustomerKey []string             `json:"customer_tables,omitempty"`
}

func (s *Settings) normalize(d dialect) {
	if s.Retention <= 0 {
		s.Retention = DefaultRetention
	}
	if s.Hold == "" {
		s.Hold = HoldAgents
	}
	norm := func(m map[string]VoidSpec) map[string]VoidSpec {
		out := map[string]VoidSpec{}
		for k, v := range m {
			out[d.normalizeTable(k)] = v
		}
		return out
	}
	s.AppendOnly = norm(s.AppendOnly)
	money := map[string]MoneySpec{}
	for k, v := range s.Money {
		money[d.normalizeTable(k)] = v
	}
	s.Money = money
}

// Target is one captured database.
type Target struct {
	// Name is the customer's name for the database ("shop").
	Name   string
	Engine Engine
	DB     *sql.DB
	// Work says which transactions the Guard database proxy on this machine
	// ran for which agent session (optional).
	Work WorkSource

	d     dialect
	owned bool
	now   func() time.Time
}

// Open connects to a database. For SQLite dsn is the path of a file that is
// there already (Open never creates one, see CreateSQLite); for PostgreSQL it
// is a connection URL or keyword string, and for MySQL and MariaDB a URL such
// as mysql://user:password@host:3306/shop.
func Open(ctx context.Context, engine Engine, dsn, name string) (*Target, error) {
	d, err := dialectFor(engine)
	if err != nil {
		return nil, err
	}
	src := Source{Engine: engine, DSN: dsn}
	var db *sql.DB
	switch engine {
	case SQLite:
		if db, err = openSQLite(ctx, dsn, name); err != nil {
			return nil, err
		}
	case Postgres:
		db, err = sql.Open("pgx", dsn)
	case MySQL, MariaDB:
		db, err = openMySQL(dsn)
	}
	if err != nil {
		if src.family() == MySQL && src.passwordEnds() {
			// Kestiro's own words: what the address lacks.
			return nil, fmt.Errorf("open %s database: %s", engine.Label(), redact.String(err.Error()))
		}
		return nil, src.openErr("open "+engine.Label()+" database", err)
	}
	pctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := db.PingContext(pctx); err != nil {
		db.Close()
		// Driver errors can echo connection details; never show secrets.
		return nil, src.openErr("connect to the "+engine.Label()+" database", err)
	}
	if name == "" {
		name = string(engine)
	}
	return &Target{Name: name, Engine: engine, DB: db, d: d, owned: true, now: time.Now}, nil
}

// NewTarget wraps an existing connection pool (SDK use). The caller keeps
// ownership of db.
func NewTarget(db *sql.DB, engine Engine, name string) (*Target, error) {
	d, err := dialectFor(engine)
	if err != nil {
		return nil, err
	}
	if name == "" {
		name = string(engine)
	}
	return &Target{Name: name, Engine: engine, DB: db, d: d, now: time.Now}, nil
}

// SetClock replaces the clock (tests).
func (t *Target) SetClock(now func() time.Time) { t.now = now }

// Close closes a database opened with Open.
func (t *Target) Close() error {
	if t.owned {
		return t.DB.Close()
	}
	return nil
}

// AttributedTx is a transaction whose row changes are recorded with a
// session id and actor. Commit clears the attribution first.
type AttributedTx struct {
	*sql.Tx
	t    *Target
	stop func() bool // ends the watch on the caller's context
}

// BeginAttributed starts a transaction whose changes are attributed to a.
// Agents' SDK wrappers and the Guard database proxy use it (REC-002).
func (t *Target) BeginAttributed(ctx context.Context, a Attribution) (*AttributedTx, error) {
	if a.SessionID == "" {
		return nil, errors.New("a session id is required")
	}
	if a.Actor == "" {
		a.Actor = ActorAgent
	}
	if !a.Actor.Valid() {
		return nil, fmt.Errorf("actor %q is not valid (use agent, human or system)", a.Actor)
	}
	_, keeps := t.d.(*mysqlDialect)
	bctx := ctx
	if keeps {
		// The mark belongs to the connection here and outlives a rollback,
		// so Kestiro ends the transaction itself, mark first, instead of
		// leaving that to the driver when ctx ends.
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		bctx = context.WithoutCancel(ctx)
	}
	tx, err := t.DB.BeginTx(bctx, nil)
	if err != nil {
		return nil, err
	}
	x := &AttributedTx{Tx: tx, t: t}
	if err := t.d.attribute(ctx, tx, a); err != nil {
		x.Rollback()
		return nil, err
	}
	if keeps {
		x.stop = context.AfterFunc(ctx, func() { x.end() })
	}
	return x, nil
}

func (x *AttributedTx) end() error {
	if _, ok := x.t.d.(*mysqlDialect); ok {
		_ = x.t.d.clearAttribution(context.Background(), x.Tx)
	}
	return x.Tx.Rollback()
}

// Rollback clears the attribution and undoes the transaction.
func (x *AttributedTx) Rollback() error {
	if x.stop != nil {
		x.stop()
	}
	return x.end()
}

// Commit clears the attribution and commits.
func (x *AttributedTx) Commit() error {
	if x.stop != nil {
		x.stop()
	}
	if err := x.t.d.clearAttribution(context.Background(), x.Tx); err != nil {
		x.Tx.Rollback()
		return err
	}
	return x.Tx.Commit()
}

// SkippedTable is a table that cannot be recorded.
type SkippedTable struct {
	Table  string `json:"table"`
	Reason string `json:"reason"`
}

// CaptureOptions configure Capture.
type CaptureOptions struct {
	// Tables to record; empty means every table with a primary key.
	Tables []string
	// Settings replace the stored settings when not nil.
	Settings *Settings
	// Method chooses how changes are recorded (PostgreSQL only). Empty keeps
	// what is used now; a new database starts with triggers.
	Method Method
}

// CaptureReport says what is recorded.
type CaptureReport struct {
	Source            string         `json:"source"`
	Engine            Engine         `json:"engine"`
	Tables            []string       `json:"tables"`
	Skipped           []SkippedTable `json:"skipped,omitempty"`
	Hold              HoldMode       `json:"hold_schema_changes"`
	SchemaChangesHeld bool           `json:"schema_changes_held"`
	Retention         time.Duration  `json:"retention"`
	Notes             []string       `json:"notes,omitempty"`
	// Method is how changes are recorded, and MethodNote says why in plain
	// words.
	Method     Method `json:"method"`
	MethodNote string `json:"method_note"`
}

// Capture installs change recording (08 B1). It is safe to run again: it
// re-creates the triggers so new columns are recorded too.
func (t *Target) Capture(ctx context.Context, o CaptureOptions) (*CaptureReport, error) {
	ctx, unlock, err := t.lockShapes(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	var rep *CaptureReport
	if err := t.gently(ctx, func() (err error) { rep, err = t.capture(ctx, o); return err }); err != nil {
		return nil, err
	}
	return rep, t.useMethod(ctx, o.Method, rep)
}

func (t *Target) capture(ctx context.Context, o CaptureOptions) (*CaptureReport, error) {
	tx, err := t.beginGently(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	names := o.Tables
	if len(names) == 0 && t.Engine == Postgres {
		if names, err = t.d.listTables(ctx, tx); err != nil {
			return nil, err
		}
	}
	if err := t.lockAll(ctx, tx, names); err != nil {
		return nil, err
	}
	sys := Attribution{SessionID: "kestiro-capture", Actor: ActorSystem}
	if t.Engine == Postgres {
		if err := t.d.attribute(ctx, tx, sys); err != nil {
			return nil, err
		}
	}
	if err := t.d.installBase(ctx, tx); err != nil {
		return nil, err
	}
	if t.Engine == SQLite {
		if err := t.d.attribute(ctx, tx, sys); err != nil {
			return nil, err
		}
	}
	if err := setSetting(ctx, t.d, tx, "version", installVersion); err != nil {
		return nil, err
	}
	settings, err := loadSettings(ctx, t.d, tx)
	if err != nil {
		return nil, err
	}
	if o.Settings != nil {
		settings = *o.Settings
	}
	settings.normalize(t.d)
	rep := &CaptureReport{Source: t.Name, Engine: t.Engine, Hold: settings.Hold, Retention: settings.Retention}

	want := o.Tables
	if len(want) == 0 {
		all, err := t.d.listTables(ctx, tx)
		if err != nil {
			return nil, err
		}
		want = all
	}
	seen := map[string]bool{}
	for _, raw := range want {
		name := t.d.normalizeTable(raw)
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		if strings.HasPrefix(strings.TrimPrefix(name, "public."), "kestiro_") {
			continue
		}
		tbl, err := t.d.describe(ctx, tx, name)
		if errors.Is(err, errNoTable) {
			rep.Skipped = append(rep.Skipped, SkippedTable{displayTable(name), "no such table"})
			continue
		}
		if err != nil {
			return nil, err
		}
		if len(tbl.PK) == 0 {
			rep.Skipped = append(rep.Skipped, SkippedTable{displayTable(name), "it has no primary key, so its rows cannot be told apart; add one and run capture again"})
			continue
		}
		if c, ok := t.d.(tableChecker); ok {
			why, err := c.unsupported(ctx, tx, name)
			if err != nil {
				return nil, err
			}
			if why != "" {
				rep.Skipped = append(rep.Skipped, SkippedTable{displayTable(name), why})
				continue
			}
		}
		if err := t.d.installTable(ctx, tx, tbl); err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, t.d.rebind(`DELETE FROM kestiro_tracked WHERE table_name = ?`), name); err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, t.d.rebind(`INSERT INTO kestiro_tracked(table_name, pk_cols, columns_sig, installed_at) VALUES (?,?,?,?)`),
			name, strings.Join(tbl.PK, pgSep), tbl.Signature(), t.now().UTC().Format(timeFormat)); err != nil {
			return nil, err
		}
		rep.Tables = append(rep.Tables, displayTable(name))
	}
	if err := t.links(ctx, tx); err != nil {
		return nil, err
	}
	if err := saveSettings(ctx, t.d, tx, settings); err != nil {
		return nil, err
	}
	switch err := t.d.installHold(ctx, tx); {
	case errors.Is(err, errNoHold):
		if _, ok := t.d.(*mysqlDialect); ok {
			rep.Notes = append(rep.Notes, t.Engine.Label()+" cannot hold schema changes inside the database. Connect agents through the Guard database proxy (kestiro guard db-proxy): it holds them for approval and saves the table before an approved one runs, so it can be undone.",
				"Changes are attributed to an agent when its connection sets @kestiro_session_id (the Guard database proxy and the helper libraries do this). Other changes are recorded as made by a person.")
		} else if t.Engine == SQLite {
			rep.Notes = append(rep.Notes, "SQLite cannot hold schema changes inside the database. Kestiro notices dropped or changed tables afterwards; block schema changes from agents in your Guard policy.",
				"SQLite changes count as a person's work unless the program marks them with a Kestiro session helper library (see the integrations folder): there is no Guard database proxy for SQLite.")
		} else {
			rep.Notes = append(rep.Notes, "Schema changes cannot be held: that needs a database superuser. Row changes and truncates are still recorded. Run capture again as a superuser to hold schema changes.")
		}
	case err != nil:
		return nil, err
	default:
		rep.SchemaChangesHeld = settings.Hold != HoldOff
	}
	if err := t.d.clearAttribution(ctx, tx); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("save change history setup: %w", err)
	}
	all, err := t.tracked(ctx, t.DB)
	if err == nil {
		rep.Tables = rep.Tables[:0]
		for _, tr := range all {
			rep.Tables = append(rep.Tables, displayTable(tr.Table))
		}
	}
	sort.Strings(rep.Tables)
	if t.Engine == Postgres {
		rep.Notes = append(rep.Notes, "Changes are attributed to an agent when its connection sets kestiro.session_id (the Guard database proxy and the helper libraries do this). Other changes are recorded as made by a person.")
	}
	return rep, nil
}

// links records rows that change together with their parent, on engines
// whose triggers miss them.
func (t *Target) links(ctx context.Context, q queryer) error {
	l, ok := t.d.(linker)
	if !ok {
		return nil
	}
	tr, err := t.tracked(ctx, q)
	if err != nil {
		return err
	}
	var names []string
	for _, x := range tr {
		names = append(names, x.Table)
	}
	return l.installLinks(ctx, q, names)
}

// Uncapture stops recording the given tables (all when empty). Recorded
// history is kept until the undo window ends.
func (t *Target) Uncapture(ctx context.Context, tables []string) error {
	ctx, unlock, err := t.lockShapes(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if m, _ := t.method(ctx, t.DB); m == MethodLog {
		if len(tables) == 0 {
			if err := t.stopLog(ctx, false); err != nil {
				return err
			}
		} else if err := t.catchUp(ctx); err != nil {
			return err
		}
	}
	return t.gently(ctx, func() error { return t.uncapture(ctx, tables) })
}

func (t *Target) uncapture(ctx context.Context, tables []string) error {
	tx, err := t.beginGently(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	names := tables
	if len(names) == 0 {
		if names, err = t.trackedNames(ctx, tx); err != nil {
			return err
		}
	}
	if err := t.lockAll(ctx, tx, names); err != nil {
		return err
	}
	if t.Engine == Postgres {
		if err := t.d.attribute(ctx, tx, Attribution{SessionID: "kestiro-capture", Actor: ActorSystem}); err != nil {
			return err
		}
	}
	if len(tables) == 0 {
		if err := t.d.removeAll(ctx, tx); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM kestiro_tracked`); err != nil {
			return err
		}
	} else {
		for _, raw := range tables {
			name := t.d.normalizeTable(raw)
			if err := t.d.removeTable(ctx, tx, name); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, t.d.rebind(`DELETE FROM kestiro_tracked WHERE table_name = ?`), name); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

// beginGently starts a transaction that changes how tables are recorded.
func (t *Target) beginGently(ctx context.Context) (*sql.Tx, error) {
	tx, err := t.DB.BeginTx(ctx, nil)
	if err != nil || t.Engine != Postgres {
		return tx, err
	}
	if _, err := tx.ExecContext(ctx, `SET LOCAL lock_timeout = '500ms'`); err != nil {
		_ = tx.Rollback()
		return nil, err
	}
	return tx, nil
}

func (t *Target) trackedNames(ctx context.Context, q queryer) ([]string, error) {
	tr, err := t.tracked(ctx, q)
	var names []string
	for _, x := range tr {
		names = append(names, x.Table)
	}
	return names, err
}

// lockAll takes every lock the transaction needs before it does any work.
// On PostgreSQL it gives up when it cannot have them all quickly, before the
// server would look for a deadlock, so that the application's own
// transactions never fail or wait long because of Kestiro.
func (t *Target) lockAll(ctx context.Context, tx *sql.Tx, names []string) error {
	if t.Engine != Postgres {
		return nil
	}
	want := make([]string, 0, len(names)+8)
	for _, n := range names {
		want = append(want, quoteQualified(t.d.normalizeTable(n)))
	}
	for _, n := range []string{"changes", "settings", "tracked", "ddl_events", "ddl_approvals", "recoveries", "snapshots", "saved"} {
		want = append(want, "kestiro_"+n)
	}
	var budget int64
	var list []string
	rows, err := tx.QueryContext(ctx, `SELECT GREATEST(20, LEAST(700, (SELECT setting::bigint * 7 / 10 FROM pg_settings WHERE name = 'deadlock_timeout'))), r.oid::regclass::text
		FROM unnest($1::text[]) WITH ORDINALITY w(name, o) CROSS JOIN LATERAL (
			SELECT c.oid FROM pg_class c WHERE c.oid = to_regclass(w.name) UNION SELECT p.relid FROM pg_partition_tree(to_regclass(w.name)) p) r ORDER BY w.o, r.oid`, want)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var n string
		if err := rows.Scan(&budget, &n); err != nil {
			return err
		}
		list = append(list, n)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for i, n := range list {
		start := time.Now()
		if _, err := tx.ExecContext(ctx, `SET LOCAL lock_timeout = `+strconv.FormatInt(max(budget, 1), 10)+`; LOCK TABLE ONLY `+n+` IN ACCESS EXCLUSIVE MODE`); err != nil {
			return fmt.Errorf("lock %s: %w", n, err)
		}
		if i > 0 { // nothing is held while waiting for the first
			budget -= time.Since(start).Milliseconds()
		}
	}
	_, err = tx.ExecContext(ctx, `SET LOCAL lock_timeout = '500ms'`)
	return err
}

// gently runs fn, which starts with beginGently, until it gets its locks.
func (t *Target) gently(ctx context.Context, fn func() error) error {
	wait := 50 * time.Millisecond
	for until := time.Now().Add(gentleFor); ; {
		err := fn()
		if err == nil || t.Engine != Postgres || !t.d.busy(err) {
			return err
		}
		if time.Now().After(until) {
			return fmt.Errorf("the tables are in use all the time, so recording could not be changed; nothing was changed, try again at a quieter time: %w", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait + rand.N(wait)):
		}
		wait = min(2*wait, 2*time.Second)
	}
}

var gentleFor = 90 * time.Second

type trackedTable struct {
	Table     string
	PK        []string
	Signature string
}

func (t *Target) tracked(ctx context.Context, q queryer) ([]trackedTable, error) {
	rows, err := q.QueryContext(ctx, `SELECT table_name, pk_cols, columns_sig FROM kestiro_tracked ORDER BY table_name`)
	if err != nil {
		return nil, ErrNotCaptured
	}
	defer rows.Close()
	var out []trackedTable
	for rows.Next() {
		var tr trackedTable
		var pk string
		if err := rows.Scan(&tr.Table, &pk, &tr.Signature); err != nil {
			return nil, err
		}
		tr.PK = strings.Split(pk, pgSep)
		out = append(out, tr)
	}
	return out, rows.Err()
}

func loadSettings(ctx context.Context, d dialect, q queryer) (Settings, error) {
	var s Settings
	var raw string
	err := q.QueryRowContext(ctx, d.rebind(`SELECT value FROM kestiro_settings WHERE key = ?`), "settings").Scan(&raw)
	switch {
	case err == sql.ErrNoRows:
	case err != nil:
		return s, ErrNotCaptured
	default:
		dec := json.NewDecoder(strings.NewReader(raw))
		dec.UseNumber()
		if err := dec.Decode(&s); err != nil {
			return s, fmt.Errorf("read recovery settings: %w", err)
		}
	}
	s.normalize(d)
	return s, nil
}

func saveSettings(ctx context.Context, d dialect, q queryer, s Settings) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	for k, v := range map[string]string{"settings": string(b), "hold_schema_changes": string(s.Hold)} {
		if err := setSetting(ctx, d, q, k, v); err != nil {
			return err
		}
	}
	return nil
}

func setSetting(ctx context.Context, d dialect, q queryer, k, v string) error {
	if _, err := q.ExecContext(ctx, d.rebind(`DELETE FROM kestiro_settings WHERE key = ?`), k); err != nil {
		return err
	}
	_, err := q.ExecContext(ctx, d.rebind(`INSERT INTO kestiro_settings(key, value) VALUES (?, ?)`), k, v)
	return err
}

func getSetting(ctx context.Context, d dialect, q queryer, k string) (string, error) {
	var v string
	err := q.QueryRowContext(ctx, d.rebind(`SELECT value FROM kestiro_settings WHERE key = ?`), k).Scan(&v)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return v, err
}

// installVersion changes whenever the objects Kestiro keeps in a database
// change.
const installVersion = "6"

// upgrade renews what an earlier version of Kestiro set up. A database
// without change history is left alone.
func (t *Target) upgrade(ctx context.Context) error {
	v, err := getSetting(ctx, t.d, t.DB, "version")
	if err != nil {
		return nil // not set up yet: the caller says so
	}
	if v == installVersion {
		if isMySQL(t.d) {
			_, err := t.Renew(ctx)
			return err
		}
		return nil
	}
	ctx, unlock, err := t.lockShapes(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	return t.gently(ctx, func() error { return t.renewAll(ctx) })
}

func (t *Target) renewAll(ctx context.Context) error {
	tx, err := t.beginGently(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	wrap := func(err error) error {
		return fmt.Errorf("change history was set up by an earlier version and could not be renewed; run kestiro recover capture again: %w", err)
	}
	names, err := t.trackedNames(ctx, tx)
	if err != nil {
		return wrap(err)
	}
	if err := t.lockAll(ctx, tx, names); err != nil {
		return wrap(err)
	}
	if err := t.d.attribute(ctx, tx, Attribution{SessionID: "kestiro-capture", Actor: ActorSystem}); err != nil {
		return wrap(err)
	}
	if err := t.d.installBase(ctx, tx); err != nil {
		return wrap(err)
	}
	tr, err := t.tracked(ctx, tx)
	if err != nil {
		return wrap(err)
	}
	for _, x := range tr {
		tbl, err := t.d.describe(ctx, tx, x.Table)
		if errors.Is(err, errNoTable) {
			continue
		}
		if err == nil && len(tbl.PK) > 0 {
			err = t.d.installTable(ctx, tx, tbl)
		}
		if err != nil {
			return wrap(err)
		}
	}
	if err := t.links(ctx, tx); err != nil {
		return wrap(err)
	}
	if held, _ := t.d.holdInstalled(ctx, tx); held {
		if err := t.d.installHold(ctx, tx); err != nil && !errors.Is(err, errNoHold) {
			return wrap(err)
		}
	}
	if err := setSetting(ctx, t.d, tx, "version", installVersion); err != nil {
		return wrap(err)
	}
	if err := t.d.clearAttribution(ctx, tx); err != nil {
		return wrap(err)
	}
	return tx.Commit()
}

// Settings returns the stored settings.
func (t *Target) Settings(ctx context.Context) (Settings, error) {
	return loadSettings(ctx, t.d, t.DB)
}

// TableHealth is the recording state of one table.
type TableHealth struct {
	Table        string `json:"table"`
	Recording    bool   `json:"recording"`
	Missing      bool   `json:"missing,omitempty"`
	ShapeChanged bool   `json:"shape_changed,omitempty"`
}

// Health describes whether change recording works (`rewind verify`).
type Health struct {
	Source            string        `json:"source"`
	Engine            Engine        `json:"engine"`
	Tables            []TableHealth `json:"tables"`
	Hold              HoldMode      `json:"hold_schema_changes"`
	SchemaChangesHeld bool          `json:"schema_changes_held"`
	Retention         time.Duration `json:"retention"`
	Changes           int64         `json:"changes"`
	Oldest            *time.Time    `json:"oldest,omitempty"`
	Checks            []Check       `json:"checks,omitempty"`
	Problems          []string      `json:"problems,omitempty"`
	Method            Method        `json:"method"`
	MethodNote        string        `json:"method_note"`
	// Log is set when changes are read from PostgreSQL's log.
	Log *LogState `json:"log,omitempty"`
}

// OK reports whether nothing needs attention.
func (h *Health) OK() bool { return len(h.Problems) == 0 }

// Health checks triggers, table shapes and the schema-change hold.
func (t *Target) Health(ctx context.Context) (*Health, error) {
	tr, err := t.tracked(ctx, t.DB)
	if err != nil {
		return nil, err
	}
	s, err := loadSettings(ctx, t.d, t.DB)
	if err != nil {
		return nil, err
	}
	h := &Health{Source: t.Name, Engine: t.Engine, Hold: s.Hold, Retention: s.Retention, Checks: s.Checks}
	if err := t.healthMethod(ctx, h); err != nil {
		return nil, err
	}
	for _, x := range tr {
		th := TableHealth{Table: displayTable(x.Table)}
		tbl, err := t.d.describe(ctx, t.DB, x.Table)
		switch {
		case errors.Is(err, errNoTable):
			th.Missing = true
			h.Problems = append(h.Problems, fmt.Sprintf("Table %s no longer exists. Its saved rows can be put back once it is created again.", th.Table))
		case err != nil:
			return nil, err
		default:
			ok, err := t.d.triggersPresent(ctx, t.DB, x.Table)
			if err != nil {
				return nil, err
			}
			th.Recording = ok
			if !ok {
				h.Problems = append(h.Problems, fmt.Sprintf("Changes to %s are not being recorded. Run kestiro recover capture again.", th.Table))
			}
			if tbl.Signature() != x.Signature {
				th.ShapeChanged = true
				h.Problems = append(h.Problems, fmt.Sprintf("Table %s changed shape since recording started. Run kestiro recover capture again so new columns are recorded.", th.Table))
			}
		}
		h.Tables = append(h.Tables, th)
	}
	held, err := t.d.holdInstalled(ctx, t.DB)
	if err != nil {
		return nil, err
	}
	h.SchemaChangesHeld = held && s.Hold != HoldOff
	if t.Engine == Postgres && s.Hold != HoldOff && !held {
		h.Problems = append(h.Problems, "Schema changes are not being held. Run kestiro recover capture again as a database superuser.")
	}
	var oldest any
	if err := t.DB.QueryRowContext(ctx, `SELECT COUNT(*), MIN(committed_at) FROM kestiro_changes`).Scan(&h.Changes, &oldest); err != nil {
		return nil, err
	}
	if ts := scanTime(oldest); !ts.IsZero() {
		h.Oldest = &ts
	}
	return h, nil
}

// DDLEvent is a recorded schema change or truncate.
type DDLEvent struct {
	ID        int64     `json:"id"`
	Tag       string    `json:"tag"`
	Statement string    `json:"statement"`
	SessionID string    `json:"session_id,omitempty"`
	Actor     Actor     `json:"actor"`
	Approved  bool      `json:"approved"`
	Code      string    `json:"approval_code,omitempty"`
	At        time.Time `json:"at"`
	// Saved is true when the tables it changes were saved first, so a
	// recovery can bring them back.
	Saved bool `json:"saved"`
}

// SchemaEvents lists recorded schema changes and truncates, newest first.
func (t *Target) SchemaEvents(ctx context.Context, sessions []string, limit int) ([]DDLEvent, error) {
	return t.schemaEvents(ctx, t.DB, sessions, limit)
}

func (t *Target) schemaEvents(ctx context.Context, q queryer, sessions []string, limit int) ([]DDLEvent, error) {
	if limit <= 0 {
		limit = 100
	}
	saved := `0`
	if _, ok := t.d.(schemaEngine); ok {
		saved = `CASE WHEN EXISTS (SELECT 1 FROM kestiro_saved v WHERE v.event_id = e.id) THEN 1 ELSE 0 END`
	}
	query := `SELECT id, tag, statement, session_id, actor, held, approval_code, at, ` + saved + ` FROM kestiro_ddl_events e`
	var args []any
	if len(sessions) > 0 {
		query += ` WHERE session_id IN (` + marks(len(sessions)) + `)`
		for _, s := range sessions {
			args = append(args, s)
		}
	}
	query += fmt.Sprintf(` ORDER BY id DESC LIMIT %d`, limit)
	rows, err := q.QueryContext(ctx, t.d.rebind(query), args...)
	if err != nil {
		return nil, ErrNotCaptured
	}
	defer rows.Close()
	var out []DDLEvent
	for rows.Next() {
		var e DDLEvent
		var stmt, sid, actor, code sql.NullString
		var held any
		var at any
		if err := rows.Scan(&e.ID, &e.Tag, &stmt, &sid, &actor, &held, &code, &at, &e.Saved); err != nil {
			return nil, err
		}
		e.Statement, e.SessionID, e.Actor, e.Code = nullString(stmt), nullString(sid), Actor(nullString(actor)), nullString(code)
		switch h := held.(type) {
		case bool:
			e.Approved = h
		case int64:
			e.Approved = h != 0
		}
		e.At = scanTime(at)
		out = append(out, e)
	}
	return out, rows.Err()
}

// scopeEvents lists the schema changes a plan is about, newest first.
func (t *Target) scopeEvents(ctx context.Context, q queryer, sessions []string, s *scope, limit int) ([]DDLEvent, error) {
	out, err := t.schemaEvents(ctx, q, sessions, limit)
	return slices.DeleteFunc(out, func(e DDLEvent) bool { return !s.event(e.SessionID, e.ID) }), err
}

// ApproveHeld lets one held schema change or truncate run once, within
// ttl. The statement must be retried exactly as it was sent.
func (t *Target) ApproveHeld(ctx context.Context, code, by string, ttl time.Duration) error {
	if t.Engine != Postgres {
		return fmt.Errorf("%s cannot hold schema changes, so there is nothing to approve on %s", t.Engine.Label(), t.Name)
	}
	code = strings.ToUpper(strings.TrimSpace(code))
	if !strings.HasPrefix(code, "KST-H-") || len(code) != len("KST-H-")+10 {
		return fmt.Errorf("%q is not a hold code (they look like KST-H-1A2B3C4D5E)", code)
	}
	if strings.TrimSpace(by) == "" {
		return errors.New("say who is approving")
	}
	if ttl <= 0 || ttl > 24*time.Hour {
		ttl = 15 * time.Minute
	}
	exp := t.now().Add(ttl)
	tx, err := t.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, t.d.rebind(`DELETE FROM kestiro_ddl_approvals WHERE code = ?`), code); err != nil {
		return ErrNotCaptured
	}
	var expArg any = exp.UTC()
	if t.Engine == SQLite {
		expArg = exp.UTC().Format(timeFormat)
	}
	if _, err := tx.ExecContext(ctx, t.d.rebind(`INSERT INTO kestiro_ddl_approvals(code, approved_by, expires_at) VALUES (?,?,?)`), code, by, expArg); err != nil {
		return err
	}
	return tx.Commit()
}

func marks(n int) string {
	m := make([]string, n)
	for i := range m {
		m[i] = "?"
	}
	return strings.Join(m, ",")
}

// HasTables reports whether the database has a table that could be recorded.
func (t *Target) HasTables(ctx context.Context) (bool, error) {
	names, err := t.d.listTables(ctx, t.DB)
	return len(names) > 0, err
}
