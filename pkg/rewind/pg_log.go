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

// Recording from PostgreSQL's log (REC-001). PostgreSQL writes every change
// to its write-ahead log anyway; logical replication hands that log to
// Kestiro in commit order, with the row before and after. The application
// then pays nothing per row, which matters for bulk loads and busy tables.
//
// What each part is for:
//
//   - A publication names the tables, and a replication slot keeps the log
//     until Kestiro has read it.
//   - REPLICA IDENTITY FULL makes the log hold the whole earlier row.
//   - The log does not know who made a change. kestiro_mark, a trigger that
//     fires once per statement and only for connections that carry a session,
//     writes the session into the log.
//   - Kestiro's own recoveries, and rows removed by TRUNCATE, are still
//     recorded by triggers inside their transaction, because they must be
//     checked before they are committed. Notes in the log say where they
//     belong, and the reader puts them in order.
//
// The slot keeps log files until they are read, so a forgotten slot can fill
// a disk. Health says how far behind reading is, and stopping the recording
// removes the slot.

// Method is how changes are recorded.
type Method string

const (
	MethodTriggers Method = "triggers"
	MethodLog      Method = "log"  // PostgreSQL's log, through logical replication
	MethodAuto     Method = "auto" // the log where the server allows it
)

// ParseMethod accepts triggers, log and auto.
func ParseMethod(s string) (Method, error) {
	switch m := Method(strings.ToLower(strings.TrimSpace(s))); m {
	case "", MethodTriggers, MethodLog, MethodAuto:
		return m, nil
	}
	return "", fmt.Errorf("%q is not a way to record changes; use triggers, log or auto", s)
}

// Label is the customer-facing name.
func (m Method) Label() string {
	if m == MethodLog {
		return "PostgreSQL's log"
	}
	return "Triggers"
}

// Explain says in plain words what the method means for the database.
func (m Method) Explain() string {
	if m == MethodLog {
		return "Changes are read from PostgreSQL's own log (logical replication), so your application does no extra work per row. Keep Kestiro running (kestiro recover watch), because PostgreSQL keeps its log files until Kestiro has read them."
	}
	return "A trigger on each table records every change in the same transaction, so nothing is missed even while Kestiro is not running. It adds a little work to every changed row."
}

const (
	pgPublication = "kestiro_changes"
	logLockSpace  = 0x6b7374 // advisory lock: one reader per database
)

// ErrLogBusy means another Kestiro process has been reading the log for
// longer than the caller can wait.
var ErrLogBusy = errors.New("another Kestiro process is still reading this database's log; try again in a minute")

// method returns how a captured database records changes now.
func (t *Target) method(ctx context.Context, q queryer) (Method, error) {
	if t.Engine != Postgres {
		return MethodTriggers, nil
	}
	v, err := getSetting(ctx, t.d, q, "method")
	if err != nil {
		return "", ErrNotCaptured
	}
	if Method(v) == MethodLog {
		return MethodLog, nil
	}
	return MethodTriggers, nil
}

// LogBlockers lists, in plain words, why recording from the log is not
// possible on this database. An empty list means it is.
func (t *Target) LogBlockers(ctx context.Context) ([]string, error) {
	if t.Engine != Postgres {
		return []string{t.Engine.Label() + " databases are recorded with triggers."}, nil
	}
	var version, freeSlots int
	var level, role string
	var standby, may, create bool
	err := t.DB.QueryRowContext(ctx, `SELECT current_setting('server_version_num')::int, current_setting('wal_level'), current_user::text, pg_is_in_recovery(),
		(SELECT r.rolsuper OR r.rolreplication OR COALESCE((SELECT bool_or(pg_has_role(r.oid, x.oid, 'MEMBER')) FROM pg_roles x
			WHERE x.rolname IN ('rds_replication', 'cloudsqlreplication', 'azure_pg_admin')), false) FROM pg_roles r WHERE r.rolname = current_user),
		has_database_privilege(current_database(), 'CREATE'),
		(current_setting('max_replication_slots')::int - (SELECT count(*) FROM pg_replication_slots
			WHERE slot_name <> 'kestiro_' || (SELECT oid FROM pg_database WHERE datname = current_database())))::int`).
		Scan(&version, &level, &role, &standby, &may, &create, &freeSlots)
	if err != nil {
		return nil, fmt.Errorf("check the server's log settings: %w", err)
	}
	var out []string
	if version < 140000 {
		out = append(out, "The server is older than PostgreSQL 14.")
	}
	if standby {
		out = append(out, "This server is a read-only standby; connect to the primary server.")
	}
	if level != "logical" {
		out = append(out, "The server setting wal_level is "+level+". Set it to logical and restart PostgreSQL (ALTER SYSTEM SET wal_level = logical; managed services have a parameter for it, for example rds.logical_replication = 1).")
	}
	if !may {
		out = append(out, "The login "+role+" may not read the log. Allow it with: ALTER ROLE "+quoteIdent(role)+" REPLICATION")
	}
	if !create {
		out = append(out, "The login "+role+" may not create a publication. Allow it with: GRANT CREATE ON DATABASE ... TO "+quoteIdent(role))
	}
	if freeSlots < 1 {
		out = append(out, "The server has no free replication slot; raise max_replication_slots.")
	}
	if version >= 180000 {
		var captured bool
		if err := t.DB.QueryRowContext(ctx, `SELECT to_regclass('kestiro_tracked') IS NOT NULL`).Scan(&captured); err != nil {
			return nil, err
		}
		if captured {
			_, why, err := pgUnloggableTables(ctx, t.DB, "")
			if err != nil {
				return nil, err
			}
			out = append(out, why...)
			if ok, err := t.d.holdInstalled(ctx, t.DB); err != nil {
				return nil, err
			} else if !ok {
				out = append(out, "The login "+role+" may not create event triggers. From PostgreSQL 18 on Kestiro needs one, to react before your application notices when a generated column is added to a table.")
			}
		}
	}
	return out, nil
}

// startLog switches a captured database from triggers to the log. Triggers
// keep recording until the moment of the switch, so nothing is missed.
func (t *Target) startLog(ctx context.Context) (err error) {
	conn, err := t.DB.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	var slot string
	if err := conn.QueryRowContext(ctx, `SELECT 'kestiro_' || oid FROM pg_database WHERE datname = current_database()`).Scan(&slot); err != nil {
		return err
	}
	// A slot left behind by an earlier installation points at old changes.
	if _, err := conn.ExecContext(ctx, `SELECT pg_drop_replication_slot(slot_name) FROM pg_replication_slots WHERE slot_name = $1 AND NOT active`, slot); err != nil {
		return fmt.Errorf("remove an old place in the log: %w", err)
	}
	// The publication must be older than the place in the log: PostgreSQL
	// looks it up as it was when each change was made.
	with := `publish = 'insert, update, delete', publish_via_partition_root = true`
	if v, err := pgVersion(ctx, conn); err != nil {
		return err
	} else if v >= 180000 { // see pg_unlogged.go
		with += `, publish_generated_columns = stored`
	}
	for _, s := range []string{`DROP PUBLICATION IF EXISTS ` + pgPublication,
		`CREATE PUBLICATION ` + pgPublication + ` WITH (` + with + `)`} {
		if _, err := conn.ExecContext(ctx, s); err != nil {
			return fmt.Errorf("name the tables to read: %w", err)
		}
	}
	defer func() {
		if err != nil {
			c := context.WithoutCancel(ctx)
			_, _ = conn.ExecContext(c, `SELECT pg_drop_replication_slot(slot_name) FROM pg_replication_slots WHERE slot_name = $1 AND NOT active`, slot)
			_, _ = conn.ExecContext(c, `DROP PUBLICATION IF EXISTS `+pgPublication)
		}
	}()
	if _, err := conn.ExecContext(ctx, `SELECT pg_create_logical_replication_slot($1, 'pgoutput')`, slot); err != nil {
		return fmt.Errorf("keep a place in the log: %w", err)
	}
	return t.systemTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM kestiro_settings WHERE key IN ('log_stop', 'log_refused')`); err != nil {
			return err
		}
		for k, v := range map[string]string{"method": string(MethodLog), "log_slot": slot} {
			if err := setSetting(ctx, t.d, tx, k, v); err != nil {
				return err
			}
		}
		if err := t.reinstall(ctx, tx); err != nil {
			return err
		}
		// Every table is locked by now: whoever wrote before has committed
		// and was recorded by a trigger; whoever writes from here on comes
		// from the log.
		return pgLogMark(ctx, tx, "log_at")
	})
}

// stopLog ends reading from the log. With triggers set, triggers take over.
func (t *Target) stopLog(ctx context.Context, triggers bool) error {
	if err := t.readLog(ctx); err != nil {
		return err
	}
	if err := t.systemTx(ctx, func(tx *sql.Tx) error {
		if triggers {
			if err := setSetting(ctx, t.d, tx, "method", string(MethodTriggers)); err != nil {
				return err
			}
			if err := t.reinstall(ctx, tx); err != nil {
				return err
			}
			if err := setSetting(ctx, t.d, tx, "method", string(MethodLog)); err != nil {
				return err
			}
		} else if err := t.d.removeAll(ctx, tx); err != nil {
			return err
		}
		// The tables are locked: the log up to here is all that is left.
		return pgLogMark(ctx, tx, "log_end")
	}); err != nil {
		return err
	}
	if err := t.readLog(ctx); err != nil {
		return err
	}
	slot, err := getSetting(ctx, t.d, t.DB, "log_slot")
	if err != nil {
		return err
	}
	for _, s := range []string{
		`SELECT pg_drop_replication_slot(slot_name) FROM pg_replication_slots WHERE slot_name = ` + sqlString(slot) + ` AND NOT active`,
		`DROP PUBLICATION IF EXISTS ` + pgPublication,
		`DELETE FROM kestiro_settings WHERE key IN ('method', 'log_slot', 'log_at', 'log_end', 'log_stop', 'log_refused')`,
	} {
		if _, err := t.DB.ExecContext(ctx, s); err != nil {
			return fmt.Errorf("stop reading the log: %w", err)
		}
	}
	return nil
}

// systemTx runs fn in a transaction that counts as Kestiro's own work.
func (t *Target) systemTx(ctx context.Context, fn func(*sql.Tx) error) error {
	return t.gently(ctx, func() error { return t.systemTxOnce(ctx, fn) })
}

func (t *Target) systemTxOnce(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := t.beginGently(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	names, err := t.trackedNames(ctx, tx)
	if err != nil {
		return err
	}
	if err := t.lockAll(ctx, tx, names); err != nil {
		return err
	}
	if err := t.d.attribute(ctx, tx, Attribution{SessionID: "kestiro-capture", Actor: ActorSystem}); err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		return err
	}
	if err := t.d.clearAttribution(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

func pgLogMark(ctx context.Context, q queryer, key string) error {
	var at string
	if err := q.QueryRowContext(ctx, `SELECT pg_current_wal_insert_lsn()::text`).Scan(&at); err != nil {
		return err
	}
	return setSetting(ctx, pgDialect{}, q, key, at)
}

// reinstall sets up every recorded table again, after the method changed.
func (t *Target) reinstall(ctx context.Context, q queryer) error {
	tr, err := t.tracked(ctx, q)
	if err != nil {
		return err
	}
	for _, x := range tr {
		tbl, err := t.d.describe(ctx, q, x.Table)
		if errors.Is(err, errNoTable) || err == nil && len(tbl.PK) == 0 {
			continue
		}
		if err != nil {
			return err
		}
		if err := t.d.installTable(ctx, q, tbl); err != nil {
			return err
		}
	}
	return nil
}

type logTable struct {
	Name string   `json:"table"`
	PK   []string `json:"pk"`
}

// pgLogTable adds what recording from the log needs on one table.
func pgLogTable(ctx context.Context, q queryer, t *Table, parts []string) error {
	qt := quoteQualified(t.Name)
	d := pgDialect{}
	var rel uint32
	var identity, index string
	var member bool
	err := q.QueryRowContext(ctx, `SELECT c.oid, c.relreplident::text, COALESCE((SELECT ic.relname FROM pg_index i JOIN pg_class ic ON ic.oid = i.indexrelid WHERE i.indrelid = c.oid AND i.indisreplident LIMIT 1), ''),
		EXISTS (SELECT 1 FROM pg_publication_rel r JOIN pg_publication p ON p.oid = r.prpubid WHERE p.pubname = $2 AND r.prrelid = c.oid) FROM pg_class c WHERE c.oid = to_regclass($1)`, qt, pgPublication).Scan(&rel, &identity, &index, &member)
	if err != nil {
		return fmt.Errorf("prepare %s for recording: %w", displayTable(t.Name), err)
	}
	var run []string
	if !member {
		run = append(run, `ALTER PUBLICATION `+pgPublication+` ADD TABLE `+qt)
	}
	for _, r := range append([]string{qt}, parts...) {
		run = append(run, `ALTER TABLE `+r+` REPLICA IDENTITY FULL`,
			`CREATE TRIGGER kestiro_mark BEFORE INSERT OR UPDATE OR DELETE ON `+r+` FOR EACH STATEMENT
				WHEN (COALESCE(current_setting('kestiro.session_id', true), '') <> '' OR COALESCE(current_setting('kestiro.actor', true), '') <> '' OR COALESCE(current_setting('kestiro.marked', true), '') <> '')
				EXECUTE FUNCTION kestiro_mark()`)
	}
	for _, s := range run {
		if _, err := q.ExecContext(ctx, s); err != nil {
			return fmt.Errorf("record changes to %s from the log: %w", displayTable(t.Name), err)
		}
	}
	if identity != "f" {
		if err := setSetting(ctx, d, q, "identity:"+t.Name, identity+":"+index); err != nil {
			return err
		}
	}
	// The log names a table by its number; the number stays when the table
	// is renamed, and its history keeps the name it was recorded under.
	b, err := json.Marshal(logTable{Name: t.Name, PK: t.PK})
	if err != nil {
		return err
	}
	return setSetting(ctx, d, q, "log:"+strconv.FormatUint(uint64(rel), 10), string(b))
}

// pgUnlogTable removes what pgLogTable added.
func pgUnlogTable(ctx context.Context, q queryer, name string, parts []string) error {
	qt := quoteQualified(name)
	was, err := getSetting(ctx, pgDialect{}, q, "identity:"+name)
	if err != nil {
		return err
	}
	var member bool
	if err := q.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pg_publication_rel r JOIN pg_publication p ON p.oid = r.prpubid WHERE p.pubname = $2 AND r.prrelid = to_regclass($1))`, qt, pgPublication).Scan(&member); err != nil {
		return err
	}
	all := append([]string{qt}, parts...)
	var run []string
	for _, rel := range all {
		run = append(run, `DROP TRIGGER IF EXISTS kestiro_mark ON `+rel)
	}
	if member {
		run = append(run, `ALTER PUBLICATION `+pgPublication+` DROP TABLE `+qt)
	}
	if was != "" {
		kind, index, _ := strings.Cut(was, ":")
		for i, rel := range all {
			how := "DEFAULT"
			switch {
			case kind == "n":
				how = "NOTHING"
			case kind == "i" && index != "" && i == 0: // a partition's index has a name of its own
				how = "USING INDEX " + quoteIdent(index)
			}
			run = append(run, `ALTER TABLE `+rel+` REPLICA IDENTITY `+how)
		}
		run = append(run, `DELETE FROM kestiro_settings WHERE key = `+sqlString("identity:"+name))
	}
	for _, s := range run {
		if _, err := q.ExecContext(ctx, s); err != nil {
			return fmt.Errorf("stop recording %s: %w", displayTable(name), err)
		}
	}
	return nil
}

// LogState describes reading from the log.
type LogState struct {
	// Behind is how many bytes of log the server keeps for Kestiro.
	Behind int64 `json:"behind_bytes"`
	// Lost is set when the server threw log away that was not read yet.
	Lost bool `json:"lost,omitempty"`
}

func (t *Target) logState(ctx context.Context, q queryer) (*LogState, error) {
	slot, err := getSetting(ctx, t.d, q, "log_slot")
	if err != nil {
		return nil, err
	}
	s := &LogState{}
	var status sql.NullString
	err = q.QueryRowContext(ctx, `SELECT COALESCE(pg_wal_lsn_diff(pg_current_wal_lsn(), restart_lsn), 0)::bigint, wal_status FROM pg_replication_slots WHERE slot_name = $1`, slot).Scan(&s.Behind, &status)
	if err == sql.ErrNoRows {
		s.Lost = true
		return s, nil
	}
	s.Lost = status.String == "lost"
	return s, err
}

// catchUp records everything that was committed until now. Every call that
// reads history starts with it, so a database that is recorded from the log
// gives the same answers as one that is recorded with triggers.
func (t *Target) catchUp(ctx context.Context) error {
	m, err := t.method(ctx, t.DB)
	if err != nil {
		return nil // without change history the caller says so itself
	}
	// Only transactions that ended before the log is read are all in it.
	known, err := t.endedWork(ctx)
	if err != nil {
		return err
	}
	if m == MethodLog {
		if err := t.catchUpLog(ctx); err != nil {
			return err
		}
	}
	return t.attributeKnown(ctx, known)
}

func (t *Target) catchUpLog(ctx context.Context) error {
	if err := t.readLog(ctx); err != nil {
		return err
	}
	return t.leaveLog(ctx)
}

func (t *Target) readLog(ctx context.Context) error {
	f := &follower{t: t, distrust: map[uint32]bool{}}
	return f.run(ctx)
}

// Follow reads the log until ctx ends, so the server never has to keep much
// of it. It does nothing on databases that are recorded with triggers.
func (t *Target) Follow(ctx context.Context, every time.Duration, onErr func(error)) {
	if every <= 0 {
		every = 2 * time.Second
	}
	last := ""
	for {
		m, err := t.method(ctx, t.DB)
		if err == nil && m == MethodLog {
			// A quiet database is left alone.
			var now string
			if err = t.DB.QueryRowContext(ctx, `SELECT pg_current_wal_lsn()::text`).Scan(&now); err == nil && now != last {
				if err = t.catchUpLog(ctx); err == nil {
					_ = t.DB.QueryRowContext(ctx, `SELECT pg_current_wal_lsn()::text`).Scan(&last)
				}
			}
		}
		if err != nil && ctx.Err() == nil && !errors.Is(err, ErrNotCaptured) && onErr != nil {
			onErr(err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

// useMethod switches to the wanted method and says in rep which one is used
// and why.
func (t *Target) useMethod(ctx context.Context, want Method, rep *CaptureReport) error {
	now, err := t.method(ctx, t.DB)
	if err != nil {
		return err
	}
	if now == MethodLog && want != MethodTriggers {
		// A table that was added now may not be fit for the log.
		if err := t.leaveLog(ctx); err != nil {
			return err
		}
		if now, err = t.method(ctx, t.DB); err != nil {
			return err
		}
	}
	why := ""
	if want == "" && now == MethodTriggers {
		if why, err = t.refusedNote(ctx); err != nil {
			return err
		}
	}
	if want == MethodTriggers {
		if _, err := t.DB.ExecContext(ctx, t.d.rebind(`DELETE FROM kestiro_settings WHERE key = ?`), "log_refused"); err != nil {
			return err
		}
	}
	switch {
	case want == MethodTriggers && now == MethodLog:
		if err := t.stopLog(ctx, true); err != nil {
			return err
		}
		now = MethodTriggers
	case (want == MethodLog || want == MethodAuto) && now != MethodLog:
		blockers, err := t.LogBlockers(ctx)
		if err != nil {
			return err
		}
		if len(blockers) == 0 {
			if err := t.startLog(ctx); err != nil {
				blockers = []string{err.Error()}
			} else {
				now = MethodLog
			}
		}
		if len(blockers) > 0 {
			why = " Reading PostgreSQL's log is not possible yet: " + strings.Join(blockers, " ")
			if t.Engine != Postgres {
				why = " " + strings.Join(blockers, " ")
			}
		}
	}
	rep.Method, rep.MethodNote = now, now.Explain()+why
	return nil
}

// healthMethod reports how changes are recorded and whether reading keeps up.
func (t *Target) healthMethod(ctx context.Context, h *Health) error {
	m, err := t.method(ctx, t.DB)
	if err != nil {
		return err
	}
	h.Method, h.MethodNote = m, m.Explain()
	if m != MethodLog {
		note, err := t.refusedNote(ctx)
		h.MethodNote += note
		return err
	}
	if h.Log, err = t.logState(ctx, t.DB); err != nil {
		return err
	}
	switch {
	case h.Log.Lost:
		h.Problems = append(h.Problems, "PostgreSQL removed log files before Kestiro read them, so some changes are missing. Keep kestiro recover watch running, or record with triggers: kestiro recover capture --method triggers.")
	case h.Log.Behind > 1<<30:
		h.Problems = append(h.Problems, fmt.Sprintf("PostgreSQL keeps %.1f GB of log files for Kestiro. Run kestiro recover watch so they are read and removed.", float64(h.Log.Behind)/(1<<30)))
	}
	return nil
}
