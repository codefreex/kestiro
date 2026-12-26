// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const (
	logBatchChanges = 20000 // whole transactions are read until this many
	logInsertRows   = 1000
)

// logSettings make values print the same way the recording triggers do.
var logSettings = []string{`statement_timeout = 0`, `datestyle = 'ISO, YMD'`, `timezone = 'UTC'`, `extra_float_digits = 1`, `bytea_output = 'hex'`, `intervalstyle = 'postgres'`}

// follower reads the log once, up to the moment it started.
type follower struct {
	t        *Target
	slot     string
	rels     map[uint32]*logRel
	distrust map[uint32]bool // transactions whose notes do not add up
	epoch    int64
	xmax     uint32
}

var errReadAgain = errors.New("read this part of the log again")

func (f *follower) run(ctx context.Context) error {
	t := f.t
	conn, err := t.DB.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	for _, s := range append([]string{`lock_timeout = '60s'`, `synchronous_commit = on`}, logSettings...) {
		if _, err := conn.ExecContext(ctx, `SET `+s); err != nil {
			return fmt.Errorf("read the log: %w", err)
		}
	}
	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock($1, 1)`, logLockSpace); err != nil {
		if t.d.busy(err) {
			return ErrLogBusy
		}
		return fmt.Errorf("read the log: %w", err)
	}
	defer func() {
		c := context.WithoutCancel(ctx)
		_, _ = conn.ExecContext(c, `SELECT pg_advisory_unlock($1, 1)`, logLockSpace)
		_, _ = conn.ExecContext(c, `RESET ALL`)
	}()
	// Another process may have stopped the recording while we waited.
	if m, err := t.method(ctx, conn); err != nil || m != MethodLog {
		return err
	}
	if f.slot, err = getSetting(ctx, t.d, conn, "log_slot"); err != nil {
		return err
	}
	st, err := t.logState(ctx, conn)
	if err != nil {
		return fmt.Errorf("read the log: %w", err)
	}
	if st.Lost {
		return f.restart(ctx, conn)
	}
	// This commit pushes everything before it into the log files, where it
	// can be read.
	if _, err := conn.ExecContext(ctx, `SELECT pg_logical_emit_message(true, 'kestiro', '{}')`); err != nil {
		return fmt.Errorf("read the log: %w", err)
	}
	end, err := getSetting(ctx, t.d, conn, "log_end")
	if err != nil {
		return err
	}
	var upto string
	if err := conn.QueryRowContext(ctx, `SELECT LEAST(pg_current_wal_flush_lsn(), NULLIF($1, '')::pg_lsn)::text`, end).Scan(&upto); err != nil {
		return fmt.Errorf("read the log: %w", err)
	}
	for {
		at, err := f.batch(ctx, conn, upto)
		if errors.Is(err, errReadAgain) {
			continue
		}
		if err != nil {
			return err
		}
		done := at == ""
		if done {
			at = upto
		}
		if _, err := conn.ExecContext(ctx, `SELECT pg_replication_slot_advance(slot_name, $2::pg_lsn) FROM pg_replication_slots WHERE slot_name = $1 AND confirmed_flush_lsn < $2::pg_lsn`, f.slot, at); err != nil {
			return fmt.Errorf("move on in the log: %w", err)
		}
		if done {
			return nil
		}
	}
}

// restart begins again after the server threw away log that was not read.
// The changes in it are lost, and every plan says so.
func (f *follower) restart(ctx context.Context, conn *sql.Conn) error {
	t := f.t
	for _, s := range []string{
		`SELECT pg_drop_replication_slot(slot_name) FROM pg_replication_slots WHERE slot_name = $1`,
		`SELECT pg_create_logical_replication_slot($1, 'pgoutput')`,
	} {
		if _, err := conn.ExecContext(ctx, s, f.slot); err != nil {
			return fmt.Errorf("start reading the log again: %w", err)
		}
	}
	from, err := getSetting(ctx, t.d, conn, "log_read")
	if err != nil {
		return err
	}
	var at string
	if err := conn.QueryRowContext(ctx, `SELECT confirmed_flush_lsn::text FROM pg_replication_slots WHERE slot_name = $1`, f.slot).Scan(&at); err != nil {
		return err
	}
	if err := setSetting(ctx, t.d, conn, "log_at", at); err != nil {
		return err
	}
	now := t.now().UTC().Format(timeFormat)
	if from == "" {
		from = now
	}
	tr, err := t.tracked(ctx, conn)
	if err != nil {
		return err
	}
	for _, x := range tr {
		if err := setSetting(ctx, t.d, conn, "gap:"+x.Table, from+"|"+now); err != nil {
			return err
		}
	}
	return nil
}

// batch reads some transactions and records them. It returns the place in
// the log after the last one, or nothing when there was none.
func (f *follower) batch(ctx context.Context, conn *sql.Conn, upto string) (string, error) {
	t := f.t
	tx, err := t.DB.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	for _, s := range logSettings {
		if _, err := tx.ExecContext(ctx, `SET LOCAL `+s); err != nil {
			return "", err
		}
	}
	from, err := getSetting(ctx, t.d, tx, "log_at")
	if err != nil {
		return "", err
	}
	w := &logWriter{f: f, tx: tx, from: parseLSN(from)}
	f.rels = map[uint32]*logRel{}
	rows, err := conn.QueryContext(ctx, `SELECT data FROM pg_logical_slot_peek_binary_changes($1, $2::pg_lsn, $3, 'proto_version', '1', 'publication_names', $4, 'messages', 'true')`,
		f.slot, upto, logBatchChanges, pgPublication)
	if err != nil {
		return "", fmt.Errorf("read the log: %w", err)
	}
	defer rows.Close()
	for first := true; rows.Next(); first = false {
		if first {
			if err := w.start(ctx); err != nil {
				return "", err
			}
		}
		var data []byte
		if err := rows.Scan(&data); err != nil {
			return "", err
		}
		if err := w.message(ctx, data); err != nil {
			return "", err
		}
	}
	if err := rows.Err(); err != nil {
		return "", fmt.Errorf("read the log: %w", err)
	}
	if w.end == 0 {
		return "", nil
	}
	at := formatLSN(w.end)
	for k, v := range map[string]string{"log_at": at, "log_read": t.now().UTC().Format(timeFormat)} {
		if err := setSetting(ctx, t.d, tx, k, v); err != nil {
			return "", err
		}
	}
	if err := tx.Commit(); err != nil {
		return "", fmt.Errorf("save changes read from the log: %w", err)
	}
	return at, nil
}

func parseLSN(s string) uint64 {
	hi, lo, _ := strings.Cut(s, "/")
	h, _ := strconv.ParseUint(hi, 16, 32)
	l, _ := strconv.ParseUint(lo, 16, 32)
	return h<<32 | l
}

func formatLSN(v uint64) string { return fmt.Sprintf("%X/%X", v>>32, uint32(v)) }

// logRel is a table as the log describes it: with the columns it had when
// the change was made.
type logRel struct {
	id      uint32
	cols    []logCol
	table   *logTable // nil when the table is not recorded
	inserts map[Op]string
}

type logCol struct {
	name string
	typ  uint32
	mod  int32
}

// logValue is one column value; missing means the log left it out because
// it did not change.
type logValue struct {
	s       *string
	missing bool
}

type logRow struct{ before, after []logValue }

// logWriter turns log messages into change history inside one transaction.
type logWriter struct {
	f    *follower
	tx   *sql.Tx
	from uint64 // transactions committed before are recorded already
	end  uint64
	base int64 // rows that triggers recorded have ids up to here

	// The transaction being read.
	skip     bool
	xid      uint32
	full     int64
	at       time.Time
	session  string
	actor    Actor
	recorded bool   // its triggers record its rows
	own      int    // how many rows they should have recorded
	moved    int    // how many of those were put in order already
	ownSess  string // under which session
	filling  bool
	filled   int

	rel  *logRel
	op   Op
	rows []logRow
}

func (w *logWriter) start(ctx context.Context) error {
	var next int64
	err := w.tx.QueryRowContext(ctx, `SELECT CASE WHEN is_called THEN last_value ELSE 0 END, txid_snapshot_xmax(txid_current_snapshot()) FROM kestiro_changes_id_seq`).Scan(&w.base, &next)
	w.f.epoch, w.f.xmax = next>>32, uint32(next)
	return err
}

var pgEpoch = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)

// message handles one message of the log.
func (w *logWriter) message(ctx context.Context, b []byte) error {
	r := &logReader{b: b}
	kind := r.u8()
	switch kind {
	case 'B':
		w.skip = r.u64() < w.from
		w.at = pgEpoch.Add(time.Duration(r.u64()) * time.Microsecond)
		w.xid = r.u32()
		w.full = w.f.epoch<<32 | int64(w.xid)
		if w.xid > w.f.xmax { // from before the counter wrapped
			w.full -= 1 << 32
		}
		w.session, w.actor, w.recorded, w.own, w.moved, w.ownSess, w.filling, w.filled = "", ActorHuman, false, 0, 0, "", false, 0
	case 'C':
		r.u8()
		r.u64()
		end := r.u64()
		if r.bad {
			break
		}
		if err := w.commit(ctx); err != nil {
			return err
		}
		w.end = end
	case 'R':
		rel := &logRel{id: r.u32(), inserts: map[Op]string{}}
		r.str() // schema
		r.str() // name
		r.u8()  // replica identity
		for n := int(r.u16()); n > 0 && !r.bad; n-- {
			r.u8()
			rel.cols = append(rel.cols, logCol{name: r.str(), typ: r.u32(), mod: int32(r.u32())}) // #nosec G115 -- a type modifier is signed
		}
		if r.bad {
			break
		}
		if err := w.flush(ctx); err != nil {
			return err
		}
		if err := w.f.resolve(ctx, w.tx, rel); err != nil {
			return err
		}
		w.f.rels[rel.id] = rel
	case 'I', 'U', 'D':
		rel := w.f.rels[r.u32()]
		var row logRow
		for !r.bad && r.left() > 0 {
			if r.u8() == 'N' {
				row.after = r.tuple()
			} else {
				row.before = r.tuple()
			}
		}
		if r.bad || rel == nil || rel.table == nil || w.skip {
			break
		}
		return w.add(ctx, rel, map[byte]Op{'I': OpInsert, 'U': OpUpdate, 'D': OpDelete}[kind], row)
	case 'M':
		r.u8()
		r.u64()
		ours := r.str() == "kestiro"
		body := r.take(int(r.u32()))
		if ours && !r.bad && !w.skip {
			return w.note(ctx, body)
		}
	}
	if r.bad {
		return errors.New("the server's log has a form Kestiro does not know; record with triggers instead (kestiro recover capture --method triggers)")
	}
	return nil
}

// logNote is what Kestiro's functions write into the log.
type logNote struct {
	Session  *string `json:"session"`
	Actor    *string `json:"actor"`
	Recorded bool    `json:"recorded"` // triggers record what follows
	Rows     []int64 `json:"rows"`     // first and last id of rows a TRUNCATE recorded
	Saved    int64   `json:"saved"`    // a table that was saved
	Fill     *bool   `json:"fill"`     // saved rows go back as they were, which is no change
}

func (w *logWriter) note(ctx context.Context, body []byte) error {
	var n logNote
	if json.Unmarshal(body, &n) != nil {
		return nil // not one of ours
	}
	if err := w.flush(ctx); err != nil {
		return err
	}
	if n.Actor != nil {
		w.session, w.actor = "", Actor(*n.Actor)
		if n.Session != nil {
			w.session = *n.Session
		}
		trusted := !w.f.distrust[w.xid]
		w.recorded = n.Recorded && trusted
		switch {
		case w.recorded:
			w.ownSess = w.session
		case n.Recorded, w.actor == ActorSystem: // a claim only Kestiro may make
			w.actor = ActorAgent
		case w.actor != ActorAgent:
			w.actor = ActorHuman
		}
		if n.Recorded && !trusted {
			if _, err := w.tx.ExecContext(ctx, `DELETE FROM kestiro_changes WHERE session_id = $1 AND txid = $2 AND first_in_tx IS NOT NULL AND id <= $3`, w.session, w.full, w.base); err != nil {
				return err
			}
		}
	}
	if n.Fill != nil {
		w.filling = *n.Fill && w.recorded
	}
	if len(n.Rows) == 2 {
		// Rows of a TRUNCATE carry no first_in_tx, rows of the row trigger do.
		if _, err := w.renumber(ctx, `first_in_tx IS NULL AND id BETWEEN $3 AND $4`, n.Rows[0], n.Rows[1]); err != nil {
			return err
		}
	}
	if n.Saved > 0 {
		if w.ownSess != "" {
			moved, err := w.renumber(ctx, `first_in_tx IS NOT NULL AND session_id = $3 AND id <= (SELECT last_change FROM kestiro_saved WHERE id = $4 AND txid = $1)`, w.ownSess, n.Saved)
			if err != nil {
				return err
			}
			w.moved += moved
		}
		if _, err := w.tx.ExecContext(ctx, `UPDATE kestiro_saved SET last_change = (SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM kestiro_changes_id_seq) WHERE id = $1 AND txid = $2`, n.Saved, w.full); err != nil {
			return err
		}
	}
	return nil
}

// renumber gives rows that triggers recorded a place after everything the
// log said before them, keeping their order.
func (w *logWriter) renumber(ctx context.Context, where string, args ...any) (int, error) {
	res, err := w.tx.ExecContext(ctx, `UPDATE kestiro_changes c SET id = m.n FROM (SELECT o.id, nextval('kestiro_changes_id_seq') AS n FROM
		(SELECT id FROM kestiro_changes WHERE txid = $1 AND id <= $2 AND `+where+` ORDER BY id) o) m WHERE c.id = m.id`, append([]any{w.full, w.base}, args...)...)
	if err != nil {
		return 0, fmt.Errorf("put changes in order: %w", err)
	}
	n, err := res.RowsAffected()
	return int(n), err
}

// commit ends a transaction.
func (w *logWriter) commit(ctx context.Context) error {
	if err := w.flush(ctx); err != nil || w.ownSess == "" || w.skip {
		return err
	}
	n, err := w.renumber(ctx, `first_in_tx IS NOT NULL AND session_id = $3`, w.ownSess)
	if err != nil {
		return err
	}
	lied := n+w.moved < w.own
	if !lied && w.filled > 0 {
		// Only Kestiro can have saved the table for a recovery of this name.
		err := w.tx.QueryRowContext(ctx, `SELECT NOT EXISTS (SELECT 1 FROM kestiro_saved WHERE txid = $1 AND reason = 'recovery' AND recovery_id = regexp_replace($2, '-undo$', ''))
			AND NOT EXISTS (SELECT 1 FROM kestiro_recoveries WHERE status = 'undone' AND id || '-undo' = $2)`, w.full, w.ownSess).Scan(&lied)
		if err != nil {
			return err
		}
	}
	if lied {
		// Somebody claimed in the log that these rows are recorded already.
		w.f.distrust[w.xid] = true
		return errReadAgain
	}
	return nil
}

func (w *logWriter) add(ctx context.Context, rel *logRel, op Op, row logRow) error {
	if op == OpUpdate {
		if len(row.before) != len(row.after) {
			return fmt.Errorf("the log lacks the earlier row of %s; run kestiro recover capture again", displayTable(rel.table.Name))
		}
		same := true
		for i := range row.after {
			if row.after[i].missing {
				row.after[i] = row.before[i]
				continue
			}
			a, b := row.before[i].s, row.after[i].s
			if (a == nil) != (b == nil) || a != nil && *a != *b {
				same = false
			}
		}
		if same {
			return nil
		}
	}
	switch {
	case w.recorded && w.filling:
		w.filled++
		return nil
	case w.recorded:
		w.own++
		return nil
	}
	if len(w.rows) > 0 && (w.rel != rel || w.op != op) || len(w.rows) >= logInsertRows {
		if err := w.flush(ctx); err != nil {
			return err
		}
	}
	w.rel, w.op = rel, op
	w.rows = append(w.rows, row)
	return nil
}

// flush writes the rows collected so far. PostgreSQL turns the text of the
// log back into values and those into JSON, exactly as the triggers do.
func (w *logWriter) flush(ctx context.Context) error {
	if len(w.rows) == 0 {
		return nil
	}
	rel, op := w.rel, w.op
	q, err := w.f.insert(ctx, w.tx, rel, op)
	if err != nil {
		return err
	}
	var session any
	if w.session != "" {
		session = w.session
	}
	args := []any{rel.table.Name, string(op), w.full, session, string(w.actor), w.at}
	columns := func(pick func(logRow) []logValue) {
		for i := range rel.cols {
			out := make([]*string, len(w.rows))
			for n, r := range w.rows {
				if v := pick(r); i < len(v) {
					out[n] = v[i].s
				}
			}
			args = append(args, out)
		}
	}
	if op != OpInsert {
		columns(func(r logRow) []logValue { return r.before })
	}
	if op != OpDelete {
		columns(func(r logRow) []logValue { return r.after })
	}
	w.rows = w.rows[:0]
	if _, err := w.tx.ExecContext(ctx, q, args...); err != nil {
		return fmt.Errorf("record changes to %s: %w", displayTable(rel.table.Name), err)
	}
	return nil
}

// resolve finds out which recorded table a table of the log is.
func (f *follower) resolve(ctx context.Context, q queryer, rel *logRel) error {
	raw, err := getSetting(ctx, f.t.d, q, "log:"+strconv.FormatUint(uint64(rel.id), 10))
	if err != nil || raw == "" {
		return err
	}
	rel.table = &logTable{}
	if err := json.Unmarshal([]byte(raw), rel.table); err != nil {
		return fmt.Errorf("read recovery settings: %w", err)
	}
	return nil
}

// insert builds the statement that records rows of rel.
func (f *follower) insert(ctx context.Context, q queryer, rel *logRel, op Op) (string, error) {
	if s := rel.inserts[op]; s != "" {
		return s, nil
	}
	types := make([]string, len(rel.cols))
	var have []string
	for i, c := range rel.cols {
		have = append(have, c.name)
		var name sql.NullString
		if err := q.QueryRowContext(ctx, `SELECT CASE WHEN EXISTS (SELECT 1 FROM pg_type WHERE oid = $1::oid) THEN format_type($1::oid, $2) END`, c.typ, c.mod).Scan(&name); err != nil {
			return "", err
		}
		types[i] = "text" // the type was dropped since
		if name.Valid {
			types[i] = name.String
		}
	}
	generated, err := f.generated(ctx, q, rel.id, have)
	if err != nil {
		return "", err
	}
	n := 6 // parameters before the columns
	var from, names []string
	image := func(prefix string) string {
		var cols []string
		for i, c := range rel.cols {
			n++
			from = append(from, "unnest($"+strconv.Itoa(n)+"::text[])")
			names = append(names, prefix+strconv.Itoa(i))
			cols = append(cols, "r."+prefix+strconv.Itoa(i)+"::"+types[i]+" AS "+quoteIdent(c.name))
		}
		return "(SELECT to_jsonb(y) FROM (SELECT x.*" + generated + " FROM (SELECT " + strings.Join(cols, ", ") + ") x) y)"
	}
	before, after, key := "NULL::jsonb", "NULL::jsonb", "b"
	if op != OpInsert {
		before = image("o")
	}
	if op != OpDelete {
		after = image("n")
	}
	if op == OpInsert {
		key = "a"
	}
	var pk []string
	for _, c := range rel.table.PK {
		pk = append(pk, sqlString(c)+", i."+key+" -> "+sqlString(c))
	}
	s := `INSERT INTO kestiro_changes(table_name, op, pk, before_image, after_image, txid, session_id, actor, committed_at, first_in_tx, conn)
		SELECT $1, $2, jsonb_build_object(` + strings.Join(pk, ", ") + `), i.b, i.a, $3, $4, $5, $6, false, NULL FROM (
			SELECT r.ord, ` + before + ` AS b, ` + after + ` AS a FROM ROWS FROM (` + strings.Join(from, ", ") + `) WITH ORDINALITY AS r(` + strings.Join(names, ", ") + `, ord)) i ORDER BY i.ord`
	rel.inserts[op] = s
	return s, nil
}

// generated returns the generated columns of a table, which are not in the
// log but follow from the others. A column that needs one the log does not
// have is left out; plans do not compare generated columns.
func (f *follower) generated(ctx context.Context, q queryer, rel uint32, have []string) (string, error) {
	rows, err := q.QueryContext(ctx, `SELECT a.attname, pg_get_expr(d.adbin, d.adrelid) FROM pg_attribute a JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
		WHERE a.attrelid = $1::oid AND a.attgenerated = 's' AND NOT a.attisdropped AND a.attname <> ALL($2::text[]) AND NOT EXISTS (
			SELECT 1 FROM pg_depend x JOIN pg_attribute y ON y.attrelid = x.refobjid AND y.attnum = x.refobjsubid
			WHERE x.classid = 'pg_attrdef'::regclass AND x.objid = d.oid AND x.refobjid = a.attrelid AND y.attnum <> a.attnum AND y.attname <> ALL($2::text[]))
		ORDER BY a.attnum`, rel, have)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	out := ""
	for rows.Next() {
		var name, expr string
		if err := rows.Scan(&name, &expr); err != nil {
			return "", err
		}
		out += ", (" + expr + ") AS " + quoteIdent(name)
	}
	return out, rows.Err()
}

// logReader reads the binary form of the log's messages.
type logReader struct {
	b   []byte
	i   int
	bad bool
}

func (r *logReader) left() int { return len(r.b) - r.i }

func (r *logReader) take(n int) []byte {
	if n < 0 || r.bad || r.left() < n {
		r.bad = true
		return nil
	}
	r.i += n
	return r.b[r.i-n : r.i]
}

func (r *logReader) u8() byte {
	if b := r.take(1); b != nil {
		return b[0]
	}
	return 0
}

func (r *logReader) u16() uint16 {
	if b := r.take(2); b != nil {
		return binary.BigEndian.Uint16(b)
	}
	return 0
}

func (r *logReader) u32() uint32 {
	if b := r.take(4); b != nil {
		return binary.BigEndian.Uint32(b)
	}
	return 0
}

func (r *logReader) u64() uint64 {
	if b := r.take(8); b != nil {
		return binary.BigEndian.Uint64(b)
	}
	return 0
}

func (r *logReader) str() string {
	for j := r.i; j < len(r.b); j++ {
		if r.b[j] == 0 {
			s := string(r.b[r.i:j])
			r.i = j + 1
			return s
		}
	}
	r.bad = true
	return ""
}

func (r *logReader) tuple() []logValue {
	n := int(r.u16())
	out := make([]logValue, 0, min(n, 1600))
	for ; n > 0 && !r.bad; n-- {
		switch r.u8() {
		case 'n':
			out = append(out, logValue{})
		case 'u':
			out = append(out, logValue{missing: true})
		case 't':
			s := string(r.take(int(r.u32())))
			out = append(out, logValue{s: &s})
		default:
			r.bad = true
		}
	}
	return out
}
