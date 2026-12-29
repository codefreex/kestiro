// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package recorder keeps tamper-evident Guard session records (08 A6,
// GRD-008, AUT-010). Every record holds the hash of the record before it
// (prev_hash) and its own hash, SHA-256 over a canonical JSON encoding of
// all its fields. The session's head (last sequence number and hash) is
// stored separately, so editing, removing or reordering any record, or
// cutting records off the end, is detected by Verify, which names the
// first broken link.
//
// Arguments, results and reasons are redacted before they are stored.
// Replay walks the recorded calls and results; it never calls a tool.
package recorder

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/store"
)

// tsFormat is a fixed-width UTC timestamp, so stored times sort and compare
// correctly as text.
const tsFormat = "2006-01-02T15:04:05.000000000Z"

func init() {
	store.Register("guard_recorder", 1, `
CREATE TABLE guard_sessions(
	id         TEXT PRIMARY KEY,
	agent      TEXT NOT NULL DEFAULT '',
	team       TEXT NOT NULL DEFAULT '',
	source     TEXT NOT NULL DEFAULT '',
	policy_sha TEXT NOT NULL DEFAULT '',
	mode       TEXT NOT NULL DEFAULT '',
	started_at TEXT NOT NULL,
	ended_at   TEXT,
	head_seq   INTEGER NOT NULL DEFAULT 0,
	head_hash  TEXT NOT NULL
);
CREATE INDEX guard_sessions_agent ON guard_sessions(agent, started_at);
CREATE INDEX guard_sessions_started ON guard_sessions(started_at);
CREATE TABLE guard_records(
	session_id TEXT NOT NULL REFERENCES guard_sessions(id),
	seq        INTEGER NOT NULL,
	kind       TEXT NOT NULL,
	ts         TEXT NOT NULL,
	server     TEXT NOT NULL DEFAULT '',
	tool       TEXT NOT NULL DEFAULT '',
	args       TEXT NOT NULL DEFAULT 'null',
	result     TEXT NOT NULL DEFAULT 'null',
	decision   TEXT NOT NULL DEFAULT '',
	would_be   TEXT NOT NULL DEFAULT '',
	rule_id    TEXT NOT NULL DEFAULT '',
	reason     TEXT NOT NULL DEFAULT '',
	latency_us INTEGER NOT NULL DEFAULT 0,
	cost_usd   TEXT NOT NULL DEFAULT '0.000000',
	data       TEXT NOT NULL DEFAULT 'null',
	prev_hash  TEXT NOT NULL,
	hash       TEXT NOT NULL,
	PRIMARY KEY(session_id, seq)
);`)
}

// Record kinds.
const (
	KindCall     = "call"     // a tool call with its decision and result
	KindDecision = "decision" // an autonomous decision by Kestiro itself (AUT-010)
	KindEvent    = "event"    // session events: approval answered, stop, resume
)

// Session is one recorded agent session.
type Session struct {
	ID        string     `json:"id"`
	Agent     string     `json:"agent,omitempty"`
	Team      string     `json:"team,omitempty"`
	Source    string     `json:"source,omitempty"`
	PolicySHA string     `json:"policy_sha,omitempty"`
	Mode      string     `json:"mode,omitempty"`
	StartedAt time.Time  `json:"started_at"`
	EndedAt   *time.Time `json:"ended_at,omitempty"`
	HeadSeq   int64      `json:"head_seq"`
	HeadHash  string     `json:"head_hash"`
}

// Record is one entry in a session's chain.
type Record struct {
	SessionID string          `json:"session_id"`
	Seq       int64           `json:"seq"`
	Kind      string          `json:"kind"`
	Time      time.Time       `json:"time"`
	Server    string          `json:"server,omitempty"`
	Tool      string          `json:"tool,omitempty"`
	Args      json.RawMessage `json:"args,omitempty"`
	Result    json.RawMessage `json:"result,omitempty"`
	Decision  string          `json:"decision,omitempty"`
	WouldBe   string          `json:"would_be,omitempty"`
	RuleID    string          `json:"rule_id,omitempty"`
	Reason    string          `json:"reason,omitempty"`
	LatencyUS int64           `json:"latency_us,omitempty"`
	CostUSD   float64         `json:"cost_usd,omitempty"`
	Data      json.RawMessage `json:"data,omitempty"`
	PrevHash  string          `json:"prev_hash"`
	Hash      string          `json:"hash"`
}

// Recorder writes and reads session records.
type Recorder struct {
	db  *store.DB
	now func() time.Time
	mu  sync.Mutex
}

// Option configures a Recorder.
type Option func(*Recorder)

// WithClock sets the clock (tests).
func WithClock(now func() time.Time) Option { return func(r *Recorder) { r.now = now } }

// New returns a Recorder on db.
func New(db *store.DB, opts ...Option) *Recorder {
	r := &Recorder{db: db, now: time.Now}
	for _, o := range opts {
		o(r)
	}
	return r
}

// ErrNotFound is returned for an unknown session id.
var ErrNotFound = errors.New("no such session")

// Genesis is the prev_hash of a session's first record. It binds the chain
// to the session id, so records cannot be moved between sessions.
func Genesis(sessionID string) string {
	h := sha256.Sum256([]byte("kestiro-guard-session-v1:" + sessionID))
	return hex.EncodeToString(h[:])
}

// SessionStart describes a new session.
type SessionStart struct {
	// ID is optional; a new "ses_..." id is made when empty.
	ID        string
	Agent     string
	Team      string
	Source    string // gateway, hooks, sdk, autonomy
	PolicySHA string
	Mode      string
}

// StartSession creates a session.
func (r *Recorder) StartSession(ctx context.Context, s SessionStart) (Session, error) {
	id := s.ID
	if id == "" {
		id = core.NewID("ses")
	}
	if !validID(id) {
		return Session{}, fmt.Errorf("session id %q may only use letters, digits, '-' and '_'", id)
	}
	now := r.now().UTC().Truncate(time.Microsecond)
	out := Session{ID: id, Agent: s.Agent, Team: s.Team, Source: s.Source, PolicySHA: s.PolicySHA, Mode: s.Mode,
		StartedAt: now, HeadHash: Genesis(id)}
	_, err := r.db.ExecContext(ctx, `INSERT INTO guard_sessions(id,agent,team,source,policy_sha,mode,started_at,head_seq,head_hash)
		VALUES(?,?,?,?,?,?,?,0,?)`, out.ID, out.Agent, out.Team, out.Source, out.PolicySHA, out.Mode, now.Format(tsFormat), out.HeadHash)
	if err != nil {
		return Session{}, fmt.Errorf("start session: %w", err)
	}
	return out, nil
}

// EndSession marks a session finished.
func (r *Recorder) EndSession(ctx context.Context, id string) error {
	res, err := r.db.ExecContext(ctx, `UPDATE guard_sessions SET ended_at=? WHERE id=? AND ended_at IS NULL`,
		r.now().UTC().Format(tsFormat), id)
	if err != nil {
		return fmt.Errorf("end session: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		if _, err := r.Session(ctx, id); err != nil {
			return err
		}
	}
	return nil
}

func validID(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// redactJSON masks secrets and personal data in a JSON document and returns
// it in canonical form. Text that is not JSON is stored as a JSON string.
func redactJSON(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 {
		return json.RawMessage("null")
	}
	masked := redact.String(string(raw))
	if c, err := Canonical([]byte(masked)); err == nil {
		return c
	}
	b, _ := json.Marshal(masked)
	return b
}

// Append adds a record to its session's chain and returns it with its
// sequence number and hashes filled in. Arguments, result, reason and data
// are redacted first. Safe to call from many goroutines and processes.
func (r *Recorder) Append(ctx context.Context, rec Record) (Record, error) {
	if rec.SessionID == "" {
		return Record{}, errors.New("record has no session id")
	}
	if rec.Kind == "" {
		rec.Kind = KindCall
	}
	if rec.Time.IsZero() {
		rec.Time = r.now()
	}
	rec.Time = rec.Time.UTC().Truncate(time.Microsecond)
	rec.Args = redactJSON(rec.Args)
	rec.Result = redactJSON(rec.Result)
	rec.Data = redactJSON(rec.Data)
	rec.Reason = redact.String(rec.Reason)
	rec.CostUSD, _ = strconv.ParseFloat(strconv.FormatFloat(rec.CostUSD, 'f', 6, 64), 64)

	r.mu.Lock()
	defer r.mu.Unlock()
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return Record{}, fmt.Errorf("record call: %w", err)
	}
	defer tx.Rollback()
	// Take the write lock first so two processes cannot both read the
	// same head.
	res, err := tx.ExecContext(ctx, `UPDATE guard_sessions SET head_seq=head_seq WHERE id=?`, rec.SessionID)
	if err != nil {
		return Record{}, fmt.Errorf("record call: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return Record{}, ErrNotFound
	}
	var headSeq int64
	var headHash string
	if err := tx.QueryRowContext(ctx, `SELECT head_seq, head_hash FROM guard_sessions WHERE id=?`, rec.SessionID).Scan(&headSeq, &headHash); err != nil {
		return Record{}, fmt.Errorf("record call: %w", err)
	}
	rec.Seq = headSeq + 1
	rec.PrevHash = headHash
	rec.Hash = Hash(rec)
	if _, err := tx.ExecContext(ctx, `INSERT INTO guard_records(session_id,seq,kind,ts,server,tool,args,result,decision,would_be,rule_id,reason,latency_us,cost_usd,data,prev_hash,hash)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		rec.SessionID, rec.Seq, rec.Kind, rec.Time.Format(tsFormat), rec.Server, rec.Tool, string(rec.Args), string(rec.Result),
		rec.Decision, rec.WouldBe, rec.RuleID, rec.Reason, rec.LatencyUS, costText(rec.CostUSD), string(rec.Data), rec.PrevHash, rec.Hash); err != nil {
		return Record{}, fmt.Errorf("record call: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE guard_sessions SET head_seq=?, head_hash=? WHERE id=?`, rec.Seq, rec.Hash, rec.SessionID); err != nil {
		return Record{}, fmt.Errorf("record call: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return Record{}, fmt.Errorf("record call: %w", err)
	}
	return rec, nil
}

func costText(f float64) string { return strconv.FormatFloat(f, 'f', 6, 64) }

// hashInput fixes the field set and order that is hashed.
type hashInput struct {
	V         int             `json:"v"`
	Session   string          `json:"session"`
	Seq       int64           `json:"seq"`
	Kind      string          `json:"kind"`
	Time      string          `json:"ts"`
	Server    string          `json:"server"`
	Tool      string          `json:"tool"`
	Args      json.RawMessage `json:"args"`
	Result    json.RawMessage `json:"result"`
	Decision  string          `json:"decision"`
	WouldBe   string          `json:"would_be"`
	RuleID    string          `json:"rule_id"`
	Reason    string          `json:"reason"`
	LatencyUS int64           `json:"latency_us"`
	CostUSD   string          `json:"cost_usd"`
	Data      json.RawMessage `json:"data"`
	Prev      string          `json:"prev"`
}

func orNull(b json.RawMessage) json.RawMessage {
	if len(b) == 0 {
		return json.RawMessage("null")
	}
	return b
}

// Hash computes a record's hash: SHA-256 of the canonical JSON of every
// field except the hash itself.
func Hash(rec Record) string {
	in := hashInput{V: 1, Session: rec.SessionID, Seq: rec.Seq, Kind: rec.Kind, Time: rec.Time.UTC().Format(tsFormat),
		Server: rec.Server, Tool: rec.Tool, Args: orNull(rec.Args), Result: orNull(rec.Result), Decision: rec.Decision,
		WouldBe: rec.WouldBe, RuleID: rec.RuleID, Reason: rec.Reason, LatencyUS: rec.LatencyUS, CostUSD: costText(rec.CostUSD),
		Data: orNull(rec.Data), Prev: rec.PrevHash}
	b, err := CanonicalValue(in)
	if err != nil {
		// A stored field that is not valid JSON can never match; hash the
		// raw form so Verify reports the record as changed.
		b, _ = json.Marshal(in)
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

const sessionCols = `id,agent,team,source,policy_sha,mode,started_at,ended_at,head_seq,head_hash`

func scanSession(sc interface{ Scan(...any) error }) (Session, error) {
	var s Session
	var started string
	var ended sql.NullString
	if err := sc.Scan(&s.ID, &s.Agent, &s.Team, &s.Source, &s.PolicySHA, &s.Mode, &started, &ended, &s.HeadSeq, &s.HeadHash); err != nil {
		return Session{}, err
	}
	s.StartedAt, _ = time.Parse(time.RFC3339Nano, started)
	if ended.Valid {
		t, _ := time.Parse(time.RFC3339Nano, ended.String)
		s.EndedAt = &t
	}
	return s, nil
}

// Session returns one session.
func (r *Recorder) Session(ctx context.Context, id string) (Session, error) {
	s, err := scanSession(r.db.QueryRowContext(ctx, `SELECT `+sessionCols+` FROM guard_sessions WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, ErrNotFound
	}
	if err != nil {
		return Session{}, fmt.Errorf("read session: %w", err)
	}
	return s, nil
}

// Filter narrows Sessions.
type Filter struct {
	Agent  string
	Source string
	Since  time.Time
	Limit  int
}

// Sessions lists sessions, newest first.
func (r *Recorder) Sessions(ctx context.Context, f Filter) ([]Session, error) {
	q := `SELECT ` + sessionCols + ` FROM guard_sessions WHERE 1=1`
	var args []any
	if f.Agent != "" {
		q += ` AND agent=?`
		args = append(args, f.Agent)
	}
	if f.Source != "" {
		q += ` AND source=?`
		args = append(args, f.Source)
	}
	if !f.Since.IsZero() {
		q += ` AND started_at>=?`
		args = append(args, f.Since.UTC().Format(tsFormat))
	}
	if f.Limit <= 0 {
		f.Limit = 50
	}
	q += ` ORDER BY started_at DESC, id DESC LIMIT ?`
	args = append(args, f.Limit)
	rows, err := r.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("list sessions: %w", err)
	}
	defer rows.Close()
	var out []Session
	for rows.Next() {
		s, err := scanSession(rows)
		if err != nil {
			return nil, fmt.Errorf("list sessions: %w", err)
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// Records returns a session's records in sequence order.
func (r *Recorder) Records(ctx context.Context, sessionID string) ([]Record, error) {
	if _, err := r.Session(ctx, sessionID); err != nil {
		return nil, err
	}
	return readRecords(ctx, r.db, sessionID)
}

type reader interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// read returns a session and its records from one consistent view of the
// database, so a record appended in the meantime is never mistaken for
// tampering (records past the session head). It never takes the write lock:
// that would keep running agents from recording their calls meanwhile.
func (r *Recorder) read(ctx context.Context, sessionID string) (Session, []Record, error) {
	tx, err := r.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return Session{}, nil, fmt.Errorf("read session: %w", err)
	}
	defer tx.Rollback()
	s, err := scanSession(tx.QueryRowContext(ctx, `SELECT `+sessionCols+` FROM guard_sessions WHERE id=?`, sessionID))
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, nil, ErrNotFound
	}
	if err != nil {
		return Session{}, nil, fmt.Errorf("read session: %w", err)
	}
	recs, err := readRecords(ctx, tx, sessionID)
	if err != nil {
		return Session{}, nil, err
	}
	return s, recs, nil
}

const recordSelect = `SELECT session_id,seq,kind,ts,server,tool,args,result,decision,would_be,rule_id,reason,latency_us,cost_usd,data,prev_hash,hash FROM guard_records`

func scanRecord(sc interface{ Scan(...any) error }) (Record, error) {
	var rec Record
	var ts, args, result, cost, data string
	if err := sc.Scan(&rec.SessionID, &rec.Seq, &rec.Kind, &ts, &rec.Server, &rec.Tool, &args, &result, &rec.Decision,
		&rec.WouldBe, &rec.RuleID, &rec.Reason, &rec.LatencyUS, &cost, &data, &rec.PrevHash, &rec.Hash); err != nil {
		return rec, err
	}
	rec.Time, _ = time.Parse(time.RFC3339Nano, ts)
	rec.Args, rec.Result, rec.Data = json.RawMessage(args), json.RawMessage(result), json.RawMessage(data)
	rec.CostUSD, _ = strconv.ParseFloat(cost, 64)
	return rec, nil
}

func readRecords(ctx context.Context, q reader, sessionID string) ([]Record, error) {
	return queryRecords(ctx, q, ` WHERE session_id=? ORDER BY seq`, sessionID)
}

// Break describes the first broken link in a chain.
type Break struct {
	Seq     int64  `json:"seq"`
	Problem string `json:"problem"`
}

// VerifyReport is the result of checking a session's chain.
type VerifyReport struct {
	SessionID string `json:"session_id"`
	OK        bool   `json:"ok"`
	Records   int    `json:"records"`
	HeadSeq   int64  `json:"head_seq"`
	Broken    *Break `json:"broken,omitempty"`
}

// Text is a one-line, customer-facing summary.
func (v VerifyReport) Text() string {
	if v.OK {
		return fmt.Sprintf("Session %s is intact: %d records, none changed.", v.SessionID, v.Records)
	}
	return fmt.Sprintf("Session %s was changed after it was recorded. First broken link: record %d (%s).", v.SessionID, v.Broken.Seq, v.Broken.Problem)
}

// Verify recomputes every hash and link and reports the first break.
func (r *Recorder) Verify(ctx context.Context, sessionID string) (VerifyReport, error) {
	rep, _, err := r.verify(ctx, sessionID)
	return rep, err
}

func (r *Recorder) verify(ctx context.Context, sessionID string) (VerifyReport, []Record, error) {
	s, recs, err := r.read(ctx, sessionID)
	if err != nil {
		return VerifyReport{}, nil, err
	}
	rep := VerifyReport{SessionID: sessionID, Records: len(recs), HeadSeq: s.HeadSeq}
	rep.Broken = VerifyChain(sessionID, recs, s.HeadSeq, s.HeadHash)
	rep.OK = rep.Broken == nil
	return rep, recs, nil
}

// VerifyChain checks records (in seq order) against the stored head. It is
// exported so exported session files can be checked without a database.
func VerifyChain(sessionID string, recs []Record, headSeq int64, headHash string) *Break {
	prev := Genesis(sessionID)
	for i, rec := range recs {
		want := int64(i + 1)
		switch {
		case rec.Seq != want:
			return &Break{Seq: want, Problem: "record missing or out of order"}
		case rec.SessionID != sessionID:
			return &Break{Seq: rec.Seq, Problem: "record belongs to another session"}
		case rec.PrevHash != prev:
			return &Break{Seq: rec.Seq, Problem: "link to the previous record does not match"}
		case Hash(rec) != rec.Hash:
			return &Break{Seq: rec.Seq, Problem: "record content was changed"}
		}
		prev = rec.Hash
	}
	n := int64(len(recs))
	switch {
	case headSeq > n:
		return &Break{Seq: n + 1, Problem: "records were removed from the end"}
	case headSeq < n:
		return &Break{Seq: headSeq + 1, Problem: "records were added after the session head"}
	case headHash != prev:
		return &Break{Seq: n, Problem: "session head does not match the last record"}
	}
	return nil
}

// Step is one replayed record.
type Step struct {
	Index  int    `json:"index"`
	Record Record `json:"record"`
}

// Replay calls fn for each record of a verified session, in order. It uses
// the recorded results and never calls a tool (GRD-009). A session whose
// chain is broken is refused, so a replay never shows edited history as
// real.
func (r *Recorder) Replay(ctx context.Context, sessionID string, fn func(Step) error) (VerifyReport, error) {
	// Replay exactly the records that were verified, never a second read
	// that could differ from them.
	rep, recs, err := r.verify(ctx, sessionID)
	if err != nil {
		return rep, err
	}
	if !rep.OK {
		return rep, fmt.Errorf("%s", strings.TrimSuffix(rep.Text(), "."))
	}
	for i, rec := range recs {
		if err := ctx.Err(); err != nil {
			return rep, err
		}
		if err := fn(Step{Index: i, Record: rec}); err != nil {
			return rep, err
		}
	}
	return rep, nil
}
