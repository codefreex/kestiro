// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package killswitch stops AI agents (08 A4, GRD-007). A stop has one of
// three scopes: one agent, one team, or every agent (global).
//
// State lives in SQLite (the record of truth, with an audit trail) and is
// mirrored to a small signal file that every running gateway watches, so a
// stop issued from the CLI, the console or a phone reaches a gateway in
// another process well within one second. Inside one process the change is
// broadcast at once. Checking whether an agent is stopped is a lock-free
// read of an in-memory snapshot, cheap enough for every tool call.
//
// A computer linked to Kestiro Cloud can belong to a team. That team is then
// a second team of every agent on the computer: stopping it stops them all,
// also agents that have a team of their own or none. Upper and lower case do
// not matter in the names of agents and teams.
//
// If the signal file or the database cannot be read, the last known state
// is kept: a stopped agent stays stopped until a fresh, readable state says
// otherwise (GAP-076).
package killswitch

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/store"
)

// tsFormat is a fixed-width UTC timestamp, so stored times sort and compare
// correctly as text.
const tsFormat = "2006-01-02T15:04:05.000000000Z"

func init() {
	store.Register("guard_kill", 1, `
CREATE TABLE guard_kill_switches(
	scope      TEXT NOT NULL CHECK(scope IN ('agent','team','global')),
	target     TEXT NOT NULL,
	active     INTEGER NOT NULL,
	hard       INTEGER NOT NULL DEFAULT 0,
	reason     TEXT NOT NULL DEFAULT '',
	actor      TEXT NOT NULL DEFAULT '',
	changed_at TEXT NOT NULL,
	PRIMARY KEY(scope, target)
);
CREATE TABLE guard_kill_audit(
	id        INTEGER PRIMARY KEY AUTOINCREMENT,
	scope     TEXT NOT NULL,
	target    TEXT NOT NULL,
	action    TEXT NOT NULL CHECK(action IN ('stop','resume')),
	hard      INTEGER NOT NULL DEFAULT 0,
	reason    TEXT NOT NULL,
	actor     TEXT NOT NULL,
	source    TEXT NOT NULL DEFAULT '',
	at        TEXT NOT NULL,
	prev_hash TEXT NOT NULL,
	hash      TEXT NOT NULL
);`)
	store.Register("guard_kill", 2, `
CREATE TABLE guard_kill_machine(
	id         INTEGER PRIMARY KEY CHECK(id = 1),
	team       TEXT NOT NULL,
	changed_at TEXT NOT NULL
);`)
}

// Scope of a stop.
type Scope string

const (
	ScopeAgent  Scope = "agent"
	ScopeTeam   Scope = "team"
	ScopeGlobal Scope = "global"
)

// GlobalTarget is the target name of the global switch.
const GlobalTarget = "*"

// Key is the form in which names of agents and teams are compared: upper and
// lower case and spaces around a name do not matter.
func Key(name string) string { return strings.ToLower(strings.TrimSpace(name)) }

// Label is the customer-facing description of a scope and target.
func Label(s Scope, target string) string {
	switch s {
	case ScopeAgent:
		return "agent " + target
	case ScopeTeam:
		return "team " + target
	}
	return "all agents"
}

// Entry is the current state of one switch.
type Entry struct {
	Scope     Scope     `json:"scope"`
	Target    string    `json:"target"`
	Active    bool      `json:"active"`
	Hard      bool      `json:"hard,omitempty"`
	Reason    string    `json:"reason,omitempty"`
	Actor     string    `json:"actor,omitempty"`
	ChangedAt time.Time `json:"changed_at"`
}

// Message is the user-facing refusal a gateway returns for a stopped agent.
func (e Entry) Message() string {
	msg := "Kestiro stopped " + Label(e.Scope, e.Target)
	if e.Reason != "" {
		msg += ": " + e.Reason
	}
	return msg + ". New actions are refused until someone resumes it."
}

// AuditEntry is one recorded change.
type AuditEntry struct {
	ID       int64     `json:"id"`
	Scope    Scope     `json:"scope"`
	Target   string    `json:"target"`
	Action   string    `json:"action"`
	Hard     bool      `json:"hard,omitempty"`
	Reason   string    `json:"reason"`
	Actor    string    `json:"actor"`
	Source   string    `json:"source,omitempty"`
	At       time.Time `json:"at"`
	PrevHash string    `json:"prev_hash"`
	Hash     string    `json:"hash"`
}

// Event is broadcast on every change.
type Event struct {
	Entry  Entry  `json:"entry"`
	Action string `json:"action"` // stop or resume
	// Remote is true when the change came from another process.
	Remote bool `json:"remote,omitempty"`
	// Everyone is true when the change is about every agent on this computer:
	// the global switch, or the team the computer belongs to.
	Everyone bool `json:"everyone,omitempty"`
}

// Affects reports whether the change is about an agent of a team.
func (ev Event) Affects(agent, team string) bool {
	if ev.Everyone {
		return true
	}
	switch ev.Entry.Scope {
	case ScopeGlobal:
		return true
	case ScopeTeam:
		return Key(team) != "" && Key(team) == Key(ev.Entry.Target)
	case ScopeAgent:
		return Key(agent) == Key(ev.Entry.Target)
	}
	return false
}

// Request describes a stop or resume.
type Request struct {
	Scope  Scope
	Target string
	Reason string
	Actor  string
	// Source says where the request came from: cli, console, slack, phone,
	// api or automatic (budget, loop, anomaly).
	Source string
	// Hard asks gateways to close open connections too, instead of letting
	// in-flight calls finish.
	Hard bool
}

// SignalError means the change was stored but the signal file could not be
// written, so gateways in other processes see it at their next database
// check (within a few seconds) instead of at once.
type SignalError struct{ Err error }

func (e *SignalError) Error() string {
	return "the change was saved, but running gateways may take a few seconds to see it: " + e.Err.Error()
}

func (e *SignalError) Unwrap() error { return e.Err }

// UnsavedError means a stop is in force everywhere on this computer, but the
// database did not take it. It stays in force; running gateways and the next
// Kestiro program that starts save it as soon as the database answers.
type UnsavedError struct{ Err error }

func (e *UnsavedError) Error() string {
	return "the stop is in force, but it could not be saved yet and Kestiro keeps trying: " + e.Err.Error()
}

func (e *UnsavedError) Unwrap() error { return e.Err }

// Errors returned for bad requests. Callers map them to usage errors.
var (
	ErrNoTarget     = errors.New("say which agent or team to stop, or stop all agents")
	ErrNeedReason   = errors.New("resuming needs a reason of at least 4 characters, for example --reason \"fixed the loop in the refund job\"")
	ErrUnknownScope = errors.New("scope must be agent, team or global")
)

type snapshot struct {
	gen    int64
	global *Entry
	agents map[string]Entry // by Key of the name
	teams  map[string]Entry // by Key of the name
	// machine is the team this computer belongs to ("" for none).
	machine string
}

// everyone reports whether e covers every agent on this computer.
func (s *snapshot) everyone(e Entry) bool {
	return e.Scope == ScopeGlobal || (e.Scope == ScopeTeam && s.machine != "" && Key(e.Target) == Key(s.machine))
}

func (s *snapshot) entries() []Entry {
	var out []Entry
	if s.global != nil {
		out = append(out, *s.global)
	}
	for _, e := range s.agents {
		out = append(out, e)
	}
	for _, e := range s.teams {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Scope != out[j].Scope {
			return out[i].Scope < out[j].Scope
		}
		return out[i].Target < out[j].Target
	})
	return out
}

func buildSnapshot(gen int64, es []Entry, machine string) *snapshot {
	s := &snapshot{gen: gen, agents: map[string]Entry{}, teams: map[string]Entry{}, machine: machine}
	for _, e := range es {
		if !e.Active {
			continue
		}
		switch e.Scope {
		case ScopeGlobal:
			c := e
			s.global = &c
		case ScopeAgent:
			s.agents[Key(e.Target)] = e
		case ScopeTeam:
			s.teams[Key(e.Target)] = e
		}
	}
	return s
}

// Options configure a Switch.
type Options struct {
	// SignalPath is the file gateways watch. Default: <KESTIRO_HOME>/guard/kill.state.
	SignalPath string
	Now        func() time.Time
	// OnChange is called after every change (local or remote).
	OnChange func(Event)
}

// Switch is the kill switch for one machine.
type Switch struct {
	db       *store.DB
	path     string
	now      func() time.Time
	onChange func(Event)

	state atomic.Pointer[snapshot]

	// dbMu orders everything that takes its state from the database
	// (changes, reloads, polls), so a slower one can never put back an older
	// state over a newer one (which would lift a stop in this process until
	// the next reload). It may be held for as long as the database takes.
	dbMu sync.Mutex
	// stateMu guards state, pending and rows. It is never held while waiting
	// for the database, so a stop takes effect however busy that is.
	stateMu sync.Mutex
	// pending are stops in force that the database is not yet known to hold.
	pending map[string]Entry
	// local are stops this process announced and has not stored yet.
	local map[string]struct{}
	// rows says when each switch last changed according to the database.
	rows map[string]time.Time
	// sigMu orders the writers of the signal file.
	sigMu sync.Mutex

	mu      sync.Mutex
	subs    map[int]chan Event
	nextID  int
	last    []byte // last signal file content seen or written
	fileGen int64  // generation of the last readable signal file
	wake    uintptr
}

// SignalFile is the default signal file path.
func SignalFile() (string, error) {
	h, err := store.Home()
	if err != nil {
		return "", err
	}
	return filepath.Join(h, "guard", "kill.state"), nil
}

// Open loads the switch state from the database.
func Open(ctx context.Context, db *store.DB, o Options) (*Switch, error) {
	if db == nil {
		return nil, errors.New("kill switch needs the local database")
	}
	p := o.SignalPath
	if p == "" {
		var err error
		if p, err = SignalFile(); err != nil {
			return nil, err
		}
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return nil, fmt.Errorf("create guard folder: %w", err)
	}
	s := &Switch{db: db, path: p, now: o.Now, onChange: o.OnChange, subs: map[int]chan Event{},
		pending: map[string]Entry{}, local: map[string]struct{}{}, rows: map[string]time.Time{}, wake: openWake(p)}
	runtime.SetFinalizer(s, func(sw *Switch) { closeWake(sw.wake) })
	if s.now == nil {
		s.now = time.Now
	}
	s.state.Store(buildSnapshot(0, nil, ""))
	if err := s.Reload(ctx); err != nil {
		return nil, err
	}
	if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
		if err := s.writeSignal(true); err != nil {
			return nil, err
		}
	}
	// A stop that is announced but not stored yet counts from the start.
	if doc, _, ok := s.readSignal(); ok && doc != nil && len(doc.Pending) > 0 {
		s.broadcastAll(s.adopt(doc.Pending, nil))
		s.settle(ctx)
	}
	return s, nil
}

// Path returns the signal file path.
func (s *Switch) Path() string { return s.path }

// Stopped reports whether an agent is stopped, by itself, its team, the team
// this computer belongs to or the global switch, and which switch it was.
// Without an agent and a team it says whether everything on this computer is
// stopped. It never blocks.
func (s *Switch) Stopped(agent, team string) (Entry, bool) {
	st := s.state.Load()
	if st.global != nil {
		return *st.global, true
	}
	if agent != "" {
		if e, ok := st.agents[Key(agent)]; ok {
			return e, true
		}
	}
	if team != "" {
		if e, ok := st.teams[Key(team)]; ok {
			return e, true
		}
	}
	if st.machine != "" {
		if e, ok := st.teams[Key(st.machine)]; ok {
			return e, true
		}
	}
	return Entry{}, false
}

// Everyone reports whether e covers every agent on this computer: the global
// switch, or the team the computer belongs to.
func (s *Switch) Everyone(e Entry) bool { return s.state.Load().everyone(e) }

// MachineTeam is the team this computer belongs to in Kestiro Cloud.
func (s *Switch) MachineTeam() string { return s.state.Load().machine }

// SetMachineTeam records the team this computer belongs to ("" for none). A
// stop of that team covers every agent here from this moment on.
func (s *Switch) SetMachineTeam(ctx context.Context, team string) error {
	team = strings.TrimSpace(team)
	now := s.now().UTC()
	s.dbMu.Lock()
	evs, sigErr, err := s.store(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO guard_kill_machine(id,team,changed_at) VALUES(1,?,?)
			ON CONFLICT(id) DO UPDATE SET team=excluded.team, changed_at=excluded.changed_at`, team, now.Format(tsFormat)); err != nil {
			return fmt.Errorf("record the team of this computer: %w", err)
		}
		return nil
	})
	s.dbMu.Unlock()
	if err != nil {
		return err
	}
	s.broadcastAll(evs)
	if sigErr != nil {
		return &SignalError{Err: sigErr}
	}
	return nil
}

// Active lists every switch that is on.
func (s *Switch) Active() []Entry { return s.state.Load().entries() }

func normalize(r *Request) error {
	r.Target = strings.TrimSpace(r.Target)
	r.Reason = strings.TrimSpace(redact.String(r.Reason))
	switch r.Scope {
	case ScopeGlobal:
		r.Target = GlobalTarget
	case ScopeAgent, ScopeTeam:
		if r.Target == "" {
			return ErrNoTarget
		}
	default:
		return ErrUnknownScope
	}
	if r.Actor == "" {
		r.Actor = "unknown"
	}
	return nil
}

// Stop turns a switch on. Stopping an already stopped target updates the
// reason and is audited again.
func (s *Switch) Stop(ctx context.Context, r Request) (Entry, error) {
	if err := normalize(&r); err != nil {
		return Entry{}, err
	}
	if r.Reason == "" {
		r.Reason = "stopped from " + firstNonEmpty(r.Source, "Kestiro")
	}
	return s.change(ctx, r, true)
}

// Resume turns a switch off. A reason is required and audited (08 A4).
// Resuming one agent does not lift a team or global stop that also covers
// it.
func (s *Switch) Resume(ctx context.Context, r Request) (Entry, error) {
	if err := normalize(&r); err != nil {
		return Entry{}, err
	}
	if len([]rune(r.Reason)) < 4 {
		return Entry{}, ErrNeedReason
	}
	r.Hard = false
	return s.change(ctx, r, false)
}

func (s *Switch) change(ctx context.Context, r Request, active bool) (Entry, error) {
	now := s.now().UTC()
	e := Entry{Scope: r.Scope, Target: r.Target, Active: active, Hard: r.Hard && active, Reason: r.Reason, Actor: r.Actor, ChangedAt: now}
	action := "resume"
	if active {
		// A stop is told to every listener here, and through the signal file
		// to every other program, before the database is asked to keep it:
		// how long a busy database takes must not decide when agents stop.
		// The write stays on this thread so a busy machine cannot leave the
		// signal sitting in a starved goroutine.
		action = "stop"
		var first Event
		e, first = s.announce(e)
		s.broadcast(first)
		_ = s.writeSignal(false) // written again below, and reported there
	}
	s.dbMu.Lock()
	evs, sigErr, err := s.store(ctx, func(tx *sql.Tx) error { return record(ctx, tx, r, e, action) })
	s.dbMu.Unlock()
	if err != nil {
		if active {
			return e, &UnsavedError{Err: err}
		}
		return Entry{}, err
	}
	// Listeners are told while no lock is held, so a listener may itself stop
	// or resume without deadlocking. What other programs changed in the
	// meantime was read along with this change, so it is told as well.
	for _, ev := range evs {
		if entryKey(ev.Entry) != entryKey(e) {
			s.broadcast(ev)
		}
	}
	if !active {
		s.broadcast(Event{Entry: e, Action: action, Everyone: s.Everyone(e)})
	}
	if sigErr != nil {
		return e, &SignalError{Err: sigErr}
	}
	return e, nil
}

// announce puts a stop in force in this process.
func (s *Switch) announce(e Entry) (Entry, Event) {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	// A clock that was set back must not make the stop look older than what
	// it changes.
	if last, ok := s.rows[entryKey(e)]; ok && !e.ChangedAt.After(last) {
		e.ChangedAt = last.Add(time.Nanosecond)
	}
	s.pending[entryKey(e)] = e
	s.local[entryKey(e)] = struct{}{}
	cur := s.state.Load()
	next := buildSnapshot(cur.gen, append(cur.entries(), e), cur.machine)
	s.state.Store(next)
	return e, Event{Entry: e, Action: "stop", Everyone: next.everyone(e)}
}

// adopt puts stops in force that another program announced and this one has
// not read from the database, and with machine the team another program says
// this computer belongs to. It returns what became different.
func (s *Switch) adopt(es []Entry, machine *string) []Event {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	cur := s.state.Load()
	all := cur.entries()
	known := map[string]time.Time{}
	for _, e := range all {
		known[entryKey(e)] = e.ChangedAt
	}
	n, team := 0, cur.machine
	if machine != nil && Key(*machine) != Key(team) {
		// Leaving a stopped team would lift its stop; the database decides.
		if _, stopped := cur.teams[Key(team)]; team == "" || !stopped {
			team = *machine
			n++
		}
	}
	for _, e := range es {
		k := entryKey(e)
		if last, ok := s.rows[k]; ok && !last.Before(e.ChangedAt) {
			continue // the database knows better
		}
		if at, ok := known[k]; ok && !at.Before(e.ChangedAt) {
			continue
		}
		e.Active = true
		s.pending[k] = e
		all = append(all, e)
		n++
	}
	if n == 0 {
		return nil
	}
	return s.apply(buildSnapshot(cur.gen, all, team), true)
}

// settleAfter is how long the program that announced a stop has to store it
// before others do so for it.
const settleAfter = 2 * time.Second

// settle stores stops whose own program did not get to it.
func (s *Switch) settle(ctx context.Context) {
	s.stateMu.Lock()
	var late []Entry
	for _, e := range s.pending {
		if s.now().Sub(e.ChangedAt) >= settleAfter {
			late = append(late, e)
		}
	}
	s.stateMu.Unlock()
	if len(late) == 0 {
		return
	}
	s.dbMu.Lock()
	evs, _, _ := s.store(ctx, func(tx *sql.Tx) error {
		for _, e := range late {
			if err := record(ctx, tx, Request{Source: "recovered"}, e, "stop"); err != nil {
				return err
			}
		}
		return nil
	})
	s.dbMu.Unlock()
	s.broadcastAll(evs)
}

// store carries out change in a transaction, swaps in the new state and
// rings the doorbell. It returns what became different. The caller holds
// dbMu. sigErr reports a doorbell failure only.
func (s *Switch) store(ctx context.Context, change func(*sql.Tx) error) (evs []Event, sigErr, err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("record kill switch change: %w", err)
	}
	defer tx.Rollback()
	if err := change(tx); err != nil {
		return nil, nil, err
	}
	entries, machine, err := load(ctx, tx)
	if err != nil {
		return nil, nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, nil, fmt.Errorf("record kill switch change: %w", err)
	}
	evs = s.take(entries, machine)
	// The signal file is written after the commit: watchers re-read the
	// database when it changes.
	// Do not fsync the doorbell: the next stop must be able to ring at once.
	return evs, s.writeSignal(false), nil
}

// take makes what the database says the state, together with the stops it
// does not hold yet.
func (s *Switch) take(entries []Entry, machine string) []Event {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	s.rows = make(map[string]time.Time, len(entries))
	for _, e := range entries {
		k := entryKey(e)
		if e.ChangedAt.After(s.rows[k]) {
			s.rows[k] = e.ChangedAt
		}
	}
	all := append([]Entry(nil), entries...)
	for k, p := range s.pending {
		if at, ok := s.rows[k]; ok && !at.Before(p.ChangedAt) {
			delete(s.pending, k)
			delete(s.local, k)
			continue
		}
		all = append(all, p)
	}
	return s.apply(buildSnapshot(s.now().UnixNano(), all, machine), true)
}

// record writes one switch and its audit entry.
func record(ctx context.Context, tx *sql.Tx, r Request, e Entry, action string) error {
	now := e.ChangedAt
	// Another program may have stored an announced stop already, or somebody
	// may have resumed it since.
	if e.Active {
		var at string
		err := tx.QueryRowContext(ctx, `SELECT changed_at FROM guard_kill_switches WHERE scope=? AND target=?`, string(e.Scope), e.Target).Scan(&at)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("read kill switches: %w", err)
		}
		if t, perr := time.Parse(time.RFC3339Nano, at); err == nil && perr == nil && !t.Before(e.ChangedAt) {
			return nil
		}
	}
	// One switch may be stored under several spellings of its name. Only the
	// newest counts, so one resume lifts it.
	if err := dropSpellings(ctx, tx, e); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO guard_kill_switches(scope,target,active,hard,reason,actor,changed_at)
		VALUES(?,?,?,?,?,?,?) ON CONFLICT(scope,target) DO UPDATE SET active=excluded.active, hard=excluded.hard,
		reason=excluded.reason, actor=excluded.actor, changed_at=excluded.changed_at`,
		string(e.Scope), e.Target, boolInt(e.Active), boolInt(e.Hard), e.Reason, e.Actor, now.Format(tsFormat)); err != nil {
		return fmt.Errorf("record kill switch change: %w", err)
	}
	var prev string
	err := tx.QueryRowContext(ctx, `SELECT hash FROM guard_kill_audit ORDER BY id DESC LIMIT 1`).Scan(&prev)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("read kill switch audit: %w", err)
	}
	a := AuditEntry{Scope: e.Scope, Target: e.Target, Action: action, Hard: e.Hard, Reason: e.Reason, Actor: e.Actor, Source: r.Source, At: now, PrevHash: prev}
	a.Hash = auditHash(a)
	if _, err := tx.ExecContext(ctx, `INSERT INTO guard_kill_audit(scope,target,action,hard,reason,actor,source,at,prev_hash,hash) VALUES(?,?,?,?,?,?,?,?,?,?)`,
		string(a.Scope), a.Target, a.Action, boolInt(a.Hard), a.Reason, a.Actor, a.Source, now.Format(tsFormat), a.PrevHash, a.Hash); err != nil {
		return fmt.Errorf("record kill switch audit: %w", err)
	}
	return nil
}

// dropSpellings removes the rows of the same switch whose name is written
// differently ("Payments" and "payments"). The audit trail keeps them.
func dropSpellings(ctx context.Context, tx *sql.Tx, e Entry) error {
	rows, err := tx.QueryContext(ctx, `SELECT target FROM guard_kill_switches WHERE scope=? AND target<>?`, string(e.Scope), e.Target)
	if err != nil {
		return fmt.Errorf("read kill switches: %w", err)
	}
	defer rows.Close()
	var same []string
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			return fmt.Errorf("read kill switches: %w", err)
		}
		if Key(t) == Key(e.Target) {
			same = append(same, t)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("read kill switches: %w", err)
	}
	rows.Close()
	for _, t := range same {
		if _, err := tx.ExecContext(ctx, `DELETE FROM guard_kill_switches WHERE scope=? AND target=?`, string(e.Scope), t); err != nil {
			return fmt.Errorf("record kill switch change: %w", err)
		}
	}
	return nil
}

type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// load reads every switch and the team of this computer.
func load(ctx context.Context, q querier) ([]Entry, string, error) {
	es, err := loadEntries(ctx, q)
	if err != nil {
		return nil, "", err
	}
	rows, err := q.QueryContext(ctx, `SELECT team FROM guard_kill_machine WHERE id=1`)
	if err != nil {
		return nil, "", fmt.Errorf("read the team of this computer: %w", err)
	}
	defer rows.Close()
	var team string
	for rows.Next() {
		if err := rows.Scan(&team); err != nil {
			return nil, "", fmt.Errorf("read the team of this computer: %w", err)
		}
	}
	return es, team, rows.Err()
}

func loadEntries(ctx context.Context, q querier) ([]Entry, error) {
	rows, err := q.QueryContext(ctx, `SELECT scope,target,active,hard,reason,actor,changed_at FROM guard_kill_switches`)
	if err != nil {
		return nil, fmt.Errorf("read kill switches: %w", err)
	}
	defer rows.Close()
	var out []Entry
	for rows.Next() {
		var e Entry
		var scope, at string
		var active, hard int
		if err := rows.Scan(&scope, &e.Target, &active, &hard, &e.Reason, &e.Actor, &at); err != nil {
			return nil, fmt.Errorf("read kill switches: %w", err)
		}
		e.Scope, e.Active, e.Hard = Scope(scope), active == 1, hard == 1
		e.ChangedAt, _ = time.Parse(time.RFC3339Nano, at)
		out = append(out, e)
	}
	return out, rows.Err()
}

// Reload reads the state from the database. On error the cached state is
// kept and the error returned.
func (s *Switch) Reload(ctx context.Context) error {
	s.dbMu.Lock()
	evs, err := s.reload(ctx)
	s.dbMu.Unlock()
	s.broadcastAll(evs)
	return err
}

// reload reads the database and swaps in its state. The caller holds dbMu
// and broadcasts the returned events after releasing it.
func (s *Switch) reload(ctx context.Context) ([]Event, error) {
	es, machine, err := load(ctx, s.db)
	if err != nil {
		return nil, err
	}
	return s.take(es, machine), nil
}

// apply swaps in a new snapshot and returns the differences as events. The
// caller holds stateMu.
func (s *Switch) apply(next *snapshot, remote bool) []Event {
	prev := s.state.Swap(next)
	evs := diff(prev, next)
	for i := range evs {
		evs[i].Remote = remote
	}
	return evs
}

func (s *Switch) broadcastAll(evs []Event) {
	for _, ev := range evs {
		s.broadcast(ev)
	}
}

// entryKey says which switch an entry is about.
func entryKey(e Entry) string { return string(e.Scope) + "\x00" + Key(e.Target) }

// diff lists what changed from a to b. A computer that joins a stopped team
// is stopped at that moment, and resumed when it leaves the team.
func diff(a, b *snapshot) []Event {
	key := entryKey
	am, bm := map[string]Entry{}, map[string]Entry{}
	for _, e := range a.entries() {
		am[key(e)] = e
	}
	for _, e := range b.entries() {
		bm[key(e)] = e
	}
	var out []Event
	for k, e := range bm {
		switch old, ok := am[k]; {
		case !ok || old.ChangedAt != e.ChangedAt, b.everyone(e) && !a.everyone(e):
			out = append(out, Event{Entry: e, Action: "stop", Everyone: b.everyone(e)})
		case a.everyone(e) && !b.everyone(e):
			e.Active = false
			out = append(out, Event{Entry: e, Action: "resume", Everyone: true})
		}
	}
	for k, e := range am {
		if _, ok := bm[k]; !ok {
			e.Active = false
			out = append(out, Event{Entry: e, Action: "resume", Everyone: a.everyone(e)})
		}
	}
	sort.Slice(out, func(i, j int) bool { return key(out[i].Entry) < key(out[j].Entry) })
	return out
}

// Subscribe returns a channel of changes. Slow readers miss events rather
// than blocking the switch; call the returned function to unsubscribe.
func (s *Switch) Subscribe() (<-chan Event, func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := s.nextID
	s.nextID++
	ch := make(chan Event, 64)
	s.subs[id] = ch
	return ch, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if c, ok := s.subs[id]; ok {
			delete(s.subs, id)
			close(c)
		}
	}
}

func (s *Switch) broadcast(ev Event) {
	s.mu.Lock()
	for _, ch := range s.subs {
		select {
		case ch <- ev:
		default:
			if ev.Action == "stop" {
				// A stop must reach a listener. Drop one older event if the
				// buffer is full, then try again.
				select {
				case <-ch:
				default:
				}
				select {
				case ch <- ev:
				default:
				}
			}
		}
	}
	s.mu.Unlock()
	if s.onChange != nil {
		s.onChange(ev)
	}
}

// Audit returns the most recent changes, newest first.
func (s *Switch) Audit(ctx context.Context, limit int) ([]AuditEntry, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id,scope,target,action,hard,reason,actor,source,at,prev_hash,hash
		FROM guard_kill_audit ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("read kill switch audit: %w", err)
	}
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		var a AuditEntry
		var scope, at string
		var hard int
		if err := rows.Scan(&a.ID, &scope, &a.Target, &a.Action, &hard, &a.Reason, &a.Actor, &a.Source, &at, &a.PrevHash, &a.Hash); err != nil {
			return nil, fmt.Errorf("read kill switch audit: %w", err)
		}
		a.Scope, a.Hard = Scope(scope), hard == 1
		a.At, _ = time.Parse(time.RFC3339Nano, at)
		out = append(out, a)
	}
	return out, rows.Err()
}

// VerifyAudit recomputes the audit chain and returns the id of the first
// record that does not match (0 when the chain is intact).
func (s *Switch) VerifyAudit(ctx context.Context) (int64, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,scope,target,action,hard,reason,actor,source,at,prev_hash,hash FROM guard_kill_audit ORDER BY id`)
	if err != nil {
		return 0, fmt.Errorf("read kill switch audit: %w", err)
	}
	defer rows.Close()
	prev := ""
	for rows.Next() {
		var a AuditEntry
		var scope, at string
		var hard int
		if err := rows.Scan(&a.ID, &scope, &a.Target, &a.Action, &hard, &a.Reason, &a.Actor, &a.Source, &at, &a.PrevHash, &a.Hash); err != nil {
			return 0, err
		}
		a.Scope, a.Hard = Scope(scope), hard == 1
		a.At, _ = time.Parse(time.RFC3339Nano, at)
		if a.PrevHash != prev || auditHash(a) != a.Hash {
			return a.ID, nil
		}
		prev = a.Hash
	}
	return 0, rows.Err()
}

func auditHash(a AuditEntry) string {
	b, _ := json.Marshal(struct {
		Scope, Target, Action string
		Hard                  bool
		Reason, Actor, Source string
		At                    string
		Prev                  string
	}{string(a.Scope), a.Target, a.Action, a.Hard, a.Reason, a.Actor, a.Source, a.At.UTC().Format(tsFormat), a.PrevHash})
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func firstNonEmpty(a ...string) string {
	for _, s := range a {
		if s != "" {
			return s
		}
	}
	return ""
}
