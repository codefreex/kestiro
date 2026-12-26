// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package shield

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/redact"
)

// Event sources.
const (
	SourceProxy  = "proxy"
	SourceApp    = "app"
	SourceSensor = "sensor"
	SourceLog    = "log"
)

// Event actions.
const (
	// ActionBlocked: the request was refused.
	ActionBlocked = "blocked"
	// ActionLogged: monitor mode; the request went through and was recorded.
	ActionLogged = "logged"
	// ActionAlert: a detection from host activity or logs (nothing to block).
	ActionAlert = "alert"
)

// ActionLabel is the customer-facing word for an action.
func ActionLabel(a string) string {
	switch a {
	case ActionBlocked:
		return "Blocked"
	case ActionLogged:
		return "Recorded (monitor mode)"
	case ActionAlert:
		return "Alert"
	}
	return a
}

// Event is one stored detection.
type Event struct {
	ID         int64          `json:"id"`
	UID        string         `json:"uid"`
	At         time.Time      `json:"at"`
	Source     string         `json:"source"`
	Category   Category       `json:"category"`
	RuleID     string         `json:"rule_id"`
	Title      string         `json:"title"`
	Severity   core.Severity  `json:"severity"`
	Action     string         `json:"action"`
	Mode       Mode           `json:"mode,omitempty"`
	Method     string         `json:"method,omitempty"`
	Host       string         `json:"host,omitempty"`
	Path       string         `json:"path,omitempty"`
	Location   string         `json:"location,omitempty"`
	Param      string         `json:"param,omitempty"`
	Sample     string         `json:"sample,omitempty"`
	ClientIP   string         `json:"client_ip,omitempty"`
	UserAgent  string         `json:"user_agent,omitempty"`
	ActorKind  string         `json:"actor_kind"`
	AgentID    string         `json:"agent_id,omitempty"`
	RequestID  string         `json:"request_id,omitempty"`
	TempRuleID string         `json:"temp_rule_id,omitempty"`
	FindingRef string         `json:"finding,omitempty"`
	Detail     map[string]any `json:"detail,omitempty"`
}

// sample makes a matched fragment safe to store and show: secrets masked,
// control characters escaped, length capped.
func sample(s string) string {
	s = redact.String(s)
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n >= 200 {
			b.WriteString("...")
			break
		}
		switch {
		case r == utf8.RuneError:
			b.WriteString(`\ufffd`)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, `\x%02x`, r)
		default:
			b.WriteRune(r)
		}
		n++
	}
	return b.String()
}

func clip(s string, n int) string {
	s = redact.String(s)
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}

// cutRunes shortens s to at most n bytes (ending in "...") without cutting
// a character in half.
func cutRunes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n - 3
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}

// EventStore keeps events in the local database.
type EventStore struct {
	DB  *sql.DB
	Now func() time.Time
}

func (s *EventStore) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

const eventCols = `id, uid, at, source, category, rule_id, title, severity, action, mode, method, host, path,
	location, param, sample, client_ip, user_agent, actor_kind, agent_id, request_id, temp_rule_id, finding_ref, detail`

// prepare fills defaults and masks free text before storage.
func (s *EventStore) prepare(e *Event) {
	if e.UID == "" {
		e.UID = core.NewID("evt")
	}
	if e.At.IsZero() {
		e.At = s.now()
	}
	if e.ActorKind == "" {
		e.ActorKind = "unknown"
	}
	e.Title = clip(e.Title, 300)
	e.Path = clip(e.Path, 1000)
	e.Host = clip(e.Host, 255)
	e.Param = clip(e.Param, 200)
	e.Sample = sample(e.Sample)
	e.UserAgent = clip(e.UserAgent, 300)
}

// Insert stores one event and returns it with its ID.
func (s *EventStore) Insert(ctx context.Context, e Event) (Event, error) {
	s.prepare(&e)
	detail := "{}"
	if len(e.Detail) > 0 {
		b, err := json.Marshal(e.Detail)
		if err == nil {
			detail = redact.String(string(b))
		}
	}
	res, err := s.DB.ExecContext(ctx, `INSERT INTO shield_events(uid, at, source, category, rule_id, title, severity,
		action, mode, method, host, path, location, param, sample, client_ip, user_agent, actor_kind, agent_id,
		request_id, temp_rule_id, finding_ref, detail) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		e.UID, e.At.UTC().Format(time.RFC3339Nano), e.Source, string(e.Category), e.RuleID, e.Title,
		string(e.Severity), e.Action, string(e.Mode), e.Method, e.Host, e.Path, e.Location, e.Param, e.Sample,
		e.ClientIP, e.UserAgent, e.ActorKind, e.AgentID, e.RequestID, e.TempRuleID, e.FindingRef, detail)
	if err != nil {
		return e, fmt.Errorf("save event: %w", err)
	}
	e.ID, _ = res.LastInsertId()
	return e, nil
}

func scanEvent(r interface{ Scan(...any) error }) (Event, error) {
	var e Event
	var at, cat, sev, mode, detail string
	if err := r.Scan(&e.ID, &e.UID, &at, &e.Source, &cat, &e.RuleID, &e.Title, &sev, &e.Action, &mode,
		&e.Method, &e.Host, &e.Path, &e.Location, &e.Param, &e.Sample, &e.ClientIP, &e.UserAgent, &e.ActorKind,
		&e.AgentID, &e.RequestID, &e.TempRuleID, &e.FindingRef, &detail); err != nil {
		return e, err
	}
	e.At, _ = time.Parse(time.RFC3339Nano, at)
	e.Category, e.Severity, e.Mode = Category(cat), core.Severity(sev), Mode(mode)
	if detail != "" && detail != "{}" {
		_ = json.Unmarshal([]byte(detail), &e.Detail)
	}
	return e, nil
}

// EventFilter selects events. Zero fields match everything.
type EventFilter struct {
	AfterID  int64
	Since    time.Time
	Category Category
	Action   string
	Source   string
	RuleID   string
	Limit    int
	// Oldest returns oldest first (used for following); default newest first.
	Oldest bool
}

// List returns events matching f.
func (s *EventStore) List(ctx context.Context, f EventFilter) ([]Event, error) {
	var where []string
	var args []any
	if f.AfterID > 0 {
		where, args = append(where, "id > ?"), append(args, f.AfterID)
	}
	if !f.Since.IsZero() {
		where, args = append(where, "at >= ?"), append(args, f.Since.UTC().Format(time.RFC3339Nano))
	}
	if f.Category != "" {
		where, args = append(where, "category = ?"), append(args, string(f.Category))
	}
	if f.Action != "" {
		where, args = append(where, "action = ?"), append(args, f.Action)
	}
	if f.Source != "" {
		where, args = append(where, "source = ?"), append(args, f.Source)
	}
	if f.RuleID != "" {
		where, args = append(where, "rule_id = ?"), append(args, f.RuleID)
	}
	q := `SELECT ` + eventCols + ` FROM shield_events`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	if f.Oldest {
		q += " ORDER BY id ASC"
	} else {
		q += " ORDER BY id DESC"
	}
	limit := f.Limit
	if limit <= 0 || limit > 10000 {
		limit = 100
	}
	q += " LIMIT " + strconv.Itoa(limit)
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("list events: %w", err)
	}
	defer rows.Close()
	var out []Event
	for rows.Next() {
		e, err := scanEvent(rows)
		if err != nil {
			return nil, fmt.Errorf("read event: %w", err)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// LastID returns the newest event ID (0 when there are none).
func (s *EventStore) LastID(ctx context.Context) (int64, error) {
	var id sql.NullInt64
	if err := s.DB.QueryRowContext(ctx, `SELECT MAX(id) FROM shield_events`).Scan(&id); err != nil {
		return 0, fmt.Errorf("read events: %w", err)
	}
	return id.Int64, nil
}

// Follow calls fn for every event stored after afterID, oldest first, and
// keeps polling until ctx ends or fn returns an error. It works across
// processes because it reads the database.
func (s *EventStore) Follow(ctx context.Context, afterID int64, every time.Duration, f EventFilter, fn func(Event) error) error {
	if every <= 0 {
		every = time.Second
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if ctx.Err() != nil {
			return nil // stopped (Ctrl+C) while catching up on a burst
		}
		f.AfterID, f.Oldest, f.Limit = afterID, true, 500
		evs, err := s.List(ctx, f)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		for _, e := range evs {
			if err := fn(e); err != nil {
				return err
			}
			afterID = e.ID
		}
		if len(evs) == 500 {
			continue
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// Prune deletes events older than before and returns how many went.
func (s *EventStore) Prune(ctx context.Context, before time.Time) (int64, error) {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM shield_events WHERE at < ?`, before.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return 0, fmt.Errorf("prune events: %w", err)
	}
	return res.RowsAffected()
}

// Count is one row of Summary.
type Count struct {
	Category Category `json:"category"`
	Action   string   `json:"action"`
	N        int64    `json:"count"`
}

// Summary counts events since t by category and action.
func (s *EventStore) Summary(ctx context.Context, since time.Time) ([]Count, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT category, action, COUNT(*) FROM shield_events WHERE at >= ?
		GROUP BY category, action ORDER BY COUNT(*) DESC`, since.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return nil, fmt.Errorf("summarise events: %w", err)
	}
	defer rows.Close()
	var out []Count
	for rows.Next() {
		var c Count
		var cat string
		if err := rows.Scan(&cat, &c.Action, &c.N); err != nil {
			return nil, err
		}
		c.Category = Category(cat)
		out = append(out, c)
	}
	return out, rows.Err()
}

// ---------------------------------------------------------------------------
// Asynchronous recording

// Sink receives events from the proxy and sensors.
type Sink interface {
	Record(e Event)
}

// Recorder writes events to the store from a background goroutine so the
// request path never waits on the disk. When the queue is full, events are
// dropped and counted (Dropped) rather than slowing traffic down.
type Recorder struct {
	store   *EventStore
	ch      chan Event
	done    chan struct{}
	dropped atomic.Int64
	written atomic.Int64
	after   func(Event)
	once    sync.Once
}

// NewRecorder starts a recorder. after, when set, is called with each
// stored event (with its ID) from the writer goroutine.
func NewRecorder(st *EventStore, buffer int, after func(Event)) *Recorder {
	if buffer <= 0 {
		buffer = 4096
	}
	r := &Recorder{store: st, ch: make(chan Event, buffer), done: make(chan struct{}), after: after}
	go r.loop()
	return r
}

func (r *Recorder) loop() {
	defer close(r.done)
	for e := range r.ch {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		stored, err := r.store.Insert(ctx, e)
		cancel()
		if err != nil {
			r.dropped.Add(1)
			continue
		}
		r.written.Add(1)
		if r.after != nil {
			r.after(stored)
		}
	}
}

// Record queues an event without blocking.
func (r *Recorder) Record(e Event) {
	defer func() { _ = recover() }() // Record after Close is a no-op
	select {
	case r.ch <- e:
	default:
		r.dropped.Add(1)
	}
}

// Dropped returns how many events could not be stored.
func (r *Recorder) Dropped() int64 { return r.dropped.Load() }

// Written returns how many events were stored.
func (r *Recorder) Written() int64 { return r.written.Load() }

// Close stops accepting events and waits until the queue is written.
func (r *Recorder) Close() {
	r.once.Do(func() {
		close(r.ch)
		<-r.done
	})
}

// SinkFunc adapts a function to Sink.
type SinkFunc func(Event)

// Record implements Sink.
func (f SinkFunc) Record(e Event) { f(e) }

// ---------------------------------------------------------------------------
// Server-sent events

// StreamHandler streams stored events as server-sent events (text/event-stream).
// It reads the database, so it shows events from every proxy and sensor
// sharing it. Clients may resume with the Last-Event-ID header or ?after=ID;
// ?category= and ?action= filter.
func StreamHandler(st *EventStore, every time.Duration) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			http.Error(w, "use GET", http.StatusMethodNotAllowed)
			return
		}
		fl, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming is not supported here", http.StatusInternalServerError)
			return
		}
		var after int64
		if v := r.Header.Get("Last-Event-ID"); v != "" {
			after, _ = strconv.ParseInt(v, 10, 64)
		} else if v := r.URL.Query().Get("after"); v != "" {
			after, _ = strconv.ParseInt(v, 10, 64)
		} else {
			after, _ = st.LastID(r.Context())
		}
		f := EventFilter{Category: Category(r.URL.Query().Get("category")), Action: r.URL.Query().Get("action")}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Accel-Buffering", "no")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, ": connected\n\n")
		fl.Flush()
		if every <= 0 {
			every = time.Second
		}
		ctx := r.Context()
		poll := time.NewTicker(every)
		defer poll.Stop()
		lastWrite := time.Now()
		for {
			f.AfterID, f.Oldest, f.Limit = after, true, 500
			evs, err := st.List(ctx, f)
			if err != nil {
				return
			}
			for _, e := range evs {
				b, err := json.Marshal(e)
				if err != nil {
					continue
				}
				if _, err := fmt.Fprintf(w, "id: %d\nevent: detection\ndata: %s\n\n", e.ID, b); err != nil {
					return
				}
				after = e.ID
				lastWrite = time.Now()
			}
			if len(evs) == 0 && time.Since(lastWrite) > 15*time.Second {
				if _, err := fmt.Fprint(w, ": keep-alive\n\n"); err != nil {
					return
				}
				lastWrite = time.Now()
			}
			fl.Flush()
			if len(evs) == 500 {
				continue
			}
			select {
			case <-ctx.Done():
				return
			case <-poll.C:
			}
		}
	})
}
