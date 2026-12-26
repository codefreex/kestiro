// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/store"
)

// Event replay limits (docs/api/local-api.md section 5).
const (
	replayMaxEvents = 1000
	replayMaxAge    = 24 * time.Hour
	retentionEvents = 20000
)

// ---------------------------------------------------------------- package-level publish hook

var currentBus atomic.Pointer[Bus]

func setCurrentBus(b *Bus) { currentBus.Store(b) }

// Publish sends a runtime event to every open console. Engines and commands
// in this process call it (guard, runtime monitoring, approvals, the kill
// switch); it does nothing when no console server is running. Title and
// summary must use customer words; they are redacted before they are kept.
func Publish(ev RuntimeEvent) {
	if b := currentBus.Load(); b != nil {
		b.Publish(ev)
	}
}

// ---------------------------------------------------------------- bus

// Bus fans events out to stream subscribers and keeps them in the local
// database for /events and for replay after a reconnect.
type Bus struct {
	db  *store.DB
	now func() time.Time

	// pubMu serialises Publish from id to delivery, so subscribers get
	// events in id order. The stream drops an id at or below the last one it
	// sent (it was replayed already); out-of-order delivery would lose events.
	pubMu sync.Mutex

	mu     sync.Mutex
	subs   map[int]chan RuntimeEvent
	nextID int
	ulid   ulidGen
	writes int
}

func newBus(db *store.DB, now func() time.Time) *Bus {
	return &Bus{db: db, now: now, subs: map[int]chan RuntimeEvent{}}
}

// Publish stores ev (filling id and time) and delivers it. Slow subscribers
// miss live events rather than block the publisher; they catch up from the
// store on reconnect.
func (b *Bus) Publish(ev RuntimeEvent) RuntimeEvent {
	b.pubMu.Lock()
	defer b.pubMu.Unlock()
	b.mu.Lock()
	if ev.TS.IsZero() {
		ev.TS = b.now()
	}
	ev.TS = ev.TS.UTC()
	if ev.ID == "" {
		ev.ID = b.ulid.next(ev.TS)
	}
	if ev.ActorKind == "" {
		ev.ActorKind = "system"
	}
	if ev.Source == "" {
		ev.Source = "system"
	}
	ev.Title = redact.String(ev.Title)
	ev.Summary = redact.String(ev.Summary)
	b.writes++
	prune := b.writes%500 == 0
	b.mu.Unlock()

	if body, err := json.Marshal(ev); err == nil {
		_, _ = b.db.ExecContext(context.Background(), `INSERT OR IGNORE INTO api_events(id, ts, source, kind, actor_kind, agent_id, body) VALUES(?,?,?,?,?,?,?)`,
			ev.ID, ev.TS.Format(time.RFC3339Nano), ev.Source, ev.Kind, ev.ActorKind, ev.AgentID, string(body))
	}
	if prune {
		_, _ = b.db.ExecContext(context.Background(), `DELETE FROM api_events WHERE id NOT IN (SELECT id FROM api_events ORDER BY id DESC LIMIT ?)`, retentionEvents)
	}
	// Deliver after the insert: a stream that subscribed before this point
	// gets the event live, a later one finds it on replay. The sends happen
	// under b.mu (they never block), so unsubscribe and closeAll cannot close
	// a channel between taking it and sending on it: that send would panic.
	b.mu.Lock()
	for _, c := range b.subs {
		select {
		case c <- ev:
		default:
		}
	}
	b.mu.Unlock()
	return ev
}

func (b *Bus) subscribe() (int, <-chan RuntimeEvent) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.nextID++
	c := make(chan RuntimeEvent, 256)
	b.subs[b.nextID] = c
	return b.nextID, c
}

func (b *Bus) unsubscribe(id int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if c, ok := b.subs[id]; ok {
		delete(b.subs, id)
		close(c)
	}
}

func (b *Bus) closeAll() {
	b.mu.Lock()
	defer b.mu.Unlock()
	for id, c := range b.subs {
		delete(b.subs, id)
		close(c)
	}
}

// eventFilter selects stored events.
type eventFilter struct {
	Sources []string
	Kind    string // exact, or a prefix ending in "."
	Agent   string
	Actor   string
	Since   time.Time
	AfterID string // strictly after this id (replay)
}

func (f eventFilter) match(ev RuntimeEvent) bool {
	if len(f.Sources) > 0 {
		ok := false
		for _, s := range f.Sources {
			if s == ev.Source {
				ok = true
			}
		}
		if !ok {
			return false
		}
	}
	if f.Kind != "" {
		if strings.HasSuffix(f.Kind, ".") {
			if !strings.HasPrefix(ev.Kind, f.Kind) {
				return false
			}
		} else if ev.Kind != f.Kind {
			return false
		}
	}
	if f.Agent != "" && ev.AgentID != f.Agent {
		return false
	}
	if f.Actor != "" && ev.ActorKind != f.Actor {
		return false
	}
	if !f.Since.IsZero() && ev.TS.Before(f.Since) {
		return false
	}
	return true
}

// query returns stored events, newest first (or oldest first when asc).
func (b *Bus) query(ctx context.Context, f eventFilter, asc bool, max int) ([]RuntimeEvent, error) {
	q := `SELECT body FROM api_events WHERE 1=1`
	var args []any
	if f.AfterID != "" {
		q += ` AND id > ?`
		args = append(args, f.AfterID)
	}
	if !f.Since.IsZero() {
		q += ` AND ts >= ?`
		args = append(args, f.Since.UTC().Format(time.RFC3339Nano))
	}
	if asc {
		q += ` ORDER BY id ASC`
	} else {
		q += ` ORDER BY id DESC`
	}
	rows, err := b.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RuntimeEvent{}
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var ev RuntimeEvent
		if json.Unmarshal([]byte(raw), &ev) != nil || !f.match(ev) {
			continue
		}
		out = append(out, ev)
		if max > 0 && len(out) >= max {
			break
		}
	}
	return out, rows.Err()
}

// ---------------------------------------------------------------- handlers

func parseEventFilter(r *http.Request) (eventFilter, *Problem) {
	q := r.URL.Query()
	f := eventFilter{Sources: q["source"], Kind: q.Get("kind"), Agent: q.Get("agent"), Actor: q.Get("actor")}
	for _, s := range f.Sources {
		if !validEventSource[s] {
			return f, invalidField("source", fmt.Sprintf("%q is not an event source.", s))
		}
	}
	if f.Actor != "" && !validActorKind[f.Actor] {
		return f, invalidField("actor", "actor must be agent, human, kestiro, system or unknown.")
	}
	if v := q.Get("since"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			return f, invalidField("since", "since must be a date and time such as 2026-12-20T10:00:00Z.")
		}
		f.Since = t
	}
	return f, nil
}

var validEventSource = map[string]bool{"guard": true, "scan": true, "fix": true, "approval": true, "recovery": true, "asset": true,
	"sensor": true, "sdk": true, "proxy": true, "log": true, "uptime": true, "system": true}

var validActorKind = map[string]bool{"agent": true, "human": true, "kestiro": true, "system": true, "unknown": true}

// GET /events
func (s *Server) hListEvents(w http.ResponseWriter, r *http.Request) {
	f, p := parseEventFilter(r)
	if p != nil {
		writeProblem(w, r, p)
		return
	}
	evs, err := s.bus.query(r.Context(), f, false, 0)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	listPage(w, r, evs, true)
}

// GET /events/stream
func (s *Server) hStream(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		writeProblem(w, r, problemf("internal", "The event stream is not supported by this connection."))
		return
	}
	f, p := parseEventFilter(r)
	if p != nil {
		writeProblem(w, r, p)
		return
	}
	last := r.Header.Get("Last-Event-ID")
	if last == "" {
		last = r.URL.Query().Get("last_event_id")
	}
	subID, ch := s.bus.subscribe()
	defer s.bus.unsubscribe(subID)

	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("Connection", "keep-alive")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	fmt.Fprint(w, "retry: 3000\n\n")
	fl.Flush()

	sent := ""
	send := func(ev RuntimeEvent) bool {
		if !f.match(ev) {
			return true
		}
		if sent != "" && ev.ID <= sent {
			return true // already delivered during replay
		}
		b, err := json.Marshal(ev)
		if err != nil {
			return true
		}
		if _, err := fmt.Fprintf(w, "id: %s\ndata: %s\n\n", ev.ID, b); err != nil {
			return false
		}
		fl.Flush()
		sent = ev.ID
		return true
	}

	if last != "" {
		missed, err := s.bus.query(r.Context(), eventFilter{AfterID: last}, true, replayMaxEvents+1)
		gap := err != nil || len(missed) > replayMaxEvents || ulidTime(last).Before(s.now().Add(-replayMaxAge))
		if gap {
			ev := RuntimeEvent{ID: s.bus.ulidNow(), TS: s.now(), Source: "system", Kind: "stream.gap", ActorKind: "system",
				Title: "Some updates were missed while the console was away; lists are being refreshed."}
			b, _ := json.Marshal(ev)
			fmt.Fprintf(w, "id: %s\ndata: %s\n\n", ev.ID, b)
			fl.Flush()
			sent = ev.ID
		} else {
			for _, ev := range missed {
				if !send(ev) {
					return
				}
			}
		}
	}

	ping := time.NewTicker(s.o.PingInterval)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case ev, ok := <-ch:
			if !ok {
				return
			}
			if !send(ev) {
				return
			}
		case <-ping.C:
			if _, err := fmt.Fprint(w, ": ping\n\n"); err != nil {
				return
			}
			fl.Flush()
		}
	}
}

// ---------------------------------------------------------------- ULIDs

const crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// ulidGen makes monotonic ULIDs: within one millisecond the random part is
// incremented, so ids always sort in publish order.
type ulidGen struct {
	lastMS uint64
	hi     uint16
	lo     uint64
}

func (g *ulidGen) next(t time.Time) string {
	ms := uint64(t.UnixMilli())
	if ms <= g.lastMS {
		ms = g.lastMS
		g.lo++
		if g.lo == 0 {
			g.hi++
		}
	} else {
		var b [10]byte
		_, _ = rand.Read(b[:])
		g.hi = binary.BigEndian.Uint16(b[:2])
		g.lo = binary.BigEndian.Uint64(b[2:])
		g.lastMS = ms
	}
	var raw [16]byte
	raw[0] = byte(ms >> 40)
	raw[1] = byte(ms >> 32)
	raw[2] = byte(ms >> 24)
	raw[3] = byte(ms >> 16)
	raw[4] = byte(ms >> 8)
	raw[5] = byte(ms)
	binary.BigEndian.PutUint16(raw[6:8], g.hi)
	binary.BigEndian.PutUint64(raw[8:], g.lo)
	return encodeULID(raw)
}

func (b *Bus) ulidNow() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.ulid.next(b.now())
}

func encodeULID(raw [16]byte) string {
	// 128 bits -> 26 base32 characters (the first carries 3 bits).
	var out [26]byte
	var acc uint64
	bits := 0
	idx := 25
	for i := 15; i >= 0; i-- {
		acc |= uint64(raw[i]) << bits
		bits += 8
		for bits >= 5 && idx >= 0 {
			out[idx] = crockford[acc&31]
			acc >>= 5
			bits -= 5
			idx--
		}
	}
	for idx >= 0 {
		out[idx] = crockford[acc&31]
		acc >>= 5
		idx--
	}
	return string(out[:])
}

// ulidTime reads the time part of a ULID; zero time when it is not one.
func ulidTime(id string) time.Time {
	if len(id) != 26 {
		return time.Time{}
	}
	var ms uint64
	for i := 0; i < 10; i++ {
		v := strings.IndexByte(crockford, id[i])
		if v < 0 {
			return time.Time{}
		}
		ms = ms<<5 | uint64(v)
	}
	return time.UnixMilli(int64(ms)).UTC()
}
