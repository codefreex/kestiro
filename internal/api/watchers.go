// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/guard/policy"
	"github.com/codefreex/kestiro/pkg/guard/recorder"
	"github.com/codefreex/kestiro/pkg/shield"
)

// Engines that run in other processes (Guard gateways, coding-agent hooks,
// runtime monitoring) write to the shared local database. These watchers
// turn what they record into stream events, so an open console sees a
// block within a second or two without any change to those engines.

// watchGuard announces what Guard decides in other processes: each call it
// refused, held or quarantined as its own event, and the calls it let
// through as one "guard.checked" event per agent session and burst of work,
// so Recent activity shows that Guard is checking without one row per call.
// It looks at every open session (a gateway can run for days with one
// session), plus sessions that started or ended in the last day. seen is
// where recordMissedGuard left each session.
func (s *Server) watchGuard(ctx context.Context, every time.Duration, seen map[string]int64) {
	if seen == nil {
		seen = map[string]int64{}
	}
	quiet, most := 30*every, 300*every
	pending := map[string]*checkedBatch{}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		heads, err := s.guardHeads(ctx)
		if err == nil {
			live := map[string]bool{}
			for id, head := range heads {
				live[id] = true
				last := seen[id]
				if head <= last {
					continue
				}
				ss, err := s.rec.Session(ctx, id)
				if err != nil {
					continue
				}
				recs, err := s.rec.Records(ctx, id)
				if err != nil {
					continue
				}
				seen[id] = head
				for _, rc := range recs {
					if rc.Seq <= last || rc.Kind != recorder.KindCall {
						continue
					}
					if s.publishCall(ss, rc) {
						continue
					}
					b := pending[id]
					if b == nil {
						b = &checkedBatch{session: ss, firstAt: s.now()}
						pending[id] = b
					}
					b.add(rc, s.now())
				}
			}
			for id := range seen {
				if !live[id] {
					delete(seen, id)
				}
			}
		}
		now := s.now()
		for id, b := range pending {
			if now.Sub(b.lastAt) >= quiet || now.Sub(b.firstAt) >= most {
				s.publishChecked(b)
				delete(pending, id)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// checkedBatch is the calls Guard let through in one agent session since the
// last guard.checked event.
type checkedBatch struct {
	session             recorder.Session
	allowed, approved   int
	wouldBlock          int
	fromSeq, throughSeq int64
	at                  time.Time // the newest call
	firstAt, lastAt     time.Time // when the watcher saw the first and newest call
}

func (b *checkedBatch) add(rc recorder.Record, seenAt time.Time) {
	switch callDecision(rc) {
	case "approved":
		b.approved++
	case "allowed":
		b.allowed++
		switch policy.Action(rc.WouldBe) {
		case policy.Deny, policy.RequireApproval, policy.Quarantine:
			b.wouldBlock++ // monitor mode: let through, but enforce would have stopped it
		}
	default:
		return // waiting for a person: counted once it is decided
	}
	if b.fromSeq == 0 || rc.Seq < b.fromSeq {
		b.fromSeq = rc.Seq
	}
	if rc.Seq > b.throughSeq {
		b.throughSeq = rc.Seq
	}
	if rc.Time.After(b.at) {
		b.at = rc.Time
	}
	b.lastAt = seenAt
}

// publishChecked records one guard.checked event for a batch.
func (s *Server) publishChecked(b *checkedBatch) {
	n := b.allowed + b.approved
	if n == 0 {
		return
	}
	agent := firstNonEmpty(b.session.Agent, "an agent")
	title := "Guard checked and allowed " + countWord(n, "action", "actions") + " from " + agent
	var parts []string
	if b.allowed > 0 {
		parts = append(parts, itoa(b.allowed)+" allowed")
	}
	if b.approved > 0 {
		parts = append(parts, itoa(b.approved)+" approved by a person")
	}
	summary := strings.Join(parts, ", ") + "."
	if b.wouldBlock > 0 {
		summary += " " + countWord(b.wouldBlock, "action", "actions") + " would have been blocked in enforce mode; Guard is only watching this agent."
	}
	s.bus.Publish(RuntimeEvent{TS: b.at, Source: "guard", Kind: "guard.checked", ActorKind: "agent", ActorName: b.session.Agent, AgentID: b.session.Agent,
		Title: title, Summary: summary, Subject: &SubjectRef{Type: "guard_session", ID: b.session.ID, Label: agent + " session"},
		Payload: map[string]any{"allowed": b.allowed, "approved": b.approved, "would_block": b.wouldBlock, "from_seq": b.fromSeq, "through_seq": b.throughSeq}})
}

func countWord(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return itoa(n) + " " + many
}

// recordMissedGuard records what Guard decided while no console was open:
// for each session worth watching, the calls after the last event already
// recorded for it. It returns where each session now stands, for
// watchGuard to carry on from. Events that were already recorded (by an
// earlier console) are not recorded again.
func (s *Server) recordMissedGuard(ctx context.Context) map[string]int64 {
	seen := map[string]int64{}
	heads, err := s.guardHeads(ctx)
	if err != nil {
		return seen
	}
	ids := make([]string, 0, len(heads))
	for id := range heads {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		checkedThrough, blocks := s.guardPublished(ctx, id)
		ss, err := s.rec.Session(ctx, id)
		if err != nil {
			continue
		}
		recs, err := s.rec.Records(ctx, id)
		if err != nil {
			continue
		}
		b := &checkedBatch{session: ss}
		for _, rc := range recs {
			if rc.Kind != recorder.KindCall {
				continue
			}
			if blocked(callDecision(rc)) {
				if !blocks[rc.Seq] {
					s.publishCall(ss, rc)
				}
				continue
			}
			if rc.Seq > checkedThrough {
				b.add(rc, s.now())
			}
		}
		s.publishChecked(b)
		seen[id] = heads[id]
	}
	return seen
}

// guardPublished reads what was already recorded for a session: the last
// call covered by a guard.checked event, and the calls announced one by one.
func (s *Server) guardPublished(ctx context.Context, sessionID string) (int64, map[int64]bool) {
	blocks := map[int64]bool{}
	var through int64
	rows, err := s.o.DB.QueryContext(ctx, `SELECT kind, body FROM api_events WHERE source = 'guard' AND json_extract(body, '$.subject.id') = ?`, sessionID)
	if err != nil {
		return through, blocks
	}
	defer rows.Close()
	for rows.Next() {
		var kind, body string
		if rows.Scan(&kind, &body) != nil {
			continue
		}
		var ev RuntimeEvent
		if json.Unmarshal([]byte(body), &ev) != nil {
			continue
		}
		num := func(k string) int64 {
			if v, ok := ev.Payload[k].(float64); ok {
				return int64(v)
			}
			return 0
		}
		if kind == "guard.checked" {
			if v := num("through_seq"); v > through {
				through = v
			}
			continue
		}
		if v := num("seq"); v > 0 {
			blocks[v] = true
		}
	}
	return through, blocks
}

func blocked(decision string) bool {
	switch decision {
	case "denied", "stopped", "quarantined", "denied_by_person", "timed_out":
		return true
	}
	return false
}

// guardHeads returns the newest record number of each session worth
// watching: open ones, and ones that started or ended in the last day.
func (s *Server) guardHeads(ctx context.Context) (map[string]int64, error) {
	since := s.now().Add(-24 * time.Hour).UTC().Format(guardTimeFormat)
	rows, err := s.o.DB.QueryContext(ctx, `SELECT id, head_seq FROM guard_sessions
		WHERE ended_at IS NULL OR started_at >= ? OR ended_at >= ?`, since, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var id string
		var head int64
		if err := rows.Scan(&id, &head); err != nil {
			return nil, err
		}
		out[id] = head
	}
	return out, rows.Err()
}

// guardTimeFormat is how the Guard recorder writes times (fixed width, so
// text comparison orders them).
const guardTimeFormat = "2006-01-02T15:04:05.000000000Z"

// publishCall announces a call Guard refused, held or quarantined, and
// reports whether it did (calls let through are batched by watchGuard).
func (s *Server) publishCall(ss recorder.Session, rc recorder.Record) bool {
	d := callDecision(rc)
	agent := firstNonEmpty(ss.Agent, "An agent")
	tool := firstNonEmpty(rc.Tool, "a tool")
	var kind, title, sev string
	switch d {
	case "denied":
		kind, title, sev = "guard.blocked", "Guard blocked "+agent+" from calling "+tool, "high"
	case "stopped":
		kind, title, sev = "guard.blocked", "Guard refused "+tool+" from "+agent+": agents are stopped", "high"
	case "quarantined":
		kind, title, sev = "guard.quarantined", "Guard withheld the result of "+tool+" from "+agent, "medium"
	case "denied_by_person", "timed_out":
		kind, title, sev = "guard.denied", "A person did not approve "+tool+" for "+agent, "medium"
	default:
		return false // allowed and approved calls are batched into guard.checked
	}
	s.bus.Publish(RuntimeEvent{TS: rc.Time, Source: "guard", Kind: kind, Severity: sev, ActorKind: "agent", ActorName: ss.Agent, AgentID: ss.Agent,
		Title: title, Summary: rc.Reason, Subject: &SubjectRef{Type: "guard_session", ID: ss.ID, Label: agent + " session"},
		Payload: map[string]any{"tool": rc.Tool, "rule_id": rc.RuleID, "seq": rc.Seq}})
	return true
}

// watchRuntime follows runtime monitoring events (requests blocked or
// recorded at the edge, host alerts).
func (s *Server) watchRuntime(ctx context.Context, every time.Duration) {
	st := &shield.EventStore{DB: s.o.DB.DB}
	after, err := st.LastID(ctx)
	if err != nil {
		after = 0
	}
	_ = st.Follow(ctx, after, every, shield.EventFilter{}, func(e shield.Event) error {
		src := "sensor"
		switch strings.ToLower(e.Source) {
		case "proxy", "middleware", "gateway":
			src = "proxy"
		case "sdk", shield.SourceApp:
			src = "sdk"
		case "log", "logs":
			src = "log"
		}
		actor := e.ActorKind
		if !validActorKind[actor] {
			actor = "unknown"
		}
		ev := RuntimeEvent{TS: e.At, Source: src, Kind: "runtime." + e.Action, Severity: string(e.Severity), ActorKind: actor, AgentID: e.AgentID,
			Title: e.Title, Summary: shield.ActionLabel(e.Action), Payload: map[string]any{"event_id": e.UID, "rule_id": e.RuleID, "path": e.Path, "method": e.Method}}
		if e.TempRuleID != "" {
			ev.Payload["block_rule_id"] = e.TempRuleID
		}
		addRuntimeDetail(&ev, e)
		s.bus.Publish(ev)
		return nil
	})
}
