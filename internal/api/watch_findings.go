// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
)

// Findings and scans change from the terminal too (kestiro scan, kestiro
// findings update, kestiro verify). watchFindings announces those changes on
// the event stream, so an open console updates without a reload.
//
// The console's own changes are announced by their handlers. A change is
// only looked at once it is settleDelay old, and it is skipped when the
// console announced the same kind of change a moment around it, so the
// activity list does not show it twice.

const (
	settleDelay = 1500 * time.Millisecond
	ownWindow   = 3 * time.Second
)

// watchedEvents remembers the events watchFindings published itself, so they
// are never mistaken for the console's own announcements.
type watchedEvents struct {
	mu  sync.Mutex
	ids map[string]bool
}

func (w *watchedEvents) add(id string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.ids == nil || len(w.ids) > 1000 {
		w.ids = map[string]bool{}
	}
	w.ids[id] = true
}

func (w *watchedEvents) has(id string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.ids[id]
}

// findingsMark is where watchFindings starts: changes before it (made before
// the console started) are not news. It is read before the watcher starts,
// so nothing made after New returns is missed.
type findingsMark struct {
	event int64
	scan  string
}

func (s *Server) findingsStart(ctx context.Context) findingsMark {
	m := findingsMark{scan: s.now().UTC().Format(guardTimeFormat)}
	_ = s.o.DB.QueryRowContext(ctx, `SELECT COALESCE(MAX(id), 0) FROM finding_events`).Scan(&m.event)
	return m
}

func (s *Server) watchFindings(ctx context.Context, every time.Duration, start findingsMark) {
	lastEvent, lastScan := start.event, start.scan
	mine := &watchedEvents{}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		cutoff := s.now().Add(-settleDelay)
		lastEvent = s.announceFindingChanges(ctx, lastEvent, cutoff, mine)
		lastScan = s.announceScans(ctx, lastScan, cutoff, mine)
	}
}

// consoleAnnounced reports whether this server published an event whose kind
// starts with prefix within ownWindow of at (not counting the watcher's own)
// about subject. Status changes list each finding with its new status in the
// payload ("finding_status"); with status set, only an event that moved
// subject to that status counts, so a terminal change right after a console
// change of the same finding is still announced. Other events match on
// their subject.
func (s *Server) consoleAnnounced(ctx context.Context, prefix, subject, status string, at time.Time, mine *watchedEvents) bool {
	rows, err := s.o.DB.QueryContext(ctx, `SELECT id, body FROM api_events WHERE kind LIKE ? ORDER BY id DESC LIMIT 200`, prefix+"%")
	if err != nil {
		return false
	}
	defer rows.Close()
	for rows.Next() {
		var id, body string
		if rows.Scan(&id, &body) != nil || mine.has(id) {
			continue
		}
		var ev RuntimeEvent
		if json.Unmarshal([]byte(body), &ev) != nil {
			continue
		}
		if d := ev.TS.Sub(at); d <= -ownWindow || d >= ownWindow {
			continue
		}
		if changed, ok := ev.Payload["finding_status"].(map[string]any); ok {
			if to, ok := changed[subject]; ok && (status == "" || to == status) {
				return true
			}
			continue
		}
		if ev.Subject != nil && ev.Subject.ID == subject {
			return true
		}
	}
	return false
}

type findingChange struct {
	id       int64
	uid      string
	at       time.Time
	actor    string
	kind     string
	to       string
	scanID   string
	seq      int64
	title    string
	severity string
}

// announceFindingChanges publishes status and proof-label changes made
// outside the console, up to cutoff, and returns the last history row looked at.
func (s *Server) announceFindingChanges(ctx context.Context, after int64, cutoff time.Time, mine *watchedEvents) int64 {
	rows, err := s.o.DB.QueryContext(ctx, `SELECT e.id, e.finding_uid, e.at, e.actor, e.kind, e.to_value, e.scan_id, f.seq, f.title, f.severity
		FROM finding_events e JOIN findings f ON f.uid = e.finding_uid WHERE e.id > ? ORDER BY e.id LIMIT 500`, after)
	if err != nil {
		return after
	}
	var changes []findingChange
	for rows.Next() {
		var c findingChange
		var at string
		if rows.Scan(&c.id, &c.uid, &at, &c.actor, &c.kind, &c.to, &c.scanID, &c.seq, &c.title, &c.severity) != nil {
			continue
		}
		c.at, _ = time.Parse(guardTimeFormat, at)
		changes = append(changes, c)
	}
	rows.Close()
	for _, c := range changes {
		if c.at.After(cutoff) {
			break // too fresh: the console may not have announced its own change yet
		}
		after = c.id
		if c.scanID != "" {
			continue // found or updated by a scan: the scan's event covers it
		}
		var what string
		switch findings.EventKind(c.kind) {
		case findings.EventStatus:
			what = statusTitle(c.to)
		case findings.EventLabel:
			what = findings.LabelText(core.ProofLabel(c.to))
		default:
			continue
		}
		status := ""
		if findings.EventKind(c.kind) == findings.EventStatus {
			status = c.to
		}
		if s.consoleAnnounced(ctx, "finding.", c.uid, status, c.at, mine) {
			continue
		}
		kind := "finding.status_changed"
		if findings.EventKind(c.kind) == findings.EventLabel {
			kind = "finding.label_changed"
			if c.to == string(core.LabelVerified) {
				kind = "finding.verified"
			}
		}
		id := findings.DisplayID(c.seq)
		ev := s.bus.Publish(RuntimeEvent{TS: c.at, Source: "scan", Kind: kind, Severity: c.severity, ActorKind: actorKindOf(c.actor), ActorName: c.actor,
			Title: id + " is now " + what, Summary: "Changed from the terminal.",
			Subject: &SubjectRef{Type: "finding", ID: c.uid, Label: id + " " + c.title}})
		mine.add(ev.ID)
	}
	return after
}

// announceScans publishes scans that finished outside the console, up to
// cutoff, and returns the finish time of the last one looked at.
func (s *Server) announceScans(ctx context.Context, after string, cutoff time.Time, mine *watchedEvents) string {
	rows, err := s.o.DB.QueryContext(ctx, `SELECT s.id, s.status, s.finished_at, p.name FROM scans s JOIN projects p ON p.id = s.project_id
		WHERE s.finished_at IS NOT NULL AND s.finished_at > ? AND s.finished_at <= ? ORDER BY s.finished_at LIMIT 100`,
		after, cutoff.UTC().Format(guardTimeFormat))
	if err != nil {
		return after
	}
	type done struct{ id, status, finished, project string }
	var list []done
	for rows.Next() {
		var d done
		if rows.Scan(&d.id, &d.status, &d.finished, &d.project) == nil {
			list = append(list, d)
		}
	}
	rows.Close()
	linked := map[string]bool{}
	reg := s.scanReg()
	reg.mu.Lock()
	for _, as := range reg.scans {
		as.mu.Lock()
		if as.storeID != "" {
			linked[as.storeID] = true
		}
		as.mu.Unlock()
	}
	reg.mu.Unlock()
	for _, d := range list {
		after = d.finished
		at, _ := time.Parse(guardTimeFormat, d.finished)
		if linked[d.id] || s.consoleAnnounced(ctx, "scan.", d.id, "", at, mine) {
			continue // started from the console, which announces it
		}
		ev := s.publishStoredScan(ctx, storedScan{id: d.id, status: d.status, project: d.project, at: at}, "Started from the terminal. ")
		mine.add(ev.ID)
	}
	return after
}

// storedScan is a scan in the findings store that finished.
type storedScan struct {
	id, status, project string
	at                  time.Time
}

// publishStoredScan announces a finished scan with what it found: how many
// findings it reported and how many of those were new.
func (s *Server) publishStoredScan(ctx context.Context, d storedScan, lead string) RuntimeEvent {
	var found, total int
	_ = s.o.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM finding_events WHERE scan_id = ? AND kind = ?`, d.id, string(findings.EventCreated)).Scan(&found)
	_ = s.o.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM scan_findings WHERE scan_id = ?`, d.id).Scan(&total)
	kind, title := "scan.finished", "Finished scanning "+d.project
	switch findings.ScanStatus(d.status) {
	case findings.ScanFailed:
		kind, title = "scan.failed", "The scan of "+d.project+" could not finish"
	case findings.ScanPartial:
		title = "Scanned part of " + d.project
	}
	summary := lead
	if total > 0 && kind != "scan.failed" {
		summary += countWord(total, "finding", "findings") + ". "
	}
	switch {
	case found == 1:
		summary += "1 new finding."
	case found > 1:
		summary += itoa(found) + " new findings."
	default:
		summary += "No new findings."
	}
	return s.bus.Publish(RuntimeEvent{TS: d.at, Source: "scan", Kind: kind, ActorKind: "kestiro", ActorName: "Kestiro", Title: title,
		Summary: strings.TrimSpace(summary), Subject: &SubjectRef{Type: "scan", ID: d.id, Label: "Scan of " + d.project},
		Payload: map[string]any{"findings": total, "new_findings": found}})
}

// recordMissedScans records scans that finished in the last week, before
// the console started (until, from findingsStart), and that no event covers
// yet: a scan run from the terminal before `kestiro ui` belongs in Recent
// activity too. A scan an earlier console already announced is skipped.
func (s *Server) recordMissedScans(ctx context.Context, until string) {
	since := s.now().Add(-7 * 24 * time.Hour).UTC().Format(guardTimeFormat)
	rows, err := s.o.DB.QueryContext(ctx, `SELECT s.id, s.status, s.finished_at, p.name FROM scans s JOIN projects p ON p.id = s.project_id
		WHERE s.finished_at IS NOT NULL AND s.finished_at > ? AND s.finished_at <= ? ORDER BY s.finished_at DESC LIMIT 50`, since, until)
	if err != nil {
		return
	}
	var list []storedScan
	for rows.Next() {
		var d storedScan
		var fin string
		if rows.Scan(&d.id, &d.status, &fin, &d.project) == nil {
			d.at, _ = time.Parse(guardTimeFormat, fin)
			list = append(list, d)
		}
	}
	rows.Close()
	// Oldest first, so the events are recorded in the order the scans finished.
	for i := len(list) - 1; i >= 0; i-- {
		d := list[i]
		var n int
		if err := s.o.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM api_events WHERE source = 'scan' AND kind LIKE 'scan.%'
			AND json_extract(body, '$.subject.id') = ?`, d.id).Scan(&n); err != nil || n > 0 {
			continue
		}
		s.publishStoredScan(ctx, d, "")
	}
}

// actorKindOf guesses who made a change from the history's actor name.
func actorKindOf(actor string) string {
	a := strings.ToLower(actor)
	if a == "kestiro" || strings.HasPrefix(a, "kestiro ") || a == string(findings.SystemActor) {
		return "kestiro"
	}
	return "human"
}
