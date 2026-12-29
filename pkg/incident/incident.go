// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package incident is incident commander mode (EID-011):
// an incident with a hash-chained timeline, the reporting clocks of every
// regime the organization declares, and draft notices. Kestiro never files
// a notice: a person files it and records that they did (human gate 1).
package incident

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
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/store"
)

func init() {
	store.Register("incident", 1, `
CREATE TABLE incidents(
	id TEXT PRIMARY KEY,
	seq INTEGER NOT NULL UNIQUE,
	title TEXT NOT NULL,
	severity TEXT NOT NULL,
	status TEXT NOT NULL,
	regimes TEXT NOT NULL,
	milestones TEXT NOT NULL,
	rules_version TEXT NOT NULL,
	opened_by TEXT NOT NULL,
	created_at TEXT NOT NULL,
	closed_at TEXT
);
CREATE TABLE incident_events(
	incident_id TEXT NOT NULL REFERENCES incidents(id),
	seq INTEGER NOT NULL,
	at TEXT NOT NULL,
	kind TEXT NOT NULL,
	source TEXT NOT NULL,
	actor TEXT NOT NULL,
	text TEXT NOT NULL,
	prev_hash TEXT NOT NULL,
	hash TEXT NOT NULL,
	PRIMARY KEY(incident_id, seq)
);
CREATE TABLE incident_filings(
	incident_id TEXT NOT NULL REFERENCES incidents(id),
	regime TEXT NOT NULL,
	report TEXT NOT NULL,
	filed_at TEXT NOT NULL,
	filed_by TEXT NOT NULL,
	reference TEXT NOT NULL,
	recorded_at TEXT NOT NULL,
	PRIMARY KEY(incident_id, regime, report)
);
`)
}

// Status of an incident.
const (
	StatusOpen   = "open"
	StatusClosed = "closed"
)

// Incident is one security incident.
type Incident struct {
	ID           string               `json:"id"`
	Seq          int64                `json:"number"`
	Title        string               `json:"title"`
	Severity     core.Severity        `json:"severity"`
	Status       string               `json:"status"`
	Regimes      []string             `json:"regimes"`
	Milestones   map[string]time.Time `json:"milestones"`
	RulesVersion string               `json:"rules_version"`
	OpenedBy     string               `json:"opened_by"`
	CreatedAt    time.Time            `json:"created_at"`
	ClosedAt     time.Time            `json:"closed_at,omitzero"`
}

// Label is the customer-facing reference, e.g. "Incident 3".
func (i *Incident) Label() string { return "Incident " + strconv.FormatInt(i.Seq, 10) }

// Event is one timeline entry. Entries are hash-chained: each hash covers
// the previous hash, so a changed or removed entry is detected.
type Event struct {
	Seq      int       `json:"seq"`
	At       time.Time `json:"at"`
	Kind     string    `json:"kind"`   // opened, note, milestone, containment, evidence, filing, closed, regimes
	Source   string    `json:"source"` // e.g. "person", "guard", "recovery", "watcher"
	Actor    string    `json:"actor"`
	Text     string    `json:"text"`
	PrevHash string    `json:"prev_hash"`
	Hash     string    `json:"hash"`
}

// Filing records that a person filed a report outside Kestiro.
type Filing struct {
	Regime     string    `json:"regime"`
	Report     string    `json:"report"`
	FiledAt    time.Time `json:"filed_at"`
	FiledBy    string    `json:"filed_by"`
	Reference  string    `json:"reference"`
	RecordedAt time.Time `json:"recorded_at"`
}

// Store keeps incidents in the local database.
type Store struct {
	db  *store.DB
	Now func() time.Time
}

// New returns the incident store.
func New(db *store.DB) *Store { return &Store{db: db, Now: time.Now} }

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

const tsLayout = "2006-01-02T15:04:05.000000000Z07:00"

func fmtTS(t time.Time) string { return t.UTC().Format(tsLayout) }
func parseTS(s string) time.Time {
	t, _ := time.Parse(tsLayout, s)
	return t
}

// OpenRequest starts an incident.
type OpenRequest struct {
	Title    string
	Severity core.Severity
	Regimes  []string
	// AwareAt is when the organization became aware (default: now).
	AwareAt time.Time
	Actor   string
	Source  string
	Note    string
}

// Open creates an incident, starts the awareness clock and records the
// first timeline entry.
func (s *Store) Open(ctx context.Context, r OpenRequest) (*Incident, error) {
	title := strings.TrimSpace(redact.String(r.Title))
	if title == "" {
		return nil, core.Usage("an incident needs a title")
	}
	sev := r.Severity
	if sev == "" {
		sev = core.SevHigh
	}
	if _, err := core.ParseSeverity(string(sev)); err != nil {
		return nil, core.Usage("%v", err)
	}
	regs, err := normalizeRegimes(r.Regimes)
	if err != nil {
		return nil, err
	}
	now := s.now()
	aware := r.AwareAt.UTC()
	if aware.IsZero() {
		aware = now
	}
	if aware.After(now.Add(time.Minute)) {
		return nil, core.Usage("the awareness time cannot be in the future")
	}
	actor := actorOr(r.Actor)
	inc := &Incident{ID: core.NewID("inc"), Title: title, Severity: sev, Status: StatusOpen, Regimes: regs,
		Milestones: map[string]time.Time{MilestoneAwareness: aware}, RulesVersion: RulesVersion, OpenedBy: actor, CreatedAt: now}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(seq),0)+1 FROM incidents`).Scan(&inc.Seq); err != nil {
		return nil, fmt.Errorf("number incident: %w", err)
	}
	rj, _ := json.Marshal(inc.Regimes)
	mj, _ := json.Marshal(inc.Milestones)
	if _, err := tx.ExecContext(ctx, `INSERT INTO incidents(id,seq,title,severity,status,regimes,milestones,rules_version,opened_by,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)`,
		inc.ID, inc.Seq, inc.Title, string(inc.Severity), inc.Status, string(rj), string(mj), inc.RulesVersion, inc.OpenedBy, fmtTS(now)); err != nil {
		return nil, fmt.Errorf("save incident: %w", err)
	}
	text := "Incident opened: " + title
	if len(regs) > 0 {
		text += ". Reporting rules: " + strings.Join(regs, ", ")
	}
	if r.Note != "" {
		text += ". " + r.Note
	}
	src := r.Source
	if src == "" {
		src = "person"
	}
	if _, err := appendEvent(ctx, tx, inc.ID, now, "opened", src, actor, text); err != nil {
		return nil, err
	}
	if _, err := appendEvent(ctx, tx, inc.ID, now, "milestone", "person", actor, fmt.Sprintf("%s: %s", MilestoneText(MilestoneAwareness), aware.Format(time.RFC3339))); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("save incident: %w", err)
	}
	return inc, nil
}

func normalizeRegimes(in []string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, raw := range in {
		for _, k := range strings.Split(raw, ",") {
			k = strings.ToLower(strings.TrimSpace(k))
			if k == "" || seen[k] {
				continue
			}
			if _, ok := RegimeByKey(k); !ok {
				var known []string
				for _, r := range Regimes() {
					known = append(known, r.Key)
				}
				return nil, core.Usage("unknown reporting rule %q (known: %s)", k, strings.Join(known, ", "))
			}
			seen[k] = true
			out = append(out, k)
		}
	}
	return out, nil
}

func actorOr(a string) string {
	a = strings.TrimSpace(a)
	if a == "" {
		return "local user"
	}
	return redact.String(a)
}

func appendEvent(ctx context.Context, tx *sql.Tx, incID string, at time.Time, kind, source, actor, text string) (Event, error) {
	var prev string
	var seq int
	err := tx.QueryRowContext(ctx, `SELECT seq, hash FROM incident_events WHERE incident_id=? ORDER BY seq DESC LIMIT 1`, incID).Scan(&seq, &prev)
	if errors.Is(err, sql.ErrNoRows) {
		seq, prev = 0, ""
	} else if err != nil {
		return Event{}, fmt.Errorf("read timeline: %w", err)
	}
	e := Next(incID, Event{Seq: seq, Hash: prev}, Event{At: at, Kind: kind, Source: source, Actor: actor, Text: text})
	if _, err := tx.ExecContext(ctx, `INSERT INTO incident_events(incident_id,seq,at,kind,source,actor,text,prev_hash,hash) VALUES(?,?,?,?,?,?,?,?,?)`,
		incID, e.Seq, fmtTS(e.At), e.Kind, e.Source, e.Actor, e.Text, e.PrevHash, e.Hash); err != nil {
		return Event{}, fmt.Errorf("save timeline entry: %w", err)
	}
	return e, nil
}

// Next makes e the entry after last on the timeline of an incident: secrets
// in its text are masked and its hash covers the hash of last. The first entry
// follows the zero Event.
func Next(incID string, last, e Event) Event {
	e.Seq, e.At, e.Text, e.PrevHash = last.Seq+1, e.At.UTC(), redact.String(e.Text), last.Hash
	e.Hash = eventHash(incID, e)
	return e
}

func eventHash(incID string, e Event) string {
	h := sha256.New()
	for _, p := range []string{incID, strconv.Itoa(e.Seq), fmtTS(e.At), e.Kind, e.Source, e.Actor, e.Text, e.PrevHash} {
		h.Write([]byte(strconv.Itoa(len(p))))
		h.Write([]byte{':'})
		h.Write([]byte(p))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Get returns an incident by id, number ("3") or label ("Incident 3").
func (s *Store) Get(ctx context.Context, ref string) (*Incident, error) {
	ref = strings.TrimSpace(ref)
	r := strings.TrimSpace(strings.TrimPrefix(strings.ToLower(ref), "incident"))
	r = strings.TrimPrefix(r, "#")
	q := `SELECT id,seq,title,severity,status,regimes,milestones,rules_version,opened_by,created_at,COALESCE(closed_at,'') FROM incidents WHERE `
	var row *sql.Row
	if n, err := strconv.ParseInt(r, 10, 64); err == nil {
		row = s.db.QueryRowContext(ctx, q+`seq=?`, n)
	} else {
		row = s.db.QueryRowContext(ctx, q+`id=?`, ref)
	}
	inc, err := scanIncident(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, core.Usage("no incident %q", ref)
	}
	return inc, err
}

func scanIncident(row interface{ Scan(...any) error }) (*Incident, error) {
	var inc Incident
	var sev, regs, ms, created, closed string
	if err := row.Scan(&inc.ID, &inc.Seq, &inc.Title, &sev, &inc.Status, &regs, &ms, &inc.RulesVersion, &inc.OpenedBy, &created, &closed); err != nil {
		return nil, err
	}
	inc.Severity = core.Severity(sev)
	if err := json.Unmarshal([]byte(regs), &inc.Regimes); err != nil {
		return nil, fmt.Errorf("incident %s is damaged: %w", inc.ID, err)
	}
	if err := json.Unmarshal([]byte(ms), &inc.Milestones); err != nil {
		return nil, fmt.Errorf("incident %s is damaged: %w", inc.ID, err)
	}
	inc.CreatedAt, inc.ClosedAt = parseTS(created), parseTS(closed)
	return &inc, nil
}

// List returns incidents, newest first.
func (s *Store) List(ctx context.Context, includeClosed bool) ([]Incident, error) {
	q := `SELECT id,seq,title,severity,status,regimes,milestones,rules_version,opened_by,created_at,COALESCE(closed_at,'') FROM incidents`
	if !includeClosed {
		q += ` WHERE status='open'`
	}
	rows, err := s.db.QueryContext(ctx, q+` ORDER BY seq DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Incident
	for rows.Next() {
		inc, err := scanIncident(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *inc)
	}
	return out, rows.Err()
}

func (s *Store) mutate(ctx context.Context, ref string, f func(tx *sql.Tx, inc *Incident, now time.Time) error) (*Incident, error) {
	inc, err := s.Get(ctx, ref)
	if err != nil {
		return nil, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	now := s.now()
	if err := f(tx, inc, now); err != nil {
		return nil, err
	}
	rj, _ := json.Marshal(inc.Regimes)
	mj, _ := json.Marshal(inc.Milestones)
	closed := ""
	if !inc.ClosedAt.IsZero() {
		closed = fmtTS(inc.ClosedAt)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE incidents SET status=?, regimes=?, milestones=?, closed_at=NULLIF(?, '') WHERE id=?`,
		inc.Status, string(rj), string(mj), closed, inc.ID); err != nil {
		return nil, fmt.Errorf("save incident: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return inc, nil
}

// AddNote appends a timeline entry (a person's note or an event from
// another Kestiro layer: Guard, Recovery, runtime monitoring).
func (s *Store) AddNote(ctx context.Context, ref, kind, source, actor, text string) (*Event, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return nil, core.Usage("the timeline entry is empty")
	}
	switch kind {
	case "", "note":
		kind = "note"
	case "containment", "evidence", "detection", "communication":
	default:
		return nil, core.Usage("unknown entry kind %q (use note, detection, containment, evidence or communication)", kind)
	}
	if source == "" {
		source = "person"
	}
	var ev Event
	_, err := s.mutate(ctx, ref, func(tx *sql.Tx, inc *Incident, now time.Time) error {
		if inc.Status == StatusClosed {
			return core.Refused("%s is closed; reopen it before adding to the timeline", inc.Label())
		}
		var err error
		ev, err = appendEvent(ctx, tx, inc.ID, now, kind, source, actorOr(actor), text)
		return err
	})
	if err != nil {
		return nil, err
	}
	return &ev, nil
}

// SetMilestone records when a milestone happened. Clocks that start from
// it begin counting from that time.
func (s *Store) SetMilestone(ctx context.Context, ref, milestone string, at time.Time, actor string) (*Incident, error) {
	if !isMilestone(milestone) {
		return nil, core.Usage("unknown milestone %q (use %s)", milestone, strings.Join(Milestones, ", "))
	}
	return s.mutate(ctx, ref, func(tx *sql.Tx, inc *Incident, now time.Time) error {
		if at.IsZero() {
			at = now
		}
		if at.After(now.Add(time.Minute)) {
			return core.Usage("a milestone cannot be in the future")
		}
		old, had := inc.Milestones[milestone]
		inc.Milestones[milestone] = at.UTC()
		text := fmt.Sprintf("%s: %s", MilestoneText(milestone), at.UTC().Format(time.RFC3339))
		if had {
			text += fmt.Sprintf(" (was %s)", old.Format(time.RFC3339))
		}
		_, err := appendEvent(ctx, tx, inc.ID, now, "milestone", "person", actorOr(actor), text)
		return err
	})
}

// SetRegimes replaces the declared reporting rules.
func (s *Store) SetRegimes(ctx context.Context, ref string, keys []string, actor string) (*Incident, error) {
	regs, err := normalizeRegimes(keys)
	if err != nil {
		return nil, err
	}
	return s.mutate(ctx, ref, func(tx *sql.Tx, inc *Incident, now time.Time) error {
		inc.Regimes = regs
		_, err := appendEvent(ctx, tx, inc.ID, now, "regimes", "person", actorOr(actor), "Reporting rules set to: "+strings.Join(regs, ", "))
		return err
	})
}

// automatedActors can never record a filing: only a person files.
var automatedActors = map[string]bool{"kestiro": true, "system": true, "automation": true, "bot": true, "agent": true, "local user": true}

// RecordFiling records that a named person filed a report with the
// authority, outside Kestiro. Kestiro has no way to file it itself.
func (s *Store) RecordFiling(ctx context.Context, ref, regime, report, filedBy, reference string, filedAt time.Time) (*Filing, error) {
	who := strings.TrimSpace(filedBy)
	if who == "" || automatedActors[strings.ToLower(who)] {
		return nil, core.Refused("a filing must name the person who filed it; Kestiro only drafts notices and never files them")
	}
	r, ok := RegimeByKey(regime)
	if !ok {
		return nil, core.Usage("unknown reporting rule %q", regime)
	}
	var dl *Deadline
	for i := range r.Deadlines {
		if r.Deadlines[i].Key == report {
			dl = &r.Deadlines[i]
		}
	}
	if dl == nil {
		var keys []string
		for _, d := range r.Deadlines {
			keys = append(keys, d.Key)
		}
		return nil, core.Usage("%s has no report %q (reports: %s)", r.Name, report, strings.Join(keys, ", "))
	}
	f := &Filing{Regime: r.Key, Report: report, FiledBy: redact.String(who), Reference: redact.String(strings.TrimSpace(reference))}
	_, err := s.mutate(ctx, ref, func(tx *sql.Tx, inc *Incident, now time.Time) error {
		if !containsStr(inc.Regimes, r.Key) {
			return core.Usage("%s does not have the %s rule; add it with kestiro incident rules", inc.Label(), r.Key)
		}
		if filedAt.IsZero() {
			filedAt = now
		}
		if filedAt.After(now.Add(time.Minute)) {
			return core.Usage("the filing time cannot be in the future")
		}
		f.FiledAt, f.RecordedAt = filedAt.UTC(), now
		if _, err := tx.ExecContext(ctx, `INSERT INTO incident_filings(incident_id,regime,report,filed_at,filed_by,reference,recorded_at) VALUES(?,?,?,?,?,?,?)
			ON CONFLICT(incident_id,regime,report) DO UPDATE SET filed_at=excluded.filed_at, filed_by=excluded.filed_by, reference=excluded.reference, recorded_at=excluded.recorded_at`,
			inc.ID, f.Regime, f.Report, fmtTS(f.FiledAt), f.FiledBy, f.Reference, fmtTS(now)); err != nil {
			return fmt.Errorf("save filing: %w", err)
		}
		text := fmt.Sprintf("%s filed %q (%s) at %s", f.FiledBy, dl.Title, r.Name, f.FiledAt.Format(time.RFC3339))
		if f.Reference != "" {
			text += ", reference " + f.Reference
		}
		_, err := appendEvent(ctx, tx, inc.ID, now, "filing", "person", f.FiledBy, text)
		return err
	})
	if err != nil {
		return nil, err
	}
	return f, nil
}

// Filings lists recorded filings.
func (s *Store) Filings(ctx context.Context, incID string) ([]Filing, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT regime,report,filed_at,filed_by,reference,recorded_at FROM incident_filings WHERE incident_id=? ORDER BY filed_at`, incID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Filing
	for rows.Next() {
		var f Filing
		var fa, ra string
		if err := rows.Scan(&f.Regime, &f.Report, &fa, &f.FiledBy, &f.Reference, &ra); err != nil {
			return nil, err
		}
		f.FiledAt, f.RecordedAt = parseTS(fa), parseTS(ra)
		out = append(out, f)
	}
	return out, rows.Err()
}

// Close closes an incident. Reports still owed stay visible on the clocks.
func (s *Store) Close(ctx context.Context, ref, actor, summary string) (*Incident, error) {
	return s.mutate(ctx, ref, func(tx *sql.Tx, inc *Incident, now time.Time) error {
		if inc.Status == StatusClosed {
			return core.Usage("%s is already closed", inc.Label())
		}
		inc.Status, inc.ClosedAt = StatusClosed, now
		if _, ok := inc.Milestones[MilestoneResolved]; !ok {
			inc.Milestones[MilestoneResolved] = now
		}
		text := "Incident closed"
		if summary != "" {
			text += ": " + summary
		}
		_, err := appendEvent(ctx, tx, inc.ID, now, "closed", "person", actorOr(actor), text)
		return err
	})
}

// Reopen reopens a closed incident.
func (s *Store) Reopen(ctx context.Context, ref, actor, reason string) (*Incident, error) {
	return s.mutate(ctx, ref, func(tx *sql.Tx, inc *Incident, now time.Time) error {
		if inc.Status != StatusClosed {
			return core.Usage("%s is not closed", inc.Label())
		}
		inc.Status, inc.ClosedAt = StatusOpen, time.Time{}
		_, err := appendEvent(ctx, tx, inc.ID, now, "reopened", "person", actorOr(actor), "Incident reopened: "+reason)
		return err
	})
}

// Timeline returns every entry in order.
func (s *Store) Timeline(ctx context.Context, incID string) ([]Event, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT seq,at,kind,source,actor,text,prev_hash,hash FROM incident_events WHERE incident_id=? ORDER BY seq`, incID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Event
	for rows.Next() {
		var e Event
		var at string
		if err := rows.Scan(&e.Seq, &at, &e.Kind, &e.Source, &e.Actor, &e.Text, &e.PrevHash, &e.Hash); err != nil {
			return nil, err
		}
		e.At = parseTS(at)
		out = append(out, e)
	}
	return out, rows.Err()
}

// VerifyTimeline recomputes the hash chain. It returns the first broken
// entry number, or 0 when the chain is intact.
func VerifyTimeline(incID string, evs []Event) (int, error) {
	prev := ""
	for i, e := range evs {
		if e.Seq != i+1 {
			return e.Seq, fmt.Errorf("entry %d is missing", i+1)
		}
		if e.PrevHash != prev {
			return e.Seq, fmt.Errorf("entry %d does not follow entry %d", e.Seq, e.Seq-1)
		}
		if eventHash(incID, e) != e.Hash {
			return e.Seq, fmt.Errorf("entry %d was changed after it was written", e.Seq)
		}
		prev = e.Hash
	}
	return 0, nil
}

func containsStr(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
