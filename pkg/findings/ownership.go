// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package findings

// Who a finding belongs to and by when it has to be closed (CMP-002). The
// owner is kept in Assignee, a person or a team; OwnerSource says where it
// came from. What a person decided is never overwritten by a file, a rule or
// the Git history.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/store"
)

func init() {
	store.Register(component, 5, schemaV5Ownership)
}

const schemaV5Ownership = `
ALTER TABLE findings ADD COLUMN owner_source TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN owner_why TEXT NOT NULL DEFAULT '';
UPDATE findings SET owner_source='person' WHERE assignee<>'';
CREATE TABLE finding_deadlines(
	finding_uid  TEXT PRIMARY KEY REFERENCES findings(uid) ON DELETE CASCADE,
	due_at       TEXT,
	set_by       TEXT NOT NULL DEFAULT '',
	paused_at    TEXT,
	pause_reason TEXT NOT NULL DEFAULT '',
	paused_by    TEXT NOT NULL DEFAULT '',
	paused_ms    INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE finding_rules(
	id          TEXT PRIMARY KEY,
	project_id  TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
	rule_id     TEXT NOT NULL,
	path        TEXT NOT NULL,
	title       TEXT NOT NULL DEFAULT '',
	reason      TEXT NOT NULL,
	from_refs   TEXT NOT NULL DEFAULT '[]',
	approved_by TEXT NOT NULL,
	created_at  TEXT NOT NULL,
	expires_at  TEXT NOT NULL,
	hits        INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX finding_rules_match ON finding_rules(project_id, rule_id);
CREATE TABLE finding_rule_hits(
	finding_uid TEXT PRIMARY KEY REFERENCES findings(uid) ON DELETE CASCADE,
	rule_ref    TEXT NOT NULL REFERENCES finding_rules(id) ON DELETE CASCADE
);
CREATE TABLE finding_suggestions_declined(
	project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
	key        TEXT NOT NULL,
	seen       INTEGER NOT NULL,
	by         TEXT NOT NULL,
	at         TEXT NOT NULL,
	PRIMARY KEY(project_id, key)
);`

// Where the owner of a finding came from.
const (
	OwnerPerson  = "person"
	OwnerRule    = "rule"
	OwnerFile    = "codeowners"
	OwnerService = "service"
	OwnerHistory = "history"
)

// EventDeadline records a change of the time a finding has: To is "set",
// "standard", "paused" or "resumed", ExpiresAt the date set.
const EventDeadline EventKind = "deadline"

// SetOwner gives a finding an owner that was worked out, unless a person
// decided it already or the owner is the same. changed is false then.
func (s *Store) SetOwner(ctx context.Context, uid, owner, source, why string) (changed bool, err error) {
	who, err := CleanAssignee(owner)
	if err != nil {
		return false, err
	}
	why = CleanText(redact.Secrets(why), false)
	now := s.now()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("begin: %w", err)
	}
	defer tx.Rollback()
	f, err := s.get(ctx, tx, "", uid)
	if err != nil {
		return false, err
	}
	if f.OwnerSource == OwnerPerson || (f.Assignee == who && f.OwnerSource == source && f.OwnerWhy == why) {
		return false, nil
	}
	if who == "" {
		source, why = "", ""
	}
	if _, err := tx.ExecContext(ctx, `UPDATE findings SET assignee=?, owner_source=?, owner_why=?, updated_at=? WHERE uid=?`, who, source, why, ts(now), uid); err != nil {
		return false, fmt.Errorf("update finding: %w", err)
	}
	if f.Assignee != who {
		if err := addEvent(ctx, tx, Event{FindingUID: uid, At: now, Actor: SystemActor, Kind: EventAssignee, From: f.Assignee, To: who, Reason: why}, f.ProjectID); err != nil {
			return false, err
		}
	}
	return f.Assignee != who, tx.Commit()
}

// ReleaseOwner lets the rules decide the owner again after a person had.
func (s *Store) ReleaseOwner(ctx context.Context, uid string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE findings SET owner_source='' WHERE uid=? AND owner_source=?`, uid, OwnerPerson)
	return err
}

// ---------------------------------------------------------------------------
// Deadlines

// DeadlineDays is the time to close a finding, by severity. 0 is no deadline.
type DeadlineDays struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
}

// DeadlinePolicy is how much time findings get and which days count.
type DeadlinePolicy struct {
	Days DeadlineDays `json:"days"`
	// WorkingDays leaves out the days in Weekend and Holidays.
	WorkingDays bool     `json:"working_days"`
	Weekend     []string `json:"weekend"`  // mon, tue, ... sun
	Holidays    []string `json:"holidays"` // 2026-12-25
	// Zone is an IANA name; empty is this computer's.
	Zone string `json:"zone"`
	// RemindPercent of the time used is when people are reminded.
	RemindPercent int `json:"remind_percent"`
}

// DefaultDeadlines is used until a person changes it.
func DefaultDeadlines() DeadlinePolicy {
	return DeadlinePolicy{Days: DeadlineDays{Critical: 7, High: 30, Medium: 90}, Weekend: []string{"sat", "sun"}, Holidays: []string{}, RemindPercent: 80}
}

var weekdays = map[string]time.Weekday{"sun": time.Sunday, "mon": time.Monday, "tue": time.Tuesday, "wed": time.Wednesday, "thu": time.Thursday, "fri": time.Friday, "sat": time.Saturday}

// Of returns the days for a severity.
func (d DeadlineDays) Of(s core.Severity) int {
	switch s {
	case core.SevCritical:
		return d.Critical
	case core.SevHigh:
		return d.High
	case core.SevMedium:
		return d.Medium
	case core.SevLow:
		return d.Low
	}
	return 0
}

// Clean checks the policy and puts it in its stored form.
func (p DeadlinePolicy) Clean() (DeadlinePolicy, error) {
	for _, n := range []int{p.Days.Critical, p.Days.High, p.Days.Medium, p.Days.Low} {
		if n < 0 || n > 3650 {
			return p, invalid("the time to close a finding is 0 to 3650 days")
		}
	}
	if p.RemindPercent == 0 {
		p.RemindPercent = 80
	}
	if p.RemindPercent < 10 || p.RemindPercent > 99 {
		return p, invalid("the reminder comes after 10%% to 99%% of the time")
	}
	week := []string{}
	for _, d := range p.Weekend {
		d = strings.ToLower(strings.TrimSpace(d))
		if len(d) > 3 {
			d = d[:3]
		}
		if _, ok := weekdays[d]; !ok {
			return p, invalid("%q is not a day of the week (use mon, tue, wed, thu, fri, sat or sun)", d)
		}
		if !hasText(week, d) {
			week = append(week, d)
		}
	}
	if len(week) > 6 {
		return p, invalid("at least one day of the week has to be a working day")
	}
	p.Weekend = week
	days := []string{}
	for _, h := range p.Holidays {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		if _, err := time.Parse("2006-01-02", h); err != nil {
			return p, invalid("%q is not a date (use 2026-12-25)", h)
		}
		if !hasText(days, h) {
			days = append(days, h)
		}
	}
	if len(days) > 400 {
		return p, invalid("keep at most 400 days off")
	}
	sort.Strings(days)
	p.Holidays = days
	if p.Zone = strings.TrimSpace(p.Zone); p.Zone != "" {
		if _, err := time.LoadLocation(p.Zone); err != nil {
			return p, invalid("%q is not a time zone (use a name such as Europe/Berlin)", p.Zone)
		}
	}
	return p, nil
}

func hasText(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func (p DeadlinePolicy) location() *time.Location {
	if p.Zone != "" {
		if l, err := time.LoadLocation(p.Zone); err == nil {
			return l
		}
	}
	return time.Local
}

func (p DeadlinePolicy) works(t time.Time) bool {
	if !p.WorkingDays {
		return true
	}
	for _, d := range p.Weekend {
		if weekdays[d] == t.Weekday() {
			return false
		}
	}
	return !hasText(p.Holidays, t.Format("2006-01-02"))
}

// maxSteps bounds the walk over the calendar (3650 working days with every
// second day off, twice).
const maxSteps = 15000

// AddDays returns the moment n working days after t.
func (p DeadlinePolicy) AddDays(t time.Time, n int) time.Time {
	if !p.WorkingDays {
		return t.Add(time.Duration(n) * 24 * time.Hour)
	}
	l := t.In(p.location())
	for i := 0; !p.works(l) && i < maxSteps; i++ {
		l = midnight(l, 1)
	}
	for i := 0; n > 0 && i < maxSteps; i++ {
		l = l.AddDate(0, 0, 1)
		if p.works(l) {
			n--
		}
	}
	return l.UTC()
}

// Worked is how much working time lies between two moments.
func (p DeadlinePolicy) Worked(from, to time.Time) time.Duration {
	if !to.After(from) {
		return 0
	}
	if !p.WorkingDays {
		return to.Sub(from)
	}
	var sum time.Duration
	l, end := from.In(p.location()), to.In(p.location())
	for i := 0; l.Before(end) && i < maxSteps; i++ {
		next := midnight(l, 1)
		if next.After(end) {
			next = end
		}
		if p.works(l) {
			sum += next.Sub(l)
		}
		l = next
	}
	return sum
}

// add moves t by an amount of working time.
func (p DeadlinePolicy) add(t time.Time, d time.Duration) time.Time {
	if !p.WorkingDays {
		return t.Add(d)
	}
	l := t.In(p.location())
	for i := 0; d > 0 && i < maxSteps; i++ {
		next := midnight(l, 1)
		if p.works(l) {
			if left := next.Sub(l); left < d {
				d -= left
			} else {
				return l.Add(d).UTC()
			}
		}
		l = next
	}
	return l.UTC()
}

func midnight(t time.Time, days int) time.Time {
	return time.Date(t.Year(), t.Month(), t.Day()+days, 0, 0, 0, 0, t.Location())
}

// Clock is what is stored about the time of one finding: a date a person
// chose, and when the clock stands still.
type Clock struct {
	Due         *time.Time
	SetBy       string
	PausedAt    *time.Time
	PauseReason string
	PausedBy    string
	Paused      time.Duration // earlier pauses, in working time
}

// Deadline states.
const (
	DeadlineOnTime  = "on_time"
	DeadlineSoon    = "soon"
	DeadlineOverdue = "overdue"
	DeadlinePaused  = "paused"
)

// Deadline is by when a finding has to be closed.
type Deadline struct {
	Due time.Time `json:"due_at"`
	// State is on_time, soon (the reminder is due), overdue or paused.
	State string `json:"state"`
	// SetBy names the person who chose the date; empty when it follows the
	// severity.
	SetBy string `json:"set_by,omitempty"`
	// Days is the time the severity gives.
	Days int `json:"days,omitempty"`
	// RemindAt is when people are reminded.
	RemindAt    time.Time  `json:"remind_at"`
	PausedAt    *time.Time `json:"paused_at,omitempty"`
	PauseReason string     `json:"pause_reason,omitempty"`
	PausedBy    string     `json:"paused_by,omitempty"`
}

// For works out the deadline of a finding at a moment. It returns nil when
// there is none: the finding is closed, its severity has no deadline, or it
// is unconfirmed and nobody set a date.
func (p DeadlinePolicy) For(f *Finding, c Clock, now time.Time) *Deadline {
	if !ActiveStatus(f.Status) {
		return nil
	}
	d := &Deadline{Days: p.Days.Of(f.Severity), SetBy: c.SetBy}
	start := f.FirstSeen
	switch {
	case c.Due != nil:
		d.Due = *c.Due
	case d.Days > 0 && f.Label != core.LabelLead:
		d.Due = p.AddDays(start, d.Days)
	default:
		return nil
	}
	pause := c.Paused
	if c.PausedAt != nil {
		pause += p.Worked(*c.PausedAt, now)
		d.PausedAt, d.PauseReason, d.PausedBy = c.PausedAt, c.PauseReason, c.PausedBy
	}
	if pause > 0 {
		d.Due = p.add(d.Due, pause)
	}
	total := p.Worked(start, d.Due)
	d.RemindAt = p.add(start, total*time.Duration(p.RemindPercent)/100)
	switch {
	case c.PausedAt != nil:
		d.State = DeadlinePaused
	case !now.Before(d.Due):
		d.State = DeadlineOverdue
	case !now.Before(d.RemindAt):
		d.State = DeadlineSoon
	default:
		d.State = DeadlineOnTime
	}
	return d
}

// Clocks reads what people changed about deadlines, by finding uid. uid ""
// reads all.
func (s *Store) Clocks(ctx context.Context, uid string) (map[string]Clock, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT finding_uid,due_at,set_by,paused_at,pause_reason,paused_by,paused_ms FROM finding_deadlines WHERE (?='' OR finding_uid=?)`, uid, uid)
	if err != nil {
		return nil, fmt.Errorf("read deadlines: %w", err)
	}
	defer rows.Close()
	out := map[string]Clock{}
	for rows.Next() {
		var c Clock
		var id string
		var due, paused sql.NullString
		var ms int64
		if err := rows.Scan(&id, &due, &c.SetBy, &paused, &c.PauseReason, &c.PausedBy, &ms); err != nil {
			return nil, fmt.Errorf("read deadlines: %w", err)
		}
		c.Due, c.PausedAt, c.Paused = parseNullTS(due), parseNullTS(paused), time.Duration(ms)*time.Millisecond
		out[id] = c
	}
	return out, rows.Err()
}

// DeadlineChange is what a person does with the time of a finding. Exactly
// one of the fields is used.
type DeadlineChange struct {
	// Due sets a date; Standard goes back to the date by severity.
	Due      *time.Time
	Standard bool
	// Pause stops the clock and needs a Reason; Resume starts it again.
	Pause  bool
	Resume bool
	Reason string
	Actor  string
}

// MaxPauseChars is the longest reason for a pause.
const MaxPauseChars = 500

// ChangeDeadline sets, resets, pauses or resumes the time of a finding.
func (s *Store) ChangeDeadline(ctx context.Context, projectID, ref string, ch DeadlineChange, p DeadlinePolicy) (*Finding, error) {
	ch.Reason = strings.TrimSpace(CleanText(redact.String(ch.Reason), false))
	if utf8.RuneCountInString(ch.Reason) > MaxPauseChars {
		return nil, invalid("the reason can be at most %d characters", MaxPauseChars)
	}
	if ch.Actor == "" {
		ch.Actor = "local user"
	}
	now := s.now()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin: %w", err)
	}
	defer tx.Rollback()
	f, err := s.get(ctx, tx, projectID, ref)
	if err != nil {
		return nil, err
	}
	if !ActiveStatus(f.Status) {
		return nil, refused("%s is closed, so it has no deadline", f.ID)
	}
	var c Clock
	var due, paused sql.NullString
	var ms int64
	err = tx.QueryRowContext(ctx, `SELECT due_at,set_by,paused_at,pause_reason,paused_by,paused_ms FROM finding_deadlines WHERE finding_uid=?`, f.UID).
		Scan(&due, &c.SetBy, &paused, &c.PauseReason, &c.PausedBy, &ms)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("read deadline: %w", err)
	}
	c.Due, c.PausedAt, c.Paused = parseNullTS(due), parseNullTS(paused), time.Duration(ms)*time.Millisecond
	ev := Event{FindingUID: f.UID, At: now, Actor: ch.Actor, Kind: EventDeadline, Reason: ch.Reason}
	switch {
	case ch.Due != nil:
		t := ch.Due.UTC().Truncate(time.Second)
		if t.Before(now.Add(-24*time.Hour)) || t.After(now.AddDate(10, 0, 0)) {
			return nil, invalid("choose a date from today on")
		}
		c.Due, c.SetBy, c.Paused, ev.To, ev.ExpiresAt = &t, ch.Actor, 0, "set", &t
		if c.PausedAt != nil {
			c.PausedAt = &now
		}
	case ch.Standard:
		if c.Due == nil {
			return f, nil
		}
		c.Due, c.SetBy, ev.To = nil, "", "standard"
	case ch.Pause:
		if ch.Reason == "" {
			return nil, invalid("say why the clock stops")
		}
		if c.PausedAt != nil {
			return nil, refused("the clock of %s already stands still", f.ID)
		}
		if p.For(f, c, now) == nil {
			return nil, refused("%s has no deadline to pause", f.ID)
		}
		c.PausedAt, c.PauseReason, c.PausedBy, ev.To = &now, ch.Reason, ch.Actor, "paused"
	case ch.Resume:
		if c.PausedAt == nil {
			return nil, refused("the clock of %s is already running", f.ID)
		}
		c.Paused += p.Worked(*c.PausedAt, now)
		c.PausedAt, c.PauseReason, c.PausedBy, ev.To = nil, "", "", "resumed"
	default:
		return nil, invalid("say what to change: a date, a pause or the standard time")
	}
	at := func(t *time.Time) any {
		if t == nil {
			return nil
		}
		return ts(*t)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO finding_deadlines(finding_uid,due_at,set_by,paused_at,pause_reason,paused_by,paused_ms) VALUES(?,?,?,?,?,?,?)
		ON CONFLICT(finding_uid) DO UPDATE SET due_at=excluded.due_at,set_by=excluded.set_by,paused_at=excluded.paused_at,pause_reason=excluded.pause_reason,paused_by=excluded.paused_by,paused_ms=excluded.paused_ms`,
		f.UID, at(c.Due), redact.Secrets(c.SetBy), at(c.PausedAt), c.PauseReason, redact.Secrets(c.PausedBy), c.Paused.Milliseconds()); err != nil {
		return nil, fmt.Errorf("save deadline: %w", err)
	}
	if err := addEvent(ctx, tx, ev, f.ProjectID); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE findings SET updated_at=? WHERE uid=?`, ts(now), f.UID); err != nil {
		return nil, fmt.Errorf("update finding: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("save deadline: %w", err)
	}
	return s.get(ctx, s.db, projectID, f.UID)
}

// RestoreClock puts back what was stored about the time of a finding (undo).
func (s *Store) RestoreClock(ctx context.Context, uid string, c Clock) error {
	at := func(t *time.Time) any {
		if t == nil {
			return nil
		}
		return ts(*t)
	}
	_, err := s.db.ExecContext(ctx, `INSERT OR REPLACE INTO finding_deadlines(finding_uid,due_at,set_by,paused_at,pause_reason,paused_by,paused_ms) VALUES(?,?,?,?,?,?,?)`,
		uid, at(c.Due), c.SetBy, at(c.PausedAt), c.PauseReason, c.PausedBy, c.Paused.Milliseconds())
	return err
}

// ---------------------------------------------------------------------------
// After new findings

// afterIngest runs once new findings are stored.
var afterIngest []func(ctx context.Context, s *Store, projectID string, created []string) error

// AfterIngest has f called with the uids of new findings, after every scan
// and import. An error becomes a warning of the scan; the findings stay.
func AfterIngest(f func(ctx context.Context, s *Store, projectID string, created []string) error) {
	afterIngest = append(afterIngest, f)
}

// DB is the database the findings are in.
func (s *Store) DB() *store.DB { return s.db }

// Now is the time of the store's clock.
func (s *Store) Now() time.Time { return s.now() }
