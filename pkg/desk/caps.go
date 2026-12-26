// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package desk

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/core"
)

// Caps keep the number of reports small. The brake stops drafting when too
// few reports are accepted (DSK-005, DSK-007).
const (
	DefaultCap = 3
	// BrakeDays and BrakeMin are the window and the least number of answers
	// that say something.
	BrakeDays = 30
	BrakeMin  = 10
	// PlatformFloor pauses one platform, OverallFloor pauses everything.
	PlatformFloor = 0.70
	OverallFloor  = 0.50
	// BrakeWait is how long a pause by the brake holds at least.
	BrakeWait = 24 * time.Hour

	capWindow = 24 * time.Hour
)

// Pause kinds and the scope that means every platform.
const (
	PauseBrake  = "brake"
	PauseManual = "manual"
	scopeAll    = "all"
)

// Pause stops drafting and sending for one platform or for all.
type Pause struct {
	ID         string     `json:"id"`
	Scope      string     `json:"scope"` // a platform, or "all"
	Kind       string     `json:"kind"`
	Reason     string     `json:"reason"`
	PausedAt   time.Time  `json:"paused_at"`
	PausedBy   string     `json:"paused_by"`
	LiftableAt time.Time  `json:"liftable_at"`
	LiftedAt   *time.Time `json:"lifted_at,omitempty"`
	LiftedBy   string     `json:"lifted_by,omitempty"`
	LiftReason string     `json:"lift_reason,omitempty"`
}

func (s *Service) pauses(ctx context.Context, where string, args ...any) ([]Pause, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,scope,kind,reason,paused_at,paused_by,lifted_at,lifted_by,lift_reason FROM desk_pauses `+where, args...)
	if err != nil {
		return nil, fmt.Errorf("read the pauses: %w", err)
	}
	defer rows.Close()
	out := []Pause{}
	for rows.Next() {
		var p Pause
		var at string
		var lifted, by, why sql.NullString
		if err := rows.Scan(&p.ID, &p.Scope, &p.Kind, &p.Reason, &at, &p.PausedBy, &lifted, &by, &why); err != nil {
			return nil, fmt.Errorf("read the pauses: %w", err)
		}
		p.PausedAt = parseTime(at)
		p.LiftableAt = p.PausedAt
		if p.Kind == PauseBrake {
			p.LiftableAt = p.PausedAt.Add(BrakeWait)
		}
		if lifted.Valid {
			t := parseTime(lifted.String)
			p.LiftedAt, p.LiftedBy, p.LiftReason = &t, by.String, why.String
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// Pauses lists the newest pauses first, lifted ones included.
func (s *Service) Pauses(ctx context.Context) ([]Pause, error) {
	return s.pauses(ctx, `ORDER BY paused_at DESC LIMIT 100`)
}

// pausedFor returns the pause that holds for a platform; platform "" asks
// only for a pause of everything.
func (s *Service) pausedFor(ctx context.Context, p Platform) (*Pause, error) {
	ps, err := s.pauses(ctx, `WHERE lifted_at IS NULL AND (scope='all' OR scope=?) ORDER BY scope='all' DESC, paused_at LIMIT 1`, string(p))
	if err != nil || len(ps) == 0 {
		return nil, err
	}
	return &ps[0], nil
}

func (s *Service) addPause(ctx context.Context, scope, kind, reason, by string) (*Pause, error) {
	have, err := s.pauses(ctx, `WHERE lifted_at IS NULL AND scope=? LIMIT 1`, scope)
	if err != nil {
		return nil, err
	}
	if len(have) > 0 {
		return &have[0], nil
	}
	p := Pause{ID: core.NewID("pau"), Scope: scope, Kind: kind, Reason: reason, PausedAt: s.now().Truncate(time.Millisecond), PausedBy: by}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO desk_pauses(id,scope,kind,reason,paused_at,paused_by) VALUES(?,?,?,?,?,?)`, p.ID, p.Scope, p.Kind, p.Reason, fmtTime(p.PausedAt), p.PausedBy); err != nil {
		return nil, fmt.Errorf("save the pause: %w", err)
	}
	return &p, s.record(ctx, by, "paused", scope, map[string]any{"kind": kind, "reason": reason})
}

// PauseBy stops drafting and sending because a person says so. Platform ""
// means everything.
func (s *Service) PauseBy(ctx context.Context, p Platform, reason, by string) (*Pause, error) {
	by, err := person(by)
	if err != nil {
		return nil, err
	}
	scope := scopeAll
	if p != "" {
		if _, ok := platformInfo(p); !ok {
			return nil, core.Usage("%q is not a platform Kestiro knows", p)
		}
		scope = string(p)
	}
	if reason = oneLine(reason, 300); reason == "" {
		reason = "Paused by " + by
	}
	return s.addPause(ctx, scope, PauseManual, reason, by)
}

// Lift ends a pause. A pause by the brake holds for at least a day, and
// ending it needs a reason and the person's device.
func (s *Service) Lift(ctx context.Context, id, reason, approvalID, by string) (*Pause, error) {
	by, err := person(by)
	if err != nil {
		return nil, err
	}
	ps, err := s.pauses(ctx, `WHERE id=?`, id)
	if err != nil {
		return nil, err
	}
	if len(ps) == 0 {
		return nil, ErrNotFound
	}
	p := ps[0]
	if p.LiftedAt != nil {
		return nil, core.Usage("this pause has ended already")
	}
	reason = oneLine(reason, 500)
	if p.Kind == PauseBrake {
		if now := s.now(); now.Before(p.LiftableAt) {
			return nil, core.Refused("this pause holds until %s. Look first at why reports were not accepted", p.LiftableAt.Format("2 January 2006 15:04 UTC"))
		}
		if len(reason) < 20 {
			return nil, core.Usage("say in a sentence what changed, so that reports are accepted again")
		}
		rec, err := s.o.Approvals.Confirmed(ctx, approvals.Request{Source: approvals.SourceDisclosure, Kind: "lift_pause", Who: requester,
			What: "Let Kestiro draft and send reports again", Target: scopeName(p.Scope), Undo: "Pause it again at any time",
			Digest: approvals.ActionDigest("lift_pause", p.ID, reason), Data: map[string]any{"pause_id": p.ID}}, approvalID)
		if err != nil {
			return nil, err
		}
		if rec.PresenceKey == "" {
			return nil, core.Refused("this needs a confirmation on your own device")
		}
	}
	now := s.now().Truncate(time.Millisecond)
	if _, err := s.db.ExecContext(ctx, `UPDATE desk_pauses SET lifted_at=?, lifted_by=?, lift_reason=? WHERE id=? AND lifted_at IS NULL`, fmtTime(now), by, reason, id); err != nil {
		return nil, fmt.Errorf("end the pause: %w", err)
	}
	p.LiftedAt, p.LiftedBy, p.LiftReason = &now, by, reason
	return &p, s.record(ctx, by, "pause_lifted", p.Scope, map[string]any{"reason": reason, "kind": p.Kind})
}

// About names what is paused.
func (p Pause) About() string { return scopeName(p.Scope) }

func scopeName(v string) string {
	if v == scopeAll {
		return "Every platform"
	}
	return PlatformName(Platform(v))
}

// Acceptance says how many of the answered reports were accepted.
type Acceptance struct {
	Platform Platform `json:"platform,omitempty"` // empty: all together
	Since    string   `json:"since"`
	Counted  int      `json:"counted"`
	Accepted int      `json:"accepted"`
	Rate     float64  `json:"rate"`
	// Enough is false while there are too few answers to act on.
	Enough bool `json:"enough"`
}

// acceptance counts outcomes from since on. A duplicate and a report that
// was not applicable count as not accepted.
func (s *Service) acceptance(ctx context.Context, p Platform, since time.Time, least int) (Acceptance, error) {
	a := Acceptance{Platform: p, Since: fmtTime(since)}
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(outcome='accepted'),0) FROM desk_reports WHERE outcome<>'' AND outcome_at>=? AND (?='' OR platform=?)`,
		fmtTime(since), string(p), string(p)).Scan(&a.Counted, &a.Accepted)
	if err != nil {
		return a, fmt.Errorf("count the answers: %w", err)
	}
	if a.Counted > 0 {
		a.Rate = float64(a.Accepted) / float64(a.Counted)
	}
	a.Enough = a.Counted >= least
	return a, nil
}

// brakeSince is the start of the window: 30 days, or the last time a person
// ended a pause of that scope.
func (s *Service) brakeSince(ctx context.Context, scope string) (time.Time, error) {
	since := s.now().AddDate(0, 0, -BrakeDays)
	var last sql.NullString
	err := s.db.QueryRowContext(ctx, `SELECT MAX(lifted_at) FROM desk_pauses WHERE kind='brake' AND scope=?`, scope).Scan(&last)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return since, fmt.Errorf("read the pauses: %w", err)
	}
	if last.Valid {
		if t := parseTime(last.String); t.After(since) {
			since = t
		}
	}
	return since, nil
}

// brake pauses a platform, or everything, when too few reports are accepted.
func (s *Service) brake(ctx context.Context) error {
	check := func(p Platform, scope string, floor float64) error {
		since, err := s.brakeSince(ctx, scope)
		if err != nil {
			return err
		}
		a, err := s.acceptance(ctx, p, since, BrakeMin)
		if err != nil || !a.Enough || a.Rate >= floor {
			return err
		}
		if have, err := s.pauses(ctx, `WHERE lifted_at IS NULL AND scope=? LIMIT 1`, scope); err != nil || len(have) > 0 {
			return err
		}
		reason := fmt.Sprintf("%d of the last %d answered reports were accepted (%.0f percent, the floor is %.0f)", a.Accepted, a.Counted, a.Rate*100, floor*100)
		if _, err := s.addPause(ctx, scope, PauseBrake, reason, requester); err != nil {
			return err
		}
		s.alert(ctx, Alert{Kind: "disclosure_paused", Title: "Disclosure is paused: " + scopeName(scope), Body: reason + ". No new reports are drafted or sent until a person looks at it.", Severity: core.SevHigh, Subject: scope})
		return nil
	}
	for _, i := range platforms {
		if err := check(i.ID, string(i.ID), PlatformFloor); err != nil {
			return err
		}
	}
	return check("", scopeAll, OverallFloor)
}

// Cap is how many reports may go to a platform in 24 hours.
type Cap struct {
	Platform Platform `json:"platform"`
	Limit    int      `json:"limit"`
	Earned   int      `json:"earned"`
	Used     int      `json:"used"`
	// Unclear is how many of the used ones ended without a clear answer.
	// They may have arrived, so they count.
	Unclear int `json:"unclear,omitempty"`
	// Next says what raises the limit.
	Next string `json:"next,omitempty"`
}

// Cap returns the limit of a platform. Only a good record raises it; a
// person can lower it.
func (s *Service) Cap(ctx context.Context, p Platform) (Cap, error) {
	c := Cap{Platform: p, Earned: DefaultCap}
	a, err := s.acceptance(ctx, p, s.now().AddDate(0, 0, -365), 20)
	if err != nil {
		return c, err
	}
	switch {
	case a.Counted >= 50 && a.Rate >= 0.9:
		c.Earned = 10
	case a.Enough && a.Rate >= 0.9:
		c.Earned, c.Next = 5, "10 a day after 50 answered reports with 90 percent accepted"
	default:
		c.Next = "5 a day after 20 answered reports with 90 percent accepted"
	}
	c.Limit = c.Earned
	v, err := s.setting(ctx, "cap:"+string(p))
	if err != nil {
		return c, err
	}
	if n, err := strconv.Atoi(v); err == nil && n < c.Limit {
		c.Limit = n
	}
	since := s.now().Add(-capWindow)
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM desk_reports WHERE platform=? AND sent_at>?`, string(p), fmtTime(since)).Scan(&c.Used); err != nil {
		return c, fmt.Errorf("count the sent reports: %w", err)
	}
	if c.Unclear, err = s.unclearTries(ctx, p, since); err != nil {
		return c, err
	}
	c.Used += c.Unclear
	return c, nil
}

// unclearText says which part of the used limit got no clear answer.
func (c Cap) unclearText() string {
	if c.Unclear == 0 {
		return ""
	}
	return fmt.Sprintf(". %d of them got no clear answer and may have arrived", c.Unclear)
}

// SetCap lowers the limit of a platform. It cannot go above what the record
// allows.
func (s *Service) SetCap(ctx context.Context, p Platform, n int, by string) (Cap, error) {
	by, err := person(by)
	if err != nil {
		return Cap{}, err
	}
	if _, ok := platformInfo(p); !ok {
		return Cap{}, core.Usage("%q is not a platform Kestiro knows", p)
	}
	c, err := s.Cap(ctx, p)
	if err != nil {
		return c, err
	}
	if n < 0 {
		return c, core.Usage("the limit cannot be below 0")
	}
	if n > c.Earned {
		return c, core.Refused("the limit for %s is %d a day. Only accepted reports raise it", PlatformName(p), c.Earned)
	}
	if err := s.setSetting(ctx, "cap:"+string(p), strconv.Itoa(n)); err != nil {
		return c, err
	}
	if err := s.record(ctx, by, "cap_set", string(p), map[string]any{"limit": n}); err != nil {
		return c, err
	}
	return s.Cap(ctx, p)
}
