// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package findings

import (
	"context"
	"fmt"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

// BurndownPoint is one day of the burndown chart (UTC days).
type BurndownPoint struct {
	Date   string `json:"date"`   // YYYY-MM-DD
	Open   int    `json:"open"`   // open or fixing at the end of the day
	Opened int    `json:"opened"` // new, or re-opened, during the day
	Closed int    `json:"closed"` // fixed, accepted or not reproduced during the day
}

// BurndownOptions select the period and the findings counted.
type BurndownOptions struct {
	From, To    time.Time     // inclusive UTC days; defaults: last 30 days
	MinSeverity core.Severity // count only findings at or above this
}

// MaxBurndownDays caps the period.
const MaxBurndownDays = 366

// Burndown replays the history of a project's findings and returns how many
// were still to be dealt with at the end of each day.
func (s *Store) Burndown(ctx context.Context, projectID string, o BurndownOptions) ([]BurndownPoint, error) {
	if _, err := s.ReopenExpired(ctx); err != nil {
		return nil, err
	}
	day := func(t time.Time) time.Time {
		t = t.UTC()
		return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
	}
	to := o.To
	if to.IsZero() {
		to = s.now()
	}
	to = day(to)
	from := o.From
	if from.IsZero() {
		from = to.AddDate(0, 0, -29)
	}
	from = day(from)
	if from.After(to) {
		return nil, invalid("the start date is after the end date")
	}
	if int(to.Sub(from).Hours()/24)+1 > MaxBurndownDays {
		return nil, invalid("a burndown can cover at most %d days", MaxBurndownDays)
	}

	sevOK := map[string]bool{}
	rows, err := s.db.QueryContext(ctx, `SELECT uid, severity FROM findings WHERE project_id=?`, projectID)
	if err != nil {
		return nil, fmt.Errorf("read findings: %w", err)
	}
	for rows.Next() {
		var uid, sev string
		if err := rows.Scan(&uid, &sev); err != nil {
			rows.Close()
			return nil, fmt.Errorf("read findings: %w", err)
		}
		if o.MinSeverity == "" || core.Severity(sev).Rank() >= o.MinSeverity.Rank() {
			sevOK[uid] = true
		}
	}
	rows.Close()

	type ev struct {
		uid, kind, from, to string
		at                  time.Time
	}
	var evs []ev
	rows, err = s.db.QueryContext(ctx, `SELECT finding_uid, kind, from_value, to_value, at FROM finding_events
		WHERE project_id=? AND kind IN ('created','imported','status') ORDER BY at, id`, projectID)
	if err != nil {
		return nil, fmt.Errorf("read history: %w", err)
	}
	for rows.Next() {
		var e ev
		var at string
		if err := rows.Scan(&e.uid, &e.kind, &e.from, &e.to, &at); err != nil {
			rows.Close()
			return nil, fmt.Errorf("read history: %w", err)
		}
		if !sevOK[e.uid] {
			continue
		}
		e.at = parseTS(at)
		evs = append(evs, e)
	}
	rows.Close()

	state := map[string]bool{} // uid -> active
	active := 0
	apply := func(e ev) (opened, closed bool) {
		was := state[e.uid]
		now := ActiveStatus(core.FindingStatus(e.to))
		state[e.uid] = now
		switch {
		case !was && now:
			active++
			return true, false
		case was && !now:
			active--
			return false, true
		}
		return false, false
	}
	i := 0
	for i < len(evs) && evs[i].at.Before(from) {
		apply(evs[i])
		i++
	}
	var out []BurndownPoint
	for d := from; !d.After(to); d = d.AddDate(0, 0, 1) {
		end := d.AddDate(0, 0, 1)
		p := BurndownPoint{Date: d.Format("2006-01-02")}
		for i < len(evs) && evs[i].at.Before(end) {
			op, cl := apply(evs[i])
			if op {
				p.Opened++
			}
			if cl {
				p.Closed++
			}
			i++
		}
		p.Open = active
		out = append(out, p)
	}
	return out, nil
}
