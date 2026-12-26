// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package validate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/guard/policy"
	"github.com/codefreex/kestiro/pkg/notify"
	"github.com/codefreex/kestiro/pkg/pkgfw"
	"github.com/codefreex/kestiro/pkg/shield"
)

// The wrong-alarm limit (IRD-006). A protection that stops ordinary use
// hurts the customer, so each layer has a limit for wrong alarms. When a
// layer goes over it, Kestiro sets the layer back to record only and tells
// people. A page or a rule that has "block" of its own goes to record only
// too when a wrong alarm came from it. No other layer changes, and a person
// decides when the layer blocks again.
//
// Only two things count as a wrong alarm: a person says so about one record,
// or one of Kestiro's own ordinary-use tests was stopped. Anything an
// attacker could cause from outside (many blocked visitors, complaints in a
// form, unusual traffic) is never counted. Otherwise an attacker could
// switch the protection off by being blocked often enough.

// Limit is the wrong-alarm limit of one layer.
type Limit struct {
	Layer shield.Layer `json:"layer"`
	Name  string       `json:"name"`
	// On switches the limit on.
	On bool `json:"on"`
	// Count is how many wrong alarms within Hours are too many.
	Count int `json:"count"`
	// Percent is which share of what the layer stopped may be wrong. It
	// counts from AtLeast stopped actions on.
	Percent float64 `json:"percent"`
	AtLeast int     `json:"at_least"`
	Hours   int     `json:"hours"`
	SetBy   string  `json:"set_by,omitempty"`
}

// DefaultLimit is used until a person sets another one.
func DefaultLimit(l shield.Layer) Limit {
	info, _ := l.Info()
	return Limit{Layer: l, Name: info.Name, On: true, Count: 5, Percent: 2, AtLeast: 100, Hours: 24}
}

func (l Limit) window() time.Duration { return time.Duration(l.Hours) * time.Hour }

// check validates a limit a person set.
func (l Limit) check() error {
	switch {
	case !slices.Contains(shield.Layers, l.Layer):
		return core.Usage("there is no protection layer %q", l.Layer)
	case l.Count < 1 || l.Count > 10000:
		return core.Usage("the number of wrong alarms must be between 1 and 10000")
	case l.Percent <= 0 || l.Percent > 100:
		return core.Usage("the share must be above 0 and at most 100 percent")
	case l.AtLeast < 1 || l.AtLeast > 1000000:
		return core.Usage("the share can count from 1 to 1000000 stopped actions on")
	case l.Hours < 1 || l.Hours > 31*24:
		return core.Usage("the time must be between 1 hour and 31 days")
	}
	return nil
}

// Standing is a layer measured against its limit now.
type Standing struct {
	Limit
	Mode      shield.Mode `json:"mode"`
	ModeLabel string      `json:"mode_label"`
	// Wrong are the wrong alarms that count, Stopped what the layer
	// stopped, in the time of the limit.
	Wrong   int     `json:"wrong"`
	Stopped int     `json:"stopped"`
	Share   float64 `json:"share"`
	Over    bool    `json:"over"`
	Revert  *Revert `json:"last_revert,omitempty"`
}

// Revert is one automatic return to record only.
type Revert struct {
	ID      int64        `json:"id"`
	Layer   shield.Layer `json:"layer"`
	Name    string       `json:"name"`
	At      time.Time    `json:"at"`
	From    shield.Mode  `json:"from"`
	To      shield.Mode  `json:"to"`
	Reason  string       `json:"reason"`
	Wrong   int          `json:"wrong"`
	Stopped int          `json:"stopped"`
	// Note names the pages and rules that changed with the layer, and
	// those that go on blocking.
	Note string `json:"note,omitempty"`
}

// Lowered says what a return to record only changed.
type Lowered struct {
	// Changed is false when nothing in the layer blocked any more.
	Changed bool
	// Eased have a mode of their own and only record now too. Still have
	// one and go on blocking, because no wrong alarm came from them.
	Eased, Still []string
}

func (l Lowered) note() string {
	list := func(x []string) string {
		if len(x) > 5 {
			return strings.Join(x[:5], ", ") + fmt.Sprintf(" and %d more", len(x)-5)
		}
		return strings.Join(x, ", ")
	}
	var out []string
	if len(l.Eased) > 0 {
		out = append(out, "These had a setting of their own and only record now too: "+list(l.Eased)+".")
	}
	if len(l.Still) > 0 {
		out = append(out, "These go on blocking, because no wrong alarm came from them: "+list(l.Still)+".")
	}
	return strings.Join(out, " ")
}

// Alarm is one wrong alarm.
type Alarm struct {
	ID     int64        `json:"id"`
	Layer  shield.Layer `json:"layer"`
	Ref    string       `json:"ref"`
	Source string       `json:"source"` // person or test
	Note   string       `json:"note,omitempty"`
	At     time.Time    `json:"at"`
	By     string       `json:"by,omitempty"`
}

// Sources of a wrong alarm.
const (
	ByPerson = "person"
	ByTest   = "test"
)

// Limits returns every layer with its limit.
func (e *Engine) Limits(ctx context.Context) ([]Standing, error) {
	layers, err := e.layers(ctx)
	if err != nil {
		return nil, err
	}
	out := []Standing{}
	for _, id := range shield.Layers {
		l, ok := layers[string(id)]
		if !ok {
			continue
		}
		s, _, err := e.standing(ctx, l, 0)
		if err != nil {
			return nil, err
		}
		out = append(out, *s)
	}
	return out, nil
}

func (e *Engine) limit(ctx context.Context, id shield.Layer) (Limit, error) {
	l := DefaultLimit(id)
	rows, err := e.DB.QueryContext(ctx, `SELECT doc, set_by FROM layer_limits WHERE layer = ?`, string(id))
	if err != nil {
		return l, fmt.Errorf("read the wrong-alarm limits: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var doc, by string
		if err := rows.Scan(&doc, &by); err != nil {
			return l, err
		}
		if err := json.Unmarshal([]byte(doc), &l); err != nil {
			return l, fmt.Errorf("read the wrong-alarm limits: %w", err)
		}
		l.SetBy = by
	}
	return l, rows.Err()
}

// SetLimit stores the limit of a layer.
func (e *Engine) SetLimit(ctx context.Context, l Limit) error {
	if err := l.check(); err != nil {
		return err
	}
	info, _ := l.Layer.Info()
	l.Name, l.SetBy = info.Name, ""
	b, err := json.Marshal(l)
	if err != nil {
		return err
	}
	if _, err := e.DB.ExecContext(ctx, `INSERT INTO layer_limits(layer, doc, set_at, set_by) VALUES(?,?,?,?)
		ON CONFLICT(layer) DO UPDATE SET doc = excluded.doc, set_at = excluded.set_at, set_by = excluded.set_by`,
		string(l.Layer), string(b), stamp(e.now()), e.Actor); err != nil {
		return fmt.Errorf("save the wrong-alarm limit: %w", err)
	}
	return nil
}

// layerSource maps a layer to where its records come from.
func layerSource(id shield.Layer) string {
	switch id {
	case shield.LayerEdge:
		return shield.SourceProxy
	case shield.LayerApp:
		return shield.SourceApp
	case shield.LayerHost:
		return shield.SourceSensor
	}
	return ""
}

// stoppedSince counts what a layer stopped since a time.
func (e *Engine) stoppedSince(ctx context.Context, id shield.Layer, since time.Time) (int, error) {
	from := since.UTC().Format(time.RFC3339Nano)
	var n int
	var err error
	switch id {
	case shield.LayerAgents:
		err = e.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM guard_records WHERE ts >= ? AND decision IN ('deny','require_approval','quarantine')`, from).Scan(&n)
	case shield.LayerPackages:
		err = e.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM pkgfw_decisions WHERE at >= ? AND verdict = ?`, from, string(pkgfw.Block)).Scan(&n)
	default:
		err = e.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM shield_events WHERE at >= ? AND source = ? AND action = ?`, from, layerSource(id), shield.ActionBlocked).Scan(&n)
	}
	if err != nil {
		return 0, fmt.Errorf("count what %s stopped: %w", id, err)
	}
	return n, nil
}

// Reverts lists automatic returns to record only, newest first. An empty id
// means every layer.
func (e *Engine) Reverts(ctx context.Context, id shield.Layer, limit int) ([]Revert, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	rows, err := e.DB.QueryContext(ctx, `SELECT id, layer, at, from_mode, to_mode, reason, wrong, checked, note FROM layer_reverts WHERE ? = '' OR layer = ? ORDER BY id DESC LIMIT ?`, string(id), string(id), limit)
	if err != nil {
		return nil, fmt.Errorf("read the changes of protection: %w", err)
	}
	defer rows.Close()
	out := []Revert{}
	for rows.Next() {
		var r Revert
		var at string
		if err := rows.Scan(&r.ID, &r.Layer, &at, &r.From, &r.To, &r.Reason, &r.Wrong, &r.Stopped, &r.Note); err != nil {
			return nil, err
		}
		info, _ := r.Layer.Info()
		r.At, r.Name = readTime(at), info.Name
		out = append(out, r)
	}
	return out, rows.Err()
}

// standing measures a layer. more is a number of wrong alarms that are not
// saved yet. It also returns the time from which wrong alarms count.
func (e *Engine) standing(ctx context.Context, l LayerNow, more int) (*Standing, time.Time, error) {
	since := e.now()
	lim, err := e.limit(ctx, l.ID)
	if err != nil {
		return nil, since, err
	}
	lim.Layer, lim.Name = l.ID, l.Name
	s := &Standing{Limit: lim, Mode: l.Mode, ModeLabel: l.Mode.Label()}
	last, err := e.Reverts(ctx, l.ID, 1)
	if err != nil {
		return nil, since, err
	}
	since = since.Add(-lim.window())
	if len(last) > 0 {
		s.Revert = &last[0]
		if s.Revert.At.After(since) {
			// What led to the last return was dealt with. A person who lets
			// the layer block again starts from zero.
			since = s.Revert.At
		}
	}
	var all, n int
	if err := e.DB.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(blocking), 0) FROM layer_wrong_alarms WHERE layer = ? AND at >= ? AND counted = 0`, string(l.ID), stamp(since)).Scan(&all, &n); err != nil {
		return nil, since, fmt.Errorf("count the wrong alarms: %w", err)
	}
	// While a layer only records, a mark on a record that stopped nobody is
	// shown, but it does not count when the layer blocks later. Otherwise
	// marks could be collected beforehand and switch blocking off again as
	// soon as a person switches it on.
	n += more
	if s.Wrong = n; l.Mode != shield.ModeBlock {
		s.Wrong = all + more
	}
	if s.Stopped, err = e.stoppedSince(ctx, l.ID, since); err != nil {
		return nil, since, err
	}
	share := 0.0
	if s.Stopped > 0 {
		s.Share = min(float64(s.Wrong)*100/float64(s.Stopped), 100)
		share = min(float64(n)*100/float64(s.Stopped), 100)
	}
	s.Over = lim.On && (n >= lim.Count || s.Stopped >= lim.AtLeast && share > lim.Percent)
	return s, since, nil
}

func (e *Engine) layer(ctx context.Context, id shield.Layer) (LayerNow, bool, error) {
	ls, err := e.layers(ctx)
	if err != nil {
		return LayerNow{}, false, err
	}
	l, ok := ls[string(id)]
	return l, ok, nil
}

// MarkWrong records that a person called one record a wrong alarm. The same
// record counts once. It returns the change of protection when this one was
// over the limit.
func (e *Engine) MarkWrong(ctx context.Context, ref, note string) (shield.Layer, *Revert, error) {
	l, _, r, err := e.mark(ctx, ref, note, true)
	return l, r, err
}

// TryMarkWrong is MarkWrong without the right to protect less. When this
// mark would set the layer back to record only, it saves nothing and returns
// how the layer would stand, so that a person can be asked first.
func (e *Engine) TryMarkWrong(ctx context.Context, ref, note string) (shield.Layer, *Standing, error) {
	l, s, _, err := e.mark(ctx, ref, note, false)
	return l, s, err
}

func (e *Engine) mark(ctx context.Context, ref, note string, may bool) (shield.Layer, *Standing, *Revert, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" || len(ref) > 200 {
		return "", nil, nil, core.Usage("say which record was a wrong alarm")
	}
	if len(note) > 500 {
		return "", nil, nil, core.Usage("the note can have at most 500 characters")
	}
	id, blocked, err := e.record(ctx, ref)
	if err != nil {
		return "", nil, nil, err
	}
	e.marks.Lock()
	defer e.marks.Unlock()
	l, _, err := e.layer(ctx, id)
	if err != nil {
		return id, nil, nil, err
	}
	blocking := blocked || l.Mode == shield.ModeBlock
	if !may && blocking {
		var have int
		if err := e.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM layer_wrong_alarms WHERE layer = ? AND ref = ?`, string(id), ref).Scan(&have); err != nil {
			return id, nil, nil, fmt.Errorf("count the wrong alarms: %w", err)
		}
		s, since, err := e.standing(ctx, l, 1-have)
		if err != nil {
			return id, nil, nil, err
		}
		if s.Over && e.Lower != nil {
			events, err := e.wrongEvents(ctx, id, since)
			if err != nil {
				return id, nil, nil, err
			}
			would, err := e.Lower(ctx, id, append(events, ref), true)
			if err != nil {
				return id, nil, nil, err
			}
			if would.Changed {
				return id, s, nil, nil
			}
		}
	}
	if err := e.addAlarm(ctx, id, ref, ref, ByPerson, note, blocking); err != nil {
		return id, nil, nil, err
	}
	r, err := e.checkLimit(ctx, id)
	return id, nil, r, err
}

// wrongEvents returns the events behind the wrong alarms that count.
func (e *Engine) wrongEvents(ctx context.Context, id shield.Layer, since time.Time) ([]string, error) {
	rows, err := e.DB.QueryContext(ctx, `SELECT event FROM layer_wrong_alarms WHERE layer = ? AND at >= ? AND counted = 0 AND blocking = 1 AND event <> '' ORDER BY id DESC LIMIT 1000`, string(id), stamp(since))
	if err != nil {
		return nil, fmt.Errorf("read the wrong alarms: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// record finds the layer a record belongs to, so that nobody can count
// something that never happened, and whether it stopped somebody. A record
// is an event of the runtime protection (evt_…), a step of an agent session
// (ses_…/4) or a decision of the package firewall (npm:name@1.2.3).
func (e *Engine) record(ctx context.Context, ref string) (id shield.Layer, blocked bool, err error) {
	two := func(q string, args ...any) (a, b string, found bool, err error) {
		rows, err := e.DB.QueryContext(ctx, q, args...)
		if err != nil {
			return "", "", false, fmt.Errorf("read the record: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			found = true
			if err := rows.Scan(&a, &b); err != nil {
				return "", "", false, err
			}
		}
		return a, b, found, rows.Err()
	}
	src, action, found, err := two(`SELECT source, action FROM shield_events WHERE uid = ?`, ref)
	if err != nil {
		return "", false, err
	}
	if found {
		for _, id := range []shield.Layer{shield.LayerEdge, shield.LayerApp, shield.LayerHost} {
			if src == layerSource(id) {
				return id, action == shield.ActionBlocked, nil
			}
		}
		return "", false, core.Usage("this record comes from a log, which does not block anything")
	}
	if ses, seq, ok := strings.Cut(ref, "/"); ok {
		did, would, found, err := two(`SELECT decision, would_be FROM guard_records WHERE session_id = ? AND CAST(seq AS TEXT) = ? LIMIT 1`, ses, seq)
		if err != nil {
			return "", false, err
		}
		if found {
			stopped := did != "" && did != string(policy.Allow)
			if !stopped && (would == "" || would == string(policy.Allow)) {
				return "", false, core.Usage("Guard let this step through and reported nothing, so there was no alarm")
			}
			return shield.LayerAgents, stopped, nil
		}
	}
	verdict, _, found, err := two(`SELECT verdict, '' FROM pkgfw_decisions WHERE ecosystem || ':' || name || CASE version WHEN '' THEN '' ELSE '@' || version END = ? ORDER BY id DESC LIMIT 1`, ref)
	if err != nil {
		return "", false, err
	}
	if found {
		return shield.LayerPackages, verdict == string(pkgfw.Block), nil
	}
	return "", false, fmt.Errorf("record %s: %w", ref, ErrNotFound)
}

func (e *Engine) addAlarm(ctx context.Context, layer shield.Layer, ref, event, source, note string, blocking bool) error {
	if _, err := e.DB.ExecContext(ctx, `INSERT INTO layer_wrong_alarms(layer, ref, event, source, note, at, by, blocking) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(layer, ref) DO NOTHING`,
		string(layer), ref, event, source, note, stamp(e.now()), e.Actor, blocking); err != nil {
		return fmt.Errorf("save the wrong alarm: %w", err)
	}
	return nil
}

// UnmarkWrong takes a mark back.
func (e *Engine) UnmarkWrong(ctx context.Context, ref string) error {
	r, err := e.DB.ExecContext(ctx, `DELETE FROM layer_wrong_alarms WHERE ref = ? AND source = ?`, ref, ByPerson)
	if err != nil {
		return fmt.Errorf("take the mark back: %w", err)
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return fmt.Errorf("mark on record %s: %w", ref, ErrNotFound)
	}
	return nil
}

// Alarms lists wrong alarms, newest first.
func (e *Engine) Alarms(ctx context.Context, limit int) ([]Alarm, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := e.DB.QueryContext(ctx, `SELECT id, layer, ref, source, note, at, by FROM layer_wrong_alarms ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("read the wrong alarms: %w", err)
	}
	defer rows.Close()
	out := []Alarm{}
	for rows.Next() {
		var a Alarm
		var at string
		if err := rows.Scan(&a.ID, &a.Layer, &a.Ref, &a.Source, &a.Note, &at, &a.By); err != nil {
			return nil, err
		}
		a.At = readTime(at)
		out = append(out, a)
	}
	return out, rows.Err()
}

// countWrongAlarm counts an ordinary-use test that was stopped.
func (e *Engine) countWrongAlarm(ctx context.Context, s *Step, res *Result) error {
	id := shield.Layer(res.Seen)
	if s.Control != "" || !slices.Contains(shield.Layers, id) {
		return nil
	}
	// The same test counts once an hour, so repeating one test cannot fill
	// the limit within minutes.
	ref := s.ID + "@" + e.now().UTC().Format("2006-01-02T15")
	event := ""
	if len(res.Events) > 0 {
		event = res.Events[0]
	}
	e.marks.Lock()
	defer e.marks.Unlock()
	l, _, err := e.layer(ctx, id)
	if err != nil {
		return err
	}
	stopped := l.Mode == shield.ModeBlock
	if !stopped && event != "" {
		if _, stopped, err = e.record(ctx, event); err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
	}
	if err := e.addAlarm(ctx, id, ref, event, ByTest, s.Title, stopped); err != nil {
		return err
	}
	_, err = e.checkLimit(ctx, id)
	return err
}

// CheckLimits measures every layer and returns those over their limit to
// record only.
func (e *Engine) CheckLimits(ctx context.Context) error {
	e.marks.Lock()
	defer e.marks.Unlock()
	var errs []error
	for _, id := range shield.Layers {
		if _, err := e.checkLimit(ctx, id); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// checkLimit acts when a layer is over its limit. The caller holds marks.
func (e *Engine) checkLimit(ctx context.Context, id shield.Layer) (*Revert, error) {
	l, ok, err := e.layer(ctx, id)
	if err != nil || !ok || l.Mode == shield.ModeOff || e.Lower == nil {
		return nil, err
	}
	s, since, err := e.standing(ctx, l, 0)
	if err != nil || !s.Over {
		return nil, err
	}
	events, err := e.wrongEvents(ctx, id, since)
	if err != nil {
		return nil, err
	}
	// Several Kestiro programs can see the limit reached at the same
	// moment. The one that gets the marks acts and tells people.
	claim := time.Now().UnixNano()
	got, err := e.DB.ExecContext(ctx, `UPDATE layer_wrong_alarms SET counted = ? WHERE layer = ? AND counted = 0`, claim, string(id))
	if err != nil {
		return nil, fmt.Errorf("save the change of protection: %w", err)
	}
	if n, _ := got.RowsAffected(); n == 0 {
		return nil, nil
	}
	low, err := e.Lower(ctx, id, events, false)
	if err != nil {
		// The marks count again, so the next look tries once more.
		if _, uerr := e.DB.ExecContext(context.WithoutCancel(ctx), `UPDATE layer_wrong_alarms SET counted = 0 WHERE counted = ?`, claim); uerr != nil {
			err = errors.Join(err, uerr)
		}
		return nil, fmt.Errorf("set %s back to record only: %w", l.Name, err)
	}
	if !low.Changed {
		return nil, nil // a person switched blocking off before
	}
	why := fmt.Sprintf("%d wrong alarms in %d hours (the limit is %d)", s.Wrong, s.Hours, s.Count)
	if s.Wrong < s.Count {
		why = fmt.Sprintf("%.1f percent of the %d stopped actions were wrong alarms (the limit is %g percent)", s.Share, s.Stopped, s.Percent)
	}
	r := &Revert{Layer: id, Name: l.Name, At: e.now().UTC(), From: shield.ModeBlock, To: shield.ModeMonitor, Reason: why, Wrong: s.Wrong, Stopped: s.Stopped, Note: low.note()}
	res, err := e.DB.ExecContext(ctx, `INSERT INTO layer_reverts(layer, at, from_mode, to_mode, reason, wrong, checked, note) VALUES(?,?,?,?,?,?,?,?)`,
		string(id), stamp(r.At), string(r.From), string(r.To), r.Reason, r.Wrong, r.Stopped, r.Note)
	if err != nil {
		return nil, fmt.Errorf("save the change of protection: %w", err)
	}
	r.ID, _ = res.LastInsertId()
	if e.Tell != nil {
		title := l.Name + " now only records: too many wrong alarms"
		if l.Mode != shield.ModeBlock {
			title = l.Name + ": rules with too many wrong alarms only record now"
		}
		text := "Kestiro stopped blocking here because of " + why + ". Attacks are still recorded. "
		if r.Note != "" {
			text += r.Note + " "
		}
		if err := e.Tell(ctx, fmt.Sprintf("wrong-alarms:%s:%d", id, r.ID), notify.Event{ID: fmt.Sprintf("revert-%d", r.ID), Type: notify.EventControlUnhealthy, Time: r.At, Severity: core.SevHigh, Urgent: true,
			Title: title, Summary: text + "Look at the wrong alarms, correct the rule, and let it block again.", Link: "/protection-tests?tab=limits"}); err != nil {
			return r, fmt.Errorf("the layer only records now, but people could not be told: %w", err)
		}
	}
	return r, nil
}
