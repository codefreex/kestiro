// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package notify

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/redact"
)

// Quiet is a time of day in which only urgent alerts are sent.
type Quiet struct {
	Enabled bool `json:"enabled"`
	// From and To are local times ("22:00", "07:00"). To may be earlier
	// than From: the quiet time then runs past midnight.
	From string `json:"from"`
	To   string `json:"to"`
	// Zone is an IANA name ("Europe/Berlin"); empty is this computer's.
	Zone string `json:"zone,omitempty"`
	// HoldUrgent also holds urgent alerts back. A held approval is then
	// denied without anyone having been told, so it is off by default.
	HoldUrgent bool `json:"hold_urgent"`
}

// Settings apply to every channel.
type Settings struct {
	Quiet Quiet `json:"quiet"`
	// GroupSeconds is how long alerts that are not urgent wait for others,
	// so a burst becomes one message. 0 sends each one at once.
	GroupSeconds int `json:"group_seconds"`
	// MaxPerMinute is how many separate messages a channel gets in a
	// minute. What comes on top arrives together in one message.
	MaxPerMinute int `json:"max_per_minute"`
	// ReminderMinutes before the time runs out a held action is announced
	// again. 0 sends no reminder.
	ReminderMinutes int `json:"reminder_minutes"`
	// ConsoleURL is the address people open from an alert, when it is not
	// this computer's own console.
	ConsoleURL string `json:"console_url,omitempty"`
	// Due is how many days people have to fix a finding, by severity. An
	// alert goes out when 80% of the time is used. 0 sets no due date.
	Due DueDays `json:"due_days"`
}

// DueDays is the time to fix a finding, by severity.
type DueDays struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
}

// Of returns the days for a severity.
func (d DueDays) Of(s core.Severity) int {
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

// DefaultSettings are used until a person changes them.
func DefaultSettings() Settings {
	return Settings{Quiet: Quiet{From: "22:00", To: "07:00"}, GroupSeconds: 60, MaxPerMinute: 6, ReminderMinutes: 5,
		Due: DueDays{Critical: 7, High: 30, Medium: 90}}
}

// Validate checks the settings.
func (s Settings) Validate() error {
	if s.GroupSeconds < 0 || s.GroupSeconds > 3600 {
		return errors.New("alerts can be grouped for 0 seconds to 1 hour")
	}
	if s.MaxPerMinute < 1 || s.MaxPerMinute > 60 {
		return errors.New("a channel gets between 1 and 60 separate messages a minute")
	}
	if s.ReminderMinutes < 0 || s.ReminderMinutes > 240 {
		return errors.New("the reminder comes 0 to 240 minutes before the time runs out")
	}
	for _, d := range []int{s.Due.Critical, s.Due.High, s.Due.Medium, s.Due.Low} {
		if d < 0 || d > 3650 {
			return errors.New("the time to fix a finding is 0 to 3650 days")
		}
	}
	if s.ConsoleURL != "" {
		if _, err := checkEndpoint(s.ConsoleURL, "the console address"); err != nil {
			return err
		}
	}
	if !s.Quiet.Enabled {
		return nil
	}
	if _, err := clockMinutes(s.Quiet.From); err != nil {
		return err
	}
	if _, err := clockMinutes(s.Quiet.To); err != nil {
		return err
	}
	if s.Quiet.From == s.Quiet.To {
		return errors.New("quiet hours need a different start and end")
	}
	_, err := s.Quiet.location()
	return err
}

func clockMinutes(s string) (int, error) {
	t, err := time.Parse("15:04", s)
	if err != nil {
		return 0, fmt.Errorf("%q is not a time of day (use 22:00)", s)
	}
	return t.Hour()*60 + t.Minute(), nil
}

func (q Quiet) location() (*time.Location, error) {
	if q.Zone == "" {
		return time.Local, nil
	}
	l, err := time.LoadLocation(q.Zone)
	if err != nil {
		return nil, fmt.Errorf("unknown time zone %q", q.Zone)
	}
	return l, nil
}

// Until returns when the quiet time that covers t ends, or t itself when it
// is not a quiet time.
func (q Quiet) Until(t time.Time) time.Time {
	if !q.Enabled {
		return t
	}
	from, err1 := clockMinutes(q.From)
	to, err2 := clockMinutes(q.To)
	loc, err3 := q.location()
	if err1 != nil || err2 != nil || err3 != nil || from == to {
		return t
	}
	l := t.In(loc)
	at := l.Hour()*60 + l.Minute()
	end := func(days int) time.Time {
		return time.Date(l.Year(), l.Month(), l.Day()+days, to/60, to%60, 0, 0, loc)
	}
	switch {
	case from < to && at >= from && at < to, from > to && at < to:
		return end(0)
	case from > to && at >= from:
		return end(1)
	}
	return t
}

// Center takes alerts from every part of Kestiro, applies the choices of
// each channel, quiet hours and grouping, and sends them. The queue is in
// the shared local database: any Kestiro program may add to it or send from
// it, and each alert reaches a channel once.
type Center struct {
	Channels *ChannelStore
	Now      func() time.Time
	// Logf reports what could not be sent. Lines carry no secrets.
	Logf func(format string, args ...any)

	mu sync.Mutex
	// sending holds the channels a message is on its way to.
	sending map[string]bool
	work    sync.WaitGroup
}

func (c *Center) now() time.Time { return clock(c.Now).UTC() }

func (c *Center) logf(f string, a ...any) {
	if c.Logf != nil {
		c.Logf("%s", redact.String(fmt.Sprintf(f, a...)))
	}
}

// Settings reads the settings.
func (c *Center) Settings(ctx context.Context) (Settings, error) {
	s := DefaultSettings()
	var v string
	err := c.Channels.DB.QueryRowContext(ctx, `SELECT COALESCE((SELECT value FROM notify_settings WHERE id=1),'')`).Scan(&v)
	if err != nil {
		return s, fmt.Errorf("read alert settings: %w", err)
	}
	if v != "" {
		if err := json.Unmarshal([]byte(v), &s); err != nil {
			return DefaultSettings(), fmt.Errorf("read alert settings: %w", err)
		}
	}
	return s, nil
}

// SaveSettings checks and stores the settings.
func (c *Center) SaveSettings(ctx context.Context, s Settings, by string) error {
	if err := s.Validate(); err != nil {
		return err
	}
	b, _ := json.Marshal(s)
	_, err := c.Channels.DB.ExecContext(ctx, `INSERT INTO notify_settings(id,value,changed_at,changed_by) VALUES(1,?,?,?)
		ON CONFLICT(id) DO UPDATE SET value=excluded.value, changed_at=excluded.changed_at, changed_by=excluded.changed_by`,
		string(b), c.now().Format(time.RFC3339Nano), by)
	if err != nil {
		return fmt.Errorf("save alert settings: %w", err)
	}
	return nil
}

// Active reports whether any channel would send a category.
func (c *Center) Active(ctx context.Context, cat Category) bool {
	all, err := c.Channels.List(ctx)
	if err != nil {
		return false
	}
	return slices.ContainsFunc(all, func(ch Channel) bool { return c.Channels.Sends(ch) && ch.Wants(cat) })
}

// kindCloses reports whether a kind acts when a thing is over: PagerDuty
// resolves the page, the Slack app changes its message.
func kindCloses(kind string) bool { return kind == KindPagerDuty || kind == KindSlackApp }

// kindForPeople reports whether several alerts to a kind may become one
// message. Programs get every alert on its own.
func kindForPeople(kind string) bool { return kind != KindWebhook }

// Publish queues e once per channel that wants it. key names the alert: the
// same key is never queued twice for a channel. It returns to how many
// channels the alert will go.
func (c *Center) Publish(ctx context.Context, key string, e Event) (int, error) {
	if err := e.Validate(); err != nil {
		return 0, err
	}
	if strings.TrimSpace(key) == "" {
		return 0, errors.New("the alert has no key")
	}
	all, err := c.Channels.List(ctx)
	if err != nil {
		return 0, err
	}
	set, err := c.Settings(ctx)
	if err != nil {
		return 0, err
	}
	now := c.now()
	p := e.Prepared(now)
	body, err := json.Marshal(p)
	if err != nil {
		return 0, fmt.Errorf("queue alert: %w", err)
	}
	cat := CategoryOf(e.Type)
	expires := int64(0)
	if e.Approval != nil && !e.Approval.ExpiresAt.IsZero() && (e.Type == EventGuardApprovalRequested || e.Type == EventApprovalReminder) {
		expires = e.Approval.ExpiresAt.UnixMilli()
	}
	n := 0
	for _, ch := range all {
		answered := e.Type == EventApprovalAnswered
		if !c.Channels.Sends(ch) || !ch.Wants(cat) || (answered && !kindCloses(ch.Kind)) {
			continue
		}
		at := now
		if kindForPeople(ch.Kind) && !answered {
			if !p.Urgent {
				at = at.Add(time.Duration(set.GroupSeconds) * time.Second)
			}
			if !ch.IgnoreQuiet && (!p.Urgent || set.Quiet.HoldUrgent) {
				at = set.Quiet.Until(at)
			}
		}
		res, err := c.Channels.DB.ExecContext(ctx, `INSERT OR IGNORE INTO notify_queue(key,channel,category,urgent,event,state,not_before_ms,expires_ms,created_ms)
			VALUES(?,?,?,?,?,'waiting',?,?,?)`, key, ch.ID, string(cat), bit(p.Urgent), string(body), at.UnixMilli(), expires, now.UnixMilli())
		if err != nil {
			return n, fmt.Errorf("queue alert: %w", err)
		}
		if k, _ := res.RowsAffected(); k == 1 {
			n++
		}
	}
	return n, nil
}

// Drop takes alerts that still wait out of the queue, because what they say
// is no longer true (an approval that was answered).
func (c *Center) Drop(ctx context.Context, key string) error {
	_, err := c.Channels.DB.ExecContext(ctx, `UPDATE notify_queue SET state='dropped', error='no longer needed', done_ms=? WHERE key=? AND state='waiting'`,
		c.now().UnixMilli(), key)
	return err
}

// Queued reports whether an alert with this key was ever queued.
func (c *Center) Queued(ctx context.Context, key string) (bool, error) {
	var n int
	err := c.Channels.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM notify_queue WHERE key=?`, key).Scan(&n)
	return n > 0, err
}

// Waiting is the number of alerts still in the queue and when the next one
// is due.
func (c *Center) Waiting(ctx context.Context) (int, time.Time, error) {
	var n int
	var next int64
	err := c.Channels.DB.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(MIN(not_before_ms),0) FROM notify_queue WHERE state IN ('waiting','sending')`).Scan(&n, &next)
	if err != nil || n == 0 {
		return 0, time.Time{}, err
	}
	return n, time.UnixMilli(next).UTC(), nil
}

const (
	leaseFor    = 2 * time.Minute
	maxTries    = 6
	digestLines = 20
	keepQueue   = 30 * 24 * time.Hour
)

// retryIn is how long a channel that failed rests before the next try.
func retryIn(tries int) time.Duration {
	waits := []time.Duration{20 * time.Second, time.Minute, 5 * time.Minute, 15 * time.Minute, 30 * time.Minute}
	return waits[min(max(tries, 1), len(waits))-1]
}

type queued struct {
	id     int64
	tries  int
	urgent bool
	event  Event
}

// Deliver sends every alert that is due and returns how many messages went
// out. Two programs calling it at the same time never send the same alert.
func (c *Center) Deliver(ctx context.Context) (int, error) {
	return c.DeliverWithin(ctx, 0)
}

// DeliverWithin is Deliver for a program that has more to do: a channel that
// is slow or does not answer keeps sending in the background after this
// time, so it holds up no other channel. Each channel sends one thing at a
// time. Wait waits for the background.
func (c *Center) DeliverWithin(ctx context.Context, patience time.Duration) (int, error) {
	began, err := c.start(ctx)
	if err != nil {
		return 0, err
	}
	var late <-chan time.Time
	if patience > 0 {
		t := time.NewTimer(patience)
		defer t.Stop()
		late = t.C
	}
	total := 0
	var errs []error
	for _, d := range began {
		select {
		case <-d.done:
			total += d.sent
			errs = append(errs, d.err)
		case <-late:
			return total, errors.Join(errs...)
		}
	}
	return total, errors.Join(errs...)
}

// Wait waits for the messages that are on their way.
func (c *Center) Wait() { c.work.Wait() }

type delivery struct {
	done chan struct{}
	sent int
	err  error
}

// start begins sending to every channel that has something due and is not
// busy.
func (c *Center) start(ctx context.Context) ([]*delivery, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	db := c.Channels.DB
	due, err := c.due(ctx, now)
	if err != nil {
		return nil, fmt.Errorf("read the alert queue: %w", err)
	}
	due = slices.DeleteFunc(due, func(id string) bool { return c.sending[id] })
	if len(due) == 0 {
		return nil, nil
	}
	for _, id := range due {
		// Left by a program that ended while it was sending.
		if _, err := db.ExecContext(ctx, `UPDATE notify_queue SET state='waiting' WHERE channel=? AND state='sending' AND lease_ms<?`, id, now.UnixMilli()); err != nil {
			return nil, fmt.Errorf("read the alert queue: %w", err)
		}
	}
	if _, err := db.ExecContext(ctx, `UPDATE notify_queue SET state='dropped', error='the time to answer had run out', done_ms=? WHERE state='waiting' AND expires_ms>0 AND expires_ms<=?`,
		now.UnixMilli(), now.UnixMilli()); err != nil {
		return nil, fmt.Errorf("read the alert queue: %w", err)
	}
	set, err := c.Settings(ctx)
	if err != nil {
		return nil, err
	}
	if c.sending == nil {
		c.sending = map[string]bool{}
	}
	out := make([]*delivery, 0, len(due))
	for _, id := range due {
		d := &delivery{done: make(chan struct{})}
		out = append(out, d)
		c.sending[id] = true
		c.work.Add(1)
		go func() {
			defer c.work.Done()
			defer close(d.done)
			d.sent, d.err = c.deliverTo(ctx, id, set, now)
			c.mu.Lock()
			delete(c.sending, id)
			c.mu.Unlock()
		}()
	}
	return out, nil
}

// due lists the channels with something to send.
func (c *Center) due(ctx context.Context, now time.Time) ([]string, error) {
	rows, err := c.Channels.DB.QueryContext(ctx, `SELECT DISTINCT channel FROM notify_queue
		WHERE (state='waiting' AND not_before_ms<=?) OR (state='sending' AND lease_ms<?)`, now.UnixMilli(), now.UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// take claims everything that is due for a channel.
func (c *Center) take(ctx context.Context, id string, now time.Time) ([]queued, error) {
	rows, err := c.Channels.DB.QueryContext(ctx, `UPDATE notify_queue SET state='sending', lease_by=?, lease_ms=?, tries=tries+1
		WHERE channel=? AND state='waiting' AND not_before_ms<=? RETURNING id,tries,urgent,event`,
		core.NewID("lease"), now.Add(leaseFor).UnixMilli(), id, now.UnixMilli())
	if err != nil {
		return nil, fmt.Errorf("take alerts from the queue: %w", err)
	}
	defer rows.Close()
	var list []queued
	for rows.Next() {
		var q queued
		var urgent int
		var body string
		if err := rows.Scan(&q.id, &q.tries, &urgent, &body); err != nil {
			return nil, err
		}
		q.urgent = urgent == 1
		if err := json.Unmarshal([]byte(body), &q.event); err != nil {
			return nil, fmt.Errorf("read a queued alert: %w", err)
		}
		list = append(list, q)
	}
	slices.SortFunc(list, func(a, b queued) int { return cmp.Compare(a.id, b.id) })
	return list, rows.Err()
}

func (c *Center) deliverTo(ctx context.Context, id string, set Settings, now time.Time) (int, error) {
	db := c.Channels.DB
	ch, err := c.Channels.Get(ctx, id)
	if err != nil && !errors.Is(err, ErrNoChannel) {
		return 0, err
	}
	if err != nil || !ch.Enabled {
		_, uerr := db.ExecContext(ctx, `UPDATE notify_queue SET state='dropped', error='the channel is off', done_ms=? WHERE channel=? AND state='waiting'`, now.UnixMilli(), id)
		return 0, uerr
	}
	if !c.Channels.Sends(ch) {
		return 0, nil // a program with network access sends it
	}
	list, err := c.take(ctx, id, now)
	if err != nil || len(list) == 0 {
		return 0, err
	}
	n, err := c.Channels.Notifier(ch)
	if err != nil {
		c.logf("Alert channel %s: %v", id, err)
		return 0, c.finish(ctx, list, now, "", err)
	}
	group := kindForPeople(ch.Kind)
	var recent int
	if group {
		if err := db.QueryRowContext(ctx, `SELECT COUNT(DISTINCT message) FROM notify_queue WHERE channel=? AND state='sent' AND done_ms>?`,
			id, now.Add(-time.Minute).UnixMilli()).Scan(&recent); err != nil {
			return 0, err
		}
		if ch.Kind == KindPagerDuty {
			recent = -len(list) // each urgent alert is its own page there
		}
	}
	log := &DeliveryLog{DB: db.DB, Now: c.Now}
	sent := 0
	for _, m := range batches(list, group, set.MaxPerMinute-recent) {
		start := time.Now()
		e := m[0].event
		if len(m) > 1 {
			e = digest(m, now)
		}
		tries, serr := n.Send(ctx, e)
		r := Result{Channel: id, EventID: e.ID, OK: serr == nil, Attempts: tries, Duration: time.Since(start)}
		if serr != nil {
			r.Error = redact.String(serr.Error())
			c.logf("Alert channel %s: %s", id, r.Error)
		} else {
			sent++
		}
		if err := log.Record(context.WithoutCancel(ctx), e, r); err != nil {
			c.logf("%v", err)
		}
		if err := c.finish(ctx, m, c.now(), e.ID, serr); err != nil {
			return sent, err
		}
	}
	return sent, nil
}

// batches splits what is due into messages: urgent alerts one by one, the
// rest together, and what is over the limit of the minute together.
func batches(list []queued, group bool, room int) [][]queued {
	var out [][]queued
	if !group {
		for i := range list {
			out = append(out, list[i:i+1])
		}
		return out
	}
	var single, rest, over []queued
	for _, q := range list {
		switch {
		case q.event.Closes:
			// It ends an earlier message, so it is never folded into others.
			out = append(out, []queued{q})
		case q.urgent:
			single = append(single, q)
		default:
			rest = append(rest, q)
		}
	}
	if len(rest) > 0 {
		room--
	}
	for i, q := range single {
		if room > 1 || (room == 1 && i == len(single)-1) {
			out = append(out, []queued{q})
			room--
			continue
		}
		over = append(over, q)
	}
	if len(over) > 0 {
		out = append(out, over)
	}
	if len(rest) > 0 {
		out = append(out, rest)
	}
	return out
}

// digest is one message for several alerts.
func digest(m []queued, now time.Time) Event {
	e := Event{ID: core.NewID("msg"), Time: now, Type: m[0].event.Type, Title: fmt.Sprintf("%d alerts from Kestiro", len(m))}
	same, approvals := true, true
	var lines []string
	add := func(to *[]string, more []string) {
		for _, x := range more {
			if !slices.Contains(*to, x) {
				*to = append(*to, x)
			}
		}
	}
	for i, q := range m {
		ev := q.event
		same = same && ev.Type == e.Type
		approvals = approvals && (ev.Type == EventGuardApprovalRequested || ev.Type == EventApprovalReminder)
		if ev.Severity.Rank() > e.Severity.Rank() {
			e.Severity = ev.Severity
		}
		e.Urgent = e.Urgent || ev.Urgent
		add(&e.Recipients, ev.Recipients)
		add(&e.Mentions, ev.Mentions)
		if e.Link == "" {
			e.Link = ev.Link
		}
		if i >= digestLines {
			continue
		}
		line := ev.Title
		if lbl := FindingLabel(ev.FindingSeq); lbl != "" {
			line = lbl + ": " + line
		}
		if ev.Approval != nil && ev.Approval.Command != "" {
			line += " (" + ev.Approval.Command + ")"
		}
		lines = append(lines, "- "+line)
	}
	if len(m) > digestLines {
		lines = append(lines, fmt.Sprintf("- and %d more", len(m)-digestLines))
	}
	switch {
	case approvals:
		e.Title = fmt.Sprintf("%d actions wait for your answer", len(m))
	case !same:
		e.Type = EventMonitorAlert
	}
	e.Summary = strings.Join(lines, "\n")
	return e
}

// finish records the outcome of one message for its alerts.
func (c *Center) finish(ctx context.Context, m []queued, now time.Time, message string, serr error) error {
	// The outcome counts even when the caller was told to stop.
	ctx = context.WithoutCancel(ctx)
	for _, q := range m {
		state, msg, next := "sent", "", int64(0)
		if serr != nil {
			state, msg = "waiting", redact.String(serr.Error())
			next = now.Add(retryIn(q.tries)).UnixMilli()
			if q.tries >= maxTries || errors.Is(serr, errPermanent) {
				state = "failed"
			}
		}
		if _, err := c.Channels.DB.ExecContext(ctx, `UPDATE notify_queue SET state=?, error=?, message=?, lease_ms=0, lease_by='', done_ms=?,
			not_before_ms=CASE WHEN ?>0 THEN ? ELSE not_before_ms END WHERE id=? AND state='sending'`,
			state, msg, message, c.now().UnixMilli(), next, next, q.id); err != nil {
			return fmt.Errorf("record the alert: %w", err)
		}
	}
	return nil
}

// Outcome is what became of one alert on one channel.
type Outcome struct {
	Channel string
	Type    string
	Title   string
	// State is waiting, sending, sent, failed or dropped.
	State string
	Error string
	Tries int
	At    time.Time
}

// About lists the alerts whose key starts with prefix, oldest first.
func (c *Center) About(ctx context.Context, prefix string) ([]Outcome, error) {
	rows, err := c.Channels.DB.QueryContext(ctx, `SELECT channel, event, state, error, tries, created_ms, done_ms FROM notify_queue
		WHERE substr(key, 1, ?) = ? ORDER BY id LIMIT 200`, utf8.RuneCountInString(prefix), prefix)
	if err != nil {
		return nil, fmt.Errorf("list alerts: %w", err)
	}
	defer rows.Close()
	var out []Outcome
	for rows.Next() {
		var o Outcome
		var raw string
		var made, done int64
		if err := rows.Scan(&o.Channel, &raw, &o.State, &o.Error, &o.Tries, &made, &done); err != nil {
			return nil, fmt.Errorf("read an alert: %w", err)
		}
		var e Event
		if err := json.Unmarshal([]byte(raw), &e); err != nil {
			return nil, fmt.Errorf("read an alert: %w", err)
		}
		o.Type, o.Title = e.Type, e.Title
		if done == 0 {
			done = made
		}
		o.At = time.UnixMilli(done).UTC()
		out = append(out, o)
	}
	return out, rows.Err()
}

// Clean removes old rows.
func (c *Center) Clean(ctx context.Context) error {
	before := c.now().Add(-keepQueue)
	if _, err := c.Channels.DB.ExecContext(ctx, `DELETE FROM notify_queue WHERE state IN ('sent','failed','dropped') AND done_ms<?`, before.UnixMilli()); err != nil {
		return err
	}
	_, err := c.Channels.DB.ExecContext(ctx, `DELETE FROM notify_slack_messages WHERE at<?`, before.Format(time.RFC3339Nano))
	return err
}
