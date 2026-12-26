// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package approvals

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/notify"
	"github.com/codefreex/kestiro/pkg/store"
)

var (
	defaultMu       sync.RWMutex
	defaultNotifier func(db *store.DB) Notifier
)

// SetDefaultNotifier sets who is told about requests of every service that
// was made without notifiers of its own. The kestiro program sets it at the
// start, so an action held by any command, gateway or hook reaches people.
func SetDefaultNotifier(f func(db *store.DB) Notifier) {
	defaultMu.Lock()
	defer defaultMu.Unlock()
	defaultNotifier = f
}

func (s *Service) notifiers() []Notifier {
	if len(s.opts.Notifiers) > 0 {
		return s.opts.Notifiers
	}
	defaultMu.RLock()
	f := defaultNotifier
	defaultMu.RUnlock()
	if f == nil {
		return nil
	}
	if n := f(s.db); n != nil {
		return []Notifier{n}
	}
	return nil
}

// answeredFor is how long after the answer an open alert is still closed.
const answeredFor = 24 * time.Hour

// Alerts tells people about held actions: at once, again before the time
// runs out, and when it ran out. Any Kestiro program may run it; the alert
// queue in the shared database keeps each message single.
type Alerts struct {
	S      *Service
	Center *notify.Center
	// Link is the page where a request can be answered, or empty.
	Link func(ctx context.Context, id string) string

	mu   sync.Mutex
	done map[string]bool
}

func alertKey(id, what string) string { return "approval:" + id + ":" + what }

// Name implements Notifier.
func (a *Alerts) Name() string { return "alerts" }

// NotifyApproval implements Notifier: it queues the alert for a new request.
func (a *Alerts) NotifyApproval(ctx context.Context, r Record) error {
	_, err := a.Center.Publish(ctx, alertKey(r.ID, "new"), a.event(ctx, r, notify.EventGuardApprovalRequested))
	return err
}

// event adds the people and the link to the text of a request.
func (a *Alerts) event(ctx context.Context, r Record, eventType string) notify.Event {
	e := AlertFor(r)
	now := a.S.now()
	switch eventType {
	case notify.EventApprovalReminder:
		e.Title = "Reminder, " + timeLeft(r.ExpiresAt.Sub(now)) + " left: " + what(r)
	case notify.EventApprovalExpired:
		e.Title = "Timed out, denied: " + what(r)
		e.Summary = "Nobody answered in time, so Kestiro denied it. Nothing was done."
		e.Approval, e.Closes, e.Fields = nil, true, []notify.Field{{Label: "Affects", Value: r.Target}, {Label: "Asked by", Value: r.Who}}
	case notify.EventApprovalAnswered:
		e.Title = answerText(r)
		e.Summary, e.Approval, e.Closes, e.Fields = "", nil, true, nil
	}
	e.ID, e.Type, e.Time = core.NewID("msg"), eventType, now
	if a.Link != nil {
		e.Link = a.Link(ctx, r.ID)
	}
	if people, err := a.S.WhoMayApprove(ctx, r); err == nil {
		for _, p := range people {
			if p.Email != "" {
				e.Recipients = append(e.Recipients, p.Email)
			}
			if p.SlackUser != "" {
				e.Mentions = append(e.Mentions, p.SlackUser)
			}
		}
	}
	return e
}

func answerText(r Record) string {
	reason := ""
	if r.Reason != "" {
		reason = ": " + r.Reason
	}
	switch r.Status {
	case StatusApproved:
		return "Approved by " + r.DecidedBy + reason
	case StatusDenied:
		return "Denied by " + r.DecidedBy + reason
	}
	return "No longer needed" + reason
}

// Step looks once at every request: new ones are announced, the reminder is
// sent when it is due, and requests that ended are closed. It reports how
// many requests still wait.
func (a *Alerts) Step(ctx context.Context) (int, error) {
	if _, err := a.S.ExpireDue(ctx); err != nil {
		return 0, err
	}
	set, err := a.Center.Settings(ctx)
	if err != nil {
		return 0, err
	}
	open, err := a.S.List(ctx, Filter{Status: StatusPending, Limit: 500})
	if err != nil {
		return 0, err
	}
	now := a.S.now()
	var errs []error
	for _, r := range open {
		if !a.seen(alertKey(r.ID, "new")) {
			if err := a.NotifyApproval(ctx, r); err != nil {
				errs = append(errs, err)
				continue
			}
			a.mark(alertKey(r.ID, "new"))
		}
		at, ok := remindAt(r, time.Duration(set.ReminderMinutes)*time.Minute)
		if key := alertKey(r.ID, "reminder"); ok && !now.Before(at) && !a.seen(key) {
			if _, err := a.Center.Publish(ctx, key, a.event(ctx, r, notify.EventApprovalReminder)); err != nil {
				errs = append(errs, err)
				continue
			}
			a.mark(key)
		}
	}
	if err := a.ended(ctx, now); err != nil {
		errs = append(errs, err)
	}
	return len(open), errors.Join(errs...)
}

// remindAt is when the second message goes out: lead before the end, but
// never in the first half of a short request.
func remindAt(r Record, lead time.Duration) (time.Time, bool) {
	total := r.ExpiresAt.Sub(r.CreatedAt)
	if lead <= 0 || total < 30*time.Second {
		return time.Time{}, false
	}
	return r.ExpiresAt.Add(-min(lead, total/2)), true
}

// ended closes the alerts of requests that were answered, withdrawn or
// denied because nobody answered.
func (a *Alerts) ended(ctx context.Context, now time.Time) error {
	rows, err := a.S.db.QueryContext(ctx, `SELECT `+cols+` FROM approvals WHERE status<>'pending' AND decided_at>?
		AND EXISTS(SELECT 1 FROM notify_queue q WHERE q.key='approval:'||approvals.id||':new')
		AND NOT EXISTS(SELECT 1 FROM notify_queue q WHERE q.key='approval:'||approvals.id||':end') LIMIT 200`,
		now.Add(-answeredFor).UTC().Format(tsFormat))
	if err != nil {
		return fmt.Errorf("read answered requests: %w", err)
	}
	var list []Record
	for rows.Next() {
		r, err := scan(rows)
		if err != nil {
			rows.Close()
			return err
		}
		list = append(list, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, r := range list {
		key := alertKey(r.ID, "end")
		if a.seen(key) {
			continue
		}
		for _, k := range []string{"new", "reminder"} {
			if err := a.Center.Drop(ctx, alertKey(r.ID, k)); err != nil {
				return err
			}
		}
		kind := notify.EventApprovalAnswered
		if r.Status == StatusExpired {
			kind = notify.EventApprovalExpired
		}
		if _, err := a.Center.Publish(ctx, key, a.event(ctx, r, kind)); err != nil {
			return err
		}
		a.mark(key)
	}
	return nil
}

func (a *Alerts) seen(key string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.done[key]
}

func (a *Alerts) mark(key string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.done == nil || len(a.done) > 20000 {
		a.done = map[string]bool{}
	}
	a.done[key] = true
}

// Forget makes the next Step announce open requests again to channels that
// were added since. Channels that have the alert do not get it twice.
func (a *Alerts) Forget() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.done = nil
}

// timeLeft says a duration the way a person would.
func timeLeft(d time.Duration) string {
	switch {
	case d < time.Minute:
		return "less than a minute"
	case d < 90*time.Second:
		return "1 minute"
	case d < 2*time.Hour:
		return fmt.Sprintf("%d minutes", int((d+30*time.Second)/time.Minute))
	}
	return fmt.Sprintf("%d hours", int((d+30*time.Minute)/time.Hour))
}

// what is the action in one short line.
func what(r Record) string {
	s := strings.Join(strings.Fields(r.What), " ")
	if c := []rune(s); len(c) > 110 {
		return string(c[:109]) + "…"
	}
	return s
}

// risk says in plain words what could go wrong, and how serious it is.
func risk(r Record) (string, core.Severity) {
	switch {
	case r.Gate && strings.TrimSpace(r.Undo) == "":
		return "High. It is one of the actions Kestiro never does without a person, and it cannot be undone.", core.SevHigh
	case r.Gate:
		return "High. It is one of the actions Kestiro never does without a person.", core.SevHigh
	case strings.TrimSpace(r.Undo) == "":
		return "Medium. Kestiro knows no way to undo it.", core.SevMedium
	}
	return "Low. It can be undone.", core.SevLow
}
