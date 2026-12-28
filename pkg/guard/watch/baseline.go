// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package watch

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/guard/engine"
	"github.com/codefreex/kestiro/pkg/guard/policy"
)

// Normal behaviour, per agent and per service (the MCP server, API or
// database the calls go to). Kestiro learns which tools, places, people and
// kinds of data belong to an agent and how much it does in an hour. While it
// learns it says nothing. After that each new thing has a weight; what is
// new within one hour is added up, so one new page to read is nothing and a
// new place to send to, at a new hour, ten times as often, is a lot.

const (
	scopeAgent   = "agent"
	scopeService = "service"

	// learnDays and learnCalls are what Kestiro must have seen of an agent
	// before it can say what is unusual.
	learnDays  = policy.LearnDays
	learnCalls = policy.LearnCalls
	// normalAfter is the number of different days after which something new
	// is normal when nobody objected.
	normalAfter = 5
	// driftWindow is how long new things count together.
	driftWindow = time.Hour

	driftTell  = 0.5 // tell people
	driftLarge = 1.0 // do what the policy says (hold or block when chosen)

	profileFresh = 5 * time.Second // how long a loaded profile is used
	minBurst     = 30              // calls in an hour that are never a burst

	maxHabits = 5000                // things looked at of one agent or service
	unwritten = 10 * time.Second    // how long something learned can wait to be written
	habitsFor = 90 * 24 * time.Hour // how long something is remembered that is not done any more
)

type habit struct {
	first  time.Time
	day    string
	days   int
	weight float64
}

// profile is what is known about one agent or service.
type profile struct {
	first                  time.Time
	days                   int
	calls                  int64
	hour, day              string
	hourCalls, hourRefused int64
	peakCalls, peakRefused int64
	dayMoney, peakMoney    int64
	habits                 map[string]*habit // feature \x00 value
	loaded                 time.Time
	found                  bool
	distinct               map[string]int // feature -> number of values
}

func (p *profile) learned() bool { return p.found && p.days >= learnDays && p.calls >= learnCalls }

func pkey(scope, name string) string { return scope + "\x00" + name }

func (w *Watch) profile(scope, name string, now time.Time) *profile {
	k := pkey(scope, name)
	w.mu.Lock()
	p := w.profiles[k]
	later := w.caching()
	w.mu.Unlock()
	if p != nil && later && time.Since(p.loaded) < profileFresh {
		return p
	}
	if w.db == nil {
		return &profile{habits: map[string]*habit{}, distinct: map[string]int{}}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	q, err := w.load(ctx, scope, name)
	if err != nil {
		if p != nil {
			return p
		}
		return &profile{habits: map[string]*habit{}, distinct: map[string]int{}}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if p != nil && p != w.profiles[k] && w.profiles[k] != nil {
		p = w.profiles[k] // another call loaded it meanwhile
	}
	if later && p != nil {
		// What waits to be written is only in the old copy.
		for hk, h := range p.habits {
			if q.habits[hk] == nil && now.Sub(h.first) < unwritten {
				q.habits[hk] = h
				f, _, _ := strings.Cut(hk, "\x00")
				q.distinct[f]++
			}
		}
		if p.hour == q.hour {
			q.hourCalls, q.hourRefused = max(q.hourCalls, p.hourCalls), max(q.hourRefused, p.hourRefused)
		} else if p.hour > q.hour {
			q.hour, q.hourCalls, q.hourRefused = p.hour, p.hourCalls, p.hourRefused
		}
		if !q.found && p.found {
			q.found, q.first, q.days, q.calls, q.day = true, p.first, p.days, p.calls, p.day
		}
	}
	if len(w.profiles) > 5000 {
		clear(w.profiles)
	}
	w.profiles[k] = q
	return q
}

func (w *Watch) load(ctx context.Context, scope, name string) (*profile, error) {
	p := &profile{habits: map[string]*habit{}, distinct: map[string]int{}, loaded: time.Now()}
	var first, last string
	err := w.db.QueryRowContext(ctx, `SELECT first_at,last_at,last_day,days,calls,hour,hour_calls,hour_refused,peak_calls,peak_refused,day_money,peak_money
		FROM guard_profiles WHERE scope=? AND name=?`, scope, name).
		Scan(&first, &last, &p.day, &p.days, &p.calls, &p.hour, &p.hourCalls, &p.hourRefused, &p.peakCalls, &p.peakRefused, &p.dayMoney, &p.peakMoney)
	if errors.Is(err, sql.ErrNoRows) {
		return p, nil
	}
	if err != nil {
		return nil, err
	}
	p.first, p.found = parseTime(first), true
	rows, err := w.db.QueryContext(ctx, `SELECT feature,value,first_at,last_day,days,weight FROM guard_habits WHERE scope=? AND name=? ORDER BY last_at DESC LIMIT ?`, scope, name, maxHabits)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var f, v, at string
		h := &habit{}
		if err := rows.Scan(&f, &v, &at, &h.day, &h.days, &h.weight); err != nil {
			return nil, err
		}
		h.first = parseTime(at)
		p.habits[f+"\x00"+v] = h
		p.distinct[f]++
	}
	return p, rows.Err()
}

// trait is one thing about a call that can be new.
type trait struct {
	feature, value string
	weight         float64
	say            string
}

func hourText(t time.Time) string { return t.UTC().Format("2006-01-02T15") }
func dayText(t time.Time) string  { return t.UTC().Format("2006-01-02") }

// partOfDay is a third of a day in local time.
func partOfDay(t time.Time) string {
	h := t.Local().Hour() / 4 * 4
	return fmt.Sprintf("%02d:00-%02d:00", h, h+4)
}

// serviceOf names what a call goes to.
func serviceOf(c *engine.Call) string {
	if c.Server != "" {
		return c.Server
	}
	if h := hostsOf(c); len(h) > 0 {
		return h[0]
	}
	return ""
}

func hostsOf(c *engine.Call) []string {
	var out []string
	seen := map[string]bool{}
	add := func(s string) {
		h := policy.SiteOf(s)
		if i := strings.LastIndexByte(s, '@'); i >= 0 && !strings.Contains(s, "://") {
			h = strings.ToLower(s[i+1:])
		}
		if h != "" && strings.Contains(h, ".") && !strings.ContainsAny(h, " \t") && len(h) < 200 && !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	for _, r := range engine.Recipients(c) {
		add(r)
	}
	for _, n := range []string{"url", "uri", "href", "endpoint", "webhook", "webhook_url", "callback_url"} {
		if s, ok := c.Args[n].(string); ok {
			if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
				add(u.Hostname())
			}
		}
	}
	return out
}

func agentTraits(c *engine.Call, kind policy.ToolKind, data []string, now time.Time) []trait {
	tool := c.Tool
	if c.Server != "" {
		tool = c.Server + "/" + c.Tool
	}
	out := []trait{{"tool", tool, 0.3, "uses " + c.Tool + " for the first time"}}
	if kind == policy.KindWrite {
		out[0].weight = 0.5
	}
	for _, h := range hostsOf(c) {
		out = append(out, trait{"place", h, 0.5, "reaches " + h + " for the first time"})
	}
	if kind == policy.KindWrite {
		for _, d := range data {
			out = append(out, trait{"data", d, 0.4, "sends " + strings.ReplaceAll(d, "_", " ") + " for the first time"})
		}
	}
	if c.UserID != "" {
		out = append(out, trait{"person", strings.ToLower(c.UserID), 0.2, "works for " + c.UserID + " for the first time"})
	}
	return append(out, trait{"time", partOfDay(now), 0.2, "works between " + strings.Replace(partOfDay(now), "-", " and ", 1) + ", when it normally does not"})
}

func serviceTraits(c *engine.Call, kind policy.ToolKind, now time.Time) []trait {
	w := 0.3
	if kind == policy.KindWrite {
		w = 0.5
	}
	return []trait{
		{"agent", agentOf(c), 0.5, "is used by the agent " + agentOf(c) + " for the first time"},
		{"tool", c.Tool, w, "gets " + c.Tool + " calls for the first time"},
		{"time", partOfDay(now), 0.2, "is used between " + strings.Replace(partOfDay(now), "-", " and ", 1) + ", when it normally is not"},
	}
}

// openness lowers the weight of a kind of thing the agent often has new
// ones of: a research agent reaches a new site every few minutes.
func (p *profile) openness(feature string) float64 {
	n := p.distinct[feature]
	switch {
	case feature == "time":
		return 1
	case n > 40:
		return 0.1
	case n > 20:
		return 0.25
	case n > 10:
		return 0.5
	}
	return 1
}

func (h *habit) normal() bool { return h.weight == 0 || h.days >= normalAfter }

type drift struct {
	score float64
	says  []string
	about []string // feature=value
}

func (w *Watch) drift(scope, name string, ts []trait, now time.Time) drift {
	p := w.profile(scope, name, now)
	// Other calls add to the same profile.
	w.mu.Lock()
	defer w.mu.Unlock()
	return p.drift(ts, now)
}

// drift adds up what is new in this call and what was new within the hour.
func (p *profile) drift(ts []trait, now time.Time) drift {
	var d drift
	if !p.learned() {
		return d
	}
	inCall := map[string]bool{}
	fresh := false
	for _, t := range ts {
		k := t.feature + "\x00" + t.value
		inCall[k] = true
		h := p.habits[k]
		if h != nil && (h.normal() || now.Sub(h.first) > driftWindow) {
			continue
		}
		weight := t.weight * p.openness(t.feature)
		if h == nil {
			fresh = true
		}
		d.score += weight
		d.says = append(d.says, t.say)
		d.about = append(d.about, t.feature+"="+t.value)
	}
	for k, h := range p.habits {
		if !inCall[k] && !h.normal() && now.Sub(h.first) <= driftWindow {
			d.score += h.weight
		}
	}
	calls, no := int64(1), int64(0)
	if p.hour == hourText(now) {
		calls, no = p.hourCalls+1, p.hourRefused
	}
	peak := max(p.peakCalls, 10)
	if calls > minBurst && calls > 3*peak {
		fresh = true
		if calls > 10*peak {
			d.score++
		} else {
			d.score += 0.6
		}
		d.says = append(d.says, fmt.Sprintf("makes %d calls in this hour, and normally no more than %d", calls, p.peakCalls))
		d.about = append(d.about, "calls=many")
	}
	if no >= 10 && no > 5*max(p.peakRefused, 1) {
		fresh = true
		d.score += 0.6
		d.says = append(d.says, fmt.Sprintf("was refused %d times in this hour", no))
		d.about = append(d.about, "refused=many")
	}
	// Going on with something that was told already is not news; new things
	// are what brings the score up.
	if !fresh && d.score < driftLarge {
		return drift{}
	}
	return d
}

func pickUnusual(p *policy.Policy) policy.Reaction { return p.Detect.UnusualBehavior }

// anyWants reports whether a layer asks for the check, or nobody says
// anything and the default is not off.
func anyWants(set *policy.Set, pick func(*policy.Policy) policy.Reaction, def policy.Reaction) bool {
	return set.Reaction(false, pick, def) != policy.ReactOff
}

func dataOf(f *policy.Facts) []string {
	if f.DLP == nil {
		return nil
	}
	var out []string
	for _, n := range []string{"secrets", "card_numbers", "bulk_pii", "pii"} {
		if f.DLP(n) {
			out = append(out, n)
		}
	}
	return out
}

func (w *Watch) lookUnusual(c *engine.Call, set *policy.Set, f *policy.Facts, now time.Time) []engine.Notice {
	if !anyWants(set, pickUnusual, policy.DefaultUnusualBehavior) {
		return nil
	}
	var out []engine.Notice
	agent := agentOf(c)
	d := w.drift(scopeAgent, agent, agentTraits(c, f.Kind, dataOf(f), now), now)
	if n, ok := unusual(set, d, "This is unusual for "+agent+": it ", scopeAgent, agent); ok {
		out = append(out, n)
	}
	if s := serviceOf(c); s != "" {
		d := w.drift(scopeService, s, serviceTraits(c, f.Kind, now), now)
		// One change is told once: the agent's own notice says it already
		// unless the service sees something the agent's does not.
		if len(out) == 0 || d.score >= driftLarge {
			if n, ok := unusual(set, d, "This is unusual for "+s+": it ", scopeService, s); ok {
				out = append(out, n)
			}
		}
	}
	return out
}

func unusual(set *policy.Set, d drift, start, scope, name string) (engine.Notice, bool) {
	if d.score < driftTell || len(d.says) == 0 {
		return engine.Notice{}, false
	}
	sort.Strings(d.about)
	text := strings.Join(d.says, ", and it ")
	n, ok := engine.React(set, pickUnusual, policy.DefaultUnusualBehavior, RuleUnusual, start+text+".", scope+"\x00"+name+"\x00"+strings.Join(d.about, "\x01"))
	if ok && d.score < driftLarge {
		// Small changes are told, never held.
		n.Would, n.Action = policy.Allow, policy.Allow
	}
	return n, ok
}

// learn adds a call that runs to the profiles.
func (w *Watch) learn(c *engine.Call, d *engine.Decision, now time.Time, approved bool) {
	var money int64
	if d.Money != nil {
		money = d.Money.AmountMinor
	}
	sent := map[string]bool{}
	for _, n := range d.DLP {
		sent[n] = true
	}
	var data []string
	for _, n := range []string{"secrets", "card_numbers", "bulk_pii", "pii"} {
		if sent[n] {
			data = append(data, n)
		}
	}
	w.add(scopeAgent, agentOf(c), agentTraits(c, d.Kind, data, now), now, 1, 0, money, approved)
	if s := serviceOf(c); s != "" {
		w.add(scopeService, s, serviceTraits(c, d.Kind, now), now, 1, 0, money, approved)
	}
}

func (w *Watch) learnRefused(c *engine.Call, now time.Time) {
	w.add(scopeAgent, agentOf(c), nil, now, 0, 1, 0, false)
	if s := serviceOf(c); s != "" {
		w.add(scopeService, s, nil, now, 0, 1, 0, false)
	}
}

// grow is how far one hour may raise what counts as normal: a burst that
// was unusual must not make the next, larger one normal.
func grow(peak, seen int64, learned bool) int64 {
	if learned {
		seen = min(seen, max(peak*3/2, 10))
	}
	return max(peak, seen)
}

func (w *Watch) add(scope, name string, ts []trait, now time.Time, calls, refused, money int64, approved bool) {
	p := w.profile(scope, name, now)
	hour, day, at := hourText(now), dayText(now), now.UTC().Format(tsFormat)
	w.mu.Lock()
	learned := p.learned()
	newDay := p.found && p.day != day
	if !p.found {
		p.found, p.first, p.day, p.days = true, now, day, 1
	} else if p.day != day {
		p.peakMoney = grow(p.peakMoney, p.dayMoney, learned)
		p.day, p.dayMoney = day, 0
		p.days++
	}
	if p.hour != hour {
		p.peakCalls, p.peakRefused = grow(p.peakCalls, p.hourCalls, learned), grow(p.peakRefused, p.hourRefused, learned)
		p.hour, p.hourCalls, p.hourRefused = hour, 0, 0
	}
	p.calls += calls
	p.hourCalls += calls
	p.hourRefused += refused
	p.dayMoney += money
	var changed []trait
	full := newDay
	for _, t := range ts {
		k := t.feature + "\x00" + t.value
		h := p.habits[k]
		switch {
		case h == nil:
			if !learned || approved {
				t.weight = 0
			} else {
				t.weight *= p.openness(t.feature)
			}
			p.habits[k] = &habit{first: now, day: day, days: 1, weight: t.weight}
			p.distinct[t.feature]++
			full = full || len(p.habits) > maxHabits && len(p.habits)%500 == 0
		case h.day != day:
			h.day = day
			h.days++
			t.weight = h.weight
		case approved && h.weight != 0:
			h.weight, t.weight = 0, 0
		default:
			continue
		}
		changed = append(changed, t)
	}
	w.mu.Unlock()
	w.write(func(ctx context.Context, tx *sql.Tx) error {
		// The counters are added up in the database, because other programs
		// count calls of the same agent there too.
		if _, err := tx.ExecContext(ctx, `INSERT INTO guard_profiles(scope,name,first_at,last_at,last_day,days,calls,hour,hour_calls,hour_refused,day_money)
			VALUES(?1,?2,?3,?3,?4,1,?5,?6,?5,?7,?8) ON CONFLICT(scope,name) DO UPDATE SET
			peak_calls=CASE WHEN hour<>?6 THEN MAX(peak_calls, CASE WHEN ?9 THEN MIN(hour_calls, MAX(peak_calls*3/2,10)) ELSE hour_calls END) ELSE peak_calls END,
			peak_refused=CASE WHEN hour<>?6 THEN MAX(peak_refused, CASE WHEN ?9 THEN MIN(hour_refused, MAX(peak_refused*3/2,10)) ELSE hour_refused END) ELSE peak_refused END,
			peak_money=CASE WHEN last_day<>?4 THEN MAX(peak_money, CASE WHEN ?9 THEN MIN(day_money, MAX(peak_money*3/2,10)) ELSE day_money END) ELSE peak_money END,
			hour_calls=CASE WHEN hour<>?6 THEN ?5 ELSE hour_calls+?5 END,
			hour_refused=CASE WHEN hour<>?6 THEN ?7 ELSE hour_refused+?7 END,
			day_money=CASE WHEN last_day<>?4 THEN ?8 ELSE day_money+?8 END,
			days=days+(last_day<>?4), calls=calls+?5, hour=?6, last_day=?4, last_at=?3`,
			scope, name, at, day, calls, hour, refused, money, learned); err != nil {
			return err
		}
		if newDay {
			if _, err := tx.ExecContext(ctx, `DELETE FROM guard_habits WHERE scope=? AND name=? AND last_at<?`, scope, name, now.Add(-habitsFor).UTC().Format(tsFormat)); err != nil {
				return err
			}
		}
		for _, t := range changed {
			if _, err := tx.ExecContext(ctx, `INSERT INTO guard_habits(scope,name,feature,value,first_at,last_at,last_day,days,weight) VALUES(?1,?2,?3,?4,?5,?5,?6,1,?7)
				ON CONFLICT(scope,name,feature,value) DO UPDATE SET days=days+(last_day<>?6), last_day=?6, last_at=?5, weight=MIN(weight,?7)`,
				scope, name, t.feature, t.value, at, day, t.weight); err != nil {
				return err
			}
		}
		if full {
			_, err := tx.ExecContext(ctx, `DELETE FROM guard_habits WHERE scope=?1 AND name=?2 AND (feature,value) IN
				(SELECT feature,value FROM guard_habits WHERE scope=?1 AND name=?2 ORDER BY last_at DESC LIMIT -1 OFFSET ?3)`, scope, name, maxHabits)
			return err
		}
		return nil
	})
}

// accept makes the things a notice was about normal.
func (w *Watch) accept(ctx context.Context, about string) error {
	parts := strings.SplitN(about, "\x00", 3)
	if len(parts) != 3 {
		return nil
	}
	now := w.now()
	for _, fv := range strings.Split(parts[2], "\x01") {
		f, v, _ := strings.Cut(fv, "=")
		var err error
		switch f {
		case "calls":
			_, err = w.db.ExecContext(ctx, `UPDATE guard_profiles SET peak_calls=MAX(peak_calls,hour_calls) WHERE scope=? AND name=?`, parts[0], parts[1])
		case "refused":
			_, err = w.db.ExecContext(ctx, `UPDATE guard_profiles SET peak_refused=MAX(peak_refused,hour_refused) WHERE scope=? AND name=?`, parts[0], parts[1])
		default:
			_, err = w.db.ExecContext(ctx, `INSERT INTO guard_habits(scope,name,feature,value,first_at,last_at,last_day,days,weight) VALUES(?1,?2,?3,?4,?5,?5,?6,1,0)
				ON CONFLICT(scope,name,feature,value) DO UPDATE SET weight=0`, parts[0], parts[1], f, v, now.UTC().Format(tsFormat), dayText(now))
		}
		if err != nil {
			return fmt.Errorf("keep what is normal: %w", err)
		}
	}
	w.mu.Lock()
	delete(w.profiles, pkey(parts[0], parts[1]))
	w.mu.Unlock()
	return nil
}

// Behaviour is what Kestiro knows about one agent or service.
type Behaviour struct {
	Scope string `json:"scope"` // agent or service
	Name  string `json:"name"`
	// Learning is set while Kestiro has not seen enough to say what is
	// unusual.
	Learning  bool      `json:"learning"`
	Since     time.Time `json:"since"`
	LastAt    time.Time `json:"last_at"`
	Days      int       `json:"days"`
	Calls     int64     `json:"calls"`
	NeedDays  int       `json:"need_days"`
	NeedCalls int       `json:"need_calls"`
	// HourCalls is this hour, PeakCalls the busiest normal hour.
	HourCalls int64   `json:"hour_calls"`
	PeakCalls int64   `json:"peak_calls"`
	Habits    []Habit `json:"habits"`
}

// Habit is one thing an agent does or did.
type Habit struct {
	Feature string    `json:"feature"` // tool, place, data, person, time, agent
	Value   string    `json:"value"`
	First   time.Time `json:"first_at"`
	Last    time.Time `json:"last_at"`
	Days    int       `json:"days"`
	// New is set for what is not normal yet.
	New bool `json:"new"`
}

// Behaviours lists the profiles, the most recent first. name "" means all.
func (w *Watch) Behaviours(ctx context.Context, scope, name string) ([]Behaviour, error) {
	rows, err := w.db.QueryContext(ctx, `SELECT scope,name,first_at,last_at,days,calls,hour,hour_calls,peak_calls FROM guard_profiles
		WHERE (?1='' OR scope=?1) AND (?2='' OR name=?2) ORDER BY last_at DESC LIMIT 500`, scope, name)
	if err != nil {
		return nil, fmt.Errorf("read what is normal: %w", err)
	}
	out := []Behaviour{}
	for rows.Next() {
		b := Behaviour{NeedDays: learnDays, NeedCalls: learnCalls, Habits: []Habit{}}
		var first, last, hour string
		if err := rows.Scan(&b.Scope, &b.Name, &first, &last, &b.Days, &b.Calls, &hour, &b.HourCalls, &b.PeakCalls); err != nil {
			rows.Close()
			return nil, err
		}
		b.Since, b.LastAt = parseTime(first), parseTime(last)
		b.Learning = b.Days < learnDays || b.Calls < learnCalls
		if hour != hourText(w.now()) {
			b.PeakCalls, b.HourCalls = max(b.PeakCalls, b.HourCalls), 0
		}
		out = append(out, b)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	at := map[string]int{}
	for i, b := range out {
		at[pkey(b.Scope, b.Name)] = i
	}
	rows, err = w.db.QueryContext(ctx, `SELECT scope,name,feature,value,first_at,last_at,days,weight FROM guard_habits
		WHERE (?1='' OR scope=?1) AND (?2='' OR name=?2) ORDER BY feature, days DESC, last_at DESC`, scope, name)
	if err != nil {
		return nil, fmt.Errorf("read what is normal: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var s, n, first, last string
		var h Habit
		var weight float64
		if err := rows.Scan(&s, &n, &h.Feature, &h.Value, &first, &last, &h.Days, &weight); err != nil {
			return nil, err
		}
		h.First, h.Last, h.New = parseTime(first), parseTime(last), weight > 0 && h.Days < normalAfter
		if i, ok := at[pkey(s, n)]; ok {
			out[i].Habits = append(out[i].Habits, h)
		}
	}
	return out, rows.Err()
}

// Forget starts learning an agent or service anew.
func (w *Watch) Forget(ctx context.Context, scope, name string) error {
	res, err := w.db.ExecContext(ctx, `DELETE FROM guard_profiles WHERE scope=? AND name=?`, scope, name)
	if err != nil {
		return fmt.Errorf("forget what is normal: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if _, err := w.db.ExecContext(ctx, `DELETE FROM guard_habits WHERE scope=? AND name=?`, scope, name); err != nil {
		return fmt.Errorf("forget what is normal: %w", err)
	}
	w.mu.Lock()
	delete(w.profiles, pkey(scope, name))
	w.mu.Unlock()
	return nil
}

// LearnsBehaviour reports whether a policy wants to know what is unusual.
func LearnsBehaviour(set *policy.Set) bool {
	return anyWants(set, pickUnusual, policy.DefaultUnusualBehavior)
}

// LearnFromRecords builds profiles from recorded sessions of the last days
// for agents that have none yet. It returns the number of calls read.
func (w *Watch) LearnFromRecords(ctx context.Context, days int) (int, error) {
	from := w.now().AddDate(0, 0, -days).UTC().Format(tsFormat)
	rows, err := w.db.QueryContext(ctx, `SELECT s.agent, r.server, r.tool, r.ts, r.decision, r.data, r.args FROM guard_records r JOIN guard_sessions s ON s.id=r.session_id
		WHERE r.kind='call' AND r.ts>? AND s.agent<>'' AND s.agent NOT IN (SELECT name FROM guard_profiles WHERE scope='agent') ORDER BY r.ts LIMIT 20000`, from)
	if err != nil {
		return 0, fmt.Errorf("read recorded sessions: %w", err)
	}
	type rec struct {
		c       *engine.Call
		kind    policy.ToolKind
		refused bool
	}
	var list []rec
	for rows.Next() {
		var agent, server, tool, ts, decision, data, args string
		if err := rows.Scan(&agent, &server, &tool, &ts, &decision, &data, &args); err != nil {
			rows.Close()
			return 0, err
		}
		c := &engine.Call{AgentID: agent, Server: server, Tool: tool, Time: parseTime(ts), Args: argsOf(args)}
		list = append(list, rec{c, kindIn(data, tool), decision == string(policy.Deny)})
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return 0, err
	}
	w.mu.Lock()
	w.together++
	w.mu.Unlock()
	defer func() {
		w.mu.Lock()
		w.together--
		w.mu.Unlock()
	}()
	for i, r := range list {
		if ctx.Err() != nil {
			return i, ctx.Err()
		}
		if r.refused {
			w.learnRefused(r.c, r.c.Time)
		} else {
			// Nobody has said that any of this is wrong, and Kestiro cannot
			// know: what was recorded is what counts as normal.
			w.learn(r.c, &engine.Decision{Kind: r.kind}, r.c.Time, true)
		}
		if i%500 == 499 {
			w.Flush(ctx)
		}
	}
	w.Flush(ctx)
	return len(list), ctx.Err()
}
