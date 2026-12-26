// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package posture

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"sort"
	"strings"
	"time"
	_ "time/tzdata" // Windows has no list of time zones that Go can read

	"github.com/codefreex/kestiro/pkg/core"
)

// Limits of the signals.
const (
	travelSpeed    = 900.0 // km/h, a passenger plane
	travelDistance = 500.0 // km; shorter hops are often a wrong guess of the place
	fatigueCount   = 5
	fatigueWindow  = 10 * time.Minute
	countryGap     = time.Hour
)

// Window is when changes are expected.
type Window struct {
	days     [7]bool
	from, to int // minutes of the day
	loc      *time.Location
}

var dayNames = []string{"sun", "mon", "tue", "wed", "thu", "fri", "sat"}

// ParseWindow reads "Mon-Fri 09:00-17:00 Europe/Berlin". Without a time zone
// it is UTC.
func ParseWindow(s string) (*Window, error) {
	bad := errors.New(`write the hours like "Mon-Fri 09:00-17:00 Europe/Berlin"`)
	f := strings.Fields(s)
	if len(f) != 2 && len(f) != 3 {
		return nil, bad
	}
	w := &Window{loc: time.UTC}
	day := func(s string) int {
		for i, n := range dayNames {
			if strings.HasPrefix(strings.ToLower(s), n) {
				return i
			}
		}
		return -1
	}
	for _, p := range strings.Split(f[0], ",") {
		a, b, ok := strings.Cut(p, "-")
		if !ok {
			b = a
		}
		i, j := day(a), day(b)
		if i < 0 || j < 0 {
			return nil, bad
		}
		for d := i; ; d = (d + 1) % 7 {
			w.days[d] = true
			if d == j {
				break
			}
		}
	}
	clock := func(s string) int {
		t, err := time.Parse("15:04", s)
		if err != nil {
			if s == "24:00" {
				return 24 * 60
			}
			return -1
		}
		return t.Hour()*60 + t.Minute()
	}
	a, b, ok := strings.Cut(f[1], "-")
	w.from, w.to = clock(a), clock(b)
	if !ok || w.from < 0 || w.to < 0 || w.from == w.to {
		return nil, bad
	}
	if len(f) == 3 {
		l, err := time.LoadLocation(f[2])
		if err != nil || strings.EqualFold(f[2], "local") {
			return nil, fmt.Errorf("%s is not a known time zone; use a name like Europe/Berlin", clip(f[2], 60))
		}
		w.loc = l
	}
	return w, nil
}

// Has reports whether t is inside the window.
func (w *Window) Has(t time.Time) bool {
	t = t.In(w.loc)
	m, d := t.Hour()*60+t.Minute(), int(t.Weekday())
	if w.from < w.to {
		return w.days[d] && m >= w.from && m < w.to
	}
	// A window over midnight belongs to the day it starts on.
	return w.days[d] && m >= w.from || w.days[(d+6)%7] && m < w.to
}

func distance(a, b Event) float64 {
	const r = 6371.0
	rad := func(d float64) float64 { return d * math.Pi / 180 }
	la, lb := rad(a.Lat), rad(b.Lat)
	h := math.Pow(math.Sin((lb-la)/2), 2) + math.Cos(la)*math.Cos(lb)*math.Pow(math.Sin(rad(b.Lon-a.Lon)/2), 2)
	return 2 * r * math.Asin(math.Min(1, math.Sqrt(h)))
}

func place(e Event) string {
	switch {
	case e.City != "" && e.Country != "":
		return e.City + ", " + e.Country
	case e.Country != "":
		return e.Country
	case e.IP != "":
		return e.IP
	}
	return "an unknown place"
}

func when(t time.Time) string { return t.UTC().Format("2 Jan 2006 15:04") + " UTC" }

// Hosts are the places each agent identity was seen working from.
type Hosts map[string]map[string]bool

// Signals looks for the marks of a taken-over account in the logs. learned is
// where agents worked from before; nil means this is the first look.
func Signals(s *Snapshot, a Account, learned Hosts) []Issue {
	c := &checker{s: s, a: a, now: s.TakenAt}
	by := map[string][]Event{}
	var order []string
	for _, e := range s.Events {
		if by[e.Identity] == nil {
			order = append(order, e.Identity)
		}
		by[e.Identity] = append(by[e.Identity], e)
	}
	sort.Strings(order)
	signal := func(name, on, who string, facts ...string) *Issue {
		i := c.add(name, on, facts...)
		if who != "" && i.Name == on {
			i.Name = who
		}
		return i
	}
	for _, id := range order {
		evs := by[id]
		c.travel(evs, signal)
		c.fatigue(evs, signal)
	}
	c.sessions(signal)
	if a.Config.ChangeWindow != "" {
		if w, err := ParseWindow(a.Config.ChangeWindow); err == nil {
			for _, e := range s.Events {
				if e.Kind == EvAdminGrant && !w.Has(e.At) {
					i := signal("signal-admin", e.Identity, e.Name, e.Name+" "+e.Detail+" on "+when(e.At), "changed by "+orElse(e.Actor, "unknown"), fromIP(e), "agreed hours: "+a.Config.ChangeWindow)
					i.On += "@" + e.At.UTC().Format("20060102T150405")
					i.At = e.At
				}
			}
		}
	}
	c.agents(learned, signal)
	return c.out
}

func fromIP(e Event) string {
	if e.IP == "" {
		return ""
	}
	return "from the address " + e.IP
}

type signalFunc func(name, on, who string, facts ...string) *Issue

func (c *checker) travel(evs []Event, signal signalFunc) {
	var prev *Event
	for i := range evs {
		e := &evs[i]
		if e.Kind != EvSignIn || !e.HasPlace && e.Country == "" {
			continue
		}
		if prev != nil && prev.IP != e.IP {
			gap := e.At.Sub(prev.At)
			switch {
			case prev.HasPlace && e.HasPlace:
				km := distance(*prev, *e)
				if km > travelDistance && km/math.Max(gap.Hours(), 1.0/60) > travelSpeed {
					i := signal("signal-travel", e.Identity, e.Name, orElse(e.Name, e.Identity)+" signed in from "+place(*prev)+" on "+when(prev.At)+" ("+prev.IP+")",
						fmt.Sprintf("and from %s %s later (%s), %d km away", place(*e), span(gap), e.IP, int(km/10)*10))
					i.At = e.At
					return
				}
			case prev.Country != "" && e.Country != "" && prev.Country != e.Country && gap < countryGap:
				i := signal("signal-travel", e.Identity, e.Name, orElse(e.Name, e.Identity)+" signed in from "+prev.Country+" on "+when(prev.At)+" ("+prev.IP+")",
					fmt.Sprintf("and from %s %s later (%s)", e.Country, span(gap), e.IP))
				i.Severity, i.At = core.SevMedium, e.At // countries can be neighbours
				return
			}
		}
		prev = e
	}
}

func span(d time.Duration) string {
	switch {
	case d < 2*time.Minute:
		return fmt.Sprintf("%d seconds", int(d.Seconds()))
	case d < 2*time.Hour:
		return fmt.Sprintf("%d minutes", int(d.Minutes()))
	}
	return fmt.Sprintf("%d hours", int(d.Hours()))
}

func (c *checker) fatigue(evs []Event, signal signalFunc) {
	var asked []Event // prompts that were refused or not answered
	var yes []Event
	for _, e := range evs {
		if e.Kind == EvPushOK {
			yes = append(yes, e)
		}
	}
	refused := 0
	for i, e := range evs {
		switch e.Kind {
		case EvPush:
			answered := false
			for _, y := range yes {
				if d := y.At.Sub(e.At); d >= 0 && d < 90*time.Second {
					answered = true
				}
			}
			// The last prompts of a flood are often the ones that get a yes.
			if !answered || flood(evs, i) {
				asked = append(asked, e)
			}
		case EvPushDenied:
			refused++
		}
	}
	if len(asked) < fatigueCount {
		// Some vendors log only the refusals.
		asked = nil
		for _, e := range evs {
			if e.Kind == EvPushDenied {
				asked = append(asked, e)
			}
		}
	}
	for i := 0; i+fatigueCount <= len(asked); i++ {
		j := i + fatigueCount - 1
		if asked[j].At.Sub(asked[i].At) > fatigueWindow {
			continue
		}
		for j+1 < len(asked) && asked[j+1].At.Sub(asked[i].At) <= fatigueWindow {
			j++
		}
		first := asked[i]
		facts := []string{fmt.Sprintf("%d prompts within %s, from %s", j-i+1, span(asked[j].At.Sub(first.At)), when(first.At)), fromIP(first)}
		if refused > 0 {
			facts = append(facts, fmt.Sprintf("%d were refused", refused))
		}
		is := signal("signal-fatigue", first.Identity, first.Name, facts...)
		is.At = asked[j].At
		for _, y := range yes {
			if d := y.At.Sub(asked[j].At); d > -fatigueWindow && d < 15*time.Minute && y.At.After(asked[i].At) {
				is.Severity = core.SevCritical
				is.Facts = append(is.Facts, "then one was accepted on "+when(y.At))
				break
			}
		}
		return
	}
}

// flood reports whether the prompt at i is one of many in a short time.
func flood(evs []Event, i int) bool {
	n := 0
	for _, e := range evs {
		if e.Kind == EvPush && evs[i].At.Sub(e.At).Abs() <= fatigueWindow/2 {
			n++
		}
	}
	return n >= fatigueCount
}

func (c *checker) sessions(signal signalFunc) {
	first := map[string]Event{}
	done := map[string]bool{}
	for _, e := range c.s.Events {
		if e.Session == "" || e.IP == "" || e.Kind == EvSignInFail || e.Kind == EvPush || e.Kind == EvPushDenied {
			continue
		}
		f, ok := first[e.Session]
		if !ok {
			first[e.Session] = e
			continue
		}
		if done[e.Session] || f.IP == e.IP || f.Identity != e.Identity {
			continue
		}
		otherPlace := f.Country != "" && e.Country != "" && f.Country != e.Country
		otherComputer := f.Client != "" && e.Client != "" && f.Client != e.Client
		otherNetwork := f.Network != "" && e.Network != "" && f.Network != e.Network
		// A phone that changes networks keeps its browser. A stolen session
		// shows another computer, or another country.
		if !otherComputer && !otherPlace || otherComputer && !otherPlace && !otherNetwork {
			continue
		}
		done[e.Session] = true
		facts := []string{"the sign-in of " + when(f.At) + " came from " + place(f) + " (" + f.IP + ")" + using(f), "the same session was used on " + when(e.At) + " from " + place(e) + " (" + e.IP + ")" + using(e)}
		signal("signal-session", e.Identity, e.Name, facts...).At = e.At
	}
}

func using(e Event) string {
	if e.Client == "" {
		return ""
	}
	return " with " + clip(e.Client, 80)
}

// AgentUse collects where each agent worked from.
func AgentUse(s *Snapshot, a Account) map[string][]Event {
	agents := lowerSet(a.Config.Agents)
	out := map[string][]Event{}
	for _, e := range s.Events {
		if e.IP == "" || e.Kind == EvAdminGrant {
			continue
		}
		id := s.identity(e.Identity)
		if agents[strings.ToLower(e.Identity)] || agents[strings.ToLower(e.Name)] || id != nil && (id.Attrs["agent"] == "yes" || agents[strings.ToLower(id.Name)]) {
			out[e.Identity] = append(out[e.Identity], e)
		}
	}
	return out
}

func (c *checker) agents(learned Hosts, signal signalFunc) {
	use := AgentUse(c.s, c.a)
	var ids []string
	for id := range use {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		var want []string
		for k, v := range c.a.Config.AgentHosts {
			it := c.s.identity(id)
			if strings.EqualFold(k, id) || strings.EqualFold(k, use[id][0].Name) || it != nil && (strings.EqualFold(k, it.Name) || strings.EqualFold(k, it.Email)) {
				want = v
			}
		}
		known := learned[id]
		if len(want) == 0 && len(known) == 0 {
			continue // the first look: remember, do not judge
		}
		seen := map[string]bool{}
		var facts []string
		var at time.Time
		for _, e := range use[id] {
			if seen[e.IP] || len(want) > 0 && inHosts(want, e.IP) || len(want) == 0 && nearKnown(known, e.IP) {
				continue
			}
			seen[e.IP], at = true, e.At
			facts = append(facts, "used from "+e.IP+inPlace(e)+" on "+when(e.At)+doing(e))
		}
		if len(facts) == 0 {
			continue
		}
		if len(facts) > 5 {
			facts = append(facts[:5], fmt.Sprintf("and from %d more addresses", len(facts)-5))
		}
		if len(want) > 0 {
			facts = append(facts, "expected places: "+joinAnd(want, 6))
		} else {
			facts = append(facts, "it was never used from there before")
		}
		signal("signal-agent", id, use[id][0].Name, facts...).At = at
	}
}

func inPlace(e Event) string {
	if e.Country == "" {
		return ""
	}
	return " (" + place(e) + ")"
}

func doing(e Event) string {
	if e.Detail == "" {
		return ""
	}
	return " (" + clip(e.Detail, 80) + ")"
}

func inHosts(want []string, ip string) bool {
	a, err := netip.ParseAddr(ip)
	for _, w := range want {
		w = strings.TrimSpace(w)
		if strings.EqualFold(w, ip) {
			return true
		}
		if p, perr := netip.ParsePrefix(w); perr == nil && err == nil && p.Contains(a.Unmap()) {
			return true
		}
	}
	return false
}

// nearKnown treats addresses of the same small network as the same place.
func nearKnown(known map[string]bool, ip string) bool {
	if known[ip] {
		return true
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	a = a.Unmap()
	bits := 24
	if a.Is6() {
		bits = 48
	}
	p, _ := a.Prefix(bits)
	for k := range known {
		if b, err := netip.ParseAddr(k); err == nil && p.Contains(b.Unmap()) {
			return true
		}
	}
	return false
}

// learned reads where agents worked from in earlier checks.
func (s *Store) learned(ctx context.Context, accountID string) (Hosts, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT identity, host FROM posture_agent_hosts WHERE account_id=?`, accountID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	h := Hosts{}
	for rows.Next() {
		var id, host string
		if err := rows.Scan(&id, &host); err != nil {
			return nil, err
		}
		if h[id] == nil {
			h[id] = map[string]bool{}
		}
		h[id][host] = true
	}
	return h, rows.Err()
}

// learn remembers where agents worked from. A new place of an agent that is
// already known is not learned: a person has to add it, or the signal would
// silence itself.
func (s *Store) learn(ctx context.Context, accountID string, use map[string][]Event, known Hosts) error {
	for id, evs := range use {
		fresh := len(known[id]) == 0
		for _, e := range evs {
			if !fresh && !nearKnown(known[id], e.IP) {
				continue
			}
			if _, err := s.DB.ExecContext(ctx, `INSERT INTO posture_agent_hosts(account_id, identity, host, first_seen, last_seen) VALUES(?,?,?,?,?)
ON CONFLICT(account_id, identity, host) DO UPDATE SET last_seen=excluded.last_seen`, accountID, id, e.IP, ts(e.At), ts(e.At)); err != nil {
				return err
			}
		}
	}
	return nil
}
