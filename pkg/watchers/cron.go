// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package watchers

import (
	"fmt"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata" // IANA time zones on machines without them (Windows)
)

// MinInterval is the shortest time allowed between two scheduled runs.
const MinInterval = 5 * time.Minute

// Cron is a parsed five-field schedule: minute, hour, day of month, month,
// day of week, evaluated in Location.
type Cron struct {
	min, hour, dom, month, dow [64]bool
	domStar, dowStar           bool
	Location                   *time.Location
	expr                       string
}

var monthNames = map[string]int{"jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6, "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12}
var dayNames = map[string]int{"sun": 0, "mon": 1, "tue": 2, "wed": 3, "thu": 4, "fri": 5, "sat": 6}

// ParseCron reads expr ("0 7 * * 1-5") in the IANA zone tz ("" is UTC).
func ParseCron(expr, tz string) (*Cron, error) {
	if tz == "" {
		tz = "UTC"
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return nil, fmt.Errorf("unknown time zone %q (use a name such as Europe/Berlin or UTC)", tz)
	}
	fields := strings.Fields(expr)
	if len(fields) != 5 {
		return nil, fmt.Errorf("a schedule has five parts: minute hour day-of-month month day-of-week (for example 0 7 * * 1-5)")
	}
	c := &Cron{Location: loc, expr: strings.Join(fields, " ")}
	specs := []struct {
		set      *[64]bool
		lo, hi   int
		names    map[string]int
		label    string
		star     *bool
		sevenSun bool
	}{
		{&c.min, 0, 59, nil, "minute", nil, false},
		{&c.hour, 0, 23, nil, "hour", nil, false},
		{&c.dom, 1, 31, nil, "day of month", &c.domStar, false},
		{&c.month, 1, 12, monthNames, "month", nil, false},
		{&c.dow, 0, 6, dayNames, "day of week", &c.dowStar, true},
	}
	for i, s := range specs {
		star, err := parseField(fields[i], s.lo, s.hi, s.names, s.set, s.sevenSun)
		if err != nil {
			return nil, fmt.Errorf("%s: %v", s.label, err)
		}
		if s.star != nil {
			*s.star = star
		}
	}
	return c, nil
}

func parseField(f string, lo, hi int, names map[string]int, set *[64]bool, sevenSun bool) (bool, error) {
	star := f == "*" || strings.HasPrefix(f, "*/")
	for _, part := range strings.Split(f, ",") {
		step := 1
		if i := strings.IndexByte(part, '/'); i >= 0 {
			n, err := strconv.Atoi(part[i+1:])
			if err != nil || n <= 0 {
				return false, fmt.Errorf("bad step in %q", part)
			}
			step, part = n, part[:i]
		}
		a, b := lo, hi
		switch {
		case part == "*":
		case strings.Contains(part, "-"):
			x, y, _ := strings.Cut(part, "-")
			var err error
			if a, err = value(x, names, sevenSun); err != nil {
				return false, err
			}
			if b, err = value(y, names, sevenSun); err != nil {
				return false, err
			}
		default:
			v, err := value(part, names, sevenSun)
			if err != nil {
				return false, err
			}
			a, b = v, v
			if step > 1 {
				b = hi
			}
		}
		if sevenSun && b == 7 {
			set[0] = true // 7 is Sunday too
			b = 6
			if a == 7 {
				continue
			}
		}
		if a < lo || b > hi || a > b {
			return false, fmt.Errorf("%q is outside %d-%d", part, lo, hi)
		}
		for v := a; v <= b; v += step {
			set[v] = true
		}
	}
	return star, nil
}

func value(s string, names map[string]int, sevenSun bool) (int, error) {
	if v, ok := names[strings.ToLower(s)]; ok {
		return v, nil
	}
	v, err := strconv.Atoi(s)
	if err != nil {
		return 0, fmt.Errorf("%q is not a number", s)
	}
	if sevenSun && v == 7 {
		return 7, nil
	}
	return v, nil
}

// String is the normalised expression.
func (c *Cron) String() string { return c.expr }

func (c *Cron) dayMatches(t time.Time) bool {
	dom, dow := c.dom[t.Day()], c.dow[int(t.Weekday())]
	switch {
	case c.domStar && c.dowStar:
		return true
	case c.domStar:
		return dow
	case c.dowStar:
		return dom
	}
	return dom || dow // classic cron: either day field may match
}

// Next returns the first run time strictly after t, or the zero time when
// none comes within five years.
func (c *Cron) Next(t time.Time) time.Time {
	t = t.In(c.Location).Truncate(time.Minute).Add(time.Minute)
	limit := t.AddDate(5, 0, 0)
	for t.Before(limit) {
		if !c.month[int(t.Month())] {
			t = time.Date(t.Year(), t.Month()+1, 1, 0, 0, 0, 0, c.Location)
			continue
		}
		if !c.dayMatches(t) {
			t = time.Date(t.Year(), t.Month(), t.Day()+1, 0, 0, 0, 0, c.Location)
			continue
		}
		if !c.hour[t.Hour()] {
			t = time.Date(t.Year(), t.Month(), t.Day(), t.Hour()+1, 0, 0, 0, c.Location)
			continue
		}
		if !c.min[t.Minute()] {
			t = t.Add(time.Minute)
			continue
		}
		return t.UTC()
	}
	return time.Time{}
}

// CheckInterval refuses schedules that would run more often than
// MinInterval, by looking at the next runs from now.
func (c *Cron) CheckInterval(from time.Time) error {
	prev := c.Next(from)
	if prev.IsZero() {
		return fmt.Errorf("this schedule never runs")
	}
	for i := 0; i < 400; i++ {
		next := c.Next(prev)
		if next.IsZero() {
			return nil
		}
		if next.Sub(prev) < MinInterval {
			return fmt.Errorf("runs must be at least %d minutes apart", int(MinInterval/time.Minute))
		}
		prev = next
	}
	return nil
}
