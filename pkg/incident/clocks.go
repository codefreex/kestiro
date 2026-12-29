// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package incident

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Clock states.
const (
	ClockWaiting = "waiting"  // the event it starts from has not happened (or been recorded)
	ClockRunning = "running"  // counting down
	ClockDueSoon = "due_soon" // less than a quarter of the time (or 6 hours) left
	ClockOverdue = "overdue"
	ClockFiled   = "filed"
)

// ClockStateText is the customer-facing state.
func ClockStateText(s string) string {
	switch s {
	case ClockWaiting:
		return "Not started"
	case ClockRunning:
		return "Running"
	case ClockDueSoon:
		return "Due soon"
	case ClockOverdue:
		return "Overdue"
	case ClockFiled:
		return "Filed"
	}
	return s
}

// Clock is one reporting deadline for one incident.
type Clock struct {
	Regime     string        `json:"regime"`
	RegimeName string        `json:"regime_name"`
	Report     string        `json:"report"`
	Title      string        `json:"title"`
	Recipient  string        `json:"recipient"`
	StartedAt  time.Time     `json:"started_at,omitzero"`
	DueAt      time.Time     `json:"due_at,omitzero"`
	State      string        `json:"state"`
	Remaining  time.Duration `json:"remaining_ns,omitempty"`
	WaitingFor string        `json:"waiting_for,omitempty"`
	Filed      *Filing       `json:"filed,omitempty"`
	Content    string        `json:"content"`
	Reference  string        `json:"legal_reference"`
	Note       string        `json:"note,omitempty"`
}

// Clocks computes every clock of the incident's declared regimes at now.
func Clocks(inc *Incident, filings []Filing, now time.Time) []Clock {
	filed := map[string]Filing{}
	for _, f := range filings {
		filed[f.Regime+"/"+f.Report] = f
	}
	var out []Clock
	for _, key := range inc.Regimes {
		r, ok := RegimeByKey(key)
		if !ok {
			continue
		}
		due := map[string]time.Time{}  // report -> due
		done := map[string]time.Time{} // report -> filed at
		for _, d := range r.Deadlines {
			c := Clock{Regime: r.Key, RegimeName: r.Name, Report: d.Key, Title: d.Title, Recipient: d.Recipient,
				Content: d.Content, Reference: r.Reference, Note: r.Note}
			var best time.Time
			var start time.Time
			var waiting []string
			for _, b := range d.Bounds {
				anchor, ok := anchorTime(b.Anchor, inc, due, done)
				if !ok {
					waiting = append(waiting, anchorText(b.Anchor, r))
					continue
				}
				t := apply(r, d, anchor, b.After)
				if best.IsZero() || t.Before(best) {
					best, start = t, anchor
				}
			}
			if f, ok := filed[r.Key+"/"+d.Key]; ok {
				fc := f
				c.Filed = &fc
				done[d.Key] = f.FiledAt
			}
			if best.IsZero() {
				c.State = ClockWaiting
				c.WaitingFor = strings.Join(waiting, " or ")
				if c.Filed != nil {
					c.State = ClockFiled
				}
				out = append(out, c)
				continue
			}
			c.StartedAt, c.DueAt = start, best
			due[d.Key] = best
			switch {
			case c.Filed != nil:
				c.State = ClockFiled
			case now.After(best):
				c.State = ClockOverdue
				c.Remaining = best.Sub(now)
			default:
				c.Remaining = best.Sub(now)
				window := best.Sub(start)
				if c.Remaining < window/4 || c.Remaining < 6*time.Hour {
					c.State = ClockDueSoon
				} else {
					c.State = ClockRunning
				}
			}
			out = append(out, c)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		ai, aj := out[i].DueAt, out[j].DueAt
		if ai.IsZero() != aj.IsZero() {
			return !ai.IsZero()
		}
		return ai.Before(aj)
	})
	return out
}

func anchorTime(anchor string, inc *Incident, due, done map[string]time.Time) (time.Time, bool) {
	if strings.HasPrefix(anchor, "report:") {
		k := strings.TrimPrefix(anchor, "report:")
		if t, ok := done[k]; ok {
			return t, true
		}
		t, ok := due[k]
		return t, ok
	}
	t, ok := inc.Milestones[anchor]
	return t, ok && !t.IsZero()
}

func anchorText(anchor string, r Regime) string {
	if strings.HasPrefix(anchor, "report:") {
		k := strings.TrimPrefix(anchor, "report:")
		for _, d := range r.Deadlines {
			if d.Key == k {
				return "the " + strings.ToLower(d.Title)
			}
		}
		return k
	}
	return strings.ToLower(MilestoneText(anchor))
}

// FormatRemaining shows a duration the way a person reads a countdown.
func FormatRemaining(d time.Duration) string {
	neg := d < 0
	if neg {
		d = -d
	}
	d = d.Round(time.Minute)
	days := int(d / (24 * time.Hour))
	d -= time.Duration(days) * 24 * time.Hour
	h := int(d / time.Hour)
	m := int((d - time.Duration(h)*time.Hour) / time.Minute)
	var s string
	switch {
	case days > 0:
		s = fmt.Sprintf("%dd %dh", days, h)
	case h > 0:
		s = fmt.Sprintf("%dh %dm", h, m)
	default:
		s = fmt.Sprintf("%dm", m)
	}
	if neg {
		return s + " late"
	}
	return s + " left"
}

// Draft writes the notice for one clock, and how to record in the terminal
// that a person filed it.
func Draft(inc *Incident, c Clock, timeline []Event, now time.Time) string {
	return Notice(inc, c, timeline, now) +
		fmt.Sprintf("\nAfter you file it, record the filing with: kestiro incident file %d %s %s --by \"Your name\" --reference \"<receipt>\"\n", inc.Seq, c.Regime, c.Report)
}

// Notice writes the notice for one clock, for a person to review and file.
// It contains only facts Kestiro holds; everything else is listed under
// "You need to add".
func Notice(inc *Incident, c Clock, timeline []Event, now time.Time) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Draft: %s\n\n", c.Title)
	b.WriteString("> Draft for review. Kestiro does not send this. A person must check it with counsel and file it with the recipient below.\n")
	fmt.Fprintf(&b, "> %s\n\n", LegalNotice)
	fmt.Fprintf(&b, "| | |\n| --- | --- |\n")
	fmt.Fprintf(&b, "| Rule | %s (%s) |\n", c.RegimeName, c.Reference)
	fmt.Fprintf(&b, "| Recipient | %s |\n", c.Recipient)
	if !c.DueAt.IsZero() {
		fmt.Fprintf(&b, "| Due | %s (%s) |\n", c.DueAt.Format("Mon 2 Jan 2006 15:04 MST"), FormatRemaining(c.DueAt.Sub(now)))
	} else {
		fmt.Fprintf(&b, "| Due | Starts when %s is recorded |\n", c.WaitingFor)
	}
	fmt.Fprintf(&b, "| Incident | %s: %s |\n", inc.Label(), inc.Title)
	fmt.Fprintf(&b, "| Severity | %s |\n", strings.ToUpper(string(inc.Severity[:1]))+string(inc.Severity[1:]))
	fmt.Fprintf(&b, "| Status | %s |\n", map[string]string{StatusOpen: "Open", StatusClosed: "Closed"}[inc.Status])
	b.WriteString("\n## Key times (UTC)\n\n")
	for _, m := range Milestones {
		if t, ok := inc.Milestones[m]; ok {
			fmt.Fprintf(&b, "- %s: %s\n", MilestoneText(m), t.UTC().Format("2006-01-02 15:04"))
		}
	}
	b.WriteString("\n## What happened\n\n")
	n := 0
	for _, e := range timeline {
		if e.Kind == "regimes" || e.Kind == "filing" {
			continue
		}
		fmt.Fprintf(&b, "- %s: %s\n", e.At.UTC().Format("2006-01-02 15:04"), e.Text)
		n++
	}
	if n == 0 {
		b.WriteString("- No timeline entries yet.\n")
	}
	b.WriteString("\n## What this report must contain\n\n")
	b.WriteString(c.Content + "\n")
	b.WriteString("\n## You need to add\n\n")
	b.WriteString("- Your organization's legal name, registration number and contact person\n")
	b.WriteString("- Who and what is affected, with numbers, as far as known\n")
	b.WriteString("- Your assessment of the cause and of the impact\n")
	b.WriteString("- Measures taken and planned, and advice for affected people or customers\n")
	if c.Note != "" {
		fmt.Fprintf(&b, "\nNote: %s\n", c.Note)
	}
	return b.String()
}
