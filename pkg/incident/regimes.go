// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package incident

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
	_ "time/tzdata" // business-day clocks need America/New_York on every OS
)

// Milestones are the facts a clock can start from.
const (
	MilestoneAwareness   = "awareness"              // the organization became aware of the incident
	MilestoneMateriality = "materiality_determined" // decided the incident is material (SEC)
	MilestoneMajor       = "classified_major"       // classified as a major ICT incident (DORA)
	MilestoneFixed       = "fix_available"          // a corrective measure is available (CRA)
	MilestoneContained   = "contained"
	MilestoneResolved    = "resolved"
)

// Milestones lists every milestone name in order of a typical incident.
var Milestones = []string{MilestoneAwareness, MilestoneMajor, MilestoneMateriality, MilestoneContained, MilestoneFixed, MilestoneResolved}

// MilestoneText is the customer-facing name.
func MilestoneText(m string) string {
	switch m {
	case MilestoneAwareness:
		return "Became aware"
	case MilestoneMateriality:
		return "Decided it is material"
	case MilestoneMajor:
		return "Classified as a major incident"
	case MilestoneFixed:
		return "Fix available"
	case MilestoneContained:
		return "Contained"
	case MilestoneResolved:
		return "Resolved"
	}
	return m
}

// Offset is how long after an anchor a deadline falls.
type Offset struct {
	Hours        int `json:"hours,omitempty"`
	Days         int `json:"days,omitempty"`
	Months       int `json:"months,omitempty"`
	BusinessDays int `json:"business_days,omitempty"`
}

// Bound is one "anchor + offset" limit. A deadline with several bounds is
// due at the earliest one that can be computed.
type Bound struct {
	// Anchor is a milestone name, or "report:<key>" for "when report <key>
	// was filed, or its deadline if it was not filed yet".
	Anchor string `json:"anchor"`
	After  Offset `json:"after"`
}

// Deadline is one report a regime requires.
type Deadline struct {
	Key       string  `json:"key"`
	Title     string  `json:"title"`
	Recipient string  `json:"recipient"`
	Bounds    []Bound `json:"bounds"`
	// CutoffLocal, when set with business days, is the local time of day
	// the deadline ends ("17:30").
	CutoffLocal string `json:"cutoff_local,omitempty"`
	Content     string `json:"content"` // what the report must contain
}

// Regime is a set of reporting duties under one law. Regimes are data, not
// code, so counsel can review them; each carries its legal reference and
// the date it was last reviewed.
type Regime struct {
	Key          string     `json:"key"`
	Name         string     `json:"name"`
	Jurisdiction string     `json:"jurisdiction"`
	AppliesTo    string     `json:"applies_to"`
	Reference    string     `json:"reference"`
	TimeZone     string     `json:"time_zone,omitempty"` // for business days
	Holidays     string     `json:"holidays,omitempty"`  // "us-federal"
	Deadlines    []Deadline `json:"deadlines"`
	Note         string     `json:"note,omitempty"`
}

// RulesVersion identifies the regime data shipped with this build.
const RulesVersion = "2026-12-20"

// LegalNotice is shown with every clock and draft.
const LegalNotice = "These deadlines are a convenience, not legal advice. Your counsel decides which rules apply and when each clock starts."

// regimeData is reviewed with each release (20 section 8).
const regimeData = `[
 {"key": "gdpr", "name": "GDPR personal data breach", "jurisdiction": "EU and EEA",
  "applies_to": "Controllers of personal data of people in the EU",
  "reference": "Regulation (EU) 2016/679, Article 33",
  "deadlines": [
   {"key": "notification", "title": "Notify the supervisory authority", "recipient": "Lead data protection supervisory authority",
    "bounds": [{"anchor": "awareness", "after": {"hours": 72}}],
    "content": "Nature of the breach, categories and approximate numbers of people and records, contact point, likely consequences, measures taken or proposed. If late, the reasons for the delay."}
  ]},
 {"key": "nis2", "name": "NIS2 significant incident", "jurisdiction": "EU",
  "applies_to": "Essential and important entities under NIS2",
  "reference": "Directive (EU) 2022/2555, Article 23(4)",
  "deadlines": [
   {"key": "early_warning", "title": "Early warning", "recipient": "National CSIRT or competent authority",
    "bounds": [{"anchor": "awareness", "after": {"hours": 24}}],
    "content": "Whether the incident is suspected to be caused by unlawful or malicious acts and whether it could have a cross-border impact."},
   {"key": "notification", "title": "Incident notification", "recipient": "National CSIRT or competent authority",
    "bounds": [{"anchor": "awareness", "after": {"hours": 72}}],
    "content": "Update of the early warning, initial assessment of severity and impact, indicators of compromise where available."},
   {"key": "final_report", "title": "Final report", "recipient": "National CSIRT or competent authority",
    "bounds": [{"anchor": "report:notification", "after": {"months": 1}}],
    "content": "Detailed description, severity and impact, type of threat or root cause, mitigation applied and ongoing, cross-border impact."}
  ]},
 {"key": "cra", "name": "EU Cyber Resilience Act, actively exploited vulnerability", "jurisdiction": "EU",
  "applies_to": "Manufacturers of products with digital elements sold in the EU (from 11 September 2026)",
  "reference": "Regulation (EU) 2024/2847, Article 14(2)",
  "deadlines": [
   {"key": "early_warning", "title": "Early warning", "recipient": "Designated CSIRT and ENISA, through the single reporting platform",
    "bounds": [{"anchor": "awareness", "after": {"hours": 24}}],
    "content": "The member states where the product is made available, if known."},
   {"key": "notification", "title": "Vulnerability notification", "recipient": "Designated CSIRT and ENISA, through the single reporting platform",
    "bounds": [{"anchor": "awareness", "after": {"hours": 72}}],
    "content": "General information about the product, the exploit and the vulnerability, corrective or mitigating measures taken and that users can take, and how sensitive the information is."},
   {"key": "final_report", "title": "Final report", "recipient": "Designated CSIRT and ENISA, through the single reporting platform",
    "bounds": [{"anchor": "fix_available", "after": {"days": 14}}],
    "content": "Description of the vulnerability, its severity and impact, information about any malicious actor, details of the security update or other corrective measures."}
  ]},
 {"key": "cra-incident", "name": "EU Cyber Resilience Act, severe incident", "jurisdiction": "EU",
  "applies_to": "Manufacturers of products with digital elements sold in the EU (from 11 September 2026)",
  "reference": "Regulation (EU) 2024/2847, Article 14(4)",
  "deadlines": [
   {"key": "early_warning", "title": "Early warning", "recipient": "Designated CSIRT and ENISA, through the single reporting platform",
    "bounds": [{"anchor": "awareness", "after": {"hours": 24}}],
    "content": "Whether the incident is suspected to be caused by unlawful or malicious acts, and the member states affected if known."},
   {"key": "notification", "title": "Incident notification", "recipient": "Designated CSIRT and ENISA, through the single reporting platform",
    "bounds": [{"anchor": "awareness", "after": {"hours": 72}}],
    "content": "Nature of the incident, initial assessment, corrective or mitigating measures taken and that users can take."},
   {"key": "final_report", "title": "Final report", "recipient": "Designated CSIRT and ENISA, through the single reporting platform",
    "bounds": [{"anchor": "report:notification", "after": {"months": 1}}],
    "content": "Detailed description of the incident, severity and impact, type of threat or root cause, mitigation applied and ongoing."}
  ]},
 {"key": "sec-8k", "name": "US SEC Form 8-K Item 1.05", "jurisdiction": "United States",
  "applies_to": "Companies with securities registered with the US SEC",
  "reference": "Form 8-K, Item 1.05 (Material Cybersecurity Incidents)",
  "time_zone": "America/New_York", "holidays": "us-federal",
  "deadlines": [
   {"key": "form_8k", "title": "File Form 8-K Item 1.05", "recipient": "US Securities and Exchange Commission (EDGAR)",
    "bounds": [{"anchor": "materiality_determined", "after": {"business_days": 4}}], "cutoff_local": "17:30",
    "content": "Material aspects of the nature, scope and timing of the incident, and its material impact or reasonably likely material impact, including on financial condition and results of operations."}
  ],
  "note": "The clock starts when the company determines the incident is material, which must happen without unreasonable delay. EDGAR filings made after 5:30 pm Eastern are dated the next business day."},
 {"key": "dora", "name": "EU DORA major ICT-related incident", "jurisdiction": "EU",
  "applies_to": "EU financial entities in scope of DORA",
  "reference": "Regulation (EU) 2022/2554, Article 19, and its reporting technical standards",
  "deadlines": [
   {"key": "initial", "title": "Initial notification", "recipient": "Competent financial supervisory authority",
    "bounds": [{"anchor": "classified_major", "after": {"hours": 4}}, {"anchor": "awareness", "after": {"hours": 24}}],
    "content": "Initial information on the major ICT-related incident."},
   {"key": "intermediate", "title": "Intermediate report", "recipient": "Competent financial supervisory authority",
    "bounds": [{"anchor": "report:initial", "after": {"hours": 72}}],
    "content": "Updated information, and an update whenever the status changes significantly or normal operations are restored."},
   {"key": "final_report", "title": "Final report", "recipient": "Competent financial supervisory authority",
    "bounds": [{"anchor": "report:intermediate", "after": {"months": 1}}],
    "content": "Root cause analysis, whether or not mitigation has been implemented, and actual impact figures."}
  ],
  "note": "The initial notification is due 4 hours after classifying the incident as major, and no later than 24 hours after becoming aware of it."},
 {"key": "cert-in", "name": "India CERT-In cyber incident report", "jurisdiction": "India",
  "applies_to": "Service providers, intermediaries, data centres, body corporates and government organisations in India",
  "reference": "CERT-In Directions under section 70B(6) of the IT Act, 28 April 2022",
  "deadlines": [
   {"key": "report", "title": "Report the incident to CERT-In", "recipient": "CERT-In (incident@cert-in.org.in)",
    "bounds": [{"anchor": "awareness", "after": {"hours": 6}}],
    "content": "The incident report form fields for the listed incident types, with logs maintained in India."}
  ],
  "note": "Applies to the incident types listed in Annexure I of the directions."}
]`

var regimes []Regime

func init() {
	if err := json.Unmarshal([]byte(regimeData), &regimes); err != nil {
		panic("incident: regime data is damaged: " + err.Error())
	}
	for _, r := range regimes {
		if err := validateRegime(r); err != nil {
			panic("incident: " + err.Error())
		}
	}
}

func validateRegime(r Regime) error {
	if r.Key == "" || r.Name == "" || r.Reference == "" || len(r.Deadlines) == 0 {
		return fmt.Errorf("regime %q is incomplete", r.Key)
	}
	if r.TimeZone != "" {
		if _, err := time.LoadLocation(r.TimeZone); err != nil {
			return fmt.Errorf("regime %s: time zone: %w", r.Key, err)
		}
	}
	keys := map[string]bool{}
	for _, d := range r.Deadlines {
		if d.Key == "" || len(d.Bounds) == 0 {
			return fmt.Errorf("regime %s has a deadline without key or bounds", r.Key)
		}
		for _, b := range d.Bounds {
			if strings.HasPrefix(b.Anchor, "report:") {
				if !keys[strings.TrimPrefix(b.Anchor, "report:")] {
					return fmt.Errorf("regime %s deadline %s refers to a later or unknown report", r.Key, d.Key)
				}
				continue
			}
			if !isMilestone(b.Anchor) {
				return fmt.Errorf("regime %s deadline %s has unknown anchor %q", r.Key, d.Key, b.Anchor)
			}
		}
		keys[d.Key] = true
	}
	return nil
}

func isMilestone(m string) bool {
	for _, x := range Milestones {
		if x == m {
			return true
		}
	}
	return false
}

// Regimes returns the regime catalogue in key order.
func Regimes() []Regime {
	out := append([]Regime(nil), regimes...)
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

// RegimeByKey finds a regime.
func RegimeByKey(key string) (Regime, bool) {
	k := strings.ToLower(strings.TrimSpace(key))
	for _, r := range regimes {
		if r.Key == k {
			return r, true
		}
	}
	return Regime{}, false
}

// usFederalHolidays returns the observed US federal holidays of a year.
func usFederalHolidays(year int, loc *time.Location) map[string]bool {
	day := func(m time.Month, d int) time.Time { return time.Date(year, m, d, 0, 0, 0, 0, loc) }
	nth := func(m time.Month, wd time.Weekday, n int) time.Time {
		t := day(m, 1)
		for t.Weekday() != wd {
			t = t.AddDate(0, 0, 1)
		}
		return t.AddDate(0, 0, 7*(n-1))
	}
	last := func(m time.Month, wd time.Weekday) time.Time {
		t := day(m+1, 1).AddDate(0, 0, -1)
		for t.Weekday() != wd {
			t = t.AddDate(0, 0, -1)
		}
		return t
	}
	observed := func(t time.Time) time.Time {
		switch t.Weekday() {
		case time.Saturday:
			return t.AddDate(0, 0, -1)
		case time.Sunday:
			return t.AddDate(0, 0, 1)
		}
		return t
	}
	list := []time.Time{
		observed(day(time.January, 1)), nth(time.January, time.Monday, 3), nth(time.February, time.Monday, 3),
		last(time.May, time.Monday), observed(day(time.June, 19)), observed(day(time.July, 4)),
		nth(time.September, time.Monday, 1), nth(time.October, time.Monday, 2), observed(day(time.November, 11)),
		nth(time.November, time.Thursday, 4), observed(day(time.December, 25)),
	}
	// New Year's Day of the next year observed on 31 December.
	if ny := observed(time.Date(year+1, time.January, 1, 0, 0, 0, 0, loc)); ny.Year() == year {
		list = append(list, ny)
	}
	out := map[string]bool{}
	for _, t := range list {
		out[t.Format("2006-01-02")] = true
	}
	return out
}

func isBusinessDay(t time.Time, holidays string) bool {
	if t.Weekday() == time.Saturday || t.Weekday() == time.Sunday {
		return false
	}
	if holidays == "us-federal" && usFederalHolidays(t.Year(), t.Location())[t.Format("2006-01-02")] {
		return false
	}
	return true
}

// apply adds an offset to t for a regime.
func apply(r Regime, d Deadline, t time.Time, o Offset) time.Time {
	out := t
	if o.BusinessDays > 0 {
		loc := time.UTC
		if r.TimeZone != "" {
			loc, _ = time.LoadLocation(r.TimeZone)
		}
		lt := t.In(loc)
		cur := time.Date(lt.Year(), lt.Month(), lt.Day(), 0, 0, 0, 0, loc)
		for n := 0; n < o.BusinessDays; {
			cur = cur.AddDate(0, 0, 1)
			if isBusinessDay(cur, r.Holidays) {
				n++
			}
		}
		hh, mm := 23, 59
		if d.CutoffLocal != "" {
			fmt.Sscanf(d.CutoffLocal, "%d:%d", &hh, &mm)
		}
		out = time.Date(cur.Year(), cur.Month(), cur.Day(), hh, mm, 0, 0, loc)
	}
	if o.Months != 0 || o.Days != 0 {
		out = out.AddDate(0, o.Months, o.Days)
	}
	if o.Hours != 0 {
		out = out.Add(time.Duration(o.Hours) * time.Hour)
	}
	return out.UTC()
}
