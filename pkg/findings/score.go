// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package findings

// The context score (DET-022, CMP-004): how urgent a finding is in this
// project, from 0 to 10, with every number that went into it.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/cvss"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/store"
)

// ContextFactors are the facts behind the context score.
type ContextFactors struct {
	Reachable         bool `json:"reachable"`
	InternetExposed   bool `json:"internet_exposed"`
	HandlesMoneyOrPII bool `json:"handles_money_or_personal_data"`
	// Data says what kind of data the flawed code touches: "payments",
	// "personal data", "sign-in data", or several with commas between.
	Data string `json:"data,omitempty"`
	// ExploitedSince is the day the flaw came on the CISA list of
	// vulnerabilities that attackers use; empty when it is not on it.
	ExploitedSince string `json:"exploited_since,omitempty"`
	Ransomware     bool   `json:"ransomware,omitempty"`
	// Likelihood is the EPSS chance (0 to 1) that the flaw is attacked in
	// the next 30 days, as of LikelihoodDate.
	Likelihood     float64 `json:"likelihood,omitempty"`
	LikelihoodDate string  `json:"likelihood_date,omitempty"`
	// Money is what the flaw could cost, worked out only from numbers the
	// customer entered; MoneyHow shows the sum.
	Money    float64 `json:"money,omitempty"`
	Currency string  `json:"currency,omitempty"`
	MoneyHow string  `json:"money_how,omitempty"`
	// MoneySerious: the amount is at or above what the customer calls a
	// serious loss.
	MoneySerious bool `json:"money_serious,omitempty"`
}

// CVSS is the number for a flaw by itself, without this project.
type CVSS struct {
	Version string  `json:"version"`
	Vector  string  `json:"vector"`
	Score   float64 `json:"score"`
	Rating  string  `json:"rating"`
	// Estimated: the vector was worked out from the kind of flaw or from a
	// published 3.x vector, not given by the rule or the advisory.
	Estimated bool `json:"estimated,omitempty"`
	// Published is the 3.x score of the advisory when it has no 4.0 one.
	Published *CVSS `json:"published,omitempty"`
}

func scored(vector string) *CVSS {
	n, ok := cvss.Score(vector)
	if !ok {
		return nil
	}
	return &CVSS{Version: vector[5:8], Vector: vector, Score: n, Rating: cvss.Rating(n)}
}

// CVSSOf gives every finding a CVSS 4.0 vector and number.
func CVSSOf(vector, cwe string, sev core.Severity) CVSS {
	c := scored(vector)
	if c != nil && c.Version == "4.0" {
		return *c
	}
	var est *CVSS
	if c != nil {
		est = scored(from3(vector))
	}
	if est == nil {
		est = scored(estimate(cwe, sev))
	}
	est.Estimated, est.Published = true, c
	return *est
}

// Note says where the number comes from when no 4.0 vector was published.
func (c CVSS) Note() string {
	switch {
	case c.Published != nil:
		return fmt.Sprintf("worked out from the published %s score %.1f", c.Published.Version, c.Published.Score)
	case c.Estimated:
		return "worked out from the kind of flaw"
	}
	return ""
}

// from3 carries a 3.x base vector over to 4.0. FIRST gives no official way;
// this keeps what both versions share and maps a changed scope to a limited
// effect on other systems.
func from3(v string) string {
	m := map[string]string{}
	for _, p := range strings.Split(v, "/")[1:] {
		k, val, _ := strings.Cut(p, ":")
		m[k] = val
	}
	ui, sub := "N", "N"
	if m["UI"] == "R" {
		ui = "P"
	}
	lower := func(x string) string {
		if m["S"] == "C" && x != "N" {
			return "L"
		}
		return sub
	}
	return "CVSS:4.0/AV:" + m["AV"] + "/AC:" + m["AC"] + "/AT:N/PR:" + m["PR"] + "/UI:" + ui + "/VC:" + m["C"] + "/VI:" + m["I"] + "/VA:" + m["A"] +
		"/SC:" + lower(m["C"]) + "/SI:" + lower(m["I"]) + "/SA:" + lower(m["A"])
}

// What a kind of flaw harms: c confidentiality, i integrity, a availability.
// Anything else is taken to harm confidentiality.
var cweHarm = map[string]string{
	"CWE-352": "i", "CWE-345": "i", "CWE-347": "i", "CWE-353": "i", "CWE-434": "i", "CWE-494": "i", "CWE-829": "i", "CWE-915": "i", "CWE-1321": "i", "CWE-601": "i", "CWE-117": "i", "CWE-113": "i",
	"CWE-400": "a", "CWE-770": "a", "CWE-1333": "a", "CWE-835": "a", "CWE-674": "a", "CWE-476": "a", "CWE-617": "a", "CWE-409": "a",
}

// estimate picks a vector for a kind of flaw whose rating agrees with the
// severity the finding was given.
func estimate(cwe string, sev core.Severity) string {
	harm := func(level string) string {
		v := map[string]string{"c": "N", "i": "N", "a": "N"}
		h := cweHarm[cwe]
		if h == "" {
			h = "c"
		}
		v[h] = level
		return "/VC:" + v["c"] + "/VI:" + v["i"] + "/VA:" + v["a"] + "/SC:N/SI:N/SA:N"
	}
	const net = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N"
	switch sev {
	case core.SevCritical:
		return net + "/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
	case core.SevHigh:
		return net + "/UI:N" + harm("H")
	case core.SevMedium:
		if cwe == "CWE-79" {
			return net + "/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N"
		}
		return net + "/UI:N" + harm("L")
	case core.SevLow:
		return "CVSS:4.0/AV:N/AC:H/AT:P/PR:L/UI:P" + harm("L")
	}
	return net + "/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N"
}

// ScorePart is one step of a context score. The effects add up to the score,
// before it is cut at 10.
type ScorePart struct {
	Name   string  `json:"name"`
	Effect float64 `json:"effect"`
	Detail string  `json:"detail"`
	// Holds is false for a fact that does not hold and so adds nothing.
	Holds bool `json:"holds"`
}

// severityBand keeps a CVSS number inside the severity a finding ended up
// with: the severity also knows, for example, that the code is only a test.
func severityBand(sev core.Severity) (lo, hi, plain float64) {
	switch sev {
	case core.SevCritical:
		return 9, 10, 10
	case core.SevHigh:
		return 7, 8.9, 8
	case core.SevMedium:
		return 4, 6.9, 6
	case core.SevLow:
		return 0.1, 3.9, 4
	}
	return 0, 2, 2
}

// ScoreOf works out the context score and shows every step. It starts at 60%
// of the CVSS number, held inside the finding's severity. Each of four facts
// adds 10% of it: your code reaches the flaw, it can be reached from the
// internet, it handles money or personal data, and the flaw was confirmed.
// Attacks seen in the wild add 2 (and half a point more with ransomware), the
// chance of an attack up to 1.5, and a loss the customer calls serious 0.5.
func ScoreOf(sev core.Severity, vector, cwe string, f ContextFactors, verified bool) (float64, []ScorePart) {
	lo, hi, plain := severityBand(sev)
	base, detail := plain, "Severity "+string(sev)
	if scored(vector) != nil {
		n := CVSSOf(vector, cwe, sev)
		base = math.Max(lo, math.Min(hi, n.Score))
		detail = fmt.Sprintf("CVSS 4.0 score %.1f", n.Score)
		if n.Published != nil {
			detail += fmt.Sprintf(", worked out from the published %s score %.1f", n.Published.Version, n.Published.Score)
		}
		if base != n.Score {
			detail += ", held to the severity " + string(sev)
		}
	}
	parts := []ScorePart{{Name: "How bad the flaw is", Effect: 0.6 * base, Detail: detail + "; counts for 60% on its own", Holds: true}}
	add := func(name string, holds bool, effect float64, yes, no string) {
		p := ScorePart{Name: name, Detail: no, Holds: holds}
		if holds {
			p.Effect, p.Detail = effect, yes
		}
		parts = append(parts, p)
	}
	tenth := base / 10
	add("Reachable", f.Reachable, tenth, "Your code uses the flawed part", "Not known to be reachable from your code")
	add("Open to the internet", f.InternetExposed, tenth, "It can be reached from the internet", "Not known to be reachable from the internet")
	data := "It handles money or personal data"
	if f.Data != "" {
		data = "It touches " + f.Data
	}
	add("Data", f.HandlesMoneyOrPII || f.Data != "", tenth, data, "No money or personal data seen near it")
	add("Confirmed", verified, tenth, "The flaw was reproduced and the proof is signed", "Not reproduced yet")
	if f.ExploitedSince != "" {
		e, d := 2.0, "Attackers use it: on the CISA list since "+f.ExploitedSince
		if f.Ransomware {
			e, d = 2.5, d+", also for ransomware"
		}
		add("Used in attacks", true, e, d, "")
	}
	if f.Likelihood > 0 {
		d := fmt.Sprintf("%s chance of an attack within 30 days (EPSS", percent(f.Likelihood))
		if f.LikelihoodDate != "" {
			d += ", " + f.LikelihoodDate
		}
		add("Chance of an attack", true, math.Round(150*f.Likelihood)/100, d+")", "")
	}
	if f.Money > 0 {
		e := 0.0
		if f.MoneySerious {
			e = 0.5
		}
		add("Money at risk", true, e, "Up to "+Amount(f.Money, f.Currency)+": "+f.MoneyHow, "")
	}
	sum := 0.0
	for _, p := range parts {
		sum += p.Effect
	}
	for i := range parts {
		parts[i].Effect = math.Round(parts[i].Effect*100) / 100
	}
	return math.Round(math.Min(10, sum+1e-9)*10) / 10, parts
}

// ContextScore is ScoreOf for a finding without a CVSS vector.
func ContextScore(sev core.Severity, f ContextFactors, verified bool) float64 {
	n, _ := ScoreOf(sev, "", "", f, verified)
	return n
}

// ScoreParts are the steps behind the finding's context score.
func (f *Finding) ScoreParts() []ScorePart {
	_, p := ScoreOf(f.Severity, f.CVSSVector, f.CWE, f.Context, f.Label == core.LabelVerified)
	return p
}

func percent(p float64) string {
	switch {
	case p < 0.001:
		return "Under 0.1%"
	case p < 0.1:
		return strconv.FormatFloat(math.Round(p*1000)/10, 'f', -1, 64) + "%"
	}
	return strconv.Itoa(int(math.Round(p*100))) + "%"
}

// Amount writes 1440000 EUR as "1,440,000 EUR".
func Amount(n float64, currency string) string {
	s := strconv.FormatFloat(math.Round(n), 'f', 0, 64)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return strings.TrimSpace(s + " " + currency)
}

// ---------------------------------------------------------------------------
// Money

// Impact holds the numbers a customer entered about the business. Kestiro
// never fills in or guesses any of them: without them there is no figure.
type Impact struct {
	Currency string `yaml:"currency" json:"currency"`
	// Records about people the project keeps, and what one leaked record
	// would cost.
	Records       float64 `yaml:"records,omitempty" json:"records,omitempty"`
	CostPerRecord float64 `yaml:"cost_per_record,omitempty" json:"cost_per_record,omitempty"`
	// OutageHours is how long an outage could last, OutageCostPerHour what
	// an hour costs.
	OutageHours       float64 `yaml:"outage_hours,omitempty" json:"outage_hours,omitempty"`
	OutageCostPerHour float64 `yaml:"outage_cost_per_hour,omitempty" json:"outage_cost_per_hour,omitempty"`
	// PaymentsPerDay is the money that goes through the project in a day.
	PaymentsPerDay float64 `yaml:"payments_per_day,omitempty" json:"payments_per_day,omitempty"`
	// SeriousLoss is the amount from which a loss is serious.
	SeriousLoss float64 `yaml:"serious_loss,omitempty" json:"serious_loss,omitempty"`
}

var currencyRe = regexp.MustCompile(`^[A-Z]{3}$`)

// Validate checks numbers a person entered.
func (i *Impact) Validate() error {
	if i == nil {
		return nil
	}
	if !currencyRe.MatchString(i.Currency) {
		return invalid("currency must be a three-letter code such as EUR or USD")
	}
	for n, v := range map[string]float64{"records": i.Records, "cost_per_record": i.CostPerRecord, "outage_hours": i.OutageHours,
		"outage_cost_per_hour": i.OutageCostPerHour, "payments_per_day": i.PaymentsPerDay, "serious_loss": i.SeriousLoss} {
		if v < 0 || v > 1e13 || math.IsNaN(v) {
			return invalid("%s must be a number from 0 up", n)
		}
	}
	return nil
}

// Loss works out what a flaw could cost: only from the entered numbers, and
// only for the harm its CVSS vector describes as high.
func (i *Impact) Loss(c CVSS, data string) (amount float64, how string) {
	if i == nil {
		return 0, ""
	}
	var parts []string
	add := func(n float64, format string, a ...any) {
		if n > 0 {
			amount += n
			parts = append(parts, fmt.Sprintf(format, a...))
		}
	}
	if strings.Contains(c.Vector, "/VC:H") && (data == "" || strings.Contains(data, "personal data") || strings.Contains(data, "sign-in")) {
		add(i.Records*i.CostPerRecord, "%s records at %s each", Amount(i.Records, ""), Price(i.CostPerRecord, i.Currency))
	}
	if strings.Contains(c.Vector, "/VA:H") {
		add(i.OutageHours*i.OutageCostPerHour, "%s hours without the service at %s an hour", strconv.FormatFloat(i.OutageHours, 'f', -1, 64), Price(i.OutageCostPerHour, i.Currency))
	}
	if strings.Contains(c.Vector, "/VI:H") && strings.Contains(data, "payments") {
		add(i.PaymentsPerDay, "one day of payments")
	}
	return amount, strings.Join(parts, " + ")
}

// Price writes an amount that may have cents.
func Price(n float64, currency string) string {
	if n == math.Trunc(n) {
		return Amount(n, currency)
	}
	return strconv.FormatFloat(n, 'f', 2, 64) + " " + currency
}

// ---------------------------------------------------------------------------
// Bringing findings up to date

// Attack is what is known about attacks that use one vulnerability.
type Attack struct {
	// Since is the day it came on the CISA list of exploited
	// vulnerabilities; empty when it is not on it.
	Since      string
	Ransomware bool
	// Likelihood is its EPSS value, as of Date.
	Likelihood float64
	Date       string
}

// AttackLookup finds what is known about a CVE or another advisory id.
type AttackLookup func(ctx context.Context, db *store.DB, id string) (Attack, bool)

// Attacks is the lookup every store uses. The package that keeps the
// advisories sets it when the program starts.
var Attacks AttackLookup

var (
	cveRe   = regexp.MustCompile(`\bCVE-\d{4}-\d{4,7}\b`)
	otherRe = regexp.MustCompile(`\b(?:GHSA(?:-[0-9a-z]{4}){3}|PYSEC-\d{4}-\d+|GO-\d{4}-\d{4}|RUSTSEC-\d{4}-\d{4})\b`)

	payRe    = regexp.MustCompile(`(?i)\b(?:\w*[_/.\-])?(payments?|invoices?|checkout|refunds?|payouts?|billing|credit_?cards?|stripe|iban|charge_?card)(?:[_/.\-]\w*)?\b`)
	personRe = regexp.MustCompile(`(?i)\b(?:\w*[_/.\-])?(customers?|patients?|e_?mails?|addresses|phone_?numbers?|date_?of_?birth|birthdays?|passports?|ssn|user_?profiles?|personal_?data|medical\w*)(?:[_/.\-]\w*)?\b`)
	signRe   = regexp.MustCompile(`(?i)\b(?:\w*[_/.\-])?(passwords?|passwd|password_hash|sessions?|login|sign_?in|credentials?|access_?tokens?)(?:[_/.\-]\w*)?\b`)
)

// DataTouched reads from the place of a finding what kind of data the code
// works with: only plain words in the file name, the line and the title.
func DataTouched(f *Finding) string {
	if f.Kind == "deps" || f.Kind == "ci" {
		return ""
	}
	text := f.Location.File + "\n" + f.Location.Snippet + "\n"
	for _, s := range f.DataFlow {
		text += s.Text + "\n"
	}
	var out []string
	if payRe.MatchString(text) {
		out = append(out, "payments")
	}
	if personRe.MatchString(text) {
		out = append(out, "personal data")
	}
	if signRe.MatchString(text) && f.Kind != "secrets" {
		out = append(out, "sign-in data")
	}
	return strings.Join(out, ", ")
}

// Prioritize brings the scores of a project's open findings up to date with
// what is known about attacks and with the customer's own numbers. It
// returns how many findings changed. Ingest does this for a new scan; call it
// again when the advisories or the numbers change.
func (s *Store) Prioritize(ctx context.Context, projectID string) (int, error) {
	fs, err := s.List(ctx, Filter{ProjectID: projectID, Statuses: []core.FindingStatus{core.StatusOpen, core.StatusFixing}})
	if err != nil {
		return 0, err
	}
	i, err := s.Impact(ctx, projectID)
	if err != nil {
		return 0, err
	}
	look := s.attacks
	if look == nil {
		look = Attacks
	}
	known := map[string]Attack{}
	attack := func(id string) Attack {
		a, seen := known[id]
		if !seen && look != nil {
			a, _ = look(ctx, s.db, id)
			known[id] = a
		}
		return a
	}
	changed := 0
	for n := range fs {
		f := &fs[n]
		c := f.Context
		c.ExploitedSince, c.Ransomware, c.Likelihood, c.LikelihoodDate = "", false, 0, ""
		for _, id := range advisoryIDs(f) {
			a := attack(id)
			if a.Since != "" && c.ExploitedSince == "" {
				c.ExploitedSince, c.Ransomware = a.Since, a.Ransomware
			}
			if a.Likelihood > c.Likelihood {
				c.Likelihood, c.LikelihoodDate = a.Likelihood, a.Date
			}
		}
		c.Data = DataTouched(f)
		c.Money, c.MoneyHow, c.Currency, c.MoneySerious = 0, "", "", false
		if amount, how := i.Loss(CVSSOf(f.CVSSVector, f.CWE, f.Severity), c.Data); amount > 0 {
			c.Money, c.MoneyHow, c.Currency = amount, how, i.Currency
			c.MoneySerious = i.SeriousLoss > 0 && amount >= i.SeriousLoss
		}
		if c == f.Context {
			continue
		}
		b, err := json.Marshal(c)
		if err != nil {
			return changed, fmt.Errorf("encode context: %w", err)
		}
		if _, err := s.db.ExecContext(ctx, `UPDATE findings SET context_json=? WHERE uid=?`, string(b), f.UID); err != nil {
			return changed, fmt.Errorf("update context: %w", err)
		}
		if err := s.refreshScore(ctx, s.db, f.UID); err != nil {
			return changed, err
		}
		changed++
	}
	return changed, nil
}

// PrioritizeAll does Prioritize for every project.
func (s *Store) PrioritizeAll(ctx context.Context) (int, error) {
	ps, err := s.Projects(ctx)
	if err != nil {
		return 0, err
	}
	total := 0
	for _, p := range ps {
		n, err := s.Prioritize(ctx, p.ID)
		if err != nil {
			return total, err
		}
		total += n
	}
	return total, nil
}

// advisoryIDs are the published ids a finding names: CVE ids, or without one
// the id of another list.
func advisoryIDs(f *Finding) []string {
	text := f.RuleID + "\n" + f.Title + "\n" + f.Description + "\n" + strings.Join(f.References, "\n")
	ids := cveRe.FindAllString(text, 60)
	if len(ids) == 0 {
		ids = otherRe.FindAllString(text, 4)
	}
	return ids
}

func init() {
	store.Register("finding_extra", 1, `
CREATE TABLE finding_impact (
	project_id TEXT PRIMARY KEY,
	doc        TEXT NOT NULL,
	set_by     TEXT NOT NULL,
	set_at     TEXT NOT NULL
);
CREATE TABLE finding_reach (
	finding_uid TEXT PRIMARY KEY,
	doc         TEXT NOT NULL,
	checked_by  TEXT NOT NULL,
	checked_at  TEXT NOT NULL
);`)
}

// Impact reads the numbers a customer entered for a project; nil when there
// are none.
func (s *Store) Impact(ctx context.Context, projectID string) (*Impact, error) {
	var doc string
	err := s.db.QueryRowContext(ctx, `SELECT doc FROM finding_impact WHERE project_id=?`, projectID).Scan(&doc)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read the business numbers: %w", err)
	}
	var i Impact
	if err := json.Unmarshal([]byte(doc), &i); err != nil {
		return nil, fmt.Errorf("read the business numbers: %w", err)
	}
	return &i, nil
}

// SetImpact stores the customer's numbers and brings the scores up to date;
// nil removes them. It returns how many findings changed.
func (s *Store) SetImpact(ctx context.Context, projectID string, i *Impact, actor string) (int, error) {
	if i == nil {
		if _, err := s.db.ExecContext(ctx, `DELETE FROM finding_impact WHERE project_id=?`, projectID); err != nil {
			return 0, fmt.Errorf("remove the business numbers: %w", err)
		}
		return s.Prioritize(ctx, projectID)
	}
	if err := i.Validate(); err != nil {
		return 0, err
	}
	b, err := json.Marshal(i)
	if err != nil {
		return 0, err
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO finding_impact(project_id,doc,set_by,set_at) VALUES(?,?,?,?)
		ON CONFLICT(project_id) DO UPDATE SET doc=excluded.doc, set_by=excluded.set_by, set_at=excluded.set_at`,
		projectID, string(b), redact.Secrets(actor), ts(s.now())); err != nil {
		return 0, fmt.Errorf("save the business numbers: %w", err)
	}
	return s.Prioritize(ctx, projectID)
}

// SaveReach keeps what a leaked key was found to open. doc is the answer as
// JSON; it never holds the key.
func (s *Store) SaveReach(ctx context.Context, uid string, doc any, actor string) error {
	b, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO finding_reach(finding_uid,doc,checked_by,checked_at) VALUES(?,?,?,?)
		ON CONFLICT(finding_uid) DO UPDATE SET doc=excluded.doc, checked_by=excluded.checked_by, checked_at=excluded.checked_at`,
		uid, string(b), redact.Secrets(actor), ts(s.now())); err != nil {
		return fmt.Errorf("save what the key opens: %w", err)
	}
	return nil
}

// Reach reads into doc what SaveReach kept; false when nothing was.
func (s *Store) Reach(ctx context.Context, uid string, doc any) (bool, error) {
	var b string
	err := s.db.QueryRowContext(ctx, `SELECT doc FROM finding_reach WHERE finding_uid=?`, uid).Scan(&b)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read what the key opens: %w", err)
	}
	return true, json.Unmarshal([]byte(b), doc)
}

// LinkVariant records that one finding is another place of the same flaw as
// of. The two may be in different projects.
func (s *Store) LinkVariant(ctx context.Context, uid, of string) error {
	if _, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO finding_variants(variant_uid,of_uid,created_at) VALUES(?,?,?)`, uid, of, ts(s.now())); err != nil {
		return fmt.Errorf("link variant: %w", err)
	}
	return nil
}
