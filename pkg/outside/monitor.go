// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package outside

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/assets"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/notify"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/store"
)

const (
	// UptimeEvery is the time between two rounds of Uptime. An outage must be
	// told within 60 seconds: this, two requests that wait for their timeout
	// and the time between them stay below that.
	UptimeEvery = 30 * time.Second
	// tryAgainAfter is the time between a failed request and the second one
	// that has to fail as well: a single lost request is not an outage.
	tryAgainAfter = 4 * time.Second
	onlineTimeout = 2 * time.Second
	atOnce        = 32
	keepResults   = 90 * 24 * time.Hour

	// Project is the name of the project that the findings go to. An asset
	// does not belong to a code project.
	Project = "Registered sites"
	actor   = "outside checks"
)

func init() {
	store.Register("outside", 1, `
CREATE TABLE outside_uptime(
	asset_id   TEXT PRIMARY KEY,
	checked_at TEXT NOT NULL DEFAULT '',
	up_at      TEXT NOT NULL DEFAULT '',
	down_since TEXT NOT NULL DEFAULT '',
	told       INTEGER NOT NULL DEFAULT 0,
	good_since TEXT NOT NULL DEFAULT '',
	finding    TEXT NOT NULL DEFAULT '',
	detail     TEXT NOT NULL DEFAULT '');
CREATE TABLE outside_results(
	id       INTEGER PRIMARY KEY AUTOINCREMENT,
	asset_id TEXT NOT NULL,
	at       TEXT NOT NULL,
	doc      TEXT NOT NULL);
CREATE INDEX outside_results_asset ON outside_results(asset_id, id);`)
}

// Monitor repeats the outside checks for every registered and verified asset,
// keeps what they saw, and tells people what changed.
type Monitor struct {
	DB       *store.DB
	Registry *assets.Registry
	Findings *findings.Store
	// Home is the Kestiro folder.
	Home string
	// Tell sends an alert to the channels people chose. An event with the
	// same type and id is sent once.
	Tell    func(ctx context.Context, e notify.Event) error
	Logf    func(format string, args ...any)
	Options Options

	wait    time.Duration // between two tries; only tests set it
	cut     bool          // the lost connection was logged
	skipped map[string]string
}

func (m *Monitor) logf(f string, a ...any) {
	if m.Logf != nil {
		m.Logf("%s", redact.String(fmt.Sprintf(f, a...)))
	}
}

// verified lists the assets that may be checked now.
func (m *Monitor) verified(ctx context.Context) ([]assets.Asset, error) {
	all, err := m.Registry.List(ctx)
	if err != nil {
		return nil, err
	}
	now := m.Options.now()
	var out []assets.Asset
	for _, a := range all {
		if a.Host != "" && a.StatusAt(now, m.Registry.MachineID) == assets.StatusVerified {
			out = append(out, a)
		}
	}
	return out, nil
}

// seen is what one round saw of one site.
type seen struct {
	asset assets.Asset
	at    time.Time
	answer
	up bool
	// public says that the answer came over the internet, which proves that
	// this computer is connected.
	public bool
	// unsure marks a failure that also happens when this computer has no
	// connection: the name was not found, or nothing answered.
	unsure bool
	// refusal is why the scope check does not allow the request.
	refusal error
}

// Uptime asks every site once, and a second time when it did not answer. It
// tells people when a site goes down and when it is back, once each.
func (m *Monitor) Uptime(ctx context.Context) error {
	list, err := m.verified(ctx)
	if err != nil {
		return err
	}
	var got []*seen
	var wg sync.WaitGroup
	room := make(chan struct{}, atOnce)
	for _, a := range list {
		if address(a) == nil {
			continue
		}
		s := &seen{asset: a}
		got = append(got, s)
		wg.Add(1)
		go func() {
			defer wg.Done()
			room <- struct{}{}
			defer func() { <-room }()
			m.look(ctx, s)
		}()
	}
	wg.Wait()
	if ctx.Err() != nil {
		return ctx.Err() // told to stop: a request that was cut off says nothing
	}
	cut := m.ownConnectionLost(ctx, got)
	if cut && !m.cut {
		m.logf("This computer has no connection, so its sites cannot be checked. Checking goes on when it is back.")
	}
	m.cut = cut
	var errs []error
	for _, s := range got {
		if s.refusal != nil {
			m.skip(s.asset, s.refusal)
			continue
		}
		delete(m.skipped, s.asset.ID)
		if cut && s.unsure {
			continue
		}
		if err := m.settle(ctx, s); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", s.asset.Value, err))
		}
	}
	return errors.Join(errs...)
}

// skip writes down once why a site is not checked.
func (m *Monitor) skip(a assets.Asset, why error) {
	if m.skipped[a.ID] == why.Error() {
		return
	}
	if m.skipped == nil {
		m.skipped = map[string]string{}
	}
	m.skipped[a.ID] = why.Error()
	m.logf("%s is not checked: %v", a.Value, why)
}

func (m *Monitor) look(ctx context.Context, s *seen) {
	m.try(ctx, s)
	if s.up || s.refusal != nil {
		return
	}
	first := s.at
	wait := m.wait
	if wait == 0 {
		wait = tryAgainAfter
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return
	case <-t.C:
	}
	m.try(ctx, s)
	if !s.up {
		s.at = first
	}
}

// try sends one request, after the scope check that stands before every one.
func (m *Monitor) try(ctx context.Context, s *seen) {
	*s = seen{asset: s.asset, at: m.Options.now()}
	ctx, cancel := context.WithTimeout(ctx, m.Options.timeout())
	defer cancel()
	d, err := scope(ctx, m.Registry, s.asset, assets.WithRoutine())
	if err != nil {
		if ref, ok := assets.AsRefusal(err); !ok || ref.Reason != assets.ReasonResolveFailed {
			s.refusal = err
			return
		}
		s.err, s.unsure = errors.New("its name could not be looked up"), true
		return
	}
	s.answer = ask(ctx, d, address(s.asset), m.Options)
	// A site whose certificate is refused does answer. The certificate has a
	// check of its own.
	s.up = s.err == nil && s.code < 500 || s.err != nil && certRefused(s.err)
	s.public = s.reached && assets.ClassifyIP(d.PinnedIP) == assets.ClassPublic
	// A name can come from a cache, so that it was found says nothing about the
	// connection of this computer.
	s.unsure = !s.reached
}

// ownConnectionLost reports that the failures of a round come from this
// computer: nothing on the internet answered, and it has no connection.
func (m *Monitor) ownConnectionLost(ctx context.Context, got []*seen) bool {
	unsure := false
	for _, s := range got {
		if s.public {
			return false
		}
		unsure = unsure || s.unsure && s.refusal == nil
	}
	if !unsure {
		return false
	}
	return !m.online(ctx)
}

func (m *Monitor) online(ctx context.Context) bool {
	if m.Options.Online != nil {
		return m.Options.Online(ctx)
	}
	return hasConnection(ctx)
}

// hasConnection asks the name server of this computer for a name that always
// exists. Nothing is sent to a site.
func hasConnection(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, onlineTimeout)
	defer cancel()
	ns, err := net.DefaultResolver.LookupNS(ctx, "com.")
	return err == nil && len(ns) > 0
}

// uptime is what is known about a site between two rounds.
type uptime struct {
	upAt, downSince, goodSince time.Time
	told                       bool
	finding                    string
}

func (m *Monitor) uptimeOf(ctx context.Context, id string) (uptime, error) {
	var u uptime
	var up, down, good string
	err := m.DB.QueryRowContext(ctx, `SELECT up_at,down_since,good_since,told,finding FROM outside_uptime WHERE asset_id=?`, id).
		Scan(&up, &down, &good, &u.told, &u.finding)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return u, fmt.Errorf("read the last check: %w", err)
	}
	u.upAt, u.downSince, u.goodSince = parse(up), parse(down), parse(good)
	return u, nil
}

func (m *Monitor) saveUptime(ctx context.Context, s *seen, u uptime) error {
	_, err := m.DB.ExecContext(ctx, `INSERT INTO outside_uptime(asset_id,checked_at,up_at,down_since,good_since,told,finding,detail) VALUES(?,?,?,?,?,?,?,?)
		ON CONFLICT(asset_id) DO UPDATE SET checked_at=excluded.checked_at, up_at=excluded.up_at, down_since=excluded.down_since,
		good_since=excluded.good_since, told=excluded.told, finding=excluded.finding, detail=excluded.detail`,
		s.asset.ID, stamp(s.at), stamp(u.upAt), stamp(u.downSince), stamp(u.goodSince), u.told, u.finding, redact.String(s.why()))
	if err != nil {
		return fmt.Errorf("save the check: %w", err)
	}
	return nil
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func parse(s string) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, s)
	return t
}

// settle compares what was seen with what was known and tells what changed.
func (m *Monitor) settle(ctx context.Context, s *seen) error {
	u, err := m.uptimeOf(ctx, s.asset.ID)
	if err != nil {
		return err
	}
	if s.up {
		return m.settleUp(ctx, s, u)
	}
	u.goodSince = time.Time{}
	// A domain that only has mail, or a host that runs something else, never
	// answered here. That is not an outage.
	site := !u.upAt.IsZero() || s.asset.Kind == assets.KindURL || s.asset.ProofMethod == assets.ProofFile || s.reached && s.err == nil
	if site && u.downSince.IsZero() {
		u.downSince = s.at
	}
	// What is known is kept first: when the alert or the finding cannot be
	// saved, the next round tries again, and the same id is not told twice.
	if err := m.saveUptime(ctx, s, u); err != nil || !site || u.told && u.finding != "" {
		return err
	}
	name, since := s.asset.Value, u.downSince.Local().Format("2 Jan 15:04 MST")
	why := s.why()
	f, ferr := m.open(ctx, s.asset, issue{rule: "outside/down", mark: "uptime", severity: core.SevMedium, label: core.LabelLikely,
		title: name + " is down",
		why:   fmt.Sprintf("Kestiro asked for this address from outside, twice, and %s. First seen on %s.", why, since),
		fix:   "Check the server, the program that answers there, and the name and network settings that lead to it. Kestiro closes this finding when the site answers again."})
	var seq int64
	if ferr == nil {
		u.finding, seq = f.UID, f.Seq
	}
	if u.told {
		return errors.Join(ferr, m.saveUptime(ctx, s, u))
	}
	e := notify.Event{ID: outageID(s.asset, u), Type: notify.EventServiceDown, Time: s.at, Severity: core.SevHigh, Urgent: true, Thread: "service:" + outageID(s.asset, u), FindingSeq: seq,
		Title: name + " is down", Summary: sentence(why) + " Kestiro asked twice, and says so when the site is back.",
		Fields: []notify.Field{{Label: "Since", Value: since}, {Label: "Environment", Value: s.asset.Env.Label()}}}
	// The alert goes out even when the finding could not be saved.
	if err := m.Tell(ctx, e); err != nil {
		return errors.Join(ferr, err)
	}
	u.told = true
	return errors.Join(ferr, m.saveUptime(ctx, s, u))
}

// outageID names one outage of one site.
func outageID(a assets.Asset, u uptime) string {
	return a.ID + "_" + strconv.FormatInt(u.downSince.UnixMilli(), 10)
}

func (m *Monitor) settleUp(ctx context.Context, s *seen, u uptime) error {
	u.upAt = s.at
	if !u.told {
		u.downSince, u.finding = time.Time{}, ""
		return m.saveUptime(ctx, s, u)
	}
	if u.goodSince.IsZero() {
		// A site that comes and goes is not back yet: the next round decides.
		u.goodSince = s.at
		return m.saveUptime(ctx, s, u)
	}
	if err := m.close(ctx, u.finding, "The site answers again."); err != nil {
		return err
	}
	name := s.asset.Value
	if err := m.Tell(ctx, notify.Event{ID: outageID(s.asset, u), Type: notify.EventServiceBack, Time: s.at, Severity: core.SevInfo, Urgent: true,
		Thread: "service:" + outageID(s.asset, u), Closes: true, Title: name + " is back",
		Summary: "The site answers again. It was down for " + howLong(u.goodSince.Sub(u.downSince)) + "."}); err != nil {
		return err
	}
	return m.saveUptime(ctx, s, uptime{upAt: s.at})
}

func howLong(d time.Duration) string {
	unit := func(n int, one string) string {
		if n == 1 {
			return "1 " + one
		}
		return strconv.Itoa(n) + " " + one + "s"
	}
	switch {
	case d < 90*time.Second:
		return "about a minute"
	case d < 2*time.Hour:
		return unit(int(d.Round(time.Minute)/time.Minute), "minute")
	case d < 48*time.Hour:
		return unit(int(d.Round(time.Hour)/time.Hour), "hour")
	}
	return unit(int(d/(24*time.Hour)), "day")
}

func sentence(s string) string { return strings.ToUpper(s[:1]) + s[1:] + "." }

// record is one stored result, with what the next one is compared with.
type record struct {
	Result Result `json:"result"`
	// States is what each check saw, and Findings the finding it opened.
	States   map[string]string `json:"states,omitempty"`
	Findings map[string]string `json:"findings,omitempty"`
}

func (m *Monitor) last(ctx context.Context, id string) (record, error) {
	var r record
	var doc string
	err := m.DB.QueryRowContext(ctx, `SELECT doc FROM outside_results WHERE asset_id=? ORDER BY id DESC LIMIT 1`, id).Scan(&doc)
	if errors.Is(err, sql.ErrNoRows) {
		return r, nil
	}
	if err == nil {
		err = json.Unmarshal([]byte(doc), &r)
	}
	if err != nil {
		return r, fmt.Errorf("read the last result: %w", err)
	}
	return r, nil
}

func (m *Monitor) save(ctx context.Context, r record) error {
	b, err := json.Marshal(r)
	if err != nil {
		return fmt.Errorf("save the result: %w", err)
	}
	if _, err := m.DB.ExecContext(ctx, `INSERT INTO outside_results(asset_id,at,doc) VALUES(?,?,?)`, r.Result.AssetID, stamp(r.Result.At), string(b)); err != nil {
		return fmt.Errorf("save the result: %w", err)
	}
	if _, err := m.DB.ExecContext(ctx, `DELETE FROM outside_results WHERE asset_id=? AND at<?`, r.Result.AssetID, stamp(r.Result.At.Add(-keepResults))); err != nil {
		return fmt.Errorf("remove old results: %w", err)
	}
	return nil
}

// Inspect runs every outside check for every site, stores the results and
// tells people what got worse since the last one. Whether a site answers is
// left to Uptime, which looks far more often.
func (m *Monitor) Inspect(ctx context.Context) error {
	list, err := m.verified(ctx)
	if err != nil {
		return err
	}
	var errs []error
	for _, a := range list {
		res, err := Inspect(ctx, m.Registry, a, m.Options)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err == nil && !answered(res) && !m.online(ctx) {
			// Without a connection every name seems to be missing.
			m.logf("This computer has no connection, so its sites are checked later.")
			return errors.Join(errs...)
		}
		if err == nil {
			err = m.compare(ctx, a, res)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", a.Value, err))
		}
	}
	return errors.Join(errs...)
}

func answered(r Result) bool {
	for _, c := range r.Checks {
		if c.Name == "uptime" {
			return c.OK
		}
	}
	return false
}

func (m *Monitor) compare(ctx context.Context, a assets.Asset, res Result) error {
	old, err := m.last(ctx, a.ID)
	if err != nil {
		return err
	}
	for i := range res.Checks {
		res.Checks[i].Detail = redact.String(res.Checks[i].Detail)
	}
	for i := range res.Reasons {
		res.Reasons[i] = redact.String(res.Reasons[i])
	}
	now := record{Result: res, States: map[string]string{}, Findings: map[string]string{}}
	var errs []error
	for _, c := range res.Checks {
		was := old.States[c.Name]
		keep := func() {
			if was != "" {
				now.States[c.Name] = was
			}
			if f := old.Findings[c.Name]; f != "" {
				now.Findings[c.Name] = f
			}
		}
		if c.state == "" || c.state == was {
			keep() // the check could not tell, or nothing changed
			continue
		}
		if err := m.changed(ctx, a, c, was, old, &now); err != nil {
			errs = append(errs, err)
			keep() // the next round tries again
		}
	}
	return errors.Join(append(errs, m.save(ctx, now))...)
}

// changed acts on a check that saw something else than the last time.
func (m *Monitor) changed(ctx context.Context, a assets.Asset, c Check, was string, old record, now *record) error {
	is, watched := problemOf(a, c)
	if !watched {
		now.States[c.Name] = c.state
		return nil
	}
	thread := "service:" + a.ID + ":" + c.Name
	// The same change has the same id, also when it is told again after a
	// result that could not be stored.
	id := strings.Join([]string{a.ID, c.Name, c.state, strconv.FormatInt(old.Result.At.UnixMilli(), 10)}, "_")
	cert := c.Name == "certificate"
	if c.state == stateOK {
		if err := m.close(ctx, old.Findings[c.Name], sentence(c.Detail)); err != nil {
			return err
		}
		if cert && was != "" {
			if err := m.Tell(ctx, notify.Event{ID: id, Type: notify.EventServiceBack, Time: now.Result.At, Severity: core.SevInfo, Thread: thread, Closes: true,
				Title: "The certificate of " + a.Value + " is in order again", Summary: sentence(c.Detail)}); err != nil {
				return err
			}
		}
		now.States[c.Name] = c.state
		return nil
	}
	f, err := m.open(ctx, a, is)
	if err != nil {
		return err
	}
	// A certificate problem always needs someone. A missing mail record that
	// was missing all along is a finding, and news only when it disappeared.
	if cert || was == stateOK {
		urgent := cert && c.state != stateExpiring
		sev := is.severity
		if urgent {
			sev = core.SevHigh
		}
		if err := m.Tell(ctx, notify.Event{ID: id, Type: notify.EventServiceProblem, Time: now.Result.At, Severity: sev, Urgent: urgent, Thread: thread,
			FindingSeq: f.Seq, Title: is.title, Summary: sentence(c.Detail)}); err != nil {
			return err
		}
	}
	now.States[c.Name], now.Findings[c.Name] = c.state, f.UID
	return nil
}

// issue is a problem as the findings list shows it.
type issue struct {
	rule, title, why, fix string
	// mark tells the problems of one address apart.
	mark     string
	severity core.Severity
	label    core.ProofLabel
}

// problemOf says what a check means for an asset, and whether it is one that
// people are told about. A lab has no real certificate and no mail.
func problemOf(a assets.Asset, c Check) (issue, bool) {
	if a.Env == assets.EnvLab {
		return issue{}, false
	}
	is := issue{rule: "outside/" + c.Name, mark: c.Name, severity: core.SevMedium, label: core.LabelLikely, why: "Seen from outside: " + c.Detail + "."}
	switch c.Name {
	case "certificate":
		is.fix = "Renew the certificate on the server and check that the renewal runs by itself."
		switch c.state {
		case stateExpiring:
			is.title = "The certificate of " + a.Value + " expires soon"
		case stateExpired:
			is.title = "The certificate of " + a.Value + " has expired"
		default:
			is.title = "Browsers do not trust the certificate of " + a.Value
			is.fix = "Install a certificate for this name from an authority that browsers trust, together with its intermediate certificates."
		}
		return is, true
	case "spf", "dmarc":
		if a.Kind != assets.KindDomain {
			return issue{}, false
		}
		// The domain above may cover this one, so a person has to look.
		is.severity, is.label = core.SevLow, core.LabelLead
		is.title = a.Value + " has no SPF record"
		is.fix = "Publish an SPF record that names the servers that send mail for this domain, or \"v=spf1 -all\" when it sends none."
		if c.Name == "dmarc" {
			is.title = a.Value + " has no DMARC policy that stops forged mail"
			is.fix = "Publish a DMARC record with the policy quarantine or reject."
		}
		return is, true
	}
	return issue{}, false
}

// open adds or refreshes a finding.
func (m *Monitor) open(ctx context.Context, a assets.Asset, is issue) (*findings.Finding, error) {
	dir := filepath.Join(m.Home, "outside")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("save the finding: %w", err)
	}
	p, err := m.Findings.EnsureProject(ctx, dir, Project)
	if err != nil {
		return nil, err
	}
	res, err := m.Findings.Ingest(ctx, p.ID, "", []findings.Input{{Context: findings.ContextFactors{InternetExposed: a.Env == assets.EnvProduction}, Finding: core.Finding{
		Kind: "config", RuleID: is.rule, Title: is.title, Description: is.why, Remediation: is.fix, Severity: is.severity, Label: is.label, Confidence: 0.9,
		Location: core.Location{File: place(a), Snippet: is.mark}}}}, findings.IngestOptions{Actor: actor})
	if err != nil {
		return nil, err
	}
	if len(res.IDs) == 0 || res.IDs[0] == "" {
		return nil, fmt.Errorf("the finding could not be saved: %s", strings.Join(res.Warnings, "; "))
	}
	return m.Findings.Get(ctx, p.ID, res.IDs[0])
}

// place is where a finding about an asset is.
func place(a assets.Asset) string {
	if u := address(a); u != nil {
		return u.String()
	}
	return a.Value
}

// close marks a finding as fixed, unless a person already decided about it.
func (m *Monitor) close(ctx context.Context, uid, why string) error {
	if uid == "" {
		return nil
	}
	f, err := m.Findings.Get(ctx, "", uid)
	if findings.IsNotFound(err) {
		return nil
	}
	if err != nil || !findings.ActiveStatus(f.Status) {
		return err
	}
	_, err = m.Findings.UpdateStatus(ctx, f.ProjectID, uid, findings.StatusChange{To: core.StatusFixed, Reason: why, Actor: actor})
	return err
}
