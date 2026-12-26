// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package desk

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/redact"
)

// After a report is sent: answers, the deadline, the fix, reminders
// (DSK-006, DSK-007, DSK-012). Reading an answer is automatic; writing one
// is always a person.

var cveID = regexp.MustCompile(`^CVE-\d{4}-\d{4,7}$`)

// OutcomeEdit is what a person writes down about an answer.
type OutcomeEdit struct {
	Outcome string `json:"outcome"`
	Note    string `json:"note,omitempty"`
	Bounty  string `json:"bounty,omitempty"`
	CVE     string `json:"cve,omitempty"`
}

// RecordOutcome notes the answer of a platform or a vendor.
func (s *Service) RecordOutcome(ctx context.Context, id string, e OutcomeEdit, by string) (*Report, error) {
	r, err := s.changeReport(ctx, id, by, "outcome_recorded", func(r *Report) error {
		if r.State != ReportSent && r.State != ReportClosed {
			return core.Refused("this report was not sent, so it has no answer")
		}
		if e.Outcome == "" && e.Note == "" && e.Bounty == "" && e.CVE == "" {
			return core.Usage("say what they answered")
		}
		r.replied(s.now()) // a word from them is a reply, also without a decision
		if e.Outcome != "" {
			if outcomes[e.Outcome] == "" {
				return core.Usage("%q is not an answer Kestiro knows (accepted, duplicate, informative, not_applicable, spam)", clip(e.Outcome, 40))
			}
			s.setOutcome(r, e.Outcome, true)
		}
		if e.Note != "" {
			r.OutcomeNote = oneLine(redact.String(e.Note), 1000)
		}
		if e.Bounty != "" {
			r.Bounty = oneLine(e.Bounty, 60)
		}
		if e.CVE != "" {
			return r.assignCVE(strings.ToUpper(strings.TrimSpace(e.CVE)))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return r, s.brake(ctx)
}

func (r *Report) assignCVE(v string) error {
	if !cveID.MatchString(v) {
		return core.Usage("%q is not a CVE number", clip(v, 40))
	}
	if r.CVE == nil {
		r.CVE = &CVE{}
	}
	r.CVE.ID = v
	return nil
}

func (s *Service) setOutcome(r *Report, o string, final bool) {
	now := timePtr(s.now())
	if r.Outcome != o {
		r.Outcome, r.OutcomeAt = o, now
	}
	if o == OutcomeAccepted && r.TriagedAt == nil {
		r.TriagedAt = now
	}
	if final {
		r.State = ReportClosed
		if o == OutcomeAccepted && r.Clock != nil && r.Clock.FixAt == nil {
			r.State = ReportSent // accepted, and still waiting for the fix
		}
	}
}

// replied keeps the time of the first answer.
func (r *Report) replied(at time.Time) {
	if r.Clock != nil && r.Clock.RepliedAt == nil {
		r.Clock.RepliedAt = timePtr(at)
	}
}

// Extend moves the deadline because the vendor is working on a fix.
func (s *Service) Extend(ctx context.Context, id string, until time.Time, why, by string) (*Report, error) {
	return s.changeReport(ctx, id, by, "deadline_moved", func(r *Report) error {
		switch {
		case r.Sent == nil || r.Clock == nil || r.State == ReportHanded:
			return core.Refused("this report was not sent, so it has no deadline")
		case r.Publication != nil:
			return core.Refused("the details are public already")
		}
		until = until.UTC().Truncate(time.Millisecond)
		if !until.After(r.Clock.Ends()) {
			return core.Usage("the new day has to be after %s", r.Clock.Ends().Format("2 January 2006"))
		}
		if last := r.Clock.DeadlineAt.AddDate(0, 0, MaxExtensionDays); until.After(last) {
			return core.Refused("the deadline can move to %s at most", last.Format("2 January 2006"))
		}
		if why = oneLine(why, 500); len(why) < 10 {
			return core.Usage("say why the vendor needs more time")
		}
		r.Clock.ExtendedTo, r.Clock.ExtendedBy, r.Clock.Why, r.Clock.Reminded = &until, strings.TrimSpace(by), why, nil
		return nil
	})
}

// FixEdit says when and where a fix came out.
type FixEdit struct {
	At      time.Time `json:"at"`
	Version string    `json:"version,omitempty"`
	URL     string    `json:"url,omitempty"`
}

// RecordFix notes that a fix is out. From then on the details may be public.
func (s *Service) RecordFix(ctx context.Context, id string, e FixEdit, by string) (*Report, error) {
	return s.changeReport(ctx, id, by, "fix_recorded", func(r *Report) error {
		if r.Sent == nil || r.State == ReportHanded {
			return core.Refused("this report was not sent")
		}
		if e.At.IsZero() {
			e.At = s.now()
		}
		if e.At.After(s.now().Add(time.Minute)) {
			return core.Refused("a fix that comes later cannot be written down yet")
		}
		if e.At.Before(r.Sent.At.AddDate(0, 0, -1)) {
			return core.Usage("the fix is older than the report. Record the answer \"duplicate\" instead")
		}
		if e.URL = strings.TrimSpace(e.URL); e.URL != "" && safeLink(e.URL) == "" {
			return core.Usage("give the full https address of the fix")
		}
		if e.Version = oneLine(e.Version, 100); e.Version == "" && e.URL == "" {
			return core.Usage("give the version with the fix, or the address of the change")
		}
		r.fixed(e.At, e.Version, e.URL)
		return nil
	})
}

func (r *Report) fixed(at time.Time, version, link string) {
	if r.Clock == nil {
		r.Clock = &Clock{DeadlineAt: r.Sent.At.AddDate(0, 0, DeadlineDays)}
	}
	r.Clock.FixAt, r.Clock.FixVersion, r.Clock.FixURL = timePtr(at), version, link
	if r.Outcome == OutcomeAccepted {
		r.State = ReportClosed
	}
}

// ---------------------------------------------------------------------------
// Reading answers.

// h1Outcome maps the states of a HackerOne report.
var h1Outcome = map[string]struct {
	outcome string
	final   bool
}{"triaged": {OutcomeAccepted, false}, "retesting": {OutcomeAccepted, false}, "resolved": {OutcomeAccepted, true}, "duplicate": {OutcomeDuplicate, true}, "informative": {OutcomeInformative, true},
	"not-applicable": {OutcomeNotApplicable, true}, "spam": {OutcomeSpam, true}}

// readAnswer asks the platform for the state of a sent report. It only
// reads. changed is false when nothing is new.
func (s *Service) readAnswer(ctx context.Context, r *Report) (changed bool, err error) {
	switch {
	case r.Sent == nil || r.Sent.Reference == "":
		return false, nil
	case r.Platform == HackerOne && h1Ref.MatchString(r.Sent.Reference):
		var doc struct {
			Data struct {
				Attributes struct {
					State     string     `json:"state"`
					TriagedAt *time.Time `json:"triaged_at"`
					ClosedAt  *time.Time `json:"closed_at"`
					CVEs      []string   `json:"cve_ids"`
				} `json:"attributes"`
				Relationships struct {
					Bounties struct {
						Data []struct {
							Attributes struct {
								Amount   string `json:"amount"`
								Currency string `json:"currency"`
							} `json:"attributes"`
						} `json:"data"`
					} `json:"bounties"`
				} `json:"relationships"`
			} `json:"data"`
		}
		if err := s.call(ctx, HackerOne, http.MethodGet, s.o.Endpoints.HackerOne+"/v1/hackers/reports/"+r.Sent.Reference, nil, &doc); err != nil {
			return false, err
		}
		a := doc.Data.Attributes
		if a.State == "" {
			return false, fmt.Errorf("HackerOne gave no state for report %s", r.Sent.Reference)
		}
		changed = r.RemoteState != oneLine(a.State, 60)
		r.RemoteState, r.RemoteReadAt = oneLine(a.State, 60), timePtr(s.now())
		if o, ok := h1Outcome[a.State]; ok {
			s.setOutcome(r, o.outcome, o.final)
			if a.State == "resolved" {
				r.State = ReportClosed
				if r.Clock != nil && r.Clock.FixAt == nil {
					at := s.now()
					if a.ClosedAt != nil {
						at = *a.ClosedAt
					}
					r.fixed(at, "", "")
				}
			}
		}
		if a.TriagedAt != nil {
			r.TriagedAt = timePtr(*a.TriagedAt)
		}
		if len(a.CVEs) > 0 && r.assignCVE(a.CVEs[0]) == nil {
			changed = true
		}
		for _, b := range doc.Data.Relationships.Bounties.Data {
			if v := oneLine(b.Attributes.Amount+" "+b.Attributes.Currency, 60); v != "" && r.Bounty != v {
				r.Bounty, changed = v, true
			}
		}
	case r.Sent.Via == ChannelAdvisory && ghsaRef.MatchString(r.Sent.Reference):
		var a struct {
			State     string     `json:"state"`
			CVE       string     `json:"cve_id"`
			Published *time.Time `json:"published_at"`
			URL       string     `json:"html_url"`
			Fork      *struct {
				Name string `json:"full_name"`
			} `json:"private_fork"`
			Vulns []struct {
				Patched string `json:"patched_versions"`
			} `json:"vulnerabilities"`
		}
		if err := s.call(ctx, GitHub, http.MethodGet, s.o.Endpoints.GitHub+"/repos/"+r.Sent.To+"/security-advisories/"+r.Sent.Reference, nil, &a); err != nil {
			return false, err
		}
		if a.State == "" {
			return false, fmt.Errorf("GitHub gave no state for %s", r.Sent.Reference)
		}
		changed = r.RemoteState != oneLine(a.State, 60)
		r.RemoteState, r.RemoteReadAt = oneLine(a.State, 60), timePtr(s.now())
		if a.Fork != nil && forkRe.MatchString(a.Fork.Name) && r.Sent.Fork != a.Fork.Name {
			r.Sent.Fork, changed = a.Fork.Name, true
		}
		if a.CVE != "" && (r.CVE == nil || r.CVE.ID != a.CVE) && r.assignCVE(a.CVE) == nil {
			changed = true
		}
		switch a.State {
		case "draft": // the maintainer accepted the report and works on it
			s.setOutcome(r, OutcomeAccepted, false)
			r.replied(s.now())
		case "published":
			s.setOutcome(r, OutcomeAccepted, false)
			at, ver := s.now(), ""
			if a.Published != nil {
				at = *a.Published
			}
			if len(a.Vulns) > 0 {
				ver = oneLine(a.Vulns[0].Patched, 100)
			}
			if r.Clock != nil && r.Clock.FixAt == nil {
				r.fixed(at, ver, safeLink(a.URL))
				changed = true
			}
			r.State = ReportClosed
		case "closed":
			s.setOutcome(r, OutcomeNotApplicable, true)
		}
	default:
		return false, nil
	}
	return changed, nil
}

var (
	h1Ref   = regexp.MustCompile(`^\d{1,12}$`)
	ghsaRef = regexp.MustCompile(`^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$`)
	forkRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9\-]{0,99}/[A-Za-z0-9._\-]{1,100}$`)
)

// ReadAnswer asks for the state of one report now.
func (s *Service) ReadAnswer(ctx context.Context, id, by string) (*Report, error) {
	if err := s.needOn(ctx); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.Report(ctx, id)
	if err != nil {
		return nil, err
	}
	if r.Sent == nil || r.Sent.Reference == "" || r.Platform != HackerOne && r.Sent.Via != ChannelAdvisory {
		return nil, core.Usage("Kestiro cannot read answers for this report. Write the answer down when it comes")
	}
	changed, err := s.readAnswer(ctx, r)
	if err != nil {
		return nil, err
	}
	if err := s.saveReport(ctx, r); err != nil {
		return nil, err
	}
	if changed {
		if err := s.record(ctx, by, "answer_read", r.ID, map[string]any{"state": r.RemoteState, "outcome": r.Outcome}); err != nil {
			return nil, err
		}
	}
	return r, s.brake(ctx)
}

// ---------------------------------------------------------------------------
// Work in the background. It reads, reminds and brakes. It never sends.

// marks are the days before a deadline on which a reminder is given.
var marks = []int{45, 14, 7, 1, 0}

// Tick reads programmes and answers again, reminds of deadlines, denies
// requests nobody answered and checks the brake.
func (s *Service) Tick(ctx context.Context) error {
	if s.needOn(ctx) != nil {
		return nil
	}
	if _, err := s.SyncDue(ctx); err != nil {
		return err
	}
	if err := s.Settle(ctx); err != nil {
		return err
	}
	if err := s.RecoverRuns(ctx); err != nil {
		return err
	}
	all, err := s.Reports(ctx, ReportFilter{})
	if err != nil {
		return err
	}
	for _, x := range all {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if x.Sent != nil && x.State != ReportClosed && (x.RemoteReadAt == nil || s.now().Sub(*x.RemoteReadAt) > 6*time.Hour) {
			if err := s.quiet(ctx, x.ID, func(r *Report) (string, error) {
				changed, err := s.readAnswer(ctx, r)
				if err != nil || !changed {
					return "", err
				}
				s.alert(ctx, Alert{Kind: "report_answered", Title: PlatformName(r.Platform) + " answered a report", Body: r.Draft.Title + ": " + r.RemoteState, Severity: core.SevInfo, Subject: r.ID})
				return "answer_read", nil
			}); err != nil {
				s.logf("the answer for %s could not be read: %v", x.ID, err)
			}
		}
		if x.Clock != nil && x.Clock.FixAt == nil && x.Publication == nil && (x.State == ReportSent || x.State == ReportClosed && x.Outcome == OutcomeAccepted) {
			if err := s.quiet(ctx, x.ID, func(r *Report) (string, error) { return s.remind(ctx, r), nil }); err != nil {
				return err
			}
		}
	}
	return s.brake(ctx)
}

// quiet changes a report from the background.
func (s *Service) quiet(ctx context.Context, id string, f func(*Report) (event string, err error)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.Report(ctx, id)
	if err != nil {
		return err
	}
	ev, err := f(r)
	if err != nil {
		return err
	}
	if err := s.saveReport(ctx, r); err != nil {
		return err
	}
	if ev == "" {
		return nil
	}
	return s.record(ctx, requester, ev, r.ID, map[string]any{"state": r.State, "remote": r.RemoteState})
}

func (s *Service) remind(ctx context.Context, r *Report) string {
	left := r.Clock.Ends().Sub(s.now())
	days := int(left / (24 * time.Hour))
	due := -1
	for _, m := range marks {
		if left <= time.Duration(m)*24*time.Hour {
			due = m // the smallest mark that has been reached
		}
	}
	if due < 0 {
		return ""
	}
	for _, m := range r.Clock.Reminded {
		if m <= due {
			return ""
		}
	}
	r.Clock.Reminded = append(r.Clock.Reminded, due)
	a := Alert{Kind: "disclosure_deadline", Title: fmt.Sprintf("%s until the disclosure date", countWord(days, "day", "days")), Body: r.Draft.Title, Severity: core.SevMedium, Subject: r.ID}
	if left <= 0 {
		a.Title, a.Body = "The disclosure date has passed", r.Draft.Title+". You may publish the details now, or move the date when the vendor asks."
	}
	s.alert(ctx, a)
	return "deadline_reminder"
}

// refURL checks the address a person gives for a report they submitted.
func refURL(v string) (string, error) {
	if v = strings.TrimSpace(v); v == "" {
		return "", nil
	}
	u, err := url.Parse(v)
	if err != nil || safeLink(v) == "" || u.User != nil {
		return "", core.Usage("give the full https address of the report")
	}
	return v, nil
}
