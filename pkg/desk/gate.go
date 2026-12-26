// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package desk

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/cvss"
	"github.com/codefreex/kestiro/pkg/findings"
)

// The quality gate. A report is sent only when every check passes, and all
// of them run again in the moment of the click.

// Check is one line of the gate.
type Check struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
	// Late checks do not keep a person from marking the report as read; they
	// hold when it is sent.
	Late bool `json:"late,omitempty"`
}

// Outgoing is exactly what leaves this computer: the person confirms the
// digest of these fields.
type Outgoing struct {
	Channel string `json:"channel"`
	To      string `json:"to"`
	Title   string `json:"title"`
	Body    string `json:"body"`
	// Request is the body sent to a platform's interface.
	Request json.RawMessage `json:"request,omitempty"`
	// Fields are what the person fills into a platform's form.
	Fields map[string]string `json:"fields,omitempty"`
	// SubmitURL is where the person submits it, for a form.
	SubmitURL string `json:"submit_url,omitempty"`
}

// Digest binds a confirmation to exactly this text and this receiver.
func (o Outgoing) Digest(report string) string {
	return approvals.ActionDigest("report", report, o.Channel, o.To, o.Title, o.Body, string(o.Request), o.Fields)
}

// h1Severity is HackerOne's scale.
var h1Severity = map[core.Severity]string{core.SevCritical: "critical", core.SevHigh: "high", core.SevMedium: "medium", core.SevLow: "low", core.SevInfo: "none"}

// ghEcosystems are the package systems GitHub advisories know.
var ghEcosystems = map[string]bool{"rubygems": true, "npm": true, "pip": true, "maven": true, "nuget": true, "composer": true, "go": true, "rust": true, "erlang": true, "actions": true, "pub": true, "swift": true}

// outgoing composes what would be sent now.
func (s *Service) outgoing(p *Program, r *Report) (Outgoing, error) {
	o := Outgoing{Channel: r.Channel, Title: r.Draft.Title, Body: r.Body()}
	req := func(v any) error {
		b, err := json.Marshal(v)
		if err != nil {
			return fmt.Errorf("prepare the report: %w", err)
		}
		o.Request = b
		return nil
	}
	switch r.Channel {
	case ChannelAPI:
		o.To = p.Handle
		at := map[string]any{"team_handle": p.Handle, "title": o.Title, "vulnerability_information": o.Body, "impact": r.Draft.Impact, "severity_rating": h1Severity[r.Severity]}
		if h1Ref.MatchString(r.ScopeRef) {
			at["structured_scope_id"] = json.Number(r.ScopeRef)
		}
		if w := r.Draft.Fields["weakness_id"]; w != "" {
			if !h1Ref.MatchString(w) {
				return o, core.Usage("the HackerOne weakness id is a number")
			}
			at["weakness_id"] = json.Number(w)
		}
		return o, req(map[string]any{"data": map[string]any{"type": "report", "attributes": at}})
	case ChannelAdvisory:
		key, ok := repoKey(r.Repo)
		if !ok || !strings.HasPrefix(key, "github.com/") {
			return o, core.Refused("private reports on GitHub need a repository on GitHub")
		}
		o.To = strings.TrimPrefix(key, "github.com/")
		f := r.Draft.Fields
		eco := strings.ToLower(f["ecosystem"])
		if !ghEcosystems[eco] {
			eco = "other"
		}
		v := map[string]any{"package": map[string]any{"ecosystem": eco, "name": f["package"]}}
		if f["vulnerable_versions"] != "" {
			v["vulnerable_version_range"] = f["vulnerable_versions"]
		}
		if f["patched_versions"] != "" {
			v["patched_versions"] = f["patched_versions"]
		}
		m := map[string]any{"summary": o.Title, "description": o.Body, "vulnerabilities": []any{v}, "cvss_vector_string": r.CVSS, "start_private_fork": r.Patch.tested()}
		if r.CWE != "" {
			m["cwe_ids"] = []string{r.CWE}
		}
		return o, req(m)
	case ChannelEmail:
		if o.To = p.contact("email"); o.To == "" {
			return o, core.Refused("%s names no mail address for security reports", p.Name)
		}
		return o, nil
	case ChannelForm:
		o.To, o.Fields = p.Handle, r.Draft.Fields
		if o.SubmitURL = p.SubmitURL; o.SubmitURL == "" {
			if o.SubmitURL = p.contact("url"); o.SubmitURL == "" {
				o.SubmitURL = p.URL
			}
		}
		return o, nil
	}
	return o, core.Refused("Kestiro does not know how to reach %s", p.Name)
}

var placeholderRe = regexp.MustCompile(`(?i)(\bTODO\b|\bFIXME\b|\blorem ipsum\b|\bXXX\b|\[(insert|your|add)[^\]]{0,60}\]|<(insert|your)[^>]{0,60}>)`)

// Checks runs the gate for a report.
func (s *Service) Checks(ctx context.Context, r *Report) ([]Check, error) {
	p, err := s.Program(ctx, r.ProgramID)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return nil, err
	}
	if p == nil {
		return []Check{{ID: "programme", Title: "Programme", Detail: "The programme of this report is gone"}}, nil
	}
	var out []Check
	add := func(id, title, good string, err error, late bool) {
		c := Check{ID: id, Title: title, OK: err == nil, Detail: good, Late: late}
		if err != nil {
			c.Detail = oneLine(err.Error(), 500)
		}
		out = append(out, c)
	}
	add("on", "Disclosure is on", "On, and agents may work", s.needOn(ctx), false)

	add("proof", "Signed proof", "Reproduced, and the signed proof was checked again just now", s.checkProof(r), false)

	add("programme", "The programme allows it", "In scope through "+r.ScopeEntry, checkProgramme(p, r), false)

	pause, err := s.pausedFor(ctx, r.Platform)
	if err != nil {
		return nil, err
	}
	err = nil
	if pause != nil {
		err = core.Refused("Paused: %s", pause.Reason)
	}
	add("pause", "Not paused", "Reports to "+PlatformName(r.Platform)+" are not paused", err, false)

	d := r.Duplicate
	good := fmt.Sprintf("Nothing alike was found (%.2f)", d.Score)
	err = nil
	switch {
	case s.now().Sub(d.CheckedAt) > duplicateAge:
		err = core.Refused("The last check for known reports is more than a day old. Check again")
	case d.Score >= DuplicateStop && d.Override == nil:
		err = core.Refused("It looks like %s (%s). Say why it is a different flaw, or put the report away", d.Matches[0].Ref, d.Matches[0].Why)
	case d.Override != nil:
		good = "A person said why it is a different flaw: " + d.Override.Reason
	case d.Score > 0:
		good = fmt.Sprintf("Something similar exists, but not the same (%.2f)", d.Score)
	}
	add("duplicate", "Not reported before", good, err, false)

	if r.Kind == KindCode {
		err = nil
		if !r.Patch.tested() {
			err = core.Refused("There is no tested fix yet. Reports about open-source code carry a change with a test that fails before it and passes after it")
		}
		add("fix", "Tested fix attached", "The test fails without the change and passes with it", err, false)
	}

	add("text", "The text is complete", "Every part is filled in and holds no secret", checkText(r), false)
	add("severity", "Severity fits the evidence", upperFirst(string(r.Severity))+", CVSS 4.0 vector checked", checkSeverity(r), false)

	o, oerr := s.outgoing(p, r)
	if oerr == nil {
		oerr = s.reachable(r, o)
	}
	add("channel", "It can be sent", channelText(r, o, s.canMail()), oerr, false)

	c, err := s.Cap(ctx, r.Platform)
	if err != nil {
		return nil, err
	}
	err = nil
	if c.Used >= c.Limit {
		err = core.Refused("%d of %d reports to %s went out in the last 24 hours%s", c.Used, c.Limit, PlatformName(r.Platform), c.unclearText())
	}
	add("cap", "Within the daily limit", fmt.Sprintf("%d of %d in the last 24 hours%s", c.Used, c.Limit, c.unclearText()), err, true)

	err = nil
	good = ""
	switch {
	case r.Reviewed == nil:
		err = core.Refused("Nobody has read it yet")
	case oerr == nil && r.Reviewed.Digest != o.Digest(r.ID):
		err = core.Refused("It changed after %s read it", r.Reviewed.By)
	default:
		good = "Read by " + r.Reviewed.By + " on " + r.Reviewed.At.Format("2 January 2006 15:04 UTC")
	}
	add("review", "Read by a person", good, err, true)
	return out, nil
}

// firstFailed returns the reason of the first check that does not pass.
func firstFailed(cs []Check, late bool) error {
	for _, c := range cs {
		if !c.OK && (late || !c.Late) {
			return core.Refused("%s: %s", c.Title, c.Detail)
		}
	}
	return nil
}

func (s *Service) checkProof(r *Report) error {
	if !inside(s.ProofDir(), r.Evidence.Folder) {
		return core.Refused("the proof is not one this research made")
	}
	if _, err := s.proofAt(r.Evidence.Folder); err != nil {
		return err
	}
	if r.Confidence < MinConfidence {
		return core.Refused("the confidence is %.2f and a report needs %.2f", r.Confidence, MinConfidence)
	}
	return nil
}

func checkProgramme(p *Program, r *Report) error {
	if err := p.wantsReports(); err != nil {
		return err
	}
	if p.Change != nil {
		return core.Refused("the rules or scope of %s changed. Look at the change first", p.Name)
	}
	if r.Kind == KindCode {
		_, err := p.checkRepo(r.Repo)
		return err
	}
	for _, i := range p.Scope {
		if i.InScope && i.Value == r.ScopeEntry {
			return nil
		}
	}
	return core.Refused("%s is not in the scope of %s any more", r.ScopeEntry, p.Name)
}

func checkText(r *Report) error {
	d := r.Draft
	for _, x := range [][2]string{{"title", d.Title}, {"summary", d.Summary}, {"impact", d.Impact}, {"steps", d.Steps}, {"proof", d.Proof}} {
		if len(strings.TrimSpace(x[1])) < 10 {
			return core.Refused("the %s is missing", x[0])
		}
	}
	body := r.Body()
	switch {
	case !strings.Contains(body, Attribution):
		return core.Refused("the report has to say that Kestiro is an automated tool")
	case placeholderRe.MatchString(d.Title + "\n" + d.Summary + "\n" + d.Impact + "\n" + d.Steps):
		return core.Refused("a placeholder is still in the text: %q", placeholderRe.FindString(d.Title+"\n"+d.Summary+"\n"+d.Impact+"\n"+d.Steps))
	case secretIn(d.Title + "\n" + body):
		return core.Refused("the text holds something that looks like a password or a key")
	}
	return nil
}

func checkSeverity(r *Report) error {
	if err := findings.ValidateCVSS4(r.CVSS); err != nil || r.CVSS == "" {
		return core.Refused("there is no valid CVSS 4.0 vector")
	}
	n, ok := cvss.Score(r.CVSS)
	if !ok {
		return core.Refused("there is no valid CVSS 4.0 vector")
	}
	if r.Severity.Rank() > r.FoundSeverity.Rank() {
		return core.Refused("the report says %s, the evidence supports %s", r.Severity, r.FoundSeverity)
	}
	if rate, err := core.ParseSeverity(cvss.Rating(n)); err == nil && r.Severity.Rank() > rate.Rank() {
		return core.Refused("the report says %s, its CVSS score of %.1f says %s", r.Severity, n, rate)
	}
	return nil
}

func (s *Service) reachable(r *Report, o Outgoing) error {
	switch r.Channel {
	case ChannelAPI, ChannelAdvisory:
		if _, err := s.key(r.Platform); err != nil {
			return core.Refused("connect your account for %s first", PlatformName(r.Platform))
		}
	case ChannelForm:
		if o.SubmitURL == "" {
			return core.Refused("the page where a report is submitted is not on record")
		}
	}
	return nil
}

func channelText(r *Report, o Outgoing, mail bool) string {
	switch r.Channel {
	case ChannelAPI:
		return "Goes to " + PlatformName(r.Platform) + " with your account"
	case ChannelAdvisory:
		return "Goes to the maintainers of " + o.To + " as a private report with your GitHub account"
	case ChannelEmail:
		if mail {
			return "Goes to " + o.To + " from your mail account"
		}
		return "Saved as a message to " + o.To + " that you send from your own mail program"
	}
	return "Prepared for " + PlatformName(r.Platform) + ". You submit it on its page"
}

// View is a report with everything a person needs to decide on one screen
// (DSK-010).
type View struct {
	Report   *Report  `json:"report"`
	Program  *Program `json:"program"`
	Outgoing Outgoing `json:"outgoing"`
	Digest   string   `json:"digest"`
	Checks   []Check  `json:"checks"`
	// Ready: every check passes except the ones that wait for the click.
	Ready bool `json:"ready"`
	// CanSend: a person may send it now.
	CanSend     bool   `json:"can_send"`
	SendProblem string `json:"send_problem,omitempty"`
	// PublishAfter says from when on, and why not yet.
	Publish PublishState `json:"publish"`
}

// View puts a report together for review.
func (s *Service) View(ctx context.Context, id string) (*View, error) {
	r, err := s.Report(ctx, id)
	if err != nil {
		return nil, err
	}
	v := &View{Report: r}
	if v.Program, err = s.Program(ctx, r.ProgramID); err != nil && !errors.Is(err, ErrNotFound) {
		return nil, err
	}
	if v.Checks, err = s.Checks(ctx, r); err != nil {
		return nil, err
	}
	if v.Program != nil {
		if v.Outgoing, err = s.outgoing(v.Program, r); err == nil {
			v.Digest = v.Outgoing.Digest(r.ID)
		}
	}
	v.Ready = firstFailed(v.Checks, false) == nil
	if err := firstFailed(v.Checks, true); err != nil {
		v.SendProblem = err.Error()
	}
	v.CanSend = v.SendProblem == "" && r.State == ReportReady
	v.Publish = s.publishState(v.Program, r)
	return v, nil
}

// MarkReviewed is a person saying that they read exactly this text. It puts
// the report on the Approvals page, where one confirmation sends it.
func (s *Service) MarkReviewed(ctx context.Context, id, digest, by string) (*Report, error) {
	return s.changeReport(ctx, id, by, "report_read", func(r *Report) error {
		if r.State != ReportReview && r.State != ReportReady {
			return core.Refused("this report is not waiting for a review")
		}
		p, err := s.Program(ctx, r.ProgramID)
		if err != nil {
			return err
		}
		cs, err := s.Checks(ctx, r)
		if err != nil {
			return err
		}
		if err := firstFailed(cs, false); err != nil {
			return err
		}
		o, err := s.outgoing(p, r)
		if err != nil {
			return err
		}
		if digest != o.Digest(r.ID) {
			return core.Refused("the report changed while you read it. Read it again")
		}
		now := s.now().Truncate(time.Millisecond)
		r.Reviewed, r.State = &Reviewed{By: strings.TrimSpace(by), At: now, Digest: digest}, ReportReady
		if r.OpenedAt != nil {
			r.Reviewed.Seconds = int(now.Sub(*r.OpenedAt) / time.Second)
		}
		s.withdraw(ctx, r, by, "the report was read again")
		rec, err := s.o.Approvals.Request(ctx, s.sendRequest(p, r, o, approvals.MaxTimeout))
		if err != nil {
			return err
		}
		r.ApprovalID = rec.ID
		return nil
	})
}

// sendRequest asks a person to send one report.
func (s *Service) sendRequest(p *Program, r *Report, o Outgoing, wait time.Duration) approvals.Request {
	what := "Send this report to " + p.Name + ": " + r.Draft.Title
	if r.Channel == ChannelForm || r.Channel == ChannelEmail && !s.canMail() {
		what = "Prepare this report for " + p.Name + ", for you to submit: " + r.Draft.Title
	}
	return approvals.Request{Source: approvals.SourceDisclosure, Kind: "report", Who: requester, What: what, Target: PlatformName(r.Platform) + ", " + o.To, Gate: true, Timeout: wait,
		Digest: o.Digest(r.ID), Data: map[string]any{"report_id": r.ID, "severity": string(r.Severity), "channel": r.Channel}}
}

// Settle returns reports to the review list whose request was denied, or
// that nobody answered in time.
func (s *Service) Settle(ctx context.Context) error {
	rs, err := s.Reports(ctx, ReportFilter{State: ReportReady})
	if err != nil {
		return err
	}
	for _, x := range rs {
		try, at, err := s.openTry(ctx, x.ID)
		if err != nil {
			return err
		}
		if try != "" {
			if s.now().Sub(at) < sendTime {
				continue // it is on its way
			}
			if err := s.quiet(ctx, x.ID, func(r *Report) (string, error) {
				s.endTry(ctx, try, true)
				if r.State != ReportReady {
					return "", nil
				}
				r.State, r.Reviewed, r.ApprovalID, r.SendNote = ReportReview, nil, "", "Kestiro stopped while it was sending this. "+lookFirst(r)
				return "report_send_failed", nil
			}); err != nil {
				return err
			}
			continue
		}
		if x.ApprovalID == "" {
			continue
		}
		a, err := s.o.Approvals.Get(ctx, x.ApprovalID)
		if err != nil && !errors.Is(err, approvals.ErrNotFound) {
			return err
		}
		if err == nil && (a.Status == approvals.StatusPending || a.Status == approvals.StatusApproved && !a.Lapsed(s.now())) {
			continue
		}
		why := "nobody confirmed it in time"
		if a.Status == approvals.StatusDenied {
			why = "denied by " + a.DecidedBy
			if a.Reason != "" {
				why += ": " + a.Reason
			}
		}
		if err := s.quiet(ctx, x.ID, func(r *Report) (string, error) {
			if r.ApprovalID != x.ApprovalID || r.State != ReportReady {
				return "", nil
			}
			r.State, r.Reviewed, r.ApprovalID, r.SendNote = ReportReview, nil, "", "Not sent: "+oneLine(why, 300)
			return "report_not_sent", nil
		}); err != nil {
			return err
		}
	}
	return nil
}

func upperFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
