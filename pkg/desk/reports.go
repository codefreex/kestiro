// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package desk

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/cvss"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/redact"
)

// Report states.
const (
	ReportReview  = "review"  // a person has to read it
	ReportReady   = "ready"   // read by a person; waits for their click
	ReportSent    = "sent"    // with the platform or the vendor
	ReportClosed  = "closed"  // has a final answer
	ReportDropped = "dropped" // a person decided not to send it
)

// Outcomes of a sent report.
const (
	OutcomeAccepted      = "accepted"
	OutcomeDuplicate     = "duplicate"
	OutcomeInformative   = "informative"
	OutcomeNotApplicable = "not_applicable"
	OutcomeSpam          = "spam"
)

var outcomes = map[string]string{OutcomeAccepted: "Accepted", OutcomeDuplicate: "Known already", OutcomeInformative: "Informative", OutcomeNotApplicable: "Not applicable", OutcomeSpam: "Marked as spam"}

// OutcomeText says the outcome in words.
func (r *Report) OutcomeText() string { return outcomes[r.Outcome] }

// Draft is the text of a report. A person can change every part of it.
type Draft struct {
	Title      string   `json:"title"`
	Summary    string   `json:"summary"`
	Impact     string   `json:"impact"`
	Steps      string   `json:"steps"`
	Proof      string   `json:"proof"`
	Fix        string   `json:"fix"`
	References []string `json:"references,omitempty"`
	// Fields are what a platform's form asks for besides the text, for
	// example the Bugcrowd priority.
	Fields map[string]string `json:"fields,omitempty"`
	// ModelUsed names the model that improved the wording, if one did.
	ModelUsed string `json:"model_used,omitempty"`
}

// Patch is a tested change that removes the flaw (DSK-011).
type Patch struct {
	Diff     string `json:"diff"`
	TestPath string `json:"test_path"`
	Command  string `json:"command,omitempty"`
	// FailedBefore and PassedAfter are what the test did without and with
	// the change.
	FailedBefore bool `json:"failed_before"`
	PassedAfter  bool `json:"passed_after"`
	// Suite says whether the project's own tests passed too.
	SuitePassed *bool `json:"suite_passed,omitempty"`
	// Proof is the signed record of the fix.
	Proof string `json:"proof,omitempty"`
	Base  string `json:"base,omitempty"`
	// Files are the changed files, for the offer in a private fork.
	Files []PatchFile `json:"files,omitempty"`
}

// PatchFile is one file of a change, as it is after it.
type PatchFile struct {
	Path       string `json:"path"`
	Content    []byte `json:"content,omitempty"`
	Executable bool   `json:"executable,omitempty"`
	Delete     bool   `json:"delete,omitempty"`
}

func (p *Patch) tested() bool {
	return p != nil && strings.TrimSpace(p.Diff) != "" && p.TestPath != "" && p.FailedBefore && p.PassedAfter
}

// Evidence is what the signed proof of a report says.
type Evidence struct {
	Folder    string    `json:"folder"`
	KeyID     string    `json:"key_id"`
	Commit    string    `json:"commit,omitempty"`
	Method    string    `json:"method,omitempty"`
	Reason    string    `json:"reason,omitempty"`
	CheckedAt time.Time `json:"checked_at"`
	TestPath  string    `json:"test_path,omitempty"`
	Command   string    `json:"command,omitempty"`
	Marker    string    `json:"marker,omitempty"`
	// Test and Output are the test and what it printed.
	Test   string `json:"test,omitempty"`
	Output string `json:"output,omitempty"`
	// Requests are what a live test sent and what came back.
	Requests []LiveRequest `json:"requests,omitempty"`
}

// LiveRequest is one request of a live test, from its signed record.
type LiveRequest struct {
	Method  string `json:"method"`
	URL     string `json:"url"`
	Status  int    `json:"status"`
	Account string `json:"account,omitempty"`
	Answer  string `json:"answer,omitempty"`
}

// Reviewed is a person saying that they read the report.
type Reviewed struct {
	By     string    `json:"by"`
	At     time.Time `json:"at"`
	Digest string    `json:"digest"`
	// Seconds is how long the report was open before it was marked as read.
	Seconds int `json:"seconds,omitempty"`
}

// Sent is one release: who clicked, on which device, and what went out.
type Sent struct {
	At         time.Time `json:"at"`
	By         string    `json:"by"`
	Via        string    `json:"via"`
	To         string    `json:"to"`
	Reference  string    `json:"reference,omitempty"`
	URL        string    `json:"url,omitempty"`
	Fork       string    `json:"fork,omitempty"`
	ApprovalID string    `json:"approval_id"`
	Device     string    `json:"device"`
	Digest     string    `json:"digest"`
	// File is the prepared message when the person sends it themselves.
	File string `json:"file,omitempty"`
}

// Clock is the disclosure deadline of a report.
type Clock struct {
	DeadlineAt time.Time  `json:"deadline_at"`
	ExtendedTo *time.Time `json:"extended_to,omitempty"`
	ExtendedBy string     `json:"extended_by,omitempty"`
	Why        string     `json:"why,omitempty"`
	FixAt      *time.Time `json:"fix_at,omitempty"`
	FixVersion string     `json:"fix_version,omitempty"`
	FixURL     string     `json:"fix_url,omitempty"`
	RepliedAt  *time.Time `json:"replied_at,omitempty"`
	// Reminded holds the day marks a reminder was given for.
	Reminded []int `json:"reminded,omitempty"`
}

// Ends is the day details may be published without a fix.
func (c *Clock) Ends() time.Time {
	if c.ExtendedTo != nil {
		return *c.ExtendedTo
	}
	return c.DeadlineAt
}

// CVE is the state of a CVE id.
type CVE struct {
	ID          string    `json:"id,omitempty"`
	RequestedAt time.Time `json:"requested_at,omitzero"`
	RequestedBy string    `json:"requested_by,omitempty"`
	Via         string    `json:"via,omitempty"`
	Device      string    `json:"device,omitempty"`
	File        string    `json:"file,omitempty"`
}

// Publication is a released public page.
type Publication struct {
	At         time.Time `json:"at"`
	By         string    `json:"by"`
	Slug       string    `json:"slug"`
	ApprovalID string    `json:"approval_id"`
	Device     string    `json:"device"`
	Digest     string    `json:"digest"`
}

// Report is one flaw on its way to the people who can fix it.
type Report struct {
	ID        string        `json:"id"`
	CopyID    string        `json:"copy_id"`
	ProgramID string        `json:"program_id"`
	FindingID string        `json:"finding_id"`
	FindingU  string        `json:"finding_uid"`
	Platform  Platform      `json:"platform"`
	Channel   string        `json:"channel"`
	State     string        `json:"state"`
	Kind      string        `json:"kind"` // code or live
	Severity  core.Severity `json:"severity"`
	// FoundSeverity is what the evidence gave; the report may not exceed it.
	FoundSeverity core.Severity `json:"found_severity"`
	Confidence    float64       `json:"confidence"`
	CVSS          string        `json:"cvss"`
	CWE           string        `json:"cwe,omitempty"`
	RuleID        string        `json:"rule_id"`
	File          string        `json:"file"`
	Line          int           `json:"line,omitempty"`
	Repo          string        `json:"repo,omitempty"`
	Target        string        `json:"target,omitempty"`
	ScopeEntry    string        `json:"scope_entry,omitempty"`
	ScopeRef      string        `json:"scope_ref,omitempty"`
	Package       *Package      `json:"package,omitempty"`
	Draft         Draft         `json:"draft"`
	Evidence      Evidence      `json:"evidence"`
	Patch         *Patch        `json:"patch,omitempty"`
	PatchNote     string        `json:"patch_note,omitempty"`
	Duplicate     Duplicate     `json:"duplicate"`
	Reviewed      *Reviewed     `json:"reviewed,omitempty"`
	OpenedAt      *time.Time    `json:"opened_at,omitempty"`
	// ApprovalID is the request that waits on the Approvals page.
	ApprovalID string `json:"approval_id,omitempty"`
	// SendNote says why the last attempt to send it did not end well.
	SendNote     string       `json:"send_note,omitempty"`
	Sent         *Sent        `json:"sent,omitempty"`
	Outcome      string       `json:"outcome,omitempty"`
	OutcomeAt    *time.Time   `json:"outcome_at,omitempty"`
	OutcomeNote  string       `json:"outcome_note,omitempty"`
	RemoteState  string       `json:"remote_state,omitempty"`
	RemoteReadAt *time.Time   `json:"remote_read_at,omitempty"`
	TriagedAt    *time.Time   `json:"triaged_at,omitempty"`
	Bounty       string       `json:"bounty,omitempty"`
	Clock        *Clock       `json:"clock,omitempty"`
	CVE          *CVE         `json:"cve,omitempty"`
	Offered      *Sent        `json:"offered,omitempty"` // the fix, put in the private fork
	Publication  *Publication `json:"publication,omitempty"`
	DropReason   string       `json:"drop_reason,omitempty"`
	CreatedAt    time.Time    `json:"created_at"`
	UpdatedAt    time.Time    `json:"updated_at"`
}

// ReportFilter selects reports.
type ReportFilter struct {
	State    string
	Platform Platform
	Limit    int
}

func (s *Service) saveReport(ctx context.Context, r *Report) error {
	r.UpdatedAt = s.now().Truncate(time.Millisecond)
	b, err := json.Marshal(r)
	if err != nil {
		return fmt.Errorf("save the report: %w", err)
	}
	opt := func(t *time.Time) any {
		if t == nil {
			return nil
		}
		return fmtTime(*t)
	}
	var sent *time.Time
	if r.Sent != nil {
		sent = &r.Sent.At
	}
	key := r.CopyID + "|" + r.FindingU
	if _, err := s.db.ExecContext(context.WithoutCancel(ctx), `INSERT INTO desk_reports(id,source_key,platform,state,sent_at,outcome,outcome_at,data,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET platform=excluded.platform, state=excluded.state, sent_at=excluded.sent_at, outcome=excluded.outcome, outcome_at=excluded.outcome_at, data=excluded.data, updated_at=excluded.updated_at`,
		r.ID, key, string(r.Platform), r.State, opt(sent), r.Outcome, opt(r.OutcomeAt), string(b), fmtTime(r.CreatedAt), fmtTime(r.UpdatedAt)); err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return core.Refused("there is already a report for this finding")
		}
		return fmt.Errorf("save the report: %w", err)
	}
	return nil
}

func scanReport(row interface{ Scan(...any) error }) (*Report, error) {
	var data string
	if err := row.Scan(&data); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("read the report: %w", err)
	}
	var r Report
	if err := json.Unmarshal([]byte(data), &r); err != nil {
		return nil, fmt.Errorf("read the report: %w", err)
	}
	return &r, nil
}

// Report returns one report.
func (s *Service) Report(ctx context.Context, id string) (*Report, error) {
	return scanReport(s.db.QueryRowContext(ctx, `SELECT data FROM desk_reports WHERE id=?`, id))
}

// Reports lists reports, newest first.
func (s *Service) Reports(ctx context.Context, f ReportFilter) ([]Report, error) {
	if f.Limit <= 0 || f.Limit > 5000 {
		f.Limit = 5000
	}
	rows, err := s.db.QueryContext(ctx, `SELECT data FROM desk_reports WHERE (?='' OR state=?) AND (?='' OR platform=?) ORDER BY created_at DESC, id LIMIT ?`,
		f.State, f.State, string(f.Platform), string(f.Platform), f.Limit)
	if err != nil {
		return nil, fmt.Errorf("read the reports: %w", err)
	}
	defer rows.Close()
	out := []Report{}
	for rows.Next() {
		r, err := scanReport(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

// intake turns one confirmed finding of a copy into a draft (DSK-002).
func (s *Service) intake(ctx context.Context, c *Copy, finding string, patch *Patch, patchNote string) (*Report, error) {
	f, err := s.finding(ctx, c, finding)
	if err != nil {
		return nil, err
	}
	if why := notEligible(f); why != "" {
		return nil, core.Refused("%s: %s", f.ID, why)
	}
	prog, err := s.Program(ctx, c.ProgramID)
	if err != nil {
		return nil, err
	}
	if err := prog.wantsReports(); err != nil {
		return nil, err
	}
	if p, err := s.pausedFor(ctx, prog.Platform); err != nil {
		return nil, err
	} else if p != nil {
		return nil, core.Refused("new drafts for %s are paused: %s", PlatformName(prog.Platform), p.Reason)
	}
	ev, err := s.readProof(f)
	if err != nil {
		return nil, err
	}
	if old, err := s.earlier(ctx, c, f, ev); err != nil {
		return nil, err
	} else if old != nil {
		switch {
		case old.Sent != nil:
			return nil, core.Refused("It was reported already: %s", old.ID)
		case old.State == ReportDropped:
			return nil, core.Refused("You put the report about it away: %s", old.ID)
		case patch.tested() && !old.Patch.tested():
			return s.SetPatch(ctx, old.ID, patch, requester) // what the first draft was waiting for
		}
		return nil, core.Refused("There is a draft about it already: %s", old.ID)
	}
	info, _ := platformInfo(prog.Platform)
	cv := findings.CVSSOf(f.CVSSVector, f.CWE, f.Severity)
	now := s.now().Truncate(time.Millisecond)
	r := &Report{ID: core.NewID("rpt"), CopyID: c.ID, ProgramID: prog.ID, FindingID: f.ID, FindingU: f.UID, Platform: prog.Platform, Channel: info.Channel, State: ReportReview, Kind: c.Kind,
		Severity: f.Severity, FoundSeverity: f.Severity, Confidence: f.Confidence, CVSS: cv.Vector, CWE: f.CWE, RuleID: f.RuleID, File: f.Location.File, Line: f.Location.StartLine,
		Repo: c.Repo, Target: c.Target, Package: c.Package, Evidence: *ev, Patch: patch, PatchNote: patchNote, CreatedAt: now}
	if r.Kind == "" {
		r.Kind = KindCode
	}
	if r.Channel == ChannelEmail && prog.contact("email") == "" {
		r.Channel = ChannelForm
	}
	if r.Channel == ChannelAdvisory && c.PrivateReports != nil && !*c.PrivateReports {
		// The project does not take private reports there; write to the
		// contact its policy names.
		if r.Channel = ChannelForm; prog.contact("email") != "" {
			r.Channel = ChannelEmail
		}
	}
	switch r.Kind {
	case KindCode:
		if it, err := prog.checkRepo(c.Repo); err != nil {
			return nil, err
		} else {
			r.ScopeEntry, r.ScopeRef = it.Value, it.Ref
		}
	case KindLive:
		r.ScopeEntry, r.ScopeRef = c.ScopeEntry, c.ScopeRef
	}
	r.Draft = s.write(prog, r, f)
	r.Duplicate = s.checkDuplicate(ctx, r)
	s.polish(ctx, r)
	if err := s.saveReport(ctx, r); err != nil {
		return nil, err
	}
	return r, s.record(ctx, requester, "report_drafted", r.ID, map[string]any{"programme": prog.Handle, "platform": prog.Platform, "severity": r.Severity, "duplicate": r.Duplicate.Score, "fix": r.Patch.tested()})
}

// earlier returns the report about the same flaw in the same version of the
// same project. Researching a project twice does not report it twice.
func (s *Service) earlier(ctx context.Context, c *Copy, f *findings.Finding, ev *Evidence) (*Report, error) {
	if c.Kind == KindLive || ev.Commit == "" {
		return nil, nil
	}
	rs, err := s.Reports(ctx, ReportFilter{})
	if err != nil {
		return nil, err
	}
	for i := range rs {
		if r := &rs[i]; r.Kind == KindCode && SameRepo(r.Repo, c.Repo) && r.Evidence.Commit == ev.Commit && r.RuleID == f.RuleID && r.File == f.Location.File && r.Line == f.Location.StartLine {
			return r, nil
		}
	}
	return nil, nil
}

// ReportEdit is what a person changes in a draft. Nil fields stay.
type ReportEdit struct {
	Title      *string           `json:"title,omitempty"`
	Summary    *string           `json:"summary,omitempty"`
	Impact     *string           `json:"impact,omitempty"`
	Steps      *string           `json:"steps,omitempty"`
	Proof      *string           `json:"proof,omitempty"`
	Fix        *string           `json:"fix,omitempty"`
	References []string          `json:"references,omitempty"`
	Fields     map[string]string `json:"fields,omitempty"`
	Severity   *string           `json:"severity,omitempty"`
	CVSS       *string           `json:"cvss,omitempty"`
	Channel    *string           `json:"channel,omitempty"`
}

const maxDraftText = 60_000

// EditReport changes a draft. A changed draft has to be read again, and a
// waiting request to send it is withdrawn.
func (s *Service) EditReport(ctx context.Context, id string, e ReportEdit, by string) (*Report, error) {
	return s.changeReport(ctx, id, by, "report_edited", func(r *Report) error {
		if r.State != ReportReview && r.State != ReportReady {
			return core.Refused("this report was sent or put away, so its text stays as it is")
		}
		for _, x := range []struct {
			dst *string
			src *string
			max int
		}{{&r.Draft.Title, e.Title, 250}, {&r.Draft.Summary, e.Summary, maxDraftText}, {&r.Draft.Impact, e.Impact, maxDraftText}, {&r.Draft.Steps, e.Steps, maxDraftText},
			{&r.Draft.Proof, e.Proof, maxDraftText}, {&r.Draft.Fix, e.Fix, maxDraftText}} {
			if x.src == nil {
				continue
			}
			if len(*x.src) > x.max {
				return core.Usage("a part of the report is longer than %d characters", x.max)
			}
			*x.dst = strings.TrimSpace(strings.ToValidUTF8(*x.src, ""))
		}
		r.Draft.Title = oneLine(r.Draft.Title, 250)
		if e.References != nil {
			if len(e.References) > 50 {
				return core.Usage("a report has at most 50 references")
			}
			r.Draft.References = nil
			for _, v := range e.References {
				if v = oneLine(v, 1000); v != "" {
					r.Draft.References = append(r.Draft.References, v)
				}
			}
		}
		for k, v := range e.Fields {
			if _, ok := r.Draft.Fields[k]; !ok {
				return core.Usage("%q is not a field of this report", clip(k, 60))
			}
			r.Draft.Fields[k] = oneLine(v, 1000)
		}
		if e.CVSS != nil {
			v := strings.TrimSpace(*e.CVSS)
			n, ok := cvss.Score(v)
			if err := findings.ValidateCVSS4(v); err != nil || v == "" || !ok {
				return core.Usage("%q is not a CVSS 4.0 vector", clip(v, 200))
			}
			sev, err := core.ParseSeverity(strings.ToLower(cvss.Rating(n)))
			if err != nil {
				return core.Usage("this vector gives no severity")
			}
			r.CVSS, r.Severity = v, sev
		}
		if e.Severity != nil {
			sev, err := core.ParseSeverity(*e.Severity)
			if err != nil {
				return core.Usage("%v", err)
			}
			r.Severity = sev
		}
		// Never more serious than the evidence: a person may lower it.
		if r.Severity.Rank() > r.FoundSeverity.Rank() {
			return core.Refused("the evidence supports %s, so the report cannot say %s", r.FoundSeverity, r.Severity)
		}
		if e.Channel != nil {
			p, err := s.Program(ctx, r.ProgramID)
			if err != nil {
				return err
			}
			if err := s.setChannel(p, r, *e.Channel); err != nil {
				return err
			}
		}
		r.State, r.Reviewed, r.SendNote = ReportReview, nil, ""
		s.withdraw(ctx, r, by, "the report was changed")
		return nil
	})
}

// setChannel lets a person choose another way to reach the same programme.
func (s *Service) setChannel(p *Program, r *Report, ch string) error {
	info, _ := platformInfo(r.Platform)
	switch {
	case ch == info.Channel, ch == ChannelForm:
	case ch == ChannelEmail && (r.Platform == GitHub || r.Platform == Vendor):
		if p.contact("email") == "" {
			return core.Refused("%s names no mail address for security reports", p.Name)
		}
	default:
		return core.Usage("%s cannot be reached that way", PlatformName(r.Platform))
	}
	r.Channel = ch
	return nil
}

func (p *Program) contact(kind string) string {
	for _, c := range p.Contacts {
		if c.Kind == kind {
			return c.Value
		}
	}
	return ""
}

// withdraw cancels the request that waits on the Approvals page.
func (s *Service) withdraw(ctx context.Context, r *Report, by, why string) {
	if r.ApprovalID == "" {
		return
	}
	if _, err := s.o.Approvals.Cancel(ctx, r.ApprovalID, by, why); err != nil && !errors.Is(err, approvals.ErrAlreadyDecided) && !errors.Is(err, approvals.ErrNotFound) {
		s.logf("the waiting request could not be withdrawn: %v", err)
	}
	r.ApprovalID = ""
}

func (s *Service) changeReport(ctx context.Context, id, by, kind string, f func(*Report) error) (*Report, error) {
	by, err := person(by)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.Report(ctx, id)
	if err != nil {
		return nil, err
	}
	if err := f(r); err != nil {
		return nil, err
	}
	if err := s.saveReport(ctx, r); err != nil {
		return nil, err
	}
	return r, s.record(ctx, by, kind, r.ID, map[string]any{"state": r.State})
}

// Drop puts a draft away. It stays on record and is never sent.
func (s *Service) Drop(ctx context.Context, id, reason, by string) (*Report, error) {
	return s.changeReport(ctx, id, by, "report_dropped", func(r *Report) error {
		if r.Sent != nil {
			return core.Refused("this report was sent already")
		}
		if reason = oneLine(reason, 500); len(reason) < 3 {
			return core.Usage("say why it is not sent")
		}
		s.withdraw(ctx, r, by, "the report was put away")
		r.State, r.DropReason, r.Reviewed = ReportDropped, reason, nil
		return nil
	})
}

// Restore brings a report that was put away back for review.
func (s *Service) Restore(ctx context.Context, id, by string) (*Report, error) {
	return s.changeReport(ctx, id, by, "report_restored", func(r *Report) error {
		if r.State != ReportDropped {
			return core.Usage("this report was not put away")
		}
		r.State, r.DropReason = ReportReview, ""
		return nil
	})
}

// Opened notes when a person first opened a report, to measure how long a
// review takes. It changes nothing else.
func (s *Service) Opened(ctx context.Context, id, by string) {
	if _, err := person(by); err != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.Report(ctx, id)
	if err != nil || r.OpenedAt != nil || r.State != ReportReview {
		return
	}
	r.OpenedAt = timePtr(s.now())
	if err := s.saveReport(ctx, r); err != nil {
		s.logf("%v", err)
	}
}

// Override is a person saying why a report that looks known is sent anyway.
type Override struct {
	By     string    `json:"by"`
	At     time.Time `json:"at"`
	Reason string    `json:"reason"`
}

// OverrideDuplicate records why a likely duplicate is not one.
func (s *Service) OverrideDuplicate(ctx context.Context, id, reason, by string) (*Report, error) {
	return s.changeReport(ctx, id, by, "duplicate_overridden", func(r *Report) error {
		if r.Sent != nil {
			return core.Refused("this report was sent already")
		}
		if reason = oneLine(reason, 500); len(reason) < 10 {
			return core.Usage("say in a sentence why this is a different flaw")
		}
		r.Duplicate.Override = &Override{By: strings.TrimSpace(by), At: s.now().Truncate(time.Millisecond), Reason: reason}
		return nil
	})
}

// RecheckDuplicate looks for duplicates again.
func (s *Service) RecheckDuplicate(ctx context.Context, id, by string) (*Report, error) {
	if err := s.needOn(ctx); err != nil {
		return nil, err
	}
	r, err := s.Report(ctx, id)
	if err != nil {
		return nil, err
	}
	d := s.checkDuplicate(ctx, r)
	return s.changeReport(ctx, id, by, "duplicate_checked", func(r *Report) error {
		if r.Sent != nil {
			return core.Refused("this report was sent already")
		}
		if d.Override = r.Duplicate.Override; d.Score > r.Duplicate.Score {
			d.Override = nil // something new was found
		}
		r.Duplicate = d
		return nil
	})
}

// SetPatch adds a tested fix to a draft that has none.
func (s *Service) SetPatch(ctx context.Context, id string, p *Patch, by string) (*Report, error) {
	return s.changeReport(ctx, id, by, "fix_added", func(r *Report) error {
		if r.Sent != nil {
			return core.Refused("this report was sent already")
		}
		if !p.tested() {
			return core.Refused("the fix has no test that fails before it and passes after it")
		}
		r.Patch, r.PatchNote = p, ""
		r.Draft.Fix = fixText(r)
		r.State, r.Reviewed = ReportReview, nil
		s.withdraw(ctx, r, by, "the fix was changed")
		return nil
	})
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// secretIn reports whether a text holds something that looks like a secret.
func secretIn(v string) bool {
	for _, m := range redact.Find(v, redact.Options{}) {
		if m.Kind.Secret() {
			return true
		}
	}
	return false
}
