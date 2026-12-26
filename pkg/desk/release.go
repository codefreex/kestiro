// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package desk

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/github"
	"github.com/codefreex/kestiro/pkg/redact"
)

// The only ways out of this computer. Each function below releases one item
// that one person read, after that person confirmed exactly this item on
// their own device. They have no form for several items, take no key, and
// are called only by the console's request handlers and the interactive
// terminal commands; a test reads the source of the whole product to make
// sure it stays that way (DSK-005, GAP-047).

// Click is the person's confirmation a release needs. The first call goes
// without an approval id and answers *approvals.NeedsDevice; the second
// carries the id of the request that was confirmed on the device.
type Click struct {
	By         string
	ApprovalID string
}

// ReportHanded is a report that was prepared for a form or a mail program:
// the person still has to submit it there and write down the reference.
const ReportHanded = "handed"

// confirmed uses the person's confirmation for exactly this action, once.
func (s *Service) confirmed(ctx context.Context, req approvals.Request, waiting string, c Click) (approvals.Record, error) {
	if _, err := person(c.By); err != nil {
		return approvals.Record{}, err
	}
	if c.ApprovalID == "" && waiting != "" {
		// The request on the Approvals page is the same one.
		if a, err := s.o.Approvals.Get(ctx, waiting); err == nil && a.Status == approvals.StatusPending && a.Digest == req.Digest {
			return a, &approvals.NeedsDevice{Request: a}
		}
	}
	rec, err := s.o.Approvals.Confirmed(ctx, req, c.ApprovalID)
	if err != nil {
		return rec, err
	}
	switch {
	case rec.PresenceKey == "":
		return rec, core.Refused("this needs a confirmation on your own device")
	case rec.DecidedBy == "" || strings.EqualFold(rec.DecidedBy, requester):
		return rec, core.Refused("this needs a person")
	}
	return rec, nil
}

// refuse logs a release that was turned away. A missing device confirmation
// is the normal first step and is not logged.
func (s *Service) refuse(ctx context.Context, c Click, what, id string, err error) error {
	var nd *approvals.NeedsDevice
	if errors.As(err, &nd) || err == nil {
		return err
	}
	if core.CodeOf(err) == core.ExitRefused || errors.Is(err, approvals.ErrStepUp) || errors.Is(err, approvals.ErrDigestMismatch) || errors.Is(err, approvals.ErrNotApproved) || errors.Is(err, approvals.ErrConsumed) || errors.Is(err, approvals.ErrLapsed) {
		_ = s.record(ctx, orUnknown(c.By), "refused", id, map[string]any{"what": what, "why": err.Error()})
	}
	return err
}

func orUnknown(v string) string {
	if strings.TrimSpace(v) == "" {
		return "unknown"
	}
	return v
}

// ReleaseReport sends one reviewed report.
func (s *Service) ReleaseReport(ctx context.Context, id string, c Click) (*Report, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.releaseReport(ctx, id, c)
	return r, s.refuse(ctx, c, "send a report", id, err)
}

func (s *Service) releaseReport(ctx context.Context, id string, c Click) (*Report, error) {
	r, err := s.Report(ctx, id)
	if err != nil {
		return nil, err
	}
	switch {
	case r.Sent != nil:
		return nil, core.Refused("this report was sent already")
	case r.State == ReportDropped:
		return nil, core.Refused("this report was put away")
	}
	if try, _, err := s.openTry(ctx, r.ID); err != nil {
		return nil, err
	} else if try != "" {
		return nil, core.Refused("Kestiro is sending this report already, or stopped while it did. Wait 5 minutes, then look at the report again")
	}
	cs, err := s.Checks(ctx, r)
	if err != nil {
		return nil, err
	}
	if err := firstFailed(cs, true); err != nil {
		return nil, err
	}
	if r.State != ReportReady {
		return nil, core.Refused("read the report and mark it as read first")
	}
	p, err := s.Program(ctx, r.ProgramID)
	if err != nil {
		return nil, err
	}
	o, err := s.outgoing(p, r)
	if err != nil {
		return nil, err
	}
	rec, err := s.confirmed(ctx, s.sendRequest(p, r, o, 0), r.ApprovalID, c)
	if err != nil {
		return nil, err
	}
	now := s.now().Truncate(time.Millisecond)
	sent := &Sent{At: now, By: rec.DecidedBy, Via: r.Channel, To: o.To, ApprovalID: rec.ID, Device: rec.PresenceKey, Digest: o.Digest(r.ID)}
	// Written before anything goes out, so even a crash leaves a trace.
	if err := s.record(ctx, rec.DecidedBy, "report_released", r.ID, map[string]any{"to": o.To, "via": r.Channel, "digest": sent.Digest, "approval": rec.ID, "device": rec.PresenceKey}); err != nil {
		return nil, err
	}
	try := ""
	if o.Channel == ChannelAPI || o.Channel == ChannelAdvisory || o.Channel == ChannelEmail && s.canMail() {
		if try, err = s.startTry(ctx, r, now); err != nil {
			return nil, err
		}
	}
	r.ApprovalID = ""
	r.State, err = s.deliver(ctx, r, o, sent)
	// From here on everything is written down, even if the person closed the
	// page meanwhile.
	ctx = context.WithoutCancel(ctx)
	if err != nil {
		why := oneLine(redact.String(err.Error()), 200)
		r.State, r.Reviewed, r.SendNote = ReportReview, nil, "Not sent: "+why
		unclear := mayHaveArrived(err)
		if unclear {
			r.SendNote = "Kestiro got no clear answer. " + lookFirst(r) + " What happened: " + why
		}
		if serr := s.saveReport(ctx, r); serr != nil {
			return nil, serr
		}
		s.endTry(ctx, try, unclear)
		_ = s.record(ctx, rec.DecidedBy, "report_send_failed", r.ID, map[string]any{"why": r.SendNote})
		if core.CodeOf(err) == core.ExitRefused {
			return nil, err
		}
		return nil, &sendError{r.SendNote, err}
	}
	r.Sent, r.SendNote = sent, ""
	if r.State == ReportSent {
		s.startClock(p, r, now)
	}
	if err := s.saveReport(ctx, r); err != nil {
		return nil, err
	}
	s.endTry(ctx, try, false)
	if r.State == ReportSent {
		s.alert(ctx, Alert{Kind: "report_sent", Title: "A report was sent to " + PlatformName(r.Platform), Body: r.Draft.Title + ". Sent by " + rec.DecidedBy + ".", Severity: core.SevInfo, Subject: r.ID})
	}
	return r, s.record(ctx, rec.DecidedBy, "report_"+r.State, r.ID, map[string]any{"reference": sent.Reference, "url": sent.URL})
}

// lookFirst tells the person what to do before the same report goes out a
// second time.
func lookFirst(r *Report) string {
	if r.Channel == ChannelEmail {
		return "The mail may have arrived, so it counts for today's limit. Wait for a reply or ask before you send it again."
	}
	return "Look at " + PlatformName(r.Platform) + " first: the report may have arrived, so it counts for today's limit."
}

func (s *Service) startClock(p *Program, r *Report, at time.Time) {
	r.Clock = &Clock{DeadlineAt: at.AddDate(0, 0, DeadlineDays)}
}

// deliver hands the text to the platform and fills in the reference.
func (s *Service) deliver(ctx context.Context, r *Report, o Outgoing, sent *Sent) (state string, err error) {
	switch o.Channel {
	case ChannelAPI:
		var doc struct {
			Data struct {
				ID any `json:"id"`
			} `json:"data"`
		}
		if err := s.call(ctx, HackerOne, http.MethodPost, s.o.Endpoints.HackerOne+"/v1/hackers/reports", o.Request, &doc); err != nil {
			return "", err
		}
		if id := strings.TrimSuffix(fmt.Sprint(doc.Data.ID), ".0"); h1Ref.MatchString(id) {
			sent.Reference, sent.URL = id, "https://hackerone.com/reports/"+id
		}
		return ReportSent, nil
	case ChannelAdvisory:
		var a struct {
			ID   string `json:"ghsa_id"`
			URL  string `json:"html_url"`
			Fork *struct {
				Name string `json:"full_name"`
			} `json:"private_fork"`
		}
		if err := s.call(ctx, GitHub, http.MethodPost, s.o.Endpoints.GitHub+"/repos/"+o.To+"/security-advisories/reports", o.Request, &a); err != nil {
			return "", err
		}
		if ghsaRef.MatchString(a.ID) {
			sent.Reference, sent.URL = a.ID, safeLink(a.URL)
		}
		if a.Fork != nil && forkRe.MatchString(a.Fork.Name) {
			sent.Fork = a.Fork.Name
		}
		return ReportSent, nil
	case ChannelEmail:
		msg, mid, err := s.mail(o, sent.At, r)
		if err != nil {
			return "", err
		}
		if !s.canMail() {
			sent.File, err = s.outbox(r.ID+".eml", msg)
			return ReportHanded, err
		}
		if err := s.o.Mail.SendMail(ctx, []string{o.To}, msg); err != nil {
			return "", err
		}
		sent.Reference = mid
		return ReportSent, nil
	case ChannelForm:
		var b strings.Builder
		fmt.Fprintf(&b, "# %s\n\nSubmit it here: %s\n\n", o.Title, o.SubmitURL)
		for _, k := range sortedKeys(o.Fields) {
			if o.Fields[k] != "" {
				fmt.Fprintf(&b, "- %s: %s\n", strings.ReplaceAll(k, "_", " "), o.Fields[k])
			}
		}
		fmt.Fprintf(&b, "\n%s", o.Body)
		sent.File, err = s.outbox(r.ID+".md", []byte(b.String()))
		sent.URL = o.SubmitURL
		return ReportHanded, err
	}
	return "", core.Refused("Kestiro does not know how to send this")
}

// outbox saves a prepared text for the person.
func (s *Service) outbox(name string, b []byte) (string, error) {
	dir := filepath.Join(s.o.Dir, "outbox")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("save the prepared text: %w", err)
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		return "", fmt.Errorf("save the prepared text: %w", err)
	}
	return p, nil
}

// mail composes a plain-text message with the change attached.
func (s *Service) mail(o Outgoing, at time.Time, r *Report) (msg []byte, id string, err error) {
	from := ""
	if s.canMail() {
		from = s.o.Mail.From()
	}
	if strings.ContainsAny(o.To+from, "\r\n") {
		return nil, "", core.Refused("the address holds a line break")
	}
	var b bytes.Buffer
	host := "localhost"
	if _, h, ok := strings.Cut(strings.Trim(from, "<> "), "@"); ok {
		host = strings.Trim(h, "<> ")
	}
	id = "<" + r.ID + "." + fmt.Sprint(at.Unix()) + "@" + host + ">"
	head := func(k, v string) { fmt.Fprintf(&b, "%s: %s\r\n", k, v) }
	if from != "" {
		head("From", from)
	}
	head("To", o.To)
	head("Subject", mime.QEncoding.Encode("utf-8", oneLine("Security report: "+o.Title, 250)))
	head("Date", at.Format(time.RFC1123Z))
	head("Message-ID", id)
	head("MIME-Version", "1.0")
	text := func(v string) error {
		q := quotedprintable.NewWriter(&b)
		if _, err := q.Write([]byte(strings.ReplaceAll(v, "\r\n", "\n"))); err != nil {
			return err
		}
		return q.Close()
	}
	if !r.Patch.tested() {
		head("Content-Type", "text/plain; charset=utf-8")
		head("Content-Transfer-Encoding", "quoted-printable")
		b.WriteString("\r\n")
		return b.Bytes(), id, text(o.Body)
	}
	const cut = "kestiro-part-7c1d5b"
	head("Content-Type", `multipart/mixed; boundary="`+cut+`"`)
	b.WriteString("\r\n--" + cut + "\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n")
	if err := text(o.Body); err != nil {
		return nil, "", err
	}
	b.WriteString("\r\n--" + cut + "\r\nContent-Type: text/x-diff; charset=utf-8; name=\"fix.patch\"\r\nContent-Disposition: attachment; filename=\"fix.patch\"\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n")
	if err := text(r.Patch.Diff); err != nil {
		return nil, "", err
	}
	b.WriteString("\r\n--" + cut + "--\r\n")
	return b.Bytes(), id, nil
}

// Submitted notes that the person submitted a prepared report on the
// platform's page or from their mail program. The clock starts now.
func (s *Service) Submitted(ctx context.Context, id, reference, link, by string) (*Report, error) {
	return s.changeReport(ctx, id, by, "report_submitted_by_hand", func(r *Report) error {
		if r.State != ReportHanded || r.Sent == nil {
			return core.Refused("this report was not prepared for you to submit")
		}
		link, err := refURL(link)
		if err != nil {
			return err
		}
		reference = oneLine(reference, 200)
		if reference == "" && link == "" && r.Channel != ChannelEmail {
			return core.Usage("give the number or the address %s shows for the report", PlatformName(r.Platform))
		}
		p, err := s.Program(ctx, r.ProgramID)
		if err != nil {
			return err
		}
		r.Sent.Reference, r.State = reference, ReportSent
		if link != "" {
			r.Sent.URL = link
		}
		s.startClock(p, r, s.now().Truncate(time.Millisecond))
		return nil
	})
}

// NotSubmitted puts a prepared report back because the person did not
// submit it after all.
func (s *Service) NotSubmitted(ctx context.Context, id, by string) (*Report, error) {
	return s.changeReport(ctx, id, by, "report_not_submitted", func(r *Report) error {
		if r.State != ReportHanded {
			return core.Refused("this report was not prepared for you to submit")
		}
		r.State, r.Sent, r.Reviewed = ReportReview, nil, nil
		r.SendNote = "Prepared, but not submitted"
		return nil
	})
}

// ReleaseCVE asks for a CVE number for one accepted report. For a GitHub
// advisory it asks GitHub with the person's account; in every other case it
// prepares the request for the person to submit on the form of the CVE
// Program.
func (s *Service) ReleaseCVE(ctx context.Context, id string, viaGitHub bool, c Click) (*Report, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.releaseCVE(ctx, id, viaGitHub, c)
	return r, s.refuse(ctx, c, "request a CVE number", id, err)
}

func (s *Service) releaseCVE(ctx context.Context, id string, viaGitHub bool, c Click) (*Report, error) {
	if err := s.needOn(ctx); err != nil {
		return nil, err
	}
	r, err := s.Report(ctx, id)
	if err != nil {
		return nil, err
	}
	switch {
	case r.Sent == nil || r.State == ReportHanded:
		return nil, core.Refused("tell the people who can fix it first: this report was not sent")
	case r.Outcome != "" && r.Outcome != OutcomeAccepted:
		return nil, core.Refused("the report was not accepted, so there is nothing to number")
	case r.CVE != nil && r.CVE.ID != "":
		return nil, core.Refused("it has the number %s already", r.CVE.ID)
	case viaGitHub && (r.Sent.Via != ChannelAdvisory || r.Sent.Reference == ""):
		return nil, core.Refused("GitHub can only number a flaw that has an advisory there")
	}
	if err := s.checkProof(r); err != nil {
		return nil, err
	}
	p, err := s.Program(ctx, r.ProgramID)
	if err != nil {
		return nil, err
	}
	record, text := cveRequest(p, r)
	to, via := "the CVE Program", "form"
	if viaGitHub {
		to, via, text = "GitHub, for "+r.Sent.Reference, "github", r.Sent.Reference
	}
	rec, err := s.confirmed(ctx, approvals.Request{Source: approvals.SourceDisclosure, Kind: "cve", Who: requester, What: "Ask " + to + " for a CVE number: " + r.Draft.Title, Target: p.Name,
		Digest: approvals.ActionDigest("cve", r.ID, via, text, string(record)), Data: map[string]any{"report_id": r.ID}}, "", c)
	if err != nil {
		return nil, err
	}
	if err := s.record(ctx, rec.DecidedBy, "cve_released", r.ID, map[string]any{"via": via, "approval": rec.ID, "device": rec.PresenceKey}); err != nil {
		return nil, err
	}
	cv := &CVE{RequestedAt: s.now().Truncate(time.Millisecond), RequestedBy: rec.DecidedBy, Via: via, Device: rec.PresenceKey}
	if viaGitHub {
		if err := s.call(ctx, GitHub, http.MethodPost, s.o.Endpoints.GitHub+"/repos/"+r.Sent.To+"/security-advisories/"+r.Sent.Reference+"/cve", struct{}{}, nil); err != nil {
			_ = s.record(context.WithoutCancel(ctx), rec.DecidedBy, "cve_request_failed", r.ID, map[string]any{"why": oneLine(redact.String(err.Error()), 300)})
			return nil, err
		}
	} else {
		if cv.File, err = s.outbox(r.ID+"-cve.md", []byte(text)); err != nil {
			return nil, err
		}
		if _, err = s.outbox(r.ID+"-cve.json", record); err != nil {
			return nil, err
		}
	}
	r.CVE = cv
	if err := s.saveReport(ctx, r); err != nil {
		return nil, err
	}
	return r, s.record(ctx, rec.DecidedBy, "cve_requested", r.ID, map[string]any{"via": via})
}

// cveRequest writes a request in the words of the CVE Program's form, and
// the same as a record in the CVE JSON 5.1 format without a number.
func cveRequest(p *Program, r *Report) (record []byte, form string) {
	product, version, vendor := p.Name, "", p.Name
	if r.Package != nil {
		product, version = r.Package.Name, r.Package.Version
	}
	if key, ok := repoKey(r.Repo); ok {
		vendor = strings.Split(key, "/")[1]
	}
	kind := className(r)
	desc := fmt.Sprintf("%s in %s", kind, product)
	if version != "" {
		desc += " " + version
	}
	desc += fmt.Sprintf(" (%s). %s", r.File, oneLine(strings.SplitN(r.Draft.Impact, "\n", 2)[0], 600))
	ver := map[string]any{"version": version, "status": "affected"}
	if version == "" {
		ver["version"] = "unspecified"
	}
	refs := []any{}
	for _, u := range []string{r.Sent.URL, r.Repo} {
		if safeLink(u) != "" {
			refs = append(refs, map[string]any{"url": u})
		}
	}
	record, _ = json.MarshalIndent(map[string]any{"dataType": "CVE_RECORD", "dataVersion": "5.1", "containers": map[string]any{"cna": map[string]any{
		"title": r.Draft.Title, "descriptions": []any{map[string]any{"lang": "en", "value": desc}},
		"affected":     []any{map[string]any{"vendor": vendor, "product": product, "versions": []any{ver}, "defaultStatus": "unknown"}},
		"problemTypes": []any{map[string]any{"descriptions": []any{map[string]any{"lang": "en", "type": "CWE", "cweId": r.CWE, "description": strings.TrimSpace(r.CWE + " " + kind)}}}},
		"metrics":      []any{map[string]any{"format": "CVSS", "cvssV4_0": map[string]any{"version": "4.0", "vectorString": r.CVSS}}},
		"references":   refs, "credits": []any{map[string]any{"lang": "en", "value": "Kestiro (by Codefreex)", "type": "tool"}}}}}, "", "  ")
	form = fmt.Sprintf(`# Request for a CVE number

Submit it at https://cveform.mitre.org/ (choose "Report Vulnerability/Request CVE ID"), or send it to the CNA that covers the product.

- Vulnerability type: %s %s
- Vendor of the product: %s
- Product: %s
- Version: %s
- Vendor confirmed it: %s
- Attack type: %s
- Affected component: %s
- Impact: %s
- Suggested description: %s
- Discoverer: Kestiro (by Codefreex)
- Reference: %s
`, r.CWE, classes[r.CWE], vendor, product, orDash(version), map[bool]string{true: "yes", false: "no answer yet"}[r.Outcome == OutcomeAccepted], attackType(r.CVSS), place(r), oneLine(strings.SplitN(r.Draft.Impact, "\n", 2)[0], 600), desc, orDash(r.Sent.URL))
	return record, form
}

func orDash(v string) string {
	if v == "" {
		return "-"
	}
	return v
}

func attackType(v string) string {
	switch {
	case strings.Contains(v, "/AV:N"):
		return "Remote"
	case strings.Contains(v, "/AV:P"):
		return "Physical"
	case strings.Contains(v, "/AV:A"):
		return "Adjacent network"
	}
	return "Local"
}

// ReleaseFix offers the tested change to the maintainers: a new branch and a
// pull request in the private fork of the advisory (DSK-011).
func (s *Service) ReleaseFix(ctx context.Context, id string, c Click) (*Report, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.releaseFix(ctx, id, c)
	return r, s.refuse(ctx, c, "offer a fix", id, err)
}

func (s *Service) releaseFix(ctx context.Context, id string, c Click) (*Report, error) {
	if err := s.needOn(ctx); err != nil {
		return nil, err
	}
	r, err := s.Report(ctx, id)
	if err != nil {
		return nil, err
	}
	switch {
	case r.Sent == nil || r.Sent.Via != ChannelAdvisory:
		return nil, core.Refused("a private fork exists only for reports sent as a GitHub advisory. The change is part of the report text")
	case r.Offered != nil:
		return nil, core.Refused("the fix was offered already")
	case !r.Patch.tested() || len(r.Patch.Files) == 0:
		return nil, core.Refused("there is no tested fix to offer")
	case r.Sent.Fork == "":
		return nil, core.Refused("GitHub has not made the private fork yet. Read the answer again in a few minutes")
	}
	token, err := s.key(GitHub)
	if err != nil {
		return nil, core.Refused("connect a GitHub account for disclosure first")
	}
	branch := "kestiro/" + strings.ToLower(r.Sent.Reference)
	rec, err := s.confirmed(ctx, approvals.Request{Source: approvals.SourceDisclosure, Kind: "offer_fix", Who: requester, What: "Offer the tested fix to the maintainers: " + r.Draft.Title,
		Target: "Private fork " + r.Sent.Fork + ", branch " + branch, Undo: "Close the pull request", Digest: approvals.ActionDigest("offer_fix", r.ID, r.Sent.Fork, branch, r.Patch.Base, r.Patch.Diff, r.Patch.Files),
		Data: map[string]any{"report_id": r.ID}}, "", c)
	if err != nil {
		return nil, err
	}
	owner, name, _ := strings.Cut(r.Sent.Fork, "/")
	if err := s.record(ctx, rec.DecidedBy, "fix_released", r.ID, map[string]any{"fork": r.Sent.Fork, "branch": branch, "approval": rec.ID, "device": rec.PresenceKey}); err != nil {
		return nil, err
	}
	gh := github.New(s.o.Endpoints.GitHub, token, s.o.HTTP)
	var files []github.FileChange
	for _, f := range r.Patch.Files {
		files = append(files, github.FileChange{Path: f.Path, Content: f.Content, Executable: f.Executable, Delete: f.Delete})
	}
	pr, err := s.offer(ctx, gh, github.PushRequest{Owner: owner, Repo: name, Branch: branch, BaseSHA: r.Patch.Base, Commits: []github.CommitSpec{{Message: "Fix: " + r.Draft.Title, Files: files}}},
		github.NewPull{Title: r.Draft.Title, Head: branch, Body: fmt.Sprintf("This change removes the flaw of %s.\n\nThe test `%s` fails without it and passes with it.\n\n%s", r.Sent.Reference, r.Patch.TestPath, Attribution)})
	ctx = context.WithoutCancel(ctx)
	if err != nil {
		note := "The fix was not offered: " + oneLine(redact.String(err.Error()), 300)
		_ = s.record(ctx, rec.DecidedBy, "fix_offer_failed", r.ID, map[string]any{"why": note})
		if core.CodeOf(err) == core.ExitRefused {
			return nil, err
		}
		return nil, &sendError{strings.TrimSuffix(note, ".") + ". You can try again: Kestiro goes on where it stopped", err}
	}
	r.Offered = &Sent{At: s.now().Truncate(time.Millisecond), By: rec.DecidedBy, Via: "pull_request", To: r.Sent.Fork, Reference: fmt.Sprintf("#%d", pr.Number), URL: safeLink(pr.HTMLURL), ApprovalID: rec.ID, Device: rec.PresenceKey}
	if err := s.saveReport(ctx, r); err != nil {
		return nil, err
	}
	return r, s.record(ctx, rec.DecidedBy, "fix_offered", r.ID, map[string]any{"pull_request": r.Offered.Reference})
}

// offer pushes the branch and opens the pull request. An earlier try may have
// got only part of the way: a branch that holds exactly this change is used
// as it is, and a pull request for it is not opened twice. A branch that
// holds anything else is never touched.
func (s *Service) offer(ctx context.Context, gh *github.Client, push github.PushRequest, pull github.NewPull) (*github.PullRequest, error) {
	res, err := gh.PushBranch(ctx, push)
	if errors.Is(err, github.ErrBranchExists) {
		have, open, err := s.earlierOffer(ctx, gh, push)
		if err != nil {
			return nil, err
		}
		if open != nil {
			return open, nil
		}
		res = have
	} else if err != nil {
		return nil, err
	}
	pull.Base = res.DefaultBranch
	return gh.CreatePull(ctx, push.Owner, push.Repo, pull)
}

// earlierOffer reads the branch that is there already, and the pull request
// for it if there is one.
func (s *Service) earlierOffer(ctx context.Context, gh *github.Client, push github.PushRequest) (*github.PushResult, *github.PullRequest, error) {
	repo, err := gh.Repo(ctx, push.Owner, push.Repo)
	if err != nil {
		return nil, nil, err
	}
	b, err := gh.Branch(ctx, push.Owner, push.Repo, push.Branch)
	if err != nil {
		return nil, nil, err
	}
	api := s.o.Endpoints.GitHub + "/repos/" + url.PathEscape(push.Owner) + "/" + url.PathEscape(push.Repo)
	var head struct {
		Tree struct {
			SHA string `json:"sha"`
		} `json:"tree"`
		Parents []struct {
			SHA string `json:"sha"`
		} `json:"parents"`
	}
	if err := s.call(ctx, GitHub, http.MethodGet, api+"/git/commits/"+url.PathEscape(b.Commit.SHA), nil, &head); err != nil {
		return nil, nil, err
	}
	// The same files on the same version have the same tree, whoever made it.
	want, err := treeOf(ctx, gh, push)
	if err != nil {
		return nil, nil, err
	}
	if len(head.Parents) != 1 || head.Parents[0].SHA != push.BaseSHA || want == "" || head.Tree.SHA != want {
		return nil, nil, core.Refused("the branch %s in the private fork %s/%s holds something else than this fix. Kestiro never overwrites it: look at it there, and delete it if nobody needs it", push.Branch, push.Owner, push.Repo)
	}
	res := &github.PushResult{Branch: push.Branch, DefaultBranch: repo.DefaultBranch, HeadSHA: b.Commit.SHA}
	var pulls []struct {
		github.PullRequest
		Head struct {
			Ref string `json:"ref"`
			SHA string `json:"sha"`
		} `json:"head"`
	}
	q := url.Values{"state": {"all"}, "head": {push.Owner + ":" + push.Branch}}
	if err := s.call(ctx, GitHub, http.MethodGet, api+"/pulls?"+q.Encode(), nil, &pulls); err != nil {
		return nil, nil, err
	}
	for i := range pulls {
		if p := &pulls[i]; p.Head.Ref == push.Branch && p.Head.SHA == b.Commit.SHA && p.Base.Ref == repo.DefaultBranch {
			return res, &p.PullRequest, nil
		}
	}
	return res, nil, nil
}

// treeOf names the files as they are after the change. GitHub gives equal
// content an equal name, so this stores nothing new for a change that is
// there already.
func treeOf(ctx context.Context, gh *github.Client, push github.PushRequest) (string, error) {
	base, err := gh.GitCommit(ctx, push.Owner, push.Repo, push.BaseSHA)
	if err != nil {
		return "", err
	}
	tree := base.Tree.SHA
	for _, c := range push.Commits {
		var in []github.TreeEntry
		for _, f := range c.Files {
			e := github.TreeEntry{Path: f.Path, Mode: "100644", Type: "blob"}
			if f.Executable {
				e.Mode = "100755"
			}
			if !f.Delete {
				sha, err := gh.CreateBlob(ctx, push.Owner, push.Repo, f.Content)
				if err != nil {
					return "", err
				}
				e.SHA = &sha
			}
			in = append(in, e)
		}
		if tree, err = gh.CreateTree(ctx, push.Owner, push.Repo, tree, in); err != nil {
			return "", err
		}
	}
	return tree, nil
}
