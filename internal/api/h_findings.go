// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"errors"
	"net/http"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/fix/deliver"
)

func toSummary(f findings.Finding) FindingSummary {
	return FindingSummary{
		UID: f.UID, ID: findings.DisplayID(f.Seq), Seq: f.Seq, ProjectID: f.ProjectID, Kind: findingKind(f.Kind), RuleID: f.RuleID, CWE: f.CWE,
		Title: f.Title, Severity: string(f.Severity), Label: string(f.Label), Traced: f.Traced, Status: string(f.Status), Confidence: f.Confidence,
		ContextScore: f.ContextScore, Location: Location{File: f.Location.File, StartLine: f.Location.StartLine, EndLine: f.Location.EndLine, Snippet: f.Location.Snippet},
		Source: f.Source, FirstSeen: f.FirstSeen.UTC(), LastSeen: f.LastSeen.UTC(), UpdatedAt: f.UpdatedAt.UTC(), Assignee: f.Assignee,
	}
}

// assigneeMe is the value that stands for the person using this console,
// in PATCH /findings/{id} and in the assignee filter of GET /findings.
const assigneeMe = "me"

// resolveAssignee turns "me" into the local person's name and checks the
// rest; it returns a field problem when the value cannot be stored.
func (s *Server) resolveAssignee(v string) (string, *Problem) {
	v = strings.TrimSpace(v)
	if strings.EqualFold(v, assigneeMe) {
		v = s.o.Actor
	}
	who, err := findings.CleanAssignee(v)
	if err != nil {
		msg := err.Error()
		if len(msg) > 0 {
			msg = strings.ToUpper(msg[:1]) + msg[1:] + "."
		}
		return "", invalidField("assignee", msg)
	}
	return who, nil
}

// findingKind is a stored finding's kind as the contract names it.
func findingKind(k string) string {
	if c, ok := contractKind(k); ok {
		return c
	}
	return "code"
}

var validStatus = map[string]bool{"open": true, "fixing": true, "fixed": true, "accepted": true, "not_reproduced": true}
var validLabel = map[string]bool{"verified": true, "likely": true, "lead": true}
var validSeverity = map[string]bool{"critical": true, "high": true, "medium": true, "low": true, "info": true}
var validKind = map[string]bool{"code": true, "secrets": true, "deps": true, "config": true, "ci": true, "ai": true, "mcp": true}

func labelRank(l core.ProofLabel) int {
	switch l {
	case core.LabelVerified:
		return 2
	case core.LabelLikely:
		return 1
	}
	return 0
}

// GET /findings
func (s *Server) hListFindings(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	fl := findings.Filter{ProjectID: q.Get("project"), FilePrefix: q.Get("file"), Text: strings.TrimSpace(q.Get("q"))}
	if a := strings.TrimSpace(q.Get("assignee")); a != "" {
		if strings.EqualFold(a, "none") {
			fl.Unassigned = true
		} else {
			who, p := s.resolveAssignee(a)
			if p != nil {
				writeProblem(w, r, p)
				return
			}
			fl.Assignee = who
		}
	}
	for _, v := range q["status"] {
		if !validStatus[v] {
			writeProblem(w, r, invalidField("status", "status must be open, fixing, fixed, accepted or not_reproduced."))
			return
		}
		fl.Statuses = append(fl.Statuses, core.FindingStatus(v))
	}
	for _, v := range q["label"] {
		if !validLabel[v] {
			writeProblem(w, r, invalidField("label", "label must be verified, likely or lead."))
			return
		}
		fl.Labels = append(fl.Labels, core.ProofLabel(v))
	}
	sevs := map[string]bool{}
	for _, v := range q["severity"] {
		if !validSeverity[v] {
			writeProblem(w, r, invalidField("severity", "severity must be critical, high, medium, low or info."))
			return
		}
		sevs[v] = true
	}
	for _, v := range q["kind"] {
		if !validKind[v] {
			writeProblem(w, r, invalidField("kind", "kind must be code, secrets, deps, config, ci, ai or mcp."))
			return
		}
		fl.Kinds = append(fl.Kinds, engineKinds([]string{v})...)
	}
	sortBy := q.Get("sort")
	switch sortBy {
	case "", "priority", "severity", "newest", "oldest", "file":
	default:
		writeProblem(w, r, invalidField("sort", "sort must be priority, severity, newest, oldest or file."))
		return
	}
	off, lim, p := pageParams(r)
	if p != nil {
		writeProblem(w, r, p)
		return
	}
	all, err := s.fnd.List(r.Context(), fl)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var kept []findings.Finding
	counts := FindingCounts{BySeverity: &SeverityCounts{}, ByLabel: &LabelCounts{}}
	for _, f := range all {
		if len(sevs) > 0 && !sevs[string(f.Severity)] {
			continue
		}
		kept = append(kept, f)
		switch f.Severity {
		case core.SevCritical:
			counts.BySeverity.Critical++
		case core.SevHigh:
			counts.BySeverity.High++
		case core.SevMedium:
			counts.BySeverity.Medium++
		case core.SevLow:
			counts.BySeverity.Low++
		default:
			counts.BySeverity.Info++
		}
		switch f.Label {
		case core.LabelVerified:
			counts.ByLabel.Verified++
		case core.LabelLikely:
			counts.ByLabel.Likely++
		default:
			counts.ByLabel.Lead++
		}
	}
	sortFindings(kept, sortBy)
	pg := paginate(kept, off, lim, true)
	out := FindingPage{Items: []FindingSummary{}, NextCursor: pg.NextCursor, Total: pg.Total, Counts: &counts}
	for _, f := range pg.Items {
		out.Items = append(out.Items, toSummary(f))
	}
	writeJSON(w, http.StatusOK, out)
}

func sortFindings(fs []findings.Finding, by string) {
	less := func(a, b findings.Finding) bool { // priority
		if a.ContextScore != b.ContextScore {
			return a.ContextScore > b.ContextScore
		}
		if a.Severity.Rank() != b.Severity.Rank() {
			return a.Severity.Rank() > b.Severity.Rank()
		}
		if labelRank(a.Label) != labelRank(b.Label) {
			return labelRank(a.Label) > labelRank(b.Label)
		}
		return a.Seq < b.Seq
	}
	switch by {
	case "severity":
		less = func(a, b findings.Finding) bool {
			if a.Severity.Rank() != b.Severity.Rank() {
				return a.Severity.Rank() > b.Severity.Rank()
			}
			return a.ContextScore > b.ContextScore
		}
	case "newest":
		less = func(a, b findings.Finding) bool { return a.FirstSeen.After(b.FirstSeen) }
	case "oldest":
		less = func(a, b findings.Finding) bool { return a.FirstSeen.Before(b.FirstSeen) }
	case "file":
		less = func(a, b findings.Finding) bool {
			if a.Location.File != b.Location.File {
				return a.Location.File < b.Location.File
			}
			return a.Location.StartLine < b.Location.StartLine
		}
	}
	sort.SliceStable(fs, func(i, j int) bool { return less(fs[i], fs[j]) })
}

// getFinding resolves a reference to a finding: its uid, KST-12@<project id>
// (what a thread links, because it knows its project), or KST-12 alone when
// only one project has a finding with that number.
func (s *Server) getFinding(ctx context.Context, ref string) (*findings.Finding, error) {
	ref = strings.TrimSpace(ref)
	if _, uid, err := findings.ParseRef(ref); err == nil && uid != "" {
		return s.fnd.Get(ctx, "", uid)
	}
	if number, project, ok := strings.Cut(ref, "@"); ok {
		return s.fnd.Get(ctx, project, number)
	}
	ps, err := s.fnd.Projects(ctx)
	if err != nil {
		return nil, err
	}
	var found *findings.Finding
	for _, p := range ps {
		f, err := s.fnd.Get(ctx, p.ID, ref)
		var fe *findings.Error
		if errors.As(err, &fe) && fe.Kind == findings.KindNotFound {
			continue
		}
		if err != nil {
			return nil, err
		}
		if found != nil {
			return nil, problemf("not_found", "More than one project has a %s. Open it from the list of findings.", f.ID)
		}
		found = f
	}
	if found == nil {
		return nil, problemf("not_found", "There is no finding %s.", ref)
	}
	return found, nil
}

func (s *Server) findingDetail(ctx context.Context, f *findings.Finding) (*FindingDetail, error) {
	d := &FindingDetail{FindingSummary: toSummary(*f), Description: f.Description, Remediation: f.Remediation, References: f.References,
		CVSSVector: f.CVSSVector, DataFlow: storedFlow(f), History: []FindingEvent{}, Fixes: []FixSummary{},
		Context:     ContextFactors{Reachable: f.Context.Reachable, InternetExposed: f.Context.InternetExposed, HandlesMoneyOrPersonalData: f.Context.HandlesMoneyOrPII},
		EvidenceRef: f.EvidenceRef, FirstSeenScan: f.FirstSeenScan, LastSeenScan: f.LastSeenScan,
		OwnerSource: f.OwnerSource, OwnerWhy: f.OwnerWhy,
		BusinessImpact: f.BusinessImpact, BusinessImpactBy: f.BusinessImpactBy, Occurrences: []FindingOccurrence{}, CVSS: cvssView(f), ScoreParts: f.ScoreParts()}
	if f.Context.Money > 0 {
		d.MoneyAtRisk = &MoneyAtRisk{Amount: f.Context.Money, Currency: f.Context.Currency, How: f.Context.MoneyHow, Serious: f.Context.MoneySerious}
	}
	if f.BusinessImpactAt != nil {
		at := f.BusinessImpactAt.UTC()
		d.BusinessImpactAt = &at
	}
	occ, total, err := s.fnd.Occurrences(ctx, f, findings.DefaultOccurrences)
	if err != nil {
		return nil, err
	}
	d.OccurrencesTotal = total
	for _, o := range occ {
		d.Occurrences = append(d.Occurrences, FindingOccurrence{UID: o.UID, ID: findings.DisplayID(o.Seq), Title: o.Title, Severity: string(o.Severity),
			Label: string(o.Label), Status: string(o.Status), Assignee: o.Assignee,
			Location: Location{File: o.Location.File, StartLine: o.Location.StartLine, EndLine: o.Location.EndLine}})
	}
	if f.Acceptance != nil {
		d.Acceptance = &Acceptance{Reason: f.Acceptance.Reason, Approver: f.Acceptance.Approver, ExpiresAt: f.Acceptance.ExpiresAt.UTC(),
			AcceptedAt: f.Acceptance.AcceptedAt.UTC(), AcceptedBy: f.Acceptance.AcceptedBy}
	}
	if f.EvidenceRef != "" {
		ev := s.checkEvidence(f.EvidenceRef)
		d.Evidence = &ev
		if f.Label == core.LabelVerified {
			ranAt := f.LastSeen
			if f.EvidenceVerifiedAt != nil {
				ranAt = *f.EvidenceVerifiedAt
			}
			d.Proof = &Proof{ID: f.EvidenceKeyID, Kind: "test", Result: "reproduced", Summary: "Reproduced; the proof is in the signed evidence file.", RanAt: ranAt.UTC()}
			if d.Proof.ID == "" {
				d.Proof.ID = f.UID
			}
			if ev.Result == "valid" {
				d.Proof.Steps = proofRunSteps(f.EvidenceRef)
			}
		}
	}
	hist, err := s.fnd.History(ctx, f.UID)
	if err != nil {
		return nil, err
	}
	for _, e := range hist {
		d.History = append(d.History, FindingEvent{ID: e.ID, At: e.At.UTC(), Actor: e.Actor, Kind: string(e.Kind), From: e.From, To: e.To,
			Reason: e.Reason, Approver: e.Approver, ExpiresAt: e.ExpiresAt, ScanID: e.ScanID})
	}
	if d.Fixes, err = s.fixList(ctx, deliver.Filter{FindingUID: f.UID}); err != nil {
		return nil, err
	}
	return d, nil
}

// GET /findings/{finding_id}
func (s *Server) hGetFinding(w http.ResponseWriter, r *http.Request) {
	f, err := s.getFinding(r.Context(), r.PathValue("finding_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	d, err := s.findingDetail(r.Context(), f)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, d)
}

// statusChange validates an UpdateFindingRequest into a store change.
func (s *Server) statusChange(req UpdateFindingRequest) (findings.StatusChange, *Problem) {
	ch := findings.StatusChange{To: core.FindingStatus(req.Status), Reason: strings.TrimSpace(req.Reason), Actor: s.o.Actor, Approver: strings.TrimSpace(req.Approver)}
	switch req.Status {
	case "open", "accepted", "not_reproduced", "fixed":
	case "verified":
		return ch, invalidField("status", "A finding is confirmed only by a reproduced proof. Use Verify.")
	default:
		return ch, invalidField("status", "status must be open, accepted, not_reproduced or fixed.")
	}
	if req.Status == "accepted" {
		var errs []FieldError
		if ch.Reason == "" {
			errs = append(errs, FieldError{Field: "reason", Message: "Say why the risk is accepted."})
		}
		if ch.Approver == "" {
			errs = append(errs, FieldError{Field: "approver", Message: "Name who approved it."})
		}
		if req.ExpiresAt == nil {
			errs = append(errs, FieldError{Field: "expires_at", Message: "Choose when the acceptance ends (at most 90 days)."})
		} else {
			ch.ExpiresAt = *req.ExpiresAt
			if ch.ExpiresAt.Sub(s.now()) > findings.MaxAcceptance {
				errs = append(errs, FieldError{Field: "expires_at", Message: "An acceptance can last at most 90 days."})
			}
		}
		if len(errs) > 0 {
			p := problemf("invalid", "Accepting a risk needs a reason, an approver and an end date at most 90 days away.")
			p.Errors = errs
			return ch, p
		}
	}
	if req.Status == "not_reproduced" && ch.Reason == "" {
		p := problemf("reason_required", "Marking a finding as not reproduced needs a reason.")
		p.Errors = []FieldError{{Field: "reason", Message: "Say what was checked."}}
		return ch, p
	}
	return ch, nil
}

func statusTitle(st string) string {
	return findings.StatusText(core.FindingStatus(st))
}

// PATCH /findings/{finding_id}
//
// Changes the status, the assignee and the business impact note, each only
// when it is in the body. Everything is checked before anything changes.
func (s *Server) hPatchFinding(w http.ResponseWriter, r *http.Request) {
	var body UpdateFindingRequest
	if p := decode(r, &body, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	withStatus := body.Status != "" || (body.Assignee == nil && body.BusinessImpact == nil)
	var ch findings.StatusChange
	if withStatus {
		var p *Problem
		if ch, p = s.statusChange(body); p != nil {
			writeProblem(w, r, p)
			return
		}
	}
	var who string
	if body.Assignee != nil {
		var p *Problem
		if who, p = s.resolveAssignee(*body.Assignee); p != nil {
			writeProblem(w, r, p)
			return
		}
	}
	if body.BusinessImpact != nil && utf8.RuneCountInString(strings.TrimSpace(*body.BusinessImpact)) > findings.MaxImpactChars {
		writeProblem(w, r, invalidField("business_impact", "The business impact can be at most "+itoa(findings.MaxImpactChars)+" characters."))
		return
	}
	f, err := s.getFinding(r.Context(), r.PathValue("finding_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	nf := f
	if withStatus {
		if nf, err = s.fnd.UpdateStatus(r.Context(), "", f.UID, ch); err != nil {
			s.fail(w, r, err)
			return
		}
		s.audit(r, "finding.status", findings.DisplayID(nf.Seq)+": "+string(f.Status)+" to "+string(nf.Status), map[string]any{"reason": ch.Reason})
		s.publishFinding(nf, "finding.status_changed", findings.DisplayID(nf.Seq)+" is now "+statusTitle(string(nf.Status)))
	}
	if body.Assignee != nil {
		before := nf.Assignee
		if nf, err = s.fnd.SetAssignee(r.Context(), "", f.UID, who, s.o.Actor); err != nil {
			s.fail(w, r, err)
			return
		}
		if before != nf.Assignee {
			what := findings.DisplayID(nf.Seq) + ": given to nobody"
			if nf.Assignee != "" {
				what = findings.DisplayID(nf.Seq) + ": assigned to " + nf.Assignee
			}
			s.audit(r, "finding.assignee", what, nil)
		}
	}
	if body.BusinessImpact != nil {
		before := nf.BusinessImpact
		if nf, err = s.fnd.SetBusinessImpact(r.Context(), "", f.UID, *body.BusinessImpact, s.o.Actor); err != nil {
			s.fail(w, r, err)
			return
		}
		if before != nf.BusinessImpact {
			s.audit(r, "finding.business_impact", "Edited the business impact of "+findings.DisplayID(nf.Seq), nil)
		}
	}
	d, err := s.findingDetail(r.Context(), nf)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, d)
}

func (s *Server) publishFinding(f *findings.Finding, kind, title string) {
	s.bus.Publish(RuntimeEvent{Source: "scan", Kind: kind, Severity: string(f.Severity), ActorKind: "human", ActorName: s.o.Actor, Title: title,
		Subject: &SubjectRef{Type: "finding", ID: f.UID, Label: findings.DisplayID(f.Seq) + " " + f.Title},
		Payload: map[string]any{"finding_status": map[string]any{f.UID: string(f.Status)}}})
}

// changedStatuses maps each finding a bulk change changed to its new status,
// for the change's event (so watchFindings knows the console announced them).
func changedStatuses(items []BulkItemResult) map[string]any {
	out := map[string]any{}
	for _, it := range items {
		if it.OK {
			out[it.UID] = it.Status
		}
	}
	return out
}

// ---------------------------------------------------------------- bulk changes with undo

type bulkPrev struct {
	UID        string
	Status     core.FindingStatus
	Acceptance *findings.Acceptance
}

type bulkUndo struct {
	expires time.Time
	prev    []bulkPrev
}

const bulkUndoWindow = 60 * time.Second

// POST /findings/bulk
func (s *Server) hBulkStatus(w http.ResponseWriter, r *http.Request) {
	var body BulkStatusRequest
	if p := decode(r, &body, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	if len(body.IDs) == 0 {
		writeProblem(w, r, invalidField("ids", "Choose at least one finding."))
		return
	}
	if len(body.IDs) > 1000 {
		writeProblem(w, r, invalidField("ids", "Change at most 1,000 findings at once."))
		return
	}
	if body.Assignee != nil || body.BusinessImpact != nil {
		writeProblem(w, r, invalidField("assignee", "Assign findings and write their business impact one at a time, from the finding."))
		return
	}
	ch, p := s.statusChange(body.UpdateFindingRequest)
	if p != nil {
		writeProblem(w, r, p)
		return
	}
	res := BulkStatusResult{Results: []BulkItemResult{}}
	var prev []bulkPrev
	for _, id := range body.IDs {
		item := BulkItemResult{UID: id}
		f, err := s.getFinding(r.Context(), id)
		if err != nil {
			item.Error = s.toProblem(r, err)
			res.Failed++
			res.Results = append(res.Results, item)
			continue
		}
		item.UID, item.ID, item.PreviousStatus = f.UID, findings.DisplayID(f.Seq), string(f.Status)
		nf, err := s.fnd.UpdateStatus(r.Context(), "", f.UID, ch)
		if err != nil {
			item.Error = s.toProblem(r, err)
			res.Failed++
			res.Results = append(res.Results, item)
			continue
		}
		item.OK, item.Status = true, string(nf.Status)
		res.Updated++
		res.Results = append(res.Results, item)
		prev = append(prev, bulkPrev{UID: f.UID, Status: f.Status, Acceptance: f.Acceptance})
	}
	if len(prev) > 0 {
		tok := randomToken()
		exp := s.now().Add(bulkUndoWindow)
		s.bulkMu.Lock()
		for k, u := range s.bulkUndo {
			if s.now().After(u.expires) {
				delete(s.bulkUndo, k)
			}
		}
		s.bulkUndo[tok] = &bulkUndo{expires: exp, prev: prev}
		s.bulkMu.Unlock()
		res.UndoToken, res.UndoExpiresAt = &tok, &exp
	}
	s.audit(r, "finding.bulk_status", "Changed "+itoa(res.Updated)+" findings to "+body.Status, map[string]any{"reason": ch.Reason, "failed": res.Failed})
	if res.Updated > 0 {
		s.bus.Publish(RuntimeEvent{Source: "scan", Kind: "finding.status_changed", ActorKind: "human", ActorName: s.o.Actor,
			Title: itoa(res.Updated) + " findings are now " + statusTitle(body.Status), Payload: map[string]any{"finding_status": changedStatuses(res.Results)}})
	}
	writeJSON(w, http.StatusOK, res)
}

// POST /findings/bulk/undo
func (s *Server) hBulkUndo(w http.ResponseWriter, r *http.Request) {
	var body struct {
		UndoToken string `json:"undo_token"`
	}
	if p := decode(r, &body, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	s.bulkMu.Lock()
	u, ok := s.bulkUndo[body.UndoToken]
	if ok {
		delete(s.bulkUndo, body.UndoToken) // single use
	}
	s.bulkMu.Unlock()
	if !ok || s.now().After(u.expires) {
		writeProblem(w, r, problemf("gone", "The undo window has passed or this change was already undone."))
		return
	}
	res := BulkStatusResult{Results: []BulkItemResult{}}
	for _, pv := range u.prev {
		item := BulkItemResult{UID: pv.UID}
		f, err := s.fnd.Get(r.Context(), "", pv.UID)
		if err != nil {
			item.Error = s.toProblem(r, err)
			res.Failed++
			res.Results = append(res.Results, item)
			continue
		}
		item.ID, item.PreviousStatus = findings.DisplayID(f.Seq), string(f.Status)
		ch := findings.StatusChange{To: pv.Status, Reason: "Undo", Actor: s.o.Actor}
		if pv.Status == core.StatusAccepted && pv.Acceptance != nil {
			ch.Reason, ch.Approver, ch.ExpiresAt = pv.Acceptance.Reason, pv.Acceptance.Approver, pv.Acceptance.ExpiresAt
		}
		if pv.Status == core.StatusFixing {
			// "fixing" is set by the fix engine; undo returns it to open.
			ch.To = core.StatusOpen
		}
		nf, err := s.fnd.UpdateStatus(r.Context(), "", pv.UID, ch)
		if err != nil {
			item.Error = s.toProblem(r, err)
			res.Failed++
			res.Results = append(res.Results, item)
			continue
		}
		item.OK, item.Status = true, string(nf.Status)
		res.Updated++
		res.Results = append(res.Results, item)
	}
	s.audit(r, "finding.bulk_undo", "Undid a change of "+itoa(res.Updated)+" findings", nil)
	if res.Updated > 0 {
		s.bus.Publish(RuntimeEvent{Source: "scan", Kind: "finding.status_changed", ActorKind: "human", ActorName: s.o.Actor,
			Title: "Undid a change of " + itoa(res.Updated) + " findings", Payload: map[string]any{"finding_status": changedStatuses(res.Results)}})
	}
	writeJSON(w, http.StatusOK, res)
}

// ---------------------------------------------------------------- saved views

var builtinViews = []SavedView{
	{ID: "builtin-open", Name: "Open", Query: "status:open", Sort: "priority", Builtin: true},
	{ID: "builtin-confirmed", Name: "Confirmed and open", Query: "proof:confirmed status:open", Sort: "priority", Builtin: true},
	{ID: "builtin-critical", Name: "Critical", Query: "severity:critical status:open", Sort: "priority", Builtin: true},
	{ID: "builtin-accepted", Name: "Risk accepted", Query: "status:accepted", Sort: "newest", Builtin: true},
	{ID: "builtin-mine", Name: "Assigned to me", Query: "assignee:me status:open,fixing", Sort: "priority", Builtin: true},
}

func (s *Server) listViews(ctx context.Context) ([]SavedView, error) {
	out := append([]SavedView{}, builtinViews...)
	rows, err := s.o.DB.QueryContext(ctx, `SELECT id, name, query, sort, created_at FROM api_views ORDER BY created_at, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var v SavedView
		var created string
		if err := rows.Scan(&v.ID, &v.Name, &v.Query, &v.Sort, &created); err != nil {
			return nil, err
		}
		if t, err := time.Parse(time.RFC3339Nano, created); err == nil {
			v.CreatedAt = &t
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// GET /findings/views
func (s *Server) hListViews(w http.ResponseWriter, r *http.Request) {
	vs, err := s.listViews(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, ItemList[SavedView]{Items: vs})
}

// POST /findings/views
func (s *Server) hSaveView(w http.ResponseWriter, r *http.Request) {
	var body SavedViewInput
	if p := decode(r, &body, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	if body.Name == "" || len(body.Name) > 80 {
		writeProblem(w, r, invalidField("name", "Give the view a name of up to 80 characters."))
		return
	}
	if len(body.Query) > 2000 {
		writeProblem(w, r, invalidField("query", "The filter is too long."))
		return
	}
	switch body.Sort {
	case "", "priority", "severity", "newest", "oldest", "file":
	default:
		writeProblem(w, r, invalidField("sort", "sort must be priority, severity, newest, oldest or file."))
		return
	}
	vs, err := s.listViews(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	for _, v := range vs {
		if strings.EqualFold(v.Name, body.Name) {
			writeProblem(w, r, problemf("conflict", "A view named %q already exists.", body.Name))
			return
		}
	}
	now := s.now()
	v := SavedView{ID: core.NewID("view"), Name: body.Name, Query: body.Query, Sort: body.Sort, CreatedAt: &now}
	if _, err := s.o.DB.ExecContext(r.Context(), `INSERT INTO api_views(id, name, query, sort, created_at) VALUES(?,?,?,?,?)`,
		v.ID, v.Name, v.Query, v.Sort, now.Format(time.RFC3339Nano)); err != nil {
		s.fail(w, r, err)
		return
	}
	s.audit(r, "finding.view_saved", "Saved the view "+v.Name, nil)
	writeJSON(w, http.StatusCreated, v)
}

// DELETE /findings/views/{view_id}
func (s *Server) hDeleteView(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("view_id")
	for _, b := range builtinViews {
		if b.ID == id {
			writeProblem(w, r, problemf("conflict", "Built-in views cannot be deleted."))
			return
		}
	}
	res, err := s.o.DB.ExecContext(r.Context(), `DELETE FROM api_views WHERE id=?`, id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		writeProblem(w, r, problemf("not_found", "There is no such saved view."))
		return
	}
	s.audit(r, "finding.view_deleted", "Deleted a saved view", nil)
	w.WriteHeader(http.StatusNoContent)
}

// ---------------------------------------------------------------- verify

// POST /findings/{finding_id}/verify
func (s *Server) hVerifyFinding(w http.ResponseWriter, r *http.Request) {
	f, err := s.getFinding(r.Context(), r.PathValue("finding_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if s.posture != nil && s.posture.refuseVerify(w, r, f) {
		return
	}
	if s.o.Runners.Verify == nil {
		writeProblem(w, r, problemf("engine_unavailable", "Verification is not part of this build."))
		return
	}
	if ok, why := s.isolatingSandbox(r.Context()); !ok {
		writeProblem(w, r, problemf("engine_unavailable", "%s", why))
		return
	}
	proj, err := s.fnd.Project(r.Context(), f.ProjectID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	subj := &SubjectRef{Type: "finding", ID: f.UID, Label: findings.DisplayID(f.Seq) + " " + f.Title}
	uid, root := f.UID, proj.Root
	job := s.jobs.start("verify_finding", subj, func(ctx context.Context, progress func(float64)) error {
		res, err := s.o.Runners.Verify(ctx, root, uid)
		if err != nil {
			return err
		}
		nf, gerr := s.fnd.Get(context.Background(), "", uid)
		if gerr == nil {
			title := findings.DisplayID(nf.Seq) + ": " + strings.TrimSuffix(res.Text, ".")
			s.bus.Publish(RuntimeEvent{Source: "scan", Kind: "finding.verified", Severity: string(nf.Severity), ActorKind: "kestiro", ActorName: "Kestiro",
				Title: title, Subject: subj, Payload: map[string]any{"outcome": string(res.Outcome), "label": string(nf.Label)}})
		}
		return nil
	}, nil)
	s.audit(r, "finding.verify", "Started verification of "+findings.DisplayID(f.Seq), nil)
	writeJSON(w, http.StatusAccepted, job)
}
