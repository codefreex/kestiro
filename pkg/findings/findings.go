// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package findings

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/redact"
)

// SystemActor is recorded when Kestiro itself changes a finding.
const SystemActor = "kestiro"

// Finding is a stored finding. core.Finding.ID holds the display ID (KST-12);
// UID is the internal key that is unique across projects.
type Finding struct {
	core.Finding
	UID          string         `json:"uid"`
	CVSSVector   string         `json:"cvss_vector,omitempty"`
	Context      ContextFactors `json:"context"`
	ContextScore float64        `json:"context_score"`
	DataFlowHash string         `json:"data_flow_hash,omitempty"`
	// DataFlow is the way from where untrusted input enters to the flaw.
	DataFlow []FlowStep `json:"data_flow,omitempty"`
	// Traced says that a scan of Kestiro followed untrusted input over those
	// steps to the line of the flaw. The proof label does not change: nobody
	// reproduced the flaw yet.
	Traced             bool        `json:"traced,omitempty"`
	Source             string      `json:"source"`
	EvidenceKeyID      string      `json:"evidence_key_id,omitempty"`
	EvidenceVerifiedAt *time.Time  `json:"evidence_verified_at,omitempty"`
	Acceptance         *Acceptance `json:"acceptance,omitempty"`
	FirstSeenScan      string      `json:"first_seen_scan,omitempty"`
	LastSeenScan       string      `json:"last_seen_scan,omitempty"`
	UpdatedAt          time.Time   `json:"updated_at"`
	// Assignee is who looks after the finding: a person (a name or an email)
	// or a team, empty when nobody does. OwnerSource says where that came
	// from (person, rule, codeowners, service or history), OwnerWhy the
	// reason in words when it was worked out.
	Assignee    string `json:"assignee,omitempty"`
	OwnerSource string `json:"owner_source,omitempty"`
	OwnerWhy    string `json:"owner_why,omitempty"`
	// BusinessImpact is a note on what the flaw would cost the business,
	// written by a person or suggested by the tool that reported it.
	BusinessImpact   string     `json:"business_impact,omitempty"`
	BusinessImpactBy string     `json:"business_impact_by,omitempty"`
	BusinessImpactAt *time.Time `json:"business_impact_at,omitempty"`
}

// Acceptance is a time-boxed risk acceptance.
type Acceptance struct {
	Reason     string    `json:"reason"`
	Approver   string    `json:"approver"`
	ExpiresAt  time.Time `json:"expires_at"`
	AcceptedAt time.Time `json:"accepted_at"`
	AcceptedBy string    `json:"accepted_by,omitempty"`
}

// Input is one finding reported by a scanner or an import.
type Input struct {
	core.Finding
	CVSSVector string
	Context    ContextFactors
	// DataFlow is the ordered list of steps (file:line or symbol) from
	// source to sink, when the scanner knows it.
	DataFlow []string
	// Traced says that Kestiro itself followed untrusted input over those
	// steps to the line. It is not taken from an import.
	Traced bool
	// DataFlowHash is the identity of the flow in an export of Kestiro. It
	// wins over the one worked out from DataFlow.
	DataFlowHash string
	// Source is the tool that reported it ("kestiro" when empty).
	Source string
	// Acceptance carries an existing acceptance on import.
	Acceptance *Acceptance
	// BusinessImpact is the reporting tool's own note on the business
	// impact, kept as the starting text a person can edit.
	BusinessImpact string
	// Aliases are other published names of the same advisory (a CVE when
	// RuleID is a GHSA, and the reverse). They are stored with the
	// references so two tools that name the same flaw can meet.
	Aliases []string
}

// IngestOptions tune Ingest.
type IngestOptions struct {
	Actor  string
	Import bool // record "imported" instead of "created" in history
	// Part says that the scan read only some files, so what it did not
	// follow this time still counts as traced.
	Part bool
}

// IngestResult summarises an ingest.
type IngestResult struct {
	Created    int      `json:"created"`
	Seen       int      `json:"seen_again"`
	Reopened   int      `json:"reopened"`
	Downgraded int      `json:"downgraded"`
	Skipped    int      `json:"skipped"`
	IDs        []string `json:"ids"`
	Warnings   []string `json:"warnings,omitempty"`
	created    []string // uids of the new findings
}

// EventKind classifies a history entry.
type EventKind string

const (
	EventCreated  EventKind = "created"
	EventImported EventKind = "imported"
	EventStatus   EventKind = "status"
	EventLabel    EventKind = "label"
	// EventAssignee records who the finding was given to (To) and who had
	// it before (From); empty means nobody.
	EventAssignee EventKind = "assignee"
	// EventImpact records an edit of the business impact note: To is
	// "edited" or "cleared" (the text itself is on the finding).
	EventImpact EventKind = "impact"
)

// Event is one entry in a finding's history.
type Event struct {
	ID         int64      `json:"id"`
	FindingUID string     `json:"finding_uid"`
	At         time.Time  `json:"at"`
	Actor      string     `json:"actor"`
	Kind       EventKind  `json:"kind"`
	From       string     `json:"from,omitempty"`
	To         string     `json:"to,omitempty"`
	Reason     string     `json:"reason,omitempty"`
	Approver   string     `json:"approver,omitempty"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	ScanID     string     `json:"scan_id,omitempty"`
}

func labelRank(l core.ProofLabel) int {
	switch l {
	case core.LabelVerified:
		return 3
	case core.LabelLikely:
		return 2
	case core.LabelLead:
		return 1
	}
	return 0
}

type dbtx interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// prepared is an Input after validation, redaction and fingerprinting.
type prepared struct {
	in          Input
	fingerprint string
	locKey      string
	flowHash    string
	flow        string // the steps, as stored
	oldPrint    string // the fingerprint before steps were hashed by their text
	refs        string
	ctxJSON     string
	keyID       string
	verifiedAt  *time.Time
}

// ProofKind is the evidence predicate kind of a signed proof that confirms a
// finding (written by kestiro verify). Bundles made for something else (a
// fix, a recovery, a benchmark) cannot confirm a finding.
const ProofKind = "finding-proof"

// ProofKinds are the evidence kinds that may confirm a finding: a proof from
// kestiro verify, and the signed run bundles of the live pentest and the
// red-team checks, which hold the requests and responses behind each result
// they confirm. A bundle with no kind (signed by hand with kestiro evidence
// bundle) is accepted too. Other kinds (fix-proof, recovery,
// benchmark-result, report, ...) cannot confirm a finding.
var ProofKinds = []string{ProofKind, "pentest-run", "redteam-run"}

func proofKindOK(k string) bool {
	if k == "" {
		return true
	}
	for _, x := range ProofKinds {
		if k == x {
			return true
		}
	}
	return false
}

// proofResultFile is the signed summary kestiro verify puts in a proof
// folder; its "finding" object names the finding the proof is about.
const proofResultFile = "result.json"

// proofTarget is the finding a proof is offered for.
type proofTarget struct{ rule, file string }

// proofSubject reads the finding a signed proof says it is about. Only
// called after the bundle verified, so result.json is covered by the
// signature. Empty when the folder has no such summary.
func proofSubject(dir string, st *evidence.Statement) (rule, file string) {
	listed := false
	for _, sub := range st.Subject {
		if sub.Name == proofResultFile {
			listed = true
		}
	}
	if !listed {
		return "", ""
	}
	b, err := os.ReadFile(filepath.Join(dir, proofResultFile))
	if err != nil {
		return "", ""
	}
	var doc struct {
		Finding struct {
			Rule string `json:"rule"`
			File string `json:"file"`
		} `json:"finding"`
	}
	if json.Unmarshal(b, &doc) != nil {
		return "", ""
	}
	return strings.TrimSpace(doc.Finding.Rule), strings.TrimSpace(doc.Finding.File)
}

func samePath(a, b string) bool {
	clean := func(p string) string { return strings.TrimPrefix(path.Clean(filepath.ToSlash(p)), "./") }
	return clean(a) == clean(b)
}

// proof checks a bundle folder against the trusted keys. A finding may only
// be verified when this returns a Valid report with at least one proof file,
// the bundle is a finding proof (or has no kind), and, when the proof names
// the finding it is about, that is this finding (same rule and file). This
// stops a valid proof for one finding, or a signed bundle made for another
// purpose, from confirming a different finding (DET-020).
func (s *Store) proof(dir string, t proofTarget) (evidence.Report, error) {
	rep, err := s.checkBundle(dir)
	if err != nil {
		return rep, err
	}
	if k := strings.TrimSpace(rep.Statement.Predicate.Kind); !proofKindOK(k) {
		return rep, refused("the signed proof in %s was made for something else (%s), not to confirm a finding", dir, CleanText(k, false))
	}
	rule, file := proofSubject(dir, rep.Statement)
	if rule != "" && t.rule != "" && !strings.EqualFold(rule, t.rule) {
		return rep, refused("the signed proof is about rule %s, not this finding's rule %s", CleanText(rule, false), t.rule)
	}
	if file != "" && t.file != "" && !samePath(file, t.file) {
		return rep, refused("the signed proof is about %s, not %s", CleanText(file, false), t.file)
	}
	return rep, nil
}

func (s *Store) checkBundle(dir string) (evidence.Report, error) {
	if strings.TrimSpace(dir) == "" {
		return evidence.Report{Result: evidence.Inconclusive}, refused("a confirmed finding needs a signed proof folder")
	}
	if len(s.trusted) == 0 {
		return evidence.Report{Result: evidence.Inconclusive}, refused("no trusted signing key is set up, so the signed proof cannot be checked")
	}
	rep := evidence.Verify(dir, s.trusted)
	if rep.Result != evidence.Valid {
		why := strings.Join(rep.Reasons, "; ")
		if why == "" {
			why = rep.Result.String()
		}
		return rep, refused("the signed proof did not check out (%s), so the finding stays unconfirmed", why)
	}
	if rep.Statement == nil || len(rep.Statement.Subject) == 0 {
		return rep, refused("the signed proof folder holds no proof files")
	}
	return rep, nil
}

func (s *Store) prepare(root string, src *sourceLines, in Input, res *IngestResult) (*prepared, bool) {
	warn := func(format string, a ...any) {
		res.Warnings = append(res.Warnings, fmt.Sprintf(format, a...))
	}
	cleanInput(&in)
	in.Title = strings.TrimSpace(redact.String(in.Title))
	if in.Title == "" {
		warn("skipped a finding with no title (rule %s)", redact.String(in.RuleID))
		return nil, false
	}
	sev, err := core.ParseSeverity(string(in.Severity))
	if err != nil {
		warn("skipped %q: %v", in.Title, err)
		return nil, false
	}
	in.Severity = sev
	if in.Label == "" {
		in.Label = core.LabelLead
	}
	if labelRank(in.Label) == 0 {
		warn("%q had an unknown proof label %q and was recorded as unconfirmed", in.Title, in.Label)
		in.Label = core.LabelLead
	}
	if in.Status == "" {
		in.Status = core.StatusOpen
	}
	if _, err := ParseStatus(string(in.Status)); err != nil {
		warn("%q had an unknown status %q and was recorded as open", in.Title, in.Status)
		in.Status = core.StatusOpen
	}
	if in.Source == "" {
		in.Source = SystemActor
	}
	in.Description = redact.String(in.Description)
	in.Remediation = redact.String(in.Remediation)
	in.BusinessImpact = limitImpact(redact.String(strings.TrimSpace(in.BusinessImpact)))
	for _, a := range in.Aliases {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		seen := false
		for _, r := range in.References {
			if strings.EqualFold(r, a) {
				seen = true
				break
			}
		}
		if !seen {
			in.References = append(in.References, a)
		}
	}
	rawSnippet := in.Location.Snippet
	in.Location.Snippet = redact.String(in.Location.Snippet)
	in.Location.File = NormalizePath(root, in.Location.File)
	in.CWE = NormalizeCWE(in.CWE)
	if in.Confidence < 0 || in.Confidence > 1 {
		in.Confidence = 0
	}
	if in.Location.EndLine < in.Location.StartLine {
		in.Location.EndLine = in.Location.StartLine
	}
	if err := ValidateCVSS(in.CVSSVector); err != nil {
		warn("%q: %v; the vector was not stored", in.Title, err)
		in.CVSSVector = ""
	}
	p := &prepared{in: in}
	if in.Label == core.LabelVerified {
		rep, err := s.proof(in.EvidenceRef, proofTarget{rule: in.RuleID, file: in.Location.File})
		if err != nil {
			warn("%q was reported as confirmed but %v; recorded as likely", in.Title, err)
			p.in.Label = core.LabelLikely
			res.Downgraded++
		} else {
			now := s.now()
			p.keyID = rep.KeyID
			p.verifiedAt = &now
			if abs, err := filepath.Abs(in.EvidenceRef); err == nil {
				p.in.EvidenceRef = abs
			}
		}
	}
	if p.in.Status == core.StatusAccepted {
		if a := in.Acceptance; a == nil || a.Reason == "" || a.Approver == "" || a.ExpiresAt.IsZero() ||
			(!a.AcceptedAt.IsZero() && a.ExpiresAt.Sub(a.AcceptedAt) > MaxAcceptance) ||
			(a.AcceptedAt.IsZero() && a.ExpiresAt.Sub(s.now()) > MaxAcceptance) {
			warn("%q was marked accepted without a reason, approver and an expiry within 90 days; recorded as open", in.Title)
			p.in.Status = core.StatusOpen
			p.in.Acceptance = nil
		}
	}
	class := RuleClass(in.CWE, in.Kind, in.RuleID)
	var lk string
	if pk := depsPackageKey(class, rawSnippet); pk != "" {
		lk = "p:" + pk
		// Store "name@version" redacted part by part: a pre-release
		// version such as lodash@4.17.21-beta.rc reads as an e-mail
		// address to the redactor, and a masked snippet would lose the
		// package name an export round trip needs to find the finding.
		if s, ok := depsSnippet(rawSnippet); ok {
			p.in.Location.Snippet = s
		}
	} else {
		lk = lineKey(src.line(in.Location.File, in.Location.StartLine), in.Location.Snippet, in.Location.StartLine)
		if k := src.occurrence(in.Location.File, in.Location.StartLine); k > 0 {
			lk += "#" + strconv.Itoa(k)
		}
	}
	steps := cleanFlow(root, in.DataFlow)
	p.flow = encodeFlow(steps)
	p.flowHash = strings.TrimSpace(in.DataFlowHash)
	if p.flowHash == "" && len(steps) > 0 {
		p.flowHash = flowIdentity(src, steps)
		p.oldPrint = Fingerprint(class, in.Location.File, lk, DataFlowHash(in.DataFlow))
	}
	p.fingerprint = Fingerprint(class, in.Location.File, lk, p.flowHash)
	p.locKey = LocationKey(class, in.Location.File, lk)
	refs := in.References
	if refs == nil {
		refs = []string{}
	}
	b, _ := json.Marshal(refs)
	p.refs = string(b)
	cb, _ := json.Marshal(in.Context)
	p.ctxJSON = string(cb)
	return p, true
}

// Ingest records findings from one scan or import. Findings whose
// fingerprint is already known are not created again (DET-021); they are
// marked as seen, and a fixed finding that shows up again is re-opened.
// A finding reported as verified keeps that label only when its signed
// proof verifies against the trusted keys; otherwise it is stored as likely.
func (s *Store) Ingest(ctx context.Context, projectID, scanID string, inputs []Input, o IngestOptions) (*IngestResult, error) {
	proj, err := s.Project(ctx, projectID)
	if err != nil {
		return nil, err
	}
	if scanID != "" {
		if _, err := s.Scan(ctx, scanID); err != nil {
			return nil, err
		}
	}
	actor := o.Actor
	if actor == "" {
		actor = SystemActor
	}
	res := &IngestResult{IDs: make([]string, len(inputs))}
	src := &sourceLines{root: proj.Root}
	preps := make([]*prepared, len(inputs))
	for i, in := range inputs {
		p, ok := s.prepare(proj.Root, src, in, res)
		if !ok {
			res.Skipped++
			continue
		}
		preps[i] = p
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin: %w", err)
	}
	defer tx.Rollback()
	now := s.now()
	own := newBatch(preps)
	for i, p := range preps {
		if p == nil {
			continue
		}
		id, err := s.ingestOne(ctx, tx, proj.ID, scanID, actor, o, own, p, now, res)
		if err != nil {
			return nil, err
		}
		res.IDs[i] = id
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("save findings: %w", err)
	}
	if _, err := s.Prioritize(ctx, proj.ID); err != nil {
		return nil, err
	}
	for _, f := range afterIngest {
		if len(res.created) == 0 {
			break
		}
		if err := f(ctx, s, proj.ID, res.created); err != nil {
			res.Warnings = append(res.Warnings, CleanText(redact.String(err.Error()), false))
		}
	}
	return res, nil
}

func (s *Store) ingestOne(ctx context.Context, tx dbtx, projectID, scanID, actor string, o IngestOptions, own *batch, p *prepared, now time.Time, res *IngestResult) (string, error) {
	in := p.in
	var uid string
	var seq int64
	var oldLabel, oldStatus, oldSource, oldFlow string
	err := tx.QueryRowContext(ctx, `SELECT uid, seq, label, status, source, data_flow_hash FROM findings WHERE project_id=? AND fingerprint=?`,
		projectID, p.fingerprint).Scan(&uid, &seq, &oldLabel, &oldStatus, &oldSource, &oldFlow)
	renew := false
	if errors.Is(err, sql.ErrNoRows) && p.oldPrint != "" {
		// Stored before the steps were kept and hashed by their text: the
		// same finding, and it gets the new identity below. When the same
		// rule has several there, the old identity tells which one it is.
		var match bool
		var n int
		err = tx.QueryRowContext(ctx, `SELECT uid, seq, label, status, source, data_flow_hash, fingerprint=? AS same, COUNT(*) OVER () FROM findings
			WHERE project_id=? AND loc_key=? AND rule_id=? AND data_flow='' AND data_flow_hash<>'' ORDER BY same DESC LIMIT 1`,
			p.oldPrint, projectID, p.locKey, in.RuleID).Scan(&uid, &seq, &oldLabel, &oldStatus, &oldSource, &oldFlow, &match, &n)
		if renew = err == nil && (match || n == 1); err == nil && !renew {
			uid, err = "", sql.ErrNoRows
		}
	}
	if errors.Is(err, sql.ErrNoRows) {
		if uid2, seq2, label2, status2, source2, flow2, ok := s.matchAdvisory(ctx, tx, projectID, scanID, own, in); ok {
			uid, seq, oldLabel, oldStatus, oldSource, oldFlow = uid2, seq2, label2, status2, source2, flow2
			err = nil
		}
	}
	if errors.Is(err, sql.ErrNoRows) {
		// Same weakness at the same place, but one side has no data flow:
		// treat as the same finding when exactly one candidate exists.
		rows, qerr := tx.QueryContext(ctx, `SELECT uid, seq, label, status, source, data_flow_hash FROM findings
			WHERE project_id=? AND loc_key=? AND (data_flow_hash='' OR ?='') LIMIT 2`, projectID, p.locKey, p.flowHash)
		if qerr != nil {
			return "", fmt.Errorf("look up finding: %w", qerr)
		}
		n := 0
		for rows.Next() {
			n++
			if err := rows.Scan(&uid, &seq, &oldLabel, &oldStatus, &oldSource, &oldFlow); err != nil {
				rows.Close()
				return "", fmt.Errorf("read finding: %w", err)
			}
		}
		rows.Close()
		if n != 1 {
			uid = ""
		}
	} else if err != nil {
		return "", fmt.Errorf("look up finding: %w", err)
	}

	if uid == "" {
		return s.insertFinding(ctx, tx, projectID, scanID, actor, o, p, now, res)
	}

	// Known finding: refresh what the scanner sees now.
	res.Seen++
	own.seen[uid] = true
	label := core.ProofLabel(oldLabel)
	sets := []string{"last_seen=?", "start_line=?", "end_line=?"}
	args := []any{ts(now), in.Location.StartLine, in.Location.EndLine}
	if scanID != "" {
		sets = append(sets, "last_seen_scan=?")
		args = append(args, scanID)
	}
	if in.Location.Snippet != "" {
		sets = append(sets, "snippet=?")
		args = append(args, in.Location.Snippet)
	}
	if (oldFlow == "" || renew) && p.flowHash != "" {
		// The fingerprint covers the flow, and the next scan looks for that
		// one. A package matched by its advisory keeps its own.
		sets = append(sets, "data_flow_hash=?", "fingerprint=CASE WHEN loc_key=? THEN ? ELSE fingerprint END")
		args = append(args, p.flowHash, p.locKey, p.fingerprint)
	}
	if p.flow != "" {
		sets = append(sets, "data_flow=?")
		args = append(args, p.flow)
	}
	if scanID != "" && !o.Import {
		if in.Traced {
			sets = append(sets, "traced=1")
		} else if !o.Part {
			// Another result of the same scan may have traced it already.
			sets = append(sets, "traced=CASE WHEN last_seen_scan=? THEN traced ELSE 0 END")
			args = append(args, scanID)
		}
	}
	// When Kestiro and another scanner see the same flaw, the higher severity
	// stands, so that an import does not hide from --fail-on what a scan found.
	var stored core.Severity
	if err := tx.QueryRowContext(ctx, `SELECT severity FROM findings WHERE uid=?`, uid).Scan(&stored); err != nil {
		return "", fmt.Errorf("read finding: %w", err)
	}
	severity := in.Severity
	if o.Import && oldSource == in.Source && stored.Rank() > severity.Rank() {
		var scanned bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM scan_findings l JOIN scans s ON s.id=l.scan_id WHERE l.finding_uid=? AND s.source=?)`,
			uid, SystemActor).Scan(&scanned); err != nil {
			return "", fmt.Errorf("read scans of the finding: %w", err)
		}
		if scanned {
			severity = stored
		}
	}
	if scanID != "" && !o.Import && oldSource != in.Source && severity.Rank() > stored.Rank() {
		sets = append(sets, "severity=?")
		args = append(args, string(severity))
		if in.CVSSVector != "" {
			sets = append(sets, "cvss_vector=?")
			args = append(args, in.CVSSVector)
		}
	}
	if oldSource == in.Source {
		sets = append(sets, "title=?", "description=?", "severity=?", "confidence=?", "remediation=?", "refs=?", "context_json=?")
		args = append(args, in.Title, in.Description, string(severity), in.Confidence, in.Remediation, p.refs, p.ctxJSON)
		if in.CVSSVector != "" {
			sets = append(sets, "cvss_vector=?")
			args = append(args, in.CVSSVector)
		}
		if in.CWE != "" {
			sets = append(sets, "cwe=?")
			args = append(args, in.CWE)
		}
	}
	if labelRank(in.Label) > labelRank(label) {
		sets = append(sets, "label=?")
		args = append(args, string(in.Label))
		if in.Label == core.LabelVerified {
			sets = append(sets, "evidence_ref=?", "evidence_key_id=?", "evidence_verified_at=?")
			args = append(args, in.EvidenceRef, p.keyID, ts(*p.verifiedAt))
		}
		if err := addEvent(ctx, tx, Event{FindingUID: uid, At: now, Actor: actor, Kind: EventLabel,
			From: string(label), To: string(in.Label), Reason: "stronger signal from " + in.Source, ScanID: scanID}, projectID); err != nil {
			return "", err
		}
		label = in.Label
	}
	// Re-open a fixed finding only when the scanner reports the flaw as still
	// there. An import whose own record says "fixed" (a re-imported export,
	// a GitHub alert closed as fixed) must not undo the fix.
	if core.FindingStatus(oldStatus) == core.StatusFixed && ActiveStatus(in.Status) {
		sets = append(sets, "status=?")
		args = append(args, string(core.StatusOpen))
		res.Reopened++
		if err := addEvent(ctx, tx, Event{FindingUID: uid, At: now, Actor: SystemActor, Kind: EventStatus,
			From: oldStatus, To: string(core.StatusOpen), Reason: "seen again after it was marked fixed", ScanID: scanID}, projectID); err != nil {
			return "", err
		}
	}
	sets = append(sets, "updated_at=?")
	args = append(args, ts(now), uid)
	if _, err := tx.ExecContext(ctx, `UPDATE findings SET `+strings.Join(sets, ", ")+` WHERE uid=?`, args...); err != nil {
		return "", fmt.Errorf("update finding: %w", err)
	}
	if err := s.refreshScore(ctx, tx, uid); err != nil {
		return "", err
	}
	if err := linkScan(ctx, tx, scanID, uid); err != nil {
		return "", err
	}
	return DisplayID(seq), nil
}

func (s *Store) insertFinding(ctx context.Context, tx dbtx, projectID, scanID, actor string, o IngestOptions, p *prepared, now time.Time, res *IngestResult) (string, error) {
	// INT-007: a new finding that repeats a pattern a person already
	// decided in this project gets the same decision, explained below.
	patternID, patternReason, err := s.applyPattern(ctx, tx, projectID, p, now)
	if err != nil {
		return "", err
	}
	ruleID := ""
	if patternID == "" {
		if ruleID, patternReason, err = s.applyRule(ctx, tx, projectID, p, now); err != nil {
			return "", err
		}
	}
	in := p.in
	var seq int64
	if err := tx.QueryRowContext(ctx, `UPDATE projects SET next_seq = next_seq + 1 WHERE id=? RETURNING next_seq`, projectID).Scan(&seq); err != nil {
		return "", fmt.Errorf("allocate finding number: %w", err)
	}
	uid := core.NewID("fnd")
	firstSeen := now
	if o.Import && !in.FirstSeen.IsZero() && in.FirstSeen.Before(now) {
		firstSeen = in.FirstSeen.UTC()
	}
	var acc Acceptance
	var accExp, accAt any
	if in.Status == core.StatusAccepted && in.Acceptance != nil {
		acc = *in.Acceptance
		if acc.AcceptedAt.IsZero() {
			acc.AcceptedAt = now
		}
		accExp, accAt = ts(acc.ExpiresAt), ts(acc.AcceptedAt)
	}
	var verifiedAt any
	if p.verifiedAt != nil {
		verifiedAt = ts(*p.verifiedAt)
	}
	evRef := in.EvidenceRef
	if in.Label != core.LabelVerified && evRef != "" {
		evRef = "" // only a checked proof is recorded as evidence
	}
	score, _ := ScoreOf(in.Severity, in.CVSSVector, in.CWE, in.Context, in.Label == core.LabelVerified)
	var impactBy string
	var impactAt any
	if in.BusinessImpact != "" {
		impactBy, impactAt = in.Source, ts(now)
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO findings(uid,project_id,seq,fingerprint,loc_key,data_flow_hash,kind,rule_id,cwe,title,description,
		severity,cvss_vector,context_json,context_score,label,status,confidence,file,start_line,end_line,snippet,remediation,refs,source,
		evidence_ref,evidence_key_id,evidence_verified_at,accept_reason,accept_approver,accept_expires_at,accepted_at,accepted_by,
		first_seen,last_seen,first_seen_scan,last_seen_scan,updated_at,business_impact,business_impact_by,business_impact_at,data_flow,traced)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		uid, projectID, seq, p.fingerprint, p.locKey, p.flowHash, in.Kind, in.RuleID, in.CWE, in.Title, in.Description,
		string(in.Severity), in.CVSSVector, p.ctxJSON, score, string(in.Label), string(in.Status), in.Confidence,
		in.Location.File, in.Location.StartLine, in.Location.EndLine, in.Location.Snippet, in.Remediation, p.refs, in.Source,
		evRef, p.keyID, verifiedAt, acc.Reason, acc.Approver, accExp, accAt, acc.AcceptedBy,
		ts(firstSeen), ts(now), scanID, scanID, ts(now), in.BusinessImpact, impactBy, impactAt, p.flow, in.Traced && !o.Import)
	if err != nil {
		return "", fmt.Errorf("save finding: %w", err)
	}
	kind := EventCreated
	reason := "found by " + in.Source
	if o.Import {
		kind = EventImported
		reason = "imported from " + in.Source
	}
	ev := Event{FindingUID: uid, At: firstSeen, Actor: actor, Kind: kind, To: string(in.Status), Reason: reason, ScanID: scanID}
	if patternID+ruleID != "" {
		ev.To = string(core.StatusOpen)
	} else if in.Status == core.StatusAccepted {
		ev.Approver = acc.Approver
		exp := acc.ExpiresAt
		ev.ExpiresAt = &exp
		ev.Reason = reason + "; accepted: " + acc.Reason
	}
	if err := addEvent(ctx, tx, ev, projectID); err != nil {
		return "", err
	}
	if patternID+ruleID != "" {
		pev := Event{FindingUID: uid, At: now, Actor: SystemActor, Kind: EventStatus, From: string(core.StatusOpen), To: string(in.Status),
			Reason: patternReason, ScanID: scanID}
		if in.Status == core.StatusAccepted {
			pev.Approver = acc.Approver
			exp := acc.ExpiresAt
			pev.ExpiresAt = &exp
		}
		if err := addEvent(ctx, tx, pev, projectID); err != nil {
			return "", err
		}
		if err := linkSuppression(ctx, tx, uid, patternID, projectID, in.Status, now); err != nil {
			return "", err
		}
	}
	if ruleID != "" {
		if _, err := tx.ExecContext(ctx, `INSERT INTO finding_rule_hits(finding_uid,rule_ref) VALUES(?,?)`, uid, ruleID); err != nil {
			return "", fmt.Errorf("record the rule: %w", err)
		}
	}
	if err := fillImpact(ctx, tx, uid, ts(now)); err != nil {
		return "", err
	}
	if err := linkScan(ctx, tx, scanID, uid); err != nil {
		return "", err
	}
	res.created = append(res.created, uid)
	res.Created++
	return DisplayID(seq), nil
}

func linkScan(ctx context.Context, tx dbtx, scanID, uid string) error {
	if scanID == "" {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO scan_findings(scan_id, finding_uid) VALUES(?,?)`, scanID, uid); err != nil {
		return fmt.Errorf("link finding to scan: %w", err)
	}
	return nil
}

func addEvent(ctx context.Context, tx dbtx, e Event, projectID string) error {
	var exp any
	if e.ExpiresAt != nil {
		exp = ts(*e.ExpiresAt)
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO finding_events(finding_uid,project_id,at,actor,kind,from_value,to_value,reason,approver,expires_at,scan_id)
		VALUES(?,?,?,?,?,?,?,?,?,?,?)`, e.FindingUID, projectID, ts(e.At), redact.Secrets(e.Actor), string(e.Kind), e.From, e.To,
		redact.String(e.Reason), redact.Secrets(e.Approver), exp, e.ScanID)
	if err != nil {
		return fmt.Errorf("record history: %w", err)
	}
	return nil
}

func (s *Store) refreshScore(ctx context.Context, tx dbtx, uid string) error {
	var sev, label, cj, vector, cwe string
	if err := tx.QueryRowContext(ctx, `SELECT severity, label, context_json, cvss_vector, cwe FROM findings WHERE uid=?`, uid).Scan(&sev, &label, &cj, &vector, &cwe); err != nil {
		return fmt.Errorf("read finding: %w", err)
	}
	var cf ContextFactors
	_ = json.Unmarshal([]byte(cj), &cf)
	score, _ := ScoreOf(core.Severity(sev), vector, cwe, cf, core.ProofLabel(label) == core.LabelVerified)
	if _, err := tx.ExecContext(ctx, `UPDATE findings SET context_score=? WHERE uid=?`, score, uid); err != nil {
		return fmt.Errorf("update score: %w", err)
	}
	return fillImpact(ctx, tx, uid, ts(s.now()))
}

// ---------------------------------------------------------------------------
// Reading

const findingCols = `f.uid,f.project_id,f.seq,f.fingerprint,f.data_flow_hash,f.kind,f.rule_id,f.cwe,f.title,f.description,f.severity,
	f.cvss_vector,f.context_json,f.context_score,f.label,f.status,f.confidence,f.file,f.start_line,f.end_line,f.snippet,f.remediation,
	f.refs,f.source,f.evidence_ref,f.evidence_key_id,f.evidence_verified_at,f.accept_reason,f.accept_approver,f.accept_expires_at,
	f.accepted_at,f.accepted_by,f.first_seen,f.last_seen,f.first_seen_scan,f.last_seen_scan,f.updated_at,
	f.assignee,f.owner_source,f.owner_why,f.business_impact,f.business_impact_by,f.business_impact_at,f.data_flow,f.traced`

func readFinding(r rowScanner) (*Finding, error) {
	var f Finding
	var sev, label, status, cj, refs, firstSeen, lastSeen, updated, flow string
	var verifiedAt, accExp, accAt, impactAt sql.NullString
	var accReason, accApprover, accBy string
	err := r.Scan(&f.UID, &f.ProjectID, &f.Seq, &f.Fingerprint, &f.DataFlowHash, &f.Kind, &f.RuleID, &f.CWE, &f.Title, &f.Description, &sev,
		&f.CVSSVector, &cj, &f.ContextScore, &label, &status, &f.Confidence, &f.Location.File, &f.Location.StartLine, &f.Location.EndLine,
		&f.Location.Snippet, &f.Remediation, &refs, &f.Source, &f.EvidenceRef, &f.EvidenceKeyID, &verifiedAt, &accReason, &accApprover,
		&accExp, &accAt, &accBy, &firstSeen, &lastSeen, &f.FirstSeenScan, &f.LastSeenScan, &updated,
		&f.Assignee, &f.OwnerSource, &f.OwnerWhy, &f.BusinessImpact, &f.BusinessImpactBy, &impactAt, &flow, &f.Traced)
	if err != nil {
		return nil, err
	}
	f.ID = DisplayID(f.Seq)
	f.Severity = core.Severity(sev)
	f.Label = core.ProofLabel(label)
	f.Status = core.FindingStatus(status)
	_ = json.Unmarshal([]byte(cj), &f.Context)
	_ = json.Unmarshal([]byte(refs), &f.References)
	// Worked out again on reading, so that the score and the steps shown
	// next to it always agree.
	f.ContextScore, _ = ScoreOf(f.Severity, f.CVSSVector, f.CWE, f.Context, f.Label == core.LabelVerified)
	f.DataFlow = decodeFlow(flow)
	f.EvidenceVerifiedAt = parseNullTS(verifiedAt)
	if f.Status == core.StatusAccepted && accExp.Valid {
		a := &Acceptance{Reason: accReason, Approver: accApprover, ExpiresAt: parseTS(accExp.String), AcceptedBy: accBy}
		if t := parseNullTS(accAt); t != nil {
			a.AcceptedAt = *t
		}
		f.Acceptance = a
	}
	f.FirstSeen = parseTS(firstSeen)
	f.LastSeen = parseTS(lastSeen)
	f.UpdatedAt = parseTS(updated)
	f.BusinessImpactAt = parseNullTS(impactAt)
	return &f, nil
}

// Get reads one finding by reference (KST-12, 12 or uid) within a project.
// Expired acceptances are re-opened first.
func (s *Store) Get(ctx context.Context, projectID, ref string) (*Finding, error) {
	if _, err := s.ReopenExpired(ctx); err != nil {
		return nil, err
	}
	return s.get(ctx, s.db, projectID, ref)
}

func (s *Store) get(ctx context.Context, q dbtx, projectID, ref string) (*Finding, error) {
	seq, uid, err := ParseRef(ref)
	if err != nil {
		return nil, err
	}
	var row *sql.Row
	if strings.HasPrefix(uid, SharedPrefix) {
		if uid, err = s.shared(ctx, q, projectID, uid); err != nil {
			return nil, err
		}
	}
	if uid != "" {
		row = q.QueryRowContext(ctx, `SELECT `+findingCols+` FROM findings f WHERE f.uid=? AND (?='' OR f.project_id=?)`, uid, projectID, projectID)
	} else {
		row = q.QueryRowContext(ctx, `SELECT `+findingCols+` FROM findings f WHERE f.project_id=? AND f.seq=?`, projectID, seq)
	}
	f, err := readFinding(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, notFound("there is no finding %s in this project", displayRef(ref))
	}
	if err != nil {
		return nil, fmt.Errorf("read finding: %w", err)
	}
	return f, nil
}

func displayRef(ref string) string {
	if seq, uid, err := ParseRef(ref); err == nil && uid == "" {
		return DisplayID(seq)
	}
	return ref
}

// Filter selects findings. Empty fields match everything.
type Filter struct {
	ProjectID   string
	Statuses    []core.FindingStatus
	Labels      []core.ProofLabel
	MinSeverity core.Severity
	Kinds       []string
	Sources     []string
	ScanID      string
	FilePrefix  string
	Text        string
	// Assignee keeps findings given to this person (case does not matter);
	// Unassigned keeps findings given to nobody.
	Assignee   string
	Unassigned bool
	Limit      int
	Offset     int
}

const severityRankSQL = `CASE f.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END`

// List returns findings, most severe first, then by context score and
// number. Expired acceptances are re-opened first.
func (s *Store) List(ctx context.Context, fl Filter) ([]Finding, error) {
	if _, err := s.ReopenExpired(ctx); err != nil {
		return nil, err
	}
	var where []string
	var args []any
	if fl.ProjectID != "" {
		where = append(where, "f.project_id=?")
		args = append(args, fl.ProjectID)
	}
	in := func(col string, vals []string) {
		if len(vals) == 0 {
			return
		}
		where = append(where, col+" IN ("+strings.TrimSuffix(strings.Repeat("?,", len(vals)), ",")+")")
		for _, v := range vals {
			args = append(args, v)
		}
	}
	var st, lb []string
	for _, x := range fl.Statuses {
		st = append(st, string(x))
	}
	for _, x := range fl.Labels {
		lb = append(lb, string(x))
	}
	in("f.status", st)
	in("f.label", lb)
	in("f.kind", fl.Kinds)
	in("f.source", fl.Sources)
	if fl.MinSeverity != "" {
		where = append(where, severityRankSQL+" >= ?")
		args = append(args, fl.MinSeverity.Rank())
	}
	if fl.ScanID != "" {
		where = append(where, "f.uid IN (SELECT finding_uid FROM scan_findings WHERE scan_id=?)")
		args = append(args, fl.ScanID)
	}
	if fl.FilePrefix != "" {
		where = append(where, "f.file LIKE ? ESCAPE '\\'")
		args = append(args, likeEscape(filepath.ToSlash(fl.FilePrefix))+"%")
	}
	if fl.Assignee != "" {
		where = append(where, "f.assignee = ? COLLATE NOCASE")
		args = append(args, strings.TrimSpace(fl.Assignee))
	}
	if fl.Unassigned {
		where = append(where, "f.assignee = ''")
	}
	if fl.Text != "" {
		where = append(where, "(f.title LIKE ? ESCAPE '\\' OR f.description LIKE ? ESCAPE '\\' OR f.rule_id LIKE ? ESCAPE '\\')")
		t := "%" + likeEscape(fl.Text) + "%"
		args = append(args, t, t, t)
	}
	q := `SELECT ` + findingCols + ` FROM findings f`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY " + severityRankSQL + " DESC, f.context_score DESC, f.project_id, f.seq"
	if fl.Limit > 0 {
		q += " LIMIT ? OFFSET ?"
		args = append(args, fl.Limit, fl.Offset)
	}
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("list findings: %w", err)
	}
	defer rows.Close()
	out := []Finding{}
	for rows.Next() {
		f, err := readFinding(rows)
		if err != nil {
			return nil, fmt.Errorf("read finding: %w", err)
		}
		out = append(out, *f)
	}
	return out, rows.Err()
}

func likeEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// History returns a finding's changes, oldest first.
func (s *Store) History(ctx context.Context, uid string) ([]Event, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,finding_uid,at,actor,kind,from_value,to_value,reason,approver,expires_at,scan_id
		FROM finding_events WHERE finding_uid=? ORDER BY at, id`, uid)
	if err != nil {
		return nil, fmt.Errorf("read history: %w", err)
	}
	defer rows.Close()
	out := []Event{}
	for rows.Next() {
		var e Event
		var at, kind string
		var exp sql.NullString
		if err := rows.Scan(&e.ID, &e.FindingUID, &at, &e.Actor, &kind, &e.From, &e.To, &e.Reason, &e.Approver, &exp, &e.ScanID); err != nil {
			return nil, fmt.Errorf("read history: %w", err)
		}
		e.At = parseTS(at)
		e.Kind = EventKind(kind)
		e.ExpiresAt = parseNullTS(exp)
		out = append(out, e)
	}
	return out, rows.Err()
}

// ---------------------------------------------------------------------------
// Changes

// StatusChange asks to move a finding to a new status.
type StatusChange struct {
	To     core.FindingStatus
	Reason string
	Actor  string
	// Approver and ExpiresAt are required when To is accepted. The expiry
	// must be in the future and at most 90 days away.
	Approver  string
	ExpiresAt time.Time
}

// UpdateStatus applies a status change and records it in the history.
func (s *Store) UpdateStatus(ctx context.Context, projectID, ref string, ch StatusChange) (*Finding, error) {
	if _, err := s.ReopenExpired(ctx); err != nil {
		return nil, err
	}
	if _, err := ParseStatus(string(ch.To)); err != nil {
		return nil, err
	}
	ch.Reason = strings.TrimSpace(ch.Reason)
	ch.Approver = strings.TrimSpace(ch.Approver)
	if ch.Actor == "" {
		ch.Actor = "local user"
	}
	now := s.now()
	switch ch.To {
	case core.StatusAccepted:
		var missing []string
		if ch.Reason == "" {
			missing = append(missing, "a reason")
		}
		if ch.Approver == "" {
			missing = append(missing, "an approver")
		}
		if ch.ExpiresAt.IsZero() {
			missing = append(missing, "an expiry date")
		}
		if len(missing) > 0 {
			return nil, invalid("accepting a risk needs %s", joinWords(missing))
		}
		if !ch.ExpiresAt.After(now) {
			return nil, invalid("the acceptance expiry must be in the future")
		}
		if ch.ExpiresAt.Sub(now) > MaxAcceptance {
			return nil, invalid("an acceptance can last at most 90 days (until %s)", now.Add(MaxAcceptance).Format("2 Jan 2006"))
		}
	case core.StatusNotReproduced:
		if ch.Reason == "" {
			return nil, invalid("marking a finding as not reproduced needs a reason")
		}
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin: %w", err)
	}
	defer tx.Rollback()
	f, err := s.get(ctx, tx, projectID, ref)
	if err != nil {
		return nil, err
	}
	if f.Status == ch.To && ch.To != core.StatusAccepted {
		return f, nil
	}
	var q string
	var args []any
	if ch.To == core.StatusAccepted {
		q = `UPDATE findings SET status=?, accept_reason=?, accept_approver=?, accept_expires_at=?, accepted_at=?, accepted_by=?, updated_at=? WHERE uid=?`
		args = []any{string(ch.To), ch.Reason, ch.Approver, ts(ch.ExpiresAt), ts(now), ch.Actor, ts(now), f.UID}
	} else {
		q = `UPDATE findings SET status=?, accept_reason='', accept_approver='', accept_expires_at=NULL, accepted_at=NULL, accepted_by='', updated_at=? WHERE uid=?`
		args = []any{string(ch.To), ts(now), f.UID}
	}
	if _, err := tx.ExecContext(ctx, q, args...); err != nil {
		return nil, fmt.Errorf("update finding: %w", err)
	}
	ev := Event{FindingUID: f.UID, At: now, Actor: ch.Actor, Kind: EventStatus, From: string(f.Status), To: string(ch.To), Reason: ch.Reason}
	if ch.To == core.StatusAccepted {
		ev.Approver = ch.Approver
		exp := ch.ExpiresAt.UTC()
		ev.ExpiresAt = &exp
	}
	if err := addEvent(ctx, tx, ev, f.ProjectID); err != nil {
		return nil, err
	}
	// INT-007: remember a person's decision for repeats of this finding, or
	// stop remembering it when they re-open the finding.
	if err := s.learnPattern(ctx, tx, f, ch, now); err != nil {
		return nil, err
	}
	if err := s.stopPatternsFrom(ctx, tx, f, ch, now); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("save finding: %w", err)
	}
	return s.get(ctx, s.db, projectID, f.UID)
}

// SetLabel moves a finding to likely or lead. Confirming a finding is only
// possible through Verify, which checks the signed proof.
func (s *Store) SetLabel(ctx context.Context, projectID, ref string, label core.ProofLabel, reason, actor string) (*Finding, error) {
	if label == core.LabelVerified {
		return nil, refused("a finding is confirmed only when its signed proof checks out; attach the proof folder to confirm it")
	}
	if labelRank(label) == 0 {
		return nil, invalid("unknown proof label %q", label)
	}
	if actor == "" {
		actor = "local user"
	}
	now := s.now()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin: %w", err)
	}
	defer tx.Rollback()
	f, err := s.get(ctx, tx, projectID, ref)
	if err != nil {
		return nil, err
	}
	if f.Label == label {
		return f, nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE findings SET label=?, updated_at=? WHERE uid=?`, string(label), ts(now), f.UID); err != nil {
		return nil, fmt.Errorf("update finding: %w", err)
	}
	if err := addEvent(ctx, tx, Event{FindingUID: f.UID, At: now, Actor: actor, Kind: EventLabel, From: string(f.Label), To: string(label), Reason: reason}, f.ProjectID); err != nil {
		return nil, err
	}
	if err := s.refreshScore(ctx, tx, f.UID); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("save finding: %w", err)
	}
	return s.get(ctx, s.db, projectID, f.UID)
}

// Verify confirms a finding with a signed evidence bundle. The bundle must
// verify against the trusted keys (signature and every file digest) or the
// change is refused and the label stays as it was (DET-020).
func (s *Store) Verify(ctx context.Context, projectID, ref, bundleDir, actor string) (*Finding, evidence.Report, error) {
	// Check the bundle itself first, so a broken proof is reported as such
	// even when the finding reference is also wrong.
	rep, err := s.checkBundle(bundleDir)
	if err != nil {
		return nil, rep, err
	}
	abs, err := filepath.Abs(bundleDir)
	if err != nil {
		return nil, rep, fmt.Errorf("resolve proof folder: %w", err)
	}
	if actor == "" {
		actor = "local user"
	}
	now := s.now()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, rep, fmt.Errorf("begin: %w", err)
	}
	defer tx.Rollback()
	f, err := s.get(ctx, tx, projectID, ref)
	if err != nil {
		return nil, rep, err
	}
	if rep, err = s.proof(bundleDir, proofTarget{rule: f.RuleID, file: f.Location.File}); err != nil {
		return nil, rep, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE findings SET label='verified', evidence_ref=?, evidence_key_id=?, evidence_verified_at=?, updated_at=? WHERE uid=?`,
		abs, rep.KeyID, ts(now), ts(now), f.UID); err != nil {
		return nil, rep, fmt.Errorf("update finding: %w", err)
	}
	if err := addEvent(ctx, tx, Event{FindingUID: f.UID, At: now, Actor: actor, Kind: EventLabel, From: string(f.Label),
		To: string(core.LabelVerified), Reason: "signed proof checked (key " + short(rep.KeyID) + ")"}, f.ProjectID); err != nil {
		return nil, rep, err
	}
	if err := s.refreshScore(ctx, tx, f.UID); err != nil {
		return nil, rep, err
	}
	if err := tx.Commit(); err != nil {
		return nil, rep, fmt.Errorf("save finding: %w", err)
	}
	out, err := s.get(ctx, s.db, projectID, f.UID)
	return out, rep, err
}

// ReopenExpired re-opens every accepted finding whose acceptance has
// expired. The history entry is dated at the expiry time. It returns how
// many findings were re-opened.
func (s *Store) ReopenExpired(ctx context.Context) (int, error) {
	now := s.now()
	rows, err := s.db.QueryContext(ctx, `SELECT uid, project_id, accept_expires_at, accept_reason FROM findings
		WHERE status='accepted' AND accept_expires_at <= ?`, ts(now))
	if err != nil {
		return 0, fmt.Errorf("check acceptances: %w", err)
	}
	type exp struct{ uid, project, at, reason string }
	var list []exp
	for rows.Next() {
		var e exp
		if err := rows.Scan(&e.uid, &e.project, &e.at, &e.reason); err != nil {
			rows.Close()
			return 0, fmt.Errorf("check acceptances: %w", err)
		}
		list = append(list, e)
	}
	rows.Close()
	if len(list) == 0 {
		return 0, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin: %w", err)
	}
	defer tx.Rollback()
	n := 0
	for _, e := range list {
		res, err := tx.ExecContext(ctx, `UPDATE findings SET status='open', accept_reason='', accept_approver='', accept_expires_at=NULL,
			accepted_at=NULL, accepted_by='', updated_at=? WHERE uid=? AND status='accepted' AND accept_expires_at <= ?`, ts(now), e.uid, ts(now))
		if err != nil {
			return 0, fmt.Errorf("reopen finding: %w", err)
		}
		if c, _ := res.RowsAffected(); c == 0 {
			continue
		}
		at := parseTS(e.at)
		if err := addEvent(ctx, tx, Event{FindingUID: e.uid, At: at, Actor: SystemActor, Kind: EventStatus,
			From: string(core.StatusAccepted), To: string(core.StatusOpen),
			Reason: "risk acceptance expired on " + at.Format("2 Jan 2006")}, e.project); err != nil {
			return 0, err
		}
		n++
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("save findings: %w", err)
	}
	return n, nil
}

func short(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

func joinWords(w []string) string {
	switch len(w) {
	case 0:
		return ""
	case 1:
		return w[0]
	}
	return strings.Join(w[:len(w)-1], ", ") + " and " + w[len(w)-1]
}
