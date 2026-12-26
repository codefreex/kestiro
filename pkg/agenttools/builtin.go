// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package agenttools

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/codefreex/kestiro/pkg/autonomy"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/knowledge"
	"github.com/codefreex/kestiro/pkg/redact"
)

// FindingsStore is the part of package findings the tools read.
type FindingsStore interface {
	List(ctx context.Context, fl findings.Filter) ([]findings.Finding, error)
	Get(ctx context.Context, projectID, ref string) (*findings.Finding, error)
}

// Searcher is the part of package knowledge the tools use.
type Searcher interface {
	Search(ctx context.Context, q knowledge.Query) ([]knowledge.Hit, error)
}

// ScanOutcome is what a scan reports.
type ScanOutcome struct {
	ScanID  string
	Partial bool
	Notes   []string
}

// VerifyOutcome is what a verification reports. Label is taken from the
// findings store afterwards, never from this struct.
type VerifyOutcome struct {
	Outcome string // the verify outcome code
	Text    string // plain-language outcome
}

// FixOutcome is what a fix attempt reports.
type FixOutcome struct {
	Outcome string
	Text    string
	Branch  string
}

// Deps are the engines the built-in tools call. A nil function leaves its
// tool out.
type Deps struct {
	Findings  FindingsStore
	Knowledge Searcher
	Scan      func(ctx context.Context, projectID, root string, kinds []string) (*ScanOutcome, error)
	Verify    func(ctx context.Context, root, ref string) (*VerifyOutcome, error)
	Fix       func(ctx context.Context, root, ref string) (*FixOutcome, error)
}

// Builtin returns the built-in tools the dependencies allow.
func Builtin(d Deps) []Tool {
	var out []Tool
	if d.Knowledge != nil {
		out = append(out, codeSearch{d})
	}
	out = append(out, readFile{})
	if d.Findings != nil {
		out = append(out, findingsQuery{d}, findingShow{d})
	}
	if d.Scan != nil && d.Findings != nil {
		out = append(out, scanTool{d})
	}
	if d.Verify != nil && d.Findings != nil {
		out = append(out, verifyTool{d})
	}
	if d.Fix != nil && d.Findings != nil {
		out = append(out, fixTool{d})
	}
	return out
}

// refOf is a reference to a finding the call looked at or worked on. A
// tool that stored the finding itself marks it RelationSaved.
func refOf(f *findings.Finding) FindingRef {
	return FindingRef{ID: f.ID, Title: redact.String(f.Title), Severity: f.Severity, Label: f.Label, Status: string(f.Status),
		Relation: RelationReferenced}
}

func labelWord(l core.ProofLabel) string {
	switch l {
	case core.LabelVerified:
		return "confirmed (reproduced, signed proof)"
	case core.LabelLikely:
		return "likely (not reproduced yet)"
	}
	return "lead (needs checking)"
}

// ---------------------------------------------------------------- code_search

type codeSearch struct{ d Deps }

func (codeSearch) Spec() Spec {
	return Spec{
		Name:        "code_search",
		Description: "Search the project's code, findings and added documents. Returns cited snippets.",
		Params: []Param{
			{Name: "query", Type: "string", Description: "What to look for, in words or identifiers.", Required: true},
			{Name: "kinds", Type: "array", Description: "Limit to code, findings or documents."},
		},
		Action: autonomy.ActScan, Verb: "Search the project",
	}
}

func (t codeSearch) Run(ctx context.Context, c Call) (Result, error) {
	q := Str(c.Args, "query")
	if q == "" {
		return Result{}, badArgs("query is required")
	}
	var kinds []knowledge.Kind
	for _, k := range Strs(c.Args, "kinds") {
		if knowledge.Kind(k).Valid() {
			kinds = append(kinds, knowledge.Kind(k))
		}
	}
	hits, err := t.d.Knowledge.Search(ctx, knowledge.Query{Text: q, ProjectID: c.ProjectID, Kinds: kinds, Paths: c.Paths, Limit: 8})
	if err != nil {
		return Result{}, err
	}
	res := Result{Summary: fmt.Sprintf("Found %d matching %s", len(hits), plural(len(hits), "passage", "passages"))}
	var b strings.Builder
	for _, h := range hits {
		ck := "code"
		label := fmt.Sprintf("%s:%d", h.Path, h.LineStart)
		switch h.Kind {
		case knowledge.KindFindings:
			ck = "finding"
			label = h.SubjectID
		case knowledge.KindDocuments:
			ck = "document"
		}
		res.Citations = append(res.Citations, Citation{ID: h.CitationID, Kind: ck, Label: label, Path: h.Path,
			LineStart: h.LineStart, LineEnd: h.LineEnd, SubjectKind: h.SubjectKind, SubjectID: h.SubjectID,
			Snippet: h.Snippet, Suspicious: h.Suspicious})
		fmt.Fprintf(&b, "[%s] %s lines %d-%d\n%s\n\n", h.CitationID, h.Path, h.LineStart, h.LineEnd, h.Snippet)
	}
	if len(hits) == 0 {
		b.WriteString("No matches.")
	}
	res.Output = b.String()
	return res, nil
}

// ---------------------------------------------------------------- read_file

type readFile struct{}

const readFileMaxLines = 200

func (readFile) Spec() Spec {
	return Spec{
		Name:        "read_file",
		Description: "Read lines of a file inside the task's folders (at most 200 lines).",
		Params: []Param{
			{Name: "path", Type: "string", Description: "Path relative to the project root.", Required: true},
			{Name: "start", Type: "integer", Description: "First line (default 1)."},
			{Name: "end", Type: "integer", Description: "Last line."},
		},
		Action: autonomy.ActScan, Verb: "Read a file",
	}
}

func (readFile) Run(ctx context.Context, c Call) (Result, error) {
	rel := Str(c.Args, "path")
	if rel == "" {
		return Result{}, badArgs("path is required")
	}
	rel = strings.TrimPrefix(filepath.ToSlash(rel), "./")
	if !inScope(rel, c.Paths) {
		return Result{}, badArgs("%s is outside the folders this task may read", rel)
	}
	full, err := knowledge.ResolveInside(c.Root, rel)
	if err != nil {
		return Result{}, badArgs("%s cannot be read: %v", rel, err)
	}
	if st, err := os.Stat(full); err != nil || st.IsDir() {
		return Result{}, badArgs("%s is not a file", rel)
	}
	start, end := Int(c.Args, "start"), Int(c.Args, "end")
	if start < 1 {
		start = 1
	}
	if end < start || end-start+1 > readFileMaxLines {
		end = start + readFileMaxLines - 1
	}
	f, err := os.Open(full)
	if err != nil {
		return Result{}, fmt.Errorf("read %s: %w", rel, err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	var lines []string
	n, last := 0, start
	for sc.Scan() {
		if err := ctx.Err(); err != nil {
			return Result{}, err
		}
		n++
		if n < start {
			continue
		}
		if n > end {
			break
		}
		lines = append(lines, sc.Text())
		last = n
	}
	text := redact.String(strings.Join(lines, "\n"))
	if len(lines) == 0 {
		return Result{Summary: "No lines in that range", Output: "The file has no lines in that range."}, nil
	}
	cit := Citation{ID: knowledge.CitationID("file", rel, start, last), Kind: "code", Label: fmt.Sprintf("%s:%d", rel, start),
		Path: rel, LineStart: start, LineEnd: last, Snippet: text, Suspicious: knowledge.LooksLikeInstruction(text)}
	return Result{
		Summary:   fmt.Sprintf("Read %s lines %d-%d", rel, start, last),
		Output:    fmt.Sprintf("[%s] %s lines %d-%d\n%s", cit.ID, rel, start, last, text),
		Citations: []Citation{cit},
	}, nil
}

func inScope(rel string, paths []string) bool {
	if len(paths) == 0 {
		return true
	}
	for _, p := range paths {
		p = strings.Trim(strings.TrimPrefix(filepath.ToSlash(p), "./"), "/")
		if p == "" || p == "." || rel == p || strings.HasPrefix(rel, p+"/") {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- findings_query

type findingsQuery struct{ d Deps }

func (findingsQuery) Spec() Spec {
	return Spec{
		Name:        "findings_query",
		Description: "List the project's open findings, most severe first. Each has a proof label: confirmed, likely or lead.",
		Params: []Param{
			{Name: "text", Type: "string", Description: "Words to match in the title or file."},
			{Name: "labels", Type: "array", Description: "verified, likely or lead."},
			{Name: "min_severity", Type: "string", Description: "critical, high, medium, low or info."},
		},
		Action: autonomy.ActScan, Verb: "List findings",
	}
}

func (t findingsQuery) Run(ctx context.Context, c Call) (Result, error) {
	fl := findings.Filter{ProjectID: c.ProjectID, Text: Str(c.Args, "text"), Limit: 25,
		Statuses: []core.FindingStatus{core.StatusOpen, core.StatusFixing}}
	for _, l := range Strs(c.Args, "labels") {
		fl.Labels = append(fl.Labels, core.ProofLabel(strings.ToLower(l)))
	}
	if s := Str(c.Args, "min_severity"); s != "" {
		if sev, err := core.ParseSeverity(s); err == nil {
			fl.MinSeverity = sev
		}
	}
	list, err := t.d.Findings.List(ctx, fl)
	if err != nil {
		return Result{}, err
	}
	return findingList(list, inScopeFinding(c.Paths)), nil
}

func inScopeFinding(paths []string) func(findings.Finding) bool {
	return func(f findings.Finding) bool { return inScope(filepath.ToSlash(f.Location.File), paths) }
}

func findingList(list []findings.Finding, keep func(findings.Finding) bool) Result {
	var res Result
	var b strings.Builder
	for i := range list {
		f := list[i]
		if keep != nil && !keep(f) {
			continue
		}
		res.Findings = append(res.Findings, refOf(&f))
		res.Citations = append(res.Citations, Citation{ID: "cit_" + strings.ToLower(strings.ReplaceAll(f.ID, "-", "")), Kind: "finding",
			Label: f.ID, Path: f.Location.File, LineStart: f.Location.StartLine, SubjectKind: "finding", SubjectID: f.ID})
		fmt.Fprintf(&b, "%s [%s, %s] %s at %s:%d\n", f.ID, f.Severity, labelWord(f.Label), redact.String(f.Title), f.Location.File, f.Location.StartLine)
	}
	n := len(res.Findings)
	res.Summary = fmt.Sprintf("%d open %s", n, plural(n, "finding", "findings"))
	if n == 0 {
		b.WriteString("No open findings match.")
	}
	res.Output = b.String()
	return res
}

// ---------------------------------------------------------------- finding_show

type findingShow struct{ d Deps }

func (findingShow) Spec() Spec {
	return Spec{
		Name:        "finding_show",
		Description: "Show one finding with its location, description and proof label.",
		Params:      []Param{{Name: "id", Type: "string", Description: "The finding, e.g. KST-12.", Required: true}},
		Action:      autonomy.ActScan, Verb: "Open a finding",
	}
}

func (t findingShow) Run(ctx context.Context, c Call) (Result, error) {
	id := Str(c.Args, "id")
	if id == "" {
		return Result{}, badArgs("id is required")
	}
	f, err := t.d.Findings.Get(ctx, c.ProjectID, id)
	if err != nil {
		if findings.IsNotFound(err) {
			return Result{}, badArgs("there is no finding %s in this project", id)
		}
		return Result{}, err
	}
	out := fmt.Sprintf("%s: %s\nSeverity: %s\nProof: %s\nWhere: %s:%d\nRule: %s %s\n\n%s\n\nRemediation: %s",
		f.ID, f.Title, f.Severity, labelWord(f.Label), f.Location.File, f.Location.StartLine, f.RuleID, f.CWE,
		f.Description, f.Remediation)
	return Result{
		Summary:  fmt.Sprintf("Opened %s (%s)", f.ID, f.Label),
		Output:   redact.String(out),
		Findings: []FindingRef{refOf(f)},
		Citations: []Citation{{ID: "cit_" + strings.ToLower(strings.ReplaceAll(f.ID, "-", "")), Kind: "finding", Label: f.ID,
			Path: f.Location.File, LineStart: f.Location.StartLine, SubjectKind: "finding", SubjectID: f.ID}},
	}, nil
}

// ---------------------------------------------------------------- scan

type scanTool struct{ d Deps }

func (scanTool) Spec() Spec {
	return Spec{
		Name:        "scan",
		Description: "Scan the project for security problems. New findings are recorded as likely or lead; none is confirmed until verify reproduces it.",
		Params:      []Param{{Name: "kinds", Type: "array", Description: "code, secrets, deps, config, ci, ai. Empty scans everything."}},
		Action:      autonomy.ActScan, Verb: "Scan the project",
	}
}

func (t scanTool) Run(ctx context.Context, c Call) (Result, error) {
	out, err := t.d.Scan(ctx, c.ProjectID, c.Root, Strs(c.Args, "kinds"))
	if err != nil {
		return Result{}, err
	}
	if out == nil || out.ScanID == "" {
		return Result{Summary: "The scan stored no results", Output: "The scan finished without storing results."}, nil
	}
	list, err := t.d.Findings.List(ctx, findings.Filter{ProjectID: c.ProjectID, ScanID: out.ScanID, Limit: 50})
	if err != nil {
		return Result{}, err
	}
	res := findingList(list, inScopeFinding(c.Paths))
	// A finding this scan saw first was saved by it; one an earlier scan
	// had already stored is only referenced, even when this scan saw it again.
	created := map[string]bool{}
	for i := range list {
		if list[i].FirstSeenScan == out.ScanID {
			created[list[i].ID] = true
		}
	}
	saved := 0
	for i := range res.Findings {
		if created[res.Findings[i].ID] {
			res.Findings[i].Relation = RelationSaved
			saved++
		}
	}
	res.Summary = fmt.Sprintf("Scan found %d %s", len(res.Findings), plural(len(res.Findings), "finding", "findings"))
	if saved > 0 && saved < len(res.Findings) {
		res.Summary += fmt.Sprintf(" (%d new)", saved)
	}
	if out.Partial {
		res.Summary += " (stopped early: budget or time ran out)"
	}
	if len(out.Notes) > 0 {
		res.Output += "\nNotes: " + redact.String(strings.Join(out.Notes, "; "))
	}
	return res, nil
}

// ---------------------------------------------------------------- verify

type verifyTool struct{ d Deps }

func (verifyTool) Spec() Spec {
	return Spec{
		Name:        "verify",
		Description: "Try to reproduce one finding in an isolated test environment, away from the person's system. Only a reproduced, signed proof makes it confirmed; otherwise it stays likely or lead.",
		Params:      []Param{{Name: "id", Type: "string", Description: "The finding, e.g. KST-12.", Required: true}},
		Action:      autonomy.ActVerify, Verb: "Try to reproduce a finding safely, away from your system",
	}
}

func (t verifyTool) Run(ctx context.Context, c Call) (Result, error) {
	id := Str(c.Args, "id")
	if id == "" {
		return Result{}, badArgs("id is required")
	}
	if _, err := t.d.Findings.Get(ctx, c.ProjectID, id); err != nil {
		if findings.IsNotFound(err) {
			return Result{}, badArgs("there is no finding %s in this project", id)
		}
		return Result{}, err
	}
	vo, verr := t.d.Verify(ctx, c.Root, id)
	// Whatever the verifier said, the label comes from the findings store,
	// which only confirms a finding with a valid signed proof.
	f, err := t.d.Findings.Get(ctx, c.ProjectID, id)
	if err != nil {
		return Result{}, err
	}
	ref := refOf(f)
	text := ""
	if vo != nil {
		text = redact.String(vo.Text)
	}
	if verr != nil {
		if errors.Is(verr, context.Canceled) || errors.Is(verr, context.DeadlineExceeded) {
			return Result{}, verr
		}
		text = "Could not run the check: " + redact.String(verr.Error())
	}
	sum := fmt.Sprintf("%s is %s", f.ID, labelWord(f.Label))
	if f.Label != core.LabelVerified {
		sum = fmt.Sprintf("%s not reproduced; stays %s", f.ID, f.Label)
	}
	return Result{Summary: sum, Output: fmt.Sprintf("%s\nProof label now: %s\n%s", f.ID, labelWord(f.Label), text), Findings: []FindingRef{ref}}, nil
}

// ---------------------------------------------------------------- propose_fix

type fixTool struct{ d Deps }

func (fixTool) Spec() Spec {
	return Spec{
		Name:        "propose_fix",
		Description: "Write and test a fix for one finding on a new local branch. It never pushes or opens a pull request.",
		Params:      []Param{{Name: "id", Type: "string", Description: "The finding, e.g. KST-12.", Required: true}},
		Action:      autonomy.ActOpenFixPR, Verb: "Make a tested fix on a new local branch",
		Undo: "Delete the new local branch.", Makes: MakesPullRequests,
	}
}

func (t fixTool) Run(ctx context.Context, c Call) (Result, error) {
	id := Str(c.Args, "id")
	if id == "" {
		return Result{}, badArgs("id is required")
	}
	f, err := t.d.Findings.Get(ctx, c.ProjectID, id)
	if err != nil {
		if findings.IsNotFound(err) {
			return Result{}, badArgs("there is no finding %s in this project", id)
		}
		return Result{}, err
	}
	fo, err := t.d.Fix(ctx, c.Root, id)
	if err != nil {
		return Result{}, err
	}
	sum := "Fix attempt finished"
	out := ""
	var made Made
	if fo != nil {
		out = redact.String(fo.Text)
		if fo.Branch != "" {
			sum = "Fix ready on branch " + fo.Branch
			made.PullRequests = 1
		}
	}
	return Result{Summary: sum, Output: out, Findings: []FindingRef{refOf(f)}, Made: made}, nil
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
