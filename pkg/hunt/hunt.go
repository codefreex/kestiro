// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package hunt turns one real flaw into a search that runs over every
// project (CMP-017): from a finding, or from the call that an outside report
// names. The search is kept, and every later scan runs it too.
package hunt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/scan"
	"github.com/codefreex/kestiro/pkg/store"
)

func init() {
	store.Register("hunt", 1, `
CREATE TABLE hunt_rules(
	id         TEXT PRIMARY KEY,
	doc        TEXT NOT NULL,
	created_at TEXT NOT NULL
);`)
}

// Source is recorded on the findings of a kept search.
const Source = "kestiro hunt"

// Limits.
const (
	DefaultPerProject = 50
	MaxPerProject     = 200
	maxRules          = 200
)

// Rule is one kept search.
type Rule struct {
	ID       string        `json:"id"`
	Title    string        `json:"title"`
	Call     string        `json:"call,omitempty"`
	Lang     string        `json:"language,omitempty"`
	CWE      string        `json:"cwe,omitempty"`
	Kind     string        `json:"kind"`
	Severity core.Severity `json:"severity"`
	Advice   string        `json:"advice,omitempty"`
	// Check is the built-in check that found the flaw, if one did. It is
	// run too, because it follows the data and not only the call.
	Check string `json:"check,omitempty"`
	// From is the finding the search was made from.
	FromUID     string    `json:"from_uid,omitempty"`
	FromID      string    `json:"from_id,omitempty"`
	FromProject string    `json:"from_project,omitempty"`
	CreatedBy   string    `json:"created_by,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
}

// Found is one place where the flaw may be too.
type Found struct {
	ProjectID string `json:"project_id"`
	Project   string `json:"project"`
	findings.VariantHit
}

// ProjectResult says how the search went in one project.
type ProjectResult struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Searched int    `json:"files_searched"`
	Found    int    `json:"found"`
	New      int    `json:"new"`
	// Problem says why a project could not be searched.
	Problem string `json:"problem,omitempty"`
}

// Result is what one search over all projects gave.
type Result struct {
	Rule     Rule            `json:"rule"`
	Projects []ProjectResult `json:"projects"`
	Found    []Found         `json:"found"`
	New      int             `json:"new"`
}

// Service keeps and runs the searches.
type Service struct {
	DB    *store.DB
	Store *findings.Store
	Now   func() time.Time
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

var (
	callRe  = regexp.MustCompile(`^[A-Za-z_$][\w$]*(?:(?:\.|::|->|\\)[A-Za-z_$][\w$]*)*$`)
	langs   = map[string]string{"go": "go", "py": "py", "python": "py", "js": "js", "javascript": "js", "ts": "js", "typescript": "js", "java": "jvm", "kotlin": "jvm", "jvm": "jvm", "scala": "jvm", "c": "c", "c++": "c", "cpp": "c", "rb": "rb", "ruby": "rb", "php": "php", "cs": "cs", "c#": "cs", "csharp": "cs", "rs": "rs", "rust": "rs"}
	generic = map[string]bool{"get": true, "set": true, "run": true, "call": true, "open": true, "write": true, "load": true, "New": true, "Get": true, "log": true, "test": true}
)

// FromFinding makes a search from a finding. The finding has to be confirmed,
// unless a person says that the flaw is real: a report from outside, for
// example, that names the line.
func (s *Service) FromFinding(ctx context.Context, projectID, ref string, real bool, actor string) (*Rule, error) {
	f, err := s.Store.Get(ctx, projectID, ref)
	if err != nil {
		return nil, err
	}
	if f.Label != core.LabelVerified && !real {
		return nil, core.Refused("%s is not confirmed. Confirm it first (kestiro verify %s), or say that you know the flaw is real", f.ID, f.ID)
	}
	if f.Kind == string(scan.KindSecrets) || f.Kind == string(scan.KindDeps) {
		return nil, core.Usage("%s is about one key or one package, not about a flaw in code; scan your other projects to find the same there", f.ID)
	}
	p, err := s.Store.Project(ctx, f.ProjectID)
	if err != nil {
		return nil, err
	}
	r := &Rule{Title: f.Title, Lang: findings.LangGroup(f.Location.File), CWE: f.CWE, Kind: f.Kind, Severity: f.Severity, Advice: f.Remediation,
		Call: findings.SinkName(p.Root, f), FromUID: f.UID, FromID: f.ID, FromProject: p.Name}
	for _, b := range scan.Rules() {
		if b.ID == f.RuleID {
			r.Check = b.ID
		}
	}
	if r.Lang == "" {
		r.Call = ""
	}
	if r.Call == "" && r.Check == "" {
		return nil, core.Usage("Kestiro cannot tell which call %s is about; name it with kestiro hunt --call <name> --in <language>", f.ID)
	}
	return s.keep(ctx, r, actor)
}

// FromCall makes a search from the name of a risky call, such as the one an
// outside report describes.
func (s *Service) FromCall(ctx context.Context, call, lang, title, cwe string, sev core.Severity, actor string) (*Rule, error) {
	call = strings.TrimSuffix(strings.TrimSpace(call), "()")
	if len(call) > 200 || !callRe.MatchString(call) {
		return nil, core.Usage("%q is not the name of a call, such as yaml.load or child_process.exec", call)
	}
	l := langs[strings.ToLower(strings.TrimSpace(lang))]
	if l == "" {
		return nil, core.Usage("name the language: go, python, javascript, java, c, ruby, php, csharp or rust")
	}
	if title = strings.TrimSpace(title); title == "" {
		title = "Risky call of " + call
	}
	if sev.Rank() == 0 {
		sev = core.SevMedium
	}
	call = strings.NewReplacer("::", ".", "->", ".", `\`, ".").Replace(call)
	return s.keep(ctx, &Rule{Title: title, Call: call, Lang: l, CWE: findings.NormalizeCWE(cwe), Kind: string(scan.KindCode), Severity: sev}, actor)
}

func (s *Service) keep(ctx context.Context, r *Rule, actor string) (*Rule, error) {
	have, err := s.Rules(ctx)
	if err != nil {
		return nil, err
	}
	for _, h := range have {
		if h.Call == r.Call && h.Lang == r.Lang && h.Check == r.Check {
			return &h, nil
		}
	}
	if len(have) >= maxRules {
		return nil, core.Usage("%d searches are kept already; remove some with kestiro hunt remove <id>", maxRules)
	}
	r.ID, r.CreatedAt, r.CreatedBy = core.NewID("hunt"), s.now(), redact.Secrets(actor)
	r.Title, r.Advice = redact.String(clip(r.Title, 180)), clip(r.Advice, 2000)
	b, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	if _, err := s.DB.ExecContext(ctx, `INSERT INTO hunt_rules(id,doc,created_at) VALUES(?,?,?)`, r.ID, string(b), r.CreatedAt.Format(time.RFC3339Nano)); err != nil {
		return nil, fmt.Errorf("keep the search: %w", err)
	}
	return r, nil
}

// Rules lists the kept searches, newest first.
func (s *Service) Rules(ctx context.Context) ([]Rule, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT doc FROM hunt_rules ORDER BY created_at DESC, id`)
	if err != nil {
		return nil, fmt.Errorf("read the searches: %w", err)
	}
	defer rows.Close()
	out := []Rule{}
	for rows.Next() {
		var doc string
		var r Rule
		if err := rows.Scan(&doc); err != nil {
			return nil, err
		}
		if json.Unmarshal([]byte(doc), &r) == nil {
			out = append(out, r)
		}
	}
	return out, rows.Err()
}

// ErrNotFound means no search has that id.
var ErrNotFound = errors.New("no such search")

// Remove forgets a search. The findings it gave stay.
func (s *Service) Remove(ctx context.Context, id string) error {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM hunt_rules WHERE id=?`, id)
	if err != nil {
		return fmt.Errorf("remove the search: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// search runs one search in a folder. With check it also runs the built-in
// check that found the flaw.
func (r *Rule) search(ctx context.Context, root string, check bool, limit int, skip func(string, int) bool) ([]findings.Input, int, error) {
	var out []findings.Input
	seen := map[string]bool{}
	files := 0
	if check && r.Check != "" {
		res, err := scan.Run(ctx, scan.Options{Root: root, Kinds: []scan.Kind{scan.Kind(r.Kind)}, Offline: true})
		if err != nil {
			return nil, 0, err
		}
		files = res.Files
		for i := range res.Hits {
			h := &res.Hits[i]
			if h.RuleID != r.Check || skip != nil && skip(h.File, h.Line) || len(out) >= limit {
				continue
			}
			in := h.Input()
			in.Source = Source
			in.References = append(in.References, r.ref())
			seen[place(h.File, h.Line)] = true
			out = append(out, in)
		}
	}
	if r.Call == "" {
		return out, files, nil
	}
	// The last part of the name is looked for. A very common word such as
	// "get" needs the part before it on the same line too.
	parts := strings.Split(r.Call, ".")
	last := parts[len(parts)-1]
	owner := ""
	if generic[last] && len(parts) > 1 {
		owner = parts[len(parts)-2]
	}
	calls, n := findings.FindCalls(root, r.Call, r.Lang, limit*4, skip)
	files = max(files, n)
	for _, c := range calls {
		if len(out) >= limit {
			break
		}
		if owner != "" && !strings.Contains(c.Snippet, owner) || seen[place(c.File, c.StartLine)] {
			continue
		}
		out = append(out, r.input(c))
	}
	return out, files, nil
}

func (r *Rule) ref() string {
	if r.FromID != "" {
		return "variant_of:" + r.FromID
	}
	return "hunt:" + r.ID
}

// ruleID is the check a finding of this search names.
func (r *Rule) ruleID() string { return "hunt." + strings.TrimPrefix(r.ID, "hunt_") }

func (r *Rule) input(c core.Location) findings.Input {
	sev := r.Severity
	if sev.Rank() > core.SevMedium.Rank() {
		sev = core.SevMedium
	}
	from := "that a report describes"
	if r.FromID != "" {
		from = "that " + r.FromID + " in " + r.FromProject + " is about"
	}
	return findings.Input{Kind: r.Kind, RuleID: r.ruleID(), CWE: r.CWE, Title: "Same call as in: " + r.Title, Severity: sev, Label: core.LabelLead, Status: core.StatusOpen,
		Confidence:  0.3,
		Description: "This line calls " + r.Call + " with a value that is not constant, the call " + from + ". It may have the same flaw. It stays unconfirmed until it is verified on its own.",
		Location:    core.Location{File: c.File, StartLine: c.StartLine, Snippet: clip(c.Snippet, 400)}, Remediation: r.Advice,
		References: []string{r.ref()}, Source: Source}
}

// Run looks for the flaw in every project and stores what it finds there.
func (s *Service) Run(ctx context.Context, r *Rule, perProject int, actor string) (*Result, error) {
	if perProject <= 0 {
		perProject = DefaultPerProject
	}
	if perProject > MaxPerProject {
		return nil, core.Usage("at most %d places a project can be looked for", MaxPerProject)
	}
	ps, err := s.Store.Projects(ctx)
	if err != nil {
		return nil, err
	}
	var from *findings.Finding
	if r.FromUID != "" {
		from, _ = s.Store.Get(ctx, "", r.FromUID)
	}
	res := &Result{Rule: *r, Projects: []ProjectResult{}, Found: []Found{}}
	for _, p := range ps {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		pr := ProjectResult{ID: p.ID, Name: p.Name}
		if fi, err := os.Stat(p.Root); err != nil || !fi.IsDir() {
			pr.Problem = "the folder is not there any more"
			res.Projects = append(res.Projects, pr)
			continue
		}
		// A place that another check has a finding for is known already.
		known, err := s.Store.List(ctx, findings.Filter{ProjectID: p.ID})
		if err != nil {
			return res, err
		}
		taken := map[string]bool{}
		for i := range known {
			if f := &known[i]; f.Kind == r.Kind && f.RuleID != r.ruleID() && f.RuleID != r.Check || from != nil && f.UID == from.UID {
				taken[place(f.Location.File, f.Location.StartLine)] = true
			}
		}
		skip := func(f string, l int) bool { return taken[place(f, l)] }
		ins, n, err := r.search(ctx, p.Root, true, perProject, skip)
		pr.Searched = n
		if err != nil {
			pr.Problem = "the folder could not be read"
			res.Projects = append(res.Projects, pr)
			continue
		}
		hits, err := s.save(ctx, p, r, ins, actor)
		if err != nil {
			return res, err
		}
		for _, h := range hits {
			pr.Found++
			if h.New {
				pr.New++
			}
			res.Found = append(res.Found, Found{ProjectID: p.ID, Project: p.Name, VariantHit: h})
		}
		res.New += pr.New
		res.Projects = append(res.Projects, pr)
	}
	sort.SliceStable(res.Found, func(i, j int) bool {
		a, b := res.Found[i], res.Found[j]
		if a.Project != b.Project {
			return a.Project < b.Project
		}
		if a.File != b.File {
			return a.File < b.File
		}
		return a.Line < b.Line
	})
	return res, nil
}

func (s *Service) save(ctx context.Context, p findings.Project, r *Rule, ins []findings.Input, actor string) ([]findings.VariantHit, error) {
	if len(ins) == 0 {
		return nil, nil
	}
	sc, err := s.Store.StartScan(ctx, p.ID, findings.ScanStart{Kinds: []string{r.Kind}, Source: Source})
	if err != nil {
		return nil, err
	}
	ing, err := s.Store.Ingest(ctx, p.ID, sc.ID, ins, findings.IngestOptions{Actor: actor})
	if err != nil {
		_, _ = s.Store.FinishScan(ctx, sc.ID, findings.ScanFinish{Status: findings.ScanFailed, Note: "the search failed"})
		return nil, err
	}
	if _, err := s.Store.FinishScan(ctx, sc.ID, findings.ScanFinish{Status: findings.ScanComplete, CoveragePct: 100, Note: "search for: " + clip(r.Title, 100)}); err != nil {
		return nil, err
	}
	var out []findings.VariantHit
	seen := map[string]bool{}
	for _, id := range ing.IDs {
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		f, err := s.Store.Get(ctx, p.ID, id)
		if err != nil {
			return nil, err
		}
		out = append(out, findings.VariantHit{UID: f.UID, ID: f.ID, File: f.Location.File, Line: f.Location.StartLine, Snippet: f.Location.Snippet, Label: f.Label, New: f.FirstSeenScan == sc.ID})
		if r.FromUID != "" && f.UID != r.FromUID {
			if err := s.Store.LinkVariant(ctx, f.UID, r.FromUID); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

// Inputs runs the kept searches in one folder, for a scan of that project.
// Places the scan's own checks found something at are left out, and so is the
// place a search was made from.
func (s *Service) Inputs(ctx context.Context, projectID, root string, kinds []scan.Kind, hits []scan.Hit) ([]findings.Input, error) {
	rs, err := s.Rules(ctx)
	if err != nil || len(rs) == 0 {
		return nil, err
	}
	want := map[string]bool{}
	for _, k := range kinds {
		want[string(k)] = true
	}
	var out []findings.Input
	taken := map[string]bool{}
	for i := range hits {
		if want[string(hits[i].Kind)] {
			taken[place(hits[i].File, hits[i].Line)] = true
		}
	}
	for i := range rs {
		r := rs[i]
		if !want[r.Kind] || r.Call == "" {
			continue
		}
		at := ""
		if r.FromUID != "" {
			if f, err := s.Store.Get(ctx, projectID, r.FromUID); err == nil {
				at = place(f.Location.File, f.Location.StartLine)
			}
		}
		skip := func(file string, l int) bool { return taken[place(file, l)] || place(file, l) == at }
		ins, _, err := r.search(ctx, root, false, DefaultPerProject, skip)
		if err != nil {
			return out, err
		}
		out = append(out, ins...)
	}
	return out, nil
}

func place(file string, line int) string { return fmt.Sprintf("%s:%d", file, line) }

func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}
