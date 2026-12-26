// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package findings

// Variant hunting: once a finding is confirmed, look for the same risky
// call elsewhere in the project. Every hit is stored as a lead linked to
// the confirmed finding ("variant of KST-12"), with its severity capped at
// medium, until it is verified on its own.

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/store"
)

func init() {
	store.Register("variants", 1, `
CREATE TABLE finding_variants(
	variant_uid TEXT NOT NULL,
	of_uid      TEXT NOT NULL,
	created_at  TEXT NOT NULL,
	PRIMARY KEY(variant_uid, of_uid)
);
CREATE INDEX finding_variants_of ON finding_variants(of_uid);
`)
}

// VariantSource is recorded as the source of variant leads.
const VariantSource = "kestiro variants"

// Variant hunting limits.
const (
	DefaultVariantResults = 50
	MaxVariantResults     = 200
	maxVariantFiles       = 20000
	maxVariantFileBytes   = 1 << 20
)

// VariantHit is one place the same call was found.
type VariantHit struct {
	UID     string          `json:"uid"`
	ID      string          `json:"id"`
	File    string          `json:"file"`
	Line    int             `json:"line"`
	Snippet string          `json:"snippet"`
	Label   core.ProofLabel `json:"label"`
	New     bool            `json:"new"`
}

// VariantHunt is the result of one hunt.
type VariantHunt struct {
	FindingUID string       `json:"finding_uid"`
	FindingID  string       `json:"finding_id"`
	Sink       string       `json:"sink"`
	Searched   int          `json:"files_searched"`
	Found      int          `json:"found"`
	New        int          `json:"new"`
	Closed     int          `json:"closed,omitempty"`
	Variants   []VariantHit `json:"variants"`
	Notes      []string     `json:"notes,omitempty"`
	StartedAt  time.Time    `json:"started_at"`
	FinishedAt time.Time    `json:"finished_at"`
}

// VariantOptions tune HuntVariants.
type VariantOptions struct {
	MaxResults int
	// Rescan closes earlier variants that no longer match (after a fix).
	Rescan bool
	Actor  string
}

var (
	callRe = regexp.MustCompile(`([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*\(`)
	// knownSinks are call names that usually carry the risk of a finding.
	knownSinks = map[string]bool{
		"exec": true, "execSync": true, "spawn": true, "system": true, "popen": true, "eval": true, "Command": true, "CommandContext": true,
		"Query": true, "QueryRow": true, "QueryContext": true, "Exec": true, "ExecContext": true, "execute": true, "executemany": true, "raw": true,
		"strcpy": true, "strcat": true, "sprintf": true, "vsprintf": true, "gets": true, "memcpy": true, "scanf": true,
		"loads": true, "load": true, "unserialize": true, "deserialize": true, "readObject": true, "Unmarshal": true,
		"innerHTML": true, "dangerouslySetInnerHTML": true, "write": true, "open": true, "readFile": true, "ReadFile": true, "Open": true,
		"render_template_string": true, "Template": true, "HTML": true, "Get": true, "get": true, "request": true, "urlopen": true, "fetch": true,
		"createHash": true, "md5": true, "sha1": true, "New": true, "InsecureSkipVerify": true, "verify": true, "check_output": true, "run": true, "call": true,
	}
	notCalls = map[string]bool{"if": true, "for": true, "while": true, "switch": true, "return": true, "func": true, "function": true, "catch": true,
		"len": true, "append": true, "print": true, "println": true, "printf": true, "make": true, "new": true, "sizeof": true, "defer": true, "go": true,
		"int": true, "string": true, "str": true, "range": true, "def": true, "elif": true, "and": true, "or": true, "not": true, "typeof": true}
	literalArgs = regexp.MustCompile(`^\s*(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|` + "`[^`]*`" + `)\s*(?:,\s*(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|` + "`[^`]*`" + `|\d+)\s*)*$`)
)

// langGroup puts file extensions that share call syntax together.
func langGroup(ext string) string {
	switch strings.ToLower(ext) {
	case ".go":
		return "go"
	case ".py":
		return "py"
	case ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs":
		return "js"
	case ".java", ".kt", ".scala":
		return "jvm"
	case ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp":
		return "c"
	case ".rb":
		return "rb"
	case ".php":
		return "php"
	case ".cs":
		return "cs"
	case ".rs":
		return "rs"
	}
	return ""
}

// SinkName works out the risky call a finding is about: the sink in its
// rule (binary paths), the crashing function (fuzz crashes), or the call
// on the finding's line.
func SinkName(root string, f *Finding) string {
	if strings.HasPrefix(f.RuleID, "binary-path/") {
		return strings.TrimPrefix(f.RuleID, "binary-path/")
	}
	line := ""
	if f.Location.File != "" && f.Location.StartLine > 0 {
		line = (&sourceLines{root: root}).line(f.Location.File, f.Location.StartLine)
	}
	if line == "" {
		line = f.Location.Snippet
	}
	var cands []string
	for _, m := range callRe.FindAllStringSubmatch(line, -1) {
		name := m[1]
		last := name[strings.LastIndex(name, ".")+1:]
		if notCalls[last] {
			continue
		}
		cands = append(cands, name)
	}
	for _, c := range cands {
		if knownSinks[c[strings.LastIndex(c, ".")+1:]] {
			return c
		}
	}
	if len(cands) > 0 {
		return cands[len(cands)-1]
	}
	return ""
}

// HuntVariants looks for the same risky call as a confirmed finding across
// the project and stores each hit as a linked lead.
func (s *Store) HuntVariants(ctx context.Context, projectID, ref string, o VariantOptions) (*VariantHunt, error) {
	f, err := s.Get(ctx, projectID, ref)
	if err != nil {
		return nil, err
	}
	if f.Label != core.LabelVerified {
		return nil, refused("variant hunting starts from a confirmed finding; %s is %s, so confirm it first with kestiro verify %s", f.ID, LabelShort(f.Label), f.ID)
	}
	proj, err := s.Project(ctx, f.ProjectID)
	if err != nil {
		return nil, err
	}
	max := o.MaxResults
	if max <= 0 {
		max = DefaultVariantResults
	}
	if max > MaxVariantResults {
		return nil, invalid("at most %d variants can be looked for at once", MaxVariantResults)
	}
	if o.Actor == "" {
		o.Actor = VariantSource
	}
	h := &VariantHunt{FindingUID: f.UID, FindingID: f.ID, Variants: []VariantHit{}, StartedAt: s.now()}
	sink := SinkName(proj.Root, f)
	if sink == "" {
		h.Notes = append(h.Notes, "Kestiro could not tell which call this finding is about, so it found no variants.")
		h.FinishedAt = s.now()
		return h, nil
	}
	h.Sink = sink
	var inputs []Input
	calls, count := FindCalls(proj.Root, sink, langGroup(filepath.Ext(f.Location.File)), max, func(file string, line int) bool {
		return file == f.Location.File && line == f.Location.StartLine
	})
	for _, c := range calls {
		inputs = append(inputs, variantInput(f, c.File, c.StartLine, c.Snippet))
	}
	h.Searched = count
	if count >= maxVariantFiles {
		h.Notes = append(h.Notes, fmt.Sprintf("Only the first %d files were searched.", maxVariantFiles))
	}

	before, err := s.variantUIDs(ctx, f.UID)
	if err != nil {
		return nil, err
	}
	hitUIDs := map[string]bool{}
	if len(inputs) > 0 {
		sc, err := s.StartScan(ctx, proj.ID, ScanStart{Kinds: []string{f.Kind}, Source: VariantSource})
		if err != nil {
			return nil, err
		}
		res, err := s.Ingest(ctx, proj.ID, sc.ID, inputs, IngestOptions{Actor: o.Actor})
		if err != nil {
			_, _ = s.FinishScan(ctx, sc.ID, ScanFinish{Status: ScanFailed, Note: "variant hunt failed"})
			return nil, err
		}
		if _, err := s.FinishScan(ctx, sc.ID, ScanFinish{Status: ScanComplete, CoveragePct: 100, Note: "variants of " + f.ID}); err != nil {
			return nil, err
		}
		now := ts(s.now())
		for _, ref := range res.IDs {
			if ref == "" {
				continue
			}
			v, err := s.Get(ctx, proj.ID, ref)
			if err != nil {
				return nil, err
			}
			uid := v.UID
			if uid == f.UID || hitUIDs[uid] {
				continue
			}
			hitUIDs[uid] = true
			if _, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO finding_variants(variant_uid,of_uid,created_at) VALUES(?,?,?)`, uid, f.UID, now); err != nil {
				return nil, fmt.Errorf("link variant: %w", err)
			}
			hit := VariantHit{UID: v.UID, ID: v.ID, File: v.Location.File, Line: v.Location.StartLine, Snippet: v.Location.Snippet, Label: v.Label, New: !before[uid]}
			if hit.New {
				h.New++
			}
			h.Variants = append(h.Variants, hit)
		}
	}
	if o.Rescan {
		for uid := range before {
			if hitUIDs[uid] {
				continue
			}
			v, err := s.Get(ctx, proj.ID, uid)
			if err != nil || v.Label == core.LabelVerified || !ActiveStatus(v.Status) {
				continue
			}
			if _, err := s.UpdateStatus(ctx, proj.ID, uid, StatusChange{To: core.StatusFixed, Actor: o.Actor,
				Reason: "a variant rescan no longer finds " + sink + " here"}); err == nil {
				h.Closed++
			}
		}
	}
	sort.Slice(h.Variants, func(i, j int) bool {
		if h.Variants[i].File != h.Variants[j].File {
			return h.Variants[i].File < h.Variants[j].File
		}
		return h.Variants[i].Line < h.Variants[j].Line
	})
	h.Found = len(h.Variants)
	h.FinishedAt = s.now()
	return h, nil
}

// LangGroup names the languages of a file that share call syntax: go, py, js,
// jvm, c, rb, php, cs or rs. It is empty for other files.
func LangGroup(file string) string { return langGroup(filepath.Ext(file)) }

// FindCalls looks for calls of sink with an argument that is not constant, in
// the project's own files of one language group (every known one when group is
// empty). It returns how many files it read.
func FindCalls(root, sink, group string, max int, skip func(file string, line int) bool) (out []core.Location, count int) {
	last := sink[strings.LastIndex(sink, ".")+1:]
	pat := regexp.MustCompile(`(?:^|[^\w$])` + regexp.QuoteMeta(last) + `\s*\(`)
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			n := d.Name()
			if p != root && (strings.HasPrefix(n, ".") || n == "node_modules" || n == "vendor" || n == "testdata" || n == "dist" || n == "build" || n == "test" || n == "tests" || n == "__tests__") {
				return fs.SkipDir
			}
			return nil
		}
		if len(out) >= max || count >= maxVariantFiles {
			return fs.SkipAll
		}
		ext := filepath.Ext(p)
		if g := langGroup(ext); g == "" || (group != "" && g != group) {
			return nil
		}
		base := strings.ToLower(d.Name())
		if strings.HasSuffix(base, "_test.go") || strings.Contains(base, ".test.") || strings.Contains(base, ".spec.") || strings.HasPrefix(base, "test_") {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() > maxVariantFileBytes || d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		count++
		b, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		for i, line := range strings.Split(string(b), "\n") {
			loc := pat.FindStringIndex(line)
			if loc == nil {
				continue
			}
			if skip != nil && skip(rel, i+1) {
				continue
			}
			trim := strings.TrimSpace(line)
			if strings.HasPrefix(trim, "//") || strings.HasPrefix(trim, "#") || strings.HasPrefix(trim, "*") || strings.HasPrefix(trim, "/*") {
				continue
			}
			if args := callArgs(line[loc[1]:]); args != "" && literalArgs.MatchString(args) {
				continue // only constant arguments: nothing outside can reach it
			}
			out = append(out, core.Location{File: rel, StartLine: i + 1, Snippet: trim})
			if len(out) >= max {
				break
			}
		}
		return nil
	})
	return out, count
}

// callArgs returns the text up to the call's closing parenthesis on the
// same line ("" when it does not close there).
func callArgs(s string) string {
	depth := 1
	for i, r := range s {
		switch r {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return s[:i]
			}
		}
	}
	return ""
}

func variantInput(f *Finding, file string, line int, snippet string) Input {
	sev := f.Severity
	if sev.Rank() > core.SevMedium.Rank() {
		sev = core.SevMedium
	}
	title := "Possible variant of " + f.ID + ": " + f.Title
	if len(title) > 200 {
		title = title[:200]
	}
	return Input{
		Finding: core.Finding{
			Kind: f.Kind, RuleID: f.RuleID, CWE: f.CWE, Title: title,
			Description: "This line makes the same call as " + f.ID + ", which was confirmed with a signed proof. " +
				"It may have the same flaw. It stays unconfirmed, with its severity capped at medium, until it is verified on its own.",
			Severity: sev, Label: core.LabelLead, Status: core.StatusOpen, Confidence: 0.3,
			Location:    core.Location{File: file, StartLine: line, Snippet: snippet},
			Remediation: f.Remediation, References: []string{"variant_of:" + f.ID},
		},
		Source: VariantSource,
	}
}

func (s *Store) variantUIDs(ctx context.Context, ofUID string) (map[string]bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT variant_uid FROM finding_variants WHERE of_uid=?`, ofUID)
	if err != nil {
		return nil, fmt.Errorf("read variants: %w", err)
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err != nil {
			return nil, err
		}
		out[u] = true
	}
	return out, rows.Err()
}

// Variants lists the findings linked to ref as variants, in file order.
func (s *Store) Variants(ctx context.Context, projectID, ref string) ([]Finding, error) {
	f, err := s.Get(ctx, projectID, ref)
	if err != nil {
		return nil, err
	}
	uids, err := s.variantUIDs(ctx, f.UID)
	if err != nil {
		return nil, err
	}
	out := []Finding{}
	for uid := range uids {
		v, err := s.Get(ctx, f.ProjectID, uid)
		if err != nil {
			continue
		}
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Location.File != out[j].Location.File {
			return out[i].Location.File < out[j].Location.File
		}
		return out[i].Location.StartLine < out[j].Location.StartLine
	})
	return out, nil
}

// VariantOf returns the confirmed finding a variant is linked to, if any.
func (s *Store) VariantOf(ctx context.Context, uid string) (string, error) {
	var of string
	err := s.db.QueryRowContext(ctx, `SELECT of_uid FROM finding_variants WHERE variant_uid=? ORDER BY created_at LIMIT 1`, uid).Scan(&of)
	if err != nil {
		return "", nil
	}
	return of, nil
}
