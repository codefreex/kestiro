// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"bufio"
	"context"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/scan"
)

// MaxCodeMapFiles caps the files listed in one code map. Files with open
// findings are always listed; the rest are cut, in path order, past the cap.
const MaxCodeMapFiles = 50000

// codeMapStatuses are the statuses that count as open on the map: the
// problem is still in the code.
var codeMapStatuses = []core.FindingStatus{core.StatusOpen, core.StatusFixing}

// cleanRel turns a finding's file into the forward-slash relative path the
// file inventory uses.
func cleanRel(p string) string {
	p = strings.ReplaceAll(strings.TrimSpace(p), `\`, "/")
	for strings.HasPrefix(p, "./") {
		p = p[2:]
	}
	if p == "" {
		return ""
	}
	return path.Clean(p)
}

func (c *CodeMapCounts) add(f findings.Finding) {
	switch f.Severity {
	case core.SevCritical:
		c.Critical++
	case core.SevHigh:
		c.High++
	case core.SevMedium:
		c.Medium++
	case core.SevLow:
		c.Low++
	default:
		c.Info++
	}
	switch f.Label {
	case core.LabelVerified:
		c.Verified++
		if f.Severity == core.SevCritical {
			c.VerifiedCritical++
		} else if f.Severity == core.SevHigh {
			c.VerifiedHigh++
		}
	case core.LabelLikely:
		c.Likely++
	default:
		c.Lead++
	}
}

// GET /projects/{project_id}/codemap?scope=all|findings
func (s *Server) hCodeMap(w http.ResponseWriter, r *http.Request) {
	scope := r.URL.Query().Get("scope")
	if scope != "" && scope != "all" && scope != "findings" {
		writeProblem(w, r, invalidField("scope", "scope must be all or findings."))
		return
	}
	p, err := s.fnd.Project(r.Context(), r.PathValue("project_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	open, err := s.fnd.List(r.Context(), findings.Filter{ProjectID: p.ID, Statuses: codeMapStatuses})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := CodeMap{ProjectID: p.ID, ProjectName: p.Name, Files: []CodeMapFile{}, GeneratedAt: time.Now().UTC()}
	if ss, err := s.fnd.Scans(r.Context(), p.ID, 1); err == nil && len(ss) > 0 {
		out.LastScanAt = timePtr(ss[0].StartedAt)
	}

	counts := map[string]*CodeMapCounts{}
	for _, f := range open {
		out.OpenFindings++
		rel := cleanRel(f.Location.File)
		if rel == "" || rel == "." || strings.HasPrefix(rel, "../") || path.IsAbs(rel) {
			out.FindingsWithoutFile++
			continue
		}
		c := counts[rel]
		if c == nil {
			c = &CodeMapCounts{}
			counts[rel] = c
		}
		c.add(f)
	}
	out.FilesWithFindings = len(counts)

	var inventory []scan.File
	switch {
	case scope == "findings":
		out.Inventory = "skipped"
	default:
		ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		files, err := scan.ListFiles(ctx, os.DirFS(p.Root))
		cancel()
		if err != nil {
			out.Inventory = "unavailable"
		} else {
			out.Inventory = "complete"
			n := len(files)
			out.FilesTotal = &n
			inventory = files
		}
	}

	listed := map[string]bool{}
	kept := 0
	for _, f := range inventory {
		c := counts[f.Rel]
		if c == nil && kept >= MaxCodeMapFiles {
			out.Inventory = "truncated"
			continue
		}
		size := f.Size
		out.Files = append(out.Files, CodeMapFile{Path: f.Rel, Bytes: &size, Lang: string(f.Lang), Test: f.Test, Generated: f.Built, Findings: c})
		listed[f.Rel] = true
		kept++
	}
	// Files named by findings that the inventory does not have: deleted since
	// the scan, or the folder was not read.
	for rel, c := range counts {
		if listed[rel] {
			continue
		}
		file := CodeMapFile{Path: rel, Findings: c, Lang: string(scan.LangOf(rel))}
		if out.Inventory != "skipped" && out.Inventory != "unavailable" {
			file.Missing = true
		}
		out.Files = append(out.Files, file)
	}
	sort.Slice(out.Files, func(i, j int) bool { return out.Files[i].Path < out.Files[j].Path })
	writeJSON(w, http.StatusOK, out)
}

// flowKinds are the finding kinds the code analysis traces input through.
var flowKinds = map[string]bool{"code": true, "ai": true, "frontend": true, "cms": true}

// GET /findings/{finding_id}/flow
func (s *Server) hFindingFlow(w http.ResponseWriter, r *http.Request) {
	f, err := s.getFinding(r.Context(), r.PathValue("finding_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := FindingFlow{FindingUID: f.UID, FindingID: f.ID, Steps: []CodeFlowStep{}, CheckedAt: time.Now().UTC()}
	p, err := s.fnd.Project(r.Context(), f.ProjectID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	rel := cleanRel(f.Location.File)
	if !flowKinds[f.Kind] {
		out.Status = "unsupported"
		if st, ok := lineStep(p.Root, rel, f.Location.StartLine, "sink", 0); ok {
			out.Steps = append(out.Steps, st)
		}
		writeJSON(w, http.StatusOK, out)
		return
	}
	if !fs.ValidPath(rel) {
		out.Status = "unreadable"
		writeJSON(w, http.StatusOK, out)
		return
	}
	if fi, err := os.Stat(filepath.Join(p.Root, filepath.FromSlash(rel))); err != nil || !fi.Mode().IsRegular() {
		out.Status = "not_found"
		if errors.Is(err, fs.ErrPermission) {
			out.Status = "unreadable"
		}
		writeJSON(w, http.StatusOK, out)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	// The way may lead through more files than the one with the flaw.
	files := []string{rel}
	for _, st := range f.DataFlow {
		if r := cleanRel(st.File); r != "" && fs.ValidPath(r) && !slices.Contains(files, r) {
			files = append(files, r)
		}
	}
	res, err := scan.Run(ctx, scan.Options{Root: p.Root, Kinds: []scan.Kind{scan.KindCode, scan.KindAI, scan.KindFrontend, scan.KindCMS},
		Files: files, Offline: true})
	if err != nil {
		out.Status = "unreadable"
		writeJSON(w, http.StatusOK, out)
		return
	}
	hit := matchHit(res.Hits, f, rel)
	var steps []flowRef
	if hit != nil {
		steps = parseFlow(hit.DataFlow, rel)
	}
	if len(steps) < 2 {
		// A check of these files alone cannot always tell what a scan of the
		// whole project can. The steps of the last scan still hold when the
		// line of the flaw has not changed.
		if last := parseFlow(findings.FlowLines(f.DataFlow), rel); len(last) >= 2 && sameLine(p.Root, rel, f) {
			steps, out.CheckedAt = last, f.LastSeen.UTC()
		}
	}
	if hit == nil && len(steps) < 2 {
		out.Status = "not_found"
		writeJSON(w, http.StatusOK, out)
		return
	}
	if len(steps) < 2 {
		out.Status = "single_place"
		if st, ok := lineStep(p.Root, rel, hit.Line, "sink", 0); ok {
			out.Steps = append(out.Steps, st)
		}
		writeJSON(w, http.StatusOK, out)
		return
	}
	out.Status = "traced"
	for i, st := range steps {
		role := "step"
		if i == 0 {
			role = "source"
		} else if i == len(steps)-1 {
			role = "sink"
		}
		cs, ok := lineStep(p.Root, st.file, st.line, role, i)
		if !ok {
			cs = CodeFlowStep{DataFlowStep: DataFlowStep{Index: i, Role: role, Location: Location{File: st.file, StartLine: st.line}}}
		}
		cs.Symbol, cs.Note = nameOrNote(st.symbol)
		out.Steps = append(out.Steps, cs)
	}
	writeJSON(w, http.StatusOK, out)
}

// matchHit finds the finding in a fresh analysis of its file: same rule on
// the same line, else the same rule on the line with the same text (the code
// moved), else nothing.
func matchHit(hits []scan.Hit, f *findings.Finding, rel string) *scan.Hit {
	var moved *scan.Hit
	want := strings.TrimSpace(f.Location.Snippet)
	for i := range hits {
		h := &hits[i]
		if h.RuleID != f.RuleID || cleanRel(h.File) != rel {
			continue
		}
		if h.Line == f.Location.StartLine {
			return h
		}
		if moved == nil && want != "" && strings.TrimSpace(h.Snippet) == want {
			moved = h
		}
	}
	return moved
}

type flowRef struct {
	file   string
	line   int
	symbol string
}

// parseFlow reads the scanner's steps: "file:line", "file:line symbol" or
// "what happens (file:line)". A sentence without a place is kept as a step
// of its own.
func parseFlow(raw []string, defaultFile string) []flowRef {
	var out []flowRef
	for _, s := range raw {
		st := findings.ParseFlowStep(s)
		if st.Line < 1 {
			if strings.Contains(st.Text, " ") {
				out = append(out, flowRef{symbol: st.Text})
			}
			continue
		}
		file := cleanRel(st.File)
		if file == "" {
			file = defaultFile
		}
		out = append(out, flowRef{file: file, line: st.Line, symbol: st.Text})
	}
	return out
}

// nameOrNote tells the name of a value or function from a sentence.
func nameOrNote(s string) (symbol, note string) {
	if strings.Contains(s, " ") {
		return "", s
	}
	return s, ""
}

// storedFlow is the way the input travels as the last scan saw it.
func storedFlow(f *findings.Finding) []DataFlowStep {
	out := []DataFlowStep{}
	steps := f.Trace()
	for i, st := range steps {
		role := "step"
		if len(steps) > 1 && i == 0 {
			role = "source"
		} else if i == len(steps)-1 {
			role = "sink"
		}
		d := DataFlowStep{Index: i, Role: role, Location: Location{File: st.File, StartLine: st.Line}}
		d.Symbol, d.Note = nameOrNote(st.Text)
		out = append(out, d)
	}
	return out
}

// sameLine reports whether the line of the finding still reads as it did in
// the last scan.
func sameLine(root, rel string, f *findings.Finding) bool {
	want := strings.Join(strings.Fields(f.Location.Snippet), " ")
	st, ok := lineStep(root, rel, f.Location.StartLine, "sink", 0)
	return ok && want != "" && strings.Join(strings.Fields(st.Location.Snippet), " ") == want
}

const excerptRadius = 3
const maxExcerptLine = 400

// lineStep reads the line and a few lines around it. Values that look like
// secrets are masked before they leave the server.
func lineStep(root, rel string, line int, role string, index int) (CodeFlowStep, bool) {
	if rel == "" || line < 1 || !fs.ValidPath(rel) {
		return CodeFlowStep{}, false
	}
	fh, err := os.Open(filepath.Join(root, filepath.FromSlash(rel)))
	if err != nil {
		return CodeFlowStep{}, false
	}
	defer fh.Close()
	from := max(1, line-excerptRadius)
	to := line + excerptRadius
	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	var lines []string
	target := ""
	inKey := false // in the body of a private key, which is masked as a whole
	for n := 1; sc.Scan() && n <= to; n++ {
		t := strings.TrimRight(sc.Text(), "\r")
		body := inKey
		if i := strings.LastIndex(t, "-----BEGIN "); i >= 0 && strings.Contains(t[i:], "PRIVATE KEY-----") {
			inKey = !strings.Contains(t[i:], "-----END ")
		} else if strings.Contains(t, "-----END ") {
			inKey, body = false, false
		}
		if n < from {
			continue
		}
		if body {
			t = "[REDACTED:" + string(redact.KindPrivateKey) + "]"
		}
		if len(t) > maxExcerptLine {
			t = t[:maxExcerptLine] + " …"
		}
		t = redact.String(t)
		lines = append(lines, t)
		if n == line {
			target = t
		}
	}
	if len(lines) == 0 || line > from+len(lines)-1 {
		return CodeFlowStep{}, false
	}
	return CodeFlowStep{
		DataFlowStep: DataFlowStep{Index: index, Role: role, Location: Location{File: rel, StartLine: line, Snippet: strings.TrimSpace(target)}},
		Excerpt:      &CodeExcerpt{StartLine: from, Text: strings.Join(lines, "\n")},
	}, true
}
