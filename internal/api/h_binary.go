// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/codefreex/kestiro/pkg/binary"
	"github.com/codefreex/kestiro/pkg/binary/analyze"
	"github.com/codefreex/kestiro/pkg/binary/triage"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/toolchain"
)

// projectFile resolves a path inside a registered project. Anything that
// leaves the project (.., absolute paths, links) is refused.
func (s *Server) projectFile(ctx context.Context, projectID, rel string) (*findings.Project, string, string, *Problem) {
	if strings.TrimSpace(projectID) == "" {
		return nil, "", "", invalidField("project_id", "Choose a project.")
	}
	p, err := s.fnd.Project(ctx, projectID)
	if err != nil {
		return nil, "", "", invalidField("project_id", "There is no such project.")
	}
	clean := filepath.ToSlash(filepath.Clean(filepath.FromSlash(strings.TrimSpace(rel))))
	if rel == "" || clean == "." || filepath.IsAbs(rel) || strings.HasPrefix(clean, "../") || clean == ".." || (len(rel) > 1 && rel[1] == ':') {
		return nil, "", "", invalidField("path", "Give a path inside the project, relative to its folder.")
	}
	root, err := filepath.EvalSymlinks(p.Root)
	if err != nil {
		root = p.Root
	}
	abs := filepath.Join(root, filepath.FromSlash(clean))
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return nil, "", "", invalidField("path", "There is no such file in the project.")
	}
	if r, err := filepath.Rel(root, real); err != nil || r == ".." || strings.HasPrefix(r, ".."+string(filepath.Separator)) {
		return nil, "", "", invalidField("path", "The path leads outside the project.")
	}
	return p, real, clean, nil
}

func toBinaryAnalysis(a *binary.Analysis) BinaryAnalysis {
	out := BinaryAnalysis{ID: a.ID, ProjectID: a.ProjectID, Path: a.Path, Depth: a.Depth, Status: a.Status, Tool: a.Tool,
		Findings: []SubjectRef{}, Notes: a.Notes, CreatedAt: a.CreatedAt.UTC(), FinishedAt: a.FinishedAt}
	if t := a.Triage; t != nil {
		out.Format, out.Arch, out.SHA256 = t.Format, t.Arch, t.SHA256
		m := t.Mitigations
		out.Mitigations = &m
		for _, d := range t.Dangerous {
			out.RiskyCalls = append(out.RiskyCalls, RiskyCall{Name: d.Name, CWE: d.CWE, Severity: string(d.Severity), Why: d.Why})
		}
	}
	if a.Result != nil {
		n := len(a.Result.Leads)
		out.Leads = &n
	}
	for _, f := range a.Findings {
		out.Findings = append(out.Findings, SubjectRef{Type: "finding", ID: f.UID, Label: f.ID + " " + f.Title})
	}
	if a.Error != "" {
		out.Error = problemf("internal", "%s", a.Error)
		out.Error.Title = "The analysis did not finish"
	}
	return out
}

func (es *engineState) hListBinary(w http.ResponseWriter, r *http.Request) {
	list, err := es.binaries.List(r.Context(), r.URL.Query().Get("project_id"))
	if err != nil {
		es.s.fail(w, r, err)
		return
	}
	items := make([]BinaryAnalysis, 0, len(list))
	for i := range list {
		items = append(items, toBinaryAnalysis(&list[i]))
	}
	listPage(w, r, items, true)
}

func (es *engineState) hGetBinary(w http.ResponseWriter, r *http.Request) {
	a, err := es.binaries.Get(r.Context(), r.PathValue("analysis_id"))
	if errors.Is(err, binary.ErrNotFound) {
		writeProblem(w, r, problemf("not_found", "There is no such binary analysis."))
		return
	}
	if err != nil {
		es.s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toBinaryAnalysis(a))
}

func (es *engineState) hStartBinary(w http.ResponseWriter, r *http.Request) {
	var req StartBinaryAnalysisRequest
	if p := decode(r, &req, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	if req.Depth != binary.DepthTriage && req.Depth != binary.DepthAnalyze {
		writeProblem(w, r, invalidField("depth", "depth must be triage or analyze."))
		return
	}
	proj, file, rel, p := es.s.projectFile(r.Context(), req.ProjectID, req.Path)
	if p != nil {
		writeProblem(w, r, p)
		return
	}
	if fi, err := os.Stat(file); err != nil || fi.IsDir() {
		writeProblem(w, r, invalidField("path", "That is a folder, not a program file."))
		return
	}
	head := make([]byte, 8)
	if f, err := os.Open(file); err == nil {
		n, _ := f.Read(head)
		head = head[:n]
		f.Close()
	}
	if triage.Detect(head) == triage.FormatUnknown {
		writeProblem(w, r, invalidField("path", "That file is not a program Kestiro can read (ELF, PE or Mach-O)."))
		return
	}
	env := engineToolEnv()
	if req.Depth == binary.DepthAnalyze {
		if _, err := analyze.Pick(r.Context(), env, req.Tool); err != nil {
			var nt *analyze.NoToolError
			var me *toolchain.MissingError
			if errors.As(err, &nt) || errors.As(err, &me) {
				writeProblem(w, r, problemf("engine_unavailable", "%s", err.Error()))
				return
			}
			es.s.fail(w, r, err)
			return
		}
	}
	a := &binary.Analysis{ID: core.NewID("bin"), ProjectID: proj.ID, Path: rel, Depth: req.Depth, Status: "running", Findings: []binary.FindingRef{},
		CreatedAt: es.s.now().UTC()}
	if err := es.binaries.Put(r.Context(), a); err != nil {
		es.s.fail(w, r, err)
		return
	}
	tool := req.Tool
	es.track(func(ctx context.Context) { es.runBinary(ctx, a, file, env, tool) })
	es.s.audit(r, "binary.analyze", "Started "+req.Depth+" of "+rel, nil)
	writeJSON(w, http.StatusAccepted, toBinaryAnalysis(a))
}

func (es *engineState) runBinary(ctx context.Context, a *binary.Analysis, file string, env toolchain.Env, tool string) {
	out, err := binary.Run(ctx, file, a.Depth, binary.Options{Env: env, Tool: tool, Backends: engineBackends})
	done := func() {
		now := es.s.now().UTC()
		a.FinishedAt = &now
		_ = es.binaries.Put(context.WithoutCancel(ctx), a)
	}
	if err != nil {
		a.Status, a.Error = "failed", plainJobError(err)
		done()
		return
	}
	a.Triage, a.Result, a.Tool = out.Triage, out.Result, out.Tool.ID
	if out.Missing != nil {
		a.Notes = append(a.Notes, out.Missing.Error())
	}
	if ins := binary.LeadInputs(a.Path, out); len(ins) > 0 {
		sctx := context.WithoutCancel(ctx)
		sc, err := es.s.fnd.StartScan(sctx, a.ProjectID, findings.ScanStart{Kinds: []string{"code"}, Source: "kestiro binary analyze"})
		if err == nil {
			ing, ierr := es.s.fnd.Ingest(sctx, a.ProjectID, sc.ID, ins, findings.IngestOptions{Actor: "kestiro binary analyze"})
			_, _ = es.s.fnd.FinishScan(sctx, sc.ID, findings.ScanFinish{Status: findings.ScanComplete, CoveragePct: 100, Note: "binary analysis of " + a.Path})
			if ierr == nil {
				for _, id := range ing.IDs {
					if f, err := es.s.fnd.Get(sctx, a.ProjectID, id); err == nil && id != "" {
						a.Findings = append(a.Findings, binary.FindingRef{UID: f.UID, ID: findings.DisplayID(f.Seq), Title: f.Title})
					}
				}
			}
		}
	}
	a.Status = "done"
	done()
}
