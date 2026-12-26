// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/report"
)

var reportContentType = map[string]string{
	"md": "text/markdown; charset=utf-8", "html": "text/html; charset=utf-8", "csv": "text/csv; charset=utf-8",
	"json": "application/json", "sarif": "application/sarif+json",
	"pdf": "application/pdf", "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
}

// GET /reports
func (s *Server) hListReports(w http.ResponseWriter, r *http.Request) {
	all, err := recList[Report](r.Context(), s, "report")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	listPage(w, r, all, true)
}

// POST /reports
func (s *Server) hGenerateReport(w http.ResponseWriter, r *http.Request) {
	var body GenerateReportRequest
	if p := decode(r, &body, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	switch body.Kind {
	case "findings", "executive":
	case "evidence_pack", "guard_sessions", "recovery", "incident":
		writeProblem(w, r, invalidField("kind", "This report kind is not available in this version yet. Findings and summary reports are."))
		return
	default:
		writeProblem(w, r, invalidField("kind", "That is not a report kind."))
		return
	}
	switch body.Format {
	case "md", "html", "json", "sarif", "csv", "pdf", "docx":
	case "zip":
		writeProblem(w, r, invalidField("format", "ZIP is not available yet. Choose PDF, DOCX, HTML, Markdown, CSV, JSON or SARIF."))
		return
	default:
		writeProblem(w, r, invalidField("format", "That is not a report format."))
		return
	}
	var proj *findings.Project
	if body.ProjectID != "" {
		p, err := s.fnd.Project(r.Context(), body.ProjectID)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		proj = p
	}
	now := s.now()
	rep := Report{ID: core.NewID("rpt"), Kind: body.Kind, Format: body.Format, Status: "generating", CreatedAt: now}
	rep.Title = "Findings report"
	if body.Kind == "executive" {
		rep.Title = "Summary report"
	}
	if proj != nil {
		rep.Title += ": " + proj.Name
	}
	if err := s.recPut(r.Context(), "report", rep.ID, now, rep); err != nil {
		s.fail(w, r, err)
		return
	}
	subj := &SubjectRef{Type: "report", ID: rep.ID, Label: rep.Title}
	work := rep
	s.jobs.start("report", subj, func(ctx context.Context, progress func(float64)) error {
		rep := work
		err := s.buildReport(ctx, &rep, proj, body)
		ctx2 := context.Background()
		if err != nil {
			rep.Status = "failed"
			rep.Error = problemf("internal", "%s", plainJobError(err))
		}
		_ = s.recPut(ctx2, "report", rep.ID, rep.CreatedAt, rep)
		kind, title := "report.ready", rep.Title+" is ready"
		if err != nil {
			kind, title = "report.failed", rep.Title+" could not be made"
		}
		s.bus.Publish(RuntimeEvent{Source: "system", Kind: kind, ActorKind: "kestiro", ActorName: "Kestiro", Title: title, Subject: subj})
		return err
	}, nil)
	s.audit(r, "report.generate", "Started "+rep.Title, map[string]any{"format": body.Format})
	writeJSON(w, http.StatusAccepted, rep)
}

func (s *Server) buildReport(ctx context.Context, rep *Report, proj *findings.Project, body GenerateReportRequest) error {
	fl := findings.Filter{}
	if proj != nil {
		fl.ProjectID = proj.ID
	}
	if body.Kind == "executive" {
		fl.Statuses = []core.FindingStatus{core.StatusOpen, core.StatusFixing}
	}
	if v, ok := body.Filters["status"].(string); ok && validStatus[v] {
		fl.Statuses = []core.FindingStatus{core.FindingStatus(v)}
	}
	fs, err := s.fnd.List(ctx, fl)
	if err != nil {
		return err
	}
	in := &report.Report{Title: rep.Title, Project: proj, Findings: fs, GeneratedAt: s.now()}
	if proj != nil {
		if ss, err := s.fnd.Scans(ctx, proj.ID, 1); err == nil && len(ss) > 0 {
			in.Scan = &ss[0]
		}
	}
	var buf bytes.Buffer
	if err := report.Write(&buf, report.Format(body.Format), in); err != nil {
		return err
	}
	dir := filepath.Join(s.o.Home, "reports")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	ext := report.Format(body.Format).Ext()
	if !strings.HasPrefix(ext, ".") {
		ext = "." + ext
	}
	name := "kestiro-" + body.Kind + "-" + s.now().Format("2006-01-02") + ext
	path := filepath.Join(dir, rep.ID+ext)
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		return err
	}
	if err := s.recPut(context.Background(), "report_path", rep.ID, rep.CreatedAt, path); err != nil {
		return err
	}
	rep.Status, rep.Filename, rep.SizeBytes, rep.ReadyAt, rep.Signed = "ready", name, ptr(int64(buf.Len())), timePtr(s.now()), ptr(false)
	return nil
}

func (s *Server) getReport(ctx context.Context, id string) (*Report, error) {
	var rep Report
	ok, err := s.recGet(ctx, "report", id, &rep)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, problemf("not_found", "There is no such report.")
	}
	return &rep, nil
}

// GET /reports/{report_id}
func (s *Server) hGetReport(w http.ResponseWriter, r *http.Request) {
	rep, err := s.getReport(r.Context(), r.PathValue("report_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

// GET /reports/{report_id}/download
func (s *Server) hDownloadReport(w http.ResponseWriter, r *http.Request) {
	rep, err := s.getReport(r.Context(), r.PathValue("report_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if rep.Status != "ready" {
		writeProblem(w, r, problemf("conflict", "This report is not ready yet."))
		return
	}
	var path string
	if ok, err := s.recGet(r.Context(), "report_path", rep.ID, &path); err != nil || !ok {
		writeProblem(w, r, problemf("not_found", "The report file is missing."))
		return
	}
	b, err := os.ReadFile(path)
	if err != nil {
		writeProblem(w, r, problemf("not_found", "The report file is missing; generate it again."))
		return
	}
	ct := reportContentType[rep.Format]
	if ct == "" {
		ct = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", rep.Filename))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(b)
}
