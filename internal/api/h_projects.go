// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"math"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/budget"
	"github.com/codefreex/kestiro/pkg/cloudclient"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/router"
	"github.com/codefreex/kestiro/pkg/scan"
)

// ---------------------------------------------------------------- projects

func (s *Server) toProject(ctx context.Context, p findings.Project) Project {
	out := Project{ID: p.ID, Name: p.Name, Path: p.Root, RepoURL: cloudclient.CleanRepoURL(p.RepoURL), DefaultBranch: p.DefaultBranch, CreatedAt: p.CreatedAt.UTC()}
	if ss, err := s.fnd.Scans(ctx, p.ID, 1); err == nil && len(ss) > 0 {
		sc := s.toScan(ctx, ss[0], false)
		out.LastScan = &sc
	}
	return out
}

// GET /projects
func (s *Server) hListProjects(w http.ResponseWriter, r *http.Request) {
	ps, err := s.fnd.Projects(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := make([]Project, 0, len(ps))
	for _, p := range ps {
		out = append(out, s.toProject(r.Context(), p))
	}
	listPage(w, r, out, true)
}

// POST /projects
func (s *Server) hCreateProject(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Path string `json:"path"`
		Name string `json:"name"`
	}
	if p := decode(r, &body, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	root := strings.TrimSpace(body.Path)
	if root == "" || !filepath.IsAbs(root) {
		writeProblem(w, r, invalidField("path", "Give the full path of a folder on this machine."))
		return
	}
	root = filepath.Clean(root)
	if fi, err := os.Stat(root); err != nil || !fi.IsDir() {
		writeProblem(w, r, invalidField("path", "That folder does not exist on this machine."))
		return
	}
	if _, err := s.fnd.ProjectByRoot(r.Context(), root); err == nil {
		writeProblem(w, r, problemf("conflict", "This folder is already a project."))
		return
	}
	p, err := s.fnd.EnsureProject(r.Context(), root, strings.TrimSpace(body.Name))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.audit(r, "project.created", "Added the project "+p.Name, nil)
	s.bus.Publish(RuntimeEvent{Source: "system", Kind: "status.changed", ActorKind: "human", ActorName: s.o.Actor, Title: "Added the project " + p.Name,
		Subject: &SubjectRef{Type: "project", ID: p.ID, Label: p.Name}})
	writeJSON(w, http.StatusCreated, s.toProject(r.Context(), *p))
}

// GET /projects/{project_id}
func (s *Server) hGetProject(w http.ResponseWriter, r *http.Request) {
	p, err := s.fnd.Project(r.Context(), r.PathValue("project_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, s.toProject(r.Context(), *p))
}

// ---------------------------------------------------------------- scans

// apiScan is a scan started from the console. Its id is the API's own; the
// findings store's scan id is linked once the scan has stored its results.
type apiScan struct {
	mu      sync.Mutex
	scan    Scan
	jobID   string
	storeID string
}

type scanRegistry struct {
	mu    sync.Mutex
	scans map[string]*apiScan
}

var scanStatusMap = map[findings.ScanStatus]string{
	findings.ScanRunning: "running", findings.ScanComplete: "done", findings.ScanPartial: "partial", findings.ScanFailed: "failed",
}

func (s *Server) toScan(ctx context.Context, sc findings.Scan, withCounts bool) Scan {
	out := Scan{ID: sc.ID, ProjectID: sc.ProjectID, Commit: sc.Commit, Kinds: contractKinds(sc.Kinds), Status: scanStatusMap[sc.Status],
		CreatedAt: sc.StartedAt.UTC(), StartedAt: timePtr(sc.StartedAt), FinishedAt: sc.FinishedAt}
	if out.Status == "" {
		out.Status = "done"
	}
	out.CoveragePct, out.BudgetUSD, out.SpentUSD = ptr(sc.CoveragePct), ptr(sc.BudgetUSD), ptr(sc.SpentUSD)
	if sc.Status == findings.ScanPartial {
		out.StopReason = "time"
		if strings.Contains(strings.ToLower(sc.Note), "budget ran out") {
			out.StopReason = "budget"
		}
	}
	if sc.Status == findings.ScanFailed {
		out.StopReason = "error"
	}
	if withCounts {
		if fs, err := s.fnd.List(ctx, findings.Filter{ProjectID: sc.ProjectID, ScanID: sc.ID}); err == nil {
			c := countSeverities(fs)
			out.Counts = &c
		}
	}
	return out
}

func countSeverities(fs []findings.Finding) SeverityCounts {
	var c SeverityCounts
	for _, f := range fs {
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
	}
	return c
}

func (s *Server) scanReg() *scanRegistry {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.scansReg == nil {
		s.scansReg = &scanRegistry{scans: map[string]*apiScan{}}
	}
	return s.scansReg
}

func validKinds(in []string) ([]string, *Problem) {
	if len(in) == 0 {
		return []string{"code", "secrets", "deps", "config", "ci", "ai", "mcp"}, nil
	}
	seen := map[string]bool{}
	var out []string
	for _, k := range in {
		if !validKind[k] {
			return nil, invalidField("kinds", "Kinds are code, secrets, deps, config, ci, ai and mcp.")
		}
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	return out, nil
}

// POST /projects/{project_id}/scans
func (s *Server) hStartScan(w http.ResponseWriter, r *http.Request) {
	p, err := s.fnd.Project(r.Context(), r.PathValue("project_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var body StartScanRequest
	if pr := decode(r, &body, false); pr != nil {
		writeProblem(w, r, pr)
		return
	}
	prof, pr := s.chosenProfile(r.Context(), p.Root, &body)
	if pr != nil {
		writeProblem(w, r, pr)
		return
	}
	kinds, pr := validKinds(body.Kinds)
	if pr != nil {
		writeProblem(w, r, pr)
		return
	}
	if body.BudgetUSD != nil && *body.BudgetUSD < 0 {
		writeProblem(w, r, invalidField("budget_usd", "Must be 0 or more."))
		return
	}
	if s.o.Runners.Scan == nil {
		writeProblem(w, r, problemf("engine_unavailable", "Scanning is not part of this build."))
		return
	}
	reg := s.scanReg()
	reg.mu.Lock()
	for _, x := range reg.scans {
		x.mu.Lock()
		busy := x.scan.ProjectID == p.ID && (x.scan.Status == "queued" || x.scan.Status == "running")
		x.mu.Unlock()
		if busy {
			reg.mu.Unlock()
			writeProblem(w, r, problemf("conflict", "A scan of %s is already running.", p.Name))
			return
		}
	}
	now := s.now()
	steps := make([]ScanStep, 0, len(kinds))
	for _, k := range kinds {
		steps = append(steps, ScanStep{Kind: k, Status: "queued"})
	}
	as := &apiScan{scan: Scan{ID: core.NewID("scan"), ProjectID: p.ID, Kinds: kinds, Status: "queued", BudgetUSD: body.BudgetUSD, Steps: steps, CreatedAt: now}}
	reg.scans[as.scan.ID] = as
	reg.mu.Unlock()

	subj := &SubjectRef{Type: "scan", ID: as.scan.ID, Label: "Scan of " + p.Name}
	job := ScanJob{ProjectID: p.ID, ProjectRoot: p.Root, Kinds: engineKinds(kinds), BudgetUSD: body.BudgetUSD, DiffBase: strings.TrimSpace(body.DiffBase),
		Profile: prof, Verify: (body.Verify == nil || *body.Verify) && (prof == nil || prof.Prove), OnVerify: s.onVerify(as)}
	if job.Verify {
		as.scan.Verification = &ScanVerification{Status: "waiting"}
	}
	j := s.jobs.start("scan", subj, func(ctx context.Context, progress func(float64)) error {
		as.mu.Lock()
		as.scan.Status = "running"
		as.scan.StartedAt = timePtr(s.now())
		for i := range as.scan.Steps {
			as.scan.Steps[i].Status = "running"
		}
		as.mu.Unlock()
		s.bus.Publish(RuntimeEvent{Source: "scan", Kind: "scan.started", ActorKind: "human", ActorName: s.o.Actor, Title: "Scanning " + p.Name, Subject: subj})
		out, err := s.o.Runners.Scan(ctx, job)
		if out != nil && out.ScanID != "" {
			as.mu.Lock()
			as.storeID = out.ScanID
			as.mu.Unlock()
		}
		s.finishVerification(as)
		s.finishScan(as, p, out, err, ctx.Err() != nil)
		return err
	}, nil)
	as.mu.Lock()
	as.jobID = j.ID
	snap := as.scan
	as.mu.Unlock()
	s.audit(r, "scan.started", "Started a scan of "+p.Name, map[string]any{"kinds": kinds})
	writeJSON(w, http.StatusAccepted, snap)
}

func (s *Server) finishScan(as *apiScan, p *findings.Project, out *ScanOutcome, err error, cancelled bool) {
	ctx := context.Background()
	as.mu.Lock()
	as.scan.FinishedAt = timePtr(s.now())
	stepStatus := "done"
	switch {
	case cancelled:
		as.scan.Status, as.scan.StopReason, stepStatus = "cancelled", "cancelled", "skipped"
	case err != nil:
		as.scan.Status, as.scan.StopReason, stepStatus = "failed", "error", "failed"
	case out != nil && out.Partial:
		as.scan.Status, as.scan.StopReason = "partial", "budget"
	default:
		as.scan.Status = "done"
	}
	for i := range as.scan.Steps {
		if as.scan.Steps[i].Status == "done" {
			continue // the check had finished; only reproducing was stopped
		}
		as.scan.Steps[i].Status = stepStatus
		if err != nil && !cancelled {
			as.scan.Steps[i].Reason = plainJobError(err)
		}
	}
	if out != nil && out.ScanID != "" {
		as.storeID = out.ScanID
		if sc, e := s.fnd.Scan(ctx, out.ScanID); e == nil {
			st := s.toScan(ctx, *sc, true)
			as.scan.Commit, as.scan.CoveragePct, as.scan.SpentUSD, as.scan.Counts = st.Commit, st.CoveragePct, st.SpentUSD, st.Counts
			if as.scan.StopReason == "budget" && st.StopReason != "" {
				as.scan.StopReason = st.StopReason
			}
		}
	}
	as.scan.ProgressPct = ptr(100.0)
	snap := as.scan
	as.mu.Unlock()
	kind, title := "scan.finished", "Finished scanning "+p.Name
	switch snap.Status {
	case "failed":
		kind, title = "scan.failed", "The scan of "+p.Name+" could not finish"
	case "cancelled":
		kind, title = "scan.cancelled", "The scan of "+p.Name+" was canceled"
	case "partial":
		title = "Scanned part of " + p.Name + " before the budget ran out"
	}
	ev := RuntimeEvent{Source: "scan", Kind: kind, ActorKind: "kestiro", ActorName: "Kestiro", Title: title,
		Subject: &SubjectRef{Type: "scan", ID: snap.ID, Label: "Scan of " + p.Name}}
	if c := snap.Counts; c != nil && kind == "scan.finished" {
		total := c.Critical + c.High + c.Medium + c.Low + c.Info
		ev.Summary = countWord(total, "finding", "findings") + "."
		ev.Payload = map[string]any{"findings": total}
	}
	s.bus.Publish(ev)
}

func (as *apiScan) snapshot() Scan {
	as.mu.Lock()
	defer as.mu.Unlock()
	sc := as.scan
	sc.Steps = append([]ScanStep(nil), as.scan.Steps...)
	return sc
}

// allScans merges console-started scans with the stored ones, newest first.
func (s *Server) allScans(ctx context.Context, project string) ([]Scan, error) {
	reg := s.scanReg()
	reg.mu.Lock()
	linked := map[string]bool{}
	var out []Scan
	for _, as := range reg.scans {
		sc := as.snapshot()
		as.mu.Lock()
		if as.storeID != "" {
			linked[as.storeID] = true
		}
		as.mu.Unlock()
		if project == "" || sc.ProjectID == project {
			out = append(out, sc)
		}
	}
	reg.mu.Unlock()
	ps, err := s.fnd.Projects(ctx)
	if err != nil {
		return nil, err
	}
	for _, p := range ps {
		if project != "" && p.ID != project {
			continue
		}
		ss, err := s.fnd.Scans(ctx, p.ID, 1000)
		if err != nil {
			return nil, err
		}
		for _, sc := range ss {
			if !linked[sc.ID] {
				out = append(out, s.toScan(ctx, sc, false))
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

// GET /scans
func (s *Server) hListScans(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	st := q.Get("status")
	switch st {
	case "", "queued", "running", "done", "partial", "failed", "cancelled":
	default:
		writeProblem(w, r, invalidField("status", "That is not a scan status."))
		return
	}
	all, err := s.allScans(r.Context(), q.Get("project"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := []Scan{}
	for _, sc := range all {
		if st == "" || sc.Status == st {
			out = append(out, sc)
		}
	}
	off, lim, p := pageParams(r)
	if p != nil {
		writeProblem(w, r, p)
		return
	}
	pg := paginate(out, off, lim, true)
	for i, sc := range pg.Items {
		if sc.Counts == nil && sc.Status != "queued" && sc.Status != "running" {
			if fs, err := s.fnd.List(r.Context(), findings.Filter{ProjectID: sc.ProjectID, ScanID: sc.ID}); err == nil {
				c := countSeverities(fs)
				pg.Items[i].Counts = &c
			}
		}
	}
	writeJSON(w, http.StatusOK, pg)
}

func (s *Server) findScan(ctx context.Context, id string) (*Scan, *apiScan, error) {
	reg := s.scanReg()
	reg.mu.Lock()
	as := reg.scans[id]
	reg.mu.Unlock()
	if as != nil {
		sc := as.snapshot()
		return &sc, as, nil
	}
	sc, err := s.fnd.Scan(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	out := s.toScan(ctx, *sc, true)
	out.Verification = s.loadVerification(ctx, sc.ProjectID, sc.ID)
	return &out, nil, nil
}

// GET /scans/{scan_id}
func (s *Server) hGetScan(w http.ResponseWriter, r *http.Request) {
	sc, _, err := s.findScan(r.Context(), r.PathValue("scan_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, sc)
}

// POST /scans/{scan_id}/cancel
func (s *Server) hCancelScan(w http.ResponseWriter, r *http.Request) {
	sc, as, err := s.findScan(r.Context(), r.PathValue("scan_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if as == nil || (sc.Status != "queued" && sc.Status != "running") {
		writeProblem(w, r, problemf("conflict", "Only a scan that is still running can be canceled."))
		return
	}
	as.mu.Lock()
	jobID := as.jobID
	as.mu.Unlock()
	s.jobs.cancelJob(jobID)
	s.audit(r, "scan.cancelled", "Canceled a scan", nil)
	snap := as.snapshot()
	writeJSON(w, http.StatusAccepted, snap)
}

// ---------------------------------------------------------------- scan plan

func planKindOf(f scan.File) []string {
	name := strings.ToLower(path.Base(f.Rel))
	rel := strings.ToLower(f.Rel)
	var ks []string
	if f.Lang != "" && !f.Built {
		ks = append(ks, "code", "ai")
	}
	ks = append(ks, "secrets")
	switch name {
	case "package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "go.mod", "go.sum", "requirements.txt", "pyproject.toml",
		"poetry.lock", "pipfile", "pipfile.lock", "gemfile", "gemfile.lock", "cargo.toml", "cargo.lock", "pom.xml", "build.gradle",
		"build.gradle.kts", "composer.json", "composer.lock":
		ks = append(ks, "deps")
	case ".mcp.json", "mcp.json", "claude_desktop_config.json":
		ks = append(ks, "mcp")
	}
	if strings.HasPrefix(rel, ".github/workflows/") || name == ".gitlab-ci.yml" || name == "azure-pipelines.yml" || name == "jenkinsfile" || strings.HasPrefix(rel, ".circleci/") {
		ks = append(ks, "ci")
	}
	switch strings.ToLower(path.Ext(name)) {
	case ".yaml", ".yml", ".toml", ".tf", ".ini", ".conf", ".env":
		ks = append(ks, "config")
	}
	if name == "dockerfile" || strings.HasPrefix(name, "docker-compose") {
		ks = append(ks, "config")
	}
	return ks
}

// POST /projects/{project_id}/scans/plan
//
// Counts the files each kind would read and estimates the model review from
// the default model's price. It reads file names and sizes only.
func (s *Server) hPlanScan(w http.ResponseWriter, r *http.Request) {
	p, err := s.fnd.Project(r.Context(), r.PathValue("project_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var body StartScanRequest
	if pr := decode(r, &body, false); pr != nil {
		writeProblem(w, r, pr)
		return
	}
	prof, pr := s.chosenProfile(r.Context(), p.Root, &body)
	if pr != nil {
		writeProblem(w, r, pr)
		return
	}
	kinds, pr := validKinds(body.Kinds)
	if pr != nil {
		writeProblem(w, r, pr)
		return
	}
	if body.BudgetUSD != nil && *body.BudgetUSD < 0 {
		writeProblem(w, r, invalidField("budget_usd", "Must be 0 or more."))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	files, err := scan.ListFiles(ctx, os.DirFS(p.Root))
	if err != nil {
		writeProblem(w, r, problemf("conflict", "The project folder could not be read."))
		return
	}
	cfg, err := s.loadConfig()
	if err != nil {
		s.fail(w, r, err)
		return
	}
	want := map[string]bool{}
	for _, k := range kinds {
		want[k] = true
	}
	perKind := map[string]int{}
	var reviewBytes int64
	reviewFiles := 0
	for _, f := range files {
		fk := planKindOf(f)
		isCode := false
		for _, k := range fk {
			if want[k] {
				perKind[k]++
			}
			if k == "code" && (want["code"] || want["ai"]) {
				isCode = true
			}
		}
		if isCode && !f.Test && reviewFiles < 300 {
			reviewFiles++
			reviewBytes += f.Size
		}
	}
	plan := ScanPlan{ProjectID: p.ID, FilesTotal: len(files), Kinds: []ScanPlanKind{}, WithinBudget: true, PriceKnown: true, Profile: prof}
	ms := s.modelState(r.Context())
	modelReview := ms.Connected && (want["code"] || want["ai"]) && (prof == nil || prof.ModelReview)
	var price budget.Price
	if modelReview {
		plan.Model = ms.Default
		if mr, err := router.ParseRef(ms.Default); err == nil {
			if spec, err := router.ResolveSpec(cfg, mr.Provider); err == nil {
				price = router.NewPrices(cfg).Lookup(spec, mr.Model)
			}
		}
		plan.PriceKnown = price.Known
	}
	var low, high float64
	if modelReview && price.Known {
		in := reviewBytes / 4 // about four characters per token
		low = price.Cost(in, in/20)
		high = price.Cost(int64(float64(in)*budget.InputMargin), in/5)
	}
	for _, k := range kinds {
		pk := ScanPlanKind{Kind: k, Files: perKind[k]}
		if (k == "code" || k == "ai") && modelReview {
			pk.UsesModel = true
			if price.Known {
				share := 0.5
				if !(want["code"] && want["ai"]) {
					share = 1
				}
				pk.EstimatedUSD = ptr(round2(high * share))
			} else {
				pk.Note = "The price of this model is not set, so the cost cannot be estimated."
			}
		} else if k == "code" || k == "ai" {
			pk.Note = "Pattern checks only; connect a model for a model review."
		}
		plan.Kinds = append(plan.Kinds, pk)
	}
	if modelReview && price.Known {
		plan.EstimatedUSDLow, plan.EstimatedUSDHigh = ptr(round2(low)), ptr(round2(high))
	}
	limit := cfg.Budget.PerCommandUSD
	if body.BudgetUSD != nil {
		limit = *body.BudgetUSD
	}
	plan.BudgetUSD = ptr(limit)
	ledger := budget.New(s.o.DB, budget.Limits{PerJobUSD: limit, PerDayUSD: cfg.Budget.PerDayUSD, PerMonthUSD: cfg.Budget.PerMonthUSD, AlertAt: cfg.Budget.AlertAt})
	if ws, err := ledger.Status(ctx, budget.Scope{Team: cfg.Budget.Team}); err == nil {
		for _, x := range ws {
			switch x.Window {
			case budget.WindowDay:
				plan.DayRemainingUSD = ptr(round2(x.RemainingUSD))
			case budget.WindowMonth:
				plan.MonthRemainingUSD = ptr(round2(x.RemainingUSD))
			}
		}
	}
	if modelReview && price.Known {
		plan.WithinBudget = high <= limit || limit == 0
		if plan.DayRemainingUSD != nil && cfg.Budget.PerDayUSD > 0 && high > *plan.DayRemainingUSD {
			plan.WithinBudget = false
		}
	}
	writeJSON(w, http.StatusOK, plan)
}

func round2(v float64) float64 { return math.Round(v*100) / 100 }
