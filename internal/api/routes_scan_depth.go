// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/hunt"
	"github.com/codefreex/kestiro/pkg/rotate"
	"github.com/codefreex/kestiro/pkg/scan"
	"github.com/codefreex/kestiro/pkg/scan/profile"
)

// KeyReach is what a leaked key can open, and how to replace it.
type KeyReach struct {
	// Answer is what its service said; absent until somebody asked.
	Answer *rotate.Reach `json:"answer"`
	Guide  rotate.Guide  `json:"guide"`
}

// ScanProfiles lists a project's profiles with the plan each one gives.
type ScanProfiles struct {
	Items []ScanProfile `json:"items"`
	// Notes names files that cannot be used, and why.
	Notes []string `json:"notes"`
}

// ScanProfile is one profile and its plan.
type ScanProfile struct {
	profile.Profile
	Plan profile.Plan `json:"plan"`
}

// ProjectImpact holds the business numbers of a project.
type ProjectImpact struct {
	Numbers *findings.Impact `json:"numbers"`
	// Changed is how many findings got another score.
	Changed int `json:"findings_changed"`
}

// HuntRules is the list of kept searches.
type HuntRules struct {
	Items []hunt.Rule `json:"items"`
}

// mountScanDepth registers what goes deeper into findings: what a leaked key
// opens, money at risk, scan profiles and searches over all projects. The
// contract is docs/api/fragments/scan-depth.openapi.yaml.
func (s *Server) mountScanDepth(m *http.ServeMux) {
	const v = "/api/v1"
	m.HandleFunc("GET "+v+"/findings/{finding_id}/key-reach", s.hGetKeyReach)
	m.HandleFunc("POST "+v+"/findings/{finding_id}/key-reach", s.hAskKeyReach)
	m.HandleFunc("POST "+v+"/findings/{finding_id}/hunt", s.hHunt)
	m.HandleFunc("GET "+v+"/hunts", s.hListHunts)
	m.HandleFunc("DELETE "+v+"/hunts/{hunt_id}", s.hRemoveHunt)
	m.HandleFunc("GET "+v+"/projects/{project_id}/impact", s.hGetImpact)
	m.HandleFunc("PUT "+v+"/projects/{project_id}/impact", s.hSetImpact)
	m.HandleFunc("GET "+v+"/projects/{project_id}/scan-profiles", s.hListProfiles)
	m.HandleFunc("PUT "+v+"/projects/{project_id}/scan-profiles/{profile}", s.hSaveProfile)
	m.HandleFunc("DELETE "+v+"/projects/{project_id}/scan-profiles/{profile}", s.hDeleteProfile)
}

func (s *Server) keyFinding(w http.ResponseWriter, r *http.Request) *findings.Finding {
	f, err := s.getFinding(r.Context(), r.PathValue("finding_id"))
	if err != nil {
		s.fail(w, r, err)
		return nil
	}
	if f.Kind != string(scan.KindSecrets) {
		writeProblem(w, r, problemf("conflict", "This finding is not about a leaked key."))
		return nil
	}
	return f
}

func keyGuide(f *findings.Finding) rotate.Guide {
	for _, t := range scan.SecretTypes() {
		if t.Rule == f.RuleID {
			return rotate.GuideFor(t.Service, t.What)
		}
	}
	return rotate.GuideFor("", "credential")
}

// GET /findings/{finding_id}/key-reach
func (s *Server) hGetKeyReach(w http.ResponseWriter, r *http.Request) {
	f := s.keyFinding(w, r)
	if f == nil {
		return
	}
	out := KeyReach{Guide: keyGuide(f)}
	var a rotate.Reach
	ok, err := s.fnd.Reach(r.Context(), f.UID, &a)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if ok {
		out.Answer = &a
	}
	writeJSON(w, http.StatusOK, out)
}

// POST /findings/{finding_id}/key-reach sends the key to the service that
// issued it, so a person has to say so in the request.
func (s *Server) hAskKeyReach(w http.ResponseWriter, r *http.Request) {
	f := s.keyFinding(w, r)
	if f == nil {
		return
	}
	var body struct {
		SendKey bool `json:"send_key"`
	}
	if p := decode(r, &body, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	if !body.SendKey {
		writeProblem(w, r, invalidField("send_key", "Agree that the key is sent to the service that issued it."))
		return
	}
	if !s.o.Interactive {
		writeProblem(w, r, problemf("forbidden", "Only a person at this computer can do this. Start the console from your own terminal."))
		return
	}
	if s.o.Runners.KeyReach == nil {
		writeProblem(w, r, problemf("engine_unavailable", "Asking a service about a key is not part of this build."))
		return
	}
	p, err := s.fnd.Project(r.Context(), f.ProjectID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	a, err := s.o.Runners.KeyReach(ctx, p.Root, f)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.audit(r, "finding.key_reach", fmt.Sprintf("Asked %s what the key of %s opens", a.Provider, f.ID), map[string]any{"finding": f.UID, "requests": len(a.Calls)})
	s.publishFinding(f, "finding.updated", f.ID+": checked what the key opens")
	writeJSON(w, http.StatusOK, KeyReach{Answer: a, Guide: keyGuide(f)})
}

func (s *Server) hunts() *hunt.Service { return &hunt.Service{DB: s.o.DB, Store: s.fnd, Now: s.now} }

// POST /findings/{finding_id}/hunt
func (s *Server) hHunt(w http.ResponseWriter, r *http.Request) {
	f, err := s.getFinding(r.Context(), r.PathValue("finding_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var body struct {
		// Real: the person knows the flaw is real although it is not
		// confirmed here, for example from an outside report.
		Real bool `json:"real"`
	}
	if p := decode(r, &body, true); p != nil {
		writeProblem(w, r, p)
		return
	}
	svc := s.hunts()
	rule, err := svc.FromFinding(r.Context(), f.ProjectID, f.UID, body.Real, s.o.Actor)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	res, err := svc.Run(ctx, rule, 0, s.o.Actor)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.audit(r, "finding.hunt", fmt.Sprintf("Searched all projects for %s: %d found", f.ID, len(res.Found)), map[string]any{"finding": f.UID, "new": res.New})
	writeJSON(w, http.StatusOK, res)
}

// GET /hunts
func (s *Server) hListHunts(w http.ResponseWriter, r *http.Request) {
	rs, err := s.hunts().Rules(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, HuntRules{Items: rs})
}

// DELETE /hunts/{hunt_id}
func (s *Server) hRemoveHunt(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("hunt_id")
	if err := s.hunts().Remove(r.Context(), id); errors.Is(err, hunt.ErrNotFound) {
		writeProblem(w, r, problemf("not_found", "There is no search with this id."))
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	s.audit(r, "hunt.removed", "Removed a kept search", map[string]any{"id": id})
	w.WriteHeader(http.StatusNoContent)
}

// GET /projects/{project_id}/impact
func (s *Server) hGetImpact(w http.ResponseWriter, r *http.Request) {
	p, err := s.fnd.Project(r.Context(), r.PathValue("project_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	i, err := s.fnd.Impact(r.Context(), p.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, ProjectImpact{Numbers: i})
}

// PUT /projects/{project_id}/impact replaces the numbers; null removes them.
func (s *Server) hSetImpact(w http.ResponseWriter, r *http.Request) {
	p, err := s.fnd.Project(r.Context(), r.PathValue("project_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var body struct {
		Numbers *findings.Impact `json:"numbers"`
	}
	if pr := decode(r, &body, false); pr != nil {
		writeProblem(w, r, pr)
		return
	}
	n, err := s.fnd.SetImpact(r.Context(), p.ID, body.Numbers, s.o.Actor)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.audit(r, "project.impact", "Changed what a loss would cost for "+p.Name, map[string]any{"project": p.ID, "removed": body.Numbers == nil})
	writeJSON(w, http.StatusOK, ProjectImpact{Numbers: body.Numbers, Changed: n})
}

// GET /projects/{project_id}/scan-profiles
func (s *Server) hListProfiles(w http.ResponseWriter, r *http.Request) {
	p, err := s.fnd.Project(r.Context(), r.PathValue("project_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	ps, notes, err := profile.List(r.Context(), p.Root)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := ScanProfiles{Items: []ScanProfile{}, Notes: append([]string{}, notes...)}
	for _, x := range ps {
		out.Items = append(out.Items, ScanProfile{Profile: x, Plan: x.Plan()})
	}
	writeJSON(w, http.StatusOK, out)
}

// PUT /projects/{project_id}/scan-profiles/{profile} writes the profile's
// file into the project's folder.
func (s *Server) hSaveProfile(w http.ResponseWriter, r *http.Request) {
	p, err := s.fnd.Project(r.Context(), r.PathValue("project_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var body struct {
		Description  string   `json:"description"`
		Checks       []string `json:"checks"`
		Depth        string   `json:"depth"`
		BudgetUSD    *float64 `json:"budget_usd"`
		Exclude      []string `json:"exclude"`
		Instructions string   `json:"instructions"`
	}
	if pr := decode(r, &body, false); pr != nil {
		writeProblem(w, r, pr)
		return
	}
	saved, err := profile.Save(p.Root, profile.Profile{Name: r.PathValue("profile"), Description: body.Description, Checks: body.Checks,
		Depth: body.Depth, BudgetUSD: body.BudgetUSD, Exclude: body.Exclude, Instructions: body.Instructions})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.audit(r, "scan_profile.saved", "Saved the scan profile "+saved.Name+" of "+p.Name, map[string]any{"file": saved.File, "digest": saved.Digest})
	writeJSON(w, http.StatusOK, ScanProfile{Profile: *saved, Plan: saved.Plan()})
}

// DELETE /projects/{project_id}/scan-profiles/{profile}
func (s *Server) hDeleteProfile(w http.ResponseWriter, r *http.Request) {
	p, err := s.fnd.Project(r.Context(), r.PathValue("project_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	name := r.PathValue("profile")
	if err := profile.Delete(p.Root, name); errors.Is(err, profile.ErrNotFound) {
		writeProblem(w, r, problemf("not_found", "This project has no profile of its own with this name."))
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	s.audit(r, "scan_profile.deleted", "Deleted the scan profile "+name+" of "+p.Name, nil)
	w.WriteHeader(http.StatusNoContent)
}

// chosenProfile reads the profile a scan request names. A scan of a change
// uses the profile as it stood before the change.
func (s *Server) chosenProfile(ctx context.Context, root string, body *StartScanRequest) (*profile.Plan, *Problem) {
	if body.Profile == "" {
		return nil, nil
	}
	p, err := profile.Load(ctx, root, body.Profile, body.DiffBase)
	if errors.Is(err, profile.ErrNotFound) {
		return nil, invalidField("profile", "This project has no scan profile with this name.")
	}
	if err != nil {
		return nil, invalidField("profile", err.Error())
	}
	pl := p.Plan()
	seen := map[string]bool{}
	body.Kinds = nil
	for _, st := range pl.Steps {
		k := st.Check
		if !validKind[k] { // front-end and shop code are shown as code
			k = "code"
		}
		if !seen[k] {
			seen[k] = true
			body.Kinds = append(body.Kinds, k)
		}
	}
	if body.BudgetUSD == nil {
		body.BudgetUSD = pl.BudgetUSD
	}
	return &pl, nil
}

// cvssView and scoreView are the two scores of a finding as the console
// shows them.
func cvssView(f *findings.Finding) *findings.CVSS {
	c := findings.CVSSOf(f.CVSSVector, f.CWE, f.Severity)
	return &c
}
