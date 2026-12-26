// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"net/http"

	"github.com/codefreex/kestiro/pkg/codegraph"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/owners"
)

// GET /projects/{project_id}/owners
func (s *Server) hProjectOwners(w http.ResponseWriter, r *http.Request) {
	p, err := s.fnd.Project(r.Context(), r.PathValue("project_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	file, err := owners.Load(p.Root)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	list, err := s.fnd.List(r.Context(), findings.Filter{ProjectID: p.ID})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	type item struct {
		UID         string `json:"uid"`
		ID          string `json:"id"`
		File        string `json:"file"`
		Assignee    string `json:"assignee,omitempty"`
		OwnerSource string `json:"owner_source,omitempty"`
		OwnerWhy    string `json:"owner_why,omitempty"`
		Suggested   string `json:"suggested,omitempty"`
	}
	out := struct {
		Codeowners any    `json:"codeowners"`
		Items      []item `json:"items"`
	}{Items: []item{}}
	if file != nil {
		out.Codeowners = file
	}
	for i := range list {
		f := &list[i]
		it := item{UID: f.UID, ID: findings.DisplayID(f.Seq), File: f.Location.File, Assignee: f.Assignee, OwnerSource: f.OwnerSource, OwnerWhy: f.OwnerWhy}
		if c := owners.Of(r.Context(), p.Root, f.Location.File, f.Location.StartLine, f.Location.EndLine); c != nil {
			it.Suggested = c.Name
		}
		out.Items = append(out.Items, it)
	}
	writeJSON(w, http.StatusOK, out)
}

// POST /projects/{project_id}/owners
func (s *Server) hApplyOwners(w http.ResponseWriter, r *http.Request) {
	p, err := s.fnd.Project(r.Context(), r.PathValue("project_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if err := findings.RouteOwners(r.Context(), s.fnd, p, nil); err != nil {
		s.fail(w, r, err)
		return
	}
	s.hProjectOwners(w, r)
}

// GET /projects/{project_id}/codegraph
func (s *Server) hCodeGraph(w http.ResponseWriter, r *http.Request) {
	p, err := s.fnd.Project(r.Context(), r.PathValue("project_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	g, err := codegraph.Build(r.Context(), p.Root)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if name := r.URL.Query().Get("callers"); name != "" {
		writeJSON(w, http.StatusOK, map[string]any{"items": g.Callers(name)})
		return
	}
	if name := r.URL.Query().Get("callees"); name != "" {
		writeJSON(w, http.StatusOK, map[string]any{"items": g.Callees(name)})
		return
	}
	writeJSON(w, http.StatusOK, g)
}
