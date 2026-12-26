// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import "net/http"

// mountOwners registers owners of findings and the local code graph.
func (s *Server) mountOwners(mux *http.ServeMux) {
	const v = "/api/v1"
	mux.HandleFunc("GET "+v+"/projects/{project_id}/owners", s.hProjectOwners)
	mux.HandleFunc("POST "+v+"/projects/{project_id}/owners", s.hApplyOwners)
	mux.HandleFunc("GET "+v+"/projects/{project_id}/codegraph", s.hCodeGraph)
}
