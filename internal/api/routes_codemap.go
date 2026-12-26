// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import "net/http"

// mountCodemap registers the read-only paths behind the console's code
// visuals (redesign spec section 6 and WP3): the project's file map with
// open findings per file, a finding's data flow worked out from the
// current code, and a file search for the thread composer. routes() calls
// it once; every path only reads.
func (s *Server) mountCodemap(mux *http.ServeMux) {
	const v = "/api/v1"
	mux.HandleFunc("GET "+v+"/projects/{project_id}/codemap", s.hCodeMap)
	mux.HandleFunc("GET "+v+"/findings/{finding_id}/flow", s.hFindingFlow)
	// The thread composer's @ menu: file paths that match a search (paths only).
	mux.HandleFunc("GET "+v+"/projects/{project_id}/files", s.hProjectFiles)
}
