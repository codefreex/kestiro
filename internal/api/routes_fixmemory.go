// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import "net/http"

// mountFixMemory registers the local fix-memory list, stats and forget.
func (s *Server) mountFixMemory(mux *http.ServeMux) {
	const v = "/api/v1"
	person := func(pattern string, f http.HandlerFunc) { mux.HandleFunc(pattern, s.personOnly(f)) }
	mux.HandleFunc("GET "+v+"/fix-memory", s.hListFixMemory)
	mux.HandleFunc("GET "+v+"/fix-memory/stats", s.hFixMemoryStats)
	mux.HandleFunc("GET "+v+"/fix-memory/{entry_id}", s.hGetFixMemory)
	person("DELETE "+v+"/fix-memory/{entry_id}", s.hForgetFixMemory)
}
