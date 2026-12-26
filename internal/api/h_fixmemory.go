// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"errors"
	"net/http"
	"strings"

	"github.com/codefreex/kestiro/pkg/memory"
)

func (s *Server) fixMem() *memory.Store {
	return memory.New(s.o.DB, memory.Options{})
}

func fixMemoryProblem(err error) *Problem {
	switch {
	case errors.Is(err, memory.ErrNotFound):
		return problemf("not_found", "There is no such fix-memory entry on this computer.")
	case errors.Is(err, memory.ErrFrozen):
		return problemf("conflict", "Fix memory is frozen while a benchmark runs; nothing was changed.")
	default:
		return nil
	}
}

// GET /fix-memory
func (s *Server) hListFixMemory(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := memory.Filter{ProjectID: strings.TrimSpace(q.Get("project_id")), IncludeRetired: q.Get("include_retired") == "true"}
	if out := q.Get("outcome"); out != "" {
		if out != string(memory.OutcomeSuccess) && out != string(memory.OutcomeFailure) {
			writeProblem(w, r, invalidField("outcome", "outcome must be success or failure."))
			return
		}
		f.Outcome = memory.Outcome(out)
	}
	list, err := s.fixMem().List(r.Context(), f)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if list == nil {
		list = []memory.Entry{}
	}
	listPage(w, r, list, true)
}

// GET /fix-memory/stats
func (s *Server) hFixMemoryStats(w http.ResponseWriter, r *http.Request) {
	st, err := s.fixMem().Stats(r.Context(), strings.TrimSpace(r.URL.Query().Get("project_id")))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

// GET /fix-memory/{entry_id}
func (s *Server) hGetFixMemory(w http.ResponseWriter, r *http.Request) {
	e, err := s.fixMem().Get(r.Context(), r.PathValue("entry_id"))
	if err != nil {
		if p := fixMemoryProblem(err); p != nil {
			writeProblem(w, r, p)
			return
		}
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, e)
}

// DELETE /fix-memory/{entry_id}
func (s *Server) hForgetFixMemory(w http.ResponseWriter, r *http.Request) {
	if err := s.fixMem().Forget(r.Context(), r.PathValue("entry_id")); err != nil {
		if p := fixMemoryProblem(err); p != nil {
			writeProblem(w, r, p)
			return
		}
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
