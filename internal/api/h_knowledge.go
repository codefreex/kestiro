// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"net/http"
	"strings"

	"github.com/codefreex/kestiro/pkg/knowledge"
)

func sourceOut(s knowledge.Source) KnowledgeSourceOut {
	out := KnowledgeSourceOut{Source: s}
	if s.Error != "" {
		out.Error = problemf("internal", "%s", s.Error)
		out.Error.Title = "Indexing failed"
	}
	out.Source.Error = ""
	return out
}

// indexInBackground rebuilds one source while the server runs.
func (m *missionsAPI) indexInBackground(sourceID, root string) {
	m.s.wg.Add(1)
	go func() {
		defer m.s.wg.Done()
		ctx := m.s.runCtx
		src, err := m.kx.Source(ctx, sourceID)
		if err != nil {
			return
		}
		if src.Kind == knowledge.KindFindings {
			m.indexFindings(ctx, src.ProjectID)
			return
		}
		m.idxMu.Lock()
		defer m.idxMu.Unlock()
		if _, err := m.kx.IndexFolder(ctx, sourceID, root); err != nil && ctx.Err() == nil {
			m.s.logf("index %s: %v", src.Label, err)
		}
	}()
}

// GET /knowledge/sources
func (m *missionsAPI) hListSources(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	pid := r.URL.Query().Get("project_id")
	if pid != "" {
		root, _, err := projectRoots{m.s}.Root(ctx, pid)
		if err != nil {
			writeProblem(w, r, problemf("not_found", "There is no such project on this machine."))
			return
		}
		// Project code and findings are always listed; the first look
		// indexes them in the background.
		for _, k := range []knowledge.Kind{knowledge.KindCode, knowledge.KindFindings} {
			src, err := m.kx.EnsureSource(ctx, pid, k, "", "")
			if err == nil && src.Status == knowledge.StatusIndexing && src.IndexedAt == nil {
				m.indexInBackground(src.ID, root)
			}
		}
	}
	list, err := m.kx.Sources(ctx, pid)
	if err != nil {
		m.fail(w, r, err)
		return
	}
	out := make([]KnowledgeSourceOut, 0, len(list))
	for _, s := range list {
		out = append(out, sourceOut(s))
	}
	listPage(w, r, out, true)
}

// POST /knowledge/sources
func (m *missionsAPI) hAddSource(w http.ResponseWriter, r *http.Request) {
	var body AddKnowledgeSourceRequest
	if p := decode(r, &body, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	if strings.TrimSpace(body.ProjectID) == "" {
		writeProblem(w, r, invalidField("project_id", "Choose a project."))
		return
	}
	if strings.TrimSpace(body.Path) == "" {
		writeProblem(w, r, invalidField("path", "Choose a folder inside the project."))
		return
	}
	root, _, err := projectRoots{m.s}.Root(r.Context(), body.ProjectID)
	if err != nil {
		writeProblem(w, r, invalidField("project_id", "Choose a project that is on this machine."))
		return
	}
	dir, err := knowledge.ResolveInside(root, body.Path)
	if err != nil {
		writeProblem(w, r, invalidField("path", "Choose a folder inside the project."))
		return
	}
	rel, err := knowledge.RelInside(root, dir)
	if err != nil {
		writeProblem(w, r, invalidField("path", "Choose a folder inside the project."))
		return
	}
	if rel == "." {
		writeProblem(w, r, invalidField("path", "The whole project is already searchable; choose a folder inside it."))
		return
	}
	src, err := m.kx.EnsureSource(r.Context(), body.ProjectID, knowledge.KindDocuments, body.Label, rel)
	if err != nil {
		m.fail(w, r, err)
		return
	}
	src, _ = m.kx.MarkIndexing(r.Context(), src.ID)
	m.indexInBackground(src.ID, root)
	writeJSON(w, http.StatusCreated, sourceOut(src))
}

// DELETE /knowledge/sources/{knowledge_source_id}
func (m *missionsAPI) hRemoveSource(w http.ResponseWriter, r *http.Request) {
	if err := m.kx.Remove(r.Context(), r.PathValue("knowledge_source_id")); err != nil {
		m.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// POST /knowledge/sources/{knowledge_source_id}/reindex
func (m *missionsAPI) hReindexSource(w http.ResponseWriter, r *http.Request) {
	src, err := m.kx.Source(r.Context(), r.PathValue("knowledge_source_id"))
	if err != nil {
		m.fail(w, r, err)
		return
	}
	root, _, err := projectRoots{m.s}.Root(r.Context(), src.ProjectID)
	if err != nil {
		writeProblem(w, r, problemf("conflict", "The project folder is not on this machine."))
		return
	}
	src, err = m.kx.MarkIndexing(r.Context(), src.ID)
	if err != nil {
		m.fail(w, r, err)
		return
	}
	m.indexInBackground(src.ID, root)
	writeJSON(w, http.StatusAccepted, sourceOut(src))
}

// POST /knowledge/search
func (m *missionsAPI) hSearch(w http.ResponseWriter, r *http.Request) {
	var body KnowledgeSearchRequest
	if p := decode(r, &body, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	q := strings.TrimSpace(body.Query)
	if q == "" || len([]rune(q)) > 2000 {
		writeProblem(w, r, invalidField("query", "Write a search of 1 to 2,000 characters."))
		return
	}
	if body.Limit != 0 && (body.Limit < 1 || body.Limit > 50) {
		writeProblem(w, r, invalidField("limit", "limit must be from 1 to 50."))
		return
	}
	var kinds []knowledge.Kind
	for _, k := range body.Kinds {
		if !knowledge.Kind(k).Valid() {
			writeProblem(w, r, invalidField("kinds", "Kinds are code, findings and documents."))
			return
		}
		kinds = append(kinds, knowledge.Kind(k))
	}
	hits, err := m.kx.Search(r.Context(), knowledge.Query{Text: q, ProjectID: body.ProjectID, Kinds: kinds, Limit: body.Limit})
	if err != nil {
		m.fail(w, r, err)
		return
	}
	out := KnowledgeSearchResult{Items: make([]KnowledgeHitOut, 0, len(hits))}
	for _, h := range hits {
		ho := KnowledgeHitOut{CitationID: h.CitationID, SourceID: h.SourceID, Kind: h.Kind, Path: h.Path, LineStart: h.LineStart,
			LineEnd: h.LineEnd, Snippet: h.Snippet, Score: h.Score, Suspicious: h.Suspicious}
		if h.SubjectKind == "finding" && h.SubjectID != "" {
			ho.Subject = &SubjectRef{Type: "finding", ID: h.SubjectID, Label: h.SubjectID}
		}
		out.Items = append(out.Items, ho)
	}
	writeJSON(w, http.StatusOK, out)
}
