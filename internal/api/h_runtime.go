// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"net/http"
	"strings"

	"github.com/codefreex/kestiro/pkg/shield"
)

func (s *Server) toBlockRule(t shield.TempRule) BlockRule {
	match := t.Path
	if t.Method != "" {
		match = t.Method + " " + match
	}
	if t.PathMatch == "prefix" {
		match += "*"
	}
	if t.Param != "" {
		match += " (" + t.Param + ")"
	}
	by := t.CreatedBy
	kind := "human"
	if by == "" || t.Source == "finding" || t.Source == "auto" {
		kind = "kestiro"
		if by == "" {
			by = "Kestiro"
		}
	}
	b := BlockRule{ID: t.ID, Title: t.Title, Kind: "http", Match: match, State: "active", CreatedBy: Actor{Kind: kind, Name: by},
		CreatedAt: t.CreatedAt.UTC(), ExpiresAt: t.ExpiresAt}
	if t.FindingUID != "" {
		label := t.FindingRef
		if label == "" {
			label = "Finding"
		}
		b.Finding = &SubjectRef{Type: "finding", ID: t.FindingUID, Label: label}
	}
	now := s.now()
	switch {
	case t.RemovedAt != nil:
		b.State, b.EndedAt, b.EndReason = "removed", t.RemovedAt, t.RemovedReason
	case !t.Active(now):
		b.State = "expired"
		b.EndedAt = t.ExpiresAt
	}
	return b
}

// GET /runtime/block-rules
func (s *Server) hListBlockRules(w http.ResponseWriter, r *http.Request) {
	state := r.URL.Query().Get("state")
	if state == "" {
		state = "active"
	}
	if state != "active" && state != "ended" && state != "all" {
		writeProblem(w, r, invalidField("state", "state must be active, ended or all."))
		return
	}
	list, err := s.rules.List(r.Context(), true)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var active, ended []BlockRule
	for _, t := range list {
		b := s.toBlockRule(t)
		if b.State == "active" {
			active = append(active, b)
		} else {
			ended = append(ended, b)
		}
	}
	out := ItemList[BlockRule]{Items: []BlockRule{}}
	if state != "ended" {
		out.Items = append(out.Items, active...)
	}
	if state != "active" {
		out.Items = append(out.Items, ended...)
	}
	writeJSON(w, http.StatusOK, out)
}

// POST /runtime/block-rules/{rule_id}/remove
func (s *Server) hRemoveBlockRule(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Reason string `json:"reason"`
	}
	if p := decode(r, &body, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	id := r.PathValue("rule_id")
	t, err := s.rules.Get(r.Context(), id)
	if err != nil {
		if strings.Contains(err.Error(), "not found") {
			writeProblem(w, r, problemf("not_found", "There is no such temporary block rule."))
			return
		}
		s.fail(w, r, err)
		return
	}
	if len([]rune(strings.TrimSpace(body.Reason))) < 4 {
		p := problemf("reason_required", "Say why the rule ends, in at least 4 characters.")
		p.Errors = []FieldError{{Field: "reason", Message: "Give a reason of at least 4 characters."}}
		writeProblem(w, r, p)
		return
	}
	if b := s.toBlockRule(t); b.State != "active" {
		writeProblem(w, r, problemf("conflict", "This temporary block rule has already ended."))
		return
	}
	nt, err := s.rules.Remove(r.Context(), t.ID, strings.TrimSpace(body.Reason))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	b := s.toBlockRule(nt)
	b.EndedBy = ptr(s.human())
	s.audit(r, "runtime.block_rule_removed", "Ended the temporary block rule "+t.Title, map[string]any{"reason": body.Reason})
	s.bus.Publish(RuntimeEvent{Source: "sensor", Kind: "runtime.block_rule_removed", ActorKind: "human", ActorName: s.o.Actor,
		Title: "Ended the temporary block rule: " + t.Title, Summary: body.Reason})
	writeJSON(w, http.StatusOK, b)
}
