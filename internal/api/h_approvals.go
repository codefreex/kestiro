// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
)

func approvalKind(r approvals.Record) string {
	switch r.Source {
	case approvals.SourceGuard:
		return "guard_call"
	case approvals.SourceFix:
		return "fix_merge"
	case approvals.SourceRecovery:
		return "recovery"
	case approvals.SourceDisclosure:
		return "disclosure"
	}
	switch r.Kind {
	case "level_raise", "raise":
		return "level_raise"
	case "policy_change":
		return "policy_change"
	}
	return "response_action"
}

func toApproval(r approvals.Record) Approval {
	a := Approval{ID: r.ID, Kind: approvalKind(r), Title: r.What, Summary: r.Target, Undo: r.UndoText(), Approvers: r.Approvers,
		State: string(r.Status), DecidedAt: r.DecidedAt, Reason: r.Reason, CreatedAt: r.CreatedAt.UTC(), ExpiresAt: r.ExpiresAt.UTC(), OnTimeout: "deny"}
	if r.Lapsed(time.Now()) {
		a.State = string(approvals.StatusExpired)
	}
	if a.Title == "" {
		a.Title = "Approval needed"
	}
	who := r.Who
	if who == "" {
		who = "Unknown"
	}
	a.RequestedBy = Actor{Kind: "human", Name: who}
	switch r.Source {
	case approvals.SourceGuard:
		a.RequestedBy = Actor{Kind: "agent", ID: who, Name: who}
	case approvals.SourceAutonomy:
		a.RequestedBy = Actor{Kind: "kestiro", Name: "Kestiro"}
	case approvals.SourceRecovery:
		if r.Target != "" {
			a.Summary = "It writes to " + r.Target + ", and a person approves that first."
		}
	}
	if r.DecidedBy != "" {
		a.DecidedBy = &Actor{Kind: "human", Name: r.DecidedBy}
	}
	if r.Status == approvals.StatusExpired {
		a.DecidedBy = &Actor{Kind: "system", Name: "Timed out"}
	}
	if r.Data != nil {
		a.NotShown, _ = r.Data[approvals.DataLeftOut].(string)
		a.WholeAction, _ = r.Data[approvals.DataWhole].(string)
		if r.Data["then"] == approvals.ThenAsksHere {
			// The coding agent waits a short while, then asks at its computer.
			a.OnTimeout = "computer"
			if s, _ := r.Data["answer_by"].(string); s != "" {
				if by, err := time.Parse(time.RFC3339, s); err == nil && by.Before(a.ExpiresAt) {
					a.ExpiresAt = by.UTC()
				}
			}
		}
		if v, ok := r.Data["rule_id"].(string); ok {
			a.PolicyRuleID = v
		}
		if v, ok := r.Data["env"].(string); ok {
			a.Environment = v
		}
		if v, ok := r.Data["tool"].(string); ok && v != "" {
			tc := &ToolCallInfo{Tool: v}
			if args, ok := r.Data["args"].(map[string]any); ok {
				tc.ArgsRedacted = args
			}
			a.ToolCall = tc
		}
		if v, ok := r.Data["recovery_id"].(string); ok && v != "" {
			a.Subject = &SubjectRef{Type: "recovery", ID: v, Label: "Recovery " + v}
		} else if v, ok := r.Data["session_id"].(string); ok && v != "" {
			a.Subject = &SubjectRef{Type: "guard_session", ID: v, Label: "Agent session"}
		} else if v, ok := r.Data["fix_id"].(string); ok && v != "" {
			a.Subject = &SubjectRef{Type: "fix", ID: v, Label: "Fix " + v}
		} else if v, ok := r.Data["report_id"].(string); ok && v != "" {
			a.Subject = &SubjectRef{Type: "disclosure_report", ID: v, Label: "Read the report"}
		}
	}
	return a
}

// GET /approvals
func (s *Server) hListApprovals(w http.ResponseWriter, r *http.Request) {
	state := r.URL.Query().Get("state")
	if state == "" {
		state = "pending"
	}
	if state != "pending" && state != "decided" && state != "all" {
		writeProblem(w, r, invalidField("state", "state must be pending, decided or all."))
		return
	}
	if _, err := s.appr.ExpireDue(r.Context()); err != nil {
		s.fail(w, r, err)
		return
	}
	f := approvals.Filter{Limit: 100000}
	if state == "pending" {
		f.Status = approvals.StatusPending
	}
	recs, err := s.appr.List(r.Context(), f)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var pending, decided []Approval
	for _, rc := range recs {
		a := toApproval(rc)
		if rc.Status == approvals.StatusPending {
			pending = append(pending, a)
		} else if state != "pending" {
			decided = append(decided, a)
		}
	}
	sort.SliceStable(pending, func(i, j int) bool { return pending[i].ExpiresAt.Before(pending[j].ExpiresAt) })
	sort.SliceStable(decided, func(i, j int) bool { return decided[i].CreatedAt.After(decided[j].CreatedAt) })
	out := []Approval{}
	if state != "decided" {
		out = append(out, pending...)
	}
	out = append(out, decided...)
	listPage(w, r, out, true)
}

// GET /approvals/{approval_id}
func (s *Server) hGetApproval(w http.ResponseWriter, r *http.Request) {
	rec, err := s.appr.Get(r.Context(), r.PathValue("approval_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toApproval(rec))
}

// POST /approvals/{approval_id}/decide
func (s *Server) hDecideApproval(w http.ResponseWriter, r *http.Request) {
	var body DecideApprovalRequest
	if p := decode(r, &body, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	if body.Decision != "approve" && body.Decision != "deny" {
		writeProblem(w, r, invalidField("decision", "Decision must be approve or deny."))
		return
	}
	s.answeredHere.Store(r.PathValue("approval_id"), true)
	rec, err := s.appr.Decide(r.Context(), r.PathValue("approval_id"), approvals.Decision{
		Approve: body.Decision == "approve", By: s.o.Actor, Roles: []string{"owner"}, Reason: strings.TrimSpace(body.Reason),
		Presence: body.Confirmation.presence()})
	if err != nil {
		s.answeredHere.Delete(r.PathValue("approval_id"))
		s.fail(w, r, err)
		return
	}
	a := toApproval(rec)
	s.audit(r, "approval.decided", body.Decision+" "+rec.ID, map[string]any{"reason": body.Reason})
	verb := "Denied"
	if rec.Approved() {
		verb = "Approved"
	}
	s.bus.Publish(RuntimeEvent{Source: "approval", Kind: "approval.decided", ActorKind: "human", ActorName: s.o.Actor,
		Title: verb + ": " + a.Title, Subject: &SubjectRef{Type: "approval", ID: rec.ID, Label: a.Title}})
	// A recovery waiting for this approval continues now.
	if id, ok := rec.Data["recovery_id"].(string); ok && id != "" {
		s.afterRecoveryApproval(id, rec)
	}
	s.fixes.answered(rec) // so does a fix
	if p := s.desk.answered(r, rec); p != nil {
		writeProblem(w, r, p)
		return
	}
	writeJSON(w, http.StatusOK, a)
}

// watchApprovals expires due requests and announces new ones made by other
// processes (gateways, hooks), every two seconds.
func (s *Server) watchApprovals(ctx context.Context) {
	seen := map[string]bool{}
	first := true
	var open map[string]bool
	var looked time.Time
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		if n, err := s.appr.ExpireDue(ctx); err == nil && n > 0 {
			s.bus.Publish(RuntimeEvent{Source: "approval", Kind: "approval.decided", ActorKind: "system",
				Title: "An approval request timed out and was denied"})
		}
		now := time.Now()
		if recs, err := s.appr.List(ctx, approvals.Filter{Status: approvals.StatusPending, Limit: 1000}); err == nil {
			open = s.answeredElsewhere(ctx, open, looked, recs)
			looked = now
			for _, rc := range recs {
				if seen[rc.ID] {
					continue
				}
				seen[rc.ID] = true
				if first {
					continue // already waiting when the console started
				}
				a := toApproval(rc)
				kind := "approval.requested"
				if rc.Source == approvals.SourceGuard {
					kind = "guard.approval_requested"
				}
				ev := RuntimeEvent{Source: "approval", Kind: kind, ActorKind: a.RequestedBy.Kind, ActorName: a.RequestedBy.Name,
					Title: "Waiting for approval: " + a.Title, Subject: &SubjectRef{Type: "approval", ID: rc.ID, Label: a.Title}}
				if rc.Source == approvals.SourceGuard {
					ev.Source = "guard"
					ev.AgentID = rc.Who
				}
				s.bus.Publish(ev)
			}
		}
		first = false
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
