// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
)

// Requests are also answered outside this console: on a phone, in Kestiro
// Cloud or with the CLI. This announces those answers here, and a recovery
// that waited for one goes on.

// answeredElsewhere compares the requests that were open at the last look
// (looked) with the ones that still are, and returns the new list of open
// ones. A request that came and was answered between two looks is in that
// list too, as false: it was announced and needs nothing more.
func (s *Server) answeredElsewhere(ctx context.Context, open map[string]bool, looked time.Time, pending []approvals.Record) map[string]bool {
	now := make(map[string]bool, len(pending))
	for _, r := range pending {
		now[r.ID] = true
	}
	if open == nil {
		s.settledWhileClosed(ctx)
		return now
	}
	for id, waiting := range open {
		if !waiting || now[id] {
			continue
		}
		rec, err := s.appr.Get(ctx, id)
		if err != nil {
			now[id] = true // look again
			continue
		}
		s.answerArrived(ctx, rec)
	}
	recent, err := s.appr.List(ctx, approvals.Filter{Limit: 200}) // newest first
	if err != nil {
		s.logf("Recent approval requests could not be read: %v", err)
		return now
	}
	for _, rec := range recent {
		if rec.CreatedAt.Before(looked.Add(-time.Second)) {
			break
		}
		if now[rec.ID] || rec.Status == approvals.StatusPending {
			continue
		}
		if _, known := open[rec.ID]; !known {
			s.answerArrived(ctx, rec)
		}
		now[rec.ID] = false
	}
	return now
}

// answerArrived announces an answer that was not given in this console, and
// goes on with what waited for it.
func (s *Server) answerArrived(ctx context.Context, rec approvals.Record) {
	if _, here := s.answeredHere.LoadAndDelete(rec.ID); here {
		return // hDecideApproval did all of this
	}
	if rec.Status != approvals.StatusApproved && rec.Status != approvals.StatusDenied {
		return // timed out or withdrawn; expiry is announced on its own
	}
	a, verb := toApproval(rec), "Denied"
	if rec.Status == approvals.StatusApproved {
		verb = "Approved"
	}
	s.bus.Publish(RuntimeEvent{Source: "approval", Kind: "approval.decided", ActorKind: "human", ActorName: rec.DecidedBy,
		Title: verb + ": " + a.Title, Subject: &SubjectRef{Type: "approval", ID: rec.ID, Label: a.Title}})
	s.continueRecovery(ctx, rec)
}

// settledWhileClosed goes on with recoveries whose answer came while no
// console was open. An approval that is too old is refused when it is used.
func (s *Server) settledWhileClosed(ctx context.Context) {
	recs, err := s.appr.List(ctx, approvals.Filter{Source: approvals.SourceRecovery, Limit: 50})
	if err != nil {
		s.logf("Recoveries that wait for an answer could not be read: %v", err)
		return
	}
	for _, r := range recs {
		if r.Status == approvals.StatusDenied || r.Status == approvals.StatusApproved && r.ConsumedAt == nil {
			s.continueRecovery(ctx, r)
		}
	}
}

func (s *Server) continueRecovery(ctx context.Context, rec approvals.Record) {
	id, _ := rec.Data["recovery_id"].(string)
	if id == "" {
		return
	}
	// Another console may have gone on with it already.
	if rc, _, err := s.loadRecovery(ctx, id); err != nil || rc.Status != "waiting_for_approval" {
		return
	}
	s.afterRecoveryApproval(id, rec)
}
