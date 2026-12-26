// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/dbproxy"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/rewind"
)

// place is one captured database or store. A recovery covers all of them.
type place struct {
	name, env string
	db        *rewind.Target
	store     *rewind.StoreCapture
	api       rewind.StoreConnector
}

// openPlaces opens every captured database and store (or one). lost names
// those that could not be opened, and why.
func (s *Server) openPlaces(ctx context.Context, only string) (local *rewind.Local, ps []*place, lost map[string]string, err error) {
	if local, err = rewind.OpenLocal(ctx, s.o.DB); err != nil {
		return nil, nil, nil, err
	}
	lost = map[string]string{}
	srcs, err := local.Sources(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	for _, src := range srcs {
		if only != "" && src.Name != only {
			continue
		}
		t, err := dbproxy.OpenSource(ctx, s.o.DB, src)
		if err != nil {
			s.logf("recovery: cannot open %s: %v", src.Name, redact.String(err.Error()))
			lost[src.Name] = "The database could not be opened."
			continue
		}
		ps = append(ps, &place{name: src.Name, env: src.Env, db: t})
	}
	stores, err := local.Stores(ctx)
	if err != nil {
		closePlaces(ps)
		return nil, nil, nil, err
	}
	for _, st := range stores {
		if only != "" && st.Name != only {
			continue
		}
		c, err := local.StoreCapture(ctx, st.Name)
		if err == nil {
			c.HTTP = &http.Client{Timeout: time.Minute}
			var conn rewind.StoreConnector
			if conn, err = c.Src.Connector(c.HTTP); err == nil {
				ps = append(ps, &place{name: st.Name, env: st.Env, store: c, api: conn})
				continue
			}
		}
		s.logf("recovery: cannot open %s: %v", st.Name, redact.String(err.Error()))
		lost[st.Name] = "The store's settings could not be read."
	}
	return local, ps, lost, nil
}

func closePlaces(ps []*place) {
	for _, p := range ps {
		if p.db != nil {
			p.db.Close()
		}
	}
}

func (p *place) sessions(ctx context.Context, since time.Time) ([]rewind.SessionSummary, error) {
	if p.db != nil {
		return p.db.Sessions(ctx, since)
	}
	return p.store.Sessions(ctx, since)
}

func (p *place) preview(ctx context.Context, sessions []string, res map[string]rewind.Resolution) (*rewind.Plan, error) {
	if p.db != nil {
		return p.db.Preview(ctx, sessions, rewind.PlanOptions{Resolutions: res})
	}
	if err := p.finishWrites(ctx); err != nil {
		return nil, err
	}
	return p.store.Preview(ctx, p.api, sessions, rewind.PlanOptions{Resolutions: res})
}

// finishWrites records changes of agents that were cut off before Kestiro
// could read their result.
func (p *place) finishWrites(ctx context.Context) error {
	_, _, err := p.store.FinishWrites(ctx, p.api, time.Now().Add(-5*time.Minute))
	return err
}

func (p *place) apply(ctx context.Context, sessions []string, o rewind.ApplyOptions) (*rewind.Recovery, error) {
	if p.db != nil {
		return p.db.Apply(ctx, sessions, o)
	}
	return p.store.Apply(ctx, p.api, sessions, o)
}

func (p *place) undo(ctx context.Context, id string, o rewind.UndoOptions) error {
	var err error
	if p.db != nil {
		_, err = p.db.Undo(ctx, id, o)
	} else {
		_, err = p.store.Undo(ctx, p.api, id, o)
	}
	return err
}

func (p *place) verify(ctx context.Context, id string) (*rewind.VerifyReport, error) {
	if p.db != nil {
		return p.db.VerifyRecovery(ctx, id)
	}
	return p.store.VerifyRecovery(ctx, p.api, id)
}

// status is what the database or store itself knows about a recovery; empty
// when it never began there.
func (p *place) status(ctx context.Context, id string) (rewind.Status, error) {
	var rec *rewind.Recovery
	var err error
	if p.db != nil {
		rec, err = p.db.Recovery(ctx, id)
	} else {
		rec, err = p.store.StoreRecovery(ctx, id)
	}
	if errors.Is(err, rewind.ErrRecoveryNotFound) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return rec.Status, nil
}

// idIn is the recovery's number in one database or store: a new one when an
// earlier try failed there.
func (st *recoveryState) idIn(ctx context.Context, id string, p *place) (string, error) {
	if st.IDs == nil {
		st.IDs = map[string]string{}
	}
	base := id + "-" + p.name
	for n := 1; ; n++ {
		x := base
		if n > 1 {
			x = fmt.Sprintf("%s-%d", base, n)
		}
		was, err := p.status(ctx, x)
		if err != nil {
			return "", err
		}
		if was != rewind.StatusFailed {
			st.IDs[p.name] = x
			return x, nil
		}
		if p.store != nil {
			if err := p.store.FinishReversing(ctx, p.api, x); err != nil {
				return "", err
			}
		}
	}
}

// runRecovery carries out an approved recovery, one database or store after
// the other. It stops at the first problem; what is finished stays, and the
// rest can be continued with the same approval while the plan still holds.
func (s *Server) runRecovery(ctx context.Context, rc *Recovery, st *recoveryState, by, approval string) error {
	local, ps, lost, err := s.openPlaces(ctx, "")
	if err != nil {
		return err
	}
	defer closePlaces(ps)
	open := map[string]*place{}
	for _, p := range ps {
		open[p.name] = p
	}
	if st.Applied == nil {
		st.Applied = map[string]string{}
	}
	st.Approval, st.ApprovedBy = approval, by
	var failed error
	for i, pl := range st.Plans {
		if st.Applied[pl.Source] != "" {
			continue
		}
		p := open[pl.Source]
		if p == nil {
			why := lost[pl.Source]
			if why == "" {
				why = "It is not recorded any more."
			}
			failed = fmt.Errorf("%s: %s", pl.Source, why)
		} else {
			id, err := st.idIn(ctx, rc.ID, p)
			var rec *rewind.Recovery
			if err == nil {
				s.saveRecovery(*rc, st) // so that a restart finds it
				rec, err = s.runIn(ctx, p, id, pl, rc.SessionIDs, st, by, approval)
			}
			if rec != nil {
				_ = local.RecordRecovery(context.WithoutCancel(ctx), rec)
				for _, n := range rec.Notes {
					rc.Notes = append(rc.Notes, pl.Source+": "+n)
				}
				if err == nil {
					st.Applied[pl.Source] = id
				}
			}
			if err != nil {
				msg := plainJobError(err)
				if rec != nil && rec.Status == rewind.StatusFailed && len(rec.Reasons) > 0 {
					msg = redact.String(strings.Join(rec.Reasons, " "))
				}
				failed = fmt.Errorf("%s: %s", pl.Source, msg)
				st.Stopped = rec != nil && rec.Status == rewind.StatusApplied || errors.Is(err, rewind.ErrReverseStopped)
			}
		}
		if failed != nil {
			rc.FailureReasons = []string{failed.Error()}
			var rest []string
			for _, r := range st.Plans[i+1:] {
				if st.Applied[r.Source] == "" {
					rest = append(rest, r.Source)
				}
			}
			if len(rest) > 0 {
				rc.FailureReasons = append(rc.FailureReasons, "Not started: "+strings.Join(rest, ", ")+".")
			}
			return failed
		}
	}
	return nil
}

func (s *Server) runIn(ctx context.Context, p *place, id string, pl *rewind.Plan, sessions []string, st *recoveryState, by, approval string) (*rewind.Recovery, error) {
	if p.store != nil {
		switch was, err := p.status(ctx, id); {
		case err != nil:
			return nil, err
		case was == rewind.StatusApplied: // stopped halfway: confirmed steps are not repeated
			return p.store.Resume(ctx, p.api, id, "")
		}
	}
	return p.apply(ctx, sessions, rewind.ApplyOptions{Digest: pl.Digest, ApprovedBy: by, ApprovalRef: approval, Resolutions: st.Choices[pl.Source], Env: p.env, RecoveryID: id})
}

// recoveryPlaces fills in where a recovery stands, for the console.
func recoveryPlaces(rc *Recovery, st *recoveryState) {
	rc.RecoveredIn = nil
	for _, pl := range st.Plans {
		if st.Applied[pl.Source] != "" {
			rc.RecoveredIn = append(rc.RecoveredIn, pl.Source)
		}
	}
	rc.CanContinue = rc.Status == "failed" && st.Approval != "" && !st.Undoing && (len(rc.RecoveredIn) > 0 || st.Stopped)
}

// settleRecoveries finds out what became of recoveries that were under way
// when Kestiro stopped.
func (s *Server) settleRecoveries(ctx context.Context) {
	all, err := recList[Recovery](ctx, s, "recovery")
	if err != nil {
		s.logf("recovery: %v", err)
		return
	}
	for _, rc := range all {
		switch rc.Status {
		case "building":
			rc.Status, rc.FailureReasons = "failed", []string{"Kestiro was stopped before the preview was ready. Nothing was changed; build a new preview."}
			if rc.PlanHash != "" { // the plan was only being read again
				rc.Status, rc.FailureReasons = "draft", []string{"Kestiro was stopped before the plan was checked again. Nothing was changed; apply it again."}
			}
			s.saveRecovery(rc, nil)
		case "applying", "undoing":
			_, st, err := s.loadRecovery(ctx, rc.ID)
			if err != nil {
				continue
			}
			s.settle(ctx, &rc, st)
			s.saveRecovery(rc, st)
		}
	}
}

func (s *Server) settle(ctx context.Context, rc *Recovery, st *recoveryState) {
	_, ps, lost, err := s.openPlaces(ctx, "")
	if err != nil {
		return
	}
	defer closePlaces(ps)
	undoing := rc.Status == "undoing"
	st.Applied, st.Stopped = map[string]string{}, false
	var unknown []string
	for n := range lost {
		if slices.ContainsFunc(st.Plans, func(p *rewind.Plan) bool { return p.Source == n }) {
			unknown = append(unknown, n)
		}
	}
	sort.Strings(unknown)
	for _, p := range ps {
		id := st.IDs[p.name]
		if id == "" {
			continue // it never got there
		}
		if !slices.ContainsFunc(st.Plans, func(x *rewind.Plan) bool { return x.Source == p.name }) {
			continue
		}
		switch was, err := p.status(ctx, id); {
		case err != nil:
			unknown = append(unknown, p.name)
		case was == rewind.StatusVerified || p.db != nil && was == rewind.StatusApplied:
			st.Applied[p.name] = id
		case was == rewind.StatusApplied:
			st.Stopped = true
		}
	}
	now := s.now()
	switch {
	case len(unknown) == 0 && !undoing && len(st.Applied) == len(st.Plans):
		rc.Status, rc.AppliedAt, rc.FailureReasons = "applied", &now, nil
	case len(unknown) == 0 && undoing && len(st.Applied) == 0:
		rc.Status, rc.UndoneAt, rc.FailureReasons = "undone", &now, nil
	default:
		rc.Status = "failed"
		rc.FailureReasons = []string{"Kestiro was stopped before this was finished."}
		if len(st.Applied) == 0 && !st.Stopped && len(unknown) == 0 {
			rc.FailureReasons = append(rc.FailureReasons, "Nothing was changed.")
		}
		if len(unknown) > 0 {
			rc.FailureReasons = append(rc.FailureReasons, "Kestiro could not look into "+strings.Join(unknown, ", ")+".")
		}
	}
	recoveryPlaces(rc, st)
}

// approvalText says what a person is asked to approve.
func approvalText(plans []*rewind.Plan, sessions []string) string {
	rows, back := 0, []string{}
	tables := map[string]bool{}
	for _, p := range plans {
		rows += p.Summary.RowsWritten
		for _, t := range p.Schema {
			if t.Write {
				back = append(back, rewind.TableName(t.Table))
				rows += int(t.RowsBack)
			}
		}
		for _, st := range p.Steps {
			if st.Write {
				tables[rewind.TableName(st.Table)] = true
			}
		}
		for _, b := range p.Bulk {
			tables[rewind.TableName(b.Table)] = true
		}
	}
	var parts []string
	if len(back) > 0 {
		parts = append(parts, "bring back "+someOf(back))
	}
	names := make([]string, 0, len(tables))
	for t := range tables {
		names = append(names, t)
	}
	sort.Strings(names)
	what := fmt.Sprintf("write %d rows", rows)
	if rows == 1 {
		what = "write 1 row"
	}
	if len(names) > 0 {
		what += " in " + someOf(names)
	}
	parts = append(parts, what)
	return fmt.Sprintf("Undo what %s changed: %s", strings.Join(sessions, ", "), strings.Join(parts, ", "))
}

func someOf(names []string) string {
	if len(names) > 4 {
		return fmt.Sprintf("%s and %d more", strings.Join(names[:3], ", "), len(names)-3)
	}
	return strings.Join(names, ", ")
}
