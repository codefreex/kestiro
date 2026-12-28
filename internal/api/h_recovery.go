// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/autonomy"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/rewind"
)

// recoveryState is what the API keeps per recovery besides the Recovery
// document: the plans, the row choices, and the ids of what was applied.
type recoveryState struct {
	Plans []*rewind.Plan `json:"plans"`
	// Choices are the person's answers, per database or store.
	Choices map[string]map[string]rewind.Resolution `json:"choices,omitempty"`
	IDs     map[string]string                       `json:"ids,omitempty"`     // source -> the recovery's number there
	Applied map[string]string                       `json:"applied,omitempty"` // the same, where it is finished and not undone
	Envs    map[string]string                       `json:"envs,omitempty"`
	Errors  map[string]string                       `json:"errors,omitempty"`
	// Approval is the approval the recovery ran under.
	Approval   string `json:"approval,omitempty"`
	ApprovedBy string `json:"approved_by,omitempty"`
	Stopped    bool   `json:"stopped,omitempty"` // a store stopped answering halfway
	Undoing    bool   `json:"undoing,omitempty"` // somebody asked to undo it
}

// startRecoveryUpkeep removes old change history on schedule while the
// console runs (REC-015).
func (s *Server) startRecoveryUpkeep(ctx context.Context) {
	local, err := rewind.OpenLocal(ctx, s.o.DB)
	if err != nil {
		s.logf("recovery: old change history is not removed on schedule: %v", err)
		return
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.settleRecoveries(ctx)
		(&rewind.Janitor{Local: local, OnErr: func(name string, err error) {
			s.logf("recovery: change history %s: %v", name, err)
		}}).Run(ctx)
	}()
}

// ---------------------------------------------------------------- sources

func (s *Server) dbSource(ctx context.Context, src rewind.Source) CaptureSource {
	cs := CaptureSource{ID: src.Name, Kind: string(src.Engine), Name: src.Name, Status: "not_ready", Checks: []SourceCheck{}}
	t, err := rewind.Open(ctx, src.Engine, src.DSN, src.Name)
	if err != nil {
		cs.Status = "error"
		msg := "Kestiro could not open this database."
		if src.Engine == rewind.SQLite { // the person has to know which file is missing
			msg += " " + redact.String(err.Error())
		}
		cs.Checks = append(cs.Checks, SourceCheck{Name: "Connection", OK: false, Message: msg})
		return cs
	}
	defer t.Close()
	h, err := t.Health(ctx)
	if err != nil {
		cs.Status = "not_ready"
		msg := "Change history is not set up."
		if errors.Is(err, rewind.ErrNotCaptured) {
			msg = "Change history is not set up on this database."
		}
		cs.Checks = append(cs.Checks, SourceCheck{Name: "Change history", OK: false, Message: msg, FixCommand: "kestiro recover capture --name " + src.Name})
		return cs
	}
	cs.RetentionDays = int(h.Retention / (24 * time.Hour))
	cs.Method, cs.MethodNote = h.Method.Label(), h.MethodNote
	cs.OldestChangeAt = h.Oldest
	cs.Checks = append(cs.Checks, SourceCheck{Name: "Connection", OK: true})
	rec := 0
	for _, tb := range h.Tables {
		if tb.Recording {
			rec++
		}
	}
	cs.Checks = append(cs.Checks, SourceCheck{Name: "Tables recorded", OK: rec > 0, Message: fmt.Sprintf("%d of %d tables record changes.", rec, len(h.Tables))})
	for _, p := range h.Problems {
		cs.Checks = append(cs.Checks, SourceCheck{Name: "Check", OK: false, Message: p})
	}
	if h.OK() {
		cs.Status = "capturing"
	}
	s.recentChanges(ctx, &place{db: t}, &cs)
	return cs
}

func (s *Server) recentChanges(ctx context.Context, p *place, cs *CaptureSource) {
	ss, err := p.sessions(ctx, s.now().Add(-24*time.Hour))
	if err != nil {
		return
	}
	n := 0
	var last time.Time
	for _, x := range ss {
		n += int(x.Changes)
		if x.Last.After(last) {
			last = x.Last
		}
	}
	cs.Changes24h = ptr(n)
	cs.LastChangeAt = timePtr(last)
}

func (s *Server) captureSources(ctx context.Context) ([]CaptureSource, error) {
	local, err := rewind.OpenLocal(ctx, s.o.DB)
	if err != nil {
		return nil, err
	}
	out := []CaptureSource{}
	srcs, err := local.Sources(ctx)
	if err != nil {
		return nil, err
	}
	for _, src := range srcs {
		out = append(out, s.dbSource(ctx, src))
	}
	stores, err := local.Stores(ctx)
	if err != nil {
		return nil, err
	}
	for _, st := range stores {
		cs := CaptureSource{ID: st.Name, Kind: string(st.Kind), Name: st.Name, Status: "capturing", RetentionDays: st.RetentionDays,
			Checks: []SourceCheck{{Name: "Store", OK: true, Message: st.Kind.Label() + " at " + st.URL}}}
		if st.WebhookSecret != "" {
			cs.Method, cs.MethodNote = "Store messages and snapshots", "Changes agents make through Kestiro are recorded at once, everyone else's when the store reports them."
		} else {
			cs.Method, cs.MethodNote = "Snapshots", "Changes agents make through Kestiro are recorded at once, everyone else's at the next snapshot."
		}
		if c, err := local.StoreCapture(ctx, st.Name); err == nil {
			s.recentChanges(ctx, &place{store: c}, &cs)
		}
		out = append(out, cs)
	}
	cleaned, err := local.Cleanups(ctx)
	if err != nil {
		return nil, err
	}
	for i := range out {
		for _, c := range cleaned {
			if c.Name != out[i].Name || (c.Kind == rewind.CleanupStore) != (out[i].Kind == string(rewind.StoreWooCommerce) || out[i].Kind == string(rewind.StoreShopify)) {
				continue
			}
			out[i].CleanedAt, out[i].NextCleanupAt = c.CleanedAt, c.NextAt
			if c.Problem != "" {
				out[i].Checks = append(out[i].Checks, SourceCheck{Name: "Removing old history", OK: false, Message: c.Problem})
			}
		}
	}
	return out, nil
}

// GET /recovery/sources
func (s *Server) hListSources(w http.ResponseWriter, r *http.Request) {
	out, err := s.captureSources(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, ItemList[CaptureSource]{Items: out})
}

// POST /recovery/sources/{source_id}/check
func (s *Server) hCheckSource(w http.ResponseWriter, r *http.Request) {
	all, err := s.captureSources(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	for _, cs := range all {
		if cs.ID == r.PathValue("source_id") {
			s.audit(r, "recovery.source_checked", "Checked "+cs.Name, nil)
			writeJSON(w, http.StatusOK, cs)
			return
		}
	}
	writeProblem(w, r, problemf("not_found", "There is no captured database or store with that name."))
}

// ---------------------------------------------------------------- sessions

// GET /recovery/sessions
func (s *Server) hListRecoverySessions(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	_, ps, _, err := s.openPlaces(r.Context(), q.Get("source"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	defer closePlaces(ps)
	mine, err := recList[Recovery](r.Context(), s, "recovery")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	by := map[string]*RecoverySession{}
	left := map[string]int{} // changes no recovery put back
	var order []string
	for _, p := range ps {
		ss, err := p.sessions(r.Context(), s.now().Add(-90*24*time.Hour))
		if err != nil {
			continue // not captured yet: nothing to list
		}
		for _, x := range ss {
			if x.Actor != rewind.ActorAgent {
				continue
			}
			rs, ok := by[x.SessionID]
			if !ok {
				rs = &RecoverySession{SessionID: x.SessionID, StartedAt: x.First.UTC(), EndedAt: timePtr(x.Last), Sources: []string{}}
				by[x.SessionID] = rs
				order = append(order, x.SessionID)
			}
			switch {
			case x.RecoveryID == "":
				left[x.SessionID] += int(x.Changes) + x.Schema
			case !x.Unfinished:
				left[x.SessionID] += int(x.NewChanges)
			}
			if x.RecoveryID != "" {
				rs.Recovered = true
				for _, rc := range mine {
					if strings.HasPrefix(x.RecoveryID, rc.ID+"-") {
						rs.RecoveryID = rc.ID
					}
				}
			}
			rs.Changes += int(x.Changes)
			rs.Sources = append(rs.Sources, x.Source)
			for tb := range x.Tables {
				rs.Tables = append(rs.Tables, tb)
			}
			if x.First.Before(rs.StartedAt) {
				rs.StartedAt = x.First.UTC()
			}
			if x.Last.After(*rs.EndedAt) {
				rs.EndedAt = timePtr(x.Last)
			}
		}
	}
	agent := q.Get("agent")
	out := []RecoverySession{}
	for _, id := range order {
		rs := by[id]
		if rs.Recovered {
			rs.NewChanges = left[id]
		}
		sort.Strings(rs.Tables)
		rs.AgentName = "Agent session"
		if gs, err := s.rec.Session(r.Context(), id); err == nil && gs.Agent != "" {
			rs.AgentName, rs.AgentID = gs.Agent, gs.Agent
		}
		if agent != "" && rs.AgentID != agent && rs.AgentName != agent {
			continue
		}
		out = append(out, *rs)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].EndedAt.After(*out[j].EndedAt) })
	listPage(w, r, out, true)
}

// ---------------------------------------------------------------- recoveries

func fingerprint(plans []*rewind.Plan) string {
	parts := make([]string, 0, len(plans))
	for _, p := range plans {
		parts = append(parts, p.Source+"="+p.Digest)
	}
	sort.Strings(parts)
	h := sha256.Sum256([]byte(strings.Join(parts, ";")))
	return hex.EncodeToString(h[:])
}

// needsLook is true for rows that stay as they are and that a person should
// know about.
func needsLook(st rewind.Step) bool {
	return st.Kind == rewind.StepKeep && (st.Blocking || len(st.Flags) > 0) || st.Blocking
}

func totalsOf(plans []*rewind.Plan) RecoveryTotals {
	var t RecoveryTotals
	for _, p := range plans {
		t.Restore += p.Summary.Restore
		t.Merge += p.Summary.Merge
		t.Conflict += p.Summary.Conflicts
		t.Delete += p.Summary.Deletes
		t.Void += p.Summary.Voids
		t.Reinsert += p.Summary.Reinserts
		for _, st := range p.Schema {
			if st.Write {
				t.Tables++
				t.Reinsert += int(st.RowsBack)
			}
		}
		for _, st := range p.Steps {
			if st.Kind == rewind.StepKeep && needsLook(st) {
				t.Keep++
			}
		}
	}
	return t
}

// saveRecovery stores the state before the document, so a reader that sees
// the new status also sees what it refers to.
func (s *Server) saveRecovery(rc Recovery, st *recoveryState) {
	ctx := context.Background()
	if st != nil {
		_ = s.recPut(ctx, "recovery_state", rc.ID, rc.CreatedAt, st)
	}
	_ = s.recPut(ctx, "recovery", rc.ID, rc.CreatedAt, rc)
}

func (s *Server) loadRecovery(ctx context.Context, id string) (*Recovery, *recoveryState, error) {
	var rc Recovery
	ok, err := s.recGet(ctx, "recovery", id, &rc)
	if err != nil {
		return nil, nil, err
	}
	if !ok {
		return nil, nil, problemf("not_found", "There is no such recovery.")
	}
	var st recoveryState
	_, _ = s.recGet(ctx, "recovery_state", id, &st)
	// A pending approval that expired means the recovery goes back to draft.
	if rc.Status == "waiting_for_approval" && rc.ApprovalID != "" {
		if a, err := s.appr.Get(ctx, rc.ApprovalID); err == nil && a.Final() && !a.Approved() {
			rc.Status = "draft"
			rc.FailureReasons = []string{"The approval was not given (" + string(a.Status) + "). Ask again to apply."}
			rc.ApprovalID = ""
			s.saveRecovery(rc, nil)
		}
	}
	return &rc, &st, nil
}

// GET /recoveries
func (s *Server) hListRecoveries(w http.ResponseWriter, r *http.Request) {
	want := r.URL.Query().Get("status")
	all, err := recList[Recovery](r.Context(), s, "recovery")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := []Recovery{}
	for _, rc := range all {
		if want == "" || rc.Status == want {
			out = append(out, rc)
		}
	}
	listPage(w, r, out, true)
}

// POST /recoveries
func (s *Server) hCreateRecovery(w http.ResponseWriter, r *http.Request) {
	var body struct {
		SessionIDs []string `json:"session_ids"`
		IncidentID string   `json:"incident_id"`
	}
	if p := decode(r, &body, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	var sessions []string
	for _, x := range body.SessionIDs {
		if x = strings.TrimSpace(x); x != "" {
			sessions = append(sessions, x)
		}
	}
	if len(sessions) == 0 {
		writeProblem(w, r, invalidField("session_ids", "Choose at least one agent session."))
		return
	}
	now := s.now()
	rc := Recovery{ID: core.NewID("rcv"), IncidentID: strings.TrimSpace(body.IncidentID), SessionIDs: sessions, Status: "building", CreatedAt: now}
	s.saveRecovery(rc, &recoveryState{})
	subj := &SubjectRef{Type: "recovery", ID: rc.ID, Label: "Recovery " + rc.ID}
	work := rc
	s.jobs.start("recovery", subj, func(ctx context.Context, progress func(float64)) error {
		rc := work
		st := &recoveryState{}
		err := s.buildPreview(ctx, &rc, st, nil)
		if err != nil {
			rc.Status = "failed"
			rc.FailureReasons = []string{plainJobError(err)}
		} else {
			rc.Status = "draft"
		}
		s.saveRecovery(rc, st)
		title := "The recovery preview is ready"
		if err != nil {
			title = "The recovery preview could not be built"
		}
		s.bus.Publish(RuntimeEvent{Source: "recovery", Kind: "recovery.preview_ready", ActorKind: "kestiro", ActorName: "Kestiro", Title: title, Subject: subj})
		return err
	}, nil)
	s.audit(r, "recovery.created", "Started a recovery for "+strings.Join(sessions, ", "), nil)
	writeJSON(w, http.StatusAccepted, rc)
}

// buildPreview plans the recovery over every captured database and store.
func (s *Server) buildPreview(ctx context.Context, rc *Recovery, st *recoveryState, res map[string]map[string]rewind.Resolution) error {
	_, ps, lost, err := s.openPlaces(ctx, "")
	if err != nil {
		return err
	}
	defer closePlaces(ps)
	if len(ps) == 0 && len(lost) == 0 {
		return problemf("conflict", "No database or store has change history yet. Start with kestiro recover capture or kestiro recover store add.")
	}
	next := recoveryState{Choices: res, Envs: map[string]string{}, Errors: lost}
	for _, p := range ps {
		next.Envs[p.name] = p.env
		pl, err := p.preview(ctx, rc.SessionIDs, res[p.name])
		switch {
		case errors.Is(err, rewind.ErrNoChanges):
		case err != nil:
			next.Errors[p.name] = plainJobError(err)
		default:
			next.Plans = append(next.Plans, pl)
		}
	}
	var notes []string
	for src, e := range next.Errors {
		notes = append(notes, src+" is not part of this recovery: "+e)
	}
	sort.Strings(notes)
	if len(next.Plans) == 0 {
		if len(notes) == 0 {
			return problemf("conflict", "There are no recorded changes for these sessions.")
		}
		return problemf("conflict", "There is nothing to preview. %s", strings.Join(notes, " "))
	}
	if len(next.Plans) > 1 {
		notes = append(notes, fmt.Sprintf("These sessions changed %d places. Each is recovered on its own, one after another. If one fails, the ones before it stay recovered, and you can continue or undo them.", len(next.Plans)))
	}
	*st = next
	rc.Notes = notes
	rc.PlanHash = fingerprint(next.Plans)
	tot := totalsOf(next.Plans)
	rc.Totals = &tot
	rc.FailureReasons = nil
	return nil
}

// GET /recoveries/{recovery_id}
func (s *Server) hGetRecovery(w http.ResponseWriter, r *http.Request) {
	rc, _, err := s.loadRecovery(r.Context(), r.PathValue("recovery_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, rc)
}

func rowMap(r rewind.Row) map[string]any {
	if r == nil {
		return nil
	}
	return map[string]any(r)
}

// maxMoneyTasks is how many payments to look at by hand a preview lists.
const maxMoneyTasks = 200

// GET /recoveries/{recovery_id}/preview
func (s *Server) hRecoveryPreview(w http.ResponseWriter, r *http.Request) {
	rc, st, err := s.loadRecovery(r.Context(), r.PathValue("recovery_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if rc.Status == "building" {
		writeProblem(w, r, problemf("conflict", "The preview is still being built."))
		return
	}
	if len(st.Plans) == 0 {
		writeProblem(w, r, problemf("conflict", "This recovery has no preview. %s", strings.Join(rc.FailureReasons, " ")))
		return
	}
	action := r.URL.Query().Get("action")
	switch action {
	case "", "restore", "merge", "conflict", "delete", "void", "reinsert", "keep":
	default:
		writeProblem(w, r, invalidField("action", "That is not a recovery action."))
		return
	}
	off, lim, p := pageParams(r)
	if p != nil {
		writeProblem(w, r, p)
		return
	}
	out := RecoveryPreview{RecoveryID: rc.ID, PlanHash: rc.PlanHash, Totals: totalsOf(st.Plans), Operations: []RecoveryOperation{},
		Impact: RecoveryImpact{Money: []MoneyImpactOut{}}}
	var ops []RecoveryOperation
	for i, pl := range st.Plans {
		if pl.GeneratedAt.After(out.GeneratedAt) {
			out.GeneratedAt = pl.GeneratedAt.UTC()
		}
		out.Impact.Rows += pl.Summary.RowsTouched
		out.Impact.Customers += pl.Impact.Customers
		out.Impact.Orders += pl.Impact.Orders
		for _, m := range pl.Impact.Money {
			if m.ChangedMinor == 0 {
				continue
			}
			dir := ""
			// Only paid records whose amount changes leave something to
			// refund or charge; other amounts just go back.
			due := slices.ContainsFunc(pl.OwnerTasks, func(t rewind.OwnerTask) bool { return t.Kind == "refund_or_charge" && t.Currency == m.Currency })
			switch {
			case due && m.NetMinor < 0:
				dir = "refund"
			case due && m.NetMinor > 0:
				dir = "charge"
			}
			out.Impact.Money = append(out.Impact.Money, MoneyImpactOut{AmountMinor: m.ChangedMinor, Currency: m.Currency, Direction: dir})
		}
		for _, t := range pl.OwnerTasks {
			if out.MoneyTotal++; out.MoneyTotal > maxMoneyTasks {
				continue
			}
			out.MoneyTasks = append(out.MoneyTasks, MoneyTask{Amount: Money{AmountMinor: t.AmountMinor, Currency: t.Currency}, Customer: t.Customer, Order: t.Ref, Reason: t.Text})
		}
		for _, n := range append(append([]string(nil), pl.Warnings...), pl.CannotUndo...) {
			out.Notes = append(out.Notes, RecoveryNote{Source: pl.Source, Text: n})
		}
		for j, t := range pl.Schema {
			if t.Blocking {
				out.Undecided++
			}
			out.Tables = append(out.Tables, tableChange(pl, t, planSeq(st.Plans, i, j, true)))
			if t.Write {
				out.Impact.Rows += int(t.RowsBack)
			}
		}
		for _, b := range pl.Bulk {
			if action == "" || action == string(b.Kind) {
				out.Groups = append(out.Groups, rowGroup(pl, b))
			}
		}
		for j, stp := range pl.Steps {
			if stp.Kind == rewind.StepKeep && !needsLook(stp) {
				continue
			}
			if stp.Blocking {
				out.Undecided++
			}
			op := operation(pl.Source, stp, planSeq(st.Plans, i, j, false))
			if action == "" || op.Action == action {
				ops = append(ops, op)
			}
		}
	}
	// What somebody has to decide comes first.
	sort.SliceStable(ops, func(i, j int) bool { return ops[i].NeedsChoice && !ops[j].NeedsChoice })
	pg := paginate(ops, off, lim, false)
	out.Operations, out.NextCursor = pg.Items, pg.NextCursor
	if out.GeneratedAt.IsZero() {
		out.GeneratedAt = rc.CreatedAt
	}
	writeJSON(w, http.StatusOK, out)
}

// planSeq numbers the tables and rows of all plans of a recovery, so that a
// choice names exactly one of them. The tables of a plan come first.
func planSeq(plans []*rewind.Plan, plan, at int, table bool) int {
	n := 1
	for _, p := range plans[:plan] {
		n += len(p.Schema) + len(p.Steps)
	}
	if !table {
		n += len(plans[plan].Schema)
	}
	return n + at
}

// choiceFor finds what a number (and a field, for a row with several
// conflicts) names, and what "leave it as it is" means there.
func choiceFor(plans []*rewind.Plan, seq int, field string) (source, ref string, keep rewind.Resolution, ok bool) {
	n := seq - 1
	for _, p := range plans {
		if n < 0 {
			break
		}
		if n < len(p.Schema) {
			return p.Source, p.Schema[n].Ref, rewind.ResolveSkip, true
		}
		if n -= len(p.Schema); n < len(p.Steps) {
			stp := p.Steps[n]
			if needsLook(stp) {
				return p.Source, stp.Ref, rewind.ResolveSkip, true
			}
			for _, f := range stp.Fields {
				if f.Later && f.Field == field {
					return p.Source, rewind.FieldChoice(stp.Ref, field), rewind.ResolveKeep, true
				}
			}
			return p.Source, stp.Ref, rewind.ResolveKeep, field == ""
		}
		n -= len(p.Steps)
	}
	return "", "", "", false
}

// leaveBlocked adds "leave it" for everything that blocks the plans, and
// reports whether there was anything new.
func leaveBlocked(plans []*rewind.Plan, res map[string]map[string]rewind.Resolution) bool {
	more := false
	leave := func(src, ref string) {
		if res[src] == nil {
			res[src] = map[string]rewind.Resolution{}
		}
		if res[src][ref] != rewind.ResolveSkip {
			res[src][ref], more = rewind.ResolveSkip, true
		}
	}
	for _, p := range plans {
		for _, t := range p.Schema {
			if t.Blocking {
				leave(p.Source, t.Ref)
			}
		}
		for _, stp := range p.Steps {
			if stp.Blocking {
				leave(p.Source, stp.Ref)
			}
		}
	}
	return more
}

func operation(source string, stp rewind.Step, seq int) RecoveryOperation {
	op := RecoveryOperation{Seq: seq, Action: string(stp.Kind), Source: source, Table: rewind.TableName(stp.Table), PK: rowMap(stp.Key),
		Before: rowMap(stp.Original), Current: rowMap(stp.Current), Target: rowMap(stp.Result), Note: stp.Note, NeedsChoice: stp.Blocking}
	if op.PK == nil {
		op.PK = map[string]any{}
	}
	for _, f := range stp.Flags {
		switch f {
		case rewind.FlagInsertedThenChanged, rewind.FlagDeletedLater, rewind.FlagRecreatedLater:
			op.CanGoBack = stp.Kind == rewind.StepKeep && !stp.Blocking
		}
	}
	for _, f := range stp.Fields {
		switch {
		case f.Later && stp.Kind == rewind.StepConflict:
			keep := "current"
			if f.Choice == "original" || f.Choice == "restore" {
				keep = "original"
			}
			op.Conflicts = append(op.Conflicts, RecoveryConflict{Field: f.Field, Original: f.Original, AgentValue: f.Agent, LaterValue: f.Current, DefaultKeep: keep})
		case f.Later:
			op.HumanEditsKept = append(op.HumanEditsKept, f.Field)
		default:
			op.FieldsRestored = append(op.FieldsRestored, f.Field)
		}
	}
	return op
}

func tableChange(pl *rewind.Plan, t rewind.SchemaStep, seq int) RecoveryTable {
	return RecoveryTable{Seq: seq, Source: pl.Source, Table: rewind.TableName(t.Table), Action: string(t.Kind), Title: t.Kind.Label(), Cause: t.Cause, Statement: redact.String(t.Statement),
		At: t.At.UTC(), Steps: append([]string{}, t.Actions...), Kept: t.Kept, RowsBack: t.RowsBack, Note: t.Note,
		NeedsChoice: t.Blocking, CanGoBack: t.OffersOriginal(), Chosen: string(t.Resolution)}
}

func rowGroup(pl *rewind.Plan, b rewind.BulkPart) RecoveryRowGroup {
	g := RecoveryRowGroup{Source: pl.Source, Table: rewind.TableName(b.Table), Action: string(b.Kind), Rows: b.Rows, Note: b.Note, Fields: []RecoveryFieldCount{}, Sample: []RecoveryOperation{}}
	for f, n := range b.Fields {
		g.Fields = append(g.Fields, RecoveryFieldCount{Field: f, Rows: n})
	}
	sort.Slice(g.Fields, func(i, j int) bool {
		if g.Fields[i].Rows != g.Fields[j].Rows {
			return g.Fields[i].Rows > g.Fields[j].Rows
		}
		return g.Fields[i].Field < g.Fields[j].Field
	})
	for i, stp := range b.Sample {
		g.Sample = append(g.Sample, operation(pl.Source, stp, -i-1))
	}
	return g
}

// POST /recoveries/{recovery_id}/apply
//
// Every recovery needs a person's approval (PRD 16 human gate). This asks
// for it; the recovery is applied when the approval is given, in one
// transaction per database, and verified.
func (s *Server) hApplyRecovery(w http.ResponseWriter, r *http.Request) {
	var body ApplyRecoveryRequest
	if p := decode(r, &body, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	rc, st, err := s.loadRecovery(r.Context(), r.PathValue("recovery_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if rc.Status != "draft" {
		writeProblem(w, r, problemf("conflict", "Only a recovery whose preview is ready can be applied."))
		return
	}
	if strings.TrimSpace(body.PlanHash) == "" {
		writeProblem(w, r, invalidField("plan_hash", "Send the plan you reviewed."))
		return
	}
	if body.PlanHash != rc.PlanHash {
		writeProblem(w, r, problemf("plan_changed", "The plan changed since you reviewed it. Review the new preview."))
		return
	}
	// The rest outlives the request: reading a large history again takes
	// longer than a browser waits.
	req := r.WithContext(context.WithoutCancel(r.Context()))
	if len(body.ConflictChoices) == 0 && !body.LeaveBlocked {
		if p := s.askToApply(req.Context(), req, rc, st); p != nil {
			writeProblem(w, r, p)
			return
		}
		writeJSON(w, http.StatusAccepted, rc)
		return
	}
	rc.Status, rc.FailureReasons = "building", nil
	s.saveRecovery(*rc, nil)
	done := make(chan *Problem, 1)
	subj := &SubjectRef{Type: "recovery", ID: rc.ID, Label: "Recovery " + rc.ID}
	work := *rc
	s.jobs.start("recovery", subj, func(jctx context.Context, progress func(float64)) error {
		rc := work
		p := s.chooseAndAsk(jctx, req, &rc, st, body)
		if p != nil {
			rc.Status, rc.FailureReasons = "draft", []string{p.Detail}
			s.saveRecovery(rc, nil)
			s.bus.Publish(RuntimeEvent{Source: "recovery", Kind: "recovery.preview_ready", ActorKind: "kestiro", ActorName: "Kestiro", Title: "The recovery needs another look", Subject: subj})
		}
		done <- p
		if p != nil {
			return p
		}
		return nil
	}, nil)
	if recoveryWait <= 0 {
		writeJSON(w, http.StatusAccepted, rc)
		return
	}
	wait := time.NewTimer(recoveryWait)
	defer wait.Stop()
	select {
	case p := <-done:
		if p != nil {
			writeProblem(w, r, p)
			return
		}
		now, _, err := s.loadRecovery(req.Context(), rc.ID)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		writeJSON(w, http.StatusAccepted, now)
	case <-wait.C:
		writeJSON(w, http.StatusAccepted, rc)
	}
}

// recoveryWait is how long a request waits for a plan before it answers that
// the work goes on; 0 answers at once.
var recoveryWait = 8 * time.Second

// chooseAndAsk rebuilds the plan with a person's choices, so the approval
// binds the exact writes, and asks for that approval.
func (s *Server) chooseAndAsk(ctx context.Context, r *http.Request, rc *Recovery, st *recoveryState, body ApplyRecoveryRequest) *Problem {
	ctx, cancel := context.WithTimeout(ctx, time.Hour)
	defer cancel()
	// The choices belong to what was reviewed. If the data moved on since
	// then, the new preview has to be looked at first.
	if err := s.buildPreview(ctx, rc, st, st.Choices); err != nil {
		return s.toProblem(r, err)
	}
	if rc.PlanHash != body.PlanHash {
		s.saveRecovery(*rc, st)
		return problemf("plan_changed", "The data changed since you reviewed the plan. Review the new preview.")
	}
	res := map[string]map[string]rewind.Resolution{}
	for src, m := range st.Choices {
		res[src] = map[string]rewind.Resolution{}
		for k, v := range m {
			res[src][k] = v
		}
	}
	for _, c := range body.ConflictChoices {
		src, ref, keep, ok := choiceFor(st.Plans, c.Seq, c.Field)
		if !ok {
			return invalidField("conflict_choices", fmt.Sprintf("There is no row %d in this plan.", c.Seq))
		}
		if res[src] == nil {
			res[src] = map[string]rewind.Resolution{}
		}
		switch c.Keep {
		case "current":
			res[src][ref] = keep
		case "original":
			res[src][ref] = rewind.ResolveOriginal
		default:
			return invalidField("conflict_choices", "Keep must be current or original.")
		}
	}
	if err := s.buildPreview(ctx, rc, st, res); err != nil {
		return s.toProblem(r, err)
	}
	// Leaving a row can leave rows without what they refer to, so this
	// repeats until nothing is undecided. Every round decides more.
	for body.LeaveBlocked && leaveBlocked(st.Plans, res) {
		if err := s.buildPreview(ctx, rc, st, res); err != nil {
			return s.toProblem(r, err)
		}
	}
	return s.askToApply(ctx, r, rc, st)
}

// askToApply asks for the approval of a plan without open questions.
func (s *Server) askToApply(ctx context.Context, r *http.Request, rc *Recovery, st *recoveryState) *Problem {
	for _, p := range st.Plans {
		if p.Blocked {
			s.saveRecovery(*rc, st) // the choices made so far are kept
			return problemf("conflict", "Nothing can be written until these are decided: %s", strings.Join(p.BlockReasons, "; "))
		}
	}
	var srcs []string
	gate := false
	for _, p := range st.Plans {
		srcs = append(srcs, p.Source)
		if rewind.IsGate(rewind.ApprovalDecision(p, autonomy.Config{}, st.Envs[p.Source])) {
			gate = true
		}
	}
	// The plan is stored before anybody can approve it.
	s.saveRecovery(*rc, st)
	rec, err := s.appr.Request(ctx, approvals.Request{
		Source: approvals.SourceRecovery, Kind: "recovery",
		What:   approvalText(st.Plans, rc.SessionIDs),
		Target: strings.Join(srcs, ", "), Who: "Kestiro recovery", Undo: "Undo the recovery from its page during the undo window",
		Gate: gate, Digest: rc.PlanHash, Data: map[string]any{"recovery_id": rc.ID, "sessions": rc.SessionIDs},
	})
	if err != nil {
		return s.toProblem(r, err)
	}
	rc.Status, rc.ApprovalID, rc.FailureReasons = "waiting_for_approval", rec.ID, nil
	s.saveRecovery(*rc, st)
	s.audit(r, "recovery.apply_requested", "Asked for approval to apply "+rc.ID, map[string]any{"approval_id": rec.ID})
	s.bus.Publish(RuntimeEvent{Source: "recovery", Kind: "recovery.waiting_for_approval", ActorKind: "human", ActorName: s.o.Actor,
		Title: "Recovery " + rc.ID + " is waiting for approval", Subject: &SubjectRef{Type: "approval", ID: rec.ID, Label: rec.What}})
	return nil
}

// afterRecoveryApproval continues a recovery once its approval is answered.
func (s *Server) afterRecoveryApproval(id string, a approvals.Record) {
	ctx := context.Background()
	rc, st, err := s.loadRecovery(ctx, id)
	if err != nil || rc.ApprovalID != a.ID {
		return
	}
	if !a.Approved() {
		rc.Status, rc.ApprovalID = "draft", ""
		rc.FailureReasons = []string{"The approval was denied. Nothing was changed."}
		s.saveRecovery(*rc, nil)
		s.bus.Publish(RuntimeEvent{Source: "recovery", Kind: "recovery.denied", ActorKind: "human", ActorName: a.DecidedBy,
			Title: "Recovery " + rc.ID + " was not approved", Subject: &SubjectRef{Type: "recovery", ID: rc.ID, Label: "Recovery " + rc.ID}})
		return
	}
	rc.Status, rc.ApprovedBy = "applying", &Actor{Kind: "human", Name: a.DecidedBy}
	s.saveRecovery(*rc, nil)
	subj := &SubjectRef{Type: "recovery", ID: rc.ID, Label: "Recovery " + rc.ID}
	work, wst := *rc, st
	if len(work.Notes) > 0 {
		work.Notes = append([]string(nil), work.Notes...)
	}
	s.jobs.start("recovery", subj, func(jctx context.Context, progress func(float64)) error {
		rc := work
		if _, err := s.appr.Consume(jctx, a.ID, rc.PlanHash); err != nil {
			rc.Status, rc.FailureReasons = "failed", []string{err.Error()}
			s.saveRecovery(rc, nil)
			return err
		}
		applyErr := s.runRecovery(jctx, &rc, wst, a.DecidedBy, a.ID)
		s.recoveryDone(jctx, &rc, wst, applyErr)
		s.saveRecovery(rc, wst)
		s.announceRecovery(rc, subj)
		return applyErr
	}, nil)
}

// recoveryDone sets the state a recovery ended in.
func (s *Server) recoveryDone(ctx context.Context, rc *Recovery, st *recoveryState, err error) {
	now := s.now()
	if len(st.Applied) > 0 {
		rc.AppliedAt = &now
	}
	if err != nil {
		rc.Status = "failed"
		if len(rc.FailureReasons) == 0 {
			rc.FailureReasons = []string{plainJobError(err)}
		}
		s.restoreFailed(ctx, rc.ID, "Recovery "+rc.ID+" failed", rc.FailureReasons, st)
	} else {
		// Every database and store checked its rows before it said it was done.
		rc.Status, rc.VerifiedAt, rc.FailureReasons = "verified", &now, nil
	}
	recoveryPlaces(rc, st)
}

// POST /recoveries/{recovery_id}/continue
//
// Continues an approved recovery that stopped partway. The approval covers
// the plan, so nothing but the rest of that plan is written.
func (s *Server) hContinueRecovery(w http.ResponseWriter, r *http.Request) {
	rc, st, err := s.loadRecovery(r.Context(), r.PathValue("recovery_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !rc.CanContinue {
		writeProblem(w, r, problemf("conflict", "Only an approved recovery that stopped partway can be continued."))
		return
	}
	rc.Status, rc.FailureReasons, rc.CanContinue = "applying", nil, false
	s.saveRecovery(*rc, st)
	subj := &SubjectRef{Type: "recovery", ID: rc.ID, Label: "Recovery " + rc.ID}
	work, wst := *rc, st
	s.jobs.start("recovery", subj, func(ctx context.Context, progress func(float64)) error {
		rc := work
		err := s.runRecovery(ctx, &rc, wst, wst.ApprovedBy, wst.Approval)
		s.recoveryDone(ctx, &rc, wst, err)
		s.saveRecovery(rc, wst)
		s.announceRecovery(rc, subj)
		return err
	}, nil)
	s.audit(r, "recovery.continued", "Continued "+rc.ID, nil)
	writeJSON(w, http.StatusAccepted, rc)
}

func (s *Server) announceRecovery(rc Recovery, subj *SubjectRef) {
	kind, title := "recovery.applied", "Recovery "+rc.ID+" was applied"
	if rc.Status == "failed" {
		kind, title = "recovery.failed", "Recovery "+rc.ID+" did not finish"
	}
	s.bus.Publish(RuntimeEvent{Source: "recovery", Kind: kind, ActorKind: "kestiro", ActorName: "Kestiro", Title: title, Subject: subj})
}

// POST /recoveries/{recovery_id}/undo
func (s *Server) hUndoRecovery(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Reason     string `json:"reason"`
		ApprovalID string `json:"approval_id"`
	}
	if p := decode(r, &body, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	rc, st, err := s.loadRecovery(r.Context(), r.PathValue("recovery_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if (rc.Status != "applied" && rc.Status != "verified" && rc.Status != "failed") || len(st.Applied) == 0 {
		writeProblem(w, r, problemf("conflict", "Only an applied recovery can be undone."))
		return
	}
	if len([]rune(strings.TrimSpace(body.Reason))) < 4 {
		p := problemf("reason_required", "Say why, in at least 4 characters.")
		p.Errors = []FieldError{{Field: "reason", Message: "Give a reason of at least 4 characters."}}
		writeProblem(w, r, p)
		return
	}
	// It writes to the same databases as the recovery did, so the person
	// confirms it on their device too.
	if !s.confirmed(w, r, approvals.Request{Kind: "undo", What: "Undo recovery " + rc.ID, Target: "Recovery " + rc.ID, Undo: "Recover the sessions again",
		Digest: approvals.ActionDigest("undo_recovery", rc.ID, st.Applied)}, body.ApprovalID) {
		return
	}
	before := rc.Status
	rc.Status, rc.FailureReasons, rc.CanContinue = "undoing", nil, false
	st.Undoing = true
	s.saveRecovery(*rc, st)
	subj := &SubjectRef{Type: "recovery", ID: rc.ID, Label: "Recovery " + rc.ID}
	work, wst, reason := *rc, st, strings.TrimSpace(body.Reason)
	s.jobs.start("recovery", subj, func(ctx context.Context, progress func(float64)) error {
		rc := work
		var errs []string
		stands := true // nothing was written yet
		// The last one recovered is the first one undone.
		for i := len(wst.Plans) - 1; i >= 0; i-- {
			src := wst.Plans[i].Source
			id := wst.Applied[src]
			if id == "" {
				continue
			}
			_, ps, _, err := s.openPlaces(ctx, src)
			if err != nil || len(ps) == 0 {
				closePlaces(ps)
				errs = append(errs, src+": it could not be opened")
				continue
			}
			if err := ps[0].undo(ctx, id, rewind.UndoOptions{ApprovedBy: s.o.Actor, ApprovalRef: "console: " + reason}); err != nil {
				errs = append(errs, src+": "+plainJobError(err))
				stands = stands && undoRefused(err)
			} else {
				delete(wst.Applied, src)
				stands = false
			}
			closePlaces(ps)
		}
		title := "Recovery " + rc.ID + " was undone"
		if len(errs) > 0 {
			title = "Recovery " + rc.ID + " was not undone completely"
		}
		switch {
		case stands:
			title = "Recovery " + rc.ID + " was not undone"
			rc.Status, rc.FailureReasons = before, append([]string{"This recovery was not undone and still stands."}, errs...)
			wst.Undoing = false
		case len(errs) > 0:
			rc.Status, rc.FailureReasons = "failed", append([]string{"Not everything could be undone."}, errs...)
		default:
			rc.Status, rc.UndoneAt = "undone", timePtr(s.now())
		}
		recoveryPlaces(&rc, wst)
		s.saveRecovery(rc, wst)
		s.bus.Publish(RuntimeEvent{Source: "recovery", Kind: "recovery.undone", ActorKind: "human", ActorName: s.o.Actor,
			Title: title, Summary: reason, Subject: subj})
		if len(errs) > 0 {
			return errors.New(strings.Join(errs, "; "))
		}
		return nil
	}, nil)
	s.audit(r, "recovery.undo", "Undoing "+rc.ID, map[string]any{"reason": reason})
	writeJSON(w, http.StatusAccepted, rc)
}

// undoRefused says that an undo stopped before it wrote anything.
func undoRefused(err error) bool {
	return errors.Is(err, rewind.ErrUndoLaterFirst) || errors.Is(err, rewind.ErrChangedSince) ||
		errors.Is(err, rewind.ErrUndoWindowOver) || errors.Is(err, rewind.ErrRowsBusy)
}

// POST /recoveries/{recovery_id}/verify
func (s *Server) hVerifyRecovery(w http.ResponseWriter, r *http.Request) {
	rc, st, err := s.loadRecovery(r.Context(), r.PathValue("recovery_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if len(st.Applied) == 0 {
		writeProblem(w, r, problemf("conflict", "Only an applied recovery can be checked."))
		return
	}
	out := RecoveryCheckResult{Result: "passed", Checks: []CheckLine{}, CheckedAt: s.now()}
	for _, pl := range st.Plans {
		src := pl.Source
		id := st.Applied[src]
		if id == "" {
			continue
		}
		_, ps, _, err := s.openPlaces(r.Context(), src)
		if err != nil || len(ps) == 0 {
			closePlaces(ps)
			out.Result = "failed"
			out.Checks = append(out.Checks, CheckLine{Name: src, OK: false, Detail: "It could not be opened."})
			continue
		}
		rep, err := ps[0].verify(r.Context(), id)
		closePlaces(ps)
		if err != nil {
			out.Result = "failed"
			out.Checks = append(out.Checks, CheckLine{Name: src, OK: false, Detail: plainJobError(err)})
			continue
		}
		out.Checks = append(out.Checks, CheckLine{Name: src + ": rows match the recovery", OK: rep.Checksum})
		for _, c := range rep.Checks {
			line := CheckLine{Name: src + ": " + c.Name, OK: c.Passed}
			if !c.Passed {
				line.Detail = fmt.Sprintf("%d rows break this rule.", c.Breaking)
				if c.Error != "" {
					line.Detail = c.Error
				}
			}
			out.Checks = append(out.Checks, line)
		}
		if len(rep.Changed) > 0 {
			out.Checks = append(out.Checks, CheckLine{Name: src + ": changed since", OK: true, Detail: strings.Join(rep.Changed, ", ")})
		}
		if !rep.OK {
			out.Result = "failed"
		}
	}
	if out.Result == "passed" && rc.Status == "applied" {
		rc.Status, rc.VerifiedAt = "verified", timePtr(s.now())
		s.saveRecovery(*rc, nil)
	}
	if out.Result == "failed" {
		var why []string
		for _, c := range out.Checks {
			if !c.OK {
				why = append(why, strings.TrimSpace(c.Name+" "+c.Detail))
			}
		}
		s.restoreFailed(r.Context(), rc.ID+":check:"+s.now().UTC().Format("2006-01-02"), "Recovery "+rc.ID+" no longer holds", why, nil)
	}
	s.audit(r, "recovery.verify", "Checked "+rc.ID+": "+out.Result, nil)
	writeJSON(w, http.StatusOK, out)
}
