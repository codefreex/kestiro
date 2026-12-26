// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package resilience

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/rewind"
)

// Case is one thing that is wrong and can be put right in one or more ways:
// a payment without its order, a job that stopped halfway.
type Case struct {
	// ID stays the same from check to check.
	ID       string        `json:"id"`
	Rule     string        `json:"rule"`
	Title    string        `json:"title"`
	Explain  string        `json:"explain"`
	Severity core.Severity `json:"severity"`
	Amount   string        `json:"amount,omitempty"`
	At       *time.Time    `json:"at"`
	// Refs are the numbers of the same thing in each place.
	Refs    []Ref    `json:"refs"`
	Options []Option `json:"options"`
	Finding string   `json:"finding_id,omitempty"`
	// FindingUID is its id, which no other project uses.
	FindingUID string `json:"finding_uid,omitempty"`
}

// Ref is what something is called in one place.
type Ref struct {
	Where string `json:"where"`
	ID    string `json:"id"`
	Link  string `json:"link,omitempty"`
}

// Option is one way to put a case right.
type Option struct {
	ID    string       `json:"id"`
	Label string       `json:"label"`
	Steps []RepairStep `json:"steps"`
}

// Kinds of a repair step.
const (
	StepWrite = "write" // Kestiro writes it after approval
	StepTask  = "task"  // a person does it, always so for money
)

// RepairStep is one step of a repair.
type RepairStep struct {
	Kind string `json:"kind"`
	Case string `json:"case"`
	Text string `json:"text"`
	Link string `json:"link,omitempty"`
	// Place and Table (or kind of object) say where it is written, Key and
	// Row which one. Values change from From to To; nothing is written when
	// the row does not hold From any more.
	Place string            `json:"place,omitempty"`
	Store bool              `json:"store,omitempty"`
	Table string            `json:"table,omitempty"`
	Key   string            `json:"key,omitempty"`
	Row   string            `json:"row,omitempty"`
	From  map[string]string `json:"from,omitempty"`
	To    map[string]string `json:"to,omitempty"`
	// State is waiting, done, failed or skipped.
	State  string `json:"state"`
	Detail string `json:"detail,omitempty"`
}

// Repair is a plan that a person approves as a whole.
type Repair struct {
	ID         string       `json:"id"`
	ItemID     string       `json:"item_id"`
	RunID      string       `json:"run_id"`
	Status     string       `json:"status"` // draft, waiting, applying, applied, partly, failed
	Digest     string       `json:"digest"`
	Steps      []RepairStep `json:"steps"`
	ApprovedBy string       `json:"approved_by"`
	// Approval is the question a person is asked before anything is written.
	Approval string `json:"approval_id"`
	// Note says why nothing was written.
	Note      string    `json:"note"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// cases reads the cases of a run.
func cases(r *Run) ([]Case, error) {
	var x struct {
		Cases []Case `json:"cases"`
	}
	if err := json.Unmarshal(r.Result, &x); err != nil {
		return nil, err
	}
	return x.Cases, nil
}

// Plan makes a repair out of the newest run. picks says which way to put
// each case right; a case that is not named is left alone.
func (e *Engine) Plan(ctx context.Context, ref string, picks map[string]string) (*Repair, error) {
	it, err := e.Item(ctx, "", ref)
	if err != nil {
		return nil, err
	}
	if it.Last == nil || it.Kind != KindCompare && it.Kind != KindJobs {
		return nil, core.Usage("run the check first; there is nothing to repair yet")
	}
	list, err := cases(it.Last)
	if err != nil {
		return nil, err
	}
	rp := &Repair{ID: core.NewID("repair"), ItemID: it.ID, RunID: it.Last.ID, Status: "draft", CreatedAt: e.now()}
	left := len(picks)
	for _, c := range list {
		want, ok := picks[c.ID]
		if !ok {
			continue
		}
		left--
		found := false
		for _, o := range c.Options {
			if o.ID == want || want == "" {
				for _, s := range o.Steps {
					s.Case, s.State = c.ID, "waiting"
					rp.Steps = append(rp.Steps, s)
				}
				found = true
				break
			}
		}
		if !found {
			return nil, core.Usage("%q is not a way to repair %s", want, c.ID)
		}
	}
	if left > 0 {
		return nil, core.Usage("the newest check does not know some of these; look at it again")
	}
	if len(rp.Steps) == 0 {
		return nil, core.Usage("choose what to repair")
	}
	return rp, e.saveRepair(ctx, rp)
}

// UndoRepair makes the plan that takes the written steps of a repair back.
func (e *Engine) UndoRepair(ctx context.Context, id string) (*Repair, error) {
	old, err := e.Repair(ctx, id)
	if err != nil {
		return nil, err
	}
	rp := &Repair{ID: core.NewID("repair"), ItemID: old.ItemID, RunID: old.RunID, Status: "draft", CreatedAt: e.now()}
	for i := len(old.Steps) - 1; i >= 0; i-- {
		s := old.Steps[i]
		if s.Kind != StepWrite || s.State != "done" {
			continue
		}
		s.From, s.To = s.To, s.From
		s.State, s.Detail, s.Text = "waiting", "", "Take back: "+s.Text
		rp.Steps = append(rp.Steps, s)
	}
	if len(rp.Steps) == 0 {
		return nil, core.Usage("this repair wrote nothing that can be taken back")
	}
	return rp, e.saveRepair(ctx, rp)
}

func (e *Engine) saveRepair(ctx context.Context, rp *Repair) error {
	if rp.Status == "draft" && rp.Digest == "" {
		rp.Digest = approvals.ActionDigest("repair", rp.ID, rp.Steps)
	}
	rp.UpdatedAt = e.now()
	b, err := json.Marshal(rp.Steps)
	if err != nil {
		return err
	}
	l, err := e.local(ctx)
	if err != nil {
		return err
	}
	sealed, err := l.Seal(string(b))
	if err != nil {
		return err
	}
	_, err = e.DB.ExecContext(ctx, `INSERT INTO resilience_repairs(id, item_id, run_id, status, digest, steps_sealed, approved_by, approval_id, note, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET status=excluded.status, steps_sealed=excluded.steps_sealed, approved_by=excluded.approved_by, approval_id=excluded.approval_id, note=excluded.note, updated_at=excluded.updated_at`,
		rp.ID, rp.ItemID, rp.RunID, rp.Status, rp.Digest, sealed, rp.ApprovedBy, rp.Approval, rp.Note, rp.CreatedAt.Format(timeFormat), rp.UpdatedAt.Format(timeFormat))
	if err != nil {
		return fmt.Errorf("save the repair: %w", err)
	}
	return nil
}

const repairColumns = `SELECT id, item_id, run_id, status, digest, steps_sealed, approved_by, approval_id, note, created_at, updated_at FROM resilience_repairs`

func (e *Engine) scanRepair(ctx context.Context, row interface{ Scan(...any) error }) (*Repair, error) {
	var rp Repair
	var sealed, c, u string
	if err := row.Scan(&rp.ID, &rp.ItemID, &rp.RunID, &rp.Status, &rp.Digest, &sealed, &rp.ApprovedBy, &rp.Approval, &rp.Note, &c, &u); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	l, err := e.local(ctx)
	if err != nil {
		return nil, err
	}
	text, err := l.Unseal(sealed)
	if err != nil {
		return nil, err
	}
	rp.CreatedAt, _ = time.Parse(timeFormat, c)
	rp.UpdatedAt, _ = time.Parse(timeFormat, u)
	return &rp, json.Unmarshal([]byte(text), &rp.Steps)
}

// Repair reads one repair.
func (e *Engine) Repair(ctx context.Context, id string) (*Repair, error) {
	return e.scanRepair(ctx, e.DB.QueryRowContext(ctx, repairColumns+` WHERE id = ?`, id))
}

// Repairs lists the newest repairs of an item, or of all.
func (e *Engine) Repairs(ctx context.Context, item string) ([]Repair, error) {
	return e.repairs(ctx, ` WHERE ? = '' OR item_id = ? ORDER BY created_at DESC LIMIT 50`, item, item)
}

func (e *Engine) repairs(ctx context.Context, where string, args ...any) ([]Repair, error) {
	rows, err := e.DB.QueryContext(ctx, repairColumns+where, args...)
	if err != nil {
		return nil, err
	}
	var list []*Repair
	for rows.Next() {
		rp, err := e.scanRepair(ctx, rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		list = append(list, rp)
	}
	rows.Close()
	out := []Repair{}
	for _, r := range list {
		out = append(out, *r)
	}
	return out, rows.Err()
}

// ApplyRepair does the written steps of an approved plan. Each row must
// still hold what the plan says. Tasks stay for the person.
func (e *Engine) ApplyRepair(ctx context.Context, id, digest, by string) (*Repair, error) {
	rp, err := e.Repair(ctx, id)
	if err != nil {
		return nil, err
	}
	switch {
	case rp.Status != "draft" && rp.Status != "waiting":
		return nil, core.Usage("this repair was done already")
	case strings.TrimSpace(by) == "":
		return nil, core.Usage("a repair needs the name of the person who approved it")
	case digest != rp.Digest || rp.Digest != approvals.ActionDigest("repair", rp.ID, rp.Steps):
		return nil, core.Refused("the plan is not the one that was approved; look at it again")
	}
	if !e.lock(rp.ItemID) {
		return nil, ErrBusy
	}
	rp.ApprovedBy, rp.Status, rp.Note = by, "applying", ""
	if err := e.saveRepair(ctx, rp); err != nil {
		e.unlock(rp.ItemID)
		return nil, err
	}
	bad, wrote := 0, 0
	for i := range rp.Steps {
		s := &rp.Steps[i]
		if s.Kind != StepWrite {
			continue
		}
		var err error
		switch {
		case ctx.Err() != nil:
			err = errors.New("stopped before this step")
		case s.Store:
			err = e.writeStore(ctx, rp.ID, *s)
		default:
			err = e.writeRow(ctx, rp.ID, *s)
		}
		if err != nil {
			bad++
			s.State, s.Detail = "failed", plain(err)
		} else {
			wrote++
			s.State = "done"
		}
	}
	switch {
	case bad == 0:
		rp.Status = "applied"
	case wrote > 0:
		rp.Status = "partly"
	default:
		rp.Status = "failed"
	}
	err = e.saveRepair(context.WithoutCancel(ctx), rp)
	e.unlock(rp.ItemID)
	if err != nil {
		return nil, err
	}
	// Look again: what was repaired must be gone.
	if wrote > 0 && ctx.Err() == nil {
		_, _ = e.Check(ctx, rp.ItemID, by)
	}
	return rp, nil
}

// AskRepair asks a person to approve a repair. Answered goes on with it.
func (e *Engine) AskRepair(ctx context.Context, id string) (*Repair, approvals.Record, error) {
	rp, err := e.Repair(ctx, id)
	if err != nil {
		return nil, approvals.Record{}, err
	}
	if rp.Status != "draft" {
		return nil, approvals.Record{}, core.Usage("this repair is not a draft any more")
	}
	rec, err := e.Approvals.Request(ctx, RepairRequest(rp))
	if err != nil {
		return nil, rec, err
	}
	rp.Status, rp.Approval, rp.Note = "waiting", rec.ID, ""
	return rp, rec, e.saveRepair(ctx, rp)
}

// Answered goes on with the repairs whose question was answered: it writes
// the approved ones, and makes the others drafts again. done is told about
// each.
func (e *Engine) Answered(ctx context.Context, done func(*Repair, error)) error {
	list, err := e.repairs(ctx, ` WHERE status = 'waiting' ORDER BY created_at`)
	if err != nil {
		return err
	}
	for i := range list {
		rp := &list[i]
		rec, err := e.Approvals.Get(ctx, rp.Approval)
		if err != nil {
			return err
		}
		if rec.Status == approvals.StatusPending {
			continue
		}
		if rec.Approved() {
			if _, err = e.Approvals.Consume(ctx, rec.ID, rp.Digest); err == nil {
				rp, err = e.ApplyRepair(ctx, rp.ID, rp.Digest, rec.DecidedBy)
			}
			if err != nil {
				rp = &list[i]
				rp.Status, rp.Approval, rp.Note = "draft", "", sentence(err)+" Nothing was written."
				if serr := e.saveRepair(ctx, rp); serr != nil {
					return serr
				}
			}
		} else {
			rp.Status, rp.Approval, rp.Note = "draft", "", "Nobody answered in time. Nothing was written."
			if rec.Status == approvals.StatusDenied {
				rp.Note = "The approval was denied. Nothing was written."
			}
			if err = e.saveRepair(ctx, rp); err != nil {
				return err
			}
		}
		if done != nil {
			done(rp, err)
		}
	}
	return nil
}

// TaskDone marks a task of a repair as done by a person.
func (e *Engine) TaskDone(ctx context.Context, id string, step int, by string) (*Repair, error) {
	rp, err := e.Repair(ctx, id)
	if err != nil {
		return nil, err
	}
	if step < 0 || step >= len(rp.Steps) || rp.Steps[step].Kind != StepTask {
		return nil, core.Usage("there is no such task")
	}
	if rp.Status == "draft" || rp.Status == "waiting" {
		return nil, core.Usage("approve the repair first")
	}
	rp.Steps[step].State, rp.Steps[step].Detail = "done", "Done by "+by+"."
	return rp, e.saveRepair(ctx, rp)
}

var errMoved = errors.New("somebody changed it since the check; run the check again")

func (e *Engine) writeRow(ctx context.Context, session string, s RepairStep) error {
	l, err := e.local(ctx)
	if err != nil {
		return err
	}
	src, err := l.Source(ctx, s.Place)
	if err != nil {
		return err
	}
	t, err := rewind.Open(ctx, src.Engine, src.DSN, src.Name)
	if err != nil {
		return fmt.Errorf("the database %s cannot be opened: %w", src.Name, err)
	}
	defer t.Close()
	r := &reader{engine: src.Engine}
	mark := func(n int) string {
		if src.Engine == rewind.Postgres {
			return fmt.Sprintf("$%d", n)
		}
		return "?"
	}
	var set, where []string
	var args []any
	for _, c := range sortedKeys(s.To) {
		if s.To[c] == nullText {
			set = append(set, r.q(c)+" = NULL")
			continue
		}
		args = append(args, s.To[c])
		set = append(set, r.q(c)+" = "+mark(len(args)))
	}
	args = append(args, s.Row)
	where = append(where, r.text(r.q(s.Key))+" = "+mark(len(args)))
	for _, c := range sortedKeys(s.From) {
		if s.From[c] == nullText {
			where = append(where, r.q(c)+" IS NULL")
			continue
		}
		args = append(args, s.From[c])
		where = append(where, r.text(r.q(c))+" = "+mark(len(args)))
	}
	name := r.q(s.Table)
	if schema, tab, ok := strings.Cut(s.Table, "."); ok {
		name = r.q(schema) + "." + r.q(tab)
	}
	write := func(x interface {
		ExecContext(context.Context, string, ...any) (sql.Result, error)
	}) error {
		if src.Engine == rewind.Postgres {
			// Values are sent as text; the column decides what they are.
			for i := range set {
				if c := sortedKeys(s.To)[i]; s.To[c] != nullText {
					set[i] = r.q(c) + " = (jsonb_populate_record(NULL::" + name + ", jsonb_build_object('" + strings.ReplaceAll(c, "'", "''") + "', " + strings.TrimPrefix(set[i], r.q(c)+" = ") + "::text)))." + r.q(c)
				}
			}
		}
		res, err := x.ExecContext(ctx, "UPDATE "+name+" SET "+strings.Join(set, ", ")+" WHERE "+strings.Join(where, " AND "), args...)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err == nil && n != 1 {
			return errMoved
		}
		return err
	}
	// Where the database is recorded, the change is recorded under the name
	// of the repair as well.
	if tx, err := t.BeginAttributed(ctx, rewind.Attribution{SessionID: session, Actor: rewind.ActorHuman}); err == nil {
		if err := write(tx); err != nil {
			_ = tx.Rollback()
			return err
		}
		return tx.Commit()
	}
	tx, err := t.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := write(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// nullText stands for an empty column in a plan.
const nullText = "(empty)"

func (e *Engine) writeStore(ctx context.Context, session string, s RepairStep) error {
	l, err := e.local(ctx)
	if err != nil {
		return err
	}
	sc, err := l.StoreCapture(ctx, s.Place)
	if err != nil {
		return err
	}
	conn, err := sc.Src.Connector(e.HTTP)
	if err != nil {
		return err
	}
	now, ok, err := conn.Get(ctx, s.Table, s.Row)
	if err != nil {
		return err
	}
	if !ok {
		return errMoved
	}
	for k, v := range s.From {
		if have := cell(now[k]); have != v && !(v == nullText && have == "") {
			return errMoved
		}
	}
	if _, err := sc.Observe(ctx, rewind.Observation{Object: s.Table, ID: s.Row, Row: now, Actor: rewind.ActorHuman}); err != nil {
		return err
	}
	fields := rewind.Row{}
	for k, v := range s.To {
		if v == nullText {
			v = ""
		}
		fields[k] = v
	}
	if err := conn.Put(ctx, s.Table, s.Row, fields, session+"-"+s.Row); err != nil {
		return err
	}
	after, ok, err := conn.Get(ctx, s.Table, s.Row)
	if err != nil || !ok {
		return fmt.Errorf("it was written, but could not be read back: %w", err)
	}
	for k, v := range fields {
		if cell(after[k]) != v {
			return fmt.Errorf("the store did not keep the new %s", k)
		}
	}
	_, err = sc.Observe(ctx, rewind.Observation{Object: s.Table, ID: s.Row, Row: after, SessionID: session, Actor: rewind.ActorHuman})
	return err
}

// cell is a value of a store as text.
func cell(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case json.Number:
		return x.String()
	case float64:
		if x == float64(int64(x)) {
			return fmt.Sprint(int64(x))
		}
	}
	return fmt.Sprint(v)
}

func sortCases(l []Case) {
	sort.SliceStable(l, func(i, j int) bool {
		if a, b := l[i].Severity.Rank(), l[j].Severity.Rank(); a != b {
			return a > b
		}
		if l[i].At != nil && l[j].At != nil {
			return l[i].At.After(*l[j].At)
		}
		return false
	})
}

// RepairRequest is the question a person answers before a repair is written.
func RepairRequest(r *Repair) approvals.Request {
	n, tasks := 0, 0
	places := []string{}
	for _, s := range r.Steps {
		if s.Kind != StepWrite {
			tasks++
			continue
		}
		n++
		if !slices.Contains(places, s.Place) {
			places = append(places, s.Place)
		}
	}
	what := "Repair: " + plural(n, "change", "changes")
	if len(places) > 0 {
		what += " to " + strings.Join(places, " and ")
	}
	if tasks > 0 {
		what += ", and " + plural(tasks, "step", "steps") + " for a person"
	}
	target := strings.Join(places, ", ")
	if target == "" {
		target = "no system"
	}
	return approvals.Request{Source: approvals.SourceRecovery, Kind: "repair", What: what, Target: target, Who: "Kestiro", Undo: "kestiro repairs undo " + r.ID, Gate: true, Digest: r.Digest, Data: map[string]any{"repair_id": r.ID, "steps": len(r.Steps)}}
}
