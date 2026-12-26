// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/autonomy"
	"github.com/codefreex/kestiro/pkg/core"
)

// Status of a recovery (06 `recovery`).
type Status string

const (
	StatusDraft    Status = "draft"
	StatusAwaiting Status = "awaiting_approval"
	StatusApplied  Status = "applied"
	StatusVerified Status = "verified"
	StatusUndone   Status = "undone"
	StatusFailed   Status = "failed"
)

// Label is the customer-facing status.
func (s Status) Label() string {
	switch s {
	case StatusDraft:
		return "Draft"
	case StatusAwaiting:
		return "Waiting for approval"
	case StatusApplied:
		return "Applied"
	case StatusVerified:
		return "Applied and checked"
	case StatusUndone:
		return "Undone"
	case StatusFailed:
		return "Failed, nothing changed"
	}
	return string(s)
}

// CheckResult is the outcome of one invariant check.
type CheckResult struct {
	Name     string `json:"name"`
	Passed   bool   `json:"passed"`
	Breaking int64  `json:"breaking_rows"`
	Error    string `json:"error,omitempty"`
}

// Recovery is one applied (or failed) recovery.
type Recovery struct {
	ID          string     `json:"id"`
	Source      string     `json:"source"`
	Sessions    []string   `json:"sessions"`
	Status      Status     `json:"status"`
	Digest      string     `json:"digest"`
	ApprovedBy  string     `json:"approved_by,omitempty"`
	ApprovalRef string     `json:"approval_ref,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	AppliedAt   *time.Time `json:"applied_at,omitempty"`
	UndoneAt    *time.Time `json:"undone_at,omitempty"`
	Reasons     []string   `json:"reasons,omitempty"`
	// Notes say what a person should know about a recovery that worked, for
	// example a right that could not be given back.
	Notes    []string      `json:"notes,omitempty"`
	Checksum string        `json:"checksum,omitempty"`
	Checks   []CheckResult `json:"checks,omitempty"`
	Proposal *RuleProposal `json:"rule_proposal,omitempty"`
	Plan     *Plan         `json:"plan,omitempty"`
	// Incomplete is true when the store refused to take a step back; Reasons
	// name it.
	Incomplete bool `json:"incomplete,omitempty"`
}

// ErrVerifyFailed means checks failed after apply; nothing was kept.
var ErrVerifyFailed = errors.New("the recovery did not pass its checks, so every change was rolled back")

// ApprovalDecision applies the automation rules to a plan (REC-007): every
// recovery needs a person, and money, personal data or more rows than the
// configured limit make it a human gate that needs step-up when set up.
func ApprovalDecision(p *Plan, cfg autonomy.Config, env string) autonomy.Decision {
	return autonomy.Route(autonomy.Request{
		Action:               autonomy.ActRecovery,
		Env:                  env,
		AssetVerified:        true,
		RecoveryTouchesMoney: p.TouchesMoney,
		RecoveryTouchesPII:   p.TouchesPII,
		RecoveryRows:         p.Summary.RowsWritten,
	}, cfg)
}

// IsGate reports whether the decision includes the recovery gate.
func IsGate(d autonomy.Decision) bool {
	for _, g := range d.Gates {
		if g == autonomy.GateRecovery {
			return true
		}
	}
	return false
}

// ApplyOptions configure Apply.
type ApplyOptions struct {
	// Digest of the plan the person approved. Required: Apply re-plans
	// inside its transaction and refuses when anything changed.
	Digest string
	// ApprovedBy names the person who approved. Required.
	ApprovedBy  string
	ApprovalRef string
	Resolutions map[string]Resolution
	// RecoveryID is generated when empty.
	RecoveryID string
	Autonomy   autonomy.Config
	Env        string
	// Agent is the agent's name, for the learned rule.
	Agent string
	// LockTimeout bounds how long the recovery waits for rows another
	// transaction holds (PostgreSQL); 0 means DefaultLockTimeout.
	LockTimeout time.Duration
}

// DefaultLockTimeout is how long a recovery or undo waits for a locked row
// before giving up with ErrRowsBusy, so it never hangs behind a running
// agent's transaction.
const DefaultLockTimeout = 15 * time.Second

// ErrRowsBusy means rows the recovery needs stayed locked by another
// transaction past the lock timeout. Nothing was written.
var ErrRowsBusy = errors.New("rows this recovery needs are locked by another transaction (for example an agent that is still running); nothing was written. Stop the agent or wait, then try again")

// beginRecoveryTx starts a transaction with a bounded lock wait.
func (t *Target) beginRecoveryTx(ctx context.Context, lockTimeout time.Duration) (*sql.Tx, error) {
	if err := t.upgrade(ctx); err != nil {
		return nil, err
	}
	if err := t.catchUp(ctx); err != nil {
		return nil, err
	}
	if lockTimeout <= 0 {
		lockTimeout = DefaultLockTimeout
	}
	return t.d.begin(ctx, t.DB, lockTimeout, false)
}

// busyErr turns a lock timeout into ErrRowsBusy.
func (t *Target) busyErr(err error) error {
	if err != nil && t.d.busy(err) {
		return fmt.Errorf("%w (%s)", ErrRowsBusy, pgMessage(err))
	}
	return err
}

// writtenTables lists the tables the row steps of a plan write.
func (p *Plan) writtenTables() []string {
	seen := map[string]bool{}
	var out []string
	for i := range p.Steps {
		if s := &p.Steps[i]; s.Write && !seen[s.Table] {
			seen[s.Table] = true
			out = append(out, s.Table)
		}
	}
	for _, b := range p.Bulk {
		if !seen[b.Table] {
			seen[b.Table] = true
			out = append(out, b.Table)
		}
	}
	sort.Strings(out)
	return out
}

// warnTriggers says which of the customer's triggers a recovery pauses.
func (t *Target) warnTriggers(ctx context.Context, q queryer, p *Plan) error {
	for _, tb := range p.writtenTables() {
		list, err := t.d.userTriggers(ctx, q, tb)
		if err != nil {
			return err
		}
		var names []string
		for _, o := range list {
			names = append(names, o.Name)
		}
		if len(names) > 0 && isMySQL(t.d) {
			p.Warnings = append(p.Warnings, fmt.Sprintf("%s on table %s (%s) during this recovery, because %s cannot pause triggers. Kestiro checks every row afterwards and puts back what they changed; if that does not work, nothing is kept.",
				plural(len(names), "trigger runs", "triggers run"), displayTable(tb), strings.Join(names, ", "), t.Engine.Label()))
		} else if len(names) > 0 {
			p.Warnings = append(p.Warnings, fmt.Sprintf("%s paused on table %s (%s): what ran when the agent wrote is undone as recorded, so running it again would count it twice.",
				plural(len(names), "trigger is", "triggers are"), displayTable(tb), strings.Join(names, ", ")))
		}
	}
	return nil
}

// pauseTriggers stops the customer's own triggers on tables for the open
// transaction and returns a way to resume them.
func (t *Target) pauseTriggers(ctx context.Context, q queryer, tables []string) (func(context.Context) error, error) {
	type paused struct {
		table string
		o     ObjectDef
	}
	var done []paused
	for _, tb := range tables {
		list, err := t.d.userTriggers(ctx, q, tb)
		if err != nil {
			return nil, err
		}
		for _, o := range list {
			err := t.d.pauseTrigger(ctx, q, tb, o)
			if errors.Is(err, errNoPause) {
				continue
			}
			if err != nil {
				return nil, fmt.Errorf("pause trigger %s on %s: %w", o.Name, displayTable(tb), err)
			}
			done = append(done, paused{tb, o})
		}
	}
	return func(ctx context.Context) error {
		for _, p := range done {
			if err := t.d.resumeTrigger(ctx, q, p.table, p.o); err != nil {
				return fmt.Errorf("resume trigger %s on %s: %w", p.o.Name, displayTable(p.table), err)
			}
		}
		return nil
	}, nil
}

// sideEffects lists rows that changed during the recovery without being in
// its plan (a trigger or a cascading key did it), so nothing ever changes
// that the person who approved did not see.
func (t *Target) sideEffects(ctx context.Context, q queryer, p *Plan, recoveryID string) ([]string, error) {
	planned := map[string]bool{}
	for i := range p.Steps {
		if p.Steps[i].Write {
			planned[keyText(p.Steps[i].Table, p.Steps[i].Key)] = true
		}
	}
	found, err := t.touched(ctx, q, recoveryID, p.big, planned)
	if err != nil {
		return nil, fmt.Errorf("check for side effects: %w", err)
	}
	now, err := t.readGoals(ctx, q, found)
	if err != nil {
		return nil, err
	}
	var out []string
	for i, g := range found {
		if len(out) < 20 && !rowsMatch(g.table, now[i], g.want) {
			out = append(out, fmt.Sprintf("%s changed too, although it is not in the plan (a trigger or a cascading key did it)", g.ref))
		}
	}
	return out, nil
}

// touched lists the rows session changed that are not in known or in the
// bulk parts of its plan, each with what it held before.
func (t *Target) touched(ctx context.Context, q queryer, session string, big *bigWork, known map[string]bool) ([]goal, error) {
	pk := "pk"
	if t.Engine == Postgres {
		pk = "pk::text"
	}
	rows, err := q.QueryContext(ctx, t.d.rebind(`SELECT id, table_name, `+pk+` FROM kestiro_changes WHERE session_id = ? ORDER BY id`), session)
	if err != nil {
		return nil, fmt.Errorf("read change history: %w", err)
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		var tb, raw string
		if err := rows.Scan(&id, &tb, &raw); err != nil {
			return nil, err
		}
		if big != nil {
			key, err := decodeRow([]byte(raw))
			if err != nil {
				return nil, err
			}
			if r := big.row(keyText(tb, key)); r != nil && !r.careful {
				continue
			}
		}
		if ids = append(ids, id); big != nil && len(ids) > 4*bigCareful {
			return nil, errors.New("triggers change more rows than Kestiro can put back in one recovery")
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	tables := map[string]*Table{}
	seen := map[string]bool{}
	var out []goal
	add := func(tbl *Table, key, before Row) {
		if k := keyText(tbl.Name, key); !known[k] && !seen[k] {
			seen[k] = true
			out = append(out, goal{table: tbl, key: key, ref: RowRef(tbl.Name, tbl.PK, key), want: before})
		}
	}
	for i := 0; i < len(ids); i += bigPiece {
		part := ids[i:min(len(ids), i+bigPiece)]
		got, err := t.changesByID(ctx, q, part)
		if err != nil {
			return nil, err
		}
		for _, id := range part {
			c := got[id]
			if c == nil {
				continue
			}
			tbl, ok := tables[c.Table]
			if !ok {
				if tbl, err = t.d.describe(ctx, q, c.Table); err != nil && !errors.Is(err, errNoTable) {
					return nil, err
				}
				tables[c.Table] = tbl
			}
			if tbl == nil {
				continue
			}
			add(tbl, c.Key, c.Before)
			if c.After != nil {
				if k := keyOf(c.After, tbl.PK); canonical(k) != canonical(c.Key) {
					add(tbl, k, nil) // the row got this key from another
				}
			}
		}
	}
	return out, nil
}

// Apply runs 08 B2 steps 8 to 12 in one database transaction: approval
// check, snapshot, apply, verify (rows match the plan, invariant checks),
// learn. Any failure rolls everything back and records the recovery as
// failed with reasons.
func (t *Target) Apply(ctx context.Context, sessions []string, o ApplyOptions) (*Recovery, error) {
	if strings.TrimSpace(o.Digest) == "" {
		return nil, errors.New("preview the recovery first and approve its plan fingerprint")
	}
	id := o.RecoveryID
	if id == "" {
		id = core.NewID("rec")
	}
	ctx, unlock, err := t.lockShapes(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	tx, err := t.beginRecoveryTx(ctx, o.LockTimeout)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	// The attribution write also takes SQLite's write lock, so nobody can
	// change rows between the re-plan below and commit.
	if err := t.d.attribute(ctx, tx, Attribution{SessionID: id, Actor: ActorSystem}); err != nil {
		return nil, err
	}
	if err := t.lockAttribution(ctx, tx, false); err != nil {
		return nil, t.busyErr(err)
	}
	covers, err := t.readReach(ctx, tx, uniqSorted(sessions))
	if err != nil {
		return nil, t.busyErr(err)
	}
	replan := func() (*Plan, error) {
		plan, err := t.buildPlan(ctx, tx, sessions, PlanOptions{Resolutions: o.Resolutions}, true)
		if err != nil {
			return nil, t.busyErr(err)
		}
		if d := strings.ToLower(strings.TrimSpace(o.Digest)); len(d) < 12 || !strings.HasPrefix(plan.Digest, d) {
			return nil, ErrPlanChanged
		}
		if plan.Blocked {
			return nil, fmt.Errorf("%w: %s", ErrBlocked, strings.Join(plan.BlockReasons, "; "))
		}
		return plan, nil
	}
	plan, err := replan()
	if err != nil {
		return nil, err
	}
	run := t.newSchemaRun(plan.works(), id, false)
	if len(run.works) > 0 {
		// Keep everyone out of the tables that change shape, then plan once
		// more: rows may have changed while waiting for the lock.
		var names []string
		for _, w := range run.works {
			if w.have != "" {
				names = append(names, w.have)
			}
		}
		if err := run.se.lockTables(ctx, tx, names); err != nil {
			return nil, t.busyErr(err)
		}
		if plan, err = replan(); err != nil {
			return nil, err
		}
		run.works = plan.works()
	}
	dec := ApprovalDecision(plan, o.Autonomy, o.Env)
	if dec.Outcome == autonomy.OutcomeRefused {
		return nil, fmt.Errorf("recovery refused: %s", strings.Join(dec.Reasons, " "))
	}
	if !dec.Outcome.Runs() && strings.TrimSpace(o.ApprovedBy) == "" {
		return nil, fmt.Errorf("%w (%s)", ErrApprovalRequired, strings.Join(dec.Reasons, " "))
	}
	now := t.now().UTC()
	// Swapping tables ends the transaction, so until everything is done the
	// record says that the recovery did not finish.
	first, unfinished := StatusApplied, any(nil)
	_, swaps := run.se.(swapEngine)
	if swaps = swaps && len(run.works) > 0; swaps {
		first = StatusFailed
		b, _ := json.Marshal([]string{"Kestiro was stopped before this recovery finished. Preview it again to finish it; the tables as they were are kept until the history is cleaned up."})
		unfinished = string(b)
	}
	kept := false
	defer func() {
		if swaps && !kept {
			_ = tx.Rollback()
			t.forget(context.WithoutCancel(ctx), id)
		}
	}()
	rec := &Recovery{ID: id, Source: t.Name, Sessions: plan.Sessions, Status: StatusApplied, Digest: plan.Digest,
		ApprovedBy: o.ApprovedBy, ApprovalRef: o.ApprovalRef, CreatedAt: now, Plan: plan}
	planJSON, err := packPlan(plan)
	if err != nil {
		return nil, err
	}
	sessJSON, _ := json.Marshal(plan.Sessions)
	if _, err := tx.ExecContext(ctx, t.d.rebind(`INSERT INTO kestiro_recoveries(id, sessions, status, digest, plan, approved_by, approval_ref, created_at, reasons, covers)
		VALUES (?,?,?,?,?,?,?,?,?,?)`), id, string(sessJSON), string(first), plan.Digest, planJSON, o.ApprovedBy, o.ApprovalRef, now.Format(timeFormat), unfinished, covers); err != nil {
		return nil, fmt.Errorf("record recovery: %w", err)
	}
	// 9. Snapshot the current state of every row the recovery writes.
	if err := t.saveSnapshots(ctx, tx, id, plan); err != nil {
		return nil, err
	}
	// 10. Apply: tables first, then rows, then what depends on the rows.
	if err := t.saveForUndo(ctx, tx, run.se, plan, id); err != nil {
		return nil, t.busyErr(err)
	}
	if err := run.before(ctx, t, tx); err != nil {
		return nil, t.busyErr(err)
	}
	stop := func(reasons []string) (*Recovery, error) {
		kept = true // the failure itself is recorded
		return t.fail(ctx, tx, run, rec, reasons)
	}
	broken := func(err error) (*Recovery, error) {
		if run.swap == nil {
			return nil, err
		}
		return stop([]string{err.Error()})
	}
	if len(run.failed) > 0 {
		return stop(run.failed)
	}
	if run.swap != nil {
		if err := t.d.(*mysqlDialect).again(ctx, tx); err != nil {
			return broken(err)
		}
	}
	if len(run.works) > 0 {
		if err := t.attachTables(ctx, tx, plan); err != nil {
			return broken(err)
		}
	}
	resume, err := t.pauseTriggers(ctx, tx, plan.writtenTables())
	if err != nil {
		return broken(t.busyErr(err))
	}
	if run.swap != nil { // the locks ended with the swap
		var steps []*Step
		for i := range plan.Steps {
			if plan.Steps[i].Write {
				steps = append(steps, &plan.Steps[i])
			}
		}
		now, err := t.readSteps(ctx, tx, steps, true)
		if err != nil {
			return broken(t.busyErr(err))
		}
		for i, s := range steps {
			if !rowsMatch(s.table, now[i], s.Current) {
				return stop([]string{s.Ref + " changed while the table was being brought back. Preview the recovery again."})
			}
		}
		if other, err := plan.big.unchanged(ctx, tx, true); err != nil {
			return broken(t.busyErr(err))
		} else if len(other) > 0 {
			return stop([]string{strings.Join(other, ", ") + " changed while the table was being brought back. Preview the recovery again."})
		}
	}
	if err := t.writePlan(ctx, tx, plan); err != nil {
		return stop([]string{err.Error()})
	}
	if err := resume(ctx); err != nil {
		return broken(err)
	}
	if stuck, err := t.settle(ctx, tx, planGoals(plan), id, plan.big); err != nil {
		return broken(t.busyErr(err))
	} else if len(stuck) > 0 {
		return stop(stuck)
	}
	if err := run.after(ctx, tx); err != nil {
		return broken(err)
	}
	if len(run.failed) > 0 {
		return stop(run.failed)
	}
	rec.Notes = run.notes
	// 11. Verify.
	reasons, checks, sum, err := t.verify(ctx, tx, plan)
	if err != nil {
		return broken(err)
	}
	rec.Checks = checks
	extra, err := t.sideEffects(ctx, tx, plan, id)
	if err != nil {
		return broken(err)
	}
	if reasons = append(reasons, extra...); len(reasons) > 0 {
		return stop(reasons)
	}
	if err := t.markAfter(ctx, tx, run, id); err != nil {
		return broken(err)
	}
	// 12. Learn.
	rec.Proposal = Propose(plan, o.Agent, id)
	propJSON, _ := json.Marshal(rec.Proposal)
	notesJSON, _ := json.Marshal(rec.Notes)
	rec.Status, rec.Checksum, rec.AppliedAt = StatusVerified, sum, &now
	if _, err := tx.ExecContext(ctx, t.d.rebind(`UPDATE kestiro_recoveries SET status = ?, applied_at = ?, checksum = ?, proposal = ?, notes = ?, reasons = NULL WHERE id = ?`),
		string(StatusVerified), now.Format(timeFormat), sum, string(propJSON), string(notesJSON), id); err != nil {
		return broken(err)
	}
	if err := t.d.clearAttribution(ctx, tx); err != nil {
		return broken(err)
	}
	kept = true
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit recovery: %w", err)
	}
	if run.swap != nil {
		if err := t.finishSwap(ctx, run); err != nil {
			rec.Notes = append(rec.Notes, err.Error())
		}
	}
	return rec, nil
}

func (t *Target) saveSnapshots(ctx context.Context, tx *sql.Tx, id string, plan *Plan) error {
	var args []any
	n, size := 0, 0
	flush := func() error {
		if n == 0 {
			return nil
		}
		_, err := tx.ExecContext(ctx, t.d.rebind(`INSERT INTO kestiro_snapshots(recovery_id, seq, table_name, key_json, row_json) VALUES `+strings.TrimSuffix(strings.Repeat("(?,?,?,?,?),", n), ",")), args...)
		args, n, size = args[:0], 0, 0
		if err != nil {
			return fmt.Errorf("save snapshot: %w", err)
		}
		return nil
	}
	for i := range plan.Steps {
		s := &plan.Steps[i]
		if !s.Write {
			continue
		}
		var rowJSON any
		if s.Current != nil {
			b, _ := json.Marshal(s.Current)
			rowJSON = string(b)
			size += len(b)
		}
		kb, _ := json.Marshal(s.Key)
		args = append(args, id, s.Seq, s.Table, string(kb), rowJSON)
		if n++; n == 200 || size > 4<<20 {
			if err := flush(); err != nil {
				return err
			}
		}
	}
	return flush()
}

// fail rolls the transaction back and records the failed recovery with its
// reasons in a separate transaction (08 B2 step 11).
func (t *Target) fail(ctx context.Context, tx *sql.Tx, run *schemaRun, rec *Recovery, reasons []string) (*Recovery, error) {
	ctx = context.WithoutCancel(ctx)
	if _, ok := run.se.(swapEngine); ok && len(run.works) > 0 {
		back := true
		if run.swap != nil {
			if err := run.swap.revert(ctx); err != nil {
				reasons, back = append(reasons, err.Error()), false
			}
		}
		_ = t.d.clearAttribution(ctx, tx)
		_ = tx.Rollback()
		if back {
			t.forget(ctx, rec.ID)
		} else {
			_, _ = t.DB.ExecContext(ctx, t.d.rebind(`DELETE FROM kestiro_recoveries WHERE id = ?`), rec.ID)
		}
	}
	_ = tx.Rollback()
	rec.Status, rec.Reasons, rec.AppliedAt = StatusFailed, reasons, nil
	if err := t.recordFailure(ctx, rec); err != nil {
		rec.Reasons = append(rec.Reasons, "the failure itself could not be recorded: "+err.Error())
	}
	return rec, &failedErr{rec: rec}
}

// forget removes what a recovery that did not happen left in the records.
func (t *Target) forget(ctx context.Context, id string) {
	for _, s := range []string{`DELETE FROM kestiro_snapshots WHERE recovery_id = ?`, `DELETE FROM kestiro_saved WHERE recovery_id = ?`, `DELETE FROM kestiro_recoveries WHERE id = ?`} {
		_, _ = t.DB.ExecContext(ctx, t.d.rebind(s), id)
	}
}

type failedErr struct{ rec *Recovery }

func (e *failedErr) Error() string {
	return ErrVerifyFailed.Error() + ": " + strings.Join(e.rec.Reasons, "; ")
}
func (e *failedErr) Unwrap() error { return ErrVerifyFailed }

// recordFailure stores a failed recovery after its transaction rolled back.
func (t *Target) recordFailure(ctx context.Context, rec *Recovery) error {
	planJSON, _ := packPlan(rec.Plan)
	sessJSON, _ := json.Marshal(rec.Sessions)
	reasonsJSON, _ := json.Marshal(rec.Reasons)
	_, err := t.DB.ExecContext(ctx, t.d.rebind(`INSERT INTO kestiro_recoveries(id, sessions, status, digest, plan, approved_by, approval_ref, created_at, reasons)
		VALUES (?,?,?,?,?,?,?,?,?)`), rec.ID, string(sessJSON), string(StatusFailed), rec.Digest, planJSON, rec.ApprovedBy, rec.ApprovalRef,
		rec.CreatedAt.Format(timeFormat), string(reasonsJSON))
	return err
}

// verify re-reads every written row, compares it with the plan and runs
// the invariant checks. It returns failure reasons and a checksum.
func (t *Target) verify(ctx context.Context, q queryer, p *Plan) ([]string, []CheckResult, string, error) {
	var reasons []string
	h := sha256.New()
	var steps []*Step
	for i := range p.Steps {
		s := &p.Steps[i]
		switch {
		case !s.Write:
		case s.table == nil:
			reasons = append(reasons, fmt.Sprintf("%s: table can no longer be read", s.Ref))
		default:
			steps = append(steps, s)
		}
	}
	got, err := t.readSteps(ctx, q, steps, false)
	if err != nil {
		return nil, nil, "", err
	}
	for i, s := range steps {
		if !rowsMatch(s.table, got[i], s.Result) {
			reasons = append(reasons, fmt.Sprintf("%s does not match the plan after applying it", s.Ref))
		}
		fmt.Fprintf(h, "%s\x00%s\x00%s\n", s.Table, canonical(s.Key), canonical(writableOnly(s.table, got[i])))
	}
	if p.big != nil {
		wrong := 0
		if err := p.big.verify(ctx, q, func(g goal, _ Row) error {
			if wrong++; wrong <= 20 {
				reasons = append(reasons, fmt.Sprintf("%s does not match the plan after applying it", g.ref))
			}
			return nil
		}); err != nil {
			return nil, nil, "", err
		}
		if wrong > 20 {
			reasons = append(reasons, plural(wrong-20, "more row does", "more rows do")+" not match the plan after applying it")
		}
		fmt.Fprintf(h, "%s\n", p.big.checksum())
	}
	settings, err := loadSettings(ctx, t.d, q)
	if err != nil {
		return nil, nil, "", err
	}
	checks := t.runChecks(ctx, q, settings.Checks)
	for _, c := range checks {
		switch {
		case c.Error != "":
			reasons = append(reasons, fmt.Sprintf("Check %q could not run: %s", c.Name, c.Error))
		case !c.Passed:
			reasons = append(reasons, fmt.Sprintf("Check %q failed: %s break it", c.Name, plural(int(c.Breaking), "row", "rows")))
		}
	}
	return reasons, checks, hex.EncodeToString(h.Sum(nil)), nil
}

// runChecks runs invariant checks inside q. A check whose SQL fails is
// reported as an error. On PostgreSQL each check runs in a savepoint so a
// failing check does not abort the transaction.
func (t *Target) runChecks(ctx context.Context, q queryer, checks []Check) []CheckResult {
	var out []CheckResult
	for _, c := range checks {
		r := CheckResult{Name: c.Name}
		body := strings.TrimRight(strings.TrimSpace(c.SQL), ";")
		if t.Engine == Postgres {
			_, _ = q.ExecContext(ctx, `SAVEPOINT kestiro_check`)
		}
		err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM (`+body+`) AS kestiro_check`).Scan(&r.Breaking)
		if t.Engine == Postgres {
			if err != nil {
				_, _ = q.ExecContext(ctx, `ROLLBACK TO SAVEPOINT kestiro_check`)
			} else {
				_, _ = q.ExecContext(ctx, `RELEASE SAVEPOINT kestiro_check`)
			}
		}
		if err != nil {
			r.Error = err.Error()
		} else {
			r.Passed = r.Breaking == 0
		}
		out = append(out, r)
	}
	return out
}

func writableOnly(t *Table, r Row) Row {
	if r == nil {
		return nil
	}
	out := Row{}
	for _, c := range t.Writable() {
		if v, ok := r[c]; ok {
			out[c] = v
		}
	}
	return out
}

// rowsMatch compares rows on the columns Kestiro writes (generated columns
// are computed by the database).
func rowsMatch(t *Table, a, b Row) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return rowsEqual(writableOnly(t, a), writableOnly(t, b))
}

const recoveryCols = `id, sessions, status, digest, plan, approved_by, approval_ref, created_at, applied_at, undone_at, reasons, checksum, proposal, notes`

func (t *Target) scanRecovery(sc interface{ Scan(...any) error }, withPlan bool) (*Recovery, error) {
	var r Recovery
	var sessions, status, planJSON string
	var by, ref, created, applied, undone, reasons, sum, prop, notes sql.NullString
	var err error
	if err = sc.Scan(&r.ID, &sessions, &status, &r.Digest, &planJSON, &by, &ref, &created, &applied, &undone, &reasons, &sum, &prop, &notes); err != nil {
		return nil, err
	}
	r.Source, r.Status = t.Name, Status(status)
	_ = json.Unmarshal([]byte(sessions), &r.Sessions)
	r.ApprovedBy, r.ApprovalRef, r.Checksum = nullString(by), nullString(ref), nullString(sum)
	r.CreatedAt = parseTimeText(nullString(created))
	if ts := parseTimeText(nullString(applied)); !ts.IsZero() {
		r.AppliedAt = &ts
	}
	if ts := parseTimeText(nullString(undone)); !ts.IsZero() {
		r.UndoneAt = &ts
	}
	if reasons.Valid {
		_ = json.Unmarshal([]byte(reasons.String), &r.Reasons)
	}
	if notes.Valid {
		_ = json.Unmarshal([]byte(notes.String), &r.Notes)
	}
	if prop.Valid && prop.String != "" && prop.String != "null" {
		r.Proposal = &RuleProposal{}
		_ = json.Unmarshal([]byte(prop.String), r.Proposal)
	}
	if withPlan {
		if r.Plan, err = unpackPlan(planJSON); err != nil {
			return nil, fmt.Errorf("read recovery plan: %w", err)
		}
	}
	return &r, nil
}

// Recovery loads one recovery with its plan.
func (t *Target) Recovery(ctx context.Context, id string) (*Recovery, error) {
	return t.recovery(ctx, t.DB, id)
}

func (t *Target) recovery(ctx context.Context, q queryer, id string) (*Recovery, error) {
	row := q.QueryRowContext(ctx, t.d.rebind(`SELECT `+recoveryCols+` FROM kestiro_recoveries WHERE id = ?`), id)
	r, err := t.scanRecovery(row, true)
	if err == sql.ErrNoRows {
		return nil, ErrRecoveryNotFound
	}
	if err != nil {
		if isMissingTable(err) {
			return nil, ErrNotCaptured
		}
		return nil, err
	}
	return r, nil
}

// Recoveries lists recoveries, newest first, without plans.
func (t *Target) Recoveries(ctx context.Context) ([]Recovery, error) {
	rows, err := t.DB.QueryContext(ctx, `SELECT `+recoveryCols+` FROM kestiro_recoveries ORDER BY created_at DESC, id`)
	if err != nil {
		if isMissingTable(err) {
			return nil, ErrNotCaptured
		}
		return nil, err
	}
	defer rows.Close()
	var out []Recovery
	for rows.Next() {
		r, err := t.scanRecovery(rows, false)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

// attachTables fills the unexported table pointers of a loaded plan.
func (t *Target) attachTables(ctx context.Context, q queryer, p *Plan) error {
	sc := newSchemaCache(t.d, q)
	for i := range p.Steps {
		tbl, err := sc.get(ctx, p.Steps[i].Table)
		if err != nil {
			if errors.Is(err, errNoTable) {
				return fmt.Errorf("table %s no longer exists", displayTable(p.Steps[i].Table))
			}
			return err
		}
		p.Steps[i].table = tbl
	}
	return nil
}

// UndoOptions configure Undo.
type UndoOptions struct {
	ApprovedBy  string
	ApprovalRef string
	// LockTimeout as in ApplyOptions.
	LockTimeout time.Duration
}

// Undo returns every row a recovery wrote to its exact state before the
// recovery (REC-006). It refuses when any of those rows changed since, so it
// never overwrites later work, and when the undo window has ended.
func (t *Target) Undo(ctx context.Context, recoveryID string, o UndoOptions) (*Recovery, error) {
	if strings.TrimSpace(o.ApprovedBy) == "" {
		return nil, ErrApprovalRequired
	}
	ctx, unlock, err := t.lockShapes(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	settings, err := loadSettings(ctx, t.d, t.DB)
	if err != nil {
		return nil, err
	}
	tx, err := t.beginRecoveryTx(ctx, o.LockTimeout)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err := t.d.attribute(ctx, tx, Attribution{SessionID: recoveryID + "-undo", Actor: ActorSystem}); err != nil {
		return nil, err
	}
	rec, err := t.recovery(ctx, tx, recoveryID)
	if err != nil {
		return nil, err
	}
	if rec.Status != StatusVerified && rec.Status != StatusApplied {
		return nil, fmt.Errorf("recovery %s is %s, so there is nothing to undo", recoveryID, strings.ToLower(rec.Status.Label()))
	}
	if rec.AppliedAt != nil && t.now().Sub(*rec.AppliedAt) > settings.Retention {
		return nil, ErrUndoWindowOver
	}
	if err := outOfOrder(t.laterHolder(ctx, tx, recoveryID, rec.Sessions)); err != nil {
		return nil, err
	}
	run, replaced, movedOn, err := t.undoSchema(ctx, tx, recoveryID)
	if err != nil {
		return nil, t.busyErr(err)
	}
	if len(movedOn) > 0 {
		sort.Strings(movedOn)
		return nil, fmt.Errorf("%w: %s", ErrChangedSince, strings.Join(movedOn, ", "))
	}
	// Rows of a table that comes back as a whole need no step of their own.
	plan := *rec.Plan
	plan.Steps = nil
	for _, s := range rec.Plan.Steps {
		if s.Write && !replaced[s.Table] {
			plan.Steps = append(plan.Steps, s)
		}
	}
	if err := t.attachTables(ctx, tx, &plan); err != nil {
		return nil, err
	}
	snaps, err := t.snapshots(ctx, tx, recoveryID)
	if err != nil {
		return nil, err
	}
	for _, s := range rec.Plan.Steps {
		if _, ok := snaps[s.Seq]; s.Write && !ok {
			return nil, ErrUndoWindowOver
		}
	}
	// Of a recovery in bulk, the change history has what every row held.
	bulk := len(rec.Plan.Bulk) > 0
	expect := len(plan.Steps)
	for _, b := range rec.Plan.Bulk {
		if !replaced[b.Table] {
			expect += b.Rows
		}
	}
	// Refuse if anything changed since the recovery.
	current := map[int]Row{}
	check := func() error {
		var changed []string
		if bulk {
			back, err := t.planBack(ctx, tx, recoveryID, replaced, expect)
			if err != nil {
				return err
			}
			plan = *back
			return nil
		}
		steps := make([]*Step, len(plan.Steps))
		for i := range plan.Steps {
			steps[i] = &plan.Steps[i]
		}
		now, err := t.readSteps(ctx, tx, steps, true)
		if err != nil {
			return t.busyErr(err)
		}
		for i, s := range steps {
			if !rowsMatch(s.table, now[i], s.Result) {
				changed = append(changed, s.Ref)
			}
			current[s.Seq] = now[i]
		}
		if len(changed) > 0 {
			sort.Strings(changed)
			return fmt.Errorf("%w: %s", ErrChangedSince, strings.Join(changed, ", "))
		}
		return nil
	}
	if err := check(); err != nil {
		return nil, err
	}
	// Swapping tables ends the transaction, so on MySQL and MariaDB it
	// comes first, and goes back when anything after it fails.
	_, swaps := run.se.(swapEngine)
	broken := func(err error) (*Recovery, error) {
		if run.swap != nil {
			if rerr := run.swap.revert(context.WithoutCancel(ctx)); rerr != nil {
				err = fmt.Errorf("%w; %w", err, rerr)
			}
			_ = t.d.clearAttribution(context.WithoutCancel(ctx), tx)
		}
		return nil, err
	}
	if swaps {
		if err := run.before(ctx, t, tx); err != nil {
			return nil, t.busyErr(err)
		}
		if len(run.failed) > 0 {
			return nil, fmt.Errorf("undo: %s", strings.Join(run.failed, "; "))
		}
		if run.swap != nil {
			if err := t.d.(*mysqlDialect).again(ctx, tx); err != nil {
				return broken(err)
			}
			if err := check(); err != nil {
				return broken(err)
			}
		}
	}
	resume, err := t.pauseTriggers(ctx, tx, plan.writtenTables())
	if err != nil {
		return broken(t.busyErr(err))
	}
	// Reverse order: rows the recovery removed come back parents first,
	// rows it put back go children first.
	var writes []rowWrite
	for i := len(plan.Steps) - 1; i >= 0 && !bulk; i-- {
		s := &plan.Steps[i]
		before, cur := snaps[s.Seq], current[s.Seq]
		w := rowWrite{table: s.table, key: s.Key, ref: s.Ref}
		switch {
		case before == nil && cur == nil:
			continue
		case before == nil:
			w.kind = OpDelete
		case cur == nil:
			w.kind, w.set = OpInsert, before
		default:
			if w.kind, w.set = OpUpdate, difference(s.table, cur, before); len(w.set) == 0 {
				continue
			}
		}
		writes = append(writes, w)
	}
	if err := t.writeRows(ctx, tx, writes); err != nil {
		return broken(fmt.Errorf("undo %w", err))
	}
	goals := make([]goal, len(plan.Steps))
	for i := range plan.Steps {
		s := &plan.Steps[i]
		goals[i] = goal{table: s.table, key: s.Key, ref: s.Ref, want: snaps[s.Seq]}
	}
	if bulk {
		if err := t.writePlan(ctx, tx, &plan); err != nil {
			return broken(fmt.Errorf("undo %w", err))
		}
		goals = planGoals(&plan)
	}
	if stuck, err := t.settle(ctx, tx, goals, recoveryID+"-undo", plan.big); err != nil {
		return broken(t.busyErr(err))
	} else if len(stuck) > 0 {
		return broken(fmt.Errorf("undo: %s", strings.Join(stuck, "; ")))
	}
	// Check the exact prior state.
	now, err := t.readGoals(ctx, tx, goals)
	if err != nil {
		return broken(err)
	}
	for i, g := range goals {
		if !rowsMatch(g.table, now[i], g.want) {
			return broken(fmt.Errorf("undo %s: the row does not match its snapshot, so nothing was changed", g.ref))
		}
	}
	if err := plan.big.verify(ctx, tx, func(g goal, _ Row) error {
		return fmt.Errorf("undo %s: the row does not match its snapshot, so nothing was changed", g.ref)
	}); err != nil {
		return broken(err)
	}
	if err := resume(ctx); err != nil {
		return broken(err)
	}
	if !swaps {
		if err := run.before(ctx, t, tx); err != nil {
			return nil, t.busyErr(err)
		}
	}
	if len(run.failed) == 0 {
		if err := run.after(ctx, tx); err != nil {
			return broken(err)
		}
	}
	if len(run.failed) > 0 {
		return broken(fmt.Errorf("undo: %s", strings.Join(run.failed, "; ")))
	}
	at := t.now().UTC()
	if _, err := tx.ExecContext(ctx, t.d.rebind(`UPDATE kestiro_recoveries SET status = ?, undone_at = ? WHERE id = ?`), string(StatusUndone), at.Format(timeFormat), recoveryID); err != nil {
		return broken(err)
	}
	if err := t.d.clearAttribution(ctx, tx); err != nil {
		return broken(err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit undo: %w", err)
	}
	if run.swap != nil {
		if err := t.finishSwap(ctx, run); err != nil {
			rec.Notes = append(rec.Notes, err.Error())
		}
	}
	rec.Status, rec.UndoneAt = StatusUndone, &at
	return rec, nil
}

// snapshots reads the rows as they were before a recovery.
// planBack plans the way back from a recovery in bulk with the changes the
// recovery itself made, and refuses when a row changed since.
func (t *Target) planBack(ctx context.Context, q queryer, recoveryID string, without map[string]bool, expect int) (*Plan, error) {
	p, err := t.buildPlan(ctx, q, []string{recoveryID}, PlanOptions{undo: true, without: without}, true)
	if errors.Is(err, ErrNoChanges) {
		return nil, ErrUndoWindowOver
	}
	if err != nil {
		return nil, t.busyErr(err)
	}
	var changed []string
	for i := range p.Steps {
		s := &p.Steps[i]
		if !s.Write || s.Blocking || s.Kind != StepRestore && s.Kind != StepReinsert && s.Kind != StepDelete {
			changed = append(changed, s.Ref)
		}
	}
	if n := len(changed); n > 0 {
		sort.Strings(changed)
		if n > 20 {
			changed = append(changed[:20], fmt.Sprintf("and %d more", n-20))
		}
		return nil, fmt.Errorf("%w: %s", ErrChangedSince, strings.Join(changed, ", "))
	}
	if p.Summary.RowsWritten < expect {
		return nil, ErrUndoWindowOver // part of the history is gone
	}
	return p, nil
}

func (t *Target) snapshots(ctx context.Context, q queryer, recoveryID string) (map[int]Row, error) {
	rows, err := q.QueryContext(ctx, t.d.rebind(`SELECT seq, row_json FROM kestiro_snapshots WHERE recovery_id = ? ORDER BY seq`), recoveryID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int]Row{}
	for rows.Next() {
		var seq int
		var rj sql.NullString
		if err := rows.Scan(&seq, &rj); err != nil {
			return nil, err
		}
		if out[seq], err = decodeRow([]byte(rj.String)); err != nil {
			return nil, err
		}
	}
	return out, rows.Err()
}

// difference lists the fields to set so that cur becomes want.
func difference(t *Table, cur, want Row) Row {
	set := Row{}
	for _, f := range changedFields(cur, want) {
		if !isPK(t, f) && !isGenerated(t, f) && t.HasColumn(f) {
			set[f] = want[f]
		}
	}
	return set
}

// VerifyReport is the result of checking an applied recovery again.
type VerifyReport struct {
	RecoveryID string        `json:"recovery_id"`
	Status     Status        `json:"status"`
	OK         bool          `json:"ok"`
	Changed    []string      `json:"changed_since,omitempty"`
	Checks     []CheckResult `json:"checks,omitempty"`
	Checksum   bool          `json:"checksum_matches"`
}

// VerifyRecovery checks that the rows a recovery wrote still hold what it
// wrote and that the invariant checks pass now (REC-012).
func (t *Target) VerifyRecovery(ctx context.Context, id string) (*VerifyReport, error) {
	rec, err := t.Recovery(ctx, id)
	if err != nil {
		return nil, err
	}
	if rec.Plan == nil || rec.Plan.Digest == "" {
		return nil, ErrUndoWindowOver // the clean-up removed what to compare with
	}
	rep := &VerifyReport{RecoveryID: id, Status: rec.Status}
	if rec.Status != StatusVerified && rec.Status != StatusApplied {
		rep.OK = rec.Status == StatusUndone
		return rep, nil
	}
	if err := t.attachTables(ctx, t.DB, rec.Plan); err != nil {
		return nil, err
	}
	reasons, checks, sum, err := t.verify(ctx, t.DB, rec.Plan)
	if err != nil {
		return nil, err
	}
	rep.Checks = checks
	rep.Checksum = sum == rec.Checksum
	if len(rec.Plan.Bulk) > 0 {
		other, err := t.bulkChanged(ctx, t.DB, id, rec.Plan)
		if err != nil {
			return nil, err
		}
		rep.Changed = append(rep.Changed, other...)
		for _, r := range other {
			reasons = append(reasons, r+" changed since")
		}
		rep.Checksum = len(reasons) == 0
	}
	for _, r := range reasons {
		if strings.HasSuffix(r, "does not match the plan after applying it") {
			rep.Changed = append(rep.Changed, strings.TrimSuffix(r, " does not match the plan after applying it"))
		}
	}
	rep.OK = len(reasons) == 0 && rep.Checksum
	return rep, nil
}

// bulkChanged compares the rows a recovery in bulk wrote with what it wrote,
// and names the first ones that differ.
func (t *Target) bulkChanged(ctx context.Context, q queryer, id string, p *Plan) ([]string, error) {
	b := &bigWork{t: t, mine: func(s string, _ int64) bool { return s == id }, only: true, index: map[string]int32{}, byKey: map[rowHash]int32{}, activity: map[string]*TableActivity{}}
	expect := 0
	for _, part := range p.Bulk {
		expect += part.Rows
		if _, ok := b.index[part.Table]; ok {
			continue
		}
		tbl, err := t.d.describe(ctx, q, part.Table)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", displayTable(part.Table), err)
		}
		b.index[part.Table] = int32(len(b.tables))
		b.tables = append(b.tables, tbl)
	}
	if err := b.scan(ctx, q, 0); err != nil {
		return nil, err
	}
	if len(b.rows) < expect {
		return nil, ErrUndoWindowOver
	}
	for i := range b.rows {
		r := &b.rows[i]
		r.careful, r.kind = false, bigRestore
	}
	return b.unchanged(ctx, q, false)
}
