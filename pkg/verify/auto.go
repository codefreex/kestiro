// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package verify

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/codefreex/kestiro/pkg/budget"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/scan"
	"github.com/codefreex/kestiro/pkg/store"
	"github.com/codefreex/kestiro/pkg/verify/checkpoint"
)

func init() {
	// What an automatic check found, so the next scan of the same code does
	// not pay for the same check again.
	store.Register("verify_auto", 1, `
CREATE TABLE verify_auto (
	project_id  TEXT NOT NULL,
	finding_uid TEXT NOT NULL,
	fingerprint TEXT NOT NULL,
	outcome     TEXT NOT NULL,
	reason      TEXT NOT NULL,
	checked_at  TEXT NOT NULL,
	PRIMARY KEY (project_id, finding_uid)
);
`)
}

// Default limits of an automatic check after a scan.
const (
	DefaultAutoFindings = 10
	DefaultAutoTime     = 30 * time.Minute
)

// Stopped says why an automatic check ended before every finding was
// checked.
type Stopped string

const (
	StoppedBudget      Stopped = "budget"
	StoppedTime        Stopped = "time"
	StoppedLimit       Stopped = "limit"
	StoppedInterrupted Stopped = "interrupted"
	StoppedNoIsolation Stopped = "no_isolation"
	StoppedNoModel     Stopped = "no_model"
	StoppedErrors      Stopped = "errors"
	StoppedAgents      Stopped = "stop_agents"
)

// ErrAgentsStopped is the cause of a context that Stop agents ended.
var ErrAgentsStopped = errors.New("Stop agents was used")

// AutoOptions configure RunAuto. Options.Actor, Attempts and the rest work
// as in Run.
type AutoOptions struct {
	Options
	// ScanID keys the saved progress, so kestiro scan --resume continues.
	ScanID string
	// Findings are the scan's findings. Only open critical and high ones that
	// are not confirmed yet are checked.
	Findings []findings.Finding
	// Max is how many findings may be checked in this run (0: the default).
	Max int
	// MaxTime stops new checks after this long (0: the default).
	MaxTime time.Duration
	// AgentsStopped is set while Stop agents is on: nothing is run then.
	AgentsStopped string
	Progress      func(AutoProgress)
}

// AutoProgress is where an automatic check is.
type AutoProgress struct {
	Total     int `json:"total"`
	Done      int `json:"done"`
	Confirmed int `json:"confirmed"`
	// Current is the finding being checked now, for example KST-12.
	Current string `json:"current,omitempty"`
}

// AutoItem is one checked finding.
type AutoItem struct {
	ID       string          `json:"id"`
	UID      string          `json:"uid"`
	Title    string          `json:"title"`
	Severity core.Severity   `json:"severity"`
	Outcome  Outcome         `json:"outcome"`
	Text     string          `json:"outcome_text"`
	Reason   string          `json:"reason"`
	Label    core.ProofLabel `json:"label"`
	Proof    string          `json:"proof,omitempty"`
	CostUSD  float64         `json:"cost_usd"`
}

// AutoResult is what an automatic check did.
type AutoResult struct {
	Items     []AutoItem `json:"items"`
	Confirmed int        `json:"confirmed"`
	CostUSD   float64    `json:"cost_usd"`
	// Before are findings checked by an earlier scan on the same code.
	Before []string `json:"checked_before,omitempty"`
	// Secrets need a live check with the provider, and Settings are read from
	// the file by a rule: neither has anything to run in isolation. Pipeline
	// scripts that a stranger's text can get into are run, see Items.
	Secrets  []string `json:"secrets,omitempty"`
	Settings []string `json:"settings,omitempty"`
	// Left are findings that were not checked.
	Left    []string `json:"left,omitempty"`
	Stopped Stopped  `json:"stopped,omitempty"`
	// Why explains Stopped in plain words.
	Why     string `json:"why,omitempty"`
	Resumed bool   `json:"resumed,omitempty"`
}

// RunAuto reproduces a scan's serious findings, most serious first. A
// finding becomes Confirmed only through Run, that is with a reproduced and
// signed proof. A test that does not show the flaw never hides a finding
// here: the label and status stay, because nobody asked for that finding to
// be judged and one generated test can miss. kestiro verify <id> decides.
//
// A missing model or container engine is not an error: Stopped says so.
func RunAuto(ctx context.Context, o AutoOptions) (*AutoResult, error) {
	if o.Store == nil || o.Sandbox == nil {
		return nil, errors.New("check findings: no store or sandbox")
	}
	if o.Max <= 0 {
		o.Max = DefaultAutoFindings
	}
	if o.MaxTime <= 0 {
		o.MaxTime = DefaultAutoTime
	}
	o.keepOpen = true
	db := o.DB
	if db == nil {
		db = o.Sandbox.DB
	}
	res := &AutoResult{Items: []AutoItem{}}
	todo := res.pick(o.Findings)
	if len(todo) == 0 && len(res.Secrets) == 0 {
		// Nothing to check. Go on only to close a check that was interrupted.
		if old, err := LoadAutoState(ctx, db, o.ProjectID, o.ScanID); err != nil || old == nil || old.Status == AutoDone {
			return res, err
		}
	}
	state := keepAutoState(ctx, db, &o)
	err := o.runAuto(ctx, db, res, todo, state)
	state.finish(ctx, res, err)
	if err != nil {
		return nil, err
	}
	return res, nil
}

func (o *AutoOptions) runAuto(ctx context.Context, db *store.DB, res *AutoResult, todo []findings.Finding, state *autoKeeper) error {
	saved, err := checkpoint.Open(ctx, db, checkpoint.Job{Kind: "scan-verify", ProjectID: o.ProjectID, Subject: o.ScanID})
	if err != nil {
		return err
	}
	total, done := len(todo), 0
	// What an interrupted run already did, then what an earlier scan did on
	// the same code, is taken out of rest.
	rest, next := make([]findings.Finding, 0, len(todo)), 0
	report := func(cur string) {
		p := AutoProgress{Total: total, Done: done, Confirmed: res.Confirmed, Current: cur}
		left := append([]string(nil), res.Left...)
		for _, f := range rest[next:] {
			left = append(left, f.ID)
		}
		state.progress(ctx, p, left)
		if o.Progress != nil {
			o.Progress(p)
		}
	}
	add := func(it AutoItem) {
		res.Items = append(res.Items, it)
		res.CostUSD += it.CostUSD
		if it.Outcome == Reproduced {
			res.Confirmed++
		}
		done++
	}
	for _, f := range o.Findings { // confirmed before the interruption
		var it AutoItem
		if f.Label != core.LabelVerified {
			continue
		} else if ok, err := saved.Load(ctx, "finding:"+f.UID, &it); err != nil {
			return err
		} else if ok {
			res.Resumed = true
			total++
			add(it)
		}
	}
	for _, f := range todo {
		var it AutoItem
		if ok, err := saved.Load(ctx, "finding:"+f.UID, &it); err != nil {
			return err
		} else if ok {
			res.Resumed = true
			add(it)
			continue
		}
		if known, err := o.checkedBefore(ctx, db, &f); err != nil {
			return err
		} else if known {
			res.Before = append(res.Before, f.ID)
			done++
			continue
		}
		rest = append(rest, f)
	}
	stop := func(from int, s Stopped, why string) {
		res.Stopped, res.Why, next = s, why, len(rest)
		for _, f := range rest[from:] {
			res.Left = append(res.Left, f.ID)
		}
	}
	if len(rest) == 0 {
		report("")
		return saved.Finish(ctx)
	}
	report("")

	const noModel = "no AI model is connected to write the tests"
	if o.Model == nil { // do first what needs none
		sort.SliceStable(rest, func(i, j int) bool { return !NeedsModel(&rest[i]) && NeedsModel(&rest[j]) })
	}
	if o.AgentsStopped != "" {
		stop(0, StoppedAgents, o.AgentsStopped)
	} else if o.Model == nil && NeedsModel(&rest[0]) {
		stop(0, StoppedNoModel, noModel)
	} else if _, err := o.Sandbox.ForLang(DetectLang(o.Root, rest[0].Location.File)).Select(ctx, sandbox.PurposeVerify); err != nil {
		var ee *core.ExitError
		if !errors.As(err, &ee) {
			return err
		}
		stop(0, StoppedNoIsolation, ee.Err.Error())
	}
	if res.Stopped != "" {
		return saved.Finish(ctx) // nothing was started
	}

	interrupted := func(i int) {
		if errors.Is(context.Cause(ctx), ErrAgentsStopped) {
			stop(i, StoppedAgents, ErrAgentsStopped.Error())
			return
		}
		stop(i, StoppedInterrupted, "it was interrupted")
	}
	deadline := o.now().Add(o.MaxTime)
	noPackages := map[string]bool{} // project folders whose packages do not install
	failed, checked := 0, 0
	for i, f := range rest {
		next = i
		switch {
		case ctx.Err() != nil:
			interrupted(i)
		case o.Model == nil && NeedsModel(&f):
			stop(i, StoppedNoModel, noModel)
		case checked >= o.Max:
			stop(i, StoppedLimit, fmt.Sprintf("a scan checks up to %d findings", o.Max))
		case o.now().After(deadline):
			stop(i, StoppedTime, fmt.Sprintf("the time limit of %s was reached", o.MaxTime))
		}
		if res.Stopped != "" {
			break
		}
		l := DetectLang(o.Root, f.Location.File)
		folder := l.Dir + "|" + l.Plan.Root + "|" + l.Plan.Manager
		if noPackages[folder] {
			res.Left = append(res.Left, f.ID)
			done++
			continue
		}
		report(f.ID)
		o.log("Checking %s: %s", f.ID, f.Title)
		r, err := Run(ctx, o.Options, f.UID)
		if ctx.Err() != nil {
			interrupted(i)
			break
		}
		if err != nil {
			if budget.IsExceeded(err) {
				stop(i, StoppedBudget, redact.String(err.Error()))
				break
			}
			o.log("%s could not be checked: %v", f.ID, err)
			res.Left = append(res.Left, f.ID)
			done++
			if failed++; failed >= 3 {
				stop(i+1, StoppedErrors, redact.String(err.Error()))
				break
			}
			continue
		}
		failed = 0
		checked++
		it := AutoItem{ID: f.ID, UID: f.UID, Title: f.Title, Severity: f.Severity, Outcome: r.Outcome, Text: r.Text, Reason: r.Reason,
			Label: r.Label, Proof: r.Proof, CostUSD: r.Models.CostUSD}
		add(it)
		if r.Blocked == BlockedPackages {
			// Try again next time: this says nothing about the finding.
			noPackages[folder] = true
			continue
		}
		if err := saved.Save(ctx, "finding:"+f.UID, it); err != nil {
			return err
		}
		if err := o.remember(ctx, db, &f, r); err != nil {
			return err
		}
	}
	next = len(rest)
	report("")
	if res.Stopped != "" {
		return nil // kestiro scan --resume continues here
	}
	return saved.Finish(ctx)
}

// pick returns the findings to check, most serious and most likely first,
// and sorts out the ones that need something else.
func (r *AutoResult) pick(all []findings.Finding) []findings.Finding {
	var out []findings.Finding
	for _, f := range all {
		if f.Severity != core.SevCritical && f.Severity != core.SevHigh || f.Label == core.LabelVerified || !findings.ActiveStatus(f.Status) {
			continue
		}
		switch scan.Kind(f.Kind) {
		case scan.KindSecrets:
			r.Secrets = append(r.Secrets, f.ID)
		case scan.KindConfig, scan.KindCI:
			if scan.RunnableCIRule(f.RuleID) {
				out = append(out, f)
				continue
			}
			r.Settings = append(r.Settings, f.ID)
		default:
			out = append(out, f)
		}
	}
	rank := func(f findings.Finding) int {
		n := 0
		if f.Severity != core.SevCritical {
			n += 2
		}
		if f.Label != core.LabelLikely {
			n++
		}
		return n
	}
	sort.SliceStable(out, func(i, j int) bool {
		if a, b := rank(out[i]), rank(out[j]); a != b {
			return a < b
		}
		return out[i].Seq < out[j].Seq
	})
	return out
}

func (o *Options) checkedBefore(ctx context.Context, db *store.DB, f *findings.Finding) (bool, error) {
	if db == nil {
		return false, nil
	}
	var fp string
	err := db.QueryRowContext(ctx, `SELECT fingerprint FROM verify_auto WHERE project_id=? AND finding_uid=?`, o.ProjectID, f.UID).Scan(&fp)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read earlier checks: %w", err)
	}
	return fp == o.fingerprint(f, GoalReproduce, "auto"), nil
}

func (o *Options) remember(ctx context.Context, db *store.DB, f *findings.Finding, r *Result) error {
	if db == nil {
		return nil
	}
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if _, err := db.ExecContext(sctx, `INSERT INTO verify_auto(project_id, finding_uid, fingerprint, outcome, reason, checked_at) VALUES(?,?,?,?,?,?)
		ON CONFLICT(project_id, finding_uid) DO UPDATE SET fingerprint=excluded.fingerprint, outcome=excluded.outcome, reason=excluded.reason, checked_at=excluded.checked_at`,
		o.ProjectID, f.UID, o.fingerprint(f, GoalReproduce, "auto"), string(r.Outcome), r.Reason, o.now().Format(time.RFC3339)); err != nil {
		return fmt.Errorf("save the check: %w", err)
	}
	return nil
}
