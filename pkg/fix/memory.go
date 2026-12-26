// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fix

import (
	"context"
	"errors"

	"github.com/codefreex/kestiro/pkg/memory"
)

// MemoryUse reports how the fix memory took part in a run (FIX-013).
type MemoryUse struct {
	// Used are the memory entries shown to the fixing model.
	Used []string `json:"used,omitempty"`
	// Recorded is the entry this run was saved as.
	Recorded string `json:"recorded,omitempty"`
	// Outcome is what was saved: success only when the fix passed every
	// check; failure otherwise, with the check that stopped it.
	Outcome string `json:"outcome,omitempty"`
	// Retired are entries retired because this run, which reused them, did
	// not produce a passing fix.
	Retired []string `json:"retired,omitempty"`
}

func (e *engine) memoryScope() memory.Scope {
	return memory.Scope{OrgID: e.o.MemoryOrg, ProjectID: e.o.ProjectID, RepoKey: memory.RepoKey(e.ri.Remote, e.o.Root)}
}

func (e *engine) memoryKey() memory.Key {
	lang := memory.LanguageOf(e.f.Location.File)
	if lang == "" && e.lang.Name != "unknown" {
		lang = e.lang.Name
	}
	return memory.KeyFor(&e.f.Finding, e.base.Dir, lang)
}

// memoryQuiet reports memory errors that are expected states, not faults.
func memoryQuiet(err error) bool {
	return errors.Is(err, memory.ErrFrozen) || errors.Is(err, memory.ErrOff) || errors.Is(err, memory.ErrExcluded)
}

// recall finds earlier fixes of similar findings and keeps the prompt block
// for the candidates. Memory never stops a fix: errors become a note.
func (e *engine) recall(ctx context.Context) {
	m := e.o.Memory
	if m == nil {
		return
	}
	scope := e.memoryScope()
	q := memory.Query{Scope: scope, Key: e.memoryKey(), ExcludeFingerprint: e.f.Fingerprint}
	if e.o.MemoryEval {
		q.ExcludeRepos = []string{scope.RepoKey}
	}
	ms, err := m.Retrieve(ctx, q)
	if err != nil {
		e.note("Fix memory could not be read (%s); candidates were written without it.", shortErr(err))
		return
	}
	if len(ms) == 0 {
		return
	}
	e.memo = memory.PromptBlock(ms)
	use := &MemoryUse{}
	for _, x := range ms {
		use.Used = append(use.Used, x.Entry.ID)
	}
	e.res.Memory = use
	if err := m.MarkUsed(ctx, e.runID, scope, e.f.ID, use.Used); err != nil && !memoryQuiet(err) {
		e.note("Fix memory use could not be saved: %s", shortErr(err))
	}
	e.log("Using %d earlier fixes of similar findings from fix memory", len(ms))
}

// learn saves the outcome (Learn step, 16 §2). Only a winner that passed
// every check is saved as a success (GAP-107); otherwise the run is saved
// as a failure with the check that stopped the best candidate. The entries
// this run reused are credited or charged.
func (e *engine) learn(ctx context.Context, win *Candidate, ranked []*Candidate) {
	m := e.o.Memory
	if m == nil {
		return
	}
	// GAP-107: a usable winner is learned as a success only when every
	// check actually ran and passed. Usable() lets "not checked" through, so
	// the regression test (failing before, passing after; it is also the
	// flaw re-check) must be shown here.
	verified := win != nil && e.res.Regression != nil && e.res.Regression.FailedBefore &&
		win.RegressionPassed != nil && *win.RegressionPassed && win.ProofGone != nil && *win.ProofGone
	if e.res.Memory != nil && len(e.res.Memory.Used) > 0 && (verified || win == nil) {
		// A winner that could not be fully checked neither credits nor
		// charges the entries it reused.
		retired, err := m.Settle(ctx, e.runID, verified)
		if err != nil && !memoryQuiet(err) {
			e.note("Fix memory reuse could not be saved: %s", shortErr(err))
		}
		e.res.Memory.Retired = retired
	}
	x := memory.Experience{Scope: e.memoryScope(), FindingRef: e.f.ID, FindingFingerprint: e.f.Fingerprint, Key: e.memoryKey(),
		FixModel: e.res.Fixer, RunID: e.runID}
	if win != nil {
		x.PromptSHA256 = win.PromptSHA256
	} else if len(ranked) > 0 {
		x.PromptSHA256 = ranked[0].PromptSHA256
	}
	if rc := e.res.RootCause; rc != nil {
		x.RootCause, x.Approach = rc.Cause, rc.Approach
	}
	if win != nil && !verified {
		x.Outcome = memory.OutcomeFailure
		x.FailedGate = "no regression test showed the flaw before and the fix after"
		if win.Model != "" {
			x.FixModel = win.Model
		}
	} else if win != nil {
		x.Outcome = memory.OutcomeSuccess
		x.PatchSummary, x.Diff = win.Summary, win.Diff
		x.FilesChanged, x.LinesAdded, x.LinesDeleted = len(win.Files), win.Added, win.Deleted
		x.TestPassed = true
		if win.Model != "" {
			x.FixModel = win.Model
		}
	} else {
		x.Outcome = memory.OutcomeFailure
		x.FailedGate = "no candidate was written"
		for _, c := range ranked {
			if c.Discarded != "" {
				x.FailedGate = c.Discarded
				break
			}
		}
	}
	ent, err := m.Record(ctx, x)
	if err != nil {
		if !memoryQuiet(err) {
			e.note("Fix memory could not be saved: %s", shortErr(err))
		}
		return
	}
	if e.res.Memory == nil {
		e.res.Memory = &MemoryUse{}
	}
	e.res.Memory.Recorded, e.res.Memory.Outcome = ent.ID, string(ent.Outcome)
}
