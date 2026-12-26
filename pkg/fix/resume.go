// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fix

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/router"
	"github.com/codefreex/kestiro/pkg/verify"
	"github.com/codefreex/kestiro/pkg/verify/checkpoint"
)

// A fix that was killed, stopped or cut off by a power cut continues where it
// was (INT-009). Every model answer is saved as soon as it is there, and so are
// the results of the builds and tests, so nothing is paid for or run twice.

// openSaved finds the steps of an interrupted fix of the same finding on the
// same commit with the same settings.
func (e *engine) openSaved(ctx context.Context) error {
	if e.o.Sandbox.DB == nil {
		return nil
	}
	h := sha256.New()
	fmt.Fprintf(h, "%q", []any{e.ri.Head, e.f.RuleID, e.f.Title, e.f.Location.File, e.f.Location.StartLine, e.f.EvidenceRef, e.fixer.String(), e.verifier.String(),
		e.o.Candidates, e.res.TestCmd, e.res.BuildCmd, e.o.Sandbox.Image, e.o.Offline})
	r, err := checkpoint.Open(ctx, e.o.Sandbox.DB, checkpoint.Job{Kind: "fix", ProjectID: e.o.ProjectID, Subject: e.f.UID, Fingerprint: hex.EncodeToString(h.Sum(nil))})
	if err != nil {
		return err
	}
	e.saved = r
	// The same run ID finds the branches of candidates that were tested before.
	id := e.runID
	if ok, err := r.Load(ctx, "run", &id); err != nil {
		return err
	} else if ok {
		e.runID, e.res.Resumed = id, true
		e.log("Continuing the fix of %s that was stopped earlier. What the model already wrote is used again", e.f.ID)
		return nil
	}
	e.save(ctx, "run", id)
	return nil
}

func (e *engine) load(ctx context.Context, step string, v any) bool {
	ok, err := e.saved.Load(ctx, step, v)
	if err != nil {
		e.log("%s", shortErr(err))
	}
	return ok && err == nil
}

// save keeps a finished step. A fix goes on when that is not possible.
func (e *engine) save(ctx context.Context, step string, v any) {
	if err := e.saved.Save(ctx, step, v); err != nil {
		e.log("%s", shortErr(err))
	}
}

// answer is a paid model answer. Failed says why it was of no use.
type answer[T any] struct {
	Value    *T      `json:"value,omitempty"`
	Failed   string  `json:"failed,omitempty"`
	Provider string  `json:"provider"`
	Model    string  `json:"model"`
	CostUSD  float64 `json:"cost_usd"`
}

// paid asks a model once: an answer saved by an interrupted run is used again.
func paid[T any](ctx context.Context, e *engine, step string, ask func() (*T, *router.Result, error)) (*T, *router.Result, error) {
	var a answer[T]
	if e.load(ctx, step, &a) && (a.Value != nil || a.Failed != "") {
		res := &router.Result{Provider: a.Provider, Model: a.Model, CostUSD: a.CostUSD}
		if a.Failed != "" {
			return nil, res, errors.New(a.Failed)
		}
		return a.Value, res, nil
	}
	v, res, err := ask()
	var ee *core.ExitError
	if res == nil || errors.As(err, &ee) || ctx.Err() != nil && err != nil {
		return v, res, err // there was no answer
	}
	a = answer[T]{Value: v, Provider: res.Provider, Model: res.Model, CostUSD: res.CostUSD}
	if err != nil {
		a.Value, a.Failed = nil, shortErr(err)
	}
	e.save(ctx, step, a)
	return v, res, err
}

// savedTest is a test that the model wrote.
type savedTest struct {
	Test    verify.ProofTest `json:"test"`
	Content string           `json:"content"`
	Use     verify.ModelUse  `json:"use"`
}

// writeTest asks for the regression test, or reads the saved one.
func (e *engine) writeTest(ctx context.Context, attempt int, prev *verify.ProofTest, prevOut string) (*verify.ProofTest, verify.ModelUse, error) {
	step := fmt.Sprintf("test-%d", attempt)
	var s savedTest
	if e.load(ctx, step, &s) {
		s.Test.Content = s.Content
		return &s.Test, s.Use, nil
	}
	pt, use, err := verify.GenerateProofTest(ctx, e.o.Models, verify.TestRequest{Finding: e.f, Root: e.base.Dir, Goal: verify.GoalReproduce,
		Task: "fix", Model: e.o.FixModel, Scope: e.o.Scope, Extra: rootCauseText(e.res.RootCause), Previous: prev, PreviousOutput: prevOut, Lang: e.lang})
	if err == nil {
		e.save(ctx, step, savedTest{Test: *pt, Content: pt.Content, Use: use})
	}
	return pt, use, err
}

// savedRegression is what came out of the search for a regression test.
type savedRegression struct {
	Info  *RegressionInfo   `json:"info,omitempty"`
	Test  *verify.ProofTest `json:"test,omitempty"`
	Text  string            `json:"text,omitempty"`
	Notes []string          `json:"notes,omitempty"`
	Use   verify.ModelUse   `json:"use"`
}

func (e *engine) loadRegression(ctx context.Context) bool {
	var s savedRegression
	if !e.load(ctx, "regression", &s) || s.Info != nil && s.Test == nil {
		return false
	}
	if s.Info != nil {
		s.Test.Content = s.Text
		s.Info.test = s.Test
	}
	e.res.Regression = s.Info
	e.res.Notes = append(e.res.Notes, s.Notes...)
	e.res.Models.Merge(s.Use)
	return true
}

func (e *engine) saveRegression(ctx context.Context, notes []string, use verify.ModelUse) {
	s := savedRegression{Info: e.res.Regression, Notes: notes, Use: use}
	if s.Info != nil {
		s.Test, s.Text = s.Info.test, s.Info.test.Content
	}
	e.save(ctx, "regression", s)
}

// savedCandidate is a candidate whose builds and tests are done.
type savedCandidate struct {
	Candidate Candidate `json:"candidate"`
	Diff      string    `json:"diff"`
	TestLog   string    `json:"test_log"`
	Notes     []string  `json:"notes,omitempty"`
}

// loadCandidate reads the results of a tested candidate into c. Its commit
// must still be in the repository.
func (e *engine) loadCandidate(ctx context.Context, c *Candidate) bool {
	var s savedCandidate
	if !e.load(ctx, fmt.Sprintf("candidate-%d", c.N), &s) || s.Candidate.N != c.N {
		return false
	}
	if s.Candidate.Commit != "" {
		if _, err := verify.Git(ctx, e.o.Root, "cat-file", "-e", s.Candidate.Commit+"^{commit}"); err != nil {
			return false
		}
		e.keep(ctx, c.N, s.Candidate.Commit)
	}
	*c = s.Candidate
	c.Diff, c.TestLog = s.Diff, s.TestLog
	e.res.Notes = append(e.res.Notes, s.Notes...)
	return true
}

func (e *engine) saveCandidate(ctx context.Context, c *Candidate, notes []string) {
	e.save(ctx, fmt.Sprintf("candidate-%d", c.N), savedCandidate{Candidate: *c, Diff: c.Diff, TestLog: c.TestLog, Notes: notes})
}
