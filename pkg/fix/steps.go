// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fix

import (
	"context"
	"time"

	"github.com/codefreex/kestiro/pkg/redact"
)

// Step states.
const (
	StepRunning = "running"
	StepDone    = "done"
	StepFailed  = "failed"
	StepSkipped = "skipped"
)

// Step kinds, in the order they usually come in.
const (
	StepPrepare   = "prepare"
	StepBaseline  = "baseline"
	StepLinters   = "linters"
	StepRootCause = "root_cause"
	StepFailing   = "failing_test"
	StepWrite     = "write"
	StepBuild     = "build"
	StepTests     = "tests"
	StepFlaw      = "flaw"
	StepFiles     = "files"
	StepReview    = "review"
	StepPick      = "pick"
	StepNotes     = "release_notes"
	StepPropose   = "propose"
)

// Step is one thing a fix run did or is doing, for the live view (UI-004).
type Step struct {
	N         int         `json:"n"`
	Kind      string      `json:"kind"`
	Title     string      `json:"title"`
	State     string      `json:"state"`
	Candidate int         `json:"candidate,omitempty"`
	Detail    string      `json:"detail,omitempty"`
	StartedAt time.Time   `json:"started_at"`
	EndedAt   *time.Time  `json:"ended_at,omitempty"`
	Tests     *TestCounts `json:"tests,omitempty"`
}

type stepsKey struct{}

// WithSteps has every fix that runs with the context report its steps to fn,
// next to what Options.OnStep gets.
func WithSteps(ctx context.Context, fn func(Step)) context.Context {
	return context.WithValue(ctx, stepsKey{}, fn)
}

// step starts a step. The function it returns ends it.
func (e *engine) step(kind string, candidate int, title string) func(state, detail string, tests *TestCounts) {
	e.log("%s", title)
	i := len(e.res.Steps)
	e.res.Steps = append(e.res.Steps, Step{N: i + 1, Kind: kind, Title: redact.String(title), State: StepRunning, Candidate: candidate, StartedAt: e.now()})
	e.tell(i)
	return func(state, detail string, tests *TestCounts) {
		s := &e.res.Steps[i]
		if s.State != StepRunning {
			return
		}
		end := e.now()
		s.State, s.Detail, s.EndedAt, s.Tests = state, clipText(oneParagraph(detail), 400), &end, tests
		e.tell(i)
	}
}

func (e *engine) tell(i int) {
	if e.o.OnStep != nil {
		e.o.OnStep(e.res.Steps[i])
	}
	if e.onStep != nil {
		e.onStep(e.res.Steps[i])
	}
}

// stopSteps ends what was still running when a run ends early.
func (e *engine) stopSteps(why string) {
	end := e.now()
	for i := range e.res.Steps {
		if s := &e.res.Steps[i]; s.State == StepRunning {
			s.State, s.Detail, s.EndedAt = StepFailed, clipText(oneParagraph(why), 400), &end
			e.tell(i)
		}
	}
}
