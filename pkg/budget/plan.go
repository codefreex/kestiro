// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package budget

import (
	"context"
	"errors"
	"fmt"
	"math"

	"github.com/codefreex/kestiro/pkg/core"
)

// Price is the cost of one million tokens in USD.
type Price struct {
	InputPerMTok  float64 `json:"input_per_mtok"`
	OutputPerMTok float64 `json:"output_per_mtok"`
	// Known is false when this is the cautious fallback for a model with no price set.
	Known bool `json:"known"`
}

// Cost returns the USD cost of the given token counts.
func (p Price) Cost(in, out int64) float64 {
	return float64(in)/1e6*p.InputPerMTok + float64(out)/1e6*p.OutputPerMTok
}

// PlanItem is one planned model call (or a batch of identical calls).
type PlanItem struct {
	Label string `json:"label"`
	// Model is provider:model.
	Model           string `json:"model"`
	Calls           int    `json:"calls"`
	InputTokens     int64  `json:"input_tokens"`
	MaxOutputTokens int64  `json:"max_output_tokens"`
	Price           Price  `json:"price"`
}

// PlanLine is the cost range of one item.
type PlanLine struct {
	PlanItem
	LowUSD  float64 `json:"low_usd"`
	HighUSD float64 `json:"high_usd"`
}

// CostPlan is what a job is expected to cost before anything is spent.
type CostPlan struct {
	Lines        []PlanLine     `json:"lines"`
	LowUSD       float64        `json:"low_usd"`
	HighUSD      float64        `json:"high_usd"`
	Windows      []WindowStatus `json:"budgets"`
	RemainingUSD float64        `json:"remaining_usd"`
	// Fits is true when even the high estimate fits every budget.
	Fits bool `json:"fits"`
	// MayStopEarly is true when the low estimate fits but the high one does not.
	MayStopEarly bool     `json:"may_stop_early"`
	Notes        []string `json:"notes,omitempty"`
}

// InputMargin covers the gap between the character-based token estimate and
// real tokenizers. The router reserves Worst(price, in, maxOut) before each
// call and the plan's high end uses the same formula, so a plan that says it
// fits is never refused at the first call.
const InputMargin = 1.3

// Estimate bounds: the high end is the reservation the router will make;
// the low end assumes short answers.
const outputShareLow = 0.15

// Worst is the most one call can cost: the input estimate plus InputMargin,
// and an answer as long as allowed.
func Worst(p Price, inputTokens, maxOutputTokens int64) float64 {
	return p.Cost(int64(math.Ceil(float64(inputTokens)*InputMargin)), maxOutputTokens)
}

// Plan prices the items and compares them with what is left in every budget
// for s. It spends nothing.
func (l *Ledger) Plan(ctx context.Context, s Scope, items []PlanItem) (*CostPlan, error) {
	p := &CostPlan{}
	unknown := map[string]bool{}
	for _, it := range items {
		calls := it.Calls
		if calls < 1 {
			calls = 1
		}
		low := it.Price.Cost(it.InputTokens, int64(float64(it.MaxOutputTokens)*outputShareLow)) * float64(calls)
		high := Worst(it.Price, it.InputTokens, it.MaxOutputTokens) * float64(calls)
		p.Lines = append(p.Lines, PlanLine{PlanItem: it, LowUSD: low, HighUSD: high})
		p.LowUSD += low
		p.HighUSD += high
		if !it.Price.Known && !unknown[it.Model] {
			unknown[it.Model] = true
			p.Notes = append(p.Notes, fmt.Sprintf("No price is set for %s, so a cautious estimate is used. Set it with kestiro config set 'prices.\"%s\".input_per_mtok' <usd> (and output_per_mtok).", it.Model, it.Model))
		}
	}
	if l != nil {
		ws, err := l.Status(ctx, s)
		if err != nil {
			return nil, err
		}
		p.Windows = ws
	}
	p.RemainingUSD = math.Inf(1)
	for _, w := range p.Windows {
		p.RemainingUSD = math.Min(p.RemainingUSD, w.RemainingUSD)
	}
	p.Fits = p.HighUSD <= p.RemainingUSD
	p.MayStopEarly = !p.Fits && p.LowUSD <= p.RemainingUSD
	if math.IsInf(p.RemainingUSD, 1) {
		p.RemainingUSD = -1 // no cap; JSON cannot hold infinity
		p.Notes = append(p.Notes, "No budget cap applies. Set one with --budget or budget.per_command_usd.")
	}
	return p, nil
}

// Partial is the result of Run: what finished, and why the rest did not.
type Partial[R any] struct {
	Done    []R `json:"done"`
	Skipped int `json:"skipped"`
	// Stopped is the budget stop, if any.
	Stopped *ExceededError `json:"-"`
}

// Run calls fn for each item in order and keeps every result. It stops at the
// first budget stop and returns the results so far with an error whose exit
// code is 4 (partial) when anything finished or the job already spent money,
// or 3 (refused) when nothing could start. Other errors stop the run and are returned as they are, with
// the results so far.
func Run[T, R any](ctx context.Context, items []T, fn func(context.Context, T) (R, error)) (Partial[R], error) {
	var p Partial[R]
	for i, it := range items {
		if err := ctx.Err(); err != nil {
			p.Skipped = len(items) - i
			return p, err
		}
		r, err := fn(ctx, it)
		if err != nil {
			p.Skipped = len(items) - i
			var ee *ExceededError
			if errors.As(err, &ee) {
				p.Stopped = ee
				stop := *ee
				// Money already spent by this job (for example a step that
				// failed after a paid call) also makes the stop partial.
				stop.Partial = ee.Partial || len(p.Done) > 0
				code := core.ExitRefused
				if stop.Partial {
					code = core.ExitPartial
				}
				return p, &core.ExitError{Code: code, Err: fmt.Errorf("%w (%d of %d steps finished)", &stop, len(p.Done), len(items))}
			}
			return p, err
		}
		p.Done = append(p.Done, r)
	}
	return p, nil
}
