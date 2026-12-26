// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package missions

import (
	"context"

	"github.com/codefreex/kestiro/pkg/budget"
	"github.com/codefreex/kestiro/pkg/router"
)

// ModelRequest is one model call of a mission.
type ModelRequest struct {
	// Model overrides the routed model (provider:model); empty routes the
	// "tasks" task (Kestiro AI credits, the task's model or the default).
	Model    string
	System   string
	Messages []router.Message
	// MaxTokens caps the answer.
	MaxTokens int
	// MissionID tags the budget ledger.
	MissionID string
	// MaxUSD is the most the call may cost (router.Request.MaxUSD).
	MaxUSD float64
}

// ModelResult is a completed call.
type ModelResult struct {
	Text         string
	Provider     string
	Model        string
	InputTokens  int64
	OutputTokens int64
	CostUSD      float64
}

// Model answers mission model calls. Production uses RouterModel, which
// redacts, budgets and retries every call (package router).
type Model interface {
	Complete(ctx context.Context, req ModelRequest) (*ModelResult, error)
}

// ModelTask is the router task missions use.
const ModelTask = "tasks"

// RouterModel adapts a router. scope is the budget scope of the process;
// each call records its mission id as the job.
func RouterModel(rt *router.Router, scope budget.Scope) Model {
	return &routerModel{rt: rt, scope: scope}
}

type routerModel struct {
	rt    *router.Router
	scope budget.Scope
}

func (m *routerModel) Complete(ctx context.Context, req ModelRequest) (*ModelResult, error) {
	sc := m.scope
	sc.Task = ModelTask
	if req.MissionID != "" {
		sc.JobID = req.MissionID
	}
	res, err := m.rt.Complete(ctx, router.Request{
		Task: ModelTask, Model: req.Model, System: req.System, Messages: req.Messages,
		MaxTokens: req.MaxTokens, Scope: sc, MaxUSD: req.MaxUSD,
	})
	if err != nil {
		return nil, err
	}
	model := res.Provider + ":" + res.Model
	if res.ServedModel != "" {
		model = res.Provider + ":" + res.ServedModel
	}
	return &ModelResult{Text: res.Text, Provider: res.Provider, Model: model,
		InputTokens: res.Usage.InputTokens, OutputTokens: res.Usage.OutputTokens, CostUSD: res.CostUSD}, nil
}
