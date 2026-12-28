// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"

	"github.com/codefreex/kestiro/pkg/budget"
	"github.com/codefreex/kestiro/pkg/guard"
	"github.com/codefreex/kestiro/pkg/guard/aicheck"
	"github.com/codefreex/kestiro/pkg/guard/engine"
)

// watchGuardRuntime keeps a Guard the console opened current until the server
// closes, and Close waits until what its checks learned is written.
func (s *Server) watchGuardRuntime(rt *guard.Runtime) {
	if s.runCtx.Err() != nil {
		return
	}
	s.wg.Add(1)
	go func() { defer s.wg.Done(); rt.Watch(s.runCtx) }()
}

// guardResultCheck builds Guard's optional AI check for the tools the console
// calls itself. It is nil unless the user turned it on in the settings file.
// A settings file with a problem never stops Guard.
func (s *Server) guardResultCheck(ctx context.Context) (engine.ResultChecker, error) {
	cfg, err := s.loadConfig()
	if err != nil {
		s.logf("the settings file has a problem, so Guard's AI check is not running: %v", err)
		return nil, nil
	}
	if !cfg.Guard.AICheck.Enabled {
		return nil, nil
	}
	ks, err := s.keyStore(ctx, cfg)
	if err != nil {
		return nil, err
	}
	ledger := budget.New(s.o.DB, budget.Limits{PerDayUSD: cfg.Budget.PerDayUSD, PerMonthUSD: cfg.Budget.PerMonthUSD,
		Teams: cfg.Budget.Teams, AlertAt: cfg.Budget.AlertAt})
	rt, err := s.modelRouter(ctx, cfg, ks, ledger)
	if err != nil {
		return nil, err
	}
	return aicheck.New(aicheck.Options{Settings: cfg.Guard.AICheck, Model: rt, Team: cfg.Budget.Team, Logf: s.logf}), nil
}
