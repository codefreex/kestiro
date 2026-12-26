// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"fmt"

	"github.com/codefreex/kestiro/pkg/budget"
	"github.com/codefreex/kestiro/pkg/guard/aicheck"
	"github.com/codefreex/kestiro/pkg/guard/engine"
	"github.com/codefreex/kestiro/pkg/router"
	"github.com/codefreex/kestiro/pkg/router/config"
)

// grgResultCheck builds Guard's optional AI check from the user's settings.
// It is nil unless guard.ai_check.enabled is true. A settings file with a
// problem never stops Guard: its rules do not need that file.
func grgResultCheck(ctx context.Context, app *App, logf func(string, ...any)) (engine.ResultChecker, error) {
	path, err := config.Path(app.ConfigPath)
	if err != nil {
		return nil, err
	}
	cfg, err := config.Load(path)
	if err != nil {
		if logf != nil {
			logf("the settings file has a problem, so the AI check is not running. Guard's rules still apply. %v", err)
		}
		return nil, nil
	}
	if !cfg.Guard.AICheck.Enabled {
		return nil, nil
	}
	off := func(err error) error {
		return fmt.Errorf("the AI check is on but could not start: %w. To run Guard without it: kestiro config set guard.ai_check.enabled false", err)
	}
	ks, err := openKeyStore(ctx, cfg)
	if err != nil {
		return nil, off(err)
	}
	db, err := app.DB(ctx)
	if err != nil {
		return nil, off(err)
	}
	keySrc, routes := kestiroRuntime(ctx, app, cfg, ks)
	// Guard runs for days, so the per-command cap does not fit it; the day,
	// month and team caps do.
	ledger := budget.New(db, budget.Limits{PerDayUSD: cfg.Budget.PerDayUSD, PerMonthUSD: cfg.Budget.PerMonthUSD,
		Teams: cfg.Budget.Teams, AlertAt: cfg.Budget.AlertAt})
	rt, err := router.New(router.Options{Config: cfg, Keys: keySrc, CloudRoutes: routes, Ledger: ledger, Offline: app.Offline})
	if err != nil {
		return nil, off(err)
	}
	return aicheck.New(aicheck.Options{Settings: cfg.Guard.AICheck, Model: rt, Team: cfg.Budget.Team, Logf: logf}), nil
}
