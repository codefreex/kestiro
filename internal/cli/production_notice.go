// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"strings"

	"github.com/codefreex/kestiro/pkg/cloudclient"
	"github.com/codefreex/kestiro/pkg/gateway"
	"github.com/codefreex/kestiro/pkg/store"
)

// productionNotice tells a person that production use needs a plan. It is the
// only thing this program ever does about plans: it reads what is on this
// computer, contacts nobody, returns nothing, and no protection depends on it
// (FREE-FEATURES.md, GAP-035).
func productionNotice(app *App, environment, what string) {
	if !isProduction(environment) || linkedToOrganization() {
		return
	}
	app.Infof(`Note: %s counts as production. Kestiro is free for your own work and one test system; production
use needs a plan or a self-hosted licence: https://kestiro.io/pricing
Everything keeps working and protection stays fully on. Already have a plan? Run: kestiro cloud login`, what)
}

// gatewayProductionNotice does the same for a gateway, whose agents carry
// their environment in their access token.
func gatewayProductionNotice(ctx context.Context, app *App, db *store.DB) {
	tokens, err := gateway.NewTokenStore(db).List(ctx)
	if err != nil {
		return
	}
	for _, t := range tokens {
		if t.RevokedAt == nil && isProduction(t.Env) {
			productionNotice(app, t.Env, "the agent "+t.Agent)
			return
		}
	}
}

// captureProductionNotice covers databases: one on a server counts as
// production unless the person says otherwise, a local file does not.
func captureProductionNotice(app *App, environment, name string, localFile bool) {
	what := "the database " + name
	if strings.TrimSpace(environment) == "" && !localFile {
		environment, what = "production", what+" (add --env staging or --env lab if it is a test system)"
	}
	productionNotice(app, environment, what)
}

func isProduction(environment string) bool {
	switch strings.ToLower(strings.TrimSpace(environment)) {
	case "production", "prod", "live":
		return true
	}
	return false
}

// linkedToOrganization reports whether this computer belongs to an
// organization on Kestiro Cloud or on a company's own Kestiro server. The plan
// itself is that server's business, not this program's.
func linkedToOrganization() bool {
	home, err := store.Home()
	if err != nil {
		return false
	}
	p, err := cloudclient.LoadProfile(home)
	return err == nil && p != nil && (p.MachineOrgID != "" || p.OrgID != "")
}
