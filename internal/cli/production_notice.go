// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"strings"

	"github.com/codefreex/kestiro/pkg/cloudclient"
	"github.com/codefreex/kestiro/pkg/gateway"
	"github.com/codefreex/kestiro/pkg/store"
)

// productionNotice tells a person who runs this program in production that
// Kestiro Cloud exists. The program is free for that use (Apache License 2.0)
// and the note must never say or hint otherwise. It reads what is on this
// computer, contacts nobody, returns nothing, and no protection depends on it
// (FREE-FEATURES.md).
func productionNotice(app *App, environment, what string) {
	if !isProduction(environment) || linkedToOrganization() {
		return
	}
	app.Infof(`Note: %s runs in production, and protection is fully on. This program is free for that; no plan is required.
If your team would like support, shared and phone approvals, single sign-on, longer history or hosted runs,
you are welcome to look at Kestiro Cloud: https://kestiro.io/pricing (to connect it: kestiro cloud login)`, what)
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
