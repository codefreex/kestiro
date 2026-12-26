// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"os"

	"github.com/spf13/cobra"
)

// Root builds the one command tree. This is the ONLY place commands are
// registered (04-cli-spec principle 5). Each command lives in cmd_<name>.go
// and is built by a constructor that receives the shared *App.
func Root(app *App) *cobra.Command {
	root := &cobra.Command{
		Use:           "kestiro",
		Aliases:       []string{"kst"},
		Short:         "Find it first. Fix it fast. Undo the damage.",
		Long:          "Kestiro finds security flaws, proves and fixes them, guards AI agents while they run, and undoes the damage when something gets through.",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	answerJSON(app, root) // before any command keeps app.Out
	f := root.PersistentFlags()
	f.BoolVar(&app.JSON, "json", false, "machine-readable output")
	f.StringVar(&app.ConfigPath, "config", "", "config file (default ~/.kestiro/config.yaml)")
	f.StringVar(&app.ProjectDir, "project", "", "project folder (default: current folder)")
	f.StringVar(&app.Model, "model", "", "model for this command, as provider:model")
	f.Float64Var(&app.BudgetUSD, "budget", 5, "spending cap for this command in USD")
	f.BoolVar(&app.Offline, "offline", false, "no network except the local model endpoint")
	f.BoolVar(&app.NoUpdate, "no-update", false, "never contact the update server")
	f.BoolVar(&app.Yes, "yes", false, "answer yes to confirmations (never skips scope checks)")
	f.CountVarP(&app.Verbose, "verbose", "v", "more logging (-v, -vv)")
	f.BoolVar(&app.NoColor, "no-color", os.Getenv("NO_COLOR") != "", "plain output")

	groups := []*cobra.Group{
		{ID: "start", Title: "Get started:"},
		{ID: "find", Title: "Find and fix:"},
		{ID: "guard", Title: "Protect agents and apps:"},
		{ID: "recover", Title: "Respond and recover:"},
		{ID: "more", Title: "More:"},
	}
	root.AddGroup(groups...)

	add := func(group string, cmds ...*cobra.Command) {
		for _, c := range cmds {
			c.GroupID = group
			root.AddCommand(c)
		}
	}
	add("start", newInitCmd(app), newUICmd(app), newModelsCmd(app), newConfigCmd(app))
	add("find", newScanCmd(app), newFindingsCmd(app), newVerifyCmd(app), newFixCmd(app),
		newSBOMCmd(app), newThreatModelCmd(app), newPentestCmd(app), newRedteamCmd(app),
		newMCPCmd(app), newWatchCmd(app))
	add("guard", newGuardCmd(app), newShieldCmd(app), newCanaryCmd(app), newPkgfwCmd(app),
		newHardenCmd(app), newAssetsCmd(app))
	add("recover", newRewindCmd(app), newRotateCmd(app), newIncidentCmd(app), newDomeCmd(app))
	add("more", newReportCmd(app), newEvidenceCmd(app), newCICmd(app), newBadgeCmd(app),
		newBenchCmd(app), newUpdateCmd(app), newVersionCmd(app))
	add("start", newCloudCmd(app))
	add("find", newMemoryCmd(app))
	add("more", newWorkerCmd(app)) // hidden: runs on Kestiro sandbox servers

	// Feature hooks: each work package adds its commands from its own
	// tree_<area>.go (docs/analysis/parity-work-packages.md).
	addMissionsCommands(app, root)
	addAutomationCommands(app, root)
	addEnginesCommands(app, root)
	addEvalsCommands(app, root)
	addReleaseCommands(app, root)
	addAccessCommands(app, root)
	addScanDepthCommands(app, root)
	addDeskCommands(app, root)
	addAlertsCommands(app, root)
	addInfraCommands(app, root)
	addPostureCommands(app, root)
	addResilienceCommands(app, root)
	addServiceCommands(app, root)
	addOwnersCommands(app, root)
	return root
}
