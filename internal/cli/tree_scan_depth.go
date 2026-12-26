// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import "github.com/spf13/cobra"

// addScanDepthCommands adds the commands that go deeper into what a scan
// found: what a leaked key opens, what a flaw could cost, and named sets of
// scan settings.
func addScanDepthCommands(app *App, root *cobra.Command) {
	for _, c := range []*cobra.Command{newReachCmd(app), newImpactCmd(app), newProfileCmd(app), newHuntCmd(app)} {
		c.GroupID = "find"
		root.AddCommand(c)
	}
}
