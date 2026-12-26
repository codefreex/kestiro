// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import "github.com/spf13/cobra"

// addAlertsCommands adds `kestiro alerts` and has every action that waits for
// a person announced on the channels chosen there.
func addAlertsCommands(app *App, root *cobra.Command) {
	c := newAlertsCmd(app)
	c.GroupID = "guard"
	root.AddCommand(c)
	tellApprovers(app)
}
