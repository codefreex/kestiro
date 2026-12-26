// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import "github.com/spf13/cobra"

// addDeskCommands adds `kestiro disclose`: research on open-source projects
// and bug bounty programmes, and reports to the people who can fix a flaw.
func addDeskCommands(app *App, root *cobra.Command) {
	c := newDiscloseCmd(app)
	c.GroupID = "more"
	root.AddCommand(c)
}
