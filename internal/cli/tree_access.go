// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import "github.com/spf13/cobra"

// addAccessCommands adds `kestiro routes`: who can call what in an
// application. Root calls it once, so tree.go stays the one place where the
// tree is put together.
func addAccessCommands(app *App, root *cobra.Command) {
	c := newRoutesCmd(app)
	c.GroupID = "find"
	root.AddCommand(c)
}
