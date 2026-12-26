// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import "github.com/spf13/cobra"

// addOwnersCommands registers owners, the code graph and the language server.
func addOwnersCommands(app *App, root *cobra.Command) {
	own := newOwnersCmd(app)
	own.GroupID = "find"
	root.AddCommand(own)
	g := newGraphCmd(app)
	g.GroupID = "find"
	root.AddCommand(g)
	l := newLSPCmd(app)
	l.GroupID = "more"
	root.AddCommand(l)
	for _, c := range root.Commands() {
		if c.Name() == "findings" {
			c.AddCommand(newFindingsOwnersCmd(app))
		}
	}
}
