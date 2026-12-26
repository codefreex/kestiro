// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import "github.com/spf13/cobra"

// addAutomationCommands adds the commands of WP-2: skills, extensions,
// connectors, scheduled jobs and pull request review comments. Root calls
// it once, so tree.go stays the one place where the tree is put together.
func addAutomationCommands(app *App, root *cobra.Command) {
	add := func(group string, cmds ...*cobra.Command) {
		for _, c := range cmds {
			c.GroupID = group
			root.AddCommand(c)
		}
	}
	add("start", newConnectCmd(app))
	add("find", newScheduledJobsCmd(app))
	add("more", newSkillsCmd(app), newExtensionsCmd(app))
	// `kestiro findings review-comments` belongs under findings; the
	// findings command is built elsewhere, so attach to it here.
	for _, c := range root.Commands() {
		if c.Name() == "findings" {
			c.AddCommand(newReviewCommentsCmd(app))
		}
	}
}
