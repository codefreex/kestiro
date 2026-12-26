// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/internal/api"
	"github.com/codefreex/kestiro/pkg/missions"
)

// addMissionsCommands adds the commands of WP-1: ask, missions and
// knowledge. Root calls it once, so tree.go stays the one place where the
// tree is put together.
//
// It also tells the console server how threads reach a model: through the
// same model runtime as every model command (keys, Kestiro AI credits,
// budget ledger), so `kestiro ui` threads and `kestiro ask` behave alike.
func addMissionsCommands(app *App, root *cobra.Command) {
	api.SetMissionModel(func(ctx context.Context, model string) (missions.Model, error) {
		return cliModel(ctx, app, model)
	})
	for _, c := range []*cobra.Command{newAskCmd(app), newMissionsCmd(app), newKnowledgeCmd(app)} {
		c.GroupID = "find"
		root.AddCommand(c)
	}
}
