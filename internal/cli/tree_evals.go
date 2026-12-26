// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"sync"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/internal/api"
	"github.com/codefreex/kestiro/pkg/redteam/campaign"
	"github.com/codefreex/kestiro/pkg/router"
)

// addEvalsCommands adds the commands of WP-4: red-team campaigns and evaluations.
// Root calls it once, so tree.go stays the one place where the tree is put
// together. It adds `kestiro model-test` (built in cmd_redteam.go: init, run,
// prompts, strategies, generate, serve). The console's model tests also get
// their adaptive attacker: the user's own model through the model router (task "redteam"), with its budget and
// redaction, built the first time a campaign asks for it.
func addEvalsCommands(app *App, root *cobra.Command) {
	mt := newModelTestCmd(app)
	mt.GroupID = "guard"
	root.AddCommand(mt)
	var mu sync.Mutex
	var rt *modelRuntime
	api.SetEvalAttacker(func(ctx context.Context) (campaign.AttackerFunc, error) {
		mu.Lock()
		defer mu.Unlock()
		if rt == nil {
			r, err := newModelRuntime(root, app, "redteam")
			if err != nil {
				return nil, err
			}
			rt = r
		}
		r := rt
		return func(ctx context.Context, system, user string) (string, float64, error) {
			res, err := r.Router.Complete(ctx, router.Request{Task: "redteam", System: system, MaxTokens: 600, Scope: r.Scope,
				Messages: []router.Message{{Role: router.RoleUser, Content: user}}})
			if err != nil {
				return "", 0, err
			}
			return res.Text, res.CostUSD, nil
		}, nil
	})
}
