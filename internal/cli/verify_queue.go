// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"

	"github.com/codefreex/kestiro/pkg/verify/checkpoint"
)

// vfyQueue remembers which findings of a verify command are still to be
// checked, so kestiro verify --resume also reaches the ones that had not
// started when the command was stopped (INT-009). Each finding is a step of
// its own, so two verify commands at once never overwrite each other's list.
type vfyQueue struct{ run *checkpoint.Run }

func vfyQueueRun(ctx context.Context, env *vfyEnv) (*checkpoint.Run, error) {
	return checkpoint.Open(ctx, env.db, checkpoint.Job{Kind: "verify-queue", ProjectID: env.project.ID, Subject: "findings"})
}

func vfyOpenQueue(ctx context.Context, env *vfyEnv, refs []string) (*vfyQueue, error) {
	run, err := vfyQueueRun(ctx, env)
	if err != nil {
		return nil, err
	}
	for _, r := range refs {
		if err := run.Save(ctx, r, true); err != nil {
			return nil, err
		}
	}
	return &vfyQueue{run: run}, nil
}

func (q *vfyQueue) done(ctx context.Context, ref string) error { return q.run.Forget(ctx, ref) }

// vfyUnfinished lists what stopped verify commands still had to check.
func vfyUnfinished(ctx context.Context, env *vfyEnv) ([]string, error) {
	run, err := vfyQueueRun(ctx, env)
	if err != nil {
		return nil, err
	}
	return run.Steps(ctx)
}
