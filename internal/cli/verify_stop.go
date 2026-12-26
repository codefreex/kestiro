// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"fmt"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/guard/killswitch"
	"github.com/codefreex/kestiro/pkg/verify"
)

// vfyStopWithAgents ties work in which a model writes code that Kestiro runs
// to Stop agents: pressed anywhere (console, terminal, Cloud, phone), the
// returned context ends with verify.ErrAgentsStopped as its cause. on is the
// stop that is already in force, if any. Call end when the work is over.
func vfyStopWithAgents(ctx context.Context, app *App) (run context.Context, end func(), on *killswitch.Entry, err error) {
	ks, err := grdKill(ctx, app)
	if err != nil {
		return nil, nil, nil, err
	}
	if e, stopped := ks.Stopped("", ""); stopped {
		return ctx, func() {}, &e, nil
	}
	run, cancel := context.WithCancelCause(ctx)
	ch, unsub := ks.Subscribe()
	go ks.Watch(run, 0)
	go func() {
		for {
			select {
			case <-run.Done():
				return
			case ev, ok := <-ch:
				if !ok {
					return
				}
				if ev.Action == "stop" && ev.Everyone {
					cancel(fmt.Errorf("%w: %s", verify.ErrAgentsStopped, ev.Entry.Reason))
					return
				}
			}
		}
	}()
	return run, func() { cancel(nil); unsub() }, nil, nil
}

// vfyAgentsStopped refuses a command while Stop agents is on.
func vfyAgentsStopped(e *killswitch.Entry, again string) error {
	return core.Refused("Stop agents is on (%s, by %s), so nothing is run. Let agents work again with kestiro guard resume %s, then run %s", e.Reason, e.Actor, grdScopeArg(*e), again)
}
