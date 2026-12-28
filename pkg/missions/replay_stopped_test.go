// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package missions

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/agenttools"
)

// An action the thread was stopped in has no result. Its replay must not
// give one either: a result that came before the stop was seen replayed the
// action as done, and the thread went on past its end.
func TestREQ_INT010_AStoppedActionGivesNoResult(t *testing.T) {
	p := &replayer{calls: []recordedCall{{ReplayCall: ReplayCall{Tool: "slow_check", Decision: GuardStopped, State: CallStopped}}}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	got := make(chan error, 1)
	go func() {
		_, err := replayTool{p, "slow_check"}.Run(ctx, agenttools.Call{})
		got <- err
	}()
	select {
	case err := <-got:
		t.Fatalf("the action ended before the thread was stopped: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	cancel()
	select {
	case err := <-got:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the action did not end with the thread")
	}
}
