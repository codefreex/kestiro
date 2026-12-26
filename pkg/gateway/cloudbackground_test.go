// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
)

// TestREQ_GAP002_FirstActionAfterAStartReachesCloud: right after linking,
// or after the computer started, the background program is still starting
// when the first action is held. The request is made all the same, and the
// program sends it as soon as it runs.
func TestREQ_GAP002_FirstActionAfterAStartReachesCloud(t *testing.T) {
	ctx := context.Background()
	c := newMachineCloud(t)
	env, w := linkedEnv(t, c, holdWrites)
	db := env.db
	if Answerable(ctx, db, w.Home) {
		t.Fatal("nothing follows Cloud and nothing was started, yet the action would wait")
	}
	started := func(ago time.Duration) {
		if err := setFact(ctx, db, factStarted, time.Now().UTC().Add(-ago).Format(cloudTime)); err != nil {
			t.Fatal(err)
		}
	}
	started(time.Second)
	if !Answerable(ctx, db, w.Home) {
		t.Fatal("the first action after a start would not reach anybody")
	}
	rec, err := approvals.New(db, approvals.Options{}).Request(ctx, approvals.Request{Source: approvals.SourceGuard, Kind: "tool_call", What: "Read the file .env", Target: "Claude Code", Who: "claude-code", Digest: approvals.ActionDigest("x"), Timeout: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if ReachedCloud(ctx, db, rec.ID) {
		t.Fatal("it says Cloud has a request that was not sent")
	}
	stop := runWorker(t, w) // the program is up now
	waitFor(t, 5*time.Second, func() bool { return len(c.held()) == 1 && ReachedCloud(ctx, db, rec.ID) }, "the request that waited reaches Cloud")

	// One that never came up does not count for long, and neither does one
	// on a computer that does not send held actions.
	stop()
	started(startAgain + time.Second)
	if Answerable(ctx, db, w.Home) {
		t.Fatal("a program that did not start still counts")
	}
	started(time.Second)
	s := DefaultSharing()
	s.Approvals = false
	if err := s.Save(w.Home); err != nil {
		t.Fatal(err)
	}
	if Answerable(ctx, db, w.Home) {
		t.Fatal("this computer does not send held actions")
	}
}
