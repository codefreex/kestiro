// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package autonomy

import (
	"context"
	"errors"
	"regexp"
	"testing"

	"github.com/codefreex/kestiro/pkg/guard/recorder"
	"github.com/codefreex/kestiro/pkg/store"
)

// A Router that cannot record (no recorder at all, or a recorder with no
// chain behind it) never lets an action run on its own.
func TestRouterWithoutRecorderRefuses(t *testing.T) {
	ctx := context.Background()
	for name, rt := range map[string]*Router{
		"no recorder": {},
		"empty chain": {Recorder: ChainRecorder{}, SessionID: "ses_x"},
	} {
		d, err := rt.Route(ctx, Request{Action: ActScan})
		if err == nil || d.Outcome != OutcomeRefused {
			t.Errorf("%s: got %s, %v; want refused with an error", name, d.Outcome, err)
		}
		if name == "no recorder" && !errors.Is(err, ErrNoRecorder) {
			t.Errorf("%s: error %v", name, err)
		}
	}
}

// Recorded rule ids are shown in session views, so they use plain words,
// never the short level codes.
func TestRecordedRuleIDHasNoLevelCode(t *testing.T) {
	db, err := store.Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	rec := recorder.New(db)
	sess, _ := rec.StartSession(ctx, recorder.SessionStart{Agent: "kestiro", Source: "autonomy"})
	rt := &Router{Recorder: ChainRecorder{R: rec}, SessionID: sess.ID}
	if _, err := rt.Route(ctx, Request{Action: ActMergeFix, Env: "production"}); err != nil {
		t.Fatal(err)
	}
	recs, _ := rec.Records(ctx, sess.ID)
	if len(recs) != 1 || recs[0].RuleID != "automation-ask-first" {
		t.Fatalf("rule id: %+v", recs)
	}
	if regexp.MustCompile(`\bL[0-4]\b`).MatchString(recs[0].RuleID) {
		t.Fatalf("level code in %q", recs[0].RuleID)
	}
}
