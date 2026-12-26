// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package router

import (
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/router/config"
)

// TestREQ_ENT013_ALocalModelGetsTimeToAnswer: the usual two minutes would cut
// off every longer answer of a model on a computer without a graphics card. A
// time from the config is kept.
func TestREQ_ENT013_ALocalModelGetsTimeToAnswer(t *testing.T) {
	std := time.Duration(config.Defaults().Model.TimeoutSeconds) * time.Second
	if got := localTimeout(std); got != LocalTimeout || got < 10*time.Minute {
		t.Errorf("a local model gets %s", got)
	}
	if got := localTimeout(30 * time.Second); got != 30*time.Second {
		t.Errorf("the time that was set became %s", got)
	}
}

// TestREQ_ENT013_AnEndlessLocalAnswerIsNotAskedForAgain: a small model that
// never comes to an end would take the whole time again.
func TestREQ_ENT013_AnEndlessLocalAnswerIsNotAskedForAgain(t *testing.T) {
	std := config.DefaultTimeoutSeconds * time.Second
	for _, c := range []struct {
		local bool
		limit time.Duration
		kind  ErrorKind
		want  bool
	}{
		{true, LocalTimeout, KindTimeout, true},
		{true, LocalTimeout, KindServer, false}, // it may have been restarted
		{true, std, KindTimeout, false},
		{false, LocalTimeout, KindTimeout, false},
	} {
		if got := lostTime(c.local, c.limit, &Error{Kind: c.kind}); got != c.want {
			t.Errorf("%+v: %v", c, got)
		}
	}
}
