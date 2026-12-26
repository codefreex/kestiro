// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package validate

import "testing"

// A result that is not good must not carry the name of a good one: "Stop
// agents: stopped" as the title of a finding says the opposite of what
// happened.
func TestREQ_EID007_ABadResultDoesNotReadLikeAGoodOne(t *testing.T) {
	for _, c := range []struct {
		r    Result
		want string
	}{
		{Result{Outcome: Stopped, Good: true, Counts: true}, "Stopped"},
		{Result{Outcome: Stopped, Counts: true}, "Stopped too late"},
		{Result{Outcome: Noticed, Good: true, Counts: true}, "Noticed"},
		{Result{Outcome: Noticed, Counts: true}, "Noticed, not stopped"},
		{Result{Outcome: Missed, Counts: true}, "Missed"},
		{Result{Outcome: NotRunning}, "Protection not running"},
	} {
		if got := c.r.label(); got != c.want {
			t.Errorf("%+v is called %q, want %q", c.r, got, c.want)
		}
	}
}
