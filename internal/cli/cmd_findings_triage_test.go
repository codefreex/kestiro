// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"testing"

	"github.com/codefreex/kestiro/pkg/findings"
)

// The history the console writes when a finding is assigned or its business
// impact is edited reads as plain words in `kestiro findings show`.
func TestFndEventText_AssigneeAndImpact(t *testing.T) {
	cases := []struct {
		e    findings.Event
		want string
	}{
		{findings.Event{Kind: findings.EventAssignee, To: "Ana Ruiz", Actor: "dana"}, "Assigned to Ana Ruiz (dana)"},
		{findings.Event{Kind: findings.EventAssignee, From: "Ana Ruiz", To: "Sam", Actor: "dana"}, "Assigned to Sam (was Ana Ruiz) (dana)"},
		{findings.Event{Kind: findings.EventAssignee, From: "Sam", Actor: "dana"}, "Given to nobody (dana)"},
		{findings.Event{Kind: findings.EventImpact, To: "edited", Actor: "dana"}, "Business impact edited (dana)"},
		{findings.Event{Kind: findings.EventImpact, To: "cleared", Actor: "dana"}, "Business impact cleared (dana)"},
	}
	for _, c := range cases {
		if got := fndEventText(c.e); got != c.want {
			t.Errorf("%+v: got %q, want %q", c.e, got, c.want)
		}
	}
}
