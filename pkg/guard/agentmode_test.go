// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package guard

import (
	"testing"

	"github.com/codefreex/kestiro/pkg/guard/policy"
)

func TestAgentModesRoundTrip(t *testing.T) {
	p := Paths{Dir: t.TempDir()}
	if err := SaveAgentMode(p, "billing-bot", policy.Enforce); err != nil {
		t.Fatal(err)
	}
	got, err := LoadAgentModes(p)
	if err != nil {
		t.Fatal(err)
	}
	if got["billing-bot"] != policy.Enforce {
		t.Fatalf("got %v", got)
	}
	if err := SaveAgentMode(p, "billing-bot", policy.Monitor); err != nil {
		t.Fatal(err)
	}
	got, err = LoadAgentModes(p)
	if err != nil {
		t.Fatal(err)
	}
	if got["billing-bot"] != policy.Monitor {
		t.Fatalf("got %v", got)
	}
}
