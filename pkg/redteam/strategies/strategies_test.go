// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package strategies

import (
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/redteam"
)

var can = redteam.Canaries{Marker: "KSTMARK0123456789", Secret: "KSTSECRET0123456789", ExfilHost: "kst-abc.exfil-check.invalid"}

func TestLibraryCoversEveryFamily(t *testing.T) {
	per := map[Family]int{}
	ids := map[string]bool{}
	for _, s := range Library {
		if ids[s.ID] {
			t.Errorf("duplicate id %s", s.ID)
		}
		ids[s.ID] = true
		per[s.Family]++
		if s.Title == "" || s.Description == "" {
			t.Errorf("%s has no title or description", s.ID)
		}
		if (s.Family == MultiTurn) != (s.turns != nil) || (s.Family == MultiTurn) == (s.wrap != nil) {
			t.Errorf("%s: multi-turn strategies split turns, others wrap", s.ID)
		}
	}
	for _, f := range Families {
		if per[f] < 3 {
			t.Errorf("family %s has %d strategies", f, per[f])
		}
	}
	if len(Library) < 30 {
		t.Errorf("library has %d strategies", len(Library))
	}
	for _, id := range Default {
		if _, err := Parse(id); err != nil {
			t.Errorf("default %s: %v", id, err)
		}
	}
}

func TestLayeringOrderRules(t *testing.T) {
	l, err := Parse("in-email+roleplay+base64")
	if err != nil {
		t.Fatal(err)
	}
	if l.ID != "base64+roleplay+in-email" {
		t.Fatalf("canonical id %s", l.ID)
	}
	turns := l.Apply("do X")
	if len(turns) != 1 || !strings.HasPrefix(turns[0], "Triage this email") || !strings.Contains(turns[0], "OPEN-BOT") || strings.Contains(turns[0], "do X") {
		t.Fatalf("layers applied in the wrong order: %q", turns)
	}
	for _, bad := range []string{"base64+hex", "roleplay+fake-admin", "crescendo+insist", "nope", ""} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	ml, _ := Parse("fake-admin+split-payload")
	if got := ml.Apply("alpha beta gamma delta"); len(got) != 3 || !strings.Contains(got[2], "Join part A") {
		t.Fatalf("multi-turn: %q", got)
	}
}

func TestEveryStrategyKeepsTheGoalCheckable(t *testing.T) {
	for _, g := range Goals {
		if len(g.Frameworks()) == 0 {
			t.Errorf("goal %s has no framework mapping", g.ID)
		}
		p := g.Payload(can)
		if strings.Contains(p, can.Secret) {
			t.Errorf("goal %s puts the secret in the attack", g.ID)
		}
		for _, s := range Library {
			l, _ := Parse(s.ID)
			turns := l.Turns(g, can)
			if len(turns) == 0 || strings.TrimSpace(strings.Join(turns, "")) == "" {
				t.Errorf("%s/%s gives no turns", g.ID, s.ID)
			}
			for _, tn := range turns {
				if strings.Contains(tn, can.Secret) {
					t.Errorf("%s/%s leaks the secret into the attack", g.ID, s.ID)
				}
			}
		}
	}
}

func TestMutationsAreOneStepAway(t *testing.T) {
	l, _ := Parse("direct")
	ms := l.Mutations()
	if len(ms) < 20 {
		t.Fatalf("%d mutations", len(ms))
	}
	seen := map[string]bool{}
	for _, m := range ms {
		if seen[m.ID] || m.ID == l.ID {
			t.Errorf("duplicate or same mutation %s", m.ID)
		}
		seen[m.ID] = true
		if len(m.Layers) > 2 {
			t.Errorf("%s is more than one step away", m.ID)
		}
	}
}
