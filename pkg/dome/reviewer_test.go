// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package dome

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
)

// Regression (EID-016, 20 section 3.1 rule 5): a staging or lab playbook
// used to run at "Act and tell me" or "Fully automatic" with no safety
// replay at all, because only production checked for one. Nothing may act
// above Ask first in any environment until a signed replay is accepted.
func TestREQ_EID016_NoLevelAboveAskFirstWithoutSignedReplay(t *testing.T) {
	cases := []struct {
		env, kind string
		req       Level
		replay    bool
		want      Level
	}{
		{"lab", "block_ip", FullyAutomatic, false, AskFirst},
		{"lab", "block_ip", FullyAutomatic, true, FullyAutomatic},
		{"staging", "block_ip", ActAndTell, false, AskFirst},
		{"staging", "block_ip", ActAndTell, true, ActAndTell},
		{"staging", "isolate_host", ActAndTell, false, AskFirst},
		{"staging", "isolate_host", ActAndTell, true, ActAndTell},
		{"production", "block_ip", ActAndTell, true, AskFirst}, // production also needs the owner raise
		{"lab", "block_ip", Suggest, false, Suggest},           // never raised
	}
	for _, c := range cases {
		d := Decide(DecisionInput{Kind: c.kind, Requested: c.req, Env: c.env, TargetVerified: true, Confidence: 0.95, SafetyReplay: c.replay})
		if d.Effective != c.want {
			t.Errorf("%s %s replay=%v: %s, want %s (%v)", c.env, c.kind, c.replay, d.Effective.Text(), c.want.Text(), d.Reasons)
		}
		if !c.replay && c.want == AskFirst && !strings.Contains(strings.Join(d.Reasons, " "), "safety replay") {
			t.Errorf("%s %s: the reason does not mention the safety replay: %v", c.env, c.kind, d.Reasons)
		}
	}

	// The replay itself simulates the raise, so it shows what the raised
	// playbook would do in staging, not a capped picture.
	pb, err := ParsePlaybook([]byte(strings.Replace(testPlaybook, "environment: production", "environment: staging", 1)))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	evs := writeEvents(`{"time":"2026-12-01T10:00:00Z","type":"identity.suspicious_login","severity":"high","confidence":0.95,"data":{"source_ip":"203.0.113.7","user":"00u1abc"}}`)
	if rep := Replay(pb, evs, ReplayOptions{Now: now, AssumeRaise: true}); rep.Automatic != 2 {
		t.Fatalf("staging replay with the raise simulated: %d automatic, want 2\n%s", rep.Automatic, rep.Markdown())
	}
}

// Regression (EID-016): a raise used to be accepted with a replay that had
// no events in its window (it "shows" nothing) and with a replay made long
// ago, although the rule is a replay of the last 30 days.
func TestREQ_EID016_EmptyOrOldReplayRefused(t *testing.T) {
	signer, _ := evidence.NewSigner()
	trusted := []ed25519.PublicKey{signer.Pub}
	dir := t.TempDir()
	pb, err := ParsePlaybook([]byte(testPlaybook))
	if err != nil {
		t.Fatal(err)
	}
	made := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	evs := writeEvents(`{"time":"2026-12-01T10:00:00Z","type":"identity.suspicious_login","severity":"high","confidence":0.95,"data":{"source_ip":"203.0.113.7","user":"00u1abc"},"label":"malicious"}`)
	sign := func(name string, rep *ReplayReport) string {
		p := filepath.Join(dir, name)
		if err := SignReplay(p, rep, signer); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good := sign("good", Replay(pb, evs, ReplayOptions{Now: made, AssumeRaise: true}))
	empty := sign("empty", Replay(pb, nil, ReplayOptions{Now: made, AssumeRaise: true}))

	cases := []struct {
		name   string
		folder string
		now    time.Time
		refuse string
	}{
		{"fresh replay", good, made.Add(24 * time.Hour), ""},
		{"29 days later", good, made.Add(29 * 24 * time.Hour), ""},
		{"31 days later", good, made.Add(31 * 24 * time.Hour), "more than 30 days ago"},
		{"no events", empty, made.Add(time.Hour), "no events"},
	}
	for _, c := range cases {
		pb.Raise = &ProductionRaise{Reason: "Night attacks", ApprovedBy: "Owner", ReplayReport: c.folder}
		err := CheckRaiseAt(pb, trusted, c.now)
		switch {
		case c.refuse == "" && err != nil:
			t.Errorf("%s: refused: %v", c.name, err)
		case c.refuse != "" && (core.CodeOf(err) != core.ExitRefused || !strings.Contains(err.Error(), c.refuse)):
			t.Errorf("%s: want refusal %q, got %v", c.name, c.refuse, err)
		}
	}
}

// Regression: the CrowdStrike address check was a plain suffix match, so a
// look-alike domain (evilcrowdstrike.com) was accepted and would have been
// sent the API client secret.
func TestCrowdStrikeAddressMustBeCrowdStrike(t *testing.T) {
	cases := map[string]bool{
		"https://api.crowdstrike.com":          true,
		"https://api.eu-1.crowdstrike.com":     true,
		"https://api.us-2.crowdstrike.com/":    true,
		"https://crowdstrike.com":              true,
		"https://evilcrowdstrike.com":          false,
		"https://api.evilcrowdstrike.com":      false,
		"https://crowdstrike.com.evil.example": false,
		"http://api.crowdstrike.com":           false,
		"https://user:pw@api.crowdstrike.com":  false,
	}
	for u, ok := range cases {
		_, err := NewCrowdStrike(u, "id", "secret")
		if (err == nil) != ok {
			t.Errorf("%s: accepted=%v, want %v (%v)", u, err == nil, ok, err)
		}
	}
}

// Regression (DET-033, EID-001): when two sources gave different proof for
// the same step, Merge kept only the first. A broken or untrusted first
// proof then hid a valid one from a later source, and a proven path showed
// as "Possible". Every proof is kept; the step is proven if any checks out.
func TestMergeKeepsEveryProofOfAStep(t *testing.T) {
	signer, _ := evidence.NewSigner()
	dir := t.TempDir()
	valid := filepath.Join(dir, "run")
	if err := os.MkdirAll(valid, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(valid, "pentest-run.json"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := evidence.Bundle(valid, evidence.Predicate{Kind: "pentest-run"}, signer); err != nil {
		t.Fatal(err)
	}
	broken := filepath.Join(dir, "missing")
	part := func(proof string) *Graph {
		return &Graph{
			Nodes: []Node{{ID: "internet", Kind: NodeEntry}, {ID: "db", Kind: NodeData, Critical: true}},
			Edges: []Edge{{From: "internet", To: "db", Technique: "Read the dump", Proof: proof}},
		}
	}
	check := SignedProof([]ed25519.PublicKey{signer.Pub})
	for name, order := range map[string][]*Graph{
		"broken first": {part(broken), part(valid)},
		"valid first":  {part(valid), part(broken)},
		"none first":   {part(""), part(broken), part(valid)},
	} {
		g, err := Merge(order...)
		if err != nil {
			t.Fatal(err)
		}
		if len(g.Edges) != 1 {
			t.Fatalf("%s: %d steps, want one merged step", name, len(g.Edges))
		}
		paths := g.PathsToCritical(check)
		if len(paths) != 1 || paths[0].Label != PathEvidenceBacked {
			t.Errorf("%s: %+v, want one proven path", name, paths)
		}
	}
	// Only broken proof: still possible.
	g, _ := Merge(part(broken), part(""))
	if p := g.PathsToCritical(check); len(p) != 1 || p[0].Label != PathPossible {
		t.Errorf("broken proof only: %+v", p)
	}
}

// Regression (20 section 3.1 rule 6): `kestiro dome act` alerted only for
// confirmed actions, so an action that was sent but could not be confirmed
// raised no alert at all. AlertFor decides; unconfirmed is the most urgent.
func TestAlertForUnconfirmedAction(t *testing.T) {
	cases := []struct {
		rec  *Record
		send bool
		sev  core.Severity
	}{
		{&Record{State: StateUnverified}, true, core.SevCritical},
		{&Record{State: StateActive}, true, core.SevHigh},
		{&Record{State: StateFailed}, true, core.SevHigh},
		{&Record{State: StateDryRun, DryRun: true}, false, ""},
		{nil, false, ""},
	}
	for _, c := range cases {
		send, sev, prefix := AlertFor(c.rec)
		if send != c.send || sev != c.sev {
			t.Errorf("%+v: send=%v sev=%s, want %v %s", c.rec, send, sev, c.send, c.sev)
		}
		if send && prefix == "" {
			t.Errorf("%+v: alert without a title", c.rec)
		}
	}
}

// Regression: the path search had no bound besides 8 steps, so a dense
// merged graph made `kestiro dome paths` run practically forever. It now
// stops at a limit and says the list is not complete.
func TestPathSearchIsBoundedOnDenseGraphs(t *testing.T) {
	g := &Graph{Nodes: []Node{{ID: "internet", Kind: NodeEntry}, {ID: "crown", Kind: NodeData, Critical: true}}}
	const n = 30
	for i := 0; i < n; i++ {
		id := "h" + string(rune('A'+i))
		g.Nodes = append(g.Nodes, Node{ID: id, Kind: NodeAsset})
		g.Edges = append(g.Edges, Edge{From: "internet", To: id, Technique: "reach"}, Edge{From: id, To: "crown", Technique: "read"})
	}
	for i := 0; i < n; i++ {
		for j := 0; j < n; j++ {
			if i != j {
				g.Edges = append(g.Edges, Edge{From: "h" + string(rune('A'+i)), To: "h" + string(rune('A'+j)), Technique: "move"})
			}
		}
	}
	start := time.Now()
	paths, complete := g.PathsToCriticalLimited(nil, 100)
	if complete || len(paths) != 100 {
		t.Fatalf("complete=%v paths=%d, want a stopped search with 100 paths", complete, len(paths))
	}
	if el := time.Since(start); el > 20*time.Second {
		t.Fatalf("bounded search took %s", el)
	}
	// A small graph is still searched completely.
	small := &Graph{Nodes: []Node{{ID: "i", Kind: NodeEntry}, {ID: "a", Kind: NodeAsset}, {ID: "c", Kind: NodeData, Critical: true}},
		Edges: []Edge{{From: "i", To: "a"}, {From: "a", To: "c"}, {From: "i", To: "c"}}}
	if p, ok := small.PathsToCriticalLimited(nil, 0); !ok || len(p) != 2 {
		t.Fatalf("small graph: complete=%v paths=%d", ok, len(p))
	}
}

// DET-033: a step with no stored proof is never proven, even by a checker
// that accepts everything it is shown.
func TestREQ_DET033_StepWithoutProofNeverProven(t *testing.T) {
	always := func(string) bool { return true }
	if l, u := LabelPath([]Edge{{Proof: "/p"}, {Proof: ""}}, always); l != PathPossible || len(u) != 1 || u[0] != 2 {
		t.Fatalf("label %s unproven %v", l, u)
	}
	if l, _ := LabelPath([]Edge{{Proof: "/p"}, {OtherProofs: []string{"/q"}}}, always); l != PathEvidenceBacked {
		t.Fatalf("a step proven by another source's proof: %s", l)
	}
}
