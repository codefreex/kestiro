// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package dome

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/evidence"
)

func signedProofDir(t *testing.T, s *evidence.Signer, name string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.MkdirAll(p, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(p, "proof.txt"), []byte(name), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := evidence.Bundle(p, evidence.Predicate{Kind: "finding-proof"}, s); err != nil {
		t.Fatal(err)
	}
	return p
}

// EID-001 acceptance: several sources (a safe-check run, an identity
// connector export, a duplicate partial file) join into one graph; every
// seeded path to a declared crown jewel is found and labelled correctly
// (DET-033).
func TestREQ_EID001_OneGraphFromAllSourcesFindsEveryPath(t *testing.T) {
	signer, err := evidence.NewSigner()
	if err != nil {
		t.Fatal(err)
	}
	p1, p2 := signedProofDir(t, signer, "run"), signedProofDir(t, signer, "idp")

	scan := &Graph{
		Nodes: []Node{{ID: "internet", Kind: NodeEntry, Name: "The internet"}, {ID: "web", Kind: NodeAsset, Name: "shop"},
			{ID: "sqli", Kind: NodeFinding, Name: "SQL injection"}},
		Edges: []Edge{{From: "internet", To: "web", Technique: "reach", Proof: p1}, {From: "web", To: "sqli", Technique: "inject", Proof: p1}},
	}
	identity := &Graph{
		Nodes: []Node{{ID: "sqli", Kind: NodeFinding}, {ID: "svc", Kind: NodeIdentity, Name: "billing service account"},
			{ID: "db", Kind: NodeData, Name: "Payments DB"}},
		Edges: []Edge{{From: "sqli", To: "db", Technique: "read tables", Proof: p2},
			{From: "sqli", To: "svc", Technique: "steal token"}, // no proof
			{From: "svc", To: "db", Technique: "log in", Proof: p2}},
	}
	// The same step again without proof must not remove the proof above.
	stale := &Graph{
		Nodes: []Node{{ID: "web", Kind: NodeAsset}, {ID: "sqli", Kind: NodeFinding}},
		Edges: []Edge{{From: "web", To: "sqli", Technique: "Inject "}},
	}

	g, err := Merge(scan, identity, stale)
	if err != nil {
		t.Fatal(err)
	}
	if len(g.Nodes) != 5 || len(g.Edges) != 5 {
		t.Fatalf("merged graph has %d nodes and %d steps, want 5 and 5", len(g.Nodes), len(g.Edges))
	}
	for _, n := range g.Nodes {
		if n.ID == "sqli" && n.Name != "SQL injection" {
			t.Errorf("first non-empty name should win, got %q", n.Name)
		}
	}

	missing := g.MarkCritical([]CriticalSystem{{Name: "payments db"}, {Name: "HR system"}})
	if !reflect.DeepEqual(missing, []string{"HR system"}) {
		t.Errorf("unmatched critical systems = %v, want [HR system]", missing)
	}

	paths := g.PathsToCritical(SignedProof([]ed25519.PublicKey{signer.Pub}))
	got := map[string]string{}
	unproven := map[string][]int{}
	for _, p := range paths {
		k := strings.Join(p.Nodes, ">")
		got[k] = p.Label
		unproven[k] = p.Unproven
	}
	want := map[string]string{
		"internet>web>sqli>db":     PathEvidenceBacked,
		"internet>web>sqli>svc>db": PathPossible,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("paths = %v, want %v", got, want)
	}
	if !reflect.DeepEqual(unproven["internet>web>sqli>svc>db"], []int{3}) {
		t.Errorf("unproven steps = %v, want [3]", unproven["internet>web>sqli>svc>db"])
	}
	if paths[0].Label != PathEvidenceBacked {
		t.Errorf("proven paths must be listed first")
	}
}

func TestMergeRejectsBadSources(t *testing.T) {
	cases := []struct {
		name   string
		graphs []*Graph
		want   string
	}{
		{"kind conflict", []*Graph{
			{Nodes: []Node{{ID: "x", Kind: NodeAsset}}},
			{Nodes: []Node{{ID: "x", Kind: NodeIdentity}}},
		}, `kind "asset" in one source`},
		{"unknown node", []*Graph{
			{Nodes: []Node{{ID: "a", Kind: NodeEntry}}, Edges: []Edge{{From: "a", To: "b"}}},
		}, "unknown node"},
		{"empty id", []*Graph{{Nodes: []Node{{Kind: NodeAsset}}}}, "no id"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Merge(c.graphs...)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want it to mention %q", err, c.want)
			}
		})
	}
	if g, err := Merge(nil, &Graph{}); err != nil || len(g.Nodes) != 0 {
		t.Fatalf("empty sources: %v %v", g, err)
	}
}

// A step that appears first without proof and later with proof keeps the
// proof (sources can only add proof).
func TestMergeLaterProofIsKept(t *testing.T) {
	a := &Graph{Nodes: []Node{{ID: "i", Kind: NodeEntry}, {ID: "d", Kind: NodeData}}, Edges: []Edge{{From: "i", To: "d", Technique: "t"}}}
	b := &Graph{Nodes: []Node{{ID: "d", Kind: NodeData, Critical: true}}, Edges: []Edge{{From: "i", To: "d", Technique: "T", Proof: "/p"}}}
	g, err := Merge(a, b)
	if err != nil {
		t.Fatal(err)
	}
	if len(g.Edges) != 1 || g.Edges[0].Proof != "/p" || !g.Nodes[1].Critical {
		t.Fatalf("got %+v", g)
	}
}
