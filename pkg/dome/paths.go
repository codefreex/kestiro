// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package dome

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/codefreex/kestiro/pkg/evidence"
)

// Node kinds of the exposure graph (EID-001).
const (
	NodeEntry    = "entry" // where an attacker starts: the internet, a supplier, an insider
	NodeAsset    = "asset"
	NodeIdentity = "identity"
	NodeSoftware = "software"
	NodeFinding  = "finding"
	NodeControl  = "control"
	NodeData     = "data"
)

// Node is one thing in the exposure graph.
type Node struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"`
	Name     string `json:"name"`
	Critical bool   `json:"critical,omitempty"` // a declared critical system
}

// Edge is one attacker step from one node to another. Proof, when set, is
// the folder of the signed evidence file that shows the step works.
type Edge struct {
	From      string `json:"from"`
	To        string `json:"to"`
	Technique string `json:"technique"`
	Proof     string `json:"proof,omitempty"`
	// OtherProofs holds further proof folders for the same step, given by
	// other sources (Merge). The step is proven when any one checks out.
	OtherProofs []string `json:"other_proofs,omitempty"`
}

// proofs lists every proof folder given for the step.
func (e Edge) proofs() []string {
	var out []string
	for _, p := range append([]string{e.Proof}, e.OtherProofs...) {
		if strings.TrimSpace(p) != "" {
			out = append(out, p)
		}
	}
	return out
}

// Graph is the exposure graph.
type Graph struct {
	Nodes []Node `json:"nodes"`
	Edges []Edge `json:"edges"`
}

// Path labels (DET-033). The label is decided here, by code, from stored
// proof; a model's opinion never changes it.
const (
	PathEvidenceBacked = "evidence_backed"
	PathPossible       = "possible"
)

// PathLabelText is the customer-facing label.
func PathLabelText(l string) string {
	if l == PathEvidenceBacked {
		return "Proven path (every step has signed proof)"
	}
	return "Possible path (not every step is proven)"
}

// Path is one route from an entry point to a critical system.
type Path struct {
	Nodes    []string `json:"nodes"`
	Steps    []Edge   `json:"steps"`
	Label    string   `json:"label"`
	Unproven []int    `json:"unproven_steps,omitempty"` // 1-based step numbers without valid proof
	Target   string   `json:"target"`
}

// ParseGraph reads a graph and checks that every edge joins known nodes.
func ParseGraph(data []byte) (*Graph, error) {
	var g Graph
	if err := json.Unmarshal(data, &g); err != nil {
		return nil, fmt.Errorf("read exposure graph: %w", err)
	}
	ids := map[string]bool{}
	for _, n := range g.Nodes {
		if n.ID == "" {
			return nil, fmt.Errorf("a node has no id")
		}
		if ids[n.ID] {
			return nil, fmt.Errorf("node %s appears twice", n.ID)
		}
		ids[n.ID] = true
	}
	for _, e := range g.Edges {
		if !ids[e.From] || !ids[e.To] {
			return nil, fmt.Errorf("step %s -> %s joins an unknown node", e.From, e.To)
		}
	}
	return &g, nil
}

// ProofChecker decides whether a step's proof is valid.
type ProofChecker func(proof string) bool

// SignedProof accepts a proof folder only when its signed evidence file
// verifies against a trusted key and is a kind of proof (ProofKinds).
func SignedProof(trusted []ed25519.PublicKey) ProofChecker {
	cache := map[string]bool{}
	return func(proof string) bool {
		if strings.TrimSpace(proof) == "" {
			return false
		}
		if v, ok := cache[proof]; ok {
			return v
		}
		rep := evidence.Verify(proof, trusted)
		ok := rep.Result == evidence.Valid && rep.Statement != nil && ProofKinds[rep.Statement.Predicate.Kind]
		cache[proof] = ok
		return ok
	}
}

// ProofKinds are the kinds of signed evidence that show an attack step
// works. Other signed files (an advisory bundle, a safety replay, a test
// result) are genuine but prove nothing about a step, so they never make a
// path "proven".
var ProofKinds = map[string]bool{"finding-proof": true, "pentest-run": true, "redteam-run": true}

// MaxPathSteps bounds the search.
const MaxPathSteps = 8

// Search limits. Simple paths grow exponentially in a dense graph (merged
// connector exports), so the search stops at MaxPaths paths or after
// maxExpansions steps tried, and says so, instead of running for hours.
const (
	MaxPaths      = 5000
	maxExpansions = 2_000_000
)

// PathsToCritical finds every simple path from an entry node to a critical
// node (at most MaxPathSteps steps) and labels each one. On a graph too
// large to search fully it returns the paths found within the limits; use
// PathsToCriticalLimited to learn whether the list is complete.
func (g *Graph) PathsToCritical(check ProofChecker) []Path {
	p, _ := g.PathsToCriticalLimited(check, MaxPaths)
	return p
}

// PathsToCriticalLimited is PathsToCritical with a cap on the number of
// paths (MaxPaths when limit <= 0). complete is false when a limit stopped
// the search, so the caller must not present the list as every path.
func (g *Graph) PathsToCriticalLimited(check ProofChecker, limit int) (paths []Path, complete bool) {
	if limit <= 0 {
		limit = MaxPaths
	}
	complete = true
	expansions := 0
	out := map[string][]Edge{}
	for _, e := range g.Edges {
		out[e.From] = append(out[e.From], e)
	}
	for k := range out {
		sort.SliceStable(out[k], func(i, j int) bool { return out[k][i].To < out[k][j].To })
	}
	nodes := map[string]Node{}
	for _, n := range g.Nodes {
		nodes[n.ID] = n
	}
	var walk func(cur string, seen map[string]bool, steps []Edge)
	walk = func(cur string, seen map[string]bool, steps []Edge) {
		if !complete {
			return
		}
		if len(steps) > 0 && nodes[cur].Critical {
			if len(paths) >= limit {
				complete = false
				return
			}
			p := Path{Steps: append([]Edge(nil), steps...), Target: cur}
			p.Nodes = append(p.Nodes, steps[0].From)
			for _, s := range steps {
				p.Nodes = append(p.Nodes, s.To)
			}
			p.Label, p.Unproven = LabelPath(p.Steps, check)
			paths = append(paths, p)
			return // a critical system is the end of a path
		}
		if len(steps) >= MaxPathSteps {
			return
		}
		for _, e := range out[cur] {
			if seen[e.To] {
				continue
			}
			if expansions++; expansions > maxExpansions {
				complete = false
				return
			}
			seen[e.To] = true
			walk(e.To, seen, append(steps, e))
			delete(seen, e.To)
		}
	}
	for _, n := range g.Nodes {
		if n.Kind == NodeEntry {
			walk(n.ID, map[string]bool{n.ID: true}, nil)
		}
	}
	sort.SliceStable(paths, func(i, j int) bool {
		if paths[i].Label != paths[j].Label {
			return paths[i].Label == PathEvidenceBacked
		}
		return len(paths[i].Steps) < len(paths[j].Steps)
	})
	return paths, complete
}

// LabelPath is the single rule for path labels: evidence-backed only when
// every step has proof that checks out; otherwise possible.
func LabelPath(steps []Edge, check ProofChecker) (string, []int) {
	var unproven []int
	for i, s := range steps {
		ok := false
		if check != nil {
			for _, p := range s.proofs() {
				if check(p) {
					ok = true
					break
				}
			}
		}
		if !ok {
			unproven = append(unproven, i+1)
		}
	}
	if len(steps) == 0 || len(unproven) > 0 {
		return PathPossible, unproven
	}
	return PathEvidenceBacked, nil
}

// Merge joins several partial graphs (a pentest run, a connector export, a
// hand-written file) into one exposure graph (EID-001). Nodes with the same
// id are one node: the first non-empty name wins and the node is critical if
// any source says so. Two sources that disagree on a node's kind are an
// error, because silently picking one would draw a wrong path. Steps with
// the same from, to and technique are one step; a step with proof replaces
// the same step without proof, and a different proof for the same step is
// kept as another proof, so a later source can only add proof, never remove
// or hide it (the step is proven when any of its proofs checks out).
func Merge(graphs ...*Graph) (*Graph, error) {
	out := &Graph{}
	nodeAt := map[string]int{}
	type edgeKey struct{ from, to, tech string }
	edgeAt := map[edgeKey]int{}
	for _, g := range graphs {
		if g == nil {
			continue
		}
		for _, n := range g.Nodes {
			if n.ID == "" {
				return nil, fmt.Errorf("a node has no id")
			}
			i, ok := nodeAt[n.ID]
			if !ok {
				nodeAt[n.ID] = len(out.Nodes)
				out.Nodes = append(out.Nodes, n)
				continue
			}
			cur := &out.Nodes[i]
			if cur.Kind != n.Kind && cur.Kind != "" && n.Kind != "" {
				return nil, fmt.Errorf("node %s has kind %q in one source and %q in another", n.ID, cur.Kind, n.Kind)
			}
			if cur.Kind == "" {
				cur.Kind = n.Kind
			}
			if cur.Name == "" {
				cur.Name = n.Name
			}
			cur.Critical = cur.Critical || n.Critical
		}
		for _, e := range g.Edges {
			if _, ok := nodeAt[e.From]; !ok {
				return nil, fmt.Errorf("step %s -> %s joins an unknown node", e.From, e.To)
			}
			if _, ok := nodeAt[e.To]; !ok {
				return nil, fmt.Errorf("step %s -> %s joins an unknown node", e.From, e.To)
			}
			k := edgeKey{e.From, e.To, strings.ToLower(strings.TrimSpace(e.Technique))}
			if i, ok := edgeAt[k]; ok {
				cur := &out.Edges[i]
				for _, p := range e.proofs() {
					switch {
					case cur.Proof == "":
						cur.Proof = p
					case p != cur.Proof && !slices.Contains(cur.OtherProofs, p):
						cur.OtherProofs = append(cur.OtherProofs, p)
					}
				}
				continue
			}
			e.OtherProofs = append([]string(nil), e.OtherProofs...)
			edgeAt[k] = len(out.Edges)
			out.Edges = append(out.Edges, e)
		}
	}
	return out, nil
}

// MarkCritical marks as critical every node whose id or name matches one of
// the declared critical systems (case-insensitive). It returns the declared
// names that matched no node, so the caller can say so instead of quietly
// showing no path.
func (g *Graph) MarkCritical(systems []CriticalSystem) []string {
	var missing []string
	for _, s := range systems {
		want := strings.ToLower(strings.TrimSpace(s.Name))
		if want == "" {
			continue
		}
		hit := false
		for i := range g.Nodes {
			if strings.ToLower(g.Nodes[i].ID) == want || strings.ToLower(strings.TrimSpace(g.Nodes[i].Name)) == want {
				g.Nodes[i].Critical = true
				hit = true
			}
		}
		if !hit {
			missing = append(missing, s.Name)
		}
	}
	return missing
}
