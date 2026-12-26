// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package posture

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/dome"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/pentest"
)

// maxWays is how many paths the live map lists.
const maxWays = 500

// MapOptions is what the live map is made of besides the connected accounts.
type MapOptions struct {
	Trusted []ed25519.PublicKey
	// Runs is the folder with the finished website tests ("" for none).
	Runs string
	// Resolve looks up the addresses of a tested website; nil means that no
	// name is looked up (offline).
	Resolve func(ctx context.Context, host string) []string
	// Extra are other parts of the graph, for example files of the customer.
	Extra []*dome.Graph
	// Critical are the most important systems from the controls file.
	Critical []dome.CriticalSystem
}

// Map is the live protection graph in plain words.
type Map struct {
	Accounts int   `json:"accounts"`
	Nodes    int   `json:"nodes"`
	Steps    int   `json:"steps"`
	Kinds    Kinds `json:"kinds"`
	// Paths lead from where an attacker starts to a critical system.
	Paths []Way `json:"paths"`
	// Chokes are the steps whose repair closes the most paths.
	Chokes []Choke `json:"chokes"`
	// Complete is false when there may be more paths than listed.
	Complete bool `json:"complete"`
	// Assumed lists the critical systems that Kestiro picked because nobody
	// named any.
	Assumed []string `json:"assumed"`
	// Unknown are critical systems of the controls file that no account has.
	Unknown []string `json:"unknown"`
	// Unread says what could not be read, so that a missing path is not taken
	// for safety.
	Unread []AccountGap `json:"unread"`
	// OldestAt is when the oldest part of the picture was taken.
	OldestAt time.Time `json:"oldest_at,omitzero"`
}

// Kinds counts what is in the graph.
type Kinds struct {
	Entries    int `json:"entries"`
	Assets     int `json:"assets"`
	Identities int `json:"identities"`
	Software   int `json:"software"`
	Findings   int `json:"findings"`
	Controls   int `json:"controls"`
	Data       int `json:"data"`
	Critical   int `json:"critical"`
}

// AccountGap is a gap with the account it belongs to.
type AccountGap struct {
	Account string `json:"account"`
	Gap
}

// commandFlaws are the weaknesses that let an attacker run commands on the
// server.
var commandFlaws = map[string]bool{"CWE-77": true, "CWE-78": true, "CWE-94": true, "CWE-95": true, "CWE-434": true, "CWE-502": true, "CWE-1336": true}

// tested reads the last finished test of every website, as a part of the graph
// and as targets to join with the servers behind them.
func tested(ctx context.Context, dir string, resolve func(context.Context, string) []string) (gs []*dome.Graph, ts []Target) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil
	}
	type run struct {
		rep *pentest.Report
		dir string
	}
	last := map[string]run{}
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		d := filepath.Join(dir, e.Name())
		raw, err := os.ReadFile(filepath.Join(d, "pentest-run.json"))
		if err != nil {
			continue
		}
		var rep pentest.Report
		if json.Unmarshal(raw, &rep) != nil || rep.Target == "" {
			continue
		}
		if old, ok := last[rep.Target]; !ok || rep.StartedAt.After(old.rep.StartedAt) {
			last[rep.Target] = run{&rep, d}
		}
	}
	for _, k := range sortedNames(last) {
		r := last[k]
		gs = append(gs, pentest.RunGraph(r.rep, r.dir))
		t := Target{Node: "asset:" + r.rep.Target, Host: r.rep.Target, Issues: map[string]string{}}
		if u, err := url.Parse(r.rep.Target); err == nil && u.Hostname() != "" {
			t.Host = u.Hostname()
		}
		if ip := hostOnly(r.rep.PinnedAddress); ip != "" {
			t.IPs = append(t.IPs, ip)
		}
		if resolve != nil {
			t.IPs = append(t.IPs, resolve(ctx, t.Host)...)
		}
		for i, x := range r.rep.Results {
			if !commandFlaws[x.CWE] {
				continue
			}
			proof := ""
			if x.Label == core.LabelVerified {
				proof = r.dir
			}
			t.Issues[fmt.Sprintf("issue:%s:%d", r.rep.Target, i+1)] = proof
		}
		ts = append(ts, t)
	}
	return gs, ts
}

func sortedNames[T any](m map[string]T) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func hostOnly(s string) string {
	if u, err := url.Parse("//" + s); err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	return s
}

// workflows joins a repository with the cloud roles that its automation may
// use, which is how a stolen GitHub account leads into the cloud.
func workflows(snaps []*Snapshot, proofs map[string]AccountProofs, check func(string) bool) *dome.Graph {
	g := &dome.Graph{}
	for _, s := range snaps {
		facts := readFacts(proofs[s.AccountID].Record, check)
		for _, gr := range s.Grants {
			if gr.Kind != "role" || gr.Supplier != "GitHub" {
				continue
			}
			for _, sc := range gr.Scopes {
				name, ok := strings.CutPrefix(sc, "repo:")
				if !ok {
					continue
				}
				name, _, _ = strings.Cut(name, ":")
				for _, o := range snaps {
					if o.Provider != GitHub {
						continue
					}
					for i := range o.Resources {
						r := &o.Resources[i]
						if r.Kind != ResRepo || !mysqlLike(strings.ReplaceAll(strings.ToLower(name), "*", "%"), strings.ToLower(r.Name)) {
							continue
						}
						for _, to := range gr.Reaches {
							e := dome.Edge{From: r.ID, To: to, Technique: "change its automation, which may use the role in " + s.NameOf(s.AccountNode())}
							if facts[edgeKey(supplierNode(gr.Supplier), to, "")] {
								e.Proof = proofs[s.AccountID].Record
							}
							g.Nodes = append(g.Nodes, dome.Node{ID: r.ID, Kind: nodeKind(r), Name: withKind(o, r)}, dome.Node{ID: to, Name: s.NameOf(to), Kind: dome.NodeIdentity})
							g.Edges = append(g.Edges, e)
						}
					}
				}
			}
		}
	}
	return tidyGraph(g)
}

// software joins repositories with the open findings of the code in them.
func software(ctx context.Context, snaps []*Snapshot, fs *findings.Store) (*dome.Graph, error) {
	g := &dome.Graph{}
	if fs == nil {
		return g, nil
	}
	ps, err := fs.Projects(ctx)
	if err != nil {
		return nil, err
	}
	for _, s := range snaps {
		if s.Provider != GitHub {
			continue
		}
		for i := range s.Resources {
			r := &s.Resources[i]
			if r.Kind != ResRepo {
				continue
			}
			for _, p := range ps {
				u := strings.ToLower(strings.TrimSuffix(strings.TrimSuffix(p.RepoURL, "/"), ".git"))
				if u == "" || !strings.HasSuffix(strings.ReplaceAll(u, ":", "/"), "/"+strings.ToLower(r.Name)) {
					continue
				}
				id := "software:" + p.ID
				g.Nodes = append(g.Nodes, dome.Node{ID: r.ID, Kind: nodeKind(r), Name: withKind(s, r)}, dome.Node{ID: id, Kind: dome.NodeSoftware, Name: "The program " + p.Name})
				g.Edges = append(g.Edges, dome.Edge{From: r.ID, To: id, Technique: "change its code"})
				open, err := fs.List(ctx, findings.Filter{ProjectID: p.ID, Statuses: []core.FindingStatus{core.StatusOpen, core.StatusFixing}, MinSeverity: core.SevHigh, Limit: 200})
				if err != nil {
					return nil, err
				}
				for _, f := range open {
					n := "finding:" + f.UID
					g.Nodes = append(g.Nodes, dome.Node{ID: n, Kind: dome.NodeFinding, Name: f.ID + " " + f.Title})
					g.Edges = append(g.Edges, dome.Edge{From: id, To: n, Technique: f.Title})
				}
			}
		}
	}
	return tidyGraph(g), nil
}

// controls are the protections that a check saw. They start no path; they say
// what is in the way or watches.
func controls(snaps []*Snapshot) *dome.Graph {
	g := &dome.Graph{}
	add := func(s *Snapshot, key, name string, over ...string) {
		if len(over) == 0 {
			return
		}
		id := "control:" + s.AccountID + ":" + key
		g.Nodes = append(g.Nodes, dome.Node{ID: id, Kind: dome.NodeControl, Name: name})
		for _, o := range over {
			g.Nodes = append(g.Nodes, dome.Node{ID: o, Name: s.NameOf(o)})
			g.Edges = append(g.Edges, dome.Edge{From: id, To: o, Technique: name})
		}
	}
	for _, s := range snaps {
		// Google Cloud always records changes; it cannot be turned off.
		if r := s.resource(s.AccountNode()); r != nil && (r.is("audit_log") || s.Provider == GCP) {
			add(s, "log", s.Provider.Label()+" records changes in "+s.NameOf(s.AccountNode()), s.AccountNode())
		}
		var strong, some []string
		for _, i := range s.Identities {
			switch {
			case !i.Active || i.Kind != IDHuman && i.Kind != IDGuest:
			case i.MFA == MFAStrong:
				strong = append(strong, i.ID)
			case i.MFA == MFAWeak || i.MFA == MFASome:
				some = append(some, i.ID)
			}
		}
		add(s, "mfa-strong", "Sign-in with a security key", strong...)
		add(s, "mfa", "Sign-in with a second step", some...)
	}
	return tidyGraph(g)
}

// tidyGraph keeps every node and step once.
func tidyGraph(g *dome.Graph) *dome.Graph {
	m, err := dome.Merge(g)
	if err != nil {
		return g
	}
	return m
}

// Map joins everything that is known into one graph and finds the paths to the
// critical systems. The label of a path is decided by the stored proofs alone.
func (e *Engine) Map(ctx context.Context, o MapOptions) (*Map, *dome.Graph, error) {
	snaps, err := e.Store.Snapshots(ctx)
	if err != nil {
		return nil, nil, err
	}
	proofs, err := e.Store.Proofs(ctx)
	if err != nil {
		return nil, nil, err
	}
	check := dome.SignedProof(o.Trusted)
	g, err := Live(snaps, proofs, check)
	if err != nil {
		return nil, nil, err
	}
	sites, targets := tested(ctx, o.Runs, o.Resolve)
	soft, err := software(ctx, snaps, e.Findings)
	if err != nil {
		return nil, nil, err
	}
	parts := append([]*dome.Graph{g}, sites...)
	parts = append(parts, JoinTargets(snaps, proofs, targets, check), workflows(snaps, proofs, check), soft, controls(snaps))
	if g, err = dome.Merge(append(parts, o.Extra...)...); err != nil {
		return nil, nil, core.Usage("%v", err)
	}
	for i := range g.Nodes {
		if g.Nodes[i].Kind == "" {
			g.Nodes[i].Kind = dome.NodeAsset
		}
	}
	m := &Map{Accounts: len(snaps), Unknown: append([]string{}, g.MarkCritical(o.Critical)...), Unread: []AccountGap{}, Assumed: append([]string{}, Assume(g, snaps)...)}
	projects := map[string]string{}
	accs, err := e.Store.Accounts(ctx)
	if err != nil {
		return nil, nil, err
	}
	for _, a := range accs {
		p, err := e.project(ctx, a)
		if err != nil {
			return nil, nil, err
		}
		projects[a.ID] = p.ID
	}
	for _, s := range snaps {
		if m.OldestAt.IsZero() || s.TakenAt.Before(m.OldestAt) {
			m.OldestAt = s.TakenAt
		}
		for _, x := range s.Gaps {
			m.Unread = append(m.Unread, AccountGap{orElse(s.Name, s.Ref), x})
		}
	}
	paths, complete := g.PathsToCriticalLimited(check, dome.MaxPaths)
	paths = Distinct(paths)
	m.Paths, m.Chokes = Explain(g, paths, ClosedBy(snaps))
	if len(m.Paths) > maxWays {
		m.Paths, complete = m.Paths[:maxWays], false
	}
	m.Complete, m.Nodes, m.Steps = complete, len(g.Nodes), len(g.Edges)
	guards := map[string][]string{}
	name := map[string]string{}
	for _, n := range g.Nodes {
		name[n.ID] = n.Name
		if n.Critical {
			m.Kinds.Critical++
		}
		switch n.Kind {
		case dome.NodeEntry:
			m.Kinds.Entries++
		case dome.NodeIdentity:
			m.Kinds.Identities++
		case dome.NodeSoftware:
			m.Kinds.Software++
		case dome.NodeFinding:
			m.Kinds.Findings++
		case dome.NodeControl:
			m.Kinds.Controls++
		case dome.NodeData:
			m.Kinds.Data++
		default:
			m.Kinds.Assets++
		}
	}
	for _, x := range g.Edges {
		if strings.HasPrefix(x.From, "control:") {
			guards[x.To] = append(guards[x.To], name[x.From])
		}
	}
	for i := range m.Paths {
		w := &m.Paths[i]
		w.Controls = []string{}
		for _, st := range w.Steps {
			for _, c := range guards[st.To] {
				if !slices.Contains(w.Controls, c) {
					w.Controls = append(w.Controls, c)
				}
			}
		}
	}
	return m, g, nil
}
