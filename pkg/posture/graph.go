// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package posture

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/dome"
)

// Entry points of an attacker, next to the internet and the suppliers.
const (
	entryPassword = "entry:stolen-password"
	entryAgent    = "entry:tricked-agent"
)

// Facts are the steps that a vendor itself confirmed, as they stand in the
// signed record of a check.
type Facts struct {
	Account string    `json:"account"`
	TakenAt time.Time `json:"taken_at"`
	Steps   []Access  `json:"steps"`
}

const factsFile = "result.json"

func edgeKey(from, to, level string) string { return from + "\x00" + to + "\x00" + level }

// readFacts returns the confirmed steps of a signed record, or nothing when
// the record does not check out.
func readFacts(dir string, check func(string) bool) map[string]bool {
	if dir == "" || check == nil || !check(dir) {
		return nil
	}
	b, err := os.ReadFile(filepath.Join(dir, factsFile))
	if err != nil {
		return nil
	}
	var f Facts
	if json.Unmarshal(b, &f) != nil {
		return nil
	}
	m := map[string]bool{}
	for _, s := range f.Steps {
		m[edgeKey(s.From, s.To, s.Level)] = true
	}
	return m
}

// AccountProofs are the signed records of one account: of the last check, and
// of single steps that were tried (step key to folder).
type AccountProofs struct {
	Record string
	Steps  map[string]string
}

func nodeKind(r *Resource) string {
	switch r.Kind {
	case ResBucket, ResDatabase, ResTable, ResSecret, ResSnapshot, ResDisk:
		return dome.NodeData
	case ResCluster, ResFunction:
		return dome.NodeSoftware
	}
	return dome.NodeAsset
}

var kindWords = map[string]string{ResBucket: "Storage", ResServer: "Server", ResDatabase: "Database", ResTable: "Table", ResCluster: "Kubernetes cluster", ResFunction: "Function", ResSecret: "Secret", ResSnapshot: "Copy",
	ResDisk: "Disk", ResVault: "Key vault", ResKey: "Key", ResFirewall: "Firewall", ResRepo: "Repository"}

// withKind names a resource together with what it is, because a cluster and a
// server are often called the same.
func withKind(s *Snapshot, r *Resource) string {
	w := kindWords[r.Kind]
	if r.Attrs["balancer"] == "yes" {
		w = "Load balancer"
	}
	if w == "" || r.Kind == ResAccount {
		return s.NameOf(r.ID)
	}
	return w + " " + r.Name
}

// levelStep says what an attacker does on a step.
func levelStep(e Access) string {
	switch e.Level {
	case LevelRead:
		return "read what is inside (" + e.Why + ")"
	case LevelWrite:
		return "change what is inside (" + e.Why + ")"
	case LevelAdmin:
		return "take full control (" + e.Why + ")"
	case LevelAssume:
		return "act with its rights (" + e.Why + ")"
	case LevelRunsAs:
		return "use the rights it runs with (" + e.Why + ")"
	case LevelNetwork:
		return "reach it over the network and break in through a weak password or a flaw (" + e.Why + ")"
	case LevelMember:
		return "use the rights of the group (" + e.Why + ")"
	}
	return e.Why
}

func supplierNode(name string) string { return "supplier:" + supplierKey(name) }

// GraphOf turns what a check saw into a part of the protection graph. A step
// has proof only when check accepts the signed record that names it.
func GraphOf(s *Snapshot, p AccountProofs, check func(string) bool) *dome.Graph {
	g := &dome.Graph{}
	at := map[string]bool{}
	node := func(id string) {
		if at[id] {
			return
		}
		at[id] = true
		// The kind stays empty when only another account knows the thing.
		n := dome.Node{ID: id, Name: s.NameOf(id)}
		if id == Internet {
			n.Kind, n.Name = dome.NodeEntry, "Anyone on the internet"
		} else if r := s.resource(id); r != nil {
			n.Kind, n.Name, n.Critical = nodeKind(r), withKind(s, r), r.Critical
		} else if s.identity(id) != nil {
			n.Kind = dome.NodeIdentity
		}
		g.Nodes = append(g.Nodes, n)
	}
	facts := readFacts(p.Record, check)
	add := func(from, to, technique, key string) {
		node(from)
		node(to)
		e := dome.Edge{From: from, To: to, Technique: technique}
		if d := p.Steps[key]; d != "" {
			e.Proof = d
		} else if facts[key] {
			e.Proof = p.Record
		}
		g.Edges = append(g.Edges, e)
	}
	entry := func(id, name string) {
		if !at[id] {
			at[id] = true
			g.Nodes = append(g.Nodes, dome.Node{ID: id, Kind: dome.NodeEntry, Name: name})
		}
	}
	for i := range s.Resources { // a critical system is shown even when nothing leads to it
		if s.Resources[i].Critical {
			node(s.Resources[i].ID)
		}
	}
	leads := map[string]bool{}
	for _, e := range s.Access {
		if id := s.identity(e.From); id != nil && !id.Active {
			continue
		}
		leads[e.From] = true
		add(e.From, e.To, levelStep(e), edgeKey(e.From, e.To, e.Level))
	}
	for i := range s.Identities {
		id := &s.Identities[i]
		if !id.Active || !leads[id.ID] {
			continue
		}
		person := id.Kind == IDHuman || id.Kind == IDGuest
		if person && id.MFA == MFANone && (id.Password || !isCloud(s.Provider)) {
			entry(entryPassword, "Somebody with a stolen password")
			add(entryPassword, id.ID, "sign in as "+id.Name+": there is no second step", edgeKey(entryPassword, id.ID, ""))
		}
		if id.Kind == IDAgent || id.Attrs["agent"] == "yes" {
			entry(entryAgent, "An AI agent that was tricked")
			add(entryAgent, id.ID, "use everything the agent "+id.Name+" may use", edgeKey(entryAgent, id.ID, ""))
		}
	}
	for _, gr := range s.Grants {
		from := supplierNode(gr.Supplier)
		for _, to := range gr.Reaches {
			if to == s.AccountNode() && gr.Level != LevelAdmin {
				continue // it can read or change some of it, but does not own it
			}
			entry(from, "Supplier "+gr.Supplier)
			add(from, to, "use the access of "+gr.App+" ("+levelWord(gr.Level)+")", edgeKey(from, to, ""))
		}
	}
	return g
}

// Live is the protection graph of all connected accounts together. The same
// person is one node, however many accounts know them.
func Live(snaps []*Snapshot, proofs map[string]AccountProofs, check func(string) bool) (*dome.Graph, error) {
	var gs []*dome.Graph
	for _, people := range []bool{true, false} { // the directory knows the names of people best
		for _, s := range snaps {
			if (s.Provider.Area() == "identity") == people {
				gs = append(gs, GraphOf(s, proofs[s.AccountID], check))
			}
		}
	}
	g, err := dome.Merge(gs...)
	if err != nil {
		return nil, err
	}
	for i := range g.Nodes {
		if g.Nodes[i].Kind == "" {
			g.Nodes[i].Kind = dome.NodeAsset
		}
	}
	return g, nil
}

// Distinct keeps one of the paths that go through the same places: the one
// with proof, if there is one.
func Distinct(paths []dome.Path) []dome.Path {
	at := map[string]int{}
	out := paths[:0:0]
	for _, p := range paths {
		k := strings.Join(p.Nodes, "\x00")
		i, ok := at[k]
		if !ok {
			at[k] = len(out)
			out = append(out, p)
		} else if len(p.Unproven) < len(out[i].Unproven) {
			out[i] = p
		}
	}
	return out
}

// Target is a web address that was tested, with the addresses it leads to.
type Target struct {
	Node string // the node of the target in the graph
	Host string
	IPs  []string
	// Issues are the findings of the test that let an attacker run commands
	// on the server: node id to proof folder.
	Issues map[string]string
}

// JoinTargets connects tested web addresses with the servers behind them in
// the connected accounts, so that a flaw in a site leads on into the cloud.
func JoinTargets(snaps []*Snapshot, proofs map[string]AccountProofs, targets []Target, check func(string) bool) *dome.Graph {
	g := &dome.Graph{}
	names := map[string]bool{}
	node := func(id, kind, name string) {
		if !names[id] {
			names[id] = true
			g.Nodes = append(g.Nodes, dome.Node{ID: id, Kind: kind, Name: name})
		}
	}
	for _, s := range snaps {
		facts := readFacts(proofs[s.AccountID].Record, check)
		for i := range s.Resources {
			r := &s.Resources[i]
			for _, t := range targets {
				if !sameHostAs(r, t) {
					continue
				}
				servers := []*Resource{r}
				if r.Attrs["balancer"] == "yes" {
					servers = nil
					for _, e := range s.Access {
						if e.From == r.ID && e.Level == LevelNetwork {
							if x := s.resource(e.To); x != nil {
								servers = append(servers, x)
							}
						}
					}
				}
				for _, srv := range servers {
					for issue, proof := range t.Issues {
						host := "server-of:" + t.Node
						node(issue, dome.NodeFinding, "")
						node(host, dome.NodeAsset, "The server behind "+t.Host)
						node(srv.ID, nodeKind(srv), withKind(s, srv))
						e := dome.Edge{From: issue, To: host, Technique: "run commands on the server", Proof: proof}
						g.Edges = append(g.Edges, e)
						is := dome.Edge{From: host, To: srv.ID, Technique: "it is the server " + srv.Name + " in " + s.NameOf(s.AccountNode())}
						if len(servers) == 1 && facts[edgeKey(srv.ID, srv.ID, "is")] {
							is.Proof = proofs[s.AccountID].Record
						}
						g.Edges = append(g.Edges, is)
					}
				}
			}
		}
	}
	m, err := dome.Merge(g) // the same step can come from two flaws
	if err != nil {
		return g
	}
	return m
}

func sameHostAs(r *Resource, t Target) bool {
	if r.Kind != ResServer && r.Kind != ResFunction && r.Attrs["balancer"] != "yes" {
		return false
	}
	if h := r.Attrs["host"]; h != "" && strings.EqualFold(strings.TrimSuffix(h, "."), strings.TrimSuffix(t.Host, ".")) {
		return true
	}
	ip := r.Attrs["ip"]
	for _, x := range t.IPs {
		if ip != "" && x == ip {
			return true
		}
	}
	return false
}

// Assume picks the most important systems when nobody named any: the accounts
// themselves, and the places where personal data or secrets were found. It
// returns their names, so that the caller can say what it assumed.
func Assume(g *dome.Graph, snaps []*Snapshot) []string {
	for _, n := range g.Nodes {
		if n.Critical && !strings.HasPrefix(n.ID, "impact:") {
			return nil
		}
	}
	want := map[string]bool{}
	for _, s := range snaps {
		want[s.AccountNode()] = true
		for _, h := range s.Data {
			want[h.Resource] = true
		}
	}
	var out []string
	for i := range g.Nodes {
		if n := &g.Nodes[i]; want[n.ID] {
			n.Critical = true
			out = append(out, n.Name)
		}
	}
	return uniqSorted(out)
}

// Step is one step of a path in plain words.
type Step struct {
	From     string `json:"from"`
	FromName string `json:"from_name"`
	To       string `json:"to"`
	ToName   string `json:"to_name"`
	Text     string `json:"text"`
	Proven   bool   `json:"proven"`
	// Finding and FindingUID name the finding that closes this step.
	Finding    string `json:"finding,omitempty"`
	FindingUID string `json:"finding_uid,omitempty"`
}

// Way is one path in plain words.
type Way struct {
	Label  string `json:"label"`
	Start  string `json:"start"`
	Target string `json:"target"`
	Steps  []Step `json:"steps"`
	// Controls are protections that are in the way or would notice it.
	Controls []string `json:"controls"`
}

// Choke is a step that many paths go through.
type Choke struct {
	Step  Step `json:"step"`
	Paths int  `json:"paths"`
}

// Closes finds the finding that closes the step into a node.
type Closes func(from, to string) (finding, uid string)

// Explain turns paths into words, and finds the steps whose repair closes the
// most paths.
func Explain(g *dome.Graph, paths []dome.Path, closes Closes) ([]Way, []Choke) {
	name := map[string]string{}
	for _, n := range g.Nodes {
		name[n.ID] = orElse(n.Name, n.ID)
	}
	ways := make([]Way, 0, len(paths))
	count := map[string]*Choke{}
	for _, p := range paths {
		w := Way{Label: p.Label, Target: name[p.Target]}
		bad := map[int]bool{}
		for _, n := range p.Unproven {
			bad[n] = true
		}
		for i, e := range p.Steps {
			st := Step{From: e.From, FromName: name[e.From], To: e.To, ToName: name[e.To], Text: e.Technique, Proven: !bad[i+1]}
			if closes != nil {
				st.Finding, st.FindingUID = closes(e.From, e.To)
			}
			if i == 0 {
				w.Start = st.FromName
			}
			w.Steps = append(w.Steps, st)
			k := edgeKey(e.From, e.To, e.Technique)
			if count[k] == nil {
				count[k] = &Choke{Step: st}
			}
			count[k].Paths++
		}
		ways = append(ways, w)
	}
	chokes := []Choke{}
	for _, c := range count {
		// A step without a finding, such as an account that holds everything in
		// it, is nothing that a person could repair.
		if c.Paths > 1 && (closes == nil || c.Step.Finding != "") {
			chokes = append(chokes, *c)
		}
	}
	sort.Slice(chokes, func(i, j int) bool {
		if chokes[i].Paths != chokes[j].Paths {
			return chokes[i].Paths > chokes[j].Paths
		}
		return chokes[i].Step.From+chokes[i].Step.To < chokes[j].Step.From+chokes[j].Step.To
	})
	return ways, chokes[:min(len(chokes), 5)]
}

// ClosedBy matches steps with the findings of the last checks.
func ClosedBy(snaps []*Snapshot) Closes {
	type hit struct{ finding, uid string }
	by := map[string]hit{}
	for _, s := range snaps {
		for _, i := range s.Issues {
			if i.Finding == "" {
				continue
			}
			on, _, _ := strings.Cut(i.On, "#")
			h := hit{i.Finding, i.FindingUID}
			put := func(from, to string) {
				k := from + "\x00" + to
				if _, ok := by[k]; !ok {
					by[k] = h
				}
			}
			switch i.Check {
			case "storage-public", "storage-public-write", "copy-public", "database-public", "function-open", "role-open":
				put(Internet, on)
			case "network-admin", "network-all", "network-database":
				f := s.resource(on)
				if f == nil {
					continue
				}
				for j := range s.Resources {
					r := &s.Resources[j]
					if (r.Kind == ResServer || r.Kind == ResDatabase) && (containsAny(strings.Split(r.Attrs["groups"], ","), f.Attrs["group"]) && f.Attrs["group"] != "" || f.Attrs["group"] == "" && len(common(r.Ports, f.Ports)) > 0) {
						put(Internet, r.ID)
					}
				}
			case "mfa-missing-admin":
				put(entryPassword, on)
			case "mfa-missing":
				for _, id := range s.Identities {
					if id.MFA == MFANone && !id.Admin {
						put(entryPassword, id.ID)
					}
				}
			case "access-broad", "access-escalate", "key-admin", "guest-admin":
				put(on, s.AccountNode())
			case "supplier-broad", "supplier-unproven", "supplier-condition", "supplier-breach":
				key, _, _ := strings.Cut(strings.TrimPrefix(i.On, "grant:"), "@")
				for _, g := range s.Grants {
					if g.Key == key {
						for _, to := range g.Reaches {
							put(supplierNode(g.Supplier), to)
						}
					}
				}
			case "server-metadata", "server-default-rights":
				if r := s.resource(on); r != nil && r.Attrs["role"] != "" {
					put(on, r.Attrs["role"])
				}
			case "data-wide", "db-everyone":
				for _, e := range s.Access {
					if e.To == on {
						put(e.From, on)
					}
				}
			}
		}
	}
	return func(from, to string) (string, string) {
		h := by[from+"\x00"+to]
		return h.finding, h.uid
	}
}
