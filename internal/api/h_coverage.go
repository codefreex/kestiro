// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/dome"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/guard/recorder"
)

// coveragePath returns where to read name (a file or folder inside
// ~/.kestiro/coverage, where `kestiro coverage map --init` writes). Like the
// CLI, it falls back to the folder older versions used, so existing setups
// keep working.
func (s *Server) coveragePath(name string) string { return dome.FolderPath(s.o.Home, name) }

// controls reads ~/.kestiro/coverage/controls.yaml (or the older location);
// a missing file means no controls are declared yet.
func (s *Server) controls() (*dome.ControlsFile, error) {
	p := s.coveragePath("controls.yaml")
	if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
		return &dome.ControlsFile{}, nil
	}
	f, err := dome.LoadControls(p)
	if err != nil {
		return nil, problemf("invalid", "The controls file has a problem: %s", err.Error())
	}
	return f, nil
}

// findingDomains says which protection area a finding kind belongs to.
var findingDomains = map[string]string{
	"code": "code_supply_chain", "secrets": "code_supply_chain", "deps": "code_supply_chain",
	"config": "cloud_kubernetes", "ci": "ci_cd", "ai": "ai_agents", "mcp": "ai_agents",
}

// apiDomain maps the coverage engine's area keys to the API's keys.
var apiDomain = map[string]string{
	"code": "code_supply_chain", "cicd": "ci_cd", "apps": "apps_apis", "agents": "ai_agents", "identity": "identity",
	"cloud": "cloud_kubernetes", "endpoints": "endpoints_servers", "network": "network_edge", "data": "data_saas",
	"email": "email_domains", "backups": "backups_recovery", "third_parties": "third_parties",
}

func domainKey(k string) string {
	if v, ok := apiDomain[k]; ok {
		return v
	}
	return k
}

var slugRe = regexp.MustCompile(`[^a-z0-9]+`)

func slug(s string) string {
	return strings.Trim(slugRe.ReplaceAllString(strings.ToLower(s), "-"), "-")
}

func controlState(mode string) string {
	switch mode {
	case dome.ModeOwned:
		return dome.CovProtected
	case dome.ModeCommanded:
		return dome.CovCanAct
	case dome.ModeWatched:
		return dome.CovMonitored
	}
	return dome.CovNotCovered
}

// Kestiro's own layers, as coverage controls.
const (
	layerGuard    = "Kestiro Guard"
	layerRecovery = "Kestiro Recovery"
	layerScans    = "Kestiro scans"
	layerVendor   = "kestiro"
)

// runningLayers are Kestiro's own layers as controls, from what is running
// now rather than from the controls file: Guard covers AI agents (it can act
// when at least one agent's calls are decided in enforce mode, and only
// watches when every agent runs in monitor mode), Recovery covers data stores
// while it records changes it can undo, and scans watch the code once one has
// finished. A layer that is not running gives no control.
func (s *Server) runningLayers(ctx context.Context) []dome.Control {
	now := s.now()
	out := s.postureLayers(ctx, now)
	healthy := true
	if enforcing, watching := s.guardedAgents(ctx, now); enforcing+watching > 0 {
		c := dome.Control{Name: layerGuard, Domain: "agents", Vendor: layerVendor, Healthy: &healthy, VerifiedAt: now}
		switch {
		case enforcing > 0 && watching > 0:
			c.Mode = dome.ModeCommanded
			c.Note = "Guard can block or hold the actions of " + countWord(enforcing, "agent", "agents") + ". It only watches " + countWord(watching, "more agent", "more agents") + ", in monitor mode."
		case enforcing > 0:
			c.Mode = dome.ModeCommanded
			c.Note = "Guard checks the actions of " + countWord(enforcing, "agent", "agents") + " and can block them or hold them for a person."
		default:
			c.Mode = dome.ModeWatched
			c.Note = "Guard watches the actions of " + countWord(watching, "agent", "agents") + " in monitor mode and blocks nothing. Sign a policy set to enforce to let it act."
		}
		out = append(out, c)
	}
	if srcs, err := s.captureSources(ctx); err == nil {
		n := 0
		for _, src := range srcs {
			if src.Status == "capturing" {
				n++
			}
		}
		if n > 0 {
			out = append(out, dome.Control{Name: layerRecovery, Domain: "data", Mode: dome.ModeCommanded, Vendor: layerVendor, Healthy: &healthy, VerifiedAt: now,
				Note: "Recovery records changes to " + countWord(n, "data store", "data stores") + " and can undo them."})
		}
	}
	scanned := 0
	if ps, err := s.fnd.Projects(ctx); err == nil {
		for i := range ps {
			if ss, err := s.fnd.Scans(ctx, ps[i].ID, 1); err == nil && len(ss) > 0 {
				scanned++
			}
		}
	}
	if scanned > 0 {
		out = append(out, dome.Control{Name: layerScans, Domain: "code", Mode: dome.ModeWatched, Vendor: layerVendor, Healthy: &healthy, VerifiedAt: now,
			Note: "Kestiro has scanned the code and dependencies of " + countWord(scanned, "project", "projects") + ". Fixes are proposed for a person to accept."})
	}
	return out
}

// guardedAgents counts the agents Guard has seen in the last week by the
// mode their calls are decided in now. Kestiro's own threads and model tests
// are not the organization's agents and are left out.
func (s *Server) guardedAgents(ctx context.Context, now time.Time) (enforcing, watching int) {
	sessions, err := s.rec.Sessions(ctx, recorder.Filter{Limit: 100000})
	if err != nil {
		return 0, 0
	}
	type newest struct {
		at     time.Time
		source string
	}
	by := map[string]newest{}
	for _, ss := range sessions {
		if ss.Agent == "" {
			continue
		}
		at := ss.StartedAt
		if ss.EndedAt != nil {
			at = *ss.EndedAt
		}
		if cur, ok := by[ss.Agent]; !ok || at.After(cur.at) {
			by[ss.Agent] = newest{at: at, source: ss.Source}
		}
	}
	modes := s.liveModes(now)
	for _, n := range by {
		if now.Sub(n.at) > 7*24*time.Hour {
			continue
		}
		mode := modes.gateway
		switch n.source {
		case "autonomy", "redteam":
			continue
		case "hooks":
			mode = modes.hooks
		}
		if mode == "enforce" {
			enforcing++
		} else {
			watching++
		}
	}
	return enforcing, watching
}

// listedControl is one row of /coverage/controls.
type listedControl struct {
	dome.Control
	layer   bool // a Kestiro layer that is running, not a line of the controls file
	missing bool // a declared Kestiro layer that is not running here
}

// coverageControls is the controls file with Kestiro's own layers checked
// against what is running. A declared "owned" control (a Kestiro layer) in an
// area the server can check (AI agents, data stores, code) is a claim, not a
// fact: the area's state comes from the running layer instead. It returns the
// controls coverage is computed from, and the rows /coverage/controls lists:
// the file's controls (a declared Kestiro layer showing what it really does)
// plus each running layer the file does not name.
func (s *Server) coverageControls(ctx context.Context) (*dome.ControlsFile, []listedControl, error) {
	cf, err := s.controls()
	if err != nil {
		return nil, nil, err
	}
	layers := s.runningLayers(ctx)
	layerIn := map[string]dome.Control{}
	for _, l := range layers {
		layerIn[l.Domain] = l
	}
	checked := map[string]bool{"agents": true, "data": true, "code": true}
	compute := &dome.ControlsFile{CriticalSystems: cf.CriticalSystems}
	var rows []listedControl
	named := map[string]bool{}
	for _, c := range cf.Controls {
		if c.Mode == dome.ModeOwned && checked[c.Domain] {
			row := listedControl{Control: c}
			if l, ok := layerIn[c.Domain]; ok {
				row.Mode, row.Healthy, row.VerifiedAt, row.Note, row.Vendor = l.Mode, l.Healthy, l.VerifiedAt, l.Note, layerVendor
				named[c.Domain] = true
			} else {
				row.missing, row.Vendor = true, layerVendor
				row.Note = c.Name + " is not running on this computer, so it does not cover this area."
			}
			rows = append(rows, row)
			continue
		}
		compute.Controls = append(compute.Controls, c)
		rows = append(rows, listedControl{Control: c})
	}
	for _, l := range layers {
		compute.Controls = append(compute.Controls, l)
		if !named[l.Domain] {
			rows = append(rows, listedControl{Control: l, layer: true})
		}
	}
	return compute, rows, nil
}

// GET /coverage
func (s *Server) hCoverage(w http.ResponseWriter, r *http.Request) {
	cf, _, err := s.coverageControls(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	rep := dome.Coverage(cf, s.now())
	open, _ := s.fnd.List(r.Context(), findings.Filter{Statuses: []core.FindingStatus{core.StatusOpen, core.StatusFixing}})
	openBy := map[string]int{}
	critBy := map[string]int{}
	for _, f := range open {
		d := findingDomains[findingKind(f.Kind)]
		if of := domainOf(f.RuleID); of != "" {
			d = of
		}
		if d == "" {
			continue
		}
		openBy[d]++
		if f.Severity == core.SevCritical && f.Label == core.LabelVerified {
			critBy[d]++
		}
	}
	out := Coverage{Domains: []CoverageDomain{}, Summary: map[string]int{dome.CovProtected: 0, dome.CovCanAct: 0, dome.CovMonitored: 0, dome.CovNotCovered: 0}}
	for _, dc := range rep.Domains {
		key := domainKey(dc.Domain.Key)
		cd := CoverageDomain{Key: key, Name: dc.Domain.Title, State: dc.State, Controls: len(dc.Controls), OpenFindings: openBy[key]}
		if n := critBy[key]; n > 0 {
			cd.OpenConfirmedCritical = ptr(n)
		}
		if dc.State == dome.CovNotCovered {
			cd.HowToCover = &HowToCover{Title: "Declare a tool that covers this area in ~/.kestiro/coverage/controls.yaml"}
			if dc.Domain.OwnLayer != "" {
				cd.HowToCover.Title = "Kestiro layer for this area: " + dc.Domain.OwnLayer
			}
		}
		out.Summary[cd.State]++
		out.Domains = append(out.Domains, cd)
	}
	writeJSON(w, http.StatusOK, out)
}

// GET /coverage/controls
func (s *Server) hListControls(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	dom, st := q.Get("domain"), q.Get("state")
	if st != "" && st != dome.CovProtected && st != dome.CovCanAct && st != dome.CovMonitored && st != dome.CovNotCovered {
		writeProblem(w, r, invalidField("state", "state must be protected, can_act, monitored or not_covered."))
		return
	}
	_, rows, err := s.coverageControls(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := []Control{}
	for _, c := range rows {
		ct := Control{ID: slug(c.Domain + "-" + c.Name), Domain: domainKey(c.Domain), Name: c.Name, Vendor: c.Vendor, Kind: c.Mode,
			State: controlState(c.Mode), Health: "unknown", Detail: c.Note, LastVerifiedAt: timePtr(c.VerifiedAt)}
		switch {
		case c.layer:
			// A layer Kestiro runs itself: its state is what it does now.
			ct.Kind = layerVendor
		case c.missing:
			ct.State, ct.Health, ct.LastVerifiedAt = dome.CovNotCovered, "offline", nil
		}
		if c.Healthy != nil && !c.missing {
			ct.Health = "degraded"
			if *c.Healthy {
				ct.Health = "healthy"
			}
		}
		if (dom != "" && ct.Domain != dom) || (st != "" && ct.State != st) {
			continue
		}
		out = append(out, ct)
	}
	listPage(w, r, out, true)
}

type playbookSim struct {
	Status    string    `json:"status"`
	RanAt     time.Time `json:"ran_at"`
	Events    int       `json:"events"`
	WouldAct  int       `json:"would_act"`
	WouldHold int       `json:"would_hold"`
	Error     string    `json:"error,omitempty"`
}

func (s *Server) playbooks() ([]*dome.Playbook, error) {
	dir := s.coveragePath("playbooks")
	if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	pbs, err := dome.LoadPlaybooks(dir)
	if err != nil {
		return nil, problemf("invalid", "A playbook file has a problem: %s", err.Error())
	}
	return pbs, nil
}

func playbookID(p *dome.Playbook) string {
	if p.Source != "" {
		return slug(strings.TrimSuffix(filepath.Base(p.Source), filepath.Ext(p.Source)))
	}
	return slug(p.Name)
}

// GET /coverage/playbooks
func (s *Server) hListPlaybooks(w http.ResponseWriter, r *http.Request) {
	pbs, err := s.playbooks()
	if err != nil {
		s.fail(w, r, err)
		return
	}
	auto, _, _ := s.automation(r.Context())
	maxFor := map[string]int{}
	for _, e := range auto.Environments {
		maxFor[e.Environment] = e.MaxLevel
	}
	out := ItemList[Playbook]{Items: []Playbook{}}
	for _, p := range pbs {
		env := strings.ToLower(p.Env)
		if env == "" {
			env = "production"
		}
		lvl, _ := dome.ParseLevel(p.Level)
		pb := Playbook{ID: playbookID(p), Name: p.Name, Trigger: strings.Join(p.Trigger.Events, ", "), Actions: []string{}, Level: int(lvl),
			MaxLevel: maxFor[env], Scope: env, Enabled: true}
		for _, st := range p.Steps {
			pb.Actions = append(pb.Actions, st.Action)
		}
		var sim playbookSim
		if ok, _ := s.recGet(r.Context(), "playbook_sim", pb.ID, &sim); ok {
			pb.Simulation = &PlaybookSimulation{Status: sim.Status, RanAt: timePtr(sim.RanAt), EventsReplayed: ptr(sim.Events), WouldAct: ptr(sim.WouldAct), WouldHold: ptr(sim.WouldHold)}
		}
		out.Items = append(out.Items, pb)
	}
	writeJSON(w, http.StatusOK, out)
}

// POST /coverage/playbooks/{playbook_id}/simulate
func (s *Server) hSimulatePlaybook(w http.ResponseWriter, r *http.Request) {
	pbs, err := s.playbooks()
	if err != nil {
		s.fail(w, r, err)
		return
	}
	id := r.PathValue("playbook_id")
	var pb *dome.Playbook
	for _, p := range pbs {
		if playbookID(p) == id {
			pb = p
		}
	}
	if pb == nil {
		writeProblem(w, r, problemf("not_found", "There is no such playbook."))
		return
	}
	subj := &SubjectRef{Type: "playbook", ID: id, Label: pb.Name}
	_ = s.recPut(r.Context(), "playbook_sim", id, s.now(), playbookSim{Status: "running", RanAt: s.now()})
	job := s.jobs.start("simulate_playbook", subj, func(ctx context.Context, progress func(float64)) error {
		now := s.now()
		stored, err := s.bus.query(ctx, eventFilter{Since: now.Add(-dome.ReplayWindow)}, true, 0)
		if err != nil {
			_ = s.recPut(context.Background(), "playbook_sim", id, now, playbookSim{Status: "failed", RanAt: now, Error: err.Error()})
			return err
		}
		evs := make([]dome.Event, 0, len(stored))
		for _, e := range stored {
			data := map[string]string{}
			for k, v := range e.Payload {
				data[k] = fmt.Sprint(v)
			}
			if e.AgentID != "" {
				data["agent"] = e.AgentID
			}
			evs = append(evs, dome.Event{Time: e.TS, Type: e.Kind, Severity: e.Severity, Data: data})
		}
		rep := dome.Replay(pb, evs, dome.ReplayOptions{Now: now})
		sim := playbookSim{Status: "done", RanAt: now, Events: rep.Events, WouldAct: rep.Automatic, WouldHold: rep.AskFirst}
		_ = s.recPut(context.Background(), "playbook_sim", id, now, sim)
		s.bus.Publish(RuntimeEvent{Source: "system", Kind: "playbook.simulated", ActorKind: "kestiro", ActorName: "Kestiro",
			Title: fmt.Sprintf("Safety replay of %s: %d events, %d would act, %d would ask a person", pb.Name, rep.Events, rep.Automatic, rep.AskFirst), Subject: subj})
		return nil
	}, nil)
	s.audit(r, "coverage.playbook_simulated", "Started a safety replay of "+pb.Name, nil)
	writeJSON(w, http.StatusAccepted, job)
}
