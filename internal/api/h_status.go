// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"net/http"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/cloudclient"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/sandbox"
)

// sandboxStatus returns the last sandbox probe and starts a new one in the
// background when there is none or it is older than five minutes. Only one
// probe runs at a time (Docker can take many seconds to answer), so /status
// stays cheap: it waits at most 300 ms for the very first result.
func (s *Server) sandboxStatus(ctx context.Context) []sandbox.Status {
	s.sandboxMu.Lock()
	res := s.sandboxRes
	fresh := res != nil && s.now().Sub(s.sandboxAt) < 5*time.Minute
	if !fresh && !s.sandboxProbing {
		s.sandboxProbing = true
		done := make(chan struct{})
		s.sandboxDone = done
		go func() {
			pctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			out := s.o.SandboxProbe(pctx)
			if out == nil {
				out = []sandbox.Status{}
			}
			s.sandboxMu.Lock()
			s.sandboxRes, s.sandboxAt, s.sandboxProbing = out, s.now(), false
			s.sandboxMu.Unlock()
			close(done)
		}()
	}
	done := s.sandboxDone
	s.sandboxMu.Unlock()
	if res != nil || done == nil {
		return res
	}
	select {
	case <-done:
		s.sandboxMu.Lock()
		defer s.sandboxMu.Unlock()
		return s.sandboxRes
	case <-time.After(300 * time.Millisecond):
		return nil
	case <-ctx.Done():
		return nil
	}
}

// sandboxInfo summarises the probe for /status.
func (s *Server) sandboxInfo(ctx context.Context) StatusSandbox {
	res := s.sandboxStatus(ctx)
	if res == nil {
		return StatusSandbox{Reason: "Still checking how this machine can reproduce findings safely."}
	}
	best := sandbox.Level(-1)
	basic := false
	var reasons []string
	for _, st := range res {
		if !st.Available {
			if st.Reason != "" {
				reasons = append(reasons, st.Reason)
			}
			continue
		}
		if st.Isolation == sandbox.LevelNone {
			basic = true
			continue
		}
		if st.Isolation > best {
			best = st.Isolation
		}
	}
	switch {
	case best >= sandbox.LevelMicroVM:
		return StatusSandbox{Available: true, Kind: "microvm"}
	case best >= sandbox.LevelUserKernel:
		return StatusSandbox{Available: true, Kind: "separate_kernel"}
	case best >= sandbox.LevelContainer:
		return StatusSandbox{Available: true, Kind: "container"}
	case basic:
		return StatusSandbox{Available: false, Kind: "process", Reason: noIsolationReason}
	}
	reason := "Kestiro has no place on this computer to try findings and fixes yet. Install and start Docker to turn this on."
	if len(reasons) > 0 {
		reason = noIsolationReason
	}
	return StatusSandbox{Reason: reason}
}

// noIsolationReason is shown when only unisolated runs are possible. Plain
// words: no "sandbox" or "microVM" on screen.
const noIsolationReason = "Kestiro needs a safe, isolated place on this computer to try findings and fixes, and none is ready. Install and start Docker to turn this on."

// isolatingSandbox reports whether verification and fixes can run here.
func (s *Server) isolatingSandbox(ctx context.Context) (bool, string) {
	sb := s.sandboxInfo(ctx)
	if sb.Available {
		return true, ""
	}
	return false, sb.Reason
}

// GET /status
func (s *Server) hStatus(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	st := Status{Version: core.Version, APIVersion: "1", Now: s.now(), Engines: []EngineStatus{}}
	if core.Commit != "none" {
		st.Commit = core.Commit
	}
	if core.BuildDate != "unknown" {
		st.BuildDate = core.BuildDate
	}
	st.Model = s.modelState(ctx)
	st.Sandbox = s.sandboxInfo(ctx)

	if p, err := cloudclient.LoadProfile(s.o.Home); err == nil && p != nil {
		if p.MachineID != "" || p.OrgID != "" {
			st.Cloud.Linked = true
			st.Cloud.Organization = p.OrgName
			if p.MachineOrg != "" {
				st.Cloud.Organization = p.MachineOrg
			}
		}
	}

	agents, _ := s.knownAgentsCheap(ctx)
	hooksOn := s.hooksInstalled()
	st.Guard = StatusGuard{AgentsGuarded: len(agents), AgentsTotal: len(agents), HooksInstalled: ptr(hooksOn)}

	open, _ := s.fnd.List(ctx, findings.Filter{Statuses: []core.FindingStatus{core.StatusOpen, core.StatusFixing}})
	for _, f := range open {
		st.Findings.OpenTotal++
		if f.Label == core.LabelVerified {
			st.Findings.OpenConfirmed++
			if f.Severity == core.SevCritical {
				st.Findings.OpenCriticalConfirmed++
			}
		}
	}

	if recs, err := s.appr.List(ctx, approvals.Filter{Status: approvals.StatusPending, Limit: 1000}); err == nil {
		for _, rc := range recs {
			if rc.Status != approvals.StatusPending {
				continue
			}
			st.Approvals.Pending++
			exp := rc.ExpiresAt.UTC()
			if st.Approvals.NextExpiresAt == nil || exp.Before(*st.Approvals.NextExpiresAt) {
				st.Approvals.NextExpiresAt = &exp
			}
		}
	}

	st.Kill = s.killState(ctx)
	if a, _, err := s.automation(ctx); err == nil {
		st.Automation = a.Environments
	} else {
		st.Automation = []EnvironmentAutomation{}
	}

	scanned := false
	var latest *findings.Project
	var latestAt time.Time
	if ps, err := s.fnd.Projects(ctx); err == nil {
		for i := range ps {
			if ss, err := s.fnd.Scans(ctx, ps[i].ID, 1); err == nil && len(ss) > 0 {
				scanned = true
				if ss[0].StartedAt.After(latestAt) {
					latestAt, latest = ss[0].StartedAt, &ps[i]
				}
			}
		}
		if latest == nil && len(ps) == 1 {
			latest = &ps[0]
		}
	}
	if latest != nil {
		st.Project = &ProjectRef{ID: latest.ID, Name: latest.Name}
	}
	st.Setup = StatusSetup{ModelConnected: st.Model.Connected, AgentHooksInstalled: hooksOn, FirstScanDone: scanned}

	eng := func(id string, ok bool, reason string) {
		e := EngineStatus{ID: id, Available: ok}
		if !ok {
			e.Reason = reason
		}
		st.Engines = append(st.Engines, e)
	}
	eng("scan", s.o.Runners.Scan != nil, "Scanning is not part of this build.")
	verifyOK, verifyWhy := s.o.Runners.Verify != nil && st.Sandbox.Available, st.Sandbox.Reason
	if s.o.Runners.Verify == nil {
		verifyWhy = "Verification is not part of this build."
	}
	eng("verify", verifyOK, verifyWhy)
	fixWhy := st.Sandbox.Reason
	switch {
	case s.o.Runners.Fix == nil:
		fixWhy = "Fixes are not part of this build."
	case !st.Model.Connected:
		fixWhy = st.Model.Reason
	}
	eng("fix", s.o.Runners.Fix != nil && st.Model.Connected && st.Sandbox.Available, fixWhy)
	eng("guard", true, "")
	eng("recovery", true, "")
	eng("runtime", true, "")
	eng("assets", true, "")
	eng("evidence", true, "")
	eng("reports", true, "")
	eng("coverage", true, "")
	eng("incidents", true, "")
	writeJSON(w, http.StatusOK, st)
}
