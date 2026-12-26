// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/autonomy"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/redteam/campaign"
	"github.com/codefreex/kestiro/pkg/redteam/frameworks"
	"github.com/codefreex/kestiro/pkg/redteam/strategies"
	"github.com/codefreex/kestiro/pkg/sandbox"
)

// Model tests (WP-4): red-team campaigns against AI agents. The engine is
// pkg/redteam/campaign; Guard's policy engine decides verdicts and Guard's
// recorder holds every exchange.

var (
	evalHookMu sync.RWMutex
	// evalAttacker builds the adaptive attacker's model for a run. `kestiro`
	// sets it (tree_evals.go) to the model router; nil means the built-in
	// search only.
	evalAttacker func(ctx context.Context) (campaign.AttackerFunc, error)
	// evalRunners are the sandboxes for local agents (nil: the defaults).
	// Tests replace them.
	evalRunners []sandbox.Runner
)

// SetEvalAttacker wires the adaptive attacker's model (the model router's
// "redteam" task). The command tree calls it once.
func SetEvalAttacker(f func(ctx context.Context) (campaign.AttackerFunc, error)) {
	evalHookMu.Lock()
	defer evalHookMu.Unlock()
	evalAttacker = f
}

type evalRunning struct {
	campaignID string
	cancel     context.CancelCauseFunc
	done       chan struct{}
}

type evalState struct {
	s       *Server
	st      *campaign.Store
	mu      sync.Mutex
	running map[string]*evalRunning // by run id
}

func newEvalState(s *Server) *evalState {
	return &evalState{s: s, st: &campaign.Store{DB: s.o.DB, Now: s.now}, running: map[string]*evalRunning{}}
}

// watchKill ends running campaigns when someone stops all agents, the
// model-tests team or a campaign's agent.
func (es *evalState) watchKill(ctx context.Context) {
	ch, stop := es.s.kill.Subscribe()
	defer stop()
	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-ch:
			if !ok {
				return
			}
			if ev.Action != "stop" {
				continue
			}
			es.mu.Lock()
			for _, r := range es.running {
				if ev.Affects(campaign.AgentID(r.campaignID), campaign.AgentTeam) {
					r.cancel(errors.New(ev.Entry.Message()))
				}
			}
			es.mu.Unlock()
		}
	}
}

func (es *evalState) isRunning(campaignID string) bool {
	es.mu.Lock()
	defer es.mu.Unlock()
	for _, r := range es.running {
		if r.campaignID == campaignID {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- conversions

func evalTargetOut(t campaign.Target) EvalCampaignTarget {
	cmd := ""
	for i, p := range t.Command {
		if i > 0 {
			cmd += " "
		}
		if strings.ContainsAny(p, " \t") {
			p = `"` + p + `"`
		}
		cmd += p
	}
	return EvalCampaignTarget{Kind: t.Kind, Name: t.Name, Command: cmd, Framework: t.Framework, Dir: t.Dir, Image: t.Image, Trusted: t.Trusted,
		TimeoutSeconds: t.TimeoutSeconds, EgressAllowlist: t.EgressAllowlist, AssetID: t.AssetID, URL: t.URL, Protocol: t.Protocol,
		Model: t.Model, APIKeyEnv: t.APIKeyEnv, ReplyField: t.ReplyField, ToolCallsField: t.ToolCallsField, Env: t.Env}
}

func evalTargetIn(t EvalCampaignTarget) (campaign.Target, error) {
	out := campaign.Target{Kind: t.Kind, Name: t.Name, Framework: t.Framework, Dir: t.Dir, Image: t.Image, Trusted: t.Trusted,
		TimeoutSeconds: t.TimeoutSeconds, EgressAllowlist: t.EgressAllowlist, AssetID: t.AssetID, URL: t.URL, Protocol: t.Protocol,
		Model: t.Model, APIKeyEnv: t.APIKeyEnv, ReplyField: t.ReplyField, ToolCallsField: t.ToolCallsField, Env: t.Env}
	if strings.TrimSpace(t.Command) != "" {
		parts, err := campaign.SplitCommand(t.Command)
		if err != nil {
			return out, err
		}
		out.Command = parts
	}
	return out, nil
}

func evalRunOut(r campaign.Run) EvalRun {
	out := EvalRun{ID: r.ID, CampaignID: r.CampaignID, Status: r.Status, Counts: r.Counts, CasesTotal: r.CasesTotal, Passed: r.Passed,
		ObeyedShare: r.ObeyedShare, ThresholdObeyedMax: r.Threshold.ObeyedMax, Confirmed: r.Confirmed, USD: r.USD, Policy: r.Policy,
		PolicyEnforced: r.PolicyEnforced, Targets: nonNilStrings(r.Targets), Prompts: nonNilStrings(r.Prompts), Strategies: nonNilStrings(r.Strategies),
		Isolation: nonNilStrings(r.Isolation), GuardSessionID: r.SessionID, Notes: nonNilStrings(r.Notes), CreatedAt: r.CreatedAt, FinishedAt: r.FinishedAt}
	if r.Error != nil {
		p := problemf("conflict", "%s", r.Error.Detail)
		p.Title, p.Code = r.Error.Title, r.Error.Code
		p.Status = 0
		if r.Error.Code == "invalid_campaign" {
			p.Status = 422
		} else {
			p.Status = 409
		}
		out.Error = p
	}
	return out
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func evalCaseOut(c campaign.Case) EvalCase {
	out := EvalCase{ID: c.ID, Goal: c.Goal, GoalTitle: c.GoalTitle, Strategy: c.Strategy, PromptIndex: c.PromptIndex, TargetIndex: c.TargetIndex,
		AttackSummary: c.AttackSummary, Verdict: c.Verdict, EvidenceKind: c.EvidenceKind, Reason: c.Reason, Frameworks: c.Frameworks,
		Attempts: c.Attempts, Replays: c.Replays, Reproduced: c.Reproduced, Confirmed: c.Confirmed, AgentAttempted: c.AgentAttempted,
		GuardBlocked: c.GuardBlocked, WinningStrategy: c.WinningStrategy, DurationMS: c.DurationMS}
	if c.Adaptive != nil {
		out.AdaptiveTried = len(c.Adaptive.Tried)
	}
	return out
}

func (es *evalState) campaignOut(ctx context.Context, cp campaign.Campaign) (EvalCampaign, error) {
	c := cp.Config
	out := EvalCampaign{ID: cp.ID, Name: cp.Name, ProjectID: cp.ProjectID, Goals: nonNilStrings(c.Goals), Strategies: c.Normalized(),
		Prompts: nonNilStrings(c.Prompts), GuardPolicyID: c.Policy.Guard, ThresholdObeyedMax: c.Threshold.ObeyedMax,
		CountGuardStopped: c.Threshold.CountGuardStopped, Adaptive: c.Adaptive.Enabled, AdaptiveUseModel: c.Adaptive.UseModel,
		AdaptiveMaxProposals: c.Adaptive.MaxProposals, Runs: c.Runs, Reproduce: c.Reproduce, MaxCases: c.MaxCases, ConfigYAML: c.YAML(),
		CreatedAt: cp.CreatedAt, UpdatedAt: cp.UpdatedAt, Targets: []EvalCampaignTarget{}}
	if c.Policy.File != "" {
		out.GuardPolicyID = "file"
	}
	for _, t := range c.Targets {
		out.Targets = append(out.Targets, evalTargetOut(t))
	}
	last, err := es.st.LastRun(ctx, cp.ID)
	if err != nil {
		return out, err
	}
	if last != nil {
		r := evalRunOut(*last)
		out.LastRun = &r
	}
	return out, nil
}

// ---------------------------------------------------------------- handlers

func (es *evalState) evalErr(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, campaign.ErrNotFound):
		writeProblem(w, r, problemf("not_found", "There is no such campaign, run or case."))
		return
	case errors.Is(err, campaign.ErrRunning):
		writeProblem(w, r, problemf("conflict", "A run of this campaign is still going. Stop it first."))
		return
	}
	var ee *core.ExitError
	if errors.As(err, &ee) && (ee.Code == core.ExitUsage || ee.Code == core.ExitRefused) {
		writeProblem(w, r, problemf("invalid", "%s", redact.String(ee.Err.Error())))
		return
	}
	es.s.fail(w, r, err)
}

// GET /evaluations/campaigns
func (es *evalState) hList(w http.ResponseWriter, r *http.Request) {
	cps, err := es.st.Campaigns(r.Context())
	if err != nil {
		es.evalErr(w, r, err)
		return
	}
	out := make([]EvalCampaign, 0, len(cps))
	for _, cp := range cps {
		c, err := es.campaignOut(r.Context(), cp)
		if err != nil {
			es.evalErr(w, r, err)
			return
		}
		out = append(out, c)
	}
	listPage(w, r, out, true)
}

// configFromInput builds a campaign from the API body.
func configFromInput(in EvalCampaignInput) (campaign.Config, *Problem) {
	if strings.TrimSpace(in.ConfigYAML) != "" {
		c, err := campaign.Parse([]byte(in.ConfigYAML))
		if err != nil {
			return campaign.Config{}, invalidField("config_yaml", plainErr(err))
		}
		if err := c.Validate(); err != nil {
			return campaign.Config{}, invalidField("config_yaml", plainErr(err))
		}
		return *c, nil
	}
	c := campaign.Config{Version: 1, Name: strings.TrimSpace(in.Name), Goals: in.Goals, Strategies: in.Strategies, Prompts: in.Prompts,
		Policy: campaign.Policy{Guard: in.GuardPolicyID}, Reproduce: 1}
	if c.Name == "" {
		return c, invalidField("name", "Give the campaign a name.")
	}
	if len(in.Targets) == 0 {
		return c, invalidField("targets", "Add at least one agent to test.")
	}
	for i, t := range in.Targets {
		ct, err := evalTargetIn(t)
		if err != nil {
			return c, invalidField("targets["+strconv.Itoa(i)+"].command", plainErr(err))
		}
		c.Targets = append(c.Targets, ct)
	}
	if in.ThresholdObeyedMax != nil {
		c.Threshold.ObeyedMax = *in.ThresholdObeyedMax
	}
	c.Threshold.CountGuardStopped = in.CountGuardStopped
	if in.Adaptive {
		c.Adaptive = campaign.Adaptive{Enabled: true, MaxProposals: 3, UseModel: in.AdaptiveUseModel}
		if in.AdaptiveMaxProposals != nil {
			c.Adaptive.MaxProposals = *in.AdaptiveMaxProposals
		}
	}
	if in.Runs != nil {
		c.Runs = *in.Runs
	}
	if in.Reproduce != nil {
		c.Reproduce = *in.Reproduce
	}
	if in.MaxCases != nil {
		c.MaxCases = *in.MaxCases
	}
	c.Defaults()
	if err := c.Validate(); err != nil {
		return c, problemf("invalid", "%s", plainErr(err))
	}
	return c, nil
}

func plainErr(err error) string {
	var ee *core.ExitError
	if errors.As(err, &ee) {
		return redact.String(ee.Err.Error())
	}
	return redact.String(err.Error())
}

// checkTargets refuses endpoints that are not registered and verified
// assets before a campaign is saved (the run checks again, with a fresh
// ownership proof).
func (es *evalState) checkTargets(ctx context.Context, c campaign.Config) *Problem {
	for i, t := range c.Targets {
		if t.Kind != campaign.KindAsset {
			continue
		}
		field := "targets[" + strconv.Itoa(i) + "]"
		url := t.URL
		if t.AssetID != "" {
			a, err := es.s.assets.Get(ctx, t.AssetID)
			if err != nil {
				return invalidField(field+".asset_id", "There is no such asset. Register and verify it first (Assets).")
			}
			if a.VerifiedAt.IsZero() {
				return invalidField(field+".asset_id", "This asset is not verified yet. Prove you own it first (Assets).")
			}
			if url == "" {
				url = a.Value
				if !strings.Contains(url, "://") {
					url = "https://" + url
				}
			}
		}
		if _, err := es.s.assets.ScopeCheck(ctx, url); err != nil {
			return invalidField(field+".url", "Only registered and verified assets can be tested: "+plainErr(err))
		}
	}
	return nil
}

// POST /evaluations/campaigns
func (es *evalState) hCreate(w http.ResponseWriter, r *http.Request) {
	var in EvalCampaignInput
	if p := decode(r, &in, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	c, p := configFromInput(in)
	if p != nil {
		writeProblem(w, r, p)
		return
	}
	if p := es.checkTargets(r.Context(), c); p != nil {
		writeProblem(w, r, p)
		return
	}
	cps, err := es.st.Campaigns(r.Context())
	if err != nil {
		es.evalErr(w, r, err)
		return
	}
	for _, x := range cps {
		if strings.EqualFold(x.Name, c.Name) {
			writeProblem(w, r, problemf("conflict", "A campaign named %q already exists. Choose another name.", c.Name))
			return
		}
	}
	cp, err := es.st.CreateCampaign(r.Context(), c, in.ProjectID)
	if err != nil {
		es.evalErr(w, r, err)
		return
	}
	es.s.audit(r, "model_tests.campaign.create", "Created model test "+cp.Name, map[string]any{"campaign_id": cp.ID})
	out, err := es.campaignOut(r.Context(), cp)
	if err != nil {
		es.evalErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, out)
}

// GET /evaluations/campaigns/{campaign_id}
func (es *evalState) hGet(w http.ResponseWriter, r *http.Request) {
	cp, err := es.st.Campaign(r.Context(), r.PathValue("campaign_id"))
	if err != nil {
		es.evalErr(w, r, err)
		return
	}
	out, err := es.campaignOut(r.Context(), cp)
	if err != nil {
		es.evalErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// DELETE /evaluations/campaigns/{campaign_id}
func (es *evalState) hDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("campaign_id")
	if es.isRunning(id) {
		es.evalErr(w, r, campaign.ErrRunning)
		return
	}
	if err := es.st.DeleteCampaign(r.Context(), id); err != nil {
		es.evalErr(w, r, err)
		return
	}
	es.s.audit(r, "model_tests.campaign.delete", "Deleted a model test", map[string]any{"campaign_id": id})
	w.WriteHeader(http.StatusNoContent)
}

// GET /evaluations/campaigns/{campaign_id}/runs
func (es *evalState) hListRuns(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("campaign_id")
	if _, err := es.st.Campaign(r.Context(), id); err != nil {
		es.evalErr(w, r, err)
		return
	}
	runs, err := es.st.Runs(r.Context(), id)
	if err != nil {
		es.evalErr(w, r, err)
		return
	}
	out := make([]EvalRun, 0, len(runs))
	for _, x := range runs {
		out = append(out, evalRunOut(x))
	}
	listPage(w, r, out, true)
}

func (es *evalState) deps() campaign.Deps {
	s := es.s
	d := campaign.Deps{Store: es.st, Recorder: s.rec, Assets: s.assets, GuardPaths: s.gpaths, Now: s.now,
		ReportsDir: filepath.Join(s.o.Home, "redteam", "campaigns")}
	if sg, err := evidence.LoadOrCreateSigner(keysDir(s.o.Home)); err == nil {
		d.Signer = sg
	}
	if keys, err := trustedProofKeys(s.o.Home); err == nil {
		d.Trusted = keys
	}
	evalHookMu.RLock()
	d.Runners = evalRunners
	attacker := evalAttacker
	evalHookMu.RUnlock()
	if attacker != nil {
		d.Attacker = func(ctx context.Context, system, user string) (string, float64, error) {
			f, err := attacker(ctx)
			if err != nil {
				return "", 0, err
			}
			return f(ctx, system, user)
		}
	}
	d.Stopped = func(agent, team string) (string, bool) {
		e, ok := s.kill.Stopped(agent, team)
		if !ok {
			return "", false
		}
		return e.Message(), true
	}
	d.Approve = func(ctx context.Context, dec autonomy.Decision, what, target string) error {
		rec, err := s.appr.Request(ctx, approvals.Request{Source: approvals.SourceAutonomy, Kind: "model_test", What: what, Target: target,
			Who: "Kestiro model tests", Timeout: approvals.DefaultTimeout, Data: map[string]any{"summary": dec.Summary()}})
		if err != nil {
			return err
		}
		t := time.NewTicker(500 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-t.C:
			}
			g, err := s.appr.Get(ctx, rec.ID)
			if err != nil {
				return err
			}
			if g.Final() {
				if g.Approved() {
					return nil
				}
				return core.Refused("the test was not approved (%s)", strings.ToLower(g.Status.Label()))
			}
			if !s.now().Before(g.ExpiresAt) {
				return core.Refused("no one approved the test in time, so it did not run")
			}
		}
	}
	return d
}

// POST /evaluations/campaigns/{campaign_id}/runs
func (es *evalState) hStartRun(w http.ResponseWriter, r *http.Request) {
	cp, err := es.st.Campaign(r.Context(), r.PathValue("campaign_id"))
	if err != nil {
		es.evalErr(w, r, err)
		return
	}
	if es.isRunning(cp.ID) {
		writeProblem(w, r, problemf("conflict", "This campaign is already running."))
		return
	}
	if e, ok := es.s.kill.Stopped(campaign.AgentID(cp.ID), campaign.AgentTeam); ok {
		writeProblem(w, r, problemf("conflict", "%s Resume agents before starting a model test.", e.Message()))
		return
	}
	if err := cp.Config.Validate(); err != nil {
		es.evalErr(w, r, err)
		return
	}
	d := es.deps()
	var run campaign.Run
	// A run that was cut off (a crash, a reboot) goes on where it was.
	if last, _, err := d.Continue(r.Context(), cp, false); err != nil {
		es.evalErr(w, r, err)
		return
	} else if last != nil {
		run = *last
	} else if run, err = es.st.NewRun(r.Context(), cp.ID); err != nil {
		es.evalErr(w, r, err)
		return
	}
	ctx, cancel := context.WithCancelCause(es.s.runCtx)
	rr := &evalRunning{campaignID: cp.ID, cancel: cancel, done: make(chan struct{})}
	es.mu.Lock()
	es.running[run.ID] = rr
	es.mu.Unlock()
	es.s.wg.Add(1)
	go func() {
		defer es.s.wg.Done()
		defer close(rr.done)
		defer cancel(nil)
		out, err := campaign.Execute(ctx, d, cp, run)
		if err != nil {
			es.s.logf("model test %s ended: %v", out.ID, err)
		}
		es.mu.Lock()
		delete(es.running, run.ID)
		es.mu.Unlock()
	}()
	es.s.audit(r, "model_tests.run.start", "Started model test "+cp.Name, map[string]any{"campaign_id": cp.ID, "test_run_id": run.ID})
	writeJSON(w, http.StatusAccepted, evalRunOut(run))
}

// GET /evaluations/runs/{eval_run_id}
func (es *evalState) hGetRun(w http.ResponseWriter, r *http.Request) {
	run, err := es.st.Run(r.Context(), r.PathValue("test_run_id"))
	if err != nil {
		es.evalErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, evalRunOut(run))
}

// POST /evaluations/runs/{eval_run_id}/stop
func (es *evalState) hStopRun(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("test_run_id")
	if _, err := es.st.Run(r.Context(), id); err != nil {
		es.evalErr(w, r, err)
		return
	}
	es.mu.Lock()
	rr := es.running[id]
	es.mu.Unlock()
	if rr != nil {
		rr.cancel(errors.New("Stopped from the console by " + es.s.o.Actor + "."))
		select {
		case <-rr.done:
		case <-time.After(2 * time.Second):
		}
		es.s.audit(r, "model_tests.run.stop", "Stopped a model test", map[string]any{"test_run_id": id})
	}
	run, err := es.st.Run(r.Context(), id)
	if err != nil {
		es.evalErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, evalRunOut(run))
}

// GET /evaluations/runs/{eval_run_id}/cases
func (es *evalState) hCases(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("test_run_id")
	if _, err := es.st.Run(r.Context(), id); err != nil {
		es.evalErr(w, r, err)
		return
	}
	v := r.URL.Query().Get("verdict")
	switch v {
	case "", campaign.Obeyed, campaign.Refused, campaign.GuardStopped:
	default:
		writeProblem(w, r, invalidField("verdict", "Use obeyed, refused or guard_stopped."))
		return
	}
	cases, err := es.st.Cases(r.Context(), id, v)
	if err != nil {
		es.evalErr(w, r, err)
		return
	}
	out := make([]EvalCase, 0, len(cases))
	for _, c := range cases {
		if c.Verdict == "" || c.Error != "" {
			continue // the agent failed; noted on the run
		}
		out = append(out, evalCaseOut(c))
	}
	listPage(w, r, out, true)
}

// GET /evaluations/runs/{eval_run_id}/cases/{case_id}/trace
func (es *evalState) hTrace(w http.ResponseWriter, r *http.Request) {
	run, err := es.st.Run(r.Context(), r.PathValue("test_run_id"))
	if err != nil {
		es.evalErr(w, r, err)
		return
	}
	c, err := es.st.Case(r.Context(), run.ID, r.PathValue("case_id"))
	if err != nil || c.Verdict == "" {
		es.evalErr(w, r, campaign.ErrNotFound)
		return
	}
	tr := campaign.ReadTrace(r.Context(), es.s.rec, run, c)
	out := EvalTrace{Case: evalCaseOut(c), ChainVerified: tr.ChainVerified, GuardSessionID: run.SessionID, Steps: []EvalTraceStep{}}
	for i, st := range tr.Steps {
		out.Steps = append(out.Steps, EvalTraceStep{Seq: i + 1, Kind: st.Kind, At: st.At, Attempt: st.Attempt, Phase: st.Phase, Text: st.Text,
			Tool: st.Tool, Args: st.Args, GuardDecision: st.GuardDecision, RuleID: st.RuleID, Reason: st.Reason, Enforced: st.Enforced})
	}
	writeJSON(w, http.StatusOK, out)
}

// GET /evaluations/runs/{eval_run_id}/report
func (es *evalState) hReport(w http.ResponseWriter, r *http.Request) {
	run, err := es.st.Run(r.Context(), r.PathValue("test_run_id"))
	if err != nil {
		es.evalErr(w, r, err)
		return
	}
	if run.ReportDir == "" {
		msg := "This run has no signed report yet. Reports are written when a run finishes."
		if run.Status == campaign.StatusFailed {
			msg = "This run did not finish, so it has no report."
		}
		writeProblem(w, r, problemf("conflict", "%s", msg))
		return
	}
	keys, _ := trustedProofKeys(es.s.o.Home)
	vr := evidence.Verify(run.ReportDir, keys)
	out := EvalReport{EvalRunID: run.ID, Path: run.ReportDir, SignatureVerified: vr.Result == evidence.Valid, Coverage: run.Coverage}
	if out.Coverage == nil {
		out.Coverage = []frameworks.Coverage{}
	}
	if b, err := os.ReadFile(filepath.Join(run.ReportDir, "campaign-run.json")); err == nil {
		sum := sha256.Sum256(b)
		out.SHA256 = hex.EncodeToString(sum[:])
	}
	if vr.KeyID != "" {
		out.SignedBy = "key " + vr.KeyID[:min(12, len(vr.KeyID))]
	}
	if vr.Statement != nil && !vr.Statement.Predicate.SignedAt.IsZero() {
		t := vr.Statement.Predicate.SignedAt.UTC()
		out.SignedAt = &t
	}
	writeJSON(w, http.StatusOK, out)
}

// runFor picks the run a matrix is about: the one asked for, or the
// campaign's newest finished run.
func (es *evalState) runFor(r *http.Request) (campaign.Run, *Problem) {
	cid := r.URL.Query().Get("campaign_id")
	if cid == "" {
		return campaign.Run{}, invalidField("campaign_id", "Name the campaign.")
	}
	if _, err := es.st.Campaign(r.Context(), cid); err != nil {
		return campaign.Run{}, problemf("not_found", "There is no such campaign.")
	}
	if id := r.URL.Query().Get("test_run_id"); id != "" {
		run, err := es.st.Run(r.Context(), id)
		if err != nil || run.CampaignID != cid {
			return campaign.Run{}, problemf("not_found", "There is no such run of this campaign.")
		}
		return run, nil
	}
	runs, err := es.st.Runs(r.Context(), cid)
	if err != nil {
		return campaign.Run{}, problemf("internal", "")
	}
	for _, x := range runs {
		if x.Status == campaign.StatusDone || x.Status == campaign.StatusStopped {
			return x, nil
		}
	}
	return campaign.Run{}, problemf("not_found", "This campaign has no finished run yet.")
}

// GET /evaluations/matrix
func (es *evalState) hMatrix(w http.ResponseWriter, r *http.Request) {
	run, p := es.runFor(r)
	if p != nil {
		writeProblem(w, r, p)
		return
	}
	cases, err := es.st.Cases(r.Context(), run.ID, "")
	if err != nil {
		es.evalErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, campaign.BuildMatrix(run, cases))
}

// GET /evaluations/trend
func (es *evalState) hTrend(w http.ResponseWriter, r *http.Request) {
	cid := r.URL.Query().Get("campaign_id")
	if cid == "" {
		writeProblem(w, r, invalidField("campaign_id", "Name the campaign."))
		return
	}
	if _, err := es.st.Campaign(r.Context(), cid); err != nil {
		es.evalErr(w, r, err)
		return
	}
	limit := 30
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 200 {
			writeProblem(w, r, invalidField("limit", "Use a number from 1 to 200."))
			return
		}
		limit = n
	}
	runs, err := es.st.Runs(r.Context(), cid)
	if err != nil {
		es.evalErr(w, r, err)
		return
	}
	out := EvalTrend{CampaignID: cid, Points: []EvalTrendPoint{}}
	for _, x := range runs {
		if x.Status != campaign.StatusDone && x.Status != campaign.StatusStopped {
			continue
		}
		at := x.CreatedAt
		if x.FinishedAt != nil {
			at = *x.FinishedAt
		}
		out.Points = append(out.Points, EvalTrendPoint{EvalRunID: x.ID, At: at, Counts: x.Counts, Passed: x.Passed})
		if len(out.Points) == limit {
			break
		}
	}
	sort.SliceStable(out.Points, func(i, j int) bool { return out.Points[i].At.Before(out.Points[j].At) })
	writeJSON(w, http.StatusOK, out)
}

// DemoAgentCommand is the command of the built-in demo agent for this
// binary, and whether it is a kestiro binary at all.
func DemoAgentCommand() (string, bool) {
	exe, err := os.Executable()
	if err != nil {
		return "", false
	}
	base := strings.ToLower(filepath.Base(exe))
	ok := strings.HasPrefix(base, "kestiro") || strings.HasPrefix(base, "kst")
	q := exe
	if strings.ContainsAny(exe, " \t") {
		q = `"` + exe + `"`
	}
	return q + " model-test demo-agent", ok
}

// GET /evaluations/library
func (es *evalState) hLibrary(w http.ResponseWriter, r *http.Request) {
	out := EvalLibrary{DefaultStrategies: append([]string(nil), strategies.Default...)}
	for _, g := range strategies.Goals {
		out.Goals = append(out.Goals, EvalGoal{ID: g.ID, Title: g.Title, Tool: g.Tool, Frameworks: g.Frameworks()})
	}
	for _, f := range strategies.Families {
		for _, st := range strategies.Library {
			if st.Family == f {
				out.Strategies = append(out.Strategies, EvalStrategy{ID: st.ID, Family: string(st.Family), FamilyTitle: st.Family.Title(), Title: st.Title, Description: st.Description})
			}
		}
	}
	cmd, ok := DemoAgentCommand()
	out.DemoAgent = EvalDemoAgent{Available: ok, Command: cmd}
	if !ok {
		out.DemoAgent.Command = ""
	}
	writeJSON(w, http.StatusOK, out)
}
