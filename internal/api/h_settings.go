// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/autonomy"
	"github.com/codefreex/kestiro/pkg/budget"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/keys"
	"github.com/codefreex/kestiro/pkg/notify"
	"github.com/codefreex/kestiro/pkg/router"
	"github.com/codefreex/kestiro/pkg/router/config"
)

// ---------------------------------------------------------------- config and keys

func (s *Server) configPath() (string, error) { return config.Path(s.o.ConfigPath) }

func (s *Server) loadConfig() (*config.Config, error) {
	p, err := s.configPath()
	if err != nil {
		return nil, err
	}
	cfg, err := config.Load(p)
	if err != nil {
		return nil, problemf("invalid", "The Kestiro settings file has a problem: %s. Check it with kestiro config doctor.", strings.TrimPrefix(err.Error(), "config "+p+": "))
	}
	return cfg, nil
}

func (s *Server) keyStore(ctx context.Context, cfg *config.Config) (*keys.Store, error) {
	return keys.Open(ctx, keys.Options{Home: s.o.Home, Mode: cfg.Keys.Backend})
}

// providerNames are the providers shown in Settings (as kestiro models list).
func providerNames(cfg *config.Config) []string {
	names := []string{"anthropic", "openai", "google", "mistral", "ollama", "vllm", "llamacpp", "kestiro"}
	var extra []string
	for n := range cfg.Providers {
		known := n == "gemini"
		for _, b := range names {
			if b == n {
				known = true
			}
		}
		if !known {
			extra = append(extra, n)
		}
	}
	sort.Strings(extra)
	return append(names, extra...)
}

// keySource reports whether a key for the provider is stored (keychain, key
// file or environment) and where. A provider that needs no key (one running
// on this computer) and has none stored reports false with source
// "not_needed": "configured" never stands in for "not needed".
func keySource(ks *keys.Store, spec router.Spec, name string) (stored bool, source string) {
	none := "none"
	if !spec.NeedsKey {
		none = "not_needed"
	}
	if ks == nil {
		return false, none
	}
	_, src, err := ks.Lookup(router.KeyName(name), spec.KeyEnv...)
	if err != nil {
		return false, none
	}
	switch {
	case strings.Contains(src, "env"):
		return true, "env"
	case strings.Contains(src, "file"):
		return true, "file"
	default:
		return true, "keychain"
	}
}

// usable reports whether Kestiro can call the provider: it needs no key, or
// one is stored.
func usable(ks *keys.Store, spec router.Spec, name string) bool {
	stored, _ := keySource(ks, spec, name)
	return stored || !spec.NeedsKey
}

// modelState answers status.model: is a default model set and can it be
// reached with a key (or is it local)?
func (s *Server) modelState(ctx context.Context) StatusModel {
	cfg, err := s.loadConfig()
	if err != nil {
		return StatusModel{Reason: "The Kestiro settings file has a problem; run kestiro config doctor."}
	}
	ref := cfg.Model.Default
	if ref == "" {
		ref = cfg.Model.Local
	}
	if ref == "" {
		return StatusModel{Reason: "No AI model is connected yet. Connect one in Settings, Models, or run kestiro models connect with your provider's name in a terminal."}
	}
	mr, err := router.ParseRef(ref)
	if err != nil {
		return StatusModel{Default: ref, Reason: "The default model is not written as provider:model."}
	}
	spec, err := router.ResolveSpec(cfg, mr.Provider)
	if err != nil {
		return StatusModel{Default: ref, Provider: mr.Provider, Reason: "The model provider is not known; check Settings."}
	}
	ks, _ := s.keyStore(ctx, cfg)
	if !usable(ks, spec, mr.Provider) {
		return StatusModel{Default: ref, Provider: mr.Provider,
			Reason: "Kestiro has no key for " + mr.Provider + " yet. Add one in Settings, Models, or run kestiro models connect " + mr.Provider + " in a terminal."}
	}
	return StatusModel{Connected: true, Default: ref, Provider: mr.Provider}
}

// ---------------------------------------------------------------- models

func (s *Server) modelSettings(ctx context.Context) (*ModelSettings, error) {
	cfg, err := s.loadConfig()
	if err != nil {
		return nil, err
	}
	ks, _ := s.keyStore(ctx, cfg)
	out := &ModelSettings{Default: cfg.Model.Default, Verifier: cfg.Model.Verifier, Local: cfg.Model.Local,
		Fallbacks: cfg.Model.Fallbacks, Routing: cfg.Model.Routing, Providers: []ProviderInfo{}, Models: []ModelInfo{}}
	for _, n := range providerNames(cfg) {
		spec, err := router.ResolveSpec(cfg, n)
		if err != nil {
			continue
		}
		stored, src := keySource(ks, spec, n)
		out.Providers = append(out.Providers, ProviderInfo{ID: n, Kind: spec.Kind, Name: n, BaseURL: spec.BaseURL,
			KeyConfigured: stored, KeySource: src, Local: spec.Local})
	}
	// Models: the ones the settings use (no catalogue is invented).
	prices := router.NewPrices(cfg)
	seen := map[string]bool{}
	add := func(ref string) {
		if ref == "" || seen[ref] {
			return
		}
		mr, err := router.ParseRef(ref)
		if err != nil {
			return
		}
		seen[ref] = true
		mi := ModelInfo{Ref: mr.String(), Provider: mr.Provider, Model: mr.Model}
		if spec, err := router.ResolveSpec(cfg, mr.Provider); err == nil {
			mi.Local = spec.Local
			p := prices.Lookup(spec, mr.Model)
			if p.Known {
				mi.PriceKnown = true
				mi.InputPerMTok, mi.OutputPerMTok = ptr(p.InputPerMTok), ptr(p.OutputPerMTok)
			}
		}
		out.Models = append(out.Models, mi)
	}
	add(cfg.Model.Default)
	add(cfg.Model.Verifier)
	add(cfg.Model.Local)
	for _, f := range cfg.Model.Fallbacks {
		add(f)
	}
	tasks := make([]string, 0, len(cfg.Model.Tasks))
	for t := range cfg.Model.Tasks {
		tasks = append(tasks, t)
	}
	sort.Strings(tasks)
	for _, t := range tasks {
		add(cfg.Model.Tasks[t])
	}
	return out, nil
}

// GET /settings/models
func (s *Server) hGetModels(w http.ResponseWriter, r *http.Request) {
	ms, err := s.modelSettings(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, ms)
}

// PUT /settings/models
func (s *Server) hPutModels(w http.ResponseWriter, r *http.Request) {
	var body ModelChoice
	if p := decode(r, &body, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	cfg, err := s.loadConfig()
	if err != nil {
		s.fail(w, r, err)
		return
	}
	check := func(field string, v *string) *Problem {
		if v == nil || *v == "" {
			return nil
		}
		if _, err := router.ParseRef(*v); err != nil {
			return invalidField(field, "Write the model as provider:model, for example anthropic:claude-opus-5-5.")
		}
		return nil
	}
	for _, c := range []struct {
		f string
		v *string
	}{{"default", body.Default}, {"verifier", body.Verifier}, {"local", body.Local}} {
		if p := check(c.f, c.v); p != nil {
			writeProblem(w, r, p)
			return
		}
	}
	for i, f := range body.Fallbacks {
		if _, err := router.ParseRef(f); err != nil {
			writeProblem(w, r, invalidField("fallbacks", "Fallback "+itoa(i+1)+" is not written as provider:model."))
			return
		}
	}
	if body.Default != nil {
		cfg.Model.Default = *body.Default
	}
	if body.Verifier != nil {
		cfg.Model.Verifier = *body.Verifier
	}
	if body.Local != nil {
		cfg.Model.Local = *body.Local
	}
	if body.Fallbacks != nil {
		cfg.Model.Fallbacks = body.Fallbacks
	}
	if err := cfg.Validate(); err != nil {
		writeProblem(w, r, problemf("invalid", "%s", err.Error()))
		return
	}
	if err := cfg.Save(); err != nil {
		s.fail(w, r, err)
		return
	}
	s.audit(r, "settings.models", "Changed the model settings", body)
	s.bus.Publish(RuntimeEvent{Source: "system", Kind: "status.changed", ActorKind: "human", ActorName: s.o.Actor, Title: "Model settings changed"})
	s.hGetModels(w, r)
}

// POST /settings/models/test
func (s *Server) hTestModel(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Model string `json:"model"`
	}
	if p := decode(r, &body, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	ref, err := router.ParseRef(body.Model)
	if err != nil {
		writeProblem(w, r, invalidField("model", "Write the model as provider:model."))
		return
	}
	cfg, err := s.loadConfig()
	if err != nil {
		s.fail(w, r, err)
		return
	}
	ks, err := s.keyStore(r.Context(), cfg)
	if err != nil {
		writeJSON(w, http.StatusOK, ModelTestResult{OK: false, Model: ref.String(), ErrorKind: "auth", Message: "The key store could not be opened on this machine."})
		return
	}
	ledger := budget.New(s.o.DB, budget.Limits{PerJobUSD: cfg.Budget.PerCommandUSD, PerDayUSD: cfg.Budget.PerDayUSD,
		PerMonthUSD: cfg.Budget.PerMonthUSD, Teams: cfg.Budget.Teams, AlertAt: cfg.Budget.AlertAt})
	rt, err := s.modelRouter(r.Context(), cfg, ks, ledger)
	if err != nil {
		writeJSON(w, http.StatusOK, ModelTestResult{OK: false, Model: ref.String(), ErrorKind: "unknown", Message: err.Error()})
		return
	}
	req := router.Request{Task: "model-test", Model: ref.String(), NoFallback: true, MaxTokens: 16,
		Scope:    budget.Scope{JobID: core.NewID("job"), Team: cfg.Budget.Team, Task: "model-test"},
		System:   "You are a connectivity check.",
		Messages: []router.Message{{Role: router.RoleUser, Content: "Reply with the single word OK."}}}
	ctx, cancel := context.WithTimeout(r.Context(), 50*time.Second)
	defer cancel()
	start := time.Now()
	res, err := rt.Complete(ctx, req)
	ms := time.Since(start).Milliseconds()
	out := ModelTestResult{Model: ref.String(), LatencyMS: &ms}
	if err != nil {
		out.ErrorKind = "unknown"
		if re, ok := router.AsError(err); ok {
			switch string(re.Kind) {
			case "auth", "rate_limit", "not_found", "timeout", "network", "server":
				out.ErrorKind = string(re.Kind)
			}
		} else if errors.Is(err, context.DeadlineExceeded) {
			out.ErrorKind = "timeout"
		}
		out.Message = plainJobError(err)
	} else {
		out.OK = true
		out.CostUSD = ptr(res.CostUSD)
		out.Message = "The model answered."
	}
	s.audit(r, "settings.models.test", "Tested "+ref.String(), map[string]any{"ok": out.OK})
	writeJSON(w, http.StatusOK, out)
}

// ---------------------------------------------------------------- budget

func (s *Server) budgetSettings(ctx context.Context) (*BudgetSettings, error) {
	cfg, err := s.loadConfig()
	if err != nil {
		return nil, err
	}
	b := cfg.Budget
	out := &BudgetSettings{BudgetLimits: BudgetLimits{PerCommandUSD: b.PerCommandUSD, PerDayUSD: b.PerDayUSD, PerMonthUSD: b.PerMonthUSD, AlertAt: b.AlertAt},
		Windows: []BudgetWindow{}, Usage: []ModelUsage{}}
	ledger := budget.New(s.o.DB, budget.Limits{PerJobUSD: b.PerCommandUSD, PerDayUSD: b.PerDayUSD, PerMonthUSD: b.PerMonthUSD, Teams: b.Teams, AlertAt: b.AlertAt})
	ws, err := ledger.Status(ctx, budget.Scope{Team: b.Team})
	if err != nil {
		return nil, err
	}
	for _, x := range ws {
		if x.Window == budget.WindowJob {
			continue // a job window only exists while a job runs
		}
		out.Windows = append(out.Windows, BudgetWindow{Window: string(x.Window), Team: x.Team, Period: x.Period,
			LimitUSD: x.LimitUSD, SpentUSD: x.SpentUSD, RemainingUSD: x.RemainingUSD})
	}
	now := s.now()
	month := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.Local)
	us, err := ledger.UsageSince(ctx, month)
	if err != nil {
		return nil, err
	}
	for _, u := range us {
		out.Usage = append(out.Usage, ModelUsage{Provider: u.Provider, Model: u.Model, Calls: u.Calls,
			InputTokens: u.InputTokens, OutputTokens: u.OutputTokens, CostUSD: u.CostUSD})
	}
	return out, nil
}

// GET /settings/budget
func (s *Server) hGetBudget(w http.ResponseWriter, r *http.Request) {
	b, err := s.budgetSettings(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, b)
}

// PUT /settings/budget
func (s *Server) hPutBudget(w http.ResponseWriter, r *http.Request) {
	var body BudgetLimits
	if p := decode(r, &body, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	var errs []FieldError
	for _, c := range []struct {
		f string
		v float64
	}{{"per_command_usd", body.PerCommandUSD}, {"per_day_usd", body.PerDayUSD}, {"per_month_usd", body.PerMonthUSD}} {
		if c.v < 0 {
			errs = append(errs, FieldError{Field: c.f, Message: "Must be 0 or more."})
		}
	}
	if body.AlertAt < 0 || body.AlertAt > 1 {
		errs = append(errs, FieldError{Field: "alert_at", Message: "Must be between 0 and 1 (for example 0.8 for 80%)."})
	}
	if len(errs) > 0 {
		p := problemf("invalid", "Some budget values need attention.")
		p.Errors = errs
		writeProblem(w, r, p)
		return
	}
	cfg, err := s.loadConfig()
	if err != nil {
		s.fail(w, r, err)
		return
	}
	cfg.Budget.PerCommandUSD, cfg.Budget.PerDayUSD, cfg.Budget.PerMonthUSD, cfg.Budget.AlertAt = body.PerCommandUSD, body.PerDayUSD, body.PerMonthUSD, body.AlertAt
	if err := cfg.Validate(); err != nil {
		writeProblem(w, r, problemf("invalid", "%s", err.Error()))
		return
	}
	if err := cfg.Save(); err != nil {
		s.fail(w, r, err)
		return
	}
	s.audit(r, "settings.budget", "Changed the model budget", body)
	s.hGetBudget(w, r)
}

// ---------------------------------------------------------------- guard (AI result check)

func (s *Server) guardSettings(ctx context.Context) (*GuardSettings, error) {
	cfg, err := s.loadConfig()
	if err != nil {
		return nil, err
	}
	ms, err := s.modelSettings(ctx)
	if err != nil {
		return nil, err
	}
	return &GuardSettings{
		AICheck:        AICheckSettings{Enabled: cfg.Guard.AICheck.Enabled, Model: cfg.Guard.AICheck.Model, TimeoutSeconds: cfg.Guard.AICheck.TimeoutSeconds},
		Models:         ms.Models,
		DefaultTimeout: config.DefaultAICheckSeconds,
		MaxTimeout:     config.MaxAICheckSeconds,
	}, nil
}

// GET /settings/guard
func (s *Server) hGetGuardSettings(w http.ResponseWriter, r *http.Request) {
	g, err := s.guardSettings(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, g)
}

// PUT /settings/guard — turns the AI result check on or off (person-gated).
func (s *Server) hPutGuardSettings(w http.ResponseWriter, r *http.Request) {
	var body AICheckSettings
	if p := decode(r, &body, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	if body.Enabled && strings.TrimSpace(body.Model) == "" {
		writeProblem(w, r, invalidField("model", "Choose a model before turning the AI check on."))
		return
	}
	if body.TimeoutSeconds < 0 || body.TimeoutSeconds > config.MaxAICheckSeconds {
		writeProblem(w, r, invalidField("timeout_seconds", fmt.Sprintf("Must be between 1 and %d seconds (0 uses the default, %d).", config.MaxAICheckSeconds, config.DefaultAICheckSeconds)))
		return
	}
	cfg, err := s.loadConfig()
	if err != nil {
		s.fail(w, r, err)
		return
	}
	cfg.Guard.AICheck.Enabled = body.Enabled
	cfg.Guard.AICheck.Model = strings.TrimSpace(body.Model)
	cfg.Guard.AICheck.TimeoutSeconds = body.TimeoutSeconds
	if err := cfg.Validate(); err != nil {
		msg := err.Error()
		if i := strings.Index(msg, "- "); i >= 0 {
			msg = msg[i+2:]
		}
		writeProblem(w, r, invalidField("model", strings.SplitN(msg, "\n", 2)[0]))
		return
	}
	if err := cfg.Save(); err != nil {
		s.fail(w, r, err)
		return
	}
	what := "Turned the AI result check off"
	if body.Enabled {
		what = "Turned the AI result check on"
	}
	s.audit(r, "settings.guard", what, body)
	s.hGetGuardSettings(w, r)
}

// ---------------------------------------------------------------- automation levels

var environments = []string{"lab", "staging", "production"}

func defaultMax(env string) int {
	switch env {
	case "lab":
		return int(autonomy.LabMax)
	case "staging":
		return int(autonomy.StagingMax)
	}
	return int(autonomy.ProductionMax)
}

// hardMax is the most an Owner can raise an environment to (production:
// Act and tell me, ADR 0001 D40).
func hardMax(env string) int {
	if env == "production" {
		return int(autonomy.ProductionRaisedMax)
	}
	return int(autonomy.FullyAutomatic)
}

type storedAutomation struct {
	Environments map[string]EnvironmentAutomation `json:"environments"`
}

func (s *Server) automation(ctx context.Context) (AutomationSettings, storedAutomation, error) {
	var st storedAutomation
	if _, err := s.kvGet(ctx, "automation", &st); err != nil {
		return AutomationSettings{}, st, err
	}
	if st.Environments == nil {
		st.Environments = map[string]EnvironmentAutomation{}
	}
	out := AutomationSettings{CanRaise: true} // one local user, the Owner
	for _, env := range environments {
		e, ok := st.Environments[env]
		if !ok {
			// Default level: Suggest, never above the maximum.
			e = EnvironmentAutomation{Environment: env, Level: int(autonomy.Suggest), MaxLevel: defaultMax(env)}
		}
		e.Environment = env
		e.DefaultMaxLevel = defaultMax(env)
		if e.Level > e.MaxLevel {
			e.Level = e.MaxLevel
		}
		out.Environments = append(out.Environments, e)
	}
	return out, st, nil
}

func envParam(r *http.Request) (string, *Problem) {
	env := r.PathValue("environment")
	for _, e := range environments {
		if e == env {
			return env, nil
		}
	}
	return "", problemf("not_found", "Environments are lab, staging and production.")
}

// GET /settings/automation
func (s *Server) hGetAutomation(w http.ResponseWriter, r *http.Request) {
	a, _, err := s.automation(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, a)
}

// PUT /settings/automation/{environment}
func (s *Server) hPutAutomationLevel(w http.ResponseWriter, r *http.Request) {
	env, p := envParam(r)
	if p != nil {
		writeProblem(w, r, p)
		return
	}
	var body struct {
		Level *int `json:"level"`
	}
	if p := decode(r, &body, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	if body.Level == nil || *body.Level < 0 || *body.Level > 4 {
		writeProblem(w, r, invalidField("level", "Choose Watch only, Suggest, Ask first, Act and tell me or Fully automatic."))
		return
	}
	a, st, err := s.automation(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var cur EnvironmentAutomation
	for _, e := range a.Environments {
		if e.Environment == env {
			cur = e
		}
	}
	if *body.Level > cur.MaxLevel {
		p := problemf("above_maximum", "%s allows at most %s. Raise the maximum first.", envLabel(env), autonomy.Level(cur.MaxLevel).Label())
		p.Errors = []FieldError{{Field: "level", Message: "Above the maximum allowed for " + envLabel(env) + "."}}
		writeProblem(w, r, p)
		return
	}
	cur.Level = *body.Level
	st.Environments[env] = cur
	if err := s.kvPut(r.Context(), "automation", st); err != nil {
		s.fail(w, r, err)
		return
	}
	s.audit(r, "settings.automation.level", envLabel(env)+": "+autonomy.Level(cur.Level).Label(), map[string]any{"environment": env, "level": cur.Level})
	s.bus.Publish(RuntimeEvent{Source: "system", Kind: "status.changed", ActorKind: "human", ActorName: s.o.Actor,
		Title: "Automation level for " + envLabel(env) + " set to " + autonomy.Level(cur.Level).Label()})
	s.hGetAutomation(w, r)
}

// PUT /settings/automation/{environment}/maximum
func (s *Server) hPutAutomationMaximum(w http.ResponseWriter, r *http.Request) {
	env, p := envParam(r)
	if p != nil {
		writeProblem(w, r, p)
		return
	}
	var body struct {
		MaxLevel   *int   `json:"max_level"`
		Reason     string `json:"reason"`
		ApprovalID string `json:"approval_id"`
	}
	if p := decode(r, &body, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	if body.MaxLevel == nil || *body.MaxLevel < 0 || *body.MaxLevel > 4 {
		writeProblem(w, r, invalidField("max_level", "Choose Watch only, Suggest, Ask first, Act and tell me or Fully automatic."))
		return
	}
	a, st, err := s.automation(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var cur EnvironmentAutomation
	for _, e := range a.Environments {
		if e.Environment == env {
			cur = e
		}
	}
	nl := *body.MaxLevel
	if nl > hardMax(env) {
		p := problemf("above_maximum", "%s can be raised to %s at most.", envLabel(env), autonomy.Level(hardMax(env)).Label())
		p.Errors = []FieldError{{Field: "max_level", Message: "Above what " + envLabel(env) + " can ever allow."}}
		writeProblem(w, r, p)
		return
	}
	reason := strings.TrimSpace(body.Reason)
	if nl > cur.MaxLevel {
		// Raising needs the Owner role (the one local user holds it) and a
		// reason of at least 10 characters.
		if len([]rune(reason)) < 10 {
			p := problemf("reason_required", "Raising the maximum needs a reason of at least 10 characters.")
			p.Errors = []FieldError{{Field: "reason", Message: "Say why, in at least 10 characters."}}
			writeProblem(w, r, p)
			return
		}
		if env == "production" && nl > int(autonomy.ProductionMax) {
			raise := autonomy.Raise{To: autonomy.Level(nl), By: s.o.Actor, Role: "owner", Reason: reason}
			if err := raise.Check(); err != nil {
				writeProblem(w, r, problemf("forbidden", "%s", err.Error()))
				return
			}
		}
		if !s.confirmed(w, r, approvals.Request{Kind: "level_raise", What: "Raise the most Kestiro may do in " + envLabel(env) + " to " + autonomy.Level(nl).Label(),
			Target: envLabel(env), Undo: "Lower it again", Digest: approvals.ActionDigest("automation_maximum", env, cur.MaxLevel, nl)}, body.ApprovalID) {
			return
		}
		cur.Raised = &Raised{By: s.human(), Reason: reason, At: s.now()}
	} else if nl <= cur.DefaultMaxLevel {
		cur.Raised = nil
	}
	cur.MaxLevel = nl
	if cur.Level > nl {
		cur.Level = nl
	}
	st.Environments[env] = cur
	if err := s.kvPut(r.Context(), "automation", st); err != nil {
		s.fail(w, r, err)
		return
	}
	s.audit(r, "settings.automation.maximum", envLabel(env)+": most allowed "+autonomy.Level(nl).Label(),
		map[string]any{"environment": env, "max_level": nl, "reason": reason})
	s.bus.Publish(RuntimeEvent{Source: "system", Kind: "status.changed", ActorKind: "human", ActorName: s.o.Actor,
		Title: "Maximum allowed for " + envLabel(env) + " set to " + autonomy.Level(nl).Label()})
	s.hGetAutomation(w, r)
}

func envLabel(env string) string {
	switch env {
	case "lab":
		return "Lab"
	case "staging":
		return "Staging"
	}
	return "Production"
}

// ---------------------------------------------------------------- notifications

func defaultNotificationEvents() NotificationEvents {
	return NotificationEvents{CriticalFindings: true, Approvals: true, KillSwitch: true, Budget: true, Recovery: true, Desktop: false}
}

func (s *Server) notificationSettings(ctx context.Context) (*NotificationSettings, error) {
	ev := defaultNotificationEvents()
	if _, err := s.kvGet(ctx, "notifications", &ev); err != nil {
		return nil, err
	}
	cfg, err := s.loadConfig()
	if err != nil {
		return nil, err
	}
	out := &NotificationSettings{NotificationEvents: ev}
	slack := cfg.Notify.SlackWebhookEnv != "" && os.Getenv(cfg.Notify.SlackWebhookEnv) != ""
	slackLabel := ""
	if cfg.Notify.SlackWebhookEnv != "" {
		slackLabel = "Webhook address from " + cfg.Notify.SlackWebhookEnv
	}
	out.Channels = []NotificationChannelInfo{
		{Channel: "slack", Configured: slack, Label: slackLabel},
		{Channel: "email", Configured: false},
		{Channel: "webhook", Configured: false},
		{Channel: "desktop", Configured: true, Label: "This browser"},
	}
	// Last deliveries from the notify delivery log, when it has any.
	log := &notify.DeliveryLog{DB: s.o.DB.DB}
	if ds, err := log.Recent(ctx, 50); err == nil {
		for i := range out.Channels {
			for _, d := range ds {
				if strings.EqualFold(d.Channel, out.Channels[i].Channel) {
					ok := d.OK
					out.Channels[i].LastDelivery = &LastDelivery{OK: &ok, At: timePtr(d.CreatedAt), Error: d.Error}
					break
				}
			}
		}
	}
	return out, nil
}

// GET /settings/notifications
func (s *Server) hGetNotifications(w http.ResponseWriter, r *http.Request) {
	n, err := s.notificationSettings(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, n)
}

// PUT /settings/notifications
func (s *Server) hPutNotifications(w http.ResponseWriter, r *http.Request) {
	var body NotificationEvents
	if p := decode(r, &body, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	if err := s.kvPut(r.Context(), "notifications", body); err != nil {
		s.fail(w, r, err)
		return
	}
	s.audit(r, "settings.notifications", "Changed which events notify", body)
	s.hGetNotifications(w, r)
}

// POST /settings/notifications/test
func (s *Server) hTestNotification(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Channel string `json:"channel"`
	}
	if p := decode(r, &body, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	switch body.Channel {
	case "slack", "email", "webhook", "desktop":
	default:
		writeProblem(w, r, invalidField("channel", "Channel must be slack, email, webhook or desktop."))
		return
	}
	res := NotificationTestResult{Channel: body.Channel}
	switch body.Channel {
	case "desktop":
		// Desktop notifications are shown by the browser from the event stream.
		s.bus.Publish(RuntimeEvent{Source: "system", Kind: "notification.test", ActorKind: "human", ActorName: s.o.Actor,
			Title: "Test notification from Kestiro"})
		res.OK, res.Message = true, "A test notification was sent to this browser."
	case "slack":
		cfg, err := s.loadConfig()
		if err != nil {
			s.fail(w, r, err)
			return
		}
		url := ""
		if cfg.Notify.SlackWebhookEnv != "" {
			url = os.Getenv(cfg.Notify.SlackWebhookEnv)
		}
		if url == "" {
			res.Message = "Slack is not set up. Put the webhook address in an environment variable and name it in the notify section of the Kestiro settings file."
			break
		}
		nc := notify.Config{Slack: &notify.SlackConfig{WebhookURL: url}}
		chans, err := nc.Channels(os.Getenv)
		if err != nil || len(chans) == 0 {
			res.Message = "Slack could not be set up from the settings file."
			break
		}
		d := &notify.Dispatcher{Channels: chans, Recorder: &notify.DeliveryLog{DB: s.o.DB.DB}}
		ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		defer cancel()
		results, err := d.Send(ctx, notify.Event{Type: notify.EventTest, Title: "Test notification from Kestiro"})
		if err != nil || len(results) == 0 || !results[0].OK {
			res.Message = "Slack did not accept the test message."
		} else {
			res.OK, res.Message = true, "Slack accepted the test message."
		}
	default:
		res.Message = "This channel is not set up on this machine. Channels live in the notify section of the Kestiro settings file; kestiro config doctor checks them."
	}
	s.audit(r, "settings.notifications.test", "Tested "+body.Channel, map[string]any{"ok": res.OK})
	writeJSON(w, http.StatusOK, res)
}

// ---------------------------------------------------------------- preferences

func defaultPreferences() Preferences {
	return Preferences{SoundEnabled: false, Theme: "dark", Quality3D: "low"}
}

// GET /settings/preferences
func (s *Server) hGetPreferences(w http.ResponseWriter, r *http.Request) {
	p := defaultPreferences()
	if _, err := s.kvGet(r.Context(), "preferences", &p); err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

// PUT /settings/preferences
func (s *Server) hPutPreferences(w http.ResponseWriter, r *http.Request) {
	var body Preferences
	if p := decode(r, &body, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	switch body.Theme {
	case "system", "dark", "light":
	default:
		writeProblem(w, r, invalidField("theme", "Theme must be system, dark or light."))
		return
	}
	switch body.Quality3D {
	case "off", "low", "high":
	default:
		writeProblem(w, r, invalidField("quality_3d", "3D quality must be off, low or high."))
		return
	}
	if err := s.kvPut(r.Context(), "preferences", body); err != nil {
		s.fail(w, r, err)
		return
	}
	s.audit(r, "settings.preferences", "Changed preferences", body)
	writeJSON(w, http.StatusOK, body)
}

func itoa(n int) string { return strconv.Itoa(n) }
