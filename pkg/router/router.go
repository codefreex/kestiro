// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package router is Kestiro's own model router (INT-001 to INT-004). It talks
// to Anthropic (Messages API), OpenAI (Responses or Chat Completions), Google
// Gemini, Mistral and any OpenAI-compatible server (Ollama, vLLM, llama.cpp)
// over plain HTTP. It picks a model per task, retries with backoff and jitter,
// falls back to other models, enforces timeouts, prices every call from the
// configured price table and records it in the budget ledger.
//
// Every request goes through reversible redaction: secrets, e-mail addresses,
// IPs, card numbers and the user's own terms and internal host names are
// replaced by placeholders before anything leaves the machine, and put back
// in the answer locally. There is no way to send a request without it.
package router

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/budget"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/router/config"
)

// KeySource returns provider keys (package keys implements it).
type KeySource interface {
	Lookup(provider string, envNames ...string) (secret, source string, err error)
}

// Event reports router activity for verbose logs. It never carries prompt
// text or keys.
type Event struct {
	Type     string // call, retry, fallback, done
	Model    string
	Attempt  int
	Delay    time.Duration
	Err      string
	Duration time.Duration
}

// Options configure a Router.
type Options struct {
	Config *config.Config
	Keys   KeySource
	// Ledger enforces budgets. Nil disables budget checks (only for checks
	// that spend nothing, such as Ping).
	Ledger     *budget.Ledger
	HTTPClient *http.Client
	// Offline allows only providers on this machine or network.
	Offline bool
	OnAlert func(budget.Alert)
	OnEvent func(Event)

	// Timeout overrides model.timeout_seconds for each attempt when set.
	Timeout time.Duration

	// CloudRoutes is the Kestiro Cloud organization's routing (used with
	// model.routing: kestiro). Nil means unknown (offline): tasks are still
	// sent to Kestiro Cloud, which routes them itself.
	CloudRoutes *CloudRoutes

	// Backoff tuning. Zero values use the defaults below.
	BaseBackoff   time.Duration
	MaxBackoff    time.Duration
	MaxRetryAfter time.Duration
	// Sleep and Rand are replaceable in tests.
	Sleep func(ctx context.Context, d time.Duration) error
	Rand  func() float64
}

// Defaults for retries.
const (
	DefaultBaseBackoff   = time.Second
	DefaultMaxBackoff    = 30 * time.Second
	DefaultMaxRetryAfter = 60 * time.Second
)

// Router routes model calls.
type Router struct {
	cfg    *config.Config
	keys   KeySource
	ledger *budget.Ledger
	hc     *http.Client
	prices Prices
	masks  []*maskRule
	opts   Options

	mu        sync.Mutex
	providers map[string]Provider
	specs     map[string]Spec
}

// New builds a router from config.
func New(o Options) (*Router, error) {
	if o.Config == nil {
		o.Config = config.Defaults()
	}
	if err := o.Config.Validate(); err != nil {
		return nil, err
	}
	if o.HTTPClient == nil {
		o.HTTPClient = ClientFor(o.Config)
	} else {
		o.HTTPClient = safeClient(o.HTTPClient)
	}
	if o.BaseBackoff <= 0 {
		o.BaseBackoff = DefaultBaseBackoff
	}
	if o.MaxBackoff <= 0 {
		o.MaxBackoff = DefaultMaxBackoff
	}
	if o.MaxRetryAfter <= 0 {
		o.MaxRetryAfter = DefaultMaxRetryAfter
	}
	if o.Sleep == nil {
		o.Sleep = sleepCtx
	}
	if o.Rand == nil {
		o.Rand = rand.Float64
	}
	return &Router{
		cfg: o.Config, keys: o.Keys, ledger: o.Ledger, hc: o.HTTPClient,
		prices: NewPrices(o.Config), masks: compileMasks(o.Config.Redaction), opts: o,
		providers: map[string]Provider{}, specs: map[string]Spec{},
	}, nil
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// ModelRef names a model as provider:model.
type ModelRef struct {
	Provider string `json:"provider"`
	Model    string `json:"model"`
}

func (m ModelRef) String() string { return m.Provider + ":" + m.Model }

// ParseRef splits provider:model at the first colon (model names may contain
// colons, e.g. ollama:qwen3-coder:30b).
func ParseRef(s string) (ModelRef, error) {
	s = strings.TrimSpace(s)
	i := strings.IndexByte(s, ':')
	if i <= 0 || i == len(s)-1 {
		return ModelRef{}, core.Usage("%q is not a model name; use provider:model, e.g. anthropic:claude-sonnet-5-5", s)
	}
	return ModelRef{Provider: strings.ToLower(s[:i]), Model: s[i+1:]}, nil
}

// Spec returns the resolved endpoint for a provider.
func (r *Router) Spec(name string) (Spec, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.specLocked(name)
}

func (r *Router) specLocked(name string) (Spec, error) {
	if s, ok := r.specs[name]; ok {
		return s, nil
	}
	s, err := ResolveSpec(r.cfg, name)
	if err != nil {
		return Spec{}, core.Usage("%v", err)
	}
	r.specs[name] = s
	return s, nil
}

func (r *Router) provider(name string) (Provider, Spec, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, err := r.specLocked(name)
	if err != nil {
		return nil, Spec{}, err
	}
	if p, ok := r.providers[name]; ok {
		return p, s, nil
	}
	p, err := NewProvider(s, r.hc)
	if err != nil {
		return nil, Spec{}, err
	}
	r.providers[name] = p
	return p, s, nil
}

// Chain is the ordered list of models tried for a task: the --model override,
// else the task's model (verify and judge use the verifier), else the
// default; then the fallbacks. With --offline the local model is used.
func (r *Router) Chain(task, override string) ([]ModelRef, error) {
	m := r.cfg.Model
	primary := override
	if primary == "" {
		primary = m.Tasks[task]
	}
	// The user's verifier is their own choice for verify and judge, so it
	// wins over Kestiro Cloud's routes.
	if primary == "" && (task == "verify" || task == "judge") {
		primary = m.Verifier
	}
	// Kestiro AI credits route the task unless the user chose a model for it
	// (or Cloud is known to have no route for it).
	if primary == "" && m.Routing == RoutingKestiro && task != "" && r.cfg.KnownProvider(KestiroProvider) &&
		(r.opts.CloudRoutes == nil || r.opts.CloudRoutes.Has(task)) {
		primary = KestiroProvider + ":" + TaskModel(task)
	}
	if primary == "" && r.opts.Offline {
		primary = m.Local
	}
	if primary == "" {
		primary = m.Default
	}
	if primary == "" {
		primary = m.Local
	}
	if primary == "" {
		return nil, core.Usage("no model is set. Connect one with kestiro models connect <provider>, then choose it with kestiro models set default <provider:model>")
	}
	names := append([]string{primary}, m.Fallbacks...)
	if r.opts.Offline && m.Local != "" {
		names = append(names, m.Local)
	}
	seen := map[string]bool{}
	var out []ModelRef
	for _, n := range names {
		ref, err := ParseRef(n)
		if err != nil {
			return nil, err
		}
		if !r.cfg.KnownProvider(ref.Provider) {
			return nil, core.Usage("unknown provider %q in %s; add it under providers in the config or use one of %s", ref.Provider, n, strings.Join(config.BuiltinProviders, ", "))
		}
		if seen[ref.String()] {
			continue
		}
		seen[ref.String()] = true
		out = append(out, ref)
	}
	return out, nil
}

// Request is one model call.
type Request struct {
	// Task picks the model (review, fix, verify, judge, ...).
	Task string
	// Model overrides the task's model (provider:model).
	Model    string
	System   string
	Messages []Message
	// MaxTokens caps the answer (default model.max_output_tokens). Models that
	// think first spend part of it on thinking. When nothing usable is left for
	// the answer, the call is made once more with more room.
	MaxTokens   int
	Temperature *float64
	Scope       budget.Scope
	// MaxUSD is the most this call may cost, with its retries. A call that
	// could cost more is not made (LimitError). 0 sets no limit of its own;
	// the budgets of the ledger always apply.
	MaxUSD float64
	// NoFallback tries only the first model in the chain.
	NoFallback bool
	// Quick asks the model to answer without thinking first, where the
	// provider has a known switch for it. Elsewhere it changes nothing.
	Quick bool
	// Answer is the JSON schema of the answer, for a call that needs JSON. A
	// model server on your own computers is held to it; others only see the
	// instructions.
	Answer json.RawMessage
}

// Attempt records one try.
type Attempt struct {
	Model      string        `json:"model"`
	N          int           `json:"n"`
	Kind       ErrorKind     `json:"error_kind,omitempty"`
	Error      string        `json:"error,omitempty"`
	DurationMS int64         `json:"duration_ms"`
	Delay      time.Duration `json:"-"`
}

// Result is a completed call. Text has real values restored.
type Result struct {
	Text       string  `json:"text"`
	Provider   string  `json:"provider"`
	Model      string  `json:"model"`
	Usage      Usage   `json:"usage"`
	CostUSD    float64 `json:"cost_usd"`
	PriceKnown bool    `json:"price_known"`
	StopReason string  `json:"stop_reason,omitempty"`
	Redactions int     `json:"redactions"`
	FellBack   bool    `json:"fell_back"`
	// ServedModel is the model Kestiro Cloud chose for a task route.
	ServedModel string `json:"served_model,omitempty"`
	// Independence is set for verify and judge calls answered by the same
	// model ("same_model") or the same provider ("same_provider") as the
	// default model, so callers can say the check is less independent.
	Independence string         `json:"independence,omitempty"`
	Attempts     []Attempt      `json:"attempts"`
	Alerts       []budget.Alert `json:"alerts,omitempty"`
}

// FailedError means every model in the chain failed.
type FailedError struct {
	Errors []error
}

func (e *FailedError) Error() string {
	if len(e.Errors) == 1 {
		return e.Errors[0].Error()
	}
	parts := make([]string, len(e.Errors))
	for i, err := range e.Errors {
		parts[i] = err.Error()
	}
	return "every model failed:\n  - " + strings.Join(parts, "\n  - ")
}

func (e *FailedError) Unwrap() []error { return e.Errors }

// LimitError refuses a call that could cost more than Request.MaxUSD.
type LimitError struct {
	LimitUSD  float64
	NeededUSD float64 // the most the refused call could cost
}

func (e *LimitError) Error() string {
	return fmt.Sprintf("the next model call could cost up to $%.4f, and $%.4f is left for it", e.NeededUSD, max(0, e.LimitUSD))
}

// paidError is a failed request some of whose calls were charged.
type paidError struct {
	error
	usd float64
}

func (e *paidError) Unwrap() error { return e.error }

func paid(err error, usd float64) error {
	if usd <= 0 {
		return err
	}
	return &paidError{err, usd}
}

// Paid is what a failed request cost: answers that could not be used are
// charged too.
func Paid(err error) float64 {
	var p *paidError
	if errors.As(err, &p) {
		return p.usd
	}
	return 0
}

// exitCode: offline and plain-http refusals are safety refusals (3), missing
// or rejected keys are setup problems (2), anything else is an internal
// failure (5).
func (e *FailedError) exitCode() int {
	allNoKey, allOffline := true, true
	for _, err := range e.Errors {
		re, ok := AsError(err)
		if !ok || (re.Kind != KindNoKey && re.Kind != KindAuth) {
			allNoKey = false
		}
		if !ok || (re.Kind != KindOfflineDenied && re.Kind != KindInsecure) {
			allOffline = false
		}
	}
	switch {
	case allOffline:
		return core.ExitRefused
	case allNoKey:
		return core.ExitUsage
	}
	return core.ExitInternal
}

func (r *Router) emit(ev Event) {
	if r.opts.OnEvent != nil {
		r.opts.OnEvent(ev)
	}
}

func (r *Router) maxTokens(req Request) int {
	if req.MaxTokens > 0 {
		return req.MaxTokens
	}
	return r.cfg.Model.MaxOutputTokens
}

// redactRequest builds the outgoing request. It is the only way a
// ModelRequest is made, so nothing is sent unredacted.
func (r *Router) redactRequest(priv *privacy, req Request) (ModelRequest, error) {
	mr := ModelRequest{System: priv.Redact(req.System), MaxTokens: r.maxTokens(req), Temperature: req.Temperature, Quick: req.Quick, Answer: req.Answer, Task: req.Task}
	if req.Task == "verify" || req.Task == "judge" {
		mr.Producer = r.cfg.Model.Default
	}
	for _, m := range req.Messages {
		if m.Role != RoleUser && m.Role != RoleAssistant {
			return ModelRequest{}, core.Usage("message role must be user or assistant, not %q", m.Role)
		}
		mr.Messages = append(mr.Messages, Message{Role: m.Role, Content: priv.Redact(m.Content)})
	}
	if len(mr.Messages) == 0 {
		return ModelRequest{}, core.Usage("a model request needs at least one message")
	}
	// Defence in depth: nothing detectable may remain.
	for _, s := range append([]string{mr.System}, contents(mr.Messages)...) {
		if leaked(s) {
			return ModelRequest{}, core.Refused("a sensitive value could not be hidden from the model request, so it was not sent")
		}
	}
	return mr, nil
}

func contents(ms []Message) []string {
	out := make([]string, len(ms))
	for i, m := range ms {
		out[i] = m.Content
	}
	return out
}

// leaked reports a detectable value that is not just a placeholder.
func leaked(s string) bool {
	for _, m := range redact.Find(s, redact.Options{IncludeIPs: true, Personal: true}) {
		// Key-value detectors can match a placeholder that already replaced
		// the value (password = «KST_PASSWORD_1»); that is not a leak.
		if strings.TrimSpace(anyPH.ReplaceAllString(s[m.Start:m.End], "")) == "" {
			continue
		}
		return true
	}
	return false
}

func inputTokens(mr ModelRequest) int64 {
	n := estimateTokens(mr.System)
	for _, m := range mr.Messages {
		n += estimateTokens(m.Content) + 4
	}
	return n
}

// worstCase is the reservation for one attempt. It is the same formula as
// the high end of a cost plan.
func worstCase(p budget.Price, in int64, maxOut int) float64 {
	return budget.Worst(p, in, int64(maxOut))
}

// KeyName is the name a provider's key is stored under. gemini is another
// name for google, so both names share one stored key.
func KeyName(provider string) string {
	if provider == "gemini" {
		return "google"
	}
	return provider
}

func (r *Router) lookupKey(spec Spec) (string, error) {
	if r.keys == nil {
		if spec.NeedsKey {
			return "", &Error{Kind: KindNoKey, Provider: spec.Name}
		}
		return "", nil
	}
	key, _, err := r.keys.Lookup(KeyName(spec.Name), spec.KeyEnv...)
	if err != nil {
		if spec.NeedsKey {
			if re, ok := AsError(err); ok {
				return "", re
			}
			var ee *core.ExitError
			if errors.As(err, &ee) {
				return "", &Error{Kind: KindNoKey, Provider: spec.Name, Message: cleanMessage(ee.Error())}
			}
			return "", &Error{Kind: KindNoKey, Provider: spec.Name}
		}
		return "", nil
	}
	return key, nil
}

// Complete sends a request through redaction, budget, retries and fallbacks.
func (r *Router) Complete(ctx context.Context, req Request) (*Result, error) {
	chain, err := r.Chain(req.Task, req.Model)
	if err != nil {
		return nil, err
	}
	if req.NoFallback {
		chain = chain[:1]
	}
	priv := newPrivacy(r.masks)
	mr, err := r.redactRequest(priv, req)
	if err != nil {
		return nil, err
	}
	in := inputTokens(mr)
	timeout := time.Duration(r.cfg.Model.TimeoutSeconds) * time.Second
	if r.opts.Timeout > 0 {
		timeout = r.opts.Timeout
	}
	maxAttempts := r.cfg.Model.MaxAttempts
	var attempts []Attempt
	var failures []error
	var cost float64 // of every charged call, usable or not

	for ci, ref := range chain {
		if ci > 0 {
			r.emit(Event{Type: "fallback", Model: ref.String()})
		}
		prov, spec, err := r.provider(ref.Provider)
		if err != nil {
			failures = append(failures, err)
			continue
		}
		if r.opts.Offline && !spec.Local {
			failures = append(failures, &Error{Kind: KindOfflineDenied, Provider: ref.Provider, Model: ref.Model})
			continue
		}
		key, err := r.lookupKey(spec)
		if err != nil {
			failures = append(failures, err)
			continue
		}
		if key != "" && spec.KeyInClear() {
			failures = append(failures, &Error{Kind: KindInsecure, Provider: ref.Provider, Model: ref.Model})
			continue
		}
		price := r.prices.Lookup(spec, ref.Model)
		limit := timeout
		if spec.Local && r.opts.Timeout == 0 {
			limit = localTimeout(timeout)
		}
		call := mr
		call.Model = ref.Model
		var last error
		// used and spent add up the calls to this model that gave no usable
		// answer: they are charged too.
		var used Usage
		var spent float64
		var alerted []budget.Alert
		moreRoom := false
		for n, tries := 1, maxAttempts; n <= tries; n++ {
			var resv *budget.Reservation
			worst := worstCase(price, in, call.MaxTokens)
			if left := req.MaxUSD - cost; req.MaxUSD > 0 && worst > left {
				return nil, paid(&core.ExitError{Code: core.ExitRefused, Err: &LimitError{LimitUSD: left, NeededUSD: worst}}, cost)
			}
			if r.ledger != nil {
				resv, err = r.ledger.Reserve(ctx, req.Scope, worst)
				if err != nil {
					return nil, paid(err, cost) // budget stops are final: never fall back to spend more
				}
			}
			r.emit(Event{Type: "call", Model: ref.String(), Attempt: n})
			actx, cancel := context.WithTimeout(ctx, limit)
			start := time.Now()
			resp, cerr := prov.Complete(actx, key, call)
			cerr = scrubKey(cerr, key)
			dur := time.Since(start)
			cancel()
			if cerr == nil {
				short := cutOff(resp, req.Answer != nil)
				res := &Result{
					Text: priv.Restore(resp.Text), Provider: ref.Provider, Model: ref.Model, Usage: resp.Usage,
					CostUSD: price.Cost(resp.Usage.InputTokens, resp.Usage.OutputTokens), PriceKnown: price.Known,
					StopReason: resp.StopReason, Redactions: priv.Count(), FellBack: ci > 0,
				}
				if ref.Provider == KestiroProvider {
					// Kestiro Cloud charges the organization and states the
					// price; the local ledger records that figure.
					if resp.ReportedCostUSD != nil {
						res.CostUSD, res.PriceKnown = *resp.ReportedCostUSD, true
					}
					if resp.Model != "" {
						res.ServedModel = resp.Model
					}
				} else if resp.ReportedCostUSD != nil {
					res.CostUSD, res.PriceKnown = *resp.ReportedCostUSD, true
				}
				if resv != nil {
					alerts, err := resv.Commit(ctx, budget.Charge{Provider: ref.Provider, Model: ref.Model,
						InputTokens: resp.Usage.InputTokens, OutputTokens: resp.Usage.OutputTokens,
						TokensEstimated: resp.Usage.Estimated, CostUSD: res.CostUSD, PriceKnown: res.PriceKnown})
					if err != nil {
						return nil, paid(err, cost+res.CostUSD)
					}
					alerted = append(alerted, alerts...)
					for _, a := range alerts {
						if r.opts.OnAlert != nil {
							r.opts.OnAlert(a)
						}
					}
				}
				used.add(resp.Usage)
				spent += res.CostUSD
				cost += res.CostUSD
				if short && (!moreRoom || strings.TrimSpace(resp.Text) == "") {
					// The limit went on thinking, or the JSON stops half way.
					ce := &Error{Kind: KindCutOff, Provider: ref.Provider, Model: ref.Model}
					last = ce
					attempts = append(attempts, Attempt{Model: ref.String(), N: n, Kind: ce.Kind, Error: ce.Error(), DurationMS: dur.Milliseconds()})
					if moreRoom {
						break
					}
					moreRoom, call.MaxTokens = true, roomier(call.MaxTokens)
					tries++ // the model did answer: this does not use up a retry
					r.emit(Event{Type: "retry", Model: ref.String(), Attempt: n, Err: string(ce.Kind)})
					continue
				}
				attempts = append(attempts, Attempt{Model: ref.String(), N: n, DurationMS: dur.Milliseconds()})
				res.Attempts, res.Usage, res.CostUSD, res.Alerts = attempts, used, spent, alerted
				res.Independence = r.independence(req.Task, ref)
				r.emit(Event{Type: "done", Model: ref.String(), Attempt: n, Duration: dur})
				return res, nil
			}
			resv.Release()
			if ctx.Err() != nil {
				return nil, paid(ctx.Err(), cost)
			}
			re, ok := AsError(cerr)
			if !ok {
				re = &Error{Kind: KindNetwork, Provider: ref.Provider, Model: ref.Model, Message: cleanMessage(cerr.Error())}
			}
			if re.Model == "" {
				re.Model = ref.Model
			}
			if errors.Is(actx.Err(), context.DeadlineExceeded) && re.Kind != KindTimeout {
				re.Kind = KindTimeout
			}
			if moreRoom && (re.Kind == KindBadRequest || re.Kind == KindTooLong) {
				re.Kind = KindCutOff // this model does not take a higher limit, so the cut-off answer is what counts
			}
			last = re
			at := Attempt{Model: ref.String(), N: n, Kind: re.Kind, Error: re.Error(), DurationMS: dur.Milliseconds()}
			if !re.Retryable() || n == tries || lostTime(spec.Local, limit, re) {
				attempts = append(attempts, at)
				break
			}
			if re.RetryAfter > r.opts.MaxRetryAfter {
				// Waiting that long is worse than trying the next model.
				attempts = append(attempts, at)
				break
			}
			delay := r.backoff(n, re.RetryAfter)
			at.Delay = delay
			attempts = append(attempts, at)
			r.emit(Event{Type: "retry", Model: ref.String(), Attempt: n, Delay: delay, Err: string(re.Kind)})
			if err := r.opts.Sleep(ctx, delay); err != nil {
				return nil, paid(err, cost)
			}
		}
		failures = append(failures, last)
	}
	fe := &FailedError{Errors: failures}
	return nil, paid(&core.ExitError{Code: fe.exitCode(), Err: fe}, cost)
}

// Independence labels.
const (
	SameModel    = "same_model"
	SameProvider = "same_provider"
)

// independence compares the model that answered a verify or judge call with
// the default model that did the work being checked.
func (r *Router) independence(task string, used ModelRef) string {
	if task != "verify" && task != "judge" {
		return ""
	}
	if used.Provider == KestiroProvider {
		return "" // Kestiro Cloud enforces a model from another family
	}
	def, err := ParseRef(r.cfg.Model.Default)
	if err != nil {
		return ""
	}
	switch {
	case def == used:
		return SameModel
	case KeyName(def.Provider) == KeyName(used.Provider):
		return SameProvider
	}
	return ""
}

// backoff is exponential with full jitter, never shorter than Retry-After.
func (r *Router) backoff(attempt int, retryAfter time.Duration) time.Duration {
	ceil := float64(r.opts.BaseBackoff) * math.Pow(2, float64(attempt-1))
	if ceil > float64(r.opts.MaxBackoff) {
		ceil = float64(r.opts.MaxBackoff)
	}
	d := time.Duration(r.opts.Rand() * ceil)
	if d < retryAfter {
		d = retryAfter
	}
	return d
}

// Ping checks that a provider answers and accepts the key. It lists models
// and spends nothing.
func (r *Router) Ping(ctx context.Context, providerName string) (source string, err error) {
	prov, spec, err := r.provider(providerName)
	if err != nil {
		return "", err
	}
	if r.opts.Offline && !spec.Local {
		return "", &Error{Kind: KindOfflineDenied, Provider: spec.Name}
	}
	key := ""
	if r.keys != nil {
		k, src, kerr := r.keys.Lookup(KeyName(spec.Name), spec.KeyEnv...)
		if kerr == nil {
			key, source = k, src
		}
	}
	if key == "" && spec.NeedsKey {
		return "", &Error{Kind: KindNoKey, Provider: spec.Name}
	}
	if key == "" {
		source = "no key needed"
	}
	if key != "" && spec.KeyInClear() {
		return source, &Error{Kind: KindInsecure, Provider: spec.Name}
	}
	pctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := prov.Ping(pctx, key); err != nil {
		return source, scrubKey(err, key)
	}
	return source, nil
}

// Plan estimates the cost of calls requests like req (calls times) on the
// first model of the chain, and compares it with the budgets. It spends nothing.
func (r *Router) Plan(ctx context.Context, req Request, calls int) (*budget.CostPlan, error) {
	chain, err := r.Chain(req.Task, req.Model)
	if err != nil {
		return nil, err
	}
	ref := chain[0]
	spec, err := r.Spec(ref.Provider)
	if err != nil {
		return nil, err
	}
	priv := newPrivacy(r.masks)
	mr, err := r.redactRequest(priv, req)
	if err != nil {
		return nil, err
	}
	item := budget.PlanItem{
		Label: req.Task, Model: ref.String(), Calls: calls,
		InputTokens: inputTokens(mr), MaxOutputTokens: int64(mr.MaxTokens), Price: r.prices.Lookup(spec, ref.Model),
	}
	if item.Label == "" {
		item.Label = "request"
	}
	return r.ledger.Plan(ctx, req.Scope, []budget.PlanItem{item})
}

// PriceOf returns the configured price of a model.
func (r *Router) PriceOf(ref ModelRef) (budget.Price, error) {
	spec, err := r.Spec(ref.Provider)
	if err != nil {
		return budget.Price{}, err
	}
	return r.prices.Lookup(spec, ref.Model), nil
}

// Config returns the configuration in use.
func (r *Router) Config() *config.Config { return r.cfg }
