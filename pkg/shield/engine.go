// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package shield

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	pathpkg "path"
	"strings"
	"sync/atomic"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

// Tripwires lets the proxy recognise decoy routes and planted decoy tokens
// (MON-014). values are the request's inspected values.
type Tripwires interface {
	MatchRequest(r *http.Request, values []string) (TripwireHit, bool)
}

// TripwireHit names the tripwire a request touched.
type TripwireHit struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Kind string `json:"kind"`
	How  string `json:"how"`
}

// Engine decides what to do with a request. The policy and the temporary
// rules are swapped atomically, so a running proxy picks up changes
// without a restart (MON-003).
type Engine struct {
	policy    atomic.Pointer[Policy]
	rules     atomic.Pointer[[]*compiledRule]
	trusted   atomic.Pointer[[]netip.Prefix]
	tripwires atomic.Pointer[tripHolder]
	lim       *limiter
	now       func() time.Time
}

type tripHolder struct{ t Tripwires }

// NewEngine builds an engine with a policy and temporary rules.
func NewEngine(p Policy, rules []TempRule) *Engine {
	e := &Engine{lim: newLimiter(), now: time.Now}
	e.SetPolicy(p)
	e.SetRules(rules)
	return e
}

// SetPolicy swaps the live policy.
func (e *Engine) SetPolicy(p Policy) {
	if p.MaxBodyInspect <= 0 {
		p.MaxBodyInspect = DefaultMaxBody
	}
	if len(p.Rules) > 0 { // own copy: the caller's map is not changed or shared
		rules := make(map[string]Mode, len(p.Rules))
		for k, m := range p.Rules {
			rules[k] = m
		}
		p.Rules = rules
		normalizeRuleKeys(&p)
	}
	var pre []netip.Prefix
	for _, t := range p.TrustedProxies {
		if pf, err := parsePrefix(t); err == nil {
			pre = append(pre, pf)
		}
	}
	e.trusted.Store(&pre)
	e.policy.Store(&p)
}

// Policy returns the live policy.
func (e *Engine) Policy() Policy { return *e.policy.Load() }

// SetRules swaps the live temporary rules (only active ones are kept).
func (e *Engine) SetRules(rs []TempRule) {
	now := e.now()
	var act []TempRule
	for _, r := range rs {
		if r.Active(now) {
			act = append(act, r)
		}
	}
	c := compileRules(act)
	e.rules.Store(&c)
}

// Rules returns the live temporary rules.
func (e *Engine) Rules() []TempRule {
	var out []TempRule
	for _, c := range *e.rules.Load() {
		out = append(out, c.TempRule)
	}
	return out
}

// SetTripwires installs (or with nil, removes) the tripwire matcher.
func (e *Engine) SetTripwires(t Tripwires) { e.tripwires.Store(&tripHolder{t: t}) }

// ClientIP returns the client address. X-Forwarded-For is believed only
// when the connection comes from a trusted proxy.
func (e *Engine) ClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	trusted := *e.trusted.Load()
	if len(trusted) == 0 {
		return host
	}
	isTrusted := func(s string) bool {
		a, err := netip.ParseAddr(strings.TrimSpace(s))
		if err != nil {
			return false
		}
		a = a.Unmap()
		for _, p := range trusted {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}
	if !isTrusted(host) {
		return host
	}
	var hops []string
	for _, v := range r.Header.Values("X-Forwarded-For") {
		for _, h := range strings.Split(v, ",") {
			if h = strings.TrimSpace(h); h != "" {
				hops = append(hops, h)
			}
		}
	}
	for i := len(hops) - 1; i >= 0; i-- {
		if !isTrusted(hops[i]) {
			if a, err := netip.ParseAddr(hops[i]); err == nil {
				return a.Unmap().String()
			}
			return host
		}
	}
	// Every hop is a trusted proxy: the first one is the client (for example
	// an office machine behind the company load balancer). Answering with
	// the balancer's own address would put every client in one rate bucket.
	if len(hops) > 0 {
		if a, err := netip.ParseAddr(hops[0]); err == nil {
			return a.Unmap().String()
		}
	}
	return host
}

// policyPath is the request path as the app behind the proxy most likely
// resolves it: backslashes read as slashes, repeated slashes merged and dot
// segments removed. Route settings and temporary rules are matched against
// it, so "/health/../admin" or "//admin" cannot slip past a setting made for
// "/admin" (or borrow the "off" setting of another route).
func policyPath(p string) string {
	if p == "" {
		return "/"
	}
	return pathpkg.Clean("/" + strings.ReplaceAll(p, `\`, "/"))
}

// Request is what the engine inspects.
type Request struct {
	R         *http.Request
	Body      []byte
	Truncated bool     // the body was longer than the inspection limit
	ClientIP  string   // from ClientIP
	Smuggling []string // framing problems seen on the connection
}

// Decision is one hit with the mode that applies to it.
type Decision struct {
	Hit
	Mode   Mode `json:"mode"`
	Blocks bool `json:"blocks"`
}

// Verdict is the engine's answer for one request.
type Verdict struct {
	Decisions  []Decision
	Block      bool
	Status     int
	RetryAfter time.Duration
	Tripwire   *TripwireHit
	Incomplete bool
	Inputs     []Input
}

// Primary returns the decision that best explains the verdict: the first
// blocking one with the highest severity, else the highest severity.
func (v *Verdict) Primary() *Decision {
	var best *Decision
	for i := range v.Decisions {
		d := &v.Decisions[i]
		if best == nil || (d.Blocks && !best.Blocks) ||
			(d.Blocks == best.Blocks && d.Severity.Rank() > best.Severity.Rank()) {
			best = d
		}
	}
	return best
}

// Inspect runs the rate limit, the built-in rules, the temporary rules and
// the tripwires over one request.
func (e *Engine) Inspect(req Request) Verdict {
	p := e.policy.Load()
	r := req.R
	path := policyPath(r.URL.Path)
	var v Verdict
	inputs := ExtractInputs(r, req.Body)
	v.Inputs = inputs

	if th := e.tripwires.Load(); th != nil && th.t != nil {
		vals := make([]string, 0, len(inputs))
		for _, in := range inputs {
			vals = append(vals, in.Value)
		}
		if hit, ok := th.t.MatchRequest(r, vals); ok {
			v.Tripwire = &hit
		}
	}

	if p.Layers[LayerEdge].Mode == ModeOff {
		return v
	}
	if m, ok := p.routeMode(r.Method, path); ok && m == ModeOff {
		e.applyTempRules(&v, r.Method, path, inputs)
		e.finish(&v)
		return v
	}
	disabled := p.disabled()

	if p.RateLimit.Enabled && !disabled[ruleRate.ID] && !disabled[string(CatRate)] && req.ClientIP != "" {
		if ok, wait := e.lim.allow(req.ClientIP, p.RateLimit.PerSecond, p.RateLimit.Burst, e.now()); !ok {
			m := p.ModeFor(r.Method, path, ruleRate.ID, CatRate)
			v.Decisions = append(v.Decisions, Decision{Hit: Hit{RuleID: ruleRate.ID, Category: CatRate,
				Severity: ruleRate.Severity, Title: ruleRate.Title, Where: "client"}, Mode: m, Blocks: m == ModeBlock})
			v.RetryAfter = wait
		}
	}

	for _, h := range Scan(inputs, disabled) {
		m := p.ModeFor(r.Method, path, h.RuleID, h.Category)
		if m == ModeOff {
			continue
		}
		v.Decisions = append(v.Decisions, Decision{Hit: h, Mode: m, Blocks: m == ModeBlock && !h.MonitorOnly})
	}

	if r.Header.Get("User-Agent") == "" && !disabled[ruleNoAgent.ID] && !disabled[string(CatBot)] {
		v.Decisions = append(v.Decisions, Decision{Hit: Hit{RuleID: ruleNoAgent.ID, Category: CatBot,
			Severity: ruleNoAgent.Severity, Title: ruleNoAgent.Title, Where: "header", Name: "user-agent",
			MonitorOnly: true}, Mode: ModeMonitor})
	}

	if len(req.Smuggling) > 0 && !disabled[ruleSmuggling.ID] && !disabled[string(CatSmuggling)] {
		m := p.ModeFor(r.Method, path, ruleSmuggling.ID, CatSmuggling)
		if m != ModeOff {
			v.Decisions = append(v.Decisions, Decision{Hit: Hit{RuleID: ruleSmuggling.ID, Category: CatSmuggling,
				Severity: ruleSmuggling.Severity, Title: ruleSmuggling.Title, Where: "framing",
				Sample: sample(strings.Join(req.Smuggling, "; "))}, Mode: m, Blocks: m == ModeBlock})
		}
	}

	e.applyTempRules(&v, r.Method, path, inputs)

	if req.Truncated {
		v.Incomplete = true
		mode := p.Mode
		if m, ok := p.routeMode(r.Method, path); ok {
			mode = m
		}
		if p.FailClosed && mode == ModeBlock {
			v.Decisions = append(v.Decisions, Decision{Hit: Hit{RuleID: "inspection.incomplete", Category: CatSmuggling,
				Severity: core.SevLow, Title: "Request body too large to inspect", Where: "body"}, Mode: ModeBlock, Blocks: true})
		}
	}
	e.finish(&v)
	return v
}

func (e *Engine) applyTempRules(v *Verdict, method, path string, inputs []Input) {
	for _, c := range *e.rules.Load() {
		if !c.covers(method, path) {
			continue
		}
		if h, ok := c.check(inputs); ok {
			v.Decisions = append(v.Decisions, Decision{Hit: h, Mode: c.Mode, Blocks: c.Mode == ModeBlock})
		}
	}
}

func (e *Engine) finish(v *Verdict) {
	onlyRate, smuggling, tooBig := true, false, false
	for _, d := range v.Decisions {
		if !d.Blocks {
			continue
		}
		v.Block = true
		switch {
		case d.Category == CatRate:
		case d.RuleID == "inspection.incomplete":
			tooBig, onlyRate = true, false
		case d.Category == CatSmuggling:
			smuggling, onlyRate = true, false
		default:
			onlyRate = false
		}
	}
	switch {
	case !v.Block:
		v.Status = 0
	case onlyRate:
		v.Status = http.StatusTooManyRequests
	case tooBig:
		v.Status = http.StatusRequestEntityTooLarge
	case smuggling:
		v.Status = http.StatusBadRequest
	default:
		v.Status = http.StatusForbidden
	}
}

// ---------------------------------------------------------------------------
// Live reload

// Live keeps an engine in step with the database: a changed policy or rule
// set is loaded within one polling interval, with no restart (MON-003).
type Live struct {
	Engine   *Engine
	Policies *PolicyStore
	Rules    *RuleStore
	Every    time.Duration
	// OnTick runs after each poll (used to refresh tripwires).
	OnTick func(ctx context.Context)
	// OnReload is told what changed ("policy" or "rules").
	OnReload func(what string)

	// AwayAfter is how long the settings may be unreadable before the
	// customer's choice for that case counts (default AwayAfter).
	AwayAfter time.Duration
	// Layer is the layer this program is part of (default LayerEdge).
	Layer Layer

	policyVer, rulesVer int64
	away                bool
}

func (l *Live) layer() Layer {
	if l.Layer == "" {
		return LayerEdge
	}
	return l.Layer
}

// Refresh loads the policy and rules if their versions changed.
func (l *Live) Refresh(ctx context.Context) error {
	if l.Policies != nil {
		v, err := l.Policies.Version(ctx)
		if err != nil {
			return err
		}
		if v != l.policyVer {
			p, err := l.Policies.Load(ctx)
			if err != nil {
				return err
			}
			l.Engine.SetPolicy(p)
			if l.policyVer != 0 && l.OnReload != nil {
				l.OnReload("policy")
			}
			l.policyVer = v
		}
	}
	if l.Rules != nil {
		v, err := l.Rules.Version(ctx)
		if err != nil {
			return err
		}
		if v != l.rulesVer {
			rs, err := l.Rules.Active(ctx)
			if err != nil {
				return err
			}
			l.Engine.SetRules(rs)
			if l.rulesVer != 0 && l.OnReload != nil {
				l.OnReload("rules")
			}
			l.rulesVer = v
		} else {
			// Expiry needs no write, so re-filter on every poll.
			l.Engine.SetRules(l.Engine.Rules())
		}
	}
	if l.OnTick != nil {
		l.OnTick(ctx)
	}
	return nil
}

// Run polls until ctx ends. Errors are passed to onErr and polling goes on.
func (l *Live) Run(ctx context.Context, onErr func(error)) {
	every := l.Every
	if every <= 0 {
		every = 2 * time.Second
	}
	limit := l.AwayAfter
	if limit <= 0 {
		limit = AwayAfter
	}
	t := time.NewTicker(every)
	defer t.Stop()
	read := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			err := l.Refresh(ctx)
			switch {
			case err == nil:
				read = time.Now()
				if l.away {
					// The settings are back: load them even if they did
					// not change meanwhile.
					l.away, l.policyVer = false, -1
					if err := l.Refresh(ctx); err != nil {
						l.away = true
					}
				}
			case ctx.Err() != nil:
				return
			default:
				if onErr != nil {
					onErr(err)
				}
				if !l.away && time.Since(read) > limit {
					l.away = true
					l.Engine.SetPolicy(l.Engine.Policy().away(l.layer()))
				}
			}
		}
	}
}
