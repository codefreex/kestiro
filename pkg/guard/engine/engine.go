// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package engine is Guard's per-call decision pipeline (08 A2).
//
// Decide runs steps 1 to 7 (identify, kill switch, definition pin,
// shadowing, input scan, policy, limits) and InspectResult runs step 9
// (result scan). Both are pure functions of the call and the injected
// detectors: the engine itself holds no state, so the same call against the
// same detectors always gets the same decision. What needs a memory (usual
// behaviour, other agents, ids seen) comes in as Watchers. Pipeline
// wraps them with the side effects (approval wait, forwarding, recording).
package engine

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/guard/detect"
	"github.com/codefreex/kestiro/pkg/guard/killswitch"
	"github.com/codefreex/kestiro/pkg/guard/pins"
	"github.com/codefreex/kestiro/pkg/guard/policy"
)

// Step names a pipeline step.
type Step string

const (
	StepIdentify   Step = "identify"
	StepKillSwitch Step = "kill_switch"
	StepPin        Step = "definition_pin"
	StepShadowing  Step = "shadowing"
	StepInputScan  Step = "input_scan"
	StepPolicy     Step = "policy"
	StepLimits     Step = "limits"
	StepForward    Step = "forward"
	StepResultScan Step = "result_scan"
	StepRecord     Step = "record"
)

// Built-in rule ids (shown next to written rule ids in records).
const (
	RuleKillSwitch       = "kill-switch"
	RuleMalformed        = "malformed-call"
	RulePinChanged       = "tool-definition-changed"
	RuleUnpinned         = "tool-not-approved"
	RuleShadowed         = "tool-name-shadowed"
	RuleDangerousCommand = "dangerous-command"
	RuleRiskyCommand     = "risky-command"
	RuleSensitiveFile    = "sensitive-file"
	RuleSecretInInput    = "secret-in-input"
	RuleBulkPII          = "bulk-personal-data"
	RuleMoneyUnreadable  = "money-amount-unreadable"
	RuleRate             = "limit-calls-per-minute"
	RuleLoop             = "limit-repeated-call"
	RuleBudget           = "limit-daily-spend"
	RuleTokens           = "limit-daily-tokens"
	RuleLimitsUnknown    = "limits-not-readable"
	RuleCannotMask       = "cannot-mask-call"
	RuleMoneyLimit       = "limit-money-moved"
	RuleMoneyBreaker     = "money-breaker"
	RuleMoneyCurrency    = "money-other-currency"
	RuleInjection        = "prompt-injection"
	RuleOutputSchema     = "output-schema"
	RuleApproved         = "approved"
)

// Call is one tool call as the gateway, a hook or an SDK sees it.
type Call struct {
	ID        string `json:"id,omitempty"`
	SessionID string `json:"session_id,omitempty"`
	AgentID   string `json:"agent_id"`
	TeamID    string `json:"team_id,omitempty"`
	// UserID is the person the agent works for, when known.
	UserID string `json:"user_id,omitempty"`
	Env    string `json:"env,omitempty"`
	Server string `json:"server,omitempty"`
	Tool   string `json:"tool"`
	// Kind is an optional hint; the policy decides when it says otherwise.
	Kind policy.ToolKind `json:"kind,omitempty"`
	Args map[string]any  `json:"args,omitempty"`
	// RawArgs is the arguments as received. When empty it is built from
	// Args for scanning.
	RawArgs json.RawMessage `json:"-"`
	// DefinitionHash is the current hash of the MCP tool definition
	// (pins.DefinitionHash). Empty when the call is not an MCP call.
	DefinitionHash string `json:"definition_hash,omitempty"`
	// SQL describes a database statement (database proxy).
	SQL *SQL `json:"sql,omitempty"`
	// Command is a shell command line (coding-agent hooks).
	Command string `json:"command,omitempty"`
	// Path is a file the call reads or writes (coding-agent hooks).
	Path string `json:"path,omitempty"`
	// Dir is the folder a command runs in, when known.
	Dir string `json:"dir,omitempty"`
	// Recipients are email addresses or hosts the call sends to.
	Recipients []string `json:"recipients,omitempty"`
	// Money, when known to the caller, is the amount moved. Otherwise it
	// is read from the arguments using the policy's tool money settings.
	Money *Money `json:"money,omitempty"`
	// CostUSD is what this call itself costs (paid API, model).
	CostUSD float64   `json:"cost_usd,omitempty"`
	Time    time.Time `json:"time"`
	// ApprovalID retries a held call with the approval it got.
	ApprovalID string `json:"approval_id,omitempty"`
	// Pins, when set, answers the pin and shadowing checks for this call
	// instead of Engine.Pins (a gateway keeps one snapshot per agent, built
	// from the tools that agent was offered).
	Pins PinChecker `json:"-"`
	// CanMask says that whoever forwards the call sends Args (not the bytes
	// it received) when Masked is set.
	CanMask bool `json:"-"`
	// Done says that the call ran already and the agent has its result: it
	// can be looked at, not changed (reports of coding agents).
	Done bool `json:"-"`
	// Masked is set once a rule replaced values in the arguments.
	Masked bool `json:"masked,omitempty"`
}

// SQL describes a database statement.
type SQL struct {
	Op           string `json:"op"`
	RowsEstimate int64  `json:"rows_estimate"`
	Statement    string `json:"statement,omitempty"`
}

// Money is an amount in minor units (cents) of an upper-case currency.
type Money struct {
	AmountMinor int64  `json:"amount_minor"`
	Currency    string `json:"currency"`
	Customer    string `json:"customer,omitempty"`
}

// Text renders the amount, e.g. "USD 49.00".
func (m Money) Text() string { return policy.FormatMinor(m.AmountMinor, m.Currency) }

// Decision is the outcome of Decide.
type Decision struct {
	// Action is what the gateway must do now.
	Action policy.Action `json:"action"`
	// WouldBe is what enforce mode would do; in monitor mode this is the
	// decision that is recorded but not applied.
	WouldBe policy.Action `json:"would_be"`
	// Enforced is false in monitor mode (except for the kill switch).
	Enforced bool   `json:"enforced"`
	Step     Step   `json:"step"`
	RuleID   string `json:"rule_id"`
	// Layer is the policy layer that decided (central, local, built-in).
	Layer string `json:"layer,omitempty"`
	// Reason is a plain-language explanation for people and the agent.
	Reason   string               `json:"reason"`
	Approval *policy.ApprovalSpec `json:"approval,omitempty"`
	Signals  []detect.Signal      `json:"signals,omitempty"`
	DLP      []string             `json:"dlp,omitempty"`
	Kind     policy.ToolKind      `json:"kind"`
	Money    *Money               `json:"money,omitempty"`
	// Digest identifies this exact action for approvals.
	Digest  string        `json:"digest"`
	Latency time.Duration `json:"latency_ns"`

	// countMoney is the amount the limiter counts once the call runs. It is
	// nil when the amount was read with the money settings of a layer that
	// only monitors while another layer enforces: such settings must never
	// feed limits that are enforced.
	countMoney *Money
	// limits, rates and monitorRates are what applies to the call when it
	// runs: the limits of enforcing layers, and those of the matched rules.
	limits       policy.Limits
	rates        []RateRule
	monitorRates []RateRule
	// Redact lists data types the matched rules mask in this call and its
	// result.
	Redact []string `json:"redact,omitempty"`
	// Notices are what the watchers noticed, also when the call runs.
	Notices []Notice `json:"notices,omitempty"`
}

// Rates returns the limits of the matched rules that count this call.
func (d Decision) Rates() []RateRule {
	return append(append([]RateRule(nil), d.rates...), d.monitorRates...)
}

// Blocked reports whether the call must not run now.
func (d Decision) Blocked() bool { return d.Action != policy.Allow }

// KillChecker reports stops (killswitch.Switch implements it).
type KillChecker interface {
	Stopped(agent, team string) (killswitch.Entry, bool)
}

// PinChecker answers definition pin and shadowing questions (*pins.Set
// implements it).
type PinChecker interface {
	Check(server, tool, hash string) pins.Status
	Shadowed(tool, server string) (servers []string, chosen bool)
}

// LimitChecker applies rate, loop, spend and money limits. It may keep
// counters; Check must not record the call (Observe does that).
type LimitChecker interface {
	Check(c *Call, lim policy.Limits, m *Money, now time.Time) LimitResult
}

// LimitPeeker is optionally implemented by a LimitChecker: Peek answers
// like Check but never changes any state (for example it never trips the
// money breaker). *Limiter implements it.
type LimitPeeker interface {
	Peek(c *Call, lim policy.Limits, m *Money, now time.Time) LimitResult
}

func peekLimits(l LimitChecker, c *Call, lim policy.Limits, m *Money, now time.Time) LimitResult {
	if p, ok := l.(LimitPeeker); ok {
		return p.Peek(c, lim, m, now)
	}
	return l.Check(c, lim, m, now)
}

// LimitResult is the outcome of a limit check.
type LimitResult struct {
	Exceeded bool
	Action   policy.Action
	RuleID   string
	Reason   string
}

// Engine decides calls. Every field except Policy may be nil.
type Engine struct {
	Policy *policy.Set
	// PolicyFunc, when set, is called once per decision instead of reading
	// Policy, so a running gateway can swap policies without a data race.
	PolicyFunc func() *policy.Set
	Kill       KillChecker
	Pins       PinChecker
	Limits     LimitChecker
	// UnpinnedAction applies to MCP tools nobody has approved yet.
	// Default allow (the tool is recorded as not yet approved).
	UnpinnedAction policy.Action
	// Watchers look at more than the one call (see Watcher).
	Watchers []Watcher
	Now      func() time.Time
	// AgentMode, when set, returns a per-agent override: monitor keeps that
	// agent watching even if the policy enforces; enforce turns blocking on
	// for that agent when a signed policy is loaded. An empty answer uses
	// the policy mode.
	AgentMode func(agent string) policy.Mode
}

// RuleChecker is implemented by limiters that know the limits of single
// rules (*Limiter does).
type RuleChecker interface {
	CheckRules(c *Call, rates []RateRule, now time.Time) LimitResult
}

// policySet is the policy for one agent's call.
func (e *Engine) policySet(agent string) *policy.Set {
	if e.PolicyFunc != nil {
		if s := e.PolicyFunc(); s != nil {
			return s.For(agent)
		}
	}
	if e.Policy != nil {
		return e.Policy.For(agent)
	}
	return policy.NewSet()
}

func (e *Engine) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

// finding is a built-in result of the input scan.
type finding struct {
	action policy.Action
	rule   string
	reason string
	// hard findings apply even when a written rule allows the call.
	hard bool
	// wouldOnly findings come from settings of a layer that only monitors:
	// they are reported as the would-be decision and never enforced.
	wouldOnly bool
}

// Decide runs steps 1 to 7 of the pipeline for one call.
func (e *Engine) Decide(c *Call) (d Decision) {
	start := time.Now()
	defer func() { d.Latency = time.Since(start) }()
	set := e.policySet(c.AgentID)
	enforcing := set.Enforcing()
	if e.AgentMode != nil {
		switch e.AgentMode(c.AgentID) {
		case policy.Monitor:
			enforcing = false
		case policy.Enforce:
			enforcing = set.Signed()
		}
	}
	now := c.Time
	if now.IsZero() {
		now = e.now()
	}

	// 1. Identify.
	if strings.TrimSpace(c.Tool) == "" {
		return Decision{Action: policy.Deny, WouldBe: policy.Deny, Enforced: true, Step: StepIdentify,
			RuleID: RuleMalformed, Layer: "built-in", Reason: "The call has no tool name, so Kestiro refused it."}
	}
	agent := c.AgentID
	if agent == "" {
		agent = "unknown"
	}
	kind := c.Kind
	if pk := set.KindOfFor(c.Tool, enforcing); kind == "" || pk == policy.KindWrite {
		kind = pk
	}
	d = Decision{Kind: kind, Layer: "built-in"}
	d.Digest = digest(agent, c)

	// 2. Kill switch: always enforced, in every mode.
	if e.Kill != nil {
		if entry, stopped := e.Kill.Stopped(c.AgentID, c.TeamID); stopped {
			d.Action, d.WouldBe, d.Enforced, d.Step = policy.Deny, policy.Deny, true, StepKillSwitch
			d.RuleID, d.Reason = RuleKillSwitch, entry.Message()
			return d
		}
	}

	block := func(step Step, a policy.Action, rule, reason string) Decision {
		d.Step, d.RuleID, d.Reason, d.WouldBe, d.Enforced = step, rule, reason, a, enforcing
		d.Action = policy.Allow
		if enforcing {
			d.Action = a
		} else {
			d.Reason = monitorNote(reason)
		}
		if a == policy.RequireApproval {
			d.Approval = &policy.ApprovalSpec{Timeout: policy.DefaultApprovalTimeout, OnTimeout: policy.Deny}
		}
		return d
	}

	pc := e.Pins
	if c.Pins != nil {
		pc = c.Pins
	}
	// 3. Definition pin (MCP rug pull).
	if pc != nil && c.DefinitionHash != "" {
		switch pc.Check(c.Server, c.Tool, c.DefinitionHash) {
		case pins.Changed:
			return block(StepPin, policy.Deny, RulePinChanged,
				fmt.Sprintf("The %s tool on %s changed since it was approved. Kestiro blocks it until someone approves the new version.", c.Tool, serverName(c.Server)))
		case pins.Unpinned:
			if a := e.UnpinnedAction; a != "" && a != policy.Allow {
				return block(StepPin, a, RuleUnpinned,
					fmt.Sprintf("The %s tool on %s has not been approved yet.", c.Tool, serverName(c.Server)))
			}
		}
	}

	// 4. Shadowing.
	if pc != nil {
		if servers, chosen := pc.Shadowed(c.Tool, c.Server); len(servers) > 1 && !chosen {
			return block(StepShadowing, policy.Deny, RuleShadowed,
				fmt.Sprintf("More than one server offers a tool named %s (%s). Choose which one this agent may use.", c.Tool, strings.Join(servers, ", ")))
		}
	}

	// 5. Input scan.
	facts := policy.Facts{Agent: agent, Team: c.TeamID, User: c.UserID, Server: c.Server, Tool: c.Tool, Kind: kind, Env: c.Env,
		Args: c.Args, Recipients: recipientsOf(c), Time: now}
	if c.SQL != nil {
		facts.HasSQL, facts.SQLOp, facts.SQLRows = true, strings.ToLower(c.SQL.Op), c.SQL.RowsEstimate
	}
	raw := c.RawArgs
	if len(raw) == 0 && len(c.Args) > 0 {
		raw, _ = json.Marshal(c.Args)
	}
	// While any layer enforces, only enforcing layers tune the detectors: a
	// monitor-only layer (an unsigned edit) must not change what is enforced.
	dlp := detect.DLP(string(raw)+"\n"+c.Command, detect.DLPOptions{BulkThreshold: set.BulkPIIThresholdFor(enforcing)})
	facts.DLP = dlp.Has
	d.DLP = dlp.Categories
	var findings []finding
	if cmd := commandOf(c); cmd != "" {
		cr := detect.Command(cmd)
		d.Signals = append(d.Signals, cr.Signals...)
		facts.CommandScore = cr.Score
		for _, s := range cr.Signals {
			facts.CommandSignals = append(facts.CommandSignals, s.ID)
		}
		if len(cr.Paths) > 0 {
			facts.SensitivePath = true
		}
		switch {
		case maxWeight(cr.Signals) >= 0.9:
			findings = append(findings, finding{policy.Deny, RuleDangerousCommand, "Kestiro blocked a dangerous command: " + lowerFirst(topSignal(cr.Signals)) + ".", true, false})
		case maxWeight(cr.Signals) >= 0.8:
			findings = append(findings, finding{policy.RequireApproval, RuleRiskyCommand, "This command needs approval: " + lowerFirst(topSignal(cr.Signals)) + ".", false, false})
		}
	}
	for _, p := range pathsOf(c) {
		if cat, ok := detect.SensitivePath(p); ok {
			facts.SensitivePath = true
			findings = append(findings, finding{policy.RequireApproval, RuleSensitiveFile, "Reading or changing a " + cat + " needs approval.", false, false})
			break
		}
	}
	if kind == policy.KindWrite && dlp.Has(detect.DLPSecrets) {
		findings = append(findings, finding{policy.Deny, RuleSecretInInput, "The call would send a secret (" + secretKinds(dlp) + "). Kestiro blocked it.", false, false})
	}
	if dlp.Has(detect.DLPBulkPII) {
		findings = append(findings, finding{policy.RequireApproval, RuleBulkPII, "The call carries many customer records at once and needs approval.", false, false})
	}
	money, moneyTrusted, moneyErr := moneyOf(c, set)
	// Money read with the settings of a monitor-only layer while another
	// layer enforces is reported, but never held, counted or capped for real.
	moneyEnforceable := moneyTrusted || !enforcing
	if money != nil {
		facts.HasMoney, facts.AmountMinor, facts.Currency = true, money.AmountMinor, money.Currency
		d.Money = money
		if moneyEnforceable {
			d.countMoney = money
		}
	}
	if moneyErr != nil {
		findings = append(findings, finding{policy.RequireApproval, RuleMoneyUnreadable, "Kestiro could not read the amount this call moves (" + moneyErr.Error() + "), so it needs approval.", true, !moneyEnforceable})
	}

	findings = append(findings, commandFindings(commandOf(c), c.Dir, set, facts)...)

	// What needs more than this call: usual behaviour, other agents, ids.
	if len(e.Watchers) > 0 {
		watched := e.watchedSet(c.AgentID)
		for _, w := range e.Watchers {
			for _, n := range w.Look(c, watched, &facts, now) {
				d.Notices = append(d.Notices, n)
				findings = append(findings, n.findings()...)
			}
		}
	}

	// 6. Policy.
	res := set.Evaluate(&facts)
	d.Step, d.RuleID, d.Layer = StepPolicy, res.Deciding.RuleID, res.Deciding.Source
	d.Action, d.WouldBe, d.Enforced = res.Action, res.WouldBe, res.Enforced
	d.Approval = res.Deciding.Then.Approval
	d.Reason = ruleReason(res.Deciding)
	// A written rule that matched lets the call skip the soft built-in
	// findings (for example "vault.put may carry secrets"). For what is
	// enforced, only rules of enforcing layers count: a rule in a layer
	// that only monitors (an unsigned local edit) must never switch off a
	// protection the enforcing layers apply.
	explicitAll, explicitEnf := false, false
	for _, l := range res.Layers {
		if r := l.Then.Rate; r != nil {
			rate := RateRule{Rule: l.RuleID, Key: rateKey(l, r, c), Limit: *r, Message: l.Then.Message}
			if l.Mode == policy.Enforce {
				d.rates = append(d.rates, rate)
			} else {
				d.monitorRates = append(d.monitorRates, rate)
			}
		}
		if l.Mode == policy.Enforce {
			d.Redact = append(d.Redact, l.Then.Redact...)
		}
		if l.Explicit {
			explicitAll = true
			if l.Mode == policy.Enforce {
				explicitEnf = true
			}
		}
	}
	for _, f := range findings {
		applyWould := f.hard || !explicitAll
		applyEnf := enforcing && !f.wouldOnly && (f.hard || !explicitEnf)
		if !applyWould && !applyEnf {
			continue // a written rule decided this call
		}
		// A built-in finding takes over the explanation when it is stricter,
		// or equally strict while only a default (not a written rule)
		// decided.
		if f.action.Strictness() > d.WouldBe.Strictness() || (applyWould && f.action == d.WouldBe && f.action != policy.Allow && !explicitAll) {
			d.WouldBe = f.action
			d.Step, d.RuleID, d.Layer, d.Reason = StepInputScan, f.rule, "built-in", f.reason
			d.Approval = nil
			if f.action == policy.RequireApproval {
				d.Approval = &policy.ApprovalSpec{Timeout: policy.DefaultApprovalTimeout, OnTimeout: policy.Deny}
			}
		}
		if applyEnf {
			d.Action = policy.Stricter(d.Action, f.action)
		}
	}

	// 7. Limits (only for calls that could still run). The limits of every
	// layer are checked without side effects for the would-be decision;
	// only the limits of enforcing layers are checked for real, so a
	// monitor-only limit can never trip the money breaker and start holding
	// calls.
	if enforcing {
		d.limits = set.EffectiveLimits(true)
	}
	if e.Limits != nil && d.WouldBe != policy.Deny {
		lr := peekLimits(e.Limits, c, set.EffectiveLimits(false), money, now)
		var enf LimitResult
		if enforcing {
			enf = e.Limits.Check(c, d.limits, d.countMoney, now)
			if enf.Exceeded && !lr.Exceeded {
				lr = enf
			}
		}
		if rc, ok := e.Limits.(RuleChecker); ok {
			if r := rc.CheckRules(c, d.rates, now); r.Exceeded && r.Action.Strictness() > enf.Action.Strictness() {
				enf = r
				if !lr.Exceeded || r.Action.Strictness() > lr.Action.Strictness() {
					lr = r
				}
			}
			if r := rc.CheckRules(c, d.monitorRates, now); r.Exceeded && r.Action.Strictness() > lr.Action.Strictness() {
				lr = r
			}
		}
		if lr.Exceeded {
			if lr.Action.Strictness() > d.WouldBe.Strictness() || (lr.Action == d.WouldBe && d.WouldBe != policy.Allow) {
				d.WouldBe = lr.Action
				d.Step, d.RuleID, d.Layer, d.Reason = StepLimits, lr.RuleID, "built-in", lr.Reason
				d.Approval = nil
				if lr.Action == policy.RequireApproval {
					d.Approval = &policy.ApprovalSpec{Timeout: policy.DefaultApprovalTimeout, OnTimeout: policy.Deny}
				}
			}
			if enf.Exceeded {
				d.Action = policy.Stricter(d.Action, enf.Action)
			}
		}
	}

	if !d.Enforced {
		d.Action = policy.Allow
		if d.WouldBe != policy.Allow {
			d.Reason = monitorNote(d.Reason)
		}
	} else if d.Action == policy.RequireApproval {
		// Who may approve a held call, and for how long, comes only from the
		// enforcing rule that holds it. A hold added by a built-in check or a
		// limit never drops that rule's approvers, and a layer that only
		// monitors never chooses them.
		if res.Action == policy.RequireApproval && res.EnforcedBy.Then.Approval != nil {
			d.Approval = res.EnforcedBy.Then.Approval
		} else {
			d.Approval = &policy.ApprovalSpec{Timeout: policy.DefaultApprovalTimeout, OnTimeout: policy.Deny}
		}
	} else if d.Action == policy.Allow && d.WouldBe != policy.Allow {
		// Only a layer that monitors (an unsigned edit) objected: the call
		// runs, and the explanation must not say it was blocked or held.
		d.Reason = monitorNote(d.Reason)
		d.Approval = nil
	}
	if d.Action == policy.Allow && d.WouldBe == policy.Allow {
		d.Reason = "Allowed by " + ruleName(d.RuleID) + "."
	}
	return d
}

// rateKey names the counter of a rule's limit.
func rateKey(l policy.LayerMatch, r *policy.RateLimit, c *Call) string {
	k := l.Source + "/" + l.RuleID
	switch r.By {
	case "session":
		return k + "|session:" + c.SessionID
	case "user":
		return k + "|user:" + customerKey(strings.ToLower(strings.TrimSpace(c.UserID)))
	case "all":
		return k + "|all"
	}
	return k + "|agent"
}

func monitorNote(reason string) string {
	return "Monitor only, not enforced: " + lowerFirst(strings.TrimSuffix(reason, ".")) + "."
}

func ruleName(id string) string {
	switch id {
	case "default-read":
		return "the default for read tools"
	case "default-write":
		return "the default for write tools"
	}
	return "rule " + id
}

func ruleReason(m policy.LayerMatch) string {
	if m.Then.Message != "" {
		return m.Then.Message
	}
	switch m.Then.Action {
	case policy.Allow:
		return "Allowed by " + ruleName(m.RuleID) + "."
	case policy.Deny:
		return "Blocked by " + ruleName(m.RuleID) + "."
	case policy.Quarantine:
		return "Withheld by " + ruleName(m.RuleID) + "."
	case policy.RequireApproval:
		if m.RuleID == "default-write" {
			return "This tool can change things, so it needs approval (the default for write tools)."
		}
		return "Needs approval under " + ruleName(m.RuleID) + "."
	}
	return string(m.Then.Action)
}

func serverName(s string) string {
	if s == "" {
		return "this agent's tools"
	}
	return s
}

func digest(agent string, c *Call) string {
	var args any = c.Args
	if len(c.Args) == 0 && len(c.RawArgs) > 0 {
		args = string(c.RawArgs)
	}
	// Everything that changes what the call does is bound: an approval
	// given for one amount, recipient list, statement or environment can
	// never be used for another.
	var sqlPart any
	if c.SQL != nil {
		sqlPart = []any{strings.ToLower(c.SQL.Op), c.SQL.Statement}
	}
	var money any
	if c.Money != nil {
		money = []any{c.Money.AmountMinor, strings.ToUpper(c.Money.Currency), c.Money.Customer}
	}
	parts := []any{"guard-call-v2", agent, c.Env, c.Server, c.Tool, args, c.Command, c.Path, c.Recipients, money, sqlPart}
	if c.UserID != "" {
		parts = append(parts, "for:"+c.UserID)
	}
	return approvals.ActionDigest(parts...)
}

// recipientArgNames are argument names that always name who or where a call
// sends to (email tools, webhooks). Generic names such as "email" or "url"
// are left out: they often hold data, not a destination.
var recipientArgNames = []string{"to", "cc", "bcc", "recipient", "recipients", "to_email", "to_address", "webhook_url"}

// recipientsOf returns the recipients the caller reported plus those found
// in the arguments, so recipient.* rules work for plain MCP calls too.
func recipientsOf(c *Call) []string {
	out := c.Recipients
	copied := false
	for _, n := range recipientArgNames {
		v, ok := c.Args[n]
		if !ok {
			continue
		}
		if !copied {
			out = append([]string(nil), c.Recipients...)
			copied = true
		}
		collectRecipients(v, &out, 0)
	}
	return out
}

func collectRecipients(v any, out *[]string, depth int) {
	switch t := v.(type) {
	case string:
		for _, p := range strings.FieldsFunc(t, func(r rune) bool { return r == ',' || r == ';' }) {
			if p = strings.TrimSpace(p); p != "" {
				*out = append(*out, p)
			}
		}
	case []any:
		if depth < 2 {
			for _, e := range t {
				collectRecipients(e, out, depth+1)
			}
		}
	case map[string]any:
		// {"email": "...", "name": "..."} objects used by mail APIs.
		if depth < 2 {
			for _, k := range []string{"email", "address", "url"} {
				if s, ok := t[k].(string); ok {
					collectRecipients(s, out, depth+1)
				}
			}
		}
	}
}

var commandArgNames = []string{"command", "cmd", "script", "shell", "commandline", "command_line"}

// commandOf finds a shell command in the call.
func commandOf(c *Call) string {
	if c.Command != "" {
		return c.Command
	}
	for _, n := range commandArgNames {
		if s, ok := c.Args[n].(string); ok && s != "" {
			return s
		}
		if arr, ok := c.Args[n].([]any); ok && len(arr) > 0 {
			parts := make([]string, 0, len(arr))
			for _, e := range arr {
				parts = append(parts, fmt.Sprint(e))
			}
			return strings.Join(parts, " ")
		}
	}
	return ""
}

var pathArgNames = []string{"path", "file", "file_path", "filepath", "filename", "target_file", "source", "destination", "uri"}

func pathsOf(c *Call) []string {
	var out []string
	if c.Path != "" {
		out = append(out, c.Path)
	}
	for _, n := range pathArgNames {
		if s, ok := c.Args[n].(string); ok && s != "" {
			out = append(out, strings.TrimPrefix(s, "file://"))
		}
	}
	if arr, ok := c.Args["paths"].([]any); ok {
		for _, e := range arr {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
	}
	return out
}

// moneyOf reads the amount a call moves. A call the policy marks as a money
// tool whose amount cannot be read returns an error (the caller holds it).
//
// trusted reports whether the amount may feed enforced checks: it came from
// the caller, or from the money settings of a layer that enforces.
func moneyOf(c *Call, set *policy.Set) (m *Money, trusted bool, err error) {
	if c.Money != nil {
		m := *c.Money
		m.Currency = strings.ToUpper(m.Currency)
		if _, ok := policy.CurrencyExponent(m.Currency); !ok || m.AmountMinor < 0 {
			return nil, true, fmt.Errorf("amount or currency is not valid")
		}
		return &m, true, nil
	}
	spec, enforcingLayer, ok := set.ToolSpecLayer(c.Tool)
	if !ok || spec.Money == nil {
		return nil, false, nil
	}
	m, err = moneyFromArgs(c, spec.Money)
	return m, enforcingLayer, err
}

func moneyFromArgs(c *Call, ms *policy.MoneySpec) (*Money, error) {
	v, ok := policy.Lookup(c.Args, ms.Amount)
	if !ok {
		return nil, fmt.Errorf("no %s argument", ms.Amount)
	}
	amount, ok := number(v)
	if !ok {
		return nil, fmt.Errorf("%s is not a number", ms.Amount)
	}
	cur := ms.DefaultCurrency
	if ms.Currency != "" {
		if cv, ok := policy.Lookup(c.Args, ms.Currency); ok {
			if s, ok := cv.(string); ok && s != "" {
				cur = s
			}
		}
	}
	if cur == "" {
		return nil, fmt.Errorf("no currency")
	}
	minor, err := policy.ToMinor(amount, ms.Unit, cur)
	if err != nil {
		return nil, err
	}
	m := &Money{AmountMinor: minor, Currency: strings.ToUpper(cur)}
	if ms.Customer != "" {
		if cv, ok := policy.Lookup(c.Args, ms.Customer); ok {
			m.Customer = fmt.Sprint(cv)
		}
	}
	return m, nil
}

func number(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	}
	return 0, false
}

func maxWeight(sig []detect.Signal) float64 {
	m := 0.0
	for _, s := range sig {
		if s.Weight > m {
			m = s.Weight
		}
	}
	return m
}

func topSignal(sig []detect.Signal) string {
	best := detect.Signal{}
	for _, s := range sig {
		if s.Weight > best.Weight {
			best = s
		}
	}
	return best.Description
}

func secretKinds(r detect.DLPResult) string {
	var ks []string
	for k := range r.Kinds {
		if k != "email" && k != "card_number" && k != "ip" {
			ks = append(ks, strings.ReplaceAll(k, "_", " "))
		}
	}
	if len(ks) == 0 {
		return "a credential"
	}
	sort.Strings(ks) // the same call always gets the same reason
	if len(ks) > 1 {
		return ks[0] + " and more"
	}
	return ks[0]
}

func lowerFirst(s string) string {
	if s == "" {
		return s
	}
	if len(s) > 1 && s[1] >= 'A' && s[1] <= 'Z' {
		return s // keep acronyms
	}
	return strings.ToLower(s[:1]) + s[1:]
}

// Recipients lists the addresses and hosts a call names.
func Recipients(c *Call) []string { return recipientsOf(c) }

// Paths lists the files a call names.
func Paths(c *Call) []string { return pathsOf(c) }

// CommandText is the shell command a call runs, or "".
func CommandText(c *Call) string { return commandOf(c) }
