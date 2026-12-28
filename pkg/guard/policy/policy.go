// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package policy implements the Guard policy language (08 A3, GRD-003):
// YAML documents with a JSON Schema, a linter, Ed25519 signing, and a
// compiled form that evaluates first-match-wins rules in microseconds.
//
// Semantics, in short:
//   - Rules are checked in order; the first rule whose conditions all match
//     decides. No match falls back to the defaults for the tool's kind.
//   - Tools not listed as read tools are treated as write tools.
//   - monitor mode never blocks: it records what enforce mode would do.
//   - A policy that is not signed by a trusted key runs in monitor mode.
//   - A central policy and a local policy combine so that the local one can
//     only make decisions stricter, never looser (see Set).
package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path"
	"sort"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// Action is what Guard does with a call.
type Action string

const (
	Allow           Action = "allow"
	RequireApproval Action = "require_approval"
	Quarantine      Action = "quarantine"
	Deny            Action = "deny"
)

// Valid reports whether a is a known action.
func (a Action) Valid() bool {
	switch a {
	case Allow, RequireApproval, Quarantine, Deny:
		return true
	}
	return false
}

// Strictness orders actions: allow < require_approval < quarantine < deny.
func (a Action) Strictness() int {
	switch a {
	case Allow:
		return 0
	case RequireApproval:
		return 1
	case Quarantine:
		return 2
	case Deny:
		return 3
	}
	return 3 // unknown is treated as the strictest
}

// Label is the customer-facing word for the action.
func (a Action) Label() string {
	switch a {
	case Allow:
		return "Allowed"
	case RequireApproval:
		return "Waiting for approval"
	case Quarantine:
		return "Withheld"
	case Deny:
		return "Blocked"
	}
	return string(a)
}

// Stricter returns the stricter of a and b.
func Stricter(a, b Action) Action {
	if b.Strictness() > a.Strictness() {
		return b
	}
	return a
}

// Mode is monitor (record only) or enforce (block, hold, withhold).
type Mode string

const (
	Monitor Mode = "monitor"
	Enforce Mode = "enforce"
)

// Label is the customer-facing name of the mode.
func (m Mode) Label() string {
	if m == Enforce {
		return "Enforcing"
	}
	return "Monitor only"
}

// ToolKind says whether a tool only reads or can change something.
type ToolKind string

const (
	KindRead  ToolKind = "read"
	KindWrite ToolKind = "write"
)

// Policy is one policy document as written in YAML.
type Policy struct {
	Version int    `yaml:"version" json:"version"`
	Agent   string `yaml:"agent,omitempty" json:"agent,omitempty"`
	Team    string `yaml:"team,omitempty" json:"team,omitempty"`
	Mode    Mode   `yaml:"mode,omitempty" json:"mode,omitempty"`
	// ApprovalValidFor is how long an approved held call stays usable, as a
	// Go duration such as 15m or 1h. Empty uses the machine default.
	ApprovalValidFor string              `yaml:"approval_valid_for,omitempty" json:"approval_valid_for,omitempty"`
	Defaults         Defaults            `yaml:"defaults,omitempty" json:"defaults"`
	Limits           Limits              `yaml:"limits,omitempty" json:"limits"`
	Tools            map[string]ToolSpec `yaml:"tools,omitempty" json:"tools,omitempty"`
	Rules            []Rule              `yaml:"rules,omitempty" json:"rules,omitempty"`
	Redact           []string            `yaml:"redact,omitempty" json:"redact,omitempty"`
	Detect           DetectSettings      `yaml:"detect,omitempty" json:"detect"`
	Browser          *BrowserRules       `yaml:"browser,omitempty" json:"browser,omitempty"`
}

// Defaults apply when no rule matches.
type Defaults struct {
	Read  Action `yaml:"read,omitempty" json:"read,omitempty"`
	Write Action `yaml:"write,omitempty" json:"write,omitempty"`
}

// Limits stop runaway agents (GRD-006) and cap money moved (GAP-074).
type Limits struct {
	// USDPerDay caps the agent's own spending per calendar day: what its
	// model really used, as far as Guard can read it, and what callers report
	// for paid calls.
	USDPerDay float64 `yaml:"usd_per_day,omitempty" json:"usd_per_day,omitempty"`
	// TokensPerDay caps the model tokens an agent uses per calendar day.
	TokensPerDay int64 `yaml:"tokens_per_day,omitempty" json:"tokens_per_day,omitempty"`
	// CallsPerMinute caps tool calls per agent in any 60-second window.
	CallsPerMinute int `yaml:"calls_per_minute,omitempty" json:"calls_per_minute,omitempty"`
	// IdenticalCallRepeat is how many identical calls in a row are allowed;
	// the next identical call is blocked (loop breaker).
	IdenticalCallRepeat int `yaml:"identical_call_repeat,omitempty" json:"identical_call_repeat,omitempty"`
	// MoneyMoved caps the total amount money tools move.
	MoneyMoved *MoneyLimits `yaml:"money_moved,omitempty" json:"money_moved,omitempty"`
}

// MoneyLimits are cumulative caps in major units (dollars, not cents) of
// one currency. Exceeding any cap trips a breaker that holds every money
// call from that agent for a person to approve until the breaker is reset.
type MoneyLimits struct {
	Currency          string  `yaml:"currency" json:"currency"`
	PerAgentPerHour   float64 `yaml:"per_agent_per_hour,omitempty" json:"per_agent_per_hour,omitempty"`
	PerAgentPerDay    float64 `yaml:"per_agent_per_day,omitempty" json:"per_agent_per_day,omitempty"`
	PerCustomerPerDay float64 `yaml:"per_customer_per_day,omitempty" json:"per_customer_per_day,omitempty"`
}

// ToolSpec describes a tool (or a glob of tools such as "stripe.*").
type ToolSpec struct {
	Kind  ToolKind   `yaml:"kind,omitempty" json:"kind,omitempty"`
	Money *MoneySpec `yaml:"money,omitempty" json:"money,omitempty"`
	// OutputSchema, when set, is checked against every result (GRD-011).
	OutputSchema map[string]any `yaml:"output_schema,omitempty" json:"output_schema,omitempty"`
	// IDs names arguments that refer to something that exists (a charge, a
	// customer). Their value must be one the agent has really been shown.
	IDs []string `yaml:"ids,omitempty" json:"ids,omitempty"`
	// Memory is "write" when the tool saves what the agent (or another
	// agent) reads later, and "read" when it brings such text back.
	Memory string `yaml:"memory,omitempty" json:"memory,omitempty"`
}

// MoneySpec says where a money tool keeps the amount in its arguments.
type MoneySpec struct {
	// Amount is the argument path of the amount, e.g. "amount".
	Amount string `yaml:"amount" json:"amount"`
	// Unit is "minor" (cents, the Stripe convention; default) or "major".
	Unit string `yaml:"unit,omitempty" json:"unit,omitempty"`
	// Currency is the argument path of the currency code.
	Currency string `yaml:"currency,omitempty" json:"currency,omitempty"`
	// DefaultCurrency is used when the call has no currency argument.
	DefaultCurrency string `yaml:"default_currency,omitempty" json:"default_currency,omitempty"`
	// Customer is the argument path of the customer id (per-customer cap).
	Customer string `yaml:"customer,omitempty" json:"customer,omitempty"`
}

// DetectSettings tune the content detectors.
type DetectSettings struct {
	InjectionThreshold float64 `yaml:"injection_threshold,omitempty" json:"injection_threshold,omitempty"`
	BulkPIIThreshold   int     `yaml:"bulk_pii_threshold,omitempty" json:"bulk_pii_threshold,omitempty"`
	// UnusualBehavior: the agent does something it does not normally do.
	UnusualBehavior Reaction `yaml:"unusual_behavior,omitempty" json:"unusual_behavior,omitempty"`
	// Conflicts: two agents change the same thing shortly after each other.
	Conflicts Reaction `yaml:"conflicts,omitempty" json:"conflicts,omitempty"`
	// UnseenIDs: a change names an id that nothing the agent read contains.
	UnseenIDs Reaction `yaml:"unseen_ids,omitempty" json:"unseen_ids,omitempty"`
	// Memory: instructions are being saved in an agent's memory.
	Memory Reaction `yaml:"memory,omitempty" json:"memory,omitempty"`
}

// Rule is one policy rule.
type Rule struct {
	ID          string         `yaml:"id" json:"id"`
	Description string         `yaml:"description,omitempty" json:"description,omitempty"`
	When        map[string]any `yaml:"when,omitempty" json:"when,omitempty"`
	Then        any            `yaml:"then" json:"then"`
}

// Then is a rule's compiled outcome.
type Then struct {
	Action   Action        `json:"action"`
	Message  string        `json:"message,omitempty"`
	Approval *ApprovalSpec `json:"approval,omitempty"`
	// Rate, when set, lets only so many of the matching calls run.
	Rate *RateLimit `json:"rate_limit,omitempty"`
	// Redact lists data types that are masked in the call and in its result.
	Redact []string `json:"redact,omitempty"`
}

// ApprovalSpec says who must approve a held call and for how long.
type ApprovalSpec struct {
	Approvers []string      `json:"approvers,omitempty"`
	Timeout   time.Duration `json:"timeout"`
	// OnTimeout is always deny: an unanswered approval never allows.
	OnTimeout Action `json:"on_timeout"`
}

// DefaultApprovalTimeout applies when a rule gives none (08 A3).
const DefaultApprovalTimeout = 15 * time.Minute

// MaxApprovalTimeout bounds how long a call may wait.
const MaxApprovalTimeout = 24 * time.Hour

// Parse decodes a policy document. It does not lint; use Lint for
// user-facing problems with line numbers.
func Parse(raw []byte) (*Policy, error) {
	var p Policy
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("read policy: %w", err)
	}
	return &p, nil
}

// Compiled is a policy ready for evaluation. It is immutable and safe for
// concurrent use.
type Compiled struct {
	Policy *Policy
	// Source names where it came from, e.g. "central" or "local".
	Source string
	// SHA256 is the hex digest of the exact bytes that were compiled.
	SHA256 string
	// Signature is the result of checking the signature.
	Signature SignatureStatus
	// Mode is the mode the policy actually runs in. It is monitor when the
	// document says monitor or when it is not signed by a trusted key.
	Mode Mode
	// ForcedMonitor is set when the document asks for enforce but runs in
	// monitor mode because it is not signed.
	ForcedMonitor bool
	// OnlyAgent limits the layer to one agent (a central policy published
	// for that agent); see Set.For.
	OnlyAgent string

	rules     []compiledRule
	toolExact map[string]ToolSpec
	toolGlobs []toolGlob
	redact    map[string]bool
	// browserRules is set when a rule asks about a browser.
	browserRules bool
}

type compiledRule struct {
	id   string
	when cond
	then Then
}

type toolGlob struct {
	pattern string
	spec    ToolSpec
}

// Compile turns a parsed policy into its evaluation form. Problems that the
// linter reports as errors make Compile fail too.
func Compile(p *Policy, raw []byte, source string) (*Compiled, error) {
	if p == nil {
		return nil, fmt.Errorf("no policy")
	}
	if p.Version != 1 {
		return nil, fmt.Errorf("policy version %d is not supported (use version: 1)", p.Version)
	}
	mode := p.Mode
	if mode == "" {
		mode = Monitor
	}
	if mode != Monitor && mode != Enforce {
		return nil, fmt.Errorf("mode %q is not valid (use monitor or enforce)", p.Mode)
	}
	if p.ApprovalValidFor != "" {
		d, err := time.ParseDuration(p.ApprovalValidFor)
		if err != nil || d <= 0 {
			return nil, fmt.Errorf("approval_valid_for %q is not a duration such as 15m or 1h", p.ApprovalValidFor)
		}
	}
	sum := sha256.Sum256(raw)
	c := &Compiled{Policy: p, Source: source, SHA256: hex.EncodeToString(sum[:]), Mode: mode,
		toolExact: map[string]ToolSpec{}, redact: map[string]bool{}}
	for _, k := range []Action{p.Defaults.Read, p.Defaults.Write} {
		if k != "" && !k.Valid() {
			return nil, fmt.Errorf("default %q is not a valid action", k)
		}
	}
	names := make([]string, 0, len(p.Tools))
	for n := range p.Tools {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		spec := p.Tools[n]
		if spec.Kind != "" && spec.Kind != KindRead && spec.Kind != KindWrite {
			return nil, fmt.Errorf("tool %s: kind %q is not valid (use read or write)", n, spec.Kind)
		}
		if spec.Memory != "" && spec.Memory != string(KindRead) && spec.Memory != string(KindWrite) {
			return nil, fmt.Errorf("tool %s: memory %q is not valid (use read or write)", n, spec.Memory)
		}
		if strings.ContainsAny(n, "*?[") {
			if _, err := path.Match(n, "x"); err != nil {
				return nil, fmt.Errorf("tool pattern %q is not valid", n)
			}
			c.toolGlobs = append(c.toolGlobs, toolGlob{n, spec})
		} else {
			c.toolExact[n] = spec
		}
	}
	// Longer, more specific globs first.
	sort.SliceStable(c.toolGlobs, func(i, j int) bool { return len(c.toolGlobs[i].pattern) > len(c.toolGlobs[j].pattern) })
	seen := map[string]bool{}
	for i, r := range p.Rules {
		if strings.TrimSpace(r.ID) == "" {
			return nil, fmt.Errorf("rule %d has no id", i+1)
		}
		if seen[r.ID] {
			return nil, fmt.Errorf("rule id %q is used twice", r.ID)
		}
		seen[r.ID] = true
		w, err := compileWhen(r.When)
		if err != nil {
			return nil, fmt.Errorf("rule %s: %w", r.ID, err)
		}
		t, err := compileThen(r.Then)
		if err != nil {
			return nil, fmt.Errorf("rule %s: %w", r.ID, err)
		}
		c.rules = append(c.rules, compiledRule{id: r.ID, when: w, then: t})
		c.browserRules = c.browserRules || namesBrowser(r.When)
	}
	for _, k := range p.Redact {
		c.redact[k] = true
	}
	for name, r := range map[string]Reaction{"unusual_behavior": p.Detect.UnusualBehavior, "conflicts": p.Detect.Conflicts,
		"unseen_ids": p.Detect.UnseenIDs, "memory": p.Detect.Memory} {
		if r != "" && !r.Valid() {
			return nil, fmt.Errorf("detect.%s: %q is not valid (use off, alert, hold or block)", name, r)
		}
	}
	if p.Browser != nil {
		if err := p.Browser.check(); err != nil {
			return nil, err
		}
	}
	if ml := p.Limits.MoneyMoved; ml != nil {
		if _, ok := currencyExponent(ml.Currency); !ok {
			return nil, fmt.Errorf("money_moved: currency %q is not a known three-letter code", ml.Currency)
		}
	}
	return c, nil
}

// Load parses, verifies and compiles a policy. sig may be nil (unsigned).
// A policy that is not signed by one of trusted runs in monitor mode.
func Load(raw, sig []byte, trusted TrustedKeys, source string) (*Compiled, error) {
	p, err := Parse(raw)
	if err != nil {
		return nil, err
	}
	c, err := Compile(p, raw, source)
	if err != nil {
		return nil, err
	}
	c.Signature = Verify(raw, sig, trusted)
	if !c.Signature.Valid && c.Mode == Enforce {
		c.Mode = Monitor
		c.ForcedMonitor = true
	}
	return c, nil
}

// ToolSpecFor returns the spec for a tool: exact name first, then the most
// specific glob. The second result reports whether any entry matched.
func (c *Compiled) ToolSpecFor(tool string) (ToolSpec, bool) {
	if s, ok := c.toolExact[tool]; ok {
		return s, true
	}
	for _, g := range c.toolGlobs {
		if ok, _ := path.Match(g.pattern, tool); ok {
			return g.spec, true
		}
	}
	return ToolSpec{}, false
}

// KindOf classifies a tool. Policy entries win; otherwise the name decides,
// and anything that does not look read-only is a write tool.
func (c *Compiled) KindOf(tool string) ToolKind {
	if s, ok := c.ToolSpecFor(tool); ok && s.Kind != "" {
		return s.Kind
	}
	return GuessKind(tool)
}

var readVerbs = []string{"get", "list", "read", "search", "find", "fetch", "query", "describe", "show", "view",
	"lookup", "count", "head", "stat", "ls", "cat", "browse", "retrieve", "inspect", "check", "status", "explain"}

var writeVerbs = []string{"create", "update", "delete", "remove", "write", "put", "post", "patch", "send", "set",
	"insert", "drop", "exec", "execute", "run", "refund", "charge", "pay", "transfer", "push", "merge", "deploy",
	"move", "rename", "upload", "publish", "approve", "cancel", "kill", "restart", "grant", "revoke", "invite", "add",
	"edit", "apply", "commit", "truncate", "alter", "shell", "bash", "eval", "store", "save", "modify", "replace"}

// GuessKind classifies a tool by its name: a tool is read-only only when the
// last name segment starts with a read verb and contains no write verb.
// Unknown tools are write tools (the safe default).
func GuessKind(tool string) ToolKind {
	name := strings.ToLower(tool)
	if i := strings.LastIndexAny(name, "./:"); i >= 0 {
		name = name[i+1:]
	}
	words := strings.FieldsFunc(name, func(r rune) bool { return r == '_' || r == '-' || r == ' ' })
	if len(words) == 0 {
		words = []string{name}
	}
	for _, w := range words {
		for _, v := range writeVerbs {
			if w == v {
				return KindWrite
			}
		}
	}
	first := words[0]
	for _, v := range readVerbs {
		if first == v || strings.HasPrefix(first, v) && len(first) > len(v) && camelBoundary(tool, v) {
			return KindRead
		}
	}
	return KindWrite
}

// camelBoundary accepts camelCase names such as getUser or listFiles.
func camelBoundary(tool, verb string) bool {
	i := strings.LastIndexAny(tool, "./:")
	n := tool[i+1:]
	if len(n) <= len(verb) || !strings.EqualFold(n[:len(verb)], verb) {
		return false
	}
	c := n[len(verb)]
	return c >= 'A' && c <= 'Z'
}

// Redacts reports whether the policy asks for name (a DLP category or a
// redact kind) to be masked in results.
func (c *Compiled) Redacts(name string) bool { return c.redact[name] }

// RedactList returns the categories to mask, sorted.
func (c *Compiled) RedactList() []string {
	out := make([]string, 0, len(c.redact))
	for k := range c.redact {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Match is the outcome of evaluating one compiled policy.
type Match struct {
	// RuleID is the matching rule, or "default-read" / "default-write".
	RuleID string `json:"rule_id"`
	// Explicit is true when a written rule matched (not a default).
	Explicit bool `json:"explicit"`
	Then     Then `json:"then"`
}

// Evaluate returns the first matching rule, or the default for the tool's
// kind. It never allocates on the hot path beyond what conditions need.
func (c *Compiled) Evaluate(f *Facts) Match {
	for i := range c.rules {
		r := &c.rules[i]
		if r.when.match(f) {
			return Match{RuleID: r.id, Explicit: true, Then: r.then}
		}
	}
	return c.Default(f.Kind)
}

// Default returns the default outcome for a tool kind. When a document gives
// no defaults: reads are allowed, writes need approval (08 A2 step 6).
func (c *Compiled) Default(kind ToolKind) Match {
	if kind == KindRead {
		a := c.Policy.Defaults.Read
		if a == "" {
			a = Allow
		}
		return Match{RuleID: "default-read", Then: thenFor(a)}
	}
	a := c.Policy.Defaults.Write
	if a == "" {
		a = RequireApproval
	}
	return Match{RuleID: "default-write", Then: thenFor(a)}
}

func thenFor(a Action) Then {
	t := Then{Action: a}
	if a == RequireApproval {
		t.Approval = &ApprovalSpec{Timeout: DefaultApprovalTimeout, OnTimeout: Deny}
	}
	return t
}

// RuleIDs lists the rule ids in order.
func (c *Compiled) RuleIDs() []string {
	out := make([]string, len(c.rules))
	for i, r := range c.rules {
		out[i] = r.id
	}
	return out
}
