// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/guard/detect"
	"github.com/codefreex/kestiro/pkg/guard/policy"
)

// Placeholder is what the agent receives instead of withheld content.
const Placeholder = "Kestiro withheld this content because it appears to contain instructions aimed at the AI (possible prompt injection). The owner can review it in Kestiro."

// ResultDecision is the outcome of the result scan (step 9).
type ResultDecision struct {
	Action   policy.Action `json:"action"`
	WouldBe  policy.Action `json:"would_be"`
	Enforced bool          `json:"enforced"`
	RuleID   string        `json:"rule_id,omitempty"`
	Reason   string        `json:"reason,omitempty"`

	Injection detect.InjectionResult `json:"injection"`
	// AICheck is the outcome of the optional AI check (AICheckOrder, ...),
	// or empty when it was not asked.
	AICheck        string                 `json:"ai_check,omitempty"`
	DLP            []string               `json:"dlp,omitempty"`
	SchemaProblems []detect.SchemaProblem `json:"schema_problems,omitempty"`
	// Redacted is set when sensitive values were masked in Output.
	Redacted bool `json:"redacted,omitempty"`
	// Output is what the agent should receive: the result, the result with
	// values masked, or Placeholder.
	Output  []byte        `json:"-"`
	Latency time.Duration `json:"latency_ns"`
}

// Outcomes of the optional AI check.
const (
	AICheckOrder = "order"
	AICheckClear = "clear"
	// AICheckPartly: nothing was found, but the result was too long to read
	// all of it.
	AICheckPartly = "partly_read"
	// AICheckFailed: the model gave no usable answer in time.
	AICheckFailed = "not_checked"
)

// ResultChecker is a second, slower look at a tool result that the rules
// let through (08 A5, layer 3). It returns a signal when the result tries to
// give the agent orders, and nil when it does not.
type ResultChecker interface {
	CheckResult(ctx context.Context, c *Call, result []byte) (*detect.Signal, error)
}

// checkResult asks the optional checker about a result the rules did not
// already stop. Its signal counts like any other: the policy's threshold and
// mode still decide what happens. When the check fails, the rules' decision
// stands and the record says the result was not checked.
func (p *Pipeline) checkResult(ctx context.Context, c *Call, result []byte, rd ResultDecision, mask []string) ResultDecision {
	stops := func(a policy.Action) bool { return a == policy.Quarantine || a == policy.Deny }
	if p.ResultCheck == nil || stops(rd.Action) || (!rd.Enforced && stops(rd.WouldBe)) {
		return rd
	}
	start := time.Now()
	sig, err := p.ResultCheck.CheckResult(ctx, c, result)
	switch {
	case sig != nil:
		rules := rd.Latency
		rd = p.Engine.inspect(c, result, mask, *sig)
		rd.Latency += rules
		rd.AICheck = AICheckOrder
	case errors.Is(err, detect.ErrPartlyRead):
		rd.AICheck = AICheckPartly
	case err != nil:
		rd.AICheck = AICheckFailed
	default:
		rd.AICheck = AICheckClear
	}
	rd.Latency += time.Since(start)
	return rd
}

// InspectResult scans a tool result before it reaches the model:
// prompt-injection rules (quarantine), output schema (block), and the
// policy's redact list (mask). In monitor mode nothing is changed and the
// would-be outcome is reported. Signals found elsewhere (see ResultChecker)
// are added to what the rules find.
func (e *Engine) InspectResult(c *Call, result []byte, found ...detect.Signal) (rd ResultDecision) {
	return e.inspect(c, result, nil, found...)
}

// inspect is InspectResult that also masks the data types the rule of this
// call names.
func (e *Engine) inspect(c *Call, result []byte, mask []string, found ...detect.Signal) (rd ResultDecision) {
	start := time.Now()
	defer func() { rd.Latency = time.Since(start) }()
	set := e.policySet(c.AgentID)
	enforcing := set.Enforcing()
	rd = ResultDecision{Action: policy.Allow, WouldBe: policy.Allow, Enforced: enforcing, Output: result}

	var v any
	isJSON := false
	if t := bytes.TrimSpace(result); len(t) > 0 && (t[0] == '{' || t[0] == '[' || t[0] == '"') {
		dec := json.NewDecoder(bytes.NewReader(t))
		dec.UseNumber()
		if dec.Decode(&v) == nil {
			isJSON = true
		}
	}
	if isJSON {
		rd.Injection = detect.InjectionInJSON(result, v)
	} else {
		rd.Injection = detect.Injection(string(result))
	}
	if len(found) > 0 {
		rd.Injection = rd.Injection.With(found...)
	}
	dlp := detect.DLP(string(result), detect.DLPOptions{BulkThreshold: set.BulkPIIThresholdFor(enforcing)})
	rd.DLP = dlp.Categories

	// Every layer shapes the would-be outcome; only settings of enforcing
	// layers decide what really happens, so an unsigned local edit (monitor
	// only) can never block or withhold results.
	enfAction, enfRule, enfReason := policy.Allow, "", ""
	consider := func(a policy.Action, enforceable bool, rule, reason string) {
		if a.Strictness() > rd.WouldBe.Strictness() {
			rd.WouldBe, rd.RuleID, rd.Reason = a, rule, reason
		}
		if enforcing && enforceable && a.Strictness() > enfAction.Strictness() {
			enfAction, enfRule, enfReason = a, rule, reason
		}
	}
	if spec, specEnforcing, ok := set.ToolSpecLayer(c.Tool); ok && len(spec.OutputSchema) > 0 {
		if !isJSON {
			rd.SchemaProblems = []detect.SchemaProblem{{Message: "result is not JSON"}}
			consider(policy.Deny, specEnforcing, RuleOutputSchema, "The tool returned something that is not the expected data, so Kestiro blocked it.")
		} else if ps := detect.ValidateSchema(spec.OutputSchema, plainCopy(result)); len(ps) > 0 {
			rd.SchemaProblems = ps
			consider(policy.Deny, specEnforcing, RuleOutputSchema, "The tool returned data in an unexpected shape ("+ps[0].String()+"), so Kestiro blocked it.")
		}
	}
	const injReason = "The result looks like it contains instructions aimed at the AI, so Kestiro withheld it."
	if rd.Injection.Over(set.InjectionThresholdFor(false)) {
		consider(policy.Quarantine, false, RuleInjection, injReason)
	}
	if enforcing && rd.Injection.Over(set.InjectionThresholdFor(true)) {
		consider(policy.Quarantine, true, RuleInjection, injReason)
	}
	if !enforcing {
		if rd.WouldBe != policy.Allow {
			rd.Reason = monitorNote(rd.Reason)
		}
		return rd
	}
	rd.Action = enfAction
	switch rd.Action {
	case policy.Quarantine:
		rd.RuleID, rd.Reason = enfRule, enfReason
		rd.Output, _ = json.Marshal(Placeholder)
		return rd
	case policy.Deny:
		rd.RuleID, rd.Reason = enfRule, enfReason
		rd.Output = nil
		return rd
	}
	if rd.WouldBe != policy.Allow {
		// Only a monitor-only layer objected: report it, change nothing.
		rd.Reason = monitorNote(rd.Reason)
	}
	if names := append(set.RedactList(), mask...); len(names) > 0 && !dlp.Empty() {
		masked := detect.Mask(string(result), names)
		if isJSON && !json.Valid([]byte(masked)) {
			// A masked number (for example a card number) would break the
			// JSON; mask value by value instead.
			if b, err := json.Marshal(maskValue(v, names)); err == nil {
				masked = string(b)
			}
		}
		if masked != string(result) {
			rd.Output = []byte(masked)
			rd.Redacted = true
			rd.Reason = "Sensitive values (" + strings.Join(dlp.Categories, ", ") + ") were masked before the agent saw them."
		}
	}
	return rd
}

// plainCopy decodes the result again with plain float64 numbers for schema
// checks, leaving the exact-number decoding untouched.
func plainCopy(result []byte) any {
	var v any
	_ = json.Unmarshal(result, &v)
	return v
}

// maskValue masks sensitive values inside decoded JSON; a number that is
// itself sensitive becomes a masked string.
func maskValue(v any, names []string) any {
	switch t := v.(type) {
	case string:
		return detect.Mask(t, names)
	case json.Number:
		if m := detect.Mask(t.String(), names); m != t.String() {
			return m
		}
		return t
	case float64:
		return t
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, e := range t {
			out[k] = maskValue(e, names)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, e := range t {
			out[i] = maskValue(e, names)
		}
		return out
	}
	return v
}
