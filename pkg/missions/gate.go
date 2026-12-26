// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package missions

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/agenttools"
	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/assets"
	"github.com/codefreex/kestiro/pkg/autonomy"
	"github.com/codefreex/kestiro/pkg/guard/policy"
	"github.com/codefreex/kestiro/pkg/guard/recorder"
	"github.com/codefreex/kestiro/pkg/redact"
)

// GateRequest asks whether one tool call may run.
type GateRequest struct {
	MissionID string
	Title     string
	ProjectID string
	Target    string // the project's name, for approval cards
	Tool      agenttools.Spec
	Args      map[string]any // redacted
	Summary   string         // one line, redacted
	Ceiling   autonomy.Level
	Env       assets.Env
	// Policy is the Guard policy the mission chose.
	Policy PolicyRef
	// Verified is true when the systems the tool acts on are registered and
	// verified. Only actions that change a running system need it.
	Verified bool
}

// Digest binds an approval to this exact call.
func (r GateRequest) Digest() string {
	return approvals.ActionDigest("thread-tool", r.MissionID, r.Tool.Name, canonicalArgs(r.Args))
}

func canonicalArgs(a map[string]any) string {
	b, _ := json.Marshal(a) // map keys are sorted by encoding/json
	return string(b)
}

// GateDecision is what the gate allows.
type GateDecision struct {
	// Outcome is the automation outcome after the Guard policy applied.
	Outcome autonomy.Outcome
	Level   autonomy.Level
	// Guard is the Guard policy's action (allow, require_approval, deny,
	// quarantine).
	Guard   policy.Action
	Rule    string
	Reasons []string
}

// Gate decides tool calls. Implementations record every decision.
type Gate interface {
	// Begin opens the mission's audit session; End closes it.
	Begin(ctx context.Context, missionID, title string) error
	End(ctx context.Context, missionID string)
	Decide(ctx context.Context, r GateRequest) (GateDecision, error)
	// RequestApproval stages the call for a person and returns the approval
	// id and when it expires (and is denied).
	RequestApproval(ctx context.Context, r GateRequest, d GateDecision) (string, time.Time, error)
	// WaitApproval blocks until the approval is answered or expires. An
	// expired approval is a denial (timedOut true).
	WaitApproval(ctx context.Context, id string) (approved, timedOut bool, by string, err error)
	// Consume uses an approval once for the call it was given for.
	Consume(ctx context.Context, id string, r GateRequest) error
	// Cancel withdraws a pending approval (the mission stopped).
	Cancel(ctx context.Context, id, reason string)
	// RecordCall appends a finished call to the audit session.
	RecordCall(ctx context.Context, missionID string, c ToolCall)
}

// StandardGate is the production gate: package autonomy (automation level
// and the six human gates), the Guard policy and package approvals, with
// every decision written to a hash-chained Guard session.
type StandardGate struct {
	Approvals *approvals.Service
	Recorder  *recorder.Recorder
	// Automation returns the automation settings (per-action levels,
	// production raise). Nil uses the defaults.
	Automation func(ctx context.Context) autonomy.Config
	// Policies returns the Guard policy set in force. Nil means no policy
	// file: Guard watches and records only.
	Policies func(ctx context.Context) (*policy.Set, error)
	// ChosenPolicy returns the policy a mission named, when that is not
	// PolicyInForce. It is enforced on top of the policies in force. A
	// policy that cannot be read stops every tool call of the mission.
	ChosenPolicy func(ctx context.Context, id string) (*policy.Set, error)
	// ApprovalTimeout is how long a person has to answer (default 10 min).
	ApprovalTimeout time.Duration
	// Actor answers approval waits when no person is named.
	Now func() time.Time
}

// PolicyInForce names the Guard policies in force on this computer.
const PolicyInForce = "local"

// Agent and team names missions use in Guard sessions and the kill switch.
const (
	AgentName = "kestiro-thread"
	TeamName  = "kestiro"
)

func (g *StandardGate) now() time.Time {
	if g.Now != nil {
		return g.Now()
	}
	return time.Now()
}

// Begin opens the Guard session that records the mission's decisions.
func (g *StandardGate) Begin(ctx context.Context, missionID, title string) error {
	if g.Recorder == nil {
		return autonomy.ErrNoRecorder
	}
	if _, err := g.Recorder.Session(ctx, missionID); err == nil {
		return nil
	}
	_, err := g.Recorder.StartSession(ctx, recorder.SessionStart{ID: missionID, Agent: AgentName, Team: TeamName, Source: "autonomy", Mode: "enforce"})
	return err
}

// End closes the session.
func (g *StandardGate) End(ctx context.Context, missionID string) {
	if g.Recorder != nil {
		_ = g.Recorder.EndSession(ctx, missionID)
	}
}

// Decide applies the automation level, the human gates and the Guard policy.
func (g *StandardGate) Decide(ctx context.Context, r GateRequest) (GateDecision, error) {
	cfg := autonomy.Config{}
	if g.Automation != nil {
		cfg = g.Automation(ctx)
	}
	lvl := r.Ceiling
	ar := autonomy.Router{Config: cfg, Recorder: autonomy.ChainRecorder{R: g.Recorder}, SessionID: r.MissionID}
	ad, err := ar.Route(ctx, autonomy.Request{Action: r.Tool.Action, Env: string(r.Env), Level: &lvl, Notes: r.Summary, AssetVerified: r.Verified})
	d := GateDecision{Outcome: ad.Outcome, Level: ad.Effective, Guard: policy.Allow, Reasons: ad.Reasons, Rule: "automation-level"}
	if ad.Outcome == autonomy.OutcomeNeedsApproval && len(ad.Gates) == 0 {
		d.Reasons = append([]string{"Most it can do here is " + ad.Effective.Label() + ": " + ad.Effective.Explain()}, d.Reasons...)
	}
	if err != nil {
		// Unrecorded decisions never run (Route already refused it).
		return d, nil
	}
	if g.Policies != nil {
		set, perr := g.Policies(ctx)
		if perr != nil {
			// A broken policy file fails closed.
			d.Outcome, d.Guard = autonomy.OutcomeRefused, policy.Deny
			d.Reasons = append(d.Reasons, "The Guard policy could not be read, so no tool runs until it is fixed.")
			return d, nil
		}
		if set != nil && len(set.Layers) > 0 {
			res := set.Evaluate(&policy.Facts{Agent: AgentName, Team: TeamName, Server: "kestiro", Tool: r.Tool.Name,
				Kind: policy.GuessKind(r.Tool.Name), Env: string(r.Env), Args: r.Args, Time: g.now()})
			d.Guard = res.Action
			if res.Deciding.RuleID != "" {
				d.Rule = res.Deciding.RuleID
			}
			switch res.Action {
			case policy.Deny, policy.Quarantine:
				d.Outcome = autonomy.OutcomeRefused
				d.Reasons = append(d.Reasons, "Your Guard policy does not allow this action.")
			case policy.RequireApproval:
				if d.Outcome.Runs() {
					d.Outcome = autonomy.OutcomeNeedsApproval
					d.Reasons = append(d.Reasons, "Your Guard policy asks for approval first.")
				}
			}
		}
	}
	g.applyChosen(ctx, r, &d)
	if d.Outcome == autonomy.OutcomeNeedsApproval && r.Tool.KeepsLimits && len(ad.Gates) == 0 && d.Guard != policy.RequireApproval {
		// The tool asks before each change it makes; asking for the call as
		// well would make a person answer twice for the same thing.
		d.Outcome = autonomy.OutcomeExecuteNotify
	}
	return d, nil
}

// applyChosen enforces the policy the mission chose on top of what was
// decided. It can only make the decision stricter.
func (g *StandardGate) applyChosen(ctx context.Context, r GateRequest, d *GateDecision) {
	id := r.Policy.ID
	if id == "" || id == PolicyInForce || d.Outcome == autonomy.OutcomeRefused {
		return
	}
	var set *policy.Set
	err := errors.New("it is not available here")
	if g.ChosenPolicy != nil {
		set, err = g.ChosenPolicy(ctx, id)
	}
	if err != nil || set == nil || len(set.Layers) == 0 {
		d.Outcome, d.Guard, d.Rule = autonomy.OutcomeRefused, policy.Deny, "chosen-policy"
		d.Reasons = append(d.Reasons, "The Guard policy "+id+" chosen for this work could not be read, so nothing runs until that is fixed.")
		return
	}
	// Kestiro's own tools say what they do, so a policy written for reading
	// and writing needs no list of their names.
	kind := policy.KindWrite
	if r.Tool.Action == autonomy.ActScan {
		kind = policy.KindRead
	}
	if spec, ok := set.ToolSpec(r.Tool.Name); ok && spec.Kind != "" {
		kind = spec.Kind
	}
	res := set.Evaluate(&policy.Facts{Agent: AgentName, Team: TeamName, Server: "kestiro", Tool: r.Tool.Name,
		Kind: kind, Env: string(r.Env), Args: r.Args, Time: g.now()})
	if res.Action.Strictness() <= d.Guard.Strictness() {
		return
	}
	d.Guard = res.Action
	if res.Deciding.RuleID != "" {
		d.Rule = res.Deciding.RuleID
	}
	switch res.Action {
	case policy.Deny, policy.Quarantine:
		d.Outcome = autonomy.OutcomeRefused
		d.Reasons = append(d.Reasons, "The Guard policy "+id+" chosen for this work does not allow this action.")
	case policy.RequireApproval:
		if d.Outcome.Runs() {
			d.Outcome = autonomy.OutcomeNeedsApproval
			d.Reasons = append(d.Reasons, "The Guard policy "+id+" chosen for this work asks for approval first.")
		}
	}
}

// RequestApproval stages the call.
func (g *StandardGate) RequestApproval(ctx context.Context, r GateRequest, d GateDecision) (string, time.Time, error) {
	if g.Approvals == nil {
		return "", time.Time{}, errors.New("approvals are not available")
	}
	timeout := g.ApprovalTimeout
	if timeout <= 0 {
		timeout = 10 * time.Minute
	}
	what := r.Tool.Verb
	if r.Summary != "" {
		what += ": " + r.Summary
	}
	rec, err := g.Approvals.Request(ctx, approvals.Request{
		Source: approvals.SourceAutonomy, Kind: "tool_call", What: redact.String(what), Target: redact.String(r.Target),
		Who: redact.String("Kestiro thread: " + r.Title), Undo: r.Tool.Undo, Digest: r.Digest(), Timeout: timeout,
		Data: map[string]any{"thread_id": r.MissionID, "tool": r.Tool.Name, "args": r.Args, "reasons": d.Reasons},
	})
	if err != nil {
		return "", time.Time{}, fmt.Errorf("ask for approval: %w", err)
	}
	return rec.ID, rec.ExpiresAt, nil
}

// WaitApproval waits for the answer; expiry denies.
func (g *StandardGate) WaitApproval(ctx context.Context, id string) (bool, bool, string, error) {
	for {
		rec, err := g.Approvals.Wait(ctx, id, 0)
		if err != nil {
			return false, false, "", err
		}
		switch rec.Status {
		case approvals.StatusApproved:
			return true, false, rec.DecidedBy, nil
		case approvals.StatusExpired:
			return false, true, "", nil
		case approvals.StatusPending:
			continue
		default:
			return false, false, rec.DecidedBy, nil
		}
	}
}

// Consume uses the approval for this exact call.
func (g *StandardGate) Consume(ctx context.Context, id string, r GateRequest) error {
	_, err := g.Approvals.Consume(ctx, id, r.Digest())
	return err
}

// Cancel withdraws a pending approval.
func (g *StandardGate) Cancel(ctx context.Context, id, reason string) {
	if g.Approvals != nil && id != "" {
		_, _ = g.Approvals.Cancel(ctx, id, "kestiro", reason)
	}
}

// RecordCall writes the finished call into the mission's Guard session.
func (g *StandardGate) RecordCall(ctx context.Context, missionID string, c ToolCall) {
	if g.Recorder == nil {
		return
	}
	args, _ := json.Marshal(c.Args)
	out := map[string]any{"state": c.State, "summary": c.Summary}
	if c.given != "" {
		out["output"] = c.given
	}
	if c.Error != "" {
		out["error"] = c.Error
	}
	res, _ := json.Marshal(out)
	reason := strings.Join(c.Reasons, " ")
	_, _ = g.Recorder.Append(ctx, recorder.Record{SessionID: missionID, Kind: recorder.KindCall, Server: "kestiro", Tool: c.Tool,
		Args: args, Result: res, Decision: c.GuardDecision, RuleID: c.Rule, Reason: reason, LatencyUS: c.DurationMS * 1000})
}
