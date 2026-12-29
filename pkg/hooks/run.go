// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package hooks

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/agents"
	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/guard"
	"github.com/codefreex/kestiro/pkg/guard/engine"
	"github.com/codefreex/kestiro/pkg/guard/killswitch"
	"github.com/codefreex/kestiro/pkg/guard/policy"
	"github.com/codefreex/kestiro/pkg/guard/recorder"
	"github.com/codefreex/kestiro/pkg/guard/watch"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/store"
)

const tsFormat = "2006-01-02T15:04:05.000000000Z"

func init() {
	// Maps an agent's own session (Claude Code session id, Cursor
	// conversation id ...) to the recorded Guard session, so one replay
	// shows the whole agent session.
	store.Register("guard_hooks", 1, `
CREATE TABLE guard_hook_sessions(
	agent         TEXT NOT NULL,
	agent_session TEXT NOT NULL,
	session_id    TEXT NOT NULL,
	started_at    TEXT NOT NULL,
	last_seen     TEXT NOT NULL,
	calls         INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY(agent, agent_session)
);
CREATE INDEX guard_hook_sessions_seen ON guard_hook_sessions(agent, last_seen);`)
}

// PolicyFile is an optional extra policy for coding agents, next to the
// gateway's policy. Like every policy it only enforces when signed, and it
// can only make decisions stricter than the built-in starter.
const PolicyFile = "hooks.yaml"

// MaxInput is the largest hook input Kestiro reads (16 MB). Larger input is
// refused rather than checked in part.
const MaxInput = 16 << 20

// Runner answers one hook call.
type Runner struct {
	Dir Dir
	// OpenDB opens the Kestiro database.
	OpenDB func(ctx context.Context) (*store.DB, error)
	// Paths are Guard's files (default guard.DefaultPaths with the policy
	// files replaced by the coding-agent ones).
	Paths *guard.Paths
	// Home is the user's home folder (for ~ in paths).
	Home string
	// KestiroHome is ~/.kestiro.
	KestiroHome string
	Now         func() time.Time
	// Cloud connects this computer's hooks to Kestiro Cloud.
	Cloud Cloud
	// Files keeps what actions change, so they can be undone.
	Files Files
	// Limit is how long the agent waits for its hook, as its command says
	// (default oldHookTimeout).
	Limit time.Duration
}

// Cloud is what hooks need of a linked computer. Nil functions mean that
// the computer is not linked.
type Cloud struct {
	// Before makes stops from Kestiro Cloud count for this action. An error
	// (no connection) leaves the stops known here in force.
	Before func(ctx context.Context, db *store.DB, ks *killswitch.Switch) error
	// Wait is how long a held action may wait for an answer from Kestiro
	// Cloud or a phone; 0 when nobody can answer from elsewhere now.
	Wait func(ctx context.Context, db *store.DB) time.Duration
	// Reached reports whether Kestiro Cloud has a held action. Without a
	// connection it never does, and the agent asks at its computer after
	// reachTime instead of waiting for an answer nobody can give.
	Reached func(ctx context.Context, db *store.DB, approvalID string) bool
}

// reachTime is how long a held action may take to arrive in Kestiro Cloud.
// It covers the start of the background program.
const reachTime = 8 * time.Second

// Outcome is what happened, for tests and logs.
type Outcome struct {
	Action     Action          `json:"action"`
	Facts      Facts           `json:"facts"`
	Decision   engine.Decision `json:"decision"`
	Verdict    Verdict         `json:"verdict"`
	Status     string          `json:"status"`
	ApprovalID string          `json:"approval_id,omitempty"`
	SessionID  string          `json:"session_id,omitempty"`
	Seq        int64           `json:"seq,omitempty"`
	// FailSafe is set when Guard itself failed and the fail mode decided.
	FailSafe bool          `json:"fail_safe,omitempty"`
	Elapsed  time.Duration `json:"elapsed_ns"`
}

// Statuses recorded for hook calls.
const (
	HookAllowed  = "allowed"
	HookDenied   = "denied"
	HookAsked    = "asked_in_agent"
	HookPending  = "pending_approval"
	HookApproved = "approved"
	HookPaused   = "paused"
	HookFailSafe = "guard_unavailable"
	HookRecorded = "result_recorded"
)

func (r *Runner) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// Run handles one hook call: it reads the agent's JSON, asks the Guard
// engine, records the decision in the session's hash chain and answers in
// the agent's format.
func (r *Runner) Run(ctx context.Context, agentID string, in []byte) (resp Response, out Outcome) {
	start := time.Now()
	defer func() { out.Elapsed = time.Since(start) }()
	ad := Adapters()[agentID]
	if ad == nil || ad.Support == SupportNone {
		AddAlert(r.Dir, Alert{At: r.now(), Agent: agentID, Kind: "unknown_agent", Outcome: "allowed",
			Message: "A hook ran for an agent Kestiro does not handle; reinstall the hooks."})
		out.Status, out.Verdict = HookFailSafe, Verdict{Decision: Allow}
		return Response{}, out
	}
	if len(in) > MaxInput {
		// Input cut off at the limit cannot be read, and letting unreadable
		// input through would let padding hide any command. Refuse it.
		AddAlert(r.Dir, Alert{At: r.now(), Agent: agentID, Kind: "input_too_large", Outcome: "blocked",
			Message: fmt.Sprintf("%s sent an action of more than %d MB, which Kestiro does not check, so it was stopped.", agents.Name(agentID), MaxInput>>20)})
		out.Status, out.FailSafe = HookFailSafe, true
		out.Verdict = Verdict{Decision: Deny, Reason: "Kestiro Guard stopped this action because it is too large to check. Split it into smaller steps."}
		return ad.Respond(out.Verdict, Action{Agent: agentID}), out
	}
	// A crash anywhere below must still answer in the agent's format: an
	// uncaught panic exits with code 2, which some agents read as "block"
	// and others ignore.
	act := Action{Agent: agentID}
	defer func() {
		if p := recover(); p != nil {
			resp, out = r.failSafe(ad, act, out, fmt.Errorf("internal error: %v", p))
		}
	}()
	if after, ok, err := readAfter(ad, in); ok {
		if err == nil {
			out, err = r.finish(ctx, after)
		}
		if err != nil {
			AddAlert(r.Dir, Alert{At: r.now(), Agent: agentID, Kind: "result_not_recorded", Outcome: "the action itself was checked before it ran",
				Message: "What an action returned could not be recorded: " + redact.String(err.Error())})
			out.Status = HookFailSafe
		}
		out.Verdict = Verdict{Decision: Allow}
		return Response{}, out
	}
	act, err := ad.Parse(in)
	if err != nil {
		AddAlert(r.Dir, Alert{At: r.now(), Agent: agentID, Kind: "bad_input", Outcome: "allowed",
			Message: "Kestiro could not read what " + agents.Name(agentID) + " sent (" + err.Error() + "). The agent may have changed its hook format."})
		out.Status, out.Verdict, out.FailSafe = HookFailSafe, Verdict{Decision: Allow}, true
		act = Action{Agent: agentID}
		return ad.Respond(out.Verdict, act), out
	}
	out.Action = act
	st, err := LoadState(r.Dir)
	if err != nil {
		// The defaults would mean monitor mode, so damaging the state file
		// would switch blocking off. Without readable settings the starter
		// rules are enforced instead (fail closed), and a person is told.
		AddAlert(r.Dir, Alert{At: r.now(), Agent: agentID, Kind: "state_unreadable", Outcome: "enforcing",
			Message: err.Error() + " The built-in rules are enforced until the file is fixed (kestiro guard hooks mode)."})
		st = &State{Mode: policy.Enforce}
		st.fill()
	}
	out.Facts = FindFacts(act, FactOptions{Home: r.Home, KestiroHome: r.KestiroHome, ProtectedBranches: st.ProtectedBranches,
		DeleteThreshold: st.DeleteThreshold, HookFiles: st.HookFiles()})
	rt, err := r.runtime(ctx, st)
	if err != nil {
		return r.failSafe(ad, act, out, err)
	}
	sess, err := r.session(ctx, rt, act)
	if err != nil {
		return r.failSafe(ad, act, out, err)
	}
	out.SessionID = sess
	if r.Cloud.Before != nil {
		// Without a connection the stops known here still count, and
		// kestiro cloud status shows the problem.
		_ = r.Cloud.Before(ctx, rt.DB, rt.Kill)
	}
	now := r.now()
	call := act.Call(sess, out.Facts, now)

	if st.Paused(now) {
		if e, stopped := rt.Kill.Stopped(call.AgentID, call.TeamID); stopped {
			out.Decision = engine.Decision{Action: policy.Deny, WouldBe: policy.Deny, Enforced: true, Step: engine.StepKillSwitch,
				RuleID: engine.RuleKillSwitch, Layer: "built-in", Reason: e.Message()}
			out.Verdict, out.Status = Verdict{Decision: Deny, Reason: e.Message()}, HookDenied
		} else {
			reason := "Guard hooks are paused until " + st.PausedUntil.Local().Format("15:04") + " (" + st.PauseReason + "); nothing was checked."
			out.Decision = engine.Decision{Action: policy.Allow, WouldBe: policy.Allow, Layer: "built-in", RuleID: "hooks-paused", Reason: reason}
			out.Verdict, out.Status = Verdict{Decision: Allow}, HookPaused
		}
		r.record(ctx, rt, act, call, &out)
		return ad.Respond(out.Verdict, act), out
	}

	d := rt.Engine.Decide(call)
	out.Decision = d
	switch d.Action {
	case policy.Allow:
		rt.Limiter.ObserveDecision(call, d, call.Time)
		out.Verdict, out.Status = Verdict{Decision: Allow}, HookAllowed
	case policy.Deny:
		out.Verdict, out.Status = Verdict{Decision: Deny, Reason: d.Reason}, HookDenied
	default: // require_approval, quarantine: hold
		var wait time.Duration
		if r.Cloud.Wait != nil {
			// The whole hook stays inside the time its agent gives it.
			if limit := ad.waitLimit(st, r.Limit); limit > 0 {
				wait = min(r.Cloud.Wait(ctx, rt.DB), limit-answerMargin-time.Since(start))
			}
		}
		r.hold(ctx, rt, ad, act, call, wait, &out)
	}
	if out.Decision.Action == policy.Allow {
		rt.Engine.Ran(call, &out.Decision)
	} else {
		// When the agent asks its user, the report after the action tells
		// whether it ran (see finish).
		rt.Engine.Refused(call, &out.Decision)
	}
	r.record(ctx, rt, act, call, &out)
	return ad.Respond(out.Verdict, act), out
}

// answerMargin is what a waiting hook leaves of the agent's time limit for
// starting, recording and answering.
const answerMargin = 5 * time.Second

// hold decides what a held action does: a matching approved ticket lets it
// run once. When somebody can answer in Kestiro Cloud or on a phone, the
// action waits for that first. Then agents that can ask the person do so in
// their own prompt; others get a Kestiro approval ticket and are refused
// until it is approved.
func (r *Runner) hold(ctx context.Context, rt *hookRuntime, ad *Adapter, act Action, call *engine.Call, wait time.Duration, out *Outcome) {
	d := out.Decision
	// Moving money needs a confirmed person: a passkey, a passphrase or a
	// trusted phone (GAP-077). The agent's own prompt is not proof of one,
	// because the agent's process shows it and reads the answer.
	gate := d.Money != nil
	canAsk := ad.CanAsk(act) && !gate
	recs, err := rt.Approvals.List(ctx, approvals.Filter{Source: approvals.SourceGuard, Limit: 200})
	if err != nil {
		out.Verdict, out.Status = Verdict{Decision: Deny, Reason: d.Reason + " Kestiro could not check for an approval, so it was refused."}, HookDenied
		return
	}
	var pending *approvals.Record
	for i := range recs {
		rec := recs[i]
		if rec.Digest != d.Digest {
			continue
		}
		if rec.Status == approvals.StatusApproved && rec.ConsumedAt == nil {
			if got, err := rt.Approvals.Consume(ctx, rec.ID, d.Digest); err == nil {
				out.Decision.Action = policy.Allow
				out.Decision.RuleID = engine.RuleApproved + ":" + d.RuleID
				out.Decision.Reason = "Approved by " + got.DecidedBy + "."
				out.ApprovalID = got.ID
				out.Verdict, out.Status = Verdict{Decision: Allow, Reason: out.Decision.Reason, Approved: true}, HookApproved
				rt.Limiter.ObserveDecision(call, d, call.Time)
				return
			}
		}
		if rec.Status == approvals.StatusPending && pending == nil {
			pending = &recs[i]
		}
	}
	ask := func() {
		out.Verdict = Verdict{Decision: Ask, Reason: "Kestiro Guard: " + strings.TrimSuffix(d.Reason, ".") + ". Allow it only if you expected this."}
		out.Status = HookAsked
	}
	if canAsk && wait < time.Second {
		ask()
		return
	}
	rec := pending
	if rec == nil {
		spec := d.Approval
		if spec == nil {
			spec = &policy.ApprovalSpec{Timeout: policy.DefaultApprovalTimeout, OnTimeout: policy.Deny}
		}
		data := map[string]any{"rule_id": d.RuleID, "reason": d.Reason, "session_id": call.SessionID, "tool": call.Tool, "agent_tool": act.AgentTool}
		timeout := spec.Timeout
		if canAsk {
			// Whoever sees the request elsewhere must know how long it can be
			// answered there. Should this hook be ended early, the request
			// does not stay open.
			data["answer_by"] = time.Now().Add(wait).UTC().Format(time.RFC3339)
			data["then"] = approvals.ThenAsksHere
			timeout = min(timeout, wait+answerMargin)
		}
		brief := describe(act, call, d)
		brief.Into(data)
		created, err := rt.Approvals.Request(ctx, approvals.Request{
			Source: approvals.SourceGuard, Kind: "tool_call", What: brief.What, Target: agents.Name(act.Agent),
			Who: act.Agent, Approvers: spec.Approvers, Gate: gate, Digest: d.Digest, Timeout: timeout, Data: data,
		})
		if err != nil {
			out.Verdict, out.Status = Verdict{Decision: Deny, Reason: d.Reason + " The approval request could not be created, so it was refused."}, HookDenied
			return
		}
		rec = &created
	}
	out.ApprovalID = rec.ID
	if wait >= time.Second && r.answered(ctx, rt, call, rec, wait, out) {
		return
	}
	if canAsk {
		// The person at the computer answers now, so the request is closed
		// everywhere else. An answer that came in just before counts.
		why := "Nobody answered in time"
		if r.Cloud.Reached != nil && !r.Cloud.Reached(ctx, rt.DB, rec.ID) {
			why = "Kestiro Cloud could not be reached"
		}
		if _, err := rt.Approvals.Cancel(ctx, rec.ID, "kestiro", why+", so "+agents.Name(act.Agent)+" asks at the computer."); err == nil {
			ask()
			return
		}
		if r.answered(ctx, rt, call, rec, time.Millisecond, out) {
			return
		}
		out.Verdict, out.Status = Verdict{Decision: Deny, Reason: d.Reason + " Kestiro could not read the answer, so it was refused."}, HookDenied
		return
	}
	out.Verdict = Verdict{Decision: Deny, Reason: fmt.Sprintf("%s Kestiro is holding it for approval (ticket %s). To allow it, run this in your own terminal: kestiro guard approvals approve %s. Then ask the agent to try again. Nobody answering by %s means no.",
		strings.TrimSuffix(d.Reason, ".")+".", rec.ID, rec.ID, rec.ExpiresAt.Local().Format("15:04"))}
	out.Status = HookPending
}

// stopEvery is how often a held action looks for a stop. A stop has to end the
// wait in under a second, also on a slow computer.
const stopEvery = 150 * time.Millisecond

// answered waits for an answer to rec and applies it. It returns false when
// nobody answered in time, or when the request did not reach anybody.
func (r *Runner) answered(ctx context.Context, rt *hookRuntime, call *engine.Call, rec *approvals.Record, wait time.Duration, out *Outcome) bool {
	end, reachBy := time.Now().Add(wait), time.Now().Add(reachTime)
	reached := r.Cloud.Reached == nil
	for {
		// A stop ends the wait at once.
		rt.Kill.Poll(ctx)
		if e, stopped := rt.Kill.Stopped(call.AgentID, call.TeamID); stopped {
			out.Decision = engine.Decision{Action: policy.Deny, WouldBe: policy.Deny, Enforced: true, Step: engine.StepKillSwitch,
				RuleID: engine.RuleKillSwitch, Layer: "built-in", Reason: e.Message(), Digest: out.Decision.Digest}
			out.Verdict, out.Status = Verdict{Decision: Deny, Reason: e.Message()}, HookDenied
			return true
		}
		got, err := rt.Approvals.Wait(ctx, rec.ID, max(min(time.Until(end), stopEvery), time.Millisecond))
		if err != nil {
			return false
		}
		switch got.Status {
		case approvals.StatusPending:
			if !reached && time.Now().After(reachBy) {
				if reached = r.Cloud.Reached(ctx, rt.DB, rec.ID); !reached {
					return false
				}
			}
			if time.Now().Before(end) {
				continue
			}
			return false
		case approvals.StatusApproved:
			// A stop that arrived with the answer wins.
			rt.Kill.Poll(ctx)
			if _, stopped := rt.Kill.Stopped(call.AgentID, call.TeamID); stopped {
				continue
			}
			used, err := rt.Approvals.Consume(ctx, rec.ID, out.Decision.Digest)
			if err != nil {
				out.Verdict, out.Status = Verdict{Decision: Deny, Reason: "The approval could not be used (" + err.Error() + "), so the action was refused."}, HookDenied
				return true
			}
			out.Decision.Action = policy.Allow
			out.Decision.RuleID = engine.RuleApproved + ":" + out.Decision.RuleID
			out.Decision.Reason = "Approved by " + used.DecidedBy + "."
			out.Verdict, out.Status = Verdict{Decision: Allow, Reason: out.Decision.Reason, Approved: true}, HookApproved
			rt.Limiter.ObserveDecision(call, out.Decision, call.Time)
			return true
		}
		why := "Nobody answered in time"
		if got.Status == approvals.StatusDenied {
			why = "Denied by " + got.DecidedBy
			if got.Reason != "" {
				why += ": " + strings.TrimSuffix(got.Reason, ".")
			}
		}
		out.Decision.Action = policy.Deny
		out.Verdict, out.Status = Verdict{Decision: Deny, Reason: why + ". " + out.Decision.Reason}, HookDenied
		return true
	}
}

// describe says what the action does; how much money it moves is part of
// it. What the title does not show is named and kept with the request.
func describe(a Action, call *engine.Call, d engine.Decision) approvals.Brief {
	args := map[string]any{}
	for k, v := range call.Args {
		if k != "kestiro" {
			args[k] = v
		}
	}
	b := approvals.Brief{What: describeAction(a)}
	switch a.Kind {
	case KindShell:
		b = approvals.BriefText("Run the command: ", "command", a.Command, 200)
	case KindRead:
		b = approvals.BriefText("Read the file ", "path", a.Path, 400)
	case KindFetch:
		b = approvals.BriefText("Fetch ", "address", a.URL, 200)
	case KindWrite:
		b = approvals.BriefText("Change the file ", "path", a.Path, 400)
		if len(args) > 0 {
			b.LeftOut, b.Whole = "what it writes", approvals.WholeArgs(args)
		}
	default:
		if d.Money == nil {
			b = approvals.BriefArgs(b.What, args)
		} else if len(args) > 0 {
			b.LeftOut, b.Whole = "the other values it is called with", approvals.WholeArgs(args)
		}
	}
	if d.Money == nil {
		return b
	}
	b.What += ", moving " + d.Money.Text()
	if d.Money.Customer != "" {
		b.What += " for customer " + d.Money.Customer
	}
	return b
}

func describeAction(a Action) string {
	cut := func(s string) string {
		if len(s) > 200 {
			return s[:200] + "..."
		}
		return s
	}
	switch a.Kind {
	case KindShell:
		return "Run the command: " + cut(a.Command)
	case KindRead:
		return "Read the file " + cut(a.Path)
	case KindWrite:
		return "Change the file " + cut(a.Path)
	case KindFetch:
		return "Fetch " + cut(a.URL)
	case KindMCP:
		return "Call " + a.MCPTool + " on " + a.Server
	}
	return "Use the tool " + a.AgentTool
}

// failSafe applies the fail mode when Guard itself cannot decide: refuse
// destructive actions, let reads through, and raise an alert either way.
func (r *Runner) failSafe(ad *Adapter, act Action, out Outcome, cause error) (Response, Outcome) {
	out.FailSafe, out.Status = true, HookFailSafe
	outcome := "allowed"
	if r.refusesAll() {
		outcome = "blocked"
		out.Verdict = Verdict{Decision: Deny, Reason: "Kestiro Guard could not check this action, and it is set to refuse everything then. A person can run kestiro guard hooks status to see what is wrong."}
	} else if act.Destructive(out.Facts) {
		outcome = "blocked"
		out.Verdict = Verdict{Decision: Deny, Reason: "Kestiro Guard could not check this action, so it was stopped to be safe. Reads still work. Run kestiro guard hooks status to see what is wrong."}
	} else {
		out.Verdict = Verdict{Decision: Allow}
	}
	AddAlert(r.Dir, Alert{At: r.now(), Agent: act.Agent, Kind: "engine_error", Outcome: outcome,
		Message: "Guard could not check " + describeAction(act) + ": " + cause.Error()})
	return ad.Respond(out.Verdict, act), out
}

// hookRuntime is the part of Guard a hook call needs: the kill switch,
// the engine with the coding-agent policy, approvals and the recorder. It
// is lighter than guard.Open (no MCP pins: hook calls carry no tool
// definitions, and no background watchers: the process answers one call).
type hookRuntime struct {
	DB        *store.DB
	Kill      *killswitch.Switch
	Recorder  *recorder.Recorder
	Approvals *approvals.Service
	Limiter   *engine.Limiter
	Engine    *engine.Engine
	Set       *policy.Set
}

// StartSession begins a recorded session for an agent.
func (h *hookRuntime) StartSession(ctx context.Context, agent, team, source string) (recorder.Session, error) {
	var sha []string
	for _, l := range h.Set.Layers {
		sha = append(sha, l.SHA256[:12])
	}
	return h.Recorder.StartSession(ctx, recorder.SessionStart{Agent: agent, Team: team, Source: source,
		PolicySHA: strings.Join(sha, "/"), Mode: string(h.Set.Mode())})
}

// runtime opens Guard with the coding-agent policy layers: the built-in
// starter plus the optional signed hooks.yaml and hooks-central.yaml.
func (r *Runner) runtime(ctx context.Context, st *State) (*hookRuntime, error) {
	if r.OpenDB == nil {
		return nil, errors.New("no database")
	}
	db, err := r.OpenDB(ctx)
	if err != nil {
		return nil, fmt.Errorf("open the Kestiro database: %w", err)
	}
	p, err := r.paths()
	if err != nil {
		return nil, err
	}
	ks, err := killswitch.Open(ctx, db, killswitch.Options{SignalPath: p.KillSignal})
	if err != nil {
		return nil, err
	}
	set, err := r.policies(st, p)
	if err != nil {
		return nil, err
	}
	// Each call is a process of its own, so counters of limits are kept in
	// the database; without a limit nothing is written.
	lim := engine.NewLimiter()
	if set.HasLimits() {
		lim = engine.NewSharedLimiter(engine.NewStoreLedger(db))
	}
	rt := &hookRuntime{DB: db, Kill: ks, Recorder: recorder.New(db), Approvals: approvals.New(db, approvals.Options{}),
		Limiter: lim, Set: set, Engine: &engine.Engine{Policy: set, Kill: ks, Limits: lim}}
	if watch.Wanted(set) {
		rt.Engine.Watchers = []engine.Watcher{watch.New(db)}
	}
	return rt, nil
}

// policies are the layers for coding agents: the built-in starter and the
// optional files.
func (r *Runner) policies(st *State, p guard.Paths) (*policy.Set, error) {
	starter, err := CompileStarter(st.Mode, st.DeleteThreshold)
	if err != nil {
		return nil, fmt.Errorf("built-in coding-agent policy: %w", err)
	}
	layers := []*policy.Compiled{starter}
	if exists(p.Policy) || exists(p.Central) || exists(p.CentralDir) {
		extra, err := loadExtra(p)
		if err != nil {
			// A broken hooks.yaml must not switch the starter rules off.
			AddAlert(r.Dir, Alert{At: r.now(), Kind: "policy_error", Outcome: "starter rules only",
				Message: "The coding-agent policy has problems, so only the built-in rules apply: " + err.Error()})
		} else {
			layers = append(layers, extra...)
		}
	}
	return policy.NewSet(layers...), nil
}

func loadExtra(p guard.Paths) ([]*policy.Compiled, error) {
	trusted, err := guard.TrustedKeys(p.KeysDir)
	if err != nil {
		return nil, err
	}
	set, _, err := guard.LoadPolicies(p, trusted)
	if err != nil {
		return nil, err
	}
	return set.Layers, nil
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

func (r *Runner) paths() (guard.Paths, error) {
	var p guard.Paths
	if r.Paths != nil {
		p = *r.Paths
	} else {
		var err error
		if p, err = guard.DefaultPaths(); err != nil {
			return p, err
		}
	}
	return HookPolicyPaths(p), nil
}

// HookPolicyPaths points Guard's policy files at the coding-agent ones
// (hooks.yaml and hooks-central.yaml), keeping the kill switch and keys.
func HookPolicyPaths(p guard.Paths) guard.Paths {
	p.Policy = filepath.Join(p.Dir, PolicyFile)
	p.PolicySig = guard.SigPath(p.Policy)
	p.Central = filepath.Join(p.Dir, "hooks-central.yaml")
	p.CentralSig = guard.SigPath(p.Central)
	return p
}

// session finds or starts the recorded session for the agent's session.
func (r *Runner) session(ctx context.Context, rt *hookRuntime, a Action) (string, error) {
	key := a.Session
	if key == "" {
		key = "cwd:" + a.CWD + "@" + r.now().Format("2006-01-02")
	}
	nowT := r.now().UTC()
	now := nowT.Format(tsFormat)
	var id, seen string
	err := rt.DB.QueryRowContext(ctx, `SELECT session_id, last_seen FROM guard_hook_sessions WHERE agent=? AND agent_session=?`,
		a.Agent, key).Scan(&id, &seen)
	if err == nil {
		// The heartbeat is refreshed at most every 30 seconds, which keeps
		// a write off the hot path of most calls.
		if t, perr := time.Parse(time.RFC3339Nano, seen); perr != nil || nowT.Sub(t) > 30*time.Second {
			if _, err := rt.DB.ExecContext(ctx, `UPDATE guard_hook_sessions SET last_seen=?, calls=calls+1 WHERE agent=? AND agent_session=?`,
				now, a.Agent, key); err != nil {
				return "", fmt.Errorf("update the session: %w", err)
			}
		}
		return id, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("find the session: %w", err)
	}
	if err := r.forgetCalls(ctx, rt.DB); err != nil {
		return "", err
	}
	s, err := rt.StartSession(ctx, a.Agent, Team, "hooks")
	if err != nil {
		return "", err
	}
	if _, err := rt.DB.ExecContext(ctx, `INSERT INTO guard_hook_sessions(agent,agent_session,session_id,started_at,last_seen,calls)
		VALUES(?,?,?,?,?,1) ON CONFLICT(agent,agent_session) DO NOTHING`, a.Agent, key, s.ID, now, now); err != nil {
		return "", fmt.Errorf("save the session: %w", err)
	}
	// Another hook process may have won the race; use its session.
	if err := rt.DB.QueryRowContext(ctx, `SELECT session_id FROM guard_hook_sessions WHERE agent=? AND agent_session=?`, a.Agent, key).Scan(&id); err != nil {
		return "", fmt.Errorf("find the session: %w", err)
	}
	if id != s.ID {
		_ = rt.Recorder.EndSession(ctx, s.ID)
	}
	return id, nil
}

// record appends the decision to the session's hash chain. A failure to
// record raises an alert; the decision stands.
func (r *Runner) record(ctx context.Context, rt *hookRuntime, a Action, c *engine.Call, out *Outcome) {
	args, _ := json.Marshal(map[string]any{"agent_tool": a.AgentTool, "event": a.Event, "input": json.RawMessage(nonEmpty(c.RawArgs)),
		"command": a.Command, "path": a.Path, "url": a.URL, "facts": out.Facts})
	data, _ := json.Marshal(map[string]any{"status": out.Status, "step": out.Decision.Step, "layer": out.Decision.Layer,
		"kind": out.Decision.Kind, "approval_id": out.ApprovalID, "agent": a.Agent, "verdict": out.Verdict.Decision, "signals": out.Decision.Signals,
		"notices": out.Decision.Notices})
	reason := out.Verdict.Reason
	if reason == "" {
		reason = out.Decision.Reason
	}
	rec, err := rt.Recorder.Append(ctx, recorder.Record{SessionID: c.SessionID, Kind: recorder.KindCall, Time: c.Time,
		Server: c.Server, Tool: c.Tool, Args: args, Decision: string(out.Decision.Action), WouldBe: string(out.Decision.WouldBe),
		RuleID: out.Decision.RuleID, Reason: reason, LatencyUS: out.Decision.Latency.Microseconds(), Data: data})
	if err != nil {
		AddAlert(r.Dir, Alert{At: r.now(), Agent: a.Agent, Kind: "record_failed", Message: "A decision could not be recorded: " + redact.String(err.Error())})
		return
	}
	out.Seq = rec.Seq
	if out.Verdict.Decision == Deny {
		return // nothing will run, so nothing will be reported
	}
	if err := r.remember(ctx, rt, a, c.SessionID, rec.Seq); err != nil {
		AddAlert(r.Dir, Alert{At: r.now(), Agent: a.Agent, Kind: "record_failed", Message: redact.String(err.Error())})
	}
	r.keepFiles(ctx, rt.DB, a, c.SessionID, rec.Seq)
}

func nonEmpty(b []byte) []byte {
	if len(b) == 0 || !json.Valid(b) {
		return []byte("null")
	}
	return b
}

// LastCalls returns the time of each agent's last hook call.
func LastCalls(ctx context.Context, db *store.DB) (map[string]time.Time, error) {
	rows, err := db.QueryContext(ctx, `SELECT agent, MAX(last_seen) FROM guard_hook_sessions GROUP BY agent`)
	if err != nil {
		return nil, fmt.Errorf("read hook sessions: %w", err)
	}
	defer rows.Close()
	out := map[string]time.Time{}
	for rows.Next() {
		var a, t string
		if err := rows.Scan(&a, &t); err != nil {
			return nil, err
		}
		if tt, err := time.Parse(time.RFC3339Nano, t); err == nil {
			out[a] = tt
		}
	}
	return out, rows.Err()
}
