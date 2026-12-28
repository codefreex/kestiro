// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/guard/policy"
	"github.com/codefreex/kestiro/pkg/guard/recorder"
	"github.com/codefreex/kestiro/pkg/redact"
)

// DefaultApprovalWait is how long Handle keeps a held call open waiting for
// an answer before it returns a pending result (GAP-057). Most agent
// frameworks time tool calls out after 30 to 60 seconds.
const DefaultApprovalWait = 30 * time.Second

// Outcome statuses returned to the agent.
const (
	StatusOK       = "ok"
	StatusDenied   = "denied"
	StatusPending  = "pending_approval"
	StatusWithheld = "withheld"
	StatusError    = "error"
)

// Approver is the approval service (approvals.Service implements it).
type Approver interface {
	Request(ctx context.Context, r approvals.Request) (approvals.Record, error)
	Wait(ctx context.Context, id string, max time.Duration) (approvals.Record, error)
	Consume(ctx context.Context, id, digest string) (approvals.Record, error)
	Get(ctx context.Context, id string) (approvals.Record, error)
}

// Recorder appends to a session's hash chain (recorder.Recorder).
type Recorder interface {
	Append(ctx context.Context, rec recorder.Record) (recorder.Record, error)
}

// Observer is told about calls that ran (the Limiter).
type Observer interface {
	Observe(c *Call, m *Money, now time.Time)
}

// Admitter is implemented by a limiter that other programs share: it counts
// a call at the moment it may run, and refuses it when a call elsewhere took
// the last place since Decide looked (*Limiter).
type Admitter interface {
	AdmitDecision(c *Call, d Decision, now time.Time) LimitResult
	ObserveDecision(c *Call, d Decision, now time.Time)
	Used(agent string, u Usage, now time.Time)
}

// Usage is what a model really used for one call.
type Usage struct {
	Model   string  `json:"model"`
	Tokens  int64   `json:"tokens"`
	CostUSD float64 `json:"cost_usd"`
	// Guessed says that no price is set for the model and CostUSD is a
	// deliberately high guess, so that a spending limit still holds.
	Guessed bool `json:"guessed,omitempty"`
}

// Forward runs the real tool and returns its result.
type Forward func(ctx context.Context, c *Call) ([]byte, error)

// Event is emitted for alerts and the console.
type Event struct {
	Type     string    `json:"type"` // blocked, approval_requested, withheld, noticed, error
	Call     *Call     `json:"-"`
	Decision Decision  `json:"decision"`
	Approval string    `json:"approval_id,omitempty"`
	At       time.Time `json:"at"`
}

// Pipeline runs all ten steps for a call.
type Pipeline struct {
	Engine    *Engine
	Approvals Approver
	Recorder  Recorder
	Limiter   Observer
	// ResultCheck, when set, looks again at results the rules let through.
	ResultCheck ResultChecker
	// Measure, when set, reads what a model used from a result, so spending
	// and token limits count real use instead of what a caller says.
	Measure func(c *Call, result []byte) (Usage, bool)
	// ApprovalWait: how long to hold a call open for an answer. 0 uses
	// DefaultApprovalWait; negative returns the pending result at once.
	ApprovalWait time.Duration
	OnEvent      func(Event)

	// agentLocks serialize the limit check and the counting of one agent's
	// calls, so parallel calls cannot all pass a cap that only one fits
	// under (for example ten refunds checked at once against a $200 cap).
	agentLocks sync.Map // agent id -> *sync.Mutex
}

// lockAgent takes the agent's limit lock and returns an idempotent unlock.
func (p *Pipeline) lockAgent(agent string) func() {
	if agent == "" {
		agent = "unknown"
	}
	v, _ := p.agentLocks.LoadOrStore(agent, &sync.Mutex{})
	mu := v.(*sync.Mutex)
	mu.Lock()
	var once sync.Once
	return func() { once.Do(mu.Unlock) }
}

// Outcome is what the gateway returns to the agent, plus what happened.
type Outcome struct {
	Status   string          `json:"status"`
	Decision Decision        `json:"decision"`
	Result   *ResultDecision `json:"result,omitempty"`
	// Output is the tool result (possibly masked) or the placeholder.
	Output json.RawMessage `json:"output,omitempty"`
	// ApprovalID is the ticket to retry with once someone approves.
	ApprovalID string        `json:"approval_id,omitempty"`
	RetryAfter time.Duration `json:"retry_after_ns,omitempty"`
	// UserMessage is safe to show to the agent and the person.
	UserMessage string `json:"user_message"`
	Seq         int64  `json:"seq,omitempty"`
	// Usage is the model use read from the result.
	Usage *Usage `json:"usage,omitempty"`
}

// PendingResult is the structured result a held call returns to the agent
// (GAP-057, proposed GRD-025).
type PendingResult struct {
	Status      string `json:"status"`
	TicketID    string `json:"ticket_id"`
	RetryAfter  int    `json:"retry_after"` // seconds
	UserMessage string `json:"user_message"`
}

// AgentResult is the JSON the gateway can hand back to the agent for any
// outcome that is not a normal tool result.
func (o Outcome) AgentResult() json.RawMessage {
	switch o.Status {
	case StatusOK, StatusWithheld:
		return o.Output
	case StatusPending:
		b, _ := json.Marshal(PendingResult{Status: StatusPending, TicketID: o.ApprovalID,
			RetryAfter: int(o.RetryAfter / time.Second), UserMessage: o.UserMessage})
		return b
	}
	b, _ := json.Marshal(map[string]string{"status": o.Status, "user_message": o.UserMessage})
	return b
}

func (p *Pipeline) emit(typ string, c *Call, d Decision, approval string) {
	if p.OnEvent != nil {
		p.OnEvent(Event{Type: typ, Call: c, Decision: d, Approval: approval, At: time.Now()})
	}
}

// Handle runs a call through the pipeline: decide, wait for approval or
// refuse, forward, scan the result, record. The returned error is only for
// failures of Kestiro itself (for example the record could not be written);
// refusals are normal outcomes.
func (p *Pipeline) Handle(ctx context.Context, c *Call, fwd Forward) (Outcome, error) {
	if p.Engine == nil {
		return Outcome{}, errors.New("guard pipeline has no engine")
	}
	if c.Time.IsZero() {
		c.Time = p.Engine.now()
	}
	start := time.Now()
	// The agent's lock is held from the limit check (in Decide) until the
	// call is counted (Observe), or until the call is refused or held.
	unlock := p.lockAgent(c.AgentID)
	defer unlock()
	d := p.Engine.Decide(c)
	Unmaskable(c, &d)
	for _, n := range d.Notices {
		if n.Action == policy.Allow || n.Action == "" {
			nd := d
			nd.RuleID, nd.Reason = n.Rule, n.Reason
			p.emit("noticed", c, nd, "")
		}
	}
	out := Outcome{Decision: d}

	// A retry that carries an approval ticket.
	if c.ApprovalID != "" && d.Action == policy.RequireApproval {
		o, ok := p.useTicket(ctx, c, d)
		if !ok {
			unlock()
			return p.finish(ctx, c, o, nil, start)
		}
		out = o
		d = o.Decision
	}

	withhold := d.Action == policy.Quarantine
	// Count the call now if nothing else stops it. Another program may have
	// used up the limit since Decide looked.
	counted := false
	adm, shared := p.Limiter.(Admitter)
	if shared && fwd != nil && !strings.HasPrefix(d.RuleID, RuleApproved+":") && (d.Action == policy.Allow || withhold) {
		if lr := adm.AdmitDecision(c, d, c.Time); lr.Exceeded {
			d.Action, d.WouldBe, d.Step, d.RuleID, d.Layer, d.Reason = lr.Action, lr.Action, StepLimits, lr.RuleID, "built-in", lr.Reason
			d.Approval = nil
			out.Decision, withhold = d, false
		} else {
			counted = true
		}
	}
	switch d.Action {
	case policy.Deny:
		unlock()
		out.Status, out.UserMessage = StatusDenied, d.Reason
		p.Engine.refused(c, &d)
		p.emit("blocked", c, d, "")
		return p.finish(ctx, c, out, nil, start)
	case policy.RequireApproval:
		// Never hold the lock while a person decides.
		unlock()
		o, run := p.hold(ctx, c, d)
		if !run {
			p.Engine.refused(c, &o.Decision)
			return p.finish(ctx, c, o, nil, start)
		}
		out = o
		d = o.Decision
	}

	// 8. Forward.
	if fwd == nil {
		unlock()
		out.Status, out.UserMessage = StatusError, "Kestiro has no way to run this tool."
		return p.finish(ctx, c, out, nil, start)
	}
	// Checking or waiting can take a while. A stop that came meanwhile counts.
	if p.Engine.Kill != nil {
		if entry, stopped := p.Engine.Kill.Stopped(c.AgentID, c.TeamID); stopped {
			unlock()
			d.Action, d.WouldBe, d.Enforced, d.Step = policy.Deny, policy.Deny, true, StepKillSwitch
			d.RuleID, d.Layer, d.Reason, d.Approval = RuleKillSwitch, "built-in", entry.Message(), nil
			out.Decision, out.Status, out.UserMessage = d, StatusDenied, d.Reason
			p.Engine.refused(c, &d)
			p.emit("blocked", c, d, "")
			return p.finish(ctx, c, out, nil, start)
		}
	}
	switch {
	case counted:
	case shared:
		adm.ObserveDecision(c, d, c.Time)
	case p.Limiter != nil:
		p.Limiter.Observe(c, d.countMoney, c.Time)
	}
	unlock()
	p.Engine.ran(c, &d)
	if c.Mask(d.Redact) {
		out.Decision.Reason = strings.TrimSuffix(d.Reason, ".") + ". Kestiro masked " + strings.Join(d.Redact, ", ") + " before sending the call."
		d.Reason = out.Decision.Reason
	}
	result, err := fwd(ctx, c)
	if err != nil {
		out.Status = StatusError
		out.UserMessage = "The tool failed: " + redact.String(err.Error())
		return p.finish(ctx, c, out, nil, start)
	}

	if p.Measure != nil && shared {
		if u, ok := p.Measure(c, result); ok {
			// What the caller said this call costs was counted already.
			out.Usage = &u
			more := u
			more.CostUSD = max(0, u.CostUSD-c.CostUSD)
			adm.Used(c.AgentID, more, c.Time)
		}
	}

	// 9. Result scan.
	result, seen := p.Engine.saw(ctx, c, result)
	out.Decision.Notices = append(out.Decision.Notices, seen...)
	for _, n := range seen {
		nd := d
		nd.RuleID, nd.Reason = n.Rule, n.Reason
		p.emit("noticed", c, nd, "")
	}
	rd := p.Engine.inspect(c, result, d.Redact)
	if !withhold {
		rd = p.checkResult(ctx, c, result, rd, d.Redact)
	}
	if withhold && rd.Action != policy.Deny {
		// A rule asked for this tool's results to be withheld for review.
		rd.Action, rd.RuleID, rd.Reason = policy.Quarantine, d.RuleID, d.Reason
		rd.Output, _ = json.Marshal(Placeholder)
	}
	out.Result = &rd
	out.Output = rd.Output
	switch rd.Action {
	case policy.Quarantine:
		out.Status, out.UserMessage = StatusWithheld, rd.Reason
		p.emit("withheld", c, d, "")
	case policy.Deny:
		out.Status, out.UserMessage = StatusDenied, rd.Reason
		p.emit("blocked", c, d, "")
	default:
		out.Status = StatusOK
		out.UserMessage = d.Reason
		if rd.WouldBe != policy.Allow && rd.Reason != "" {
			out.UserMessage = rd.Reason
		}
	}
	return p.finish(ctx, c, out, result, start)
}

// wouldMask reports whether masking would change the call.
func wouldMask(c *Call, names []string) bool {
	cp := *c
	return cp.Mask(names)
}

// ran tells the watchers that a call is about to run.
func (e *Engine) ran(c *Call, d *Decision) {
	if len(e.Watchers) == 0 {
		return
	}
	set := e.watchedSet(c.AgentID)
	for _, w := range e.Watchers {
		if r, ok := w.(RunWatcher); ok {
			r.Ran(c, set, d, c.Time)
		}
	}
}

func (e *Engine) refused(c *Call, d *Decision) {
	if len(e.Watchers) == 0 {
		return
	}
	set := e.watchedSet(c.AgentID)
	for _, w := range e.Watchers {
		if r, ok := w.(RefusedWatcher); ok {
			r.Refused(c, set, d, c.Time)
		}
	}
}

// saw shows a result to the watchers before the agent gets it.
func (e *Engine) saw(ctx context.Context, c *Call, result []byte) ([]byte, []Notice) {
	if len(e.Watchers) == 0 {
		return result, nil
	}
	var out []Notice
	set := e.watchedSet(c.AgentID)
	for _, w := range e.Watchers {
		if r, ok := w.(ResultWatcher); ok {
			var ns []Notice
			result, ns = r.Saw(ctx, c, set, result)
			out = append(out, ns...)
		}
	}
	return result, out
}

// Ran and Saw are for programs that decide with Engine alone and run the
// call themselves (coding-agent hooks).
func (e *Engine) Ran(c *Call, d *Decision) { e.ran(c, d) }

// Refused tells the watchers that a call did not run (see Ran).
func (e *Engine) Refused(c *Call, d *Decision) { e.refused(c, d) }

// Unmaskable reports whether a rule masks values in this call although the
// program that runs it cannot send other values than it got. d then refuses
// the call.
func Unmaskable(c *Call, d *Decision) bool {
	if len(d.Redact) == 0 || d.Action == policy.Deny || c.CanMask || !wouldMask(c, d.Redact) {
		return false
	}
	d.Action, d.WouldBe, d.RuleID = policy.Deny, policy.Deny, RuleCannotMask
	d.Reason = "A rule masks " + strings.Join(d.Redact, ", ") + " in this call. Kestiro cannot change a call of this kind, so it blocked it."
	return true
}

// Saw shows a result to the watchers (see Ran).
func (e *Engine) Saw(ctx context.Context, c *Call, result []byte) ([]byte, []Notice) {
	return e.saw(ctx, c, result)
}

func (p *Pipeline) useTicket(ctx context.Context, c *Call, d Decision) (Outcome, bool) {
	out := Outcome{Decision: d}
	if p.Approvals == nil {
		out.Status, out.UserMessage = StatusDenied, "Approvals are not available, so the held call was refused."
		return out, false
	}
	rec, err := p.Approvals.Consume(ctx, c.ApprovalID, d.Digest)
	switch {
	case err == nil:
		d.Action, d.Reason = policy.Allow, "Approved by "+rec.DecidedBy+"."
		d.RuleID = RuleApproved + ":" + d.RuleID
		out.Decision = d
		return out, true
	case errors.Is(err, approvals.ErrNotApproved) && rec.Status == approvals.StatusPending:
		out.Status, out.ApprovalID = StatusPending, rec.ID
		out.RetryAfter = retryAfter(rec)
		out.UserMessage = "Still waiting for approval. Try again later with the same ticket."
		return out, false
	}
	out.Status = StatusDenied
	switch {
	case errors.Is(err, approvals.ErrDigestMismatch):
		out.UserMessage = "The approval ticket was given for a different action, so this call was refused."
	case errors.Is(err, approvals.ErrConsumed):
		out.UserMessage = "The approval ticket was already used. Each approval runs the call once."
	case errors.Is(err, approvals.ErrLapsed):
		out.UserMessage = "The approval was not used in time, so it lapsed and the call was refused. Ask for approval again."
	case errors.Is(err, approvals.ErrNotFound):
		out.UserMessage = "The approval ticket does not exist."
	default:
		out.UserMessage = "The call was not approved (" + rec.Status.Label() + ")."
	}
	out.Decision.Reason = out.UserMessage
	return out, false
}

func retryAfter(r approvals.Record) time.Duration {
	left := time.Until(r.ExpiresAt)
	switch {
	case left <= 0:
		return 0
	case left < 30*time.Second:
		return left
	}
	return 30 * time.Second
}

// hold creates an approval request and waits for it. run reports whether
// the call may go ahead.
func (p *Pipeline) hold(ctx context.Context, c *Call, d Decision) (Outcome, bool) {
	out := Outcome{Decision: d}
	if p.Approvals == nil {
		out.Status, out.UserMessage = StatusDenied, "This call needs approval, but approvals are not set up, so it was refused."
		return out, false
	}
	spec := d.Approval
	if spec == nil {
		spec = &policy.ApprovalSpec{Timeout: policy.DefaultApprovalTimeout, OnTimeout: policy.Deny}
	}
	brief := describe(c, d)
	req := approvals.Request{
		Source:    approvals.SourceGuard,
		Kind:      "tool_call",
		What:      brief.What,
		Target:    target(c),
		Who:       firstNonEmpty(c.AgentID, "unknown agent"),
		Approvers: spec.Approvers,
		Gate:      d.Money != nil,
		Digest:    d.Digest,
		Timeout:   spec.Timeout,
		Data:      map[string]any{"rule_id": d.RuleID, "reason": d.Reason, "session_id": c.SessionID, "tool": c.Tool, "server": c.Server},
	}
	brief.Into(req.Data)
	rec, err := p.Approvals.Request(ctx, req)
	if err != nil {
		out.Status, out.UserMessage = StatusDenied, "This call needs approval, but the request could not be created, so it was refused."
		return out, false
	}
	p.emit("approval_requested", c, d, rec.ID)
	wait := p.ApprovalWait
	if wait == 0 {
		wait = DefaultApprovalWait
	}
	if wait > 0 {
		rec, err = p.Approvals.Wait(ctx, rec.ID, wait)
		if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
			out.Status, out.UserMessage = StatusDenied, "Waiting for approval failed, so the call was refused."
			return out, false
		}
	}
	switch rec.Status {
	case approvals.StatusApproved:
		if _, err := p.Approvals.Consume(ctx, rec.ID, d.Digest); err != nil {
			out.Status, out.UserMessage = StatusDenied, "The approval could not be used: "+err.Error()
			return out, false
		}
		d.Action, d.Reason = policy.Allow, "Approved by "+rec.DecidedBy+"."
		d.RuleID = RuleApproved + ":" + d.RuleID
		out.Decision = d
		out.ApprovalID = rec.ID
		return out, true
	case approvals.StatusPending:
		out.Status, out.ApprovalID = StatusPending, rec.ID
		out.RetryAfter = retryAfter(rec)
		out.UserMessage = fmt.Sprintf("Waiting for approval: %s Retry with ticket %s after someone approves; it is denied automatically at %s if nobody answers.",
			strings.TrimSuffix(d.Reason, ".")+".", rec.ID, rec.ExpiresAt.Local().Format("15:04"))
		return out, false
	}
	out.Status = StatusDenied
	out.ApprovalID = rec.ID
	out.UserMessage = "The call was not approved (" + rec.Status.Label() + ")."
	if rec.Reason != "" && rec.Status == approvals.StatusDenied {
		out.UserMessage = "The call was denied: " + rec.Reason
	}
	out.Decision.Reason = out.UserMessage
	return out, false
}

// describe writes the "what" line of an approval request, and says what
// that line leaves out.
func describe(c *Call, d Decision) approvals.Brief {
	switch {
	case c.Command != "":
		return approvals.BriefText("Run the command: ", "command", c.Command, 200)
	case d.Money != nil:
		b := approvals.Brief{What: fmt.Sprintf("Call %s, moving %s", c.Tool, d.Money.Text())}
		if d.Money.Customer != "" {
			b.What += " for customer " + d.Money.Customer
		}
		if len(c.Args) > 0 {
			b.LeftOut, b.Whole = "the other values it is called with", approvals.WholeArgs(c.Args)
		}
		return b
	case c.SQL != nil && c.SQL.Statement != "":
		b := approvals.BriefText("Run on the database: ", "statement", strings.Join(strings.Fields(c.SQL.Statement), " "), 300)
		// The database proxy says whether Recovery can undo it.
		if u, _ := c.Args["undo"].(string); u != "" {
			b.What += " (" + u + ")"
		}
		return b
	}
	return approvals.BriefArgs("Call "+c.Tool, c.Args)
}

func target(c *Call) string {
	t := firstNonEmpty(c.Server, c.Tool)
	if c.Env != "" {
		t += " (" + c.Env + ")"
	}
	return t
}

func firstNonEmpty(a ...string) string {
	for _, s := range a {
		if s != "" {
			return s
		}
	}
	return ""
}

// finish runs step 10: append the call to the session's hash chain.
func (p *Pipeline) finish(ctx context.Context, c *Call, out Outcome, result []byte, start time.Time) (Outcome, error) {
	if p.Recorder == nil || c.SessionID == "" {
		return out, nil
	}
	args := c.RawArgs
	if len(args) == 0 {
		args, _ = json.Marshal(c.Args)
	}
	if c.Command != "" || c.Path != "" {
		extra, _ := json.Marshal(map[string]any{"args": json.RawMessage(nonEmptyJSON(args)), "command": c.Command, "path": c.Path})
		args = extra
	}
	data := map[string]any{"step": out.Decision.Step, "status": out.Status, "layer": out.Decision.Layer, "kind": out.Decision.Kind}
	if out.ApprovalID != "" {
		data["approval_id"] = out.ApprovalID
	}
	if out.Decision.Money != nil {
		data["money"] = out.Decision.Money
	}
	if len(out.Decision.DLP) > 0 {
		data["dlp"] = out.Decision.DLP
	}
	if c.UserID != "" {
		data["user"] = c.UserID
	}
	if c.Masked {
		data["masked"] = out.Decision.Redact
	}
	if len(out.Decision.Notices) > 0 {
		data["notices"] = out.Decision.Notices
	}
	if out.Usage != nil {
		data["usage"] = out.Usage
	}
	if out.Result != nil {
		data["result_action"] = out.Result.Action
		data["result_would_be"] = out.Result.WouldBe
		data["injection_score"] = out.Result.Injection.Score
		if out.Result.AICheck != "" {
			data["ai_check"] = out.Result.AICheck
		}
		if out.Result.Redacted {
			data["redacted"] = true
		}
	}
	db, _ := json.Marshal(data)
	reason := out.UserMessage
	if reason == "" {
		reason = out.Decision.Reason
	}
	rec, err := p.Recorder.Append(ctx, recorder.Record{
		SessionID: c.SessionID, Kind: recorder.KindCall, Time: c.Time, Server: c.Server, Tool: c.Tool,
		Args: args, Result: result, Decision: string(out.Decision.Action), WouldBe: string(out.Decision.WouldBe),
		RuleID: out.Decision.RuleID, Reason: reason, LatencyUS: time.Since(start).Microseconds(), CostUSD: c.CostUSD, Data: db,
	})
	if err != nil {
		return out, fmt.Errorf("record the call: %w", err)
	}
	out.Seq = rec.Seq
	return out, nil
}

func nonEmptyJSON(b []byte) []byte {
	if len(b) == 0 || !json.Valid(b) {
		return []byte("null")
	}
	return b
}
