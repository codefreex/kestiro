// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package gateway

import (
	"encoding/json"
	"time"

	"github.com/codefreex/kestiro/pkg/guard/engine"
	"github.com/codefreex/kestiro/pkg/guard/pins"
	"github.com/codefreex/kestiro/pkg/guard/policy"
)

// Wire types of the local gateway API (served by Server, used by Client and
// the TypeScript and Python SDKs). Base path /v1; errors are RFC 9457
// problem documents.
//
//	POST /v1/sessions            start a recorded session          -> SessionResponse
//	POST /v1/decide              check a tool call before it runs  -> DecideResponse
//	POST /v1/calls/{id}/result   hand back the tool's result       -> DecideResponse
//	POST /v1/tools               report an MCP server's tool list  -> ToolsReport
//	GET  /v1/events              kill switch changes (server-sent events)
//	GET  /v1/health              liveness and policy mode

// Status values of DecideResponse. The final ones are the engine's.
const (
	// StatusForward means the call may run: run the tool, then post its
	// result to /v1/calls/{call_id}/result.
	StatusForward = "forward"
)

// DecideRequest asks Guard about one tool call.
type DecideRequest struct {
	SessionID string          `json:"session_id,omitempty"`
	Server    string          `json:"server,omitempty"`
	Tool      string          `json:"tool"`
	Kind      policy.ToolKind `json:"kind,omitempty"`
	// Args is the call's arguments as a JSON object.
	Args           json.RawMessage `json:"args,omitempty"`
	DefinitionHash string          `json:"definition_hash,omitempty"`
	Command        string          `json:"command,omitempty"`
	Path           string          `json:"path,omitempty"`
	Recipients     []string        `json:"recipients,omitempty"`
	Money          *engine.Money   `json:"money,omitempty"`
	CostUSD        float64         `json:"cost_usd,omitempty"`
	// SQL describes a database statement (op, rows_estimate, statement).
	SQL *engine.SQL `json:"sql,omitempty"`
	// ApprovalID retries a held call with the ticket it got.
	ApprovalID string `json:"approval_id,omitempty"`
	// WaitSeconds is how long the request may stay open waiting for a
	// person to approve a held call. Omitted: the gateway's default. 0:
	// return the pending result at once.
	WaitSeconds *float64 `json:"wait_seconds,omitempty"`
	// User is the person the agent works for. A person named by the access
	// token counts instead.
	User string `json:"user,omitempty"`
	// CanMask says that the program calls the tool with the args of the
	// answer when it carries some. Without it, a call in which a rule masks
	// values is refused.
	CanMask bool `json:"can_mask,omitempty"`
}

// DecisionView is the part of an engine decision a client may show.
type DecisionView struct {
	Action   policy.Action `json:"action"`
	WouldBe  policy.Action `json:"would_be"`
	Enforced bool          `json:"enforced"`
	Step     string        `json:"step,omitempty"`
	RuleID   string        `json:"rule_id,omitempty"`
	Layer    string        `json:"layer,omitempty"`
	Reason   string        `json:"reason,omitempty"`
}

// DecideResponse is the answer to a decide or result request.
type DecideResponse struct {
	// Status is forward, ok, denied, pending_approval, withheld or error.
	Status string `json:"status"`
	// CallID is set with status forward.
	CallID string `json:"call_id,omitempty"`
	// Args is set with status forward when a rule masked values: call the
	// tool with these instead.
	Args json.RawMessage `json:"args,omitempty"`
	// TicketID and RetryAfter (seconds) are set with pending_approval.
	TicketID    string `json:"ticket_id,omitempty"`
	RetryAfter  int    `json:"retry_after,omitempty"`
	UserMessage string `json:"user_message,omitempty"`
	// Output is what the agent should receive: the tool result, the result
	// with sensitive values masked, or a placeholder for withheld content.
	Output    json.RawMessage `json:"output,omitempty"`
	Decision  *DecisionView   `json:"decision,omitempty"`
	SessionID string          `json:"session_id,omitempty"`
	Seq       int64           `json:"seq,omitempty"`
}

// ResultRequest hands a tool's result back after status forward.
type ResultRequest struct {
	Result json.RawMessage `json:"result,omitempty"`
	// Error, when set, says the tool failed; Result is ignored.
	Error string `json:"error,omitempty"`
}

// SessionRequest starts a session. The agent comes from the credential.
type SessionRequest struct {
	Label string `json:"label,omitempty"`
}

// SessionResponse names a new session.
type SessionResponse struct {
	SessionID string `json:"session_id"`
	Agent     string `json:"agent"`
	Team      string `json:"team,omitempty"`
}

// ToolsRequest reports the tools an MCP server offers.
type ToolsRequest struct {
	SessionID string          `json:"session_id,omitempty"`
	Server    string          `json:"server"`
	Tools     []pins.ToolDef  `json:"tools"`
	Identity  Identity        `json:"-"`
	Raw       json.RawMessage `json:"-"`
}

// KillEvent is one message of GET /v1/events.
type KillEvent struct {
	// Type is state (sent first), stop or resume.
	Type    string    `json:"type"`
	Stopped bool      `json:"stopped"`
	Hard    bool      `json:"hard,omitempty"`
	Message string    `json:"message,omitempty"`
	At      time.Time `json:"at"`
}

// HealthResponse is GET /v1/health.
type HealthResponse struct {
	OK    bool   `json:"ok"`
	Mode  string `json:"mode"`
	Agent string `json:"agent,omitempty"`
}

func viewOf(d engine.Decision) *DecisionView {
	if d.Action == "" && d.RuleID == "" {
		return nil
	}
	return &DecisionView{Action: d.Action, WouldBe: d.WouldBe, Enforced: d.Enforced, Step: string(d.Step),
		RuleID: d.RuleID, Layer: d.Layer, Reason: d.Reason}
}

// ResponseOf turns a gateway result into its wire form.
func ResponseOf(r Result) DecideResponse {
	resp := DecideResponse{Status: r.Status, UserMessage: r.UserMessage, Decision: viewOf(r.Decision),
		SessionID: r.SessionID, Seq: r.Seq}
	switch r.Status {
	case engine.StatusOK, engine.StatusWithheld:
		resp.Output = r.Output
	case engine.StatusPending:
		resp.TicketID = r.ApprovalID
		resp.RetryAfter = int(r.RetryAfter / time.Second)
		if resp.RetryAfter <= 0 {
			resp.RetryAfter = 5
		}
	}
	return resp
}

// outcomeOf turns a wire response back into a result (Client side).
func outcomeOf(resp DecideResponse) Result {
	r := Result{SessionID: resp.SessionID}
	r.Status = resp.Status
	r.UserMessage = resp.UserMessage
	r.Output = resp.Output
	r.ApprovalID = resp.TicketID
	r.RetryAfter = time.Duration(resp.RetryAfter) * time.Second
	r.Seq = resp.Seq
	if d := resp.Decision; d != nil {
		r.Decision = engine.Decision{Action: d.Action, WouldBe: d.WouldBe, Enforced: d.Enforced, Step: engine.Step(d.Step),
			RuleID: d.RuleID, Layer: d.Layer, Reason: d.Reason}
	}
	return r
}
