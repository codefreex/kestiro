// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package missions

import (
	"time"

	"github.com/codefreex/kestiro/pkg/autonomy"
	"github.com/codefreex/kestiro/pkg/core"
)

// Status is a mission's state.
type Status string

// Mission states.
const (
	StatusQueued   Status = "queued"
	StatusRunning  Status = "running"
	StatusWaiting  Status = "waiting_for_approval"
	StatusFinished Status = "finished"
	StatusFailed   Status = "failed"
	StatusStopped  Status = "stopped"
)

// RunsOnThisComputer is the only place this engine runs a thread.
const RunsOnThisComputer = "this_computer"

// Active reports whether the mission is still working.
func (s Status) Active() bool { return s == StatusQueued || s == StatusRunning || s == StatusWaiting }

// Event kinds (MissionEventKind in the contract).
const (
	EvStarted          = "thread.started"
	EvPlan             = "plan.updated"
	EvTextDelta        = "text.delta"
	EvTurnStarted      = "turn.started"
	EvTurnFinished     = "turn.finished"
	EvToolStarted      = "tool_call.started"
	EvToolFinished     = "tool_call.finished"
	EvApprovalRequest  = "approval.requested"
	EvApprovalDecided  = "approval.decided"
	EvFinding          = "finding.recorded"
	EvBudgetAlert      = "budget.alert"
	EvSpan             = "span.finished"
	EvStatus           = "status.changed"
	EvFinished         = "thread.finished"
	EvSuspiciousSource = "source.flagged"
)

// PlanStep is one step of the agent's plan.
type PlanStep struct {
	No   int    `json:"no"`
	Text string `json:"text"`
	// State is pending, active, done, skipped, not_allowed, failed or
	// stopped. A step's end state comes from what happened to the actions it
	// took (see stepEnd), not from the model saying it is done.
	State string `json:"state"`
	// ToolCallIDs are the actions taken while this step was the active one,
	// in order.
	ToolCallIDs []string `json:"tool_call_ids,omitempty"`

	// last is the end state of the step's latest finished action (not
	// stored; recovered from the stored calls when missing).
	last string
}

// Plan step states.
const (
	StepPending    = "pending"
	StepActive     = "active"
	StepDone       = "done"
	StepSkipped    = "skipped"
	StepNotAllowed = "not_allowed"
	StepFailed     = "failed"
	StepStopped    = "stopped"
)

// Spending is what a mission has used.
type Spending struct {
	USD          float64 `json:"usd"`
	InputTokens  int64   `json:"input_tokens"`
	OutputTokens int64   `json:"output_tokens"`
	Turns        int     `json:"turns"`
	ToolCalls    int     `json:"tool_calls"`
}

// Citation is a source an answer cites. Snippet is redacted data.
type Citation struct {
	ID          string `json:"citation_id"`
	Kind        string `json:"kind"` // code, finding, document, tool_output
	Label       string `json:"label"`
	Path        string `json:"path,omitempty"`
	LineStart   int    `json:"line_start,omitempty"`
	LineEnd     int    `json:"line_end,omitempty"`
	SubjectKind string `json:"subject_kind,omitempty"`
	SubjectID   string `json:"subject_id,omitempty"`
	Snippet     string `json:"snippet,omitempty"`
	Suspicious  bool   `json:"suspicious,omitempty"`
}

// Turn is one message of the conversation. A Kestiro turn covers every
// model call and tool call made to answer one person turn.
type Turn struct {
	No             int        `json:"no"`
	Role           string     `json:"role"` // person, kestiro
	Text           string     `json:"text"`
	Steer          bool       `json:"steer,omitempty"`
	Citations      []Citation `json:"citations,omitempty"`
	USD            float64    `json:"usd"`
	InputTokens    int64      `json:"input_tokens,omitempty"`
	OutputTokens   int64      `json:"output_tokens,omitempty"`
	ContextUsedPct float64    `json:"context_used_pct"`
	Model          string     `json:"model,omitempty"`
	State          string     `json:"state,omitempty"` // streaming, done, stopped, failed
	CreatedAt      time.Time  `json:"created_at"`
	FinishedAt     *time.Time `json:"finished_at,omitempty"`
}

// Tool call states.
const (
	CallWaiting = "waiting_for_approval"
	CallRunning = "running"
	CallDone    = "done"
	CallDenied  = "denied"
	CallFailed  = "failed"
	CallStopped = "stopped"
)

// Guard decisions (GuardDecision in the main contract).
const (
	GuardAllowed        = "allowed"
	GuardDenied         = "denied"
	GuardApproved       = "approved"
	GuardDeniedByPerson = "denied_by_person"
	GuardTimedOut       = "timed_out"
	GuardWaiting        = "waiting"
	GuardQuarantined    = "quarantined"
	GuardStopped        = "stopped"
)

// ToolCall is one tool call with its decisions and timing. Args and Output
// are redacted.
type ToolCall struct {
	ID            string          `json:"id"`
	TurnNo        int             `json:"turn_no"`
	Tool          string          `json:"tool"`
	ExtensionID   string          `json:"extension_id,omitempty"`
	Summary       string          `json:"summary,omitempty"`
	State         string          `json:"state"`
	Level         *autonomy.Level `json:"level,omitempty"`
	Outcome       string          `json:"outcome,omitempty"` // autonomy outcome code
	GuardDecision string          `json:"guard_decision,omitempty"`
	Rule          string          `json:"rule,omitempty"`
	Reasons       []string        `json:"reasons,omitempty"`
	ApprovalID    string          `json:"approval_id,omitempty"`
	ApprovalUntil *time.Time      `json:"approval_expires_at,omitempty"`
	Args          map[string]any  `json:"args,omitempty"`
	Output        string          `json:"output,omitempty"`
	Error         string          `json:"error,omitempty"`
	StartedAt     time.Time       `json:"started_at"`
	FinishedAt    *time.Time      `json:"finished_at,omitempty"`
	DurationMS    int64           `json:"duration_ms"`

	given string // what the model got back, for the recording
}

// Span is one bar of the trace waterfall: a model call, a tool call or an
// approval wait.
type Span struct {
	ID         string     `json:"id"`
	Kind       string     `json:"kind"` // model, tool, approval
	Label      string     `json:"label"`
	TurnNo     int        `json:"turn_no"`
	State      string     `json:"state"`
	StartedAt  time.Time  `json:"started_at"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
	DurationMS int64      `json:"duration_ms"`
	USD        float64    `json:"usd,omitempty"`
	Tokens     int64      `json:"tokens,omitempty"`
}

// FindingRef is a finding the mission saved or looked at, with the label
// the findings store holds.
type FindingRef struct {
	ID       string          `json:"id"`
	Title    string          `json:"title"`
	Severity core.Severity   `json:"severity"`
	Label    core.ProofLabel `json:"label"`
	Status   string          `json:"status,omitempty"`
	// Relation is RelationSaved when this thread stored the finding (it was
	// new), RelationReferenced when the thread only looked at or worked on a
	// finding that already existed. Empty on threads recorded before the
	// field existed.
	Relation string `json:"relation,omitempty"`
}

// Finding relations (FindingRef.Relation).
const (
	RelationSaved      = "saved"
	RelationReferenced = "referenced"
)

// FindingCounts counts the findings the mission saved, by label. Findings
// it only referenced are not counted.
type FindingCounts struct {
	Verified int `json:"verified"`
	Likely   int `json:"likely"`
	Lead     int `json:"lead"`
}

// BudgetView is Budget in the API's units.
type BudgetView struct {
	MaxUSD       float64 `json:"max_usd"`
	MaxTurns     int     `json:"max_turns"`
	MaxToolCalls int     `json:"max_tool_calls"`
	MaxDurationS int64   `json:"max_duration_s"`
}

// Mission is a mission's summary.
type Mission struct {
	ID        string         `json:"id"`
	Title     string         `json:"title"`
	Status    Status         `json:"status"`
	ProjectID string         `json:"project_id"`
	MaxLevel  autonomy.Level `json:"max_level"`
	Trigger   Trigger        `json:"trigger"`
	Model     string         `json:"model,omitempty"`
	// RunsOn is where the thread runs. The engine in this package runs
	// threads on this computer only; hosted places are refused before a
	// thread starts (see the API's run locations).
	RunsOn        string        `json:"runs_on"`
	Spending      Spending      `json:"spending"`
	Budget        BudgetView    `json:"budget"`
	FindingCounts FindingCounts `json:"finding_counts"`
	CreatedAt     time.Time     `json:"created_at"`
	StartedAt     *time.Time    `json:"started_at,omitempty"`
	FinishedAt    *time.Time    `json:"finished_at,omitempty"`
	Error         *core.Problem `json:"error,omitempty"`
}

// Detail is a mission with everything the console shows.
type Detail struct {
	Mission
	Prompt        string         `json:"prompt"`
	Scope         Scope          `json:"scope"`
	Skills        []SkillRef     `json:"skills,omitempty"`
	Extensions    []ExtensionRef `json:"extensions,omitempty"`
	GuardPolicy   PolicyRef      `json:"guard_policy"`
	Plan          []PlanStep     `json:"plan"`
	Turns         []Turn         `json:"turns"`
	Findings      []FindingRef   `json:"findings"`
	Spans         []Span         `json:"spans"`
	ContextWindow int            `json:"context_window"`
	// LastSeq is the last event included in this snapshot; follow the
	// stream from here (Last-Event-ID). Re-applying an event already in the
	// snapshot changes nothing.
	LastSeq int64 `json:"last_seq"`
}

// Event is one step of a mission, as streamed and stored.
type Event struct {
	Seq    int64     `json:"seq"`
	Kind   string    `json:"kind"`
	At     time.Time `json:"at"`
	TurnNo int       `json:"turn_no,omitempty"`
	Text   string    `json:"text,omitempty"`
	// Offset is where a text.delta starts in the turn's text, in Unicode
	// characters, so a delta already applied can be skipped.
	Offset    *int        `json:"offset,omitempty"`
	Plan      []PlanStep  `json:"plan,omitempty"`
	ToolCall  *ToolCall   `json:"tool_call,omitempty"`
	Approval  string      `json:"approval_id,omitempty"`
	Finding   *FindingRef `json:"finding,omitempty"`
	Citation  *Citation   `json:"citation,omitempty"`
	Status    Status      `json:"status,omitempty"`
	Spending  *Spending   `json:"spending,omitempty"`
	Span      *Span       `json:"span,omitempty"`
	Turn      *Turn       `json:"turn,omitempty"`
	ContextPc *float64    `json:"context_used_pct,omitempty"`
	// Error says why the thread failed or stopped (thread.finished only).
	Error *core.Problem `json:"error,omitempty"`
}
