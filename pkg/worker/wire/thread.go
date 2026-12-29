// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package wire

// A thread job answers one message of a thread. The worker clones the
// repository, lets the model read it through a few fixed tools, and drafts a
// change apart from the clone. Nothing leaves the job except its events and
// its result: the model is called through Kestiro Cloud with the job token
// (POST /api/v1/workers/jobs/{jobID}/model), so a worker never holds a model
// key, and only a person can turn the drafted change into a pull request.

// Roles of a thread message.
const (
	RolePerson  = "person"
	RoleKestiro = "kestiro"
)

// ThreadMessage is one earlier message of the thread.
type ThreadMessage struct {
	Role string `json:"role"`
	Text string `json:"text"`
}

// ThreadTask is what a thread job answers. The last message is the person's.
type ThreadTask struct {
	ThreadID string          `json:"thread_id"`
	Turn     int             `json:"turn"`
	Messages []ThreadMessage `json:"messages"`
	// Question is the last message as the person wrote it, without what Kestiro
	// Cloud put after it. The job looks up the code that fits it before the
	// first answer. Empty: nothing is looked up.
	Question string `json:"question,omitempty"`
	// AllowChanges lets the answer include a drafted change. Without it the
	// thread only reads.
	AllowChanges bool `json:"allow_changes"`
	// Change is the change drafted so far; the job starts from it.
	Change *ThreadChange `json:"change,omitempty"`
	// The most one answer may use. Cloud enforces the price by itself too.
	MaxModelCalls int `json:"max_model_calls"`
	MaxToolCalls  int `json:"max_tool_calls"`
}

// ModelMessage is one message of a model call (roles system, user, assistant).
type ModelMessage struct {
	Role string `json:"role"`
	Text string `json:"text"`
}

// ModelRequest asks Kestiro Cloud for one model answer for this job.
type ModelRequest struct {
	Messages  []ModelMessage `json:"messages"`
	MaxTokens int            `json:"max_tokens"`
}

// ModelResponse is the answer and what it cost the organization.
type ModelResponse struct {
	Text         string `json:"text"`
	Model        string `json:"model"`
	InputTokens  int64  `json:"input_tokens"`
	OutputTokens int64  `json:"output_tokens"`
	PriceMicros  int64  `json:"price_micros"`
	Currency     string `json:"currency"`
	// LeftMicros is what the thread may still spend.
	LeftMicros int64 `json:"left_micros"`
}

// Problem codes of the model call that end the answer.
const (
	CodeThreadBudget = "thread_budget"
	CodeJobStopped   = "job_stopped"
)

// Event kinds of a thread job.
const (
	EventWorking  = "working" // what the job is doing now
	EventToolRun  = "tool"    // one use of a tool, sent when it ends
	EventModelUse = "model"   // one model call: price and size
	EventChange   = "change"  // the drafted change has a new version
	EventNotice   = "notice"  // something the person should know
)

// Tool names of a thread job.
const (
	ToolListFiles   = "list_files"
	ToolReadFile    = "read_file"
	ToolSearchCode  = "search_code"
	ToolLookUp      = "look_up" // done by the job itself, before the first answer
	ToolScan        = "scan"
	ToolDraftChange = "draft_change"
)

// ThreadEvent is one line of a thread's activity. Texts are redacted.
type ThreadEvent struct {
	// Seq counts from 1 inside the job attempt; sending one twice is safe.
	Seq  int    `json:"seq"`
	Kind string `json:"kind"`
	Tool string `json:"tool,omitempty"`
	// State is "done", "failed" or "refused" (tools only).
	State       string `json:"state,omitempty"`
	Text        string `json:"text"`
	Detail      string `json:"detail,omitempty"`
	PriceMicros int64  `json:"price_micros,omitempty"`
	DurationMS  int64  `json:"duration_ms,omitempty"`
}

// EventsRequest appends activity (POST /api/v1/workers/jobs/{jobID}/events).
type EventsRequest struct {
	Events []ThreadEvent `json:"events"`
}

// Limits of a thread job's messages. Both sides check them.
const (
	MaxThreadAnswer      = 64 << 10
	MaxThreadEventText   = 500
	MaxThreadEventDetail = 8 << 10
	MaxThreadEvents      = 100 // in one request
	MaxChangeFiles       = 50
	MaxChangeFileBytes   = 512 << 10
	MaxChangeBytes       = 2 << 20
)

// ChangedFile is one file of a drafted change.
type ChangedFile struct {
	Path string `json:"path"`
	// State is "added", "changed" or "deleted".
	State string `json:"state"`
	// Content is the whole new file; empty when it was deleted.
	Content    []byte `json:"content,omitempty"`
	Executable bool   `json:"executable,omitempty"`
	Added      int    `json:"added"`
	Removed    int    `json:"removed"`
}

// ThreadChange is a drafted change. It is only a draft: no branch, no commit
// and no pull request exists until a person asks for one.
type ThreadChange struct {
	BaseCommit string        `json:"base_commit"`
	Summary    string        `json:"summary"`
	Files      []ChangedFile `json:"files"`
	// Diff is the unified diff against BaseCommit.
	Diff string `json:"diff"`
}

// Source is a place in the repository the answer refers to.
type Source struct {
	Path      string `json:"path"`
	StartLine int    `json:"start_line,omitempty"`
	EndLine   int    `json:"end_line,omitempty"`
}

// ThreadResult is the answer. Findings of a scan the thread ran go in
// ResultRequest.Findings and are Likely at most.
type ThreadResult struct {
	Answer  string        `json:"answer"`
	Sources []Source      `json:"sources,omitempty"`
	Change  *ThreadChange `json:"change,omitempty"`
	// Stopped says why the answer is not complete: "limit" or "budget".
	Stopped string `json:"stopped,omitempty"`
}
