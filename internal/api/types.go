// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"time"

	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/scan/profile"
)

// Wire types of the local API. They mirror docs/api/local-api.openapi.yaml and
// cli/web/console/src/api/types.ts field for field (snake_case on the wire).
// Optional fields use omitempty; required fields are always written.

// Page is the cursor page every list endpoint returns.
type Page[T any] struct {
	Items      []T     `json:"items"`
	NextCursor *string `json:"next_cursor"`
	Total      *int    `json:"total,omitempty"`
}

// ItemList is a list returned whole.
type ItemList[T any] struct {
	Items []T `json:"items"`
}

// Actor is who did something.
type Actor struct {
	Kind string `json:"kind"`
	ID   string `json:"id,omitempty"`
	Name string `json:"name"`
}

// SubjectRef links to another object.
type SubjectRef struct {
	Type  string `json:"type"`
	ID    string `json:"id"`
	Label string `json:"label"`
}

// Money is an amount in minor units.
type Money struct {
	AmountMinor int64  `json:"amount_minor"`
	Currency    string `json:"currency"`
}

// Job is a long-running task.
type Job struct {
	ID          string      `json:"id"`
	Kind        string      `json:"kind"`
	Status      string      `json:"status"`
	ProgressPct *float64    `json:"progress_pct,omitempty"`
	Subject     *SubjectRef `json:"subject,omitempty"`
	CreatedAt   time.Time   `json:"created_at"`
	StartedAt   *time.Time  `json:"started_at,omitempty"`
	FinishedAt  *time.Time  `json:"finished_at,omitempty"`
	Error       *Problem    `json:"error,omitempty"`
}

// ---------------------------------------------------------------- status

// EngineStatus says whether one engine works on this machine.
type EngineStatus struct {
	ID        string `json:"id"`
	Available bool   `json:"available"`
	Reason    string `json:"reason,omitempty"`
}

// Status is GET /status.
type Status struct {
	Version    string                  `json:"version"`
	Commit     string                  `json:"commit,omitempty"`
	BuildDate  string                  `json:"build_date,omitempty"`
	APIVersion string                  `json:"api_version"`
	Now        time.Time               `json:"now"`
	Project    *ProjectRef             `json:"project,omitempty"`
	Engines    []EngineStatus          `json:"engines"`
	Model      StatusModel             `json:"model"`
	Sandbox    StatusSandbox           `json:"sandbox"`
	Cloud      StatusCloud             `json:"cloud"`
	Guard      StatusGuard             `json:"guard"`
	Findings   StatusFindings          `json:"findings"`
	Approvals  StatusApprovals         `json:"approvals"`
	Kill       KillState               `json:"kill"`
	Automation []EnvironmentAutomation `json:"automation"`
	Setup      StatusSetup             `json:"setup"`
}

type StatusModel struct {
	Connected bool   `json:"connected"`
	Default   string `json:"default,omitempty"`
	Provider  string `json:"provider,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

type StatusSandbox struct {
	Available bool   `json:"available"`
	Kind      string `json:"kind,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

type StatusCloud struct {
	Linked       bool   `json:"linked"`
	Organization string `json:"organization,omitempty"`
}

type StatusGuard struct {
	AgentsGuarded  int   `json:"agents_guarded"`
	AgentsTotal    int   `json:"agents_total"`
	HooksInstalled *bool `json:"hooks_installed,omitempty"`
}

type StatusFindings struct {
	OpenConfirmed         int `json:"open_confirmed"`
	OpenCriticalConfirmed int `json:"open_critical_confirmed"`
	OpenTotal             int `json:"open_total"`
}

type StatusApprovals struct {
	Pending       int        `json:"pending"`
	NextExpiresAt *time.Time `json:"next_expires_at,omitempty"`
}

type StatusSetup struct {
	ModelConnected      bool `json:"model_connected"`
	AgentHooksInstalled bool `json:"agent_hooks_installed"`
	FirstScanDone       bool `json:"first_scan_done"`
}

// ---------------------------------------------------------------- projects and scans

type ProjectRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type Project struct {
	ID                string    `json:"id"`
	Name              string    `json:"name"`
	Path              string    `json:"path"`
	RepoURL           string    `json:"repo_url,omitempty"`
	DefaultBranch     string    `json:"default_branch,omitempty"`
	ProtectedBranches []string  `json:"protected_branches,omitempty"`
	Environment       string    `json:"environment,omitempty"`
	CreatedAt         time.Time `json:"created_at"`
	LastScan          *Scan     `json:"last_scan,omitempty"`
}

type SeverityCounts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Info     int `json:"info"`
}

type StartScanRequest struct {
	Kinds     []string `json:"kinds,omitempty"`
	BudgetUSD *float64 `json:"budget_usd,omitempty"`
	DiffBase  string   `json:"diff_base,omitempty"`
	// Profile names a set of scan settings; it then decides the kinds.
	Profile string `json:"profile,omitempty"`
	// Verify reproduces the critical and high findings after the scan, within
	// the same budget. Left out means yes.
	Verify *bool `json:"verify,omitempty"`
}

type Scan struct {
	ID          string          `json:"id"`
	ProjectID   string          `json:"project_id"`
	Commit      string          `json:"commit,omitempty"`
	Kinds       []string        `json:"kinds"`
	Status      string          `json:"status"`
	ProgressPct *float64        `json:"progress_pct,omitempty"`
	CoveragePct *float64        `json:"coverage_pct,omitempty"`
	BudgetUSD   *float64        `json:"budget_usd,omitempty"`
	SpentUSD    *float64        `json:"spent_usd,omitempty"`
	Counts      *SeverityCounts `json:"counts,omitempty"`
	StopReason  string          `json:"stop_reason,omitempty"`
	FilesTotal  *int            `json:"files_total,omitempty"`
	FilesDone   *int            `json:"files_done,omitempty"`
	Steps       []ScanStep      `json:"steps,omitempty"`
	// Verification is the step after the checks: reproducing the serious
	// findings. Absent when there was nothing to reproduce.
	Verification *ScanVerification `json:"verification,omitempty"`
	CreatedAt    time.Time         `json:"created_at"`
	StartedAt    *time.Time        `json:"started_at,omitempty"`
	FinishedAt   *time.Time        `json:"finished_at,omitempty"`
}

type ScanStep struct {
	Kind        string   `json:"kind"`
	Status      string   `json:"status"`
	ProgressPct *float64 `json:"progress_pct,omitempty"`
	Findings    *int     `json:"findings,omitempty"`
	SpentUSD    *float64 `json:"spent_usd,omitempty"`
	Reason      string   `json:"reason,omitempty"`
}

type ScanPlanKind struct {
	Kind         string   `json:"kind"`
	Files        int      `json:"files"`
	UsesModel    bool     `json:"uses_model"`
	EstimatedUSD *float64 `json:"estimated_usd,omitempty"`
	Note         string   `json:"note,omitempty"`
}

type ScanPlan struct {
	ProjectID         string         `json:"project_id"`
	Model             string         `json:"model,omitempty"`
	PriceKnown        bool           `json:"price_known"`
	FilesTotal        int            `json:"files_total"`
	Kinds             []ScanPlanKind `json:"kinds"`
	EstimatedUSDLow   *float64       `json:"estimated_usd_low,omitempty"`
	EstimatedUSDHigh  *float64       `json:"estimated_usd_high,omitempty"`
	BudgetUSD         *float64       `json:"budget_usd,omitempty"`
	WithinBudget      bool           `json:"within_budget"`
	DayRemainingUSD   *float64       `json:"day_remaining_usd,omitempty"`
	MonthRemainingUSD *float64       `json:"month_remaining_usd,omitempty"`
	// Profile is the plan of the chosen scan profile.
	Profile *profile.Plan `json:"profile,omitempty"`
}

// ---------------------------------------------------------------- findings

type Location struct {
	File      string `json:"file"`
	StartLine int    `json:"start_line"`
	EndLine   int    `json:"end_line,omitempty"`
	Snippet   string `json:"snippet,omitempty"`
}

type ContextFactors struct {
	Reachable                  bool `json:"reachable"`
	InternetExposed            bool `json:"internet_exposed"`
	HandlesMoneyOrPersonalData bool `json:"handles_money_or_personal_data"`
}

type FindingSummary struct {
	UID          string    `json:"uid"`
	ID           string    `json:"id"`
	Seq          int64     `json:"seq"`
	ProjectID    string    `json:"project_id"`
	Kind         string    `json:"kind"`
	RuleID       string    `json:"rule_id"`
	CWE          string    `json:"cwe,omitempty"`
	Title        string    `json:"title"`
	Severity     string    `json:"severity"`
	Label        string    `json:"label"`
	Traced       bool      `json:"traced,omitempty"`
	Status       string    `json:"status"`
	Confidence   float64   `json:"confidence"`
	ContextScore float64   `json:"context_score"`
	Location     Location  `json:"location"`
	Source       string    `json:"source,omitempty"`
	FirstSeen    time.Time `json:"first_seen"`
	LastSeen     time.Time `json:"last_seen"`
	UpdatedAt    time.Time `json:"updated_at"`
	// Assignee is the person looking after the finding; empty for nobody.
	Assignee string `json:"assignee,omitempty"`
}

type LabelCounts struct {
	Verified int `json:"verified"`
	Likely   int `json:"likely"`
	Lead     int `json:"lead"`
}

type FindingCounts struct {
	BySeverity *SeverityCounts `json:"by_severity,omitempty"`
	ByLabel    *LabelCounts    `json:"by_label,omitempty"`
}

type FindingPage struct {
	Items      []FindingSummary `json:"items"`
	NextCursor *string          `json:"next_cursor"`
	Total      *int             `json:"total,omitempty"`
	Counts     *FindingCounts   `json:"counts,omitempty"`
}

type DataFlowStep struct {
	Index    int      `json:"index"`
	Role     string   `json:"role,omitempty"`
	Location Location `json:"location"`
	Symbol   string   `json:"symbol,omitempty"`
	Note     string   `json:"note,omitempty"`
}

type Proof struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"`
	Result  string `json:"result"`
	Summary string `json:"summary,omitempty"`
	// Steps are what was run, read from the signed evidence.
	Steps []ProofRunStep `json:"steps,omitempty"`
	RanAt time.Time      `json:"ran_at"`
}

// ProofRunStep is one run of a proof: what was sent or run, and what came back.
type ProofRunStep struct {
	Title    string `json:"title"`
	Request  string `json:"request,omitempty"`
	Response string `json:"response,omitempty"`
	Output   string `json:"output,omitempty"`
}

type Acceptance struct {
	Reason     string    `json:"reason"`
	Approver   string    `json:"approver"`
	ExpiresAt  time.Time `json:"expires_at"`
	AcceptedAt time.Time `json:"accepted_at"`
	AcceptedBy string    `json:"accepted_by,omitempty"`
}

type FindingEvent struct {
	ID        int64      `json:"id"`
	At        time.Time  `json:"at"`
	Actor     string     `json:"actor"`
	Kind      string     `json:"kind"`
	From      string     `json:"from,omitempty"`
	To        string     `json:"to,omitempty"`
	Reason    string     `json:"reason,omitempty"`
	Approver  string     `json:"approver,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	ScanID    string     `json:"scan_id,omitempty"`
}

type FindingDetail struct {
	FindingSummary
	Description string         `json:"description"`
	Remediation string         `json:"remediation,omitempty"`
	References  []string       `json:"references,omitempty"`
	CVSSVector  string         `json:"cvss_vector,omitempty"`
	Context     ContextFactors `json:"context"`
	// CVSS is the score of the flaw by itself, ScoreParts the steps behind
	// context_score, and MoneyAtRisk what it could cost by the numbers the
	// customer entered.
	CVSS          *findings.CVSS        `json:"cvss"`
	ScoreParts    []findings.ScorePart  `json:"score_parts"`
	MoneyAtRisk   *MoneyAtRisk          `json:"money_at_risk,omitempty"`
	DataFlow      []DataFlowStep        `json:"data_flow"`
	Proof         *Proof                `json:"proof"`
	EvidenceRef   string                `json:"evidence_ref,omitempty"`
	Evidence      *EvidenceVerification `json:"evidence"`
	Acceptance    *Acceptance           `json:"acceptance"`
	FirstSeenScan string                `json:"first_seen_scan,omitempty"`
	LastSeenScan  string                `json:"last_seen_scan,omitempty"`
	History       []FindingEvent        `json:"history"`
	Fixes         []FixSummary          `json:"fixes"`
	// BusinessImpact is the note on what the flaw would cost the business,
	// by a person or the tool that reported it (BusinessImpactBy).
	OwnerSource      string     `json:"owner_source,omitempty"`
	OwnerWhy         string     `json:"owner_why,omitempty"`
	BusinessImpact   string     `json:"business_impact,omitempty"`
	BusinessImpactBy string     `json:"business_impact_by,omitempty"`
	BusinessImpactAt *time.Time `json:"business_impact_at,omitempty"`
	// Occurrences are the other stored findings with the same flaw in this
	// project (same rule class, or linked variants); OccurrencesTotal
	// counts them all when the list is cut.
	Occurrences      []FindingOccurrence `json:"occurrences"`
	OccurrencesTotal int                 `json:"occurrences_total"`
}

// MoneyAtRisk is worked out only from numbers the customer entered.
type MoneyAtRisk struct {
	Amount   float64 `json:"amount"`
	Currency string  `json:"currency"`
	How      string  `json:"how"`
	Serious  bool    `json:"serious"`
}

// FindingOccurrence is another place the same flaw was found.
type FindingOccurrence struct {
	UID      string   `json:"uid"`
	ID       string   `json:"id"`
	Title    string   `json:"title"`
	Severity string   `json:"severity"`
	Label    string   `json:"label"`
	Status   string   `json:"status"`
	Location Location `json:"location"`
	Assignee string   `json:"assignee,omitempty"`
}

type UpdateFindingRequest struct {
	Status    string     `json:"status,omitempty"`
	Reason    string     `json:"reason,omitempty"`
	Approver  string     `json:"approver,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	// Assignee gives the finding to a person (name or email); "" gives it
	// to nobody and "me" to the person using this console. Not for bulk.
	Assignee *string `json:"assignee,omitempty"`
	// BusinessImpact replaces the business impact note; "" clears it.
	BusinessImpact *string `json:"business_impact,omitempty"`
}

type BulkStatusRequest struct {
	UpdateFindingRequest
	IDs []string `json:"ids"`
}

type BulkItemResult struct {
	UID            string   `json:"uid"`
	ID             string   `json:"id,omitempty"`
	OK             bool     `json:"ok"`
	PreviousStatus string   `json:"previous_status,omitempty"`
	Status         string   `json:"status,omitempty"`
	Error          *Problem `json:"error,omitempty"`
}

type BulkStatusResult struct {
	Updated       int              `json:"updated"`
	Failed        int              `json:"failed"`
	Results       []BulkItemResult `json:"results"`
	UndoToken     *string          `json:"undo_token"`
	UndoExpiresAt *time.Time       `json:"undo_expires_at,omitempty"`
}

type SavedView struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Query     string     `json:"query"`
	Sort      string     `json:"sort,omitempty"`
	Builtin   bool       `json:"builtin"`
	CreatedAt *time.Time `json:"created_at,omitempty"`
}

type SavedViewInput struct {
	Name  string `json:"name"`
	Query string `json:"query"`
	Sort  string `json:"sort,omitempty"`
}

// ---------------------------------------------------------------- fixes

type TestSummary struct {
	Status  string `json:"status"`
	Passed  int    `json:"passed"`
	Failed  int    `json:"failed"`
	Skipped int    `json:"skipped"`
}

type FixCandidate struct {
	No            int         `json:"no"`
	Rank          int         `json:"rank"`
	Summary       string      `json:"summary"`
	VerifierScore *float64    `json:"verifier_score,omitempty"`
	FilesChanged  int         `json:"files_changed"`
	LinesAdded    int         `json:"lines_added"`
	LinesRemoved  int         `json:"lines_removed"`
	Tests         TestSummary `json:"tests"`
	ProofAfter    string      `json:"proof_after,omitempty"`
	fixCandidateMore
}

type PullRequest struct {
	URL    string `json:"url"`
	Number int    `json:"number"`
	State  string `json:"state"`
	Branch string `json:"branch,omitempty"`
	pullMore
}

type FixSummary struct {
	ID           string       `json:"id"`
	FindingUID   string       `json:"finding_uid"`
	FindingID    string       `json:"finding_id"`
	FindingTitle string       `json:"finding_title,omitempty"`
	Status       string       `json:"status"`
	PR           *PullRequest `json:"pr"`
	CreatedAt    time.Time    `json:"created_at"`
	UpdatedAt    *time.Time   `json:"updated_at,omitempty"`
	fixSummaryMore
}

type Fix struct {
	FixSummary
	Candidates      []FixCandidate `json:"candidates"`
	ChosenCandidate int            `json:"chosen_candidate,omitempty"`
	ApprovalID      string         `json:"approval_id,omitempty"`
	SpentUSD        *float64       `json:"spent_usd,omitempty"`
	Error           *Problem       `json:"error,omitempty"`
	fixMore
}

type TestCase struct {
	Name           string `json:"name"`
	Status         string `json:"status"`
	BaselineStatus string `json:"baseline_status,omitempty"`
	DurationMS     *int64 `json:"duration_ms,omitempty"`
	Message        string `json:"message,omitempty"`
}

type TestRun struct {
	Status     string       `json:"status"`
	Command    string       `json:"command,omitempty"`
	Passed     int          `json:"passed"`
	Failed     int          `json:"failed"`
	Skipped    int          `json:"skipped"`
	DurationMS *int64       `json:"duration_ms,omitempty"`
	Cases      []TestCase   `json:"cases"`
	Baseline   *TestSummary `json:"baseline"`
	Log        string       `json:"log,omitempty"`
}

// ---------------------------------------------------------------- guard

type Agent struct {
	ID             string     `json:"id"`
	Name           string     `json:"name"`
	Owner          string     `json:"owner,omitempty"`
	Team           string     `json:"team,omitempty"`
	Kind           string     `json:"kind"`
	Tool           string     `json:"tool,omitempty"`
	Mode           string     `json:"mode"`
	Status         string     `json:"status"`
	Guarded        bool       `json:"guarded"`
	Environment    string     `json:"environment,omitempty"`
	PolicyID       string     `json:"policy_id,omitempty"`
	PolicyVersion  *int       `json:"policy_version,omitempty"`
	HooksInstalled *bool      `json:"hooks_installed,omitempty"`
	LastSeenAt     *time.Time `json:"last_seen_at,omitempty"`
	Calls24h       *int       `json:"calls_24h,omitempty"`
	Blocked24h     *int       `json:"blocked_24h,omitempty"`
	CostUSD24h     *float64   `json:"cost_usd_24h,omitempty"`
	StoppedByKill  *bool      `json:"stopped_by_kill,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
}

type PolicySummary struct {
	ID            string    `json:"id"`
	Scope         string    `json:"scope"`
	Target        string    `json:"target,omitempty"`
	Version       int       `json:"version"`
	Mode          string    `json:"mode"`
	EffectiveMode string    `json:"effective_mode"`
	Signed        bool      `json:"signed"`
	SignedBy      string    `json:"signed_by,omitempty"`
	Rules         *int      `json:"rules,omitempty"`
	UpdatedAt     time.Time `json:"updated_at"`
	UpdatedBy     string    `json:"updated_by,omitempty"`
}

type Policy struct {
	PolicySummary
	YAML string `json:"yaml"`
}

type PolicyLintIssue struct {
	Severity string `json:"severity"`
	Message  string `json:"message"`
	Line     int    `json:"line,omitempty"`
	Column   int    `json:"column,omitempty"`
	RuleID   string `json:"rule_id,omitempty"`
}

type PolicyLintResult struct {
	Valid  bool              `json:"valid"`
	Mode   string            `json:"mode,omitempty"`
	Rules  *int              `json:"rules,omitempty"`
	Issues []PolicyLintIssue `json:"issues"`
}

type DecisionCounts struct {
	Allowed        int `json:"allowed"`
	Denied         int `json:"denied"`
	Approved       int `json:"approved"`
	DeniedByPerson int `json:"denied_by_person"`
	TimedOut       int `json:"timed_out"`
	Quarantined    int `json:"quarantined"`
	Stopped        int `json:"stopped"`
}

type GuardSession struct {
	ID          string         `json:"id"`
	AgentID     string         `json:"agent_id"`
	AgentName   string         `json:"agent_name"`
	StartedAt   time.Time      `json:"started_at"`
	EndedAt     *time.Time     `json:"ended_at,omitempty"`
	Calls       int            `json:"calls"`
	CostUSD     float64        `json:"cost_usd"`
	Decisions   DecisionCounts `json:"decisions"`
	HashHead    string         `json:"hash_head"`
	ChangedData *bool          `json:"changed_data,omitempty"`
}

type ChainVerification struct {
	Result       string     `json:"result"`
	CheckedCalls int        `json:"checked_calls"`
	HeadHash     string     `json:"head_hash"`
	BrokenAtSeq  *int64     `json:"broken_at_seq,omitempty"`
	Reasons      []string   `json:"reasons,omitempty"`
	CheckedAt    *time.Time `json:"checked_at,omitempty"`
}

type GuardSessionDetail struct {
	GuardSession
	Chain         ChainVerification `json:"chain"`
	PolicyID      string            `json:"policy_id,omitempty"`
	PolicyVersion *int              `json:"policy_version,omitempty"`
	EvidenceRef   string            `json:"evidence_ref,omitempty"`
}

type GuardCall struct {
	Seq            int64          `json:"seq"`
	TS             time.Time      `json:"ts"`
	Tool           string         `json:"tool"`
	ArgsRedacted   map[string]any `json:"args_redacted,omitempty"`
	ResultRedacted map[string]any `json:"result_redacted,omitempty"`
	Decision       string         `json:"decision"`
	RuleID         string         `json:"rule_id,omitempty"`
	Reason         string         `json:"reason,omitempty"`
	ApprovalID     string         `json:"approval_id,omitempty"`
	LatencyMS      float64        `json:"latency_ms"`
	CostUSD        *float64       `json:"cost_usd,omitempty"`
	PrevHash       string         `json:"prev_hash"`
	Hash           string         `json:"hash"`
}

type ReplaySummary struct {
	WouldAllow int `json:"would_allow"`
	WouldDeny  int `json:"would_deny"`
	WouldHold  int `json:"would_hold"`
}

type ReplayChange struct {
	Seq      int64  `json:"seq"`
	Tool     string `json:"tool"`
	Recorded string `json:"recorded"`
	Replayed string `json:"replayed"`
	RuleID   string `json:"rule_id,omitempty"`
}

type ReplayResult struct {
	SessionID     string         `json:"session_id"`
	PolicyVersion *int           `json:"policy_version,omitempty"`
	Calls         int            `json:"calls"`
	Summary       ReplaySummary  `json:"summary"`
	Changed       []ReplayChange `json:"changed"`
}

type KillSwitchOn struct {
	Scope         string    `json:"scope"`
	Target        string    `json:"target,omitempty"`
	TargetLabel   string    `json:"target_label,omitempty"`
	EngagedAt     time.Time `json:"engaged_at"`
	EngagedBy     Actor     `json:"engaged_by"`
	Trigger       string    `json:"trigger,omitempty"`
	Reason        string    `json:"reason,omitempty"`
	StoppedAgents int       `json:"stopped_agents"`
}

type LastResume struct {
	Scope     string     `json:"scope,omitempty"`
	Target    string     `json:"target,omitempty"`
	ResumedAt *time.Time `json:"resumed_at,omitempty"`
	ResumedBy *Actor     `json:"resumed_by,omitempty"`
	Reason    string     `json:"reason,omitempty"`
}

type KillState struct {
	GlobalEngaged bool           `json:"global_engaged"`
	Switches      []KillSwitchOn `json:"switches"`
	LastResume    *LastResume    `json:"last_resume,omitempty"`
}

type KillRequest struct {
	Scope  string `json:"scope"`
	Target string `json:"target,omitempty"`
	Hard   bool   `json:"hard,omitempty"`
	Reason string `json:"reason,omitempty"`
}

type KillResult struct {
	Scope   string    `json:"scope"`
	Target  string    `json:"target,omitempty"`
	Stopped int       `json:"stopped"`
	MS      int64     `json:"ms"`
	State   KillState `json:"state"`
}

type ResumeRequest struct {
	Scope  string `json:"scope"`
	Target string `json:"target,omitempty"`
	Reason string `json:"reason"`
	// ApprovalID is the request the person confirmed on their device.
	ApprovalID string `json:"approval_id,omitempty"`
}

type KillEvent struct {
	ID            string     `json:"id"`
	Scope         string     `json:"scope"`
	Target        string     `json:"target,omitempty"`
	TargetLabel   string     `json:"target_label,omitempty"`
	EngagedAt     time.Time  `json:"engaged_at"`
	EngagedBy     Actor      `json:"engaged_by"`
	Trigger       string     `json:"trigger,omitempty"`
	Reason        string     `json:"reason,omitempty"`
	StoppedAgents int        `json:"stopped_agents"`
	MS            *int64     `json:"ms,omitempty"`
	ResumedAt     *time.Time `json:"resumed_at,omitempty"`
	ResumedBy     *Actor     `json:"resumed_by,omitempty"`
	ResumeReason  string     `json:"resume_reason,omitempty"`
}

type SetAgentModeRequest struct {
	Mode   string `json:"mode"`
	Reason string `json:"reason"`
}

type SignPolicyRequest struct {
	Version int    `json:"version"`
	Reason  string `json:"reason,omitempty"`
}

// ---------------------------------------------------------------- approvals

type ToolCallInfo struct {
	Tool         string         `json:"tool,omitempty"`
	ArgsRedacted map[string]any `json:"args_redacted,omitempty"`
}

type Approval struct {
	ID           string        `json:"id"`
	Kind         string        `json:"kind"`
	Title        string        `json:"title"`
	Summary      string        `json:"summary,omitempty"`
	Subject      *SubjectRef   `json:"subject,omitempty"`
	RequestedBy  Actor         `json:"requested_by"`
	Environment  string        `json:"environment,omitempty"`
	Level        *int          `json:"level,omitempty"`
	ToolCall     *ToolCallInfo `json:"tool_call,omitempty"`
	PolicyRuleID string        `json:"policy_rule_id,omitempty"`
	Undo         string        `json:"undo"`
	// NotShown says what the title leaves out; WholeAction is all of it.
	NotShown    string     `json:"not_shown,omitempty"`
	WholeAction string     `json:"whole_action,omitempty"`
	Approvers   []string   `json:"approvers,omitempty"`
	State       string     `json:"state"`
	DecidedBy   *Actor     `json:"decided_by,omitempty"`
	DecidedAt   *time.Time `json:"decided_at,omitempty"`
	Reason      string     `json:"reason,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	ExpiresAt   time.Time  `json:"expires_at"`
	OnTimeout   string     `json:"on_timeout"`
}

type DecideApprovalRequest struct {
	Decision string `json:"decision"`
	Reason   string `json:"reason,omitempty"`
	// Confirmation comes with an approval that needs the person's device.
	Confirmation *DeviceConfirmation `json:"confirmation,omitempty"`
}

// ---------------------------------------------------------------- recovery

type SourceCheck struct {
	Name       string `json:"name"`
	OK         bool   `json:"ok"`
	Message    string `json:"message,omitempty"`
	FixCommand string `json:"fix_command,omitempty"`
}

type CaptureSource struct {
	ID             string        `json:"id"`
	Kind           string        `json:"kind"`
	Name           string        `json:"name"`
	Status         string        `json:"status"`
	Checks         []SourceCheck `json:"checks"`
	RetentionDays  int           `json:"retention_days"`
	OldestChangeAt *time.Time    `json:"oldest_change_at,omitempty"`
	LastChangeAt   *time.Time    `json:"last_change_at,omitempty"`
	Changes24h     *int          `json:"changes_24h,omitempty"`
	Method         string        `json:"method,omitempty"`
	MethodNote     string        `json:"method_note,omitempty"`
	CleanedAt      *time.Time    `json:"cleaned_at,omitempty"`
	NextCleanupAt  *time.Time    `json:"next_cleanup_at,omitempty"`
}

type RecoverySession struct {
	SessionID  string     `json:"session_id"`
	AgentID    string     `json:"agent_id,omitempty"`
	AgentName  string     `json:"agent_name"`
	StartedAt  time.Time  `json:"started_at"`
	EndedAt    *time.Time `json:"ended_at,omitempty"`
	Changes    int        `json:"changes"`
	Sources    []string   `json:"sources"`
	Tables     []string   `json:"tables,omitempty"`
	RecoveryID string     `json:"recovery_id,omitempty"`
	Recovered  bool       `json:"recovered,omitempty"`
	NewChanges int        `json:"new_changes,omitempty"`
}

type RecoveryTotals struct {
	Restore  int `json:"restore"`
	Merge    int `json:"merge"`
	Conflict int `json:"conflict"`
	Delete   int `json:"delete"`
	Void     int `json:"void"`
	Reinsert int `json:"reinsert"`
	Keep     int `json:"keep"`
	Tables   int `json:"tables"`
}

type Recovery struct {
	ID             string          `json:"id"`
	IncidentID     string          `json:"incident_id,omitempty"`
	SessionIDs     []string        `json:"session_ids"`
	Status         string          `json:"status"`
	PlanHash       string          `json:"plan_hash,omitempty"`
	ApprovalID     string          `json:"approval_id,omitempty"`
	ApprovedBy     *Actor          `json:"approved_by,omitempty"`
	Totals         *RecoveryTotals `json:"totals,omitempty"`
	CreatedAt      time.Time       `json:"created_at"`
	AppliedAt      *time.Time      `json:"applied_at,omitempty"`
	VerifiedAt     *time.Time      `json:"verified_at,omitempty"`
	UndoneAt       *time.Time      `json:"undone_at,omitempty"`
	FailureReasons []string        `json:"failure_reasons,omitempty"`
	EvidenceRef    string          `json:"evidence_ref,omitempty"`
	Notes          []string        `json:"notes,omitempty"`
	RecoveredIn    []string        `json:"recovered_in,omitempty"`
	CanContinue    bool            `json:"can_continue,omitempty"`
}

type RecoveryConflict struct {
	Field       string `json:"field"`
	Original    any    `json:"original,omitempty"`
	AgentValue  any    `json:"agent_value,omitempty"`
	LaterValue  any    `json:"later_value,omitempty"`
	LaterActor  *Actor `json:"later_actor,omitempty"`
	DefaultKeep string `json:"default_keep,omitempty"`
}

type RecoveryOperation struct {
	Seq            int                `json:"seq"`
	Action         string             `json:"action"`
	Source         string             `json:"source"`
	Table          string             `json:"table"`
	PK             map[string]any     `json:"pk"`
	FieldsRestored []string           `json:"fields_restored,omitempty"`
	HumanEditsKept []string           `json:"human_edits_kept,omitempty"`
	Before         map[string]any     `json:"before,omitempty"`
	Current        map[string]any     `json:"current,omitempty"`
	Target         map[string]any     `json:"target,omitempty"`
	Conflicts      []RecoveryConflict `json:"conflicts,omitempty"`
	Note           string             `json:"note,omitempty"`
	NeedsChoice    bool               `json:"needs_choice,omitempty"`
	CanGoBack      bool               `json:"can_go_back,omitempty"`
}

// RecoveryTable is a table that comes back before the rows are handled.
type RecoveryTable struct {
	Seq         int       `json:"seq"`
	Source      string    `json:"source"`
	Table       string    `json:"table"`
	Action      string    `json:"action"`
	Title       string    `json:"title"`
	Cause       string    `json:"cause"`
	Statement   string    `json:"statement,omitempty"`
	At          time.Time `json:"at"`
	Steps       []string  `json:"steps"`
	Kept        []string  `json:"kept,omitempty"`
	RowsBack    int64     `json:"rows_back"`
	Note        string    `json:"note"`
	NeedsChoice bool      `json:"needs_choice,omitempty"`
	CanGoBack   bool      `json:"can_go_back,omitempty"`
	Chosen      string    `json:"chosen,omitempty"`
}

type RecoveryFieldCount struct {
	Field string `json:"field"`
	Rows  int    `json:"rows"`
}

// RecoveryRowGroup stands for many rows that change in the same way.
type RecoveryRowGroup struct {
	Source string               `json:"source"`
	Table  string               `json:"table"`
	Action string               `json:"action"`
	Rows   int                  `json:"rows"`
	Fields []RecoveryFieldCount `json:"fields"`
	Note   string               `json:"note"`
	Sample []RecoveryOperation  `json:"sample"`
}

type RecoveryNote struct {
	Source string `json:"source"`
	Text   string `json:"text"`
}

type MoneyImpactOut struct {
	AmountMinor int64  `json:"amount_minor"`
	Currency    string `json:"currency"`
	Direction   string `json:"direction,omitempty"`
}

type RecoveryImpact struct {
	Rows      int              `json:"rows"`
	Customers int              `json:"customers"`
	Orders    int              `json:"orders"`
	Money     []MoneyImpactOut `json:"money"`
}

type MoneyTask struct {
	Amount   Money  `json:"amount"`
	Customer string `json:"customer,omitempty"`
	Order    string `json:"order,omitempty"`
	Reason   string `json:"reason"`
}

type RecoveryPreview struct {
	RecoveryID  string              `json:"recovery_id"`
	PlanHash    string              `json:"plan_hash"`
	GeneratedAt time.Time           `json:"generated_at"`
	Totals      RecoveryTotals      `json:"totals"`
	Impact      RecoveryImpact      `json:"impact"`
	MoneyTasks  []MoneyTask         `json:"money_tasks,omitempty"`
	MoneyTotal  int                 `json:"money_tasks_total,omitempty"`
	Undecided   int                 `json:"undecided,omitempty"`
	Tables      []RecoveryTable     `json:"tables,omitempty"`
	Groups      []RecoveryRowGroup  `json:"groups,omitempty"`
	Notes       []RecoveryNote      `json:"notes,omitempty"`
	Operations  []RecoveryOperation `json:"operations"`
	NextCursor  *string             `json:"next_cursor"`
}

type ConflictChoice struct {
	Seq   int    `json:"seq"`
	Field string `json:"field"`
	Keep  string `json:"keep"`
}

type ApplyRecoveryRequest struct {
	PlanHash        string           `json:"plan_hash"`
	ConflictChoices []ConflictChoice `json:"conflict_choices,omitempty"`
	// LeaveBlocked leaves everything that cannot be put back as it is.
	LeaveBlocked bool `json:"leave_blocked,omitempty"`
}

type CheckLine struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

type RecoveryCheckResult struct {
	Result    string      `json:"result"`
	Checks    []CheckLine `json:"checks"`
	CheckedAt time.Time   `json:"checked_at"`
}

// ---------------------------------------------------------------- events

// RuntimeEvent is one entry of the event stream and history.
type RuntimeEvent struct {
	ID        string         `json:"id"`
	TS        time.Time      `json:"ts"`
	Source    string         `json:"source"`
	Kind      string         `json:"kind"`
	Severity  string         `json:"severity,omitempty"`
	ActorKind string         `json:"actor_kind"`
	ActorName string         `json:"actor_name,omitempty"`
	AgentID   string         `json:"agent_id,omitempty"`
	Title     string         `json:"title"`
	Summary   string         `json:"summary,omitempty"`
	Subject   *SubjectRef    `json:"subject,omitempty"`
	Payload   map[string]any `json:"payload,omitempty"`
}

type BlockRule struct {
	ID        string      `json:"id"`
	Title     string      `json:"title"`
	Kind      string      `json:"kind"`
	Match     string      `json:"match"`
	Scope     string      `json:"scope,omitempty"`
	State     string      `json:"state"`
	Finding   *SubjectRef `json:"finding,omitempty"`
	CreatedBy Actor       `json:"created_by"`
	CreatedAt time.Time   `json:"created_at"`
	ExpiresAt *time.Time  `json:"expires_at,omitempty"`
	HitsToday *int        `json:"hits_24h,omitempty"`
	LastHitAt *time.Time  `json:"last_hit_at,omitempty"`
	EndedAt   *time.Time  `json:"ended_at,omitempty"`
	EndedBy   *Actor      `json:"ended_by,omitempty"`
	EndReason string      `json:"end_reason,omitempty"`
}

// ---------------------------------------------------------------- assets

type Asset struct {
	ID             string     `json:"id"`
	Kind           string     `json:"kind"`
	Value          string     `json:"value"`
	Env            string     `json:"env"`
	Status         string     `json:"status"`
	ProofMethod    string     `json:"proof_method,omitempty"`
	ProofRecord    string     `json:"proof_record,omitempty"`
	VerifyFilePath string     `json:"verify_file_path,omitempty"`
	DNSNames       []string   `json:"dns_names,omitempty"`
	VerifyFileURL  string     `json:"verify_file_url,omitempty"`
	VerifiedAt     *time.Time `json:"verified_at,omitempty"`
	ExpiresAt      *time.Time `json:"expires_at,omitempty"`
	LastCheckedAt  *time.Time `json:"last_checked_at,omitempty"`
	LastError      string     `json:"last_error,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
}

type AddAssetRequest struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
	Env   string `json:"env"`
}

type AssetVerifyResult struct {
	Asset    Asset    `json:"asset"`
	Verified bool     `json:"verified"`
	Method   string   `json:"method,omitempty"`
	Tried    []string `json:"tried"`
	Problems []string `json:"problems,omitempty"`
	Revoked  bool     `json:"revoked,omitempty"`
}

// ---------------------------------------------------------------- reports

type GenerateReportRequest struct {
	Kind      string         `json:"kind"`
	Format    string         `json:"format"`
	ProjectID string         `json:"project_id,omitempty"`
	Subject   *SubjectRef    `json:"subject,omitempty"`
	Filters   map[string]any `json:"filters,omitempty"`
}

type Report struct {
	ID        string     `json:"id"`
	Kind      string     `json:"kind"`
	Format    string     `json:"format"`
	Title     string     `json:"title,omitempty"`
	Status    string     `json:"status"`
	SizeBytes *int64     `json:"size_bytes,omitempty"`
	Filename  string     `json:"filename,omitempty"`
	Signed    *bool      `json:"signed,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
	ReadyAt   *time.Time `json:"ready_at,omitempty"`
	Error     *Problem   `json:"error,omitempty"`
}

// ---------------------------------------------------------------- evidence

type EvidenceSubject struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	OK     bool   `json:"ok"`
}

type EvidenceVerification struct {
	Result      string            `json:"result"`
	Reasons     []string          `json:"reasons"`
	KeyID       string            `json:"key_id,omitempty"`
	Kind        string            `json:"kind,omitempty"`
	Tool        string            `json:"tool,omitempty"`
	ToolVersion string            `json:"tool_version,omitempty"`
	Commit      string            `json:"commit,omitempty"`
	SignedAt    *time.Time        `json:"signed_at,omitempty"`
	Subjects    []EvidenceSubject `json:"subjects,omitempty"`
	CheckedAt   time.Time         `json:"checked_at"`
}

// ---------------------------------------------------------------- settings

type ModelInfo struct {
	Ref           string   `json:"ref"`
	Provider      string   `json:"provider"`
	Model         string   `json:"model"`
	Label         string   `json:"label,omitempty"`
	Local         bool     `json:"local"`
	PriceKnown    bool     `json:"price_known"`
	InputPerMTok  *float64 `json:"input_per_mtok,omitempty"`
	OutputPerMTok *float64 `json:"output_per_mtok,omitempty"`
}

type ProviderInfo struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"`
	Name    string `json:"name,omitempty"`
	BaseURL string `json:"base_url,omitempty"`
	// KeyConfigured is true only when a key is stored. A provider that
	// needs none and has none reports false, with KeySource "not_needed".
	KeyConfigured bool   `json:"key_configured"`
	KeySource     string `json:"key_source,omitempty"`
	Local         bool   `json:"local"`
}

type ModelChoice struct {
	Default   *string  `json:"default,omitempty"`
	Verifier  *string  `json:"verifier,omitempty"`
	Local     *string  `json:"local,omitempty"`
	Fallbacks []string `json:"fallbacks,omitempty"`
}

type ModelSettings struct {
	Default   string         `json:"default,omitempty"`
	Verifier  string         `json:"verifier,omitempty"`
	Local     string         `json:"local,omitempty"`
	Fallbacks []string       `json:"fallbacks,omitempty"`
	Routing   string         `json:"routing,omitempty"`
	Providers []ProviderInfo `json:"providers"`
	Models    []ModelInfo    `json:"models"`
}

type ModelTestResult struct {
	OK        bool     `json:"ok"`
	Model     string   `json:"model"`
	LatencyMS *int64   `json:"latency_ms,omitempty"`
	CostUSD   *float64 `json:"cost_usd,omitempty"`
	ErrorKind string   `json:"error_kind,omitempty"`
	Message   string   `json:"message,omitempty"`
}

type BudgetLimits struct {
	PerCommandUSD float64 `json:"per_command_usd"`
	PerDayUSD     float64 `json:"per_day_usd"`
	PerMonthUSD   float64 `json:"per_month_usd"`
	AlertAt       float64 `json:"alert_at"`
}

type BudgetWindow struct {
	Window       string  `json:"window"`
	Team         string  `json:"team,omitempty"`
	Period       string  `json:"period"`
	LimitUSD     float64 `json:"limit_usd"`
	SpentUSD     float64 `json:"spent_usd"`
	RemainingUSD float64 `json:"remaining_usd"`
}

type ModelUsage struct {
	Provider     string  `json:"provider"`
	Model        string  `json:"model"`
	Calls        int64   `json:"calls"`
	InputTokens  int64   `json:"input_tokens"`
	OutputTokens int64   `json:"output_tokens"`
	CostUSD      float64 `json:"cost_usd"`
}

type BudgetSettings struct {
	BudgetLimits
	Windows []BudgetWindow `json:"windows"`
	Usage   []ModelUsage   `json:"usage"`
}

type Raised struct {
	By     Actor     `json:"by"`
	Reason string    `json:"reason"`
	At     time.Time `json:"at"`
}

type EnvironmentAutomation struct {
	Environment     string  `json:"environment"`
	Level           int     `json:"level"`
	MaxLevel        int     `json:"max_level"`
	DefaultMaxLevel int     `json:"default_max_level"`
	Raised          *Raised `json:"raised,omitempty"`
}

type AutomationSettings struct {
	Environments []EnvironmentAutomation `json:"environments"`
	CanRaise     bool                    `json:"can_raise"`
}

type NotificationEvents struct {
	CriticalFindings bool `json:"critical_findings"`
	Approvals        bool `json:"approvals"`
	KillSwitch       bool `json:"kill_switch"`
	Budget           bool `json:"budget"`
	Recovery         bool `json:"recovery"`
	Desktop          bool `json:"desktop"`
}

type LastDelivery struct {
	OK    *bool      `json:"ok,omitempty"`
	At    *time.Time `json:"at,omitempty"`
	Error string     `json:"error,omitempty"`
}

type NotificationChannelInfo struct {
	Channel      string        `json:"channel"`
	Configured   bool          `json:"configured"`
	Label        string        `json:"label,omitempty"`
	LastDelivery *LastDelivery `json:"last_delivery,omitempty"`
}

type NotificationSettings struct {
	NotificationEvents
	Channels []NotificationChannelInfo `json:"channels"`
}

type NotificationTestResult struct {
	OK      bool   `json:"ok"`
	Channel string `json:"channel"`
	Message string `json:"message,omitempty"`
}

type Preferences struct {
	SoundEnabled bool   `json:"sound_enabled"`
	Theme        string `json:"theme"`
	Quality3D    string `json:"quality_3d"`
}

// AICheckSettings is Guard's optional AI result check (guard.ai_check). It is
// off unless the owner turns it on, because it sends tool results to a model.
type AICheckSettings struct {
	Enabled bool   `json:"enabled"`
	Model   string `json:"model"`
	// TimeoutSeconds bounds one check; 0 means the default.
	TimeoutSeconds int `json:"timeout_seconds"`
}

// GuardSettings is what the console shows for Guard's own settings: the AI
// check, plus the models already configured (so the model can be chosen from
// a list) and the default timeout.
type GuardSettings struct {
	AICheck        AICheckSettings `json:"ai_check"`
	Models         []ModelInfo     `json:"models"`
	DefaultTimeout int             `json:"default_timeout_seconds"`
	MaxTimeout     int             `json:"max_timeout_seconds"`
}

// ---------------------------------------------------------------- coverage

type HowToCover struct {
	Title   string `json:"title,omitempty"`
	Command string `json:"command,omitempty"`
	DocURL  string `json:"doc_url,omitempty"`
}

type CoverageDomain struct {
	Key                   string      `json:"key"`
	Name                  string      `json:"name"`
	State                 string      `json:"state"`
	Controls              int         `json:"controls"`
	OpenFindings          int         `json:"open_findings"`
	OpenConfirmedCritical *int        `json:"open_confirmed_critical,omitempty"`
	HowToCover            *HowToCover `json:"how_to_cover,omitempty"`
}

type Coverage struct {
	Domains []CoverageDomain `json:"domains"`
	Summary map[string]int   `json:"summary"`
}

type Control struct {
	ID             string     `json:"id"`
	Domain         string     `json:"domain"`
	Name           string     `json:"name"`
	Vendor         string     `json:"vendor,omitempty"`
	Kind           string     `json:"kind,omitempty"`
	State          string     `json:"state"`
	Health         string     `json:"health"`
	Detail         string     `json:"detail,omitempty"`
	LastVerifiedAt *time.Time `json:"last_verified_at,omitempty"`
}

type PlaybookSimulation struct {
	Status         string     `json:"status"`
	RanAt          *time.Time `json:"ran_at,omitempty"`
	EventsReplayed *int       `json:"events_replayed,omitempty"`
	WouldAct       *int       `json:"would_act,omitempty"`
	WouldHold      *int       `json:"would_hold,omitempty"`
	ReportID       string     `json:"report_id,omitempty"`
}

type Playbook struct {
	ID         string              `json:"id"`
	Name       string              `json:"name"`
	Trigger    string              `json:"trigger"`
	Actions    []string            `json:"actions"`
	Level      int                 `json:"level"`
	MaxLevel   int                 `json:"max_level"`
	Scope      string              `json:"scope,omitempty"`
	Enabled    bool                `json:"enabled"`
	ApprovedBy *Actor              `json:"approved_by,omitempty"`
	Simulation *PlaybookSimulation `json:"simulation"`
}

// IntelAlert is one early-warning advisory alert: a new or newly dangerous
// public advisory that affects one of the project's dependencies. The
// continuous CVE-intel runner raises these; `priority_text` is the words to
// show (a flaw being exploited in the wild reads "Act now (exploited in the
// wild)"). An auto-opened alert is a lead, never a verified finding.
type IntelAlert struct {
	ID             string     `json:"id"`
	Priority       string     `json:"priority"`
	PriorityText   string     `json:"priority_text"`
	Project        string     `json:"project"`
	Advisory       string     `json:"advisory"`
	Ecosystem      string     `json:"ecosystem"`
	Package        string     `json:"package"`
	Version        string     `json:"version"`
	Title          string     `json:"title"`
	Reason         string     `json:"reason"`
	SignalAt       time.Time  `json:"signal_at"`
	CreatedAt      time.Time  `json:"created_at"`
	Acknowledged   bool       `json:"acknowledged"`
	AcknowledgedAt *time.Time `json:"acknowledged_at,omitempty"`
}

// ---------------------------------------------------------------- incidents

type Incident struct {
	ID              string     `json:"id"`
	Title           string     `json:"title"`
	Kind            string     `json:"kind"`
	Severity        string     `json:"severity"`
	Status          string     `json:"status"`
	StartedAt       time.Time  `json:"started_at"`
	DetectedAt      *time.Time `json:"detected_at,omitempty"`
	DetectedBy      string     `json:"detected_by,omitempty"`
	ContainedAt     *time.Time `json:"contained_at,omitempty"`
	ClosedAt        *time.Time `json:"closed_at,omitempty"`
	ImpactCustomers *int       `json:"impact_customers,omitempty"`
	ImpactRevenue   *Money     `json:"impact_revenue,omitempty"`
	RecoveryIDs     []string   `json:"recovery_ids,omitempty"`
	NextDeadlineAt  *time.Time `json:"next_deadline_at,omitempty"`
}

type TimelineEntry struct {
	ID      string      `json:"id"`
	TS      time.Time   `json:"ts"`
	Kind    string      `json:"kind"`
	Title   string      `json:"title"`
	Detail  string      `json:"detail,omitempty"`
	Actor   Actor       `json:"actor"`
	Subject *SubjectRef `json:"subject,omitempty"`
}

type Deadline struct {
	ID             string     `json:"id"`
	Regime         string     `json:"regime"`
	Label          string     `json:"label"`
	StartedAt      time.Time  `json:"started_at"`
	DueAt          time.Time  `json:"due_at"`
	Status         string     `json:"status"`
	DraftReportID  string     `json:"draft_report_id,omitempty"`
	FiledBy        *Actor     `json:"filed_by,omitempty"`
	FiledAt        *time.Time `json:"filed_at,omitempty"`
	Reference      string     `json:"reference,omitempty"`
	Recipient      string     `json:"recipient,omitempty"`
	LegalReference string     `json:"legal_reference,omitempty"`
	Content        string     `json:"content,omitempty"`
	Note           string     `json:"note,omitempty"`
}
