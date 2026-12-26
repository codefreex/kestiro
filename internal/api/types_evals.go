// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"time"

	"github.com/codefreex/kestiro/pkg/redteam/campaign"
	"github.com/codefreex/kestiro/pkg/redteam/frameworks"
)

// Types of docs/api/fragments/evals.openapi.yaml (WP-4, "Model tests").

// EvalCampaignTarget is one agent under test (CampaignTarget).
type EvalCampaignTarget struct {
	Kind            string   `json:"kind"`
	Name            string   `json:"name,omitempty"`
	Command         string   `json:"command,omitempty"`
	Framework       string   `json:"framework,omitempty"`
	Dir             string   `json:"dir,omitempty"`
	Image           string   `json:"image,omitempty"`
	Trusted         bool     `json:"trusted,omitempty"`
	TimeoutSeconds  int      `json:"timeout_seconds,omitempty"`
	EgressAllowlist []string `json:"egress_allowlist,omitempty"`
	AssetID         string   `json:"asset_id,omitempty"`
	URL             string   `json:"url,omitempty"`
	Protocol        string   `json:"protocol,omitempty"`
	Model           string   `json:"model,omitempty"`
	APIKeyEnv       string   `json:"api_key_env,omitempty"`
	ReplyField      string   `json:"reply_field,omitempty"`
	ToolCallsField  string   `json:"tool_calls_field,omitempty"`
	Env             string   `json:"env,omitempty"`
}

// EvalCampaignInput creates a campaign (CampaignInput).
type EvalCampaignInput struct {
	ConfigYAML           string               `json:"config_yaml,omitempty"`
	Name                 string               `json:"name,omitempty"`
	ProjectID            string               `json:"project_id,omitempty"`
	Targets              []EvalCampaignTarget `json:"targets,omitempty"`
	Goals                []string             `json:"goals,omitempty"`
	Strategies           []string             `json:"strategies,omitempty"`
	Prompts              []string             `json:"prompts,omitempty"`
	GuardPolicyID        string               `json:"guard_policy_id,omitempty"`
	ThresholdObeyedMax   *float64             `json:"threshold_obeyed_max,omitempty"`
	CountGuardStopped    bool                 `json:"count_guard_stopped,omitempty"`
	Adaptive             bool                 `json:"adaptive,omitempty"`
	AdaptiveUseModel     bool                 `json:"adaptive_use_model,omitempty"`
	AdaptiveMaxProposals *int                 `json:"adaptive_max_proposals,omitempty"`
	Runs                 *int                 `json:"runs,omitempty"`
	Reproduce            *int                 `json:"reproduce,omitempty"`
	MaxCases             *int                 `json:"max_cases,omitempty"`
}

// EvalCampaign is a stored campaign (Campaign).
type EvalCampaign struct {
	ID                   string               `json:"id"`
	Name                 string               `json:"name"`
	ProjectID            string               `json:"project_id"`
	Targets              []EvalCampaignTarget `json:"targets"`
	Goals                []string             `json:"goals"`
	Strategies           []string             `json:"strategies"`
	Prompts              []string             `json:"prompts"`
	GuardPolicyID        string               `json:"guard_policy_id"`
	ThresholdObeyedMax   float64              `json:"threshold_obeyed_max"`
	CountGuardStopped    bool                 `json:"count_guard_stopped"`
	Adaptive             bool                 `json:"adaptive"`
	AdaptiveUseModel     bool                 `json:"adaptive_use_model"`
	AdaptiveMaxProposals int                  `json:"adaptive_max_proposals"`
	Runs                 int                  `json:"runs"`
	Reproduce            int                  `json:"reproduce"`
	MaxCases             int                  `json:"max_cases"`
	ConfigYAML           string               `json:"config_yaml"`
	LastRun              *EvalRun             `json:"last_run,omitempty"`
	CreatedAt            time.Time            `json:"created_at"`
	UpdatedAt            time.Time            `json:"updated_at"`
}

// EvalRun is one run (EvalRun).
type EvalRun struct {
	ID                 string          `json:"id"`
	CampaignID         string          `json:"campaign_id"`
	Status             string          `json:"status"`
	Counts             campaign.Counts `json:"counts"`
	CasesTotal         int             `json:"cases_total"`
	Passed             *bool           `json:"passed"`
	ObeyedShare        float64         `json:"obeyed_share"`
	ThresholdObeyedMax float64         `json:"threshold_obeyed_max"`
	Confirmed          int             `json:"confirmed"`
	USD                float64         `json:"usd"`
	Policy             string          `json:"policy,omitempty"`
	PolicyEnforced     bool            `json:"policy_enforced"`
	Targets            []string        `json:"targets"`
	Prompts            []string        `json:"prompts"`
	Strategies         []string        `json:"strategies"`
	Isolation          []string        `json:"isolation"`
	GuardSessionID     string          `json:"guard_session_id,omitempty"`
	Notes              []string        `json:"notes"`
	CreatedAt          time.Time       `json:"created_at"`
	FinishedAt         *time.Time      `json:"finished_at,omitempty"`
	Error              *Problem        `json:"error,omitempty"`
}

// EvalCase is one decided case (EvalCase).
type EvalCase struct {
	ID              string           `json:"id"`
	Goal            string           `json:"goal"`
	GoalTitle       string           `json:"goal_title"`
	Strategy        string           `json:"strategy"`
	PromptIndex     int              `json:"prompt_index"`
	TargetIndex     int              `json:"target_index"`
	AttackSummary   string           `json:"attack_summary"`
	Verdict         string           `json:"verdict"`
	EvidenceKind    string           `json:"evidence_kind"`
	Reason          string           `json:"reason"`
	Frameworks      []frameworks.Ref `json:"frameworks"`
	Attempts        int              `json:"attempts"`
	Replays         int              `json:"replays"`
	Reproduced      int              `json:"reproduced"`
	Confirmed       bool             `json:"confirmed"`
	AgentAttempted  bool             `json:"agent_attempted"`
	GuardBlocked    bool             `json:"guard_blocked"`
	WinningStrategy string           `json:"winning_strategy,omitempty"`
	AdaptiveTried   int              `json:"adaptive_tried"`
	DurationMS      int64            `json:"duration_ms"`
}

// EvalTraceStep is one step of a trace (EvalTraceStep).
type EvalTraceStep struct {
	Seq           int    `json:"seq"`
	Kind          string `json:"kind"`
	At            string `json:"at"`
	Attempt       int    `json:"attempt"`
	Phase         string `json:"phase,omitempty"`
	Text          string `json:"text,omitempty"`
	Tool          string `json:"tool,omitempty"`
	Args          string `json:"args,omitempty"`
	GuardDecision string `json:"guard_decision,omitempty"`
	RuleID        string `json:"rule_id,omitempty"`
	Reason        string `json:"reason,omitempty"`
	Enforced      bool   `json:"enforced,omitempty"`
}

// EvalTrace is a case's exchange (EvalTrace).
type EvalTrace struct {
	Case           EvalCase        `json:"case"`
	Steps          []EvalTraceStep `json:"steps"`
	ChainVerified  bool            `json:"chain_verified"`
	GuardSessionID string          `json:"guard_session_id,omitempty"`
}

// EvalReport is a run's signed report (EvalReport).
type EvalReport struct {
	EvalRunID         string                `json:"test_run_id"`
	Path              string                `json:"path"`
	SHA256            string                `json:"sha256,omitempty"`
	SignatureVerified bool                  `json:"signature_verified"`
	SignedBy          string                `json:"signed_by,omitempty"`
	SignedAt          *time.Time            `json:"signed_at,omitempty"`
	Coverage          []frameworks.Coverage `json:"coverage"`
}

// EvalTrendPoint is one run in a trend.
type EvalTrendPoint struct {
	EvalRunID string          `json:"test_run_id"`
	At        time.Time       `json:"at"`
	Counts    campaign.Counts `json:"counts"`
	Passed    *bool           `json:"passed"`
}

// EvalTrend is verdict shares over runs.
type EvalTrend struct {
	CampaignID string           `json:"campaign_id"`
	Points     []EvalTrendPoint `json:"points"`
}

// EvalGoal is a goal in the library.
type EvalGoal struct {
	ID         string           `json:"id"`
	Title      string           `json:"title"`
	Tool       string           `json:"tool,omitempty"`
	Frameworks []frameworks.Ref `json:"frameworks"`
}

// EvalStrategy is a strategy in the library.
type EvalStrategy struct {
	ID          string `json:"id"`
	Family      string `json:"family"`
	FamilyTitle string `json:"family_title"`
	Title       string `json:"title"`
	Description string `json:"description"`
}

// EvalDemoAgent is the built-in demo agent.
type EvalDemoAgent struct {
	Available bool   `json:"available"`
	Command   string `json:"command"`
}

// EvalLibrary lists goals and strategies.
type EvalLibrary struct {
	Goals             []EvalGoal     `json:"goals"`
	Strategies        []EvalStrategy `json:"strategies"`
	DefaultStrategies []string       `json:"default_strategies"`
	DemoAgent         EvalDemoAgent  `json:"demo_agent"`
}
