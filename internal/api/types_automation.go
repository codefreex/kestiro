// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import "time"

// Types of docs/api/fragments/automation.openapi.yaml (WP-2): skills,
// extensions, connectors and scheduled jobs.

// InstallSourceBody is where a skill or extension comes from.
type InstallSourceBody struct {
	Git    string `json:"git,omitempty"`
	Commit string `json:"commit,omitempty"`
	Subdir string `json:"subdir,omitempty"`
	Path   string `json:"path,omitempty"`
}

// InstalledFromView says where something was installed from.
type InstalledFromView struct {
	Kind   string `json:"kind"`
	Git    string `json:"git,omitempty"`
	Commit string `json:"commit,omitempty"`
	Path   string `json:"path,omitempty"`
	// Registry and SignedBy are set for content of a signed registry.
	Registry string   `json:"registry,omitempty"`
	SignedBy []string `json:"signed_by,omitempty"`
}

// SetEnabledBody turns something on or off.
type SetEnabledBody struct {
	Enabled *bool  `json:"enabled"`
	Reason  string `json:"reason,omitempty"`
}

// SkillView is one skill.
type SkillView struct {
	ID            string            `json:"id"`
	Name          string            `json:"name"`
	Description   string            `json:"description,omitempty"`
	Version       string            `json:"version"`
	Enabled       bool              `json:"enabled"`
	Builtin       bool              `json:"builtin"`
	Licence       string            `json:"licence,omitempty"`
	Tools         []string          `json:"tools"`
	MinLevel      int               `json:"min_level"`
	Scripts       []string          `json:"scripts"`
	InstalledFrom InstalledFromView `json:"installed_from"`
	InstalledAt   *time.Time        `json:"installed_at,omitempty"`
}

// SkillDetailView adds the instructions and files.
type SkillDetailView struct {
	SkillView
	Instructions string   `json:"instructions"`
	Files        []string `json:"files"`
}

// ExtensionView is one extension.
type ExtensionView struct {
	ID            string            `json:"id"`
	Name          string            `json:"name"`
	Kind          string            `json:"kind"`
	Description   string            `json:"description,omitempty"`
	Version       string            `json:"version"`
	Licence       string            `json:"licence,omitempty"`
	Enabled       bool              `json:"enabled"`
	Review        string            `json:"review"`
	ToolCount     int               `json:"tool_count"`
	InstalledFrom InstalledFromView `json:"installed_from"`
	InstalledAt   *time.Time        `json:"installed_at,omitempty"`
}

// ExtensionToolView is one tool with its review state.
type ExtensionToolView struct {
	Server      string `json:"server"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Hash        string `json:"hash"`
	State       string `json:"state"`
}

// ExtensionCapabilitiesView is what an extension may do.
type ExtensionCapabilitiesView struct {
	Servers     []string `json:"servers"`
	Commands    []string `json:"commands"`
	Remote      []string `json:"remote"`
	Credentials []string `json:"credentials"`
	Network     []string `json:"network"`
	Filesystem  string   `json:"filesystem"`
}

// ExtensionDetailView adds tools, the digest to approve and capabilities.
type ExtensionDetailView struct {
	ExtensionView
	Tools        []ExtensionToolView       `json:"tools"`
	ToolsDigest  string                    `json:"tools_digest"`
	Capabilities ExtensionCapabilitiesView `json:"capabilities"`
	Files        []string                  `json:"files"`
	ApprovedBy   string                    `json:"approved_by,omitempty"`
	ApprovedAt   *time.Time                `json:"approved_at,omitempty"`
}

// ExtensionDiffView is what an update changed.
type ExtensionDiffView struct {
	From           string   `json:"from"`
	To             string   `json:"to"`
	AddedTools     []string `json:"added_tools"`
	RemovedTools   []string `json:"removed_tools"`
	ChangedTools   []string `json:"changed_tools"`
	NewCredentials []string `json:"new_credentials"`
	NewNetwork     []string `json:"new_network"`
	NewCommands    []string `json:"new_commands"`
}

// ExtensionUpdateView is an update's result.
type ExtensionUpdateView struct {
	Extension ExtensionDetailView `json:"extension"`
	Diff      ExtensionDiffView   `json:"diff"`
}

// ApproveExtensionBody approves the tools the person saw.
type ApproveExtensionBody struct {
	ToolsDigest string `json:"tools_digest"`
	Reason      string `json:"reason,omitempty"`
}

// UpdateExtensionBody names the commit to move to.
type UpdateExtensionBody struct {
	Commit string `json:"commit"`
}

// ConnectorTool is one tool a thread can call through a connector.
type ConnectorTool struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Write       bool   `json:"write"`
}

// ConnectorCategory is a group in the catalogue.
type ConnectorCategory struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// ConnectorView is one connector. The token is never part of it.
type ConnectorView struct {
	ID             string          `json:"id"`
	Name           string          `json:"name"`
	Category       string          `json:"category"`
	CategoryName   string          `json:"category_name"`
	Icon           string          `json:"icon,omitempty"`
	State          string          `json:"state"`
	RequestedBy    []string        `json:"requested_by"`
	Callable       bool            `json:"callable"`
	Tools          []ConnectorTool `json:"tools"`
	RunsOn         []string        `json:"runs_on"`
	SharesModelKey bool            `json:"shares_model_key,omitempty"`
	Connected      bool            `json:"connected"`
	NeedsURL       bool            `json:"needs_url"`
	TokenHelp      string          `json:"token_help"`
	Account        string          `json:"account,omitempty"`
	BaseURL        string          `json:"base_url,omitempty"`
	CheckedAt      *time.Time      `json:"checked_at,omitempty"`
}

// ConnectBody carries a token to store.
type ConnectBody struct {
	Token   string `json:"token"`
	BaseURL string `json:"base_url,omitempty"`
}

// ScheduleBody is a cron expression in a time zone.
type ScheduleBody struct {
	Cron     string `json:"cron"`
	Timezone string `json:"timezone,omitempty"`
}

// TriggerBody starts a run when something happens.
type TriggerBody struct {
	Kind   string `json:"kind"`
	Filter string `json:"filter,omitempty"`
}

// JobBudgetBody caps a scheduled job.
type JobBudgetBody struct {
	PerRunUSD   float64 `json:"per_run_usd,omitempty"`
	PerDayUSD   float64 `json:"per_day_usd,omitempty"`
	PerMonthUSD float64 `json:"per_month_usd,omitempty"`
}

// JobCapsBody is the most a scheduled job may change before a person looks.
type JobCapsBody struct {
	PullRequests int `json:"pull_requests,omitempty"`
	Rules        int `json:"rules,omitempty"`
	Rows         int `json:"rows,omitempty"`
	Failures     int `json:"failures,omitempty"`
}

// JobPolicyView is one Guard policy a scheduled job can choose.
type JobPolicyView struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	About   string `json:"about"`
	Problem string `json:"problem,omitempty"`
	OwnFile bool   `json:"own_file"`
}

// ScheduledJobInput creates or changes a scheduled job. Fields left out
// keep the preset's (on create) or the job's (on change) value.
type ScheduledJobInput struct {
	PresetID      string         `json:"preset_id,omitempty"`
	Name          *string        `json:"name,omitempty"`
	Prompt        *string        `json:"prompt,omitempty"`
	ProjectID     *string        `json:"project_id,omitempty"`
	Skills        *[]string      `json:"skills,omitempty"`
	Extensions    *[]string      `json:"extensions,omitempty"`
	Schedule      *ScheduleBody  `json:"schedule,omitempty"`
	Triggers      *[]TriggerBody `json:"triggers,omitempty"`
	MaxLevel      *int           `json:"max_level,omitempty"`
	Budget        *JobBudgetBody `json:"budget,omitempty"`
	GuardPolicyID *string        `json:"guard_policy_id,omitempty"`
	Model         *string        `json:"model,omitempty"`
	Paths         *[]string      `json:"paths,omitempty"`
	AssetIDs      *[]string      `json:"asset_ids,omitempty"`
	Environment   *string        `json:"environment,omitempty"`
	Memory        *bool          `json:"memory,omitempty"`
	Caps          *JobCapsBody   `json:"caps,omitempty"`
	SendResult    *bool          `json:"send_result,omitempty"`
}

// ScheduledJobView is one scheduled job.
type ScheduledJobView struct {
	ID            string        `json:"id"`
	Name          string        `json:"name"`
	PresetID      string        `json:"preset_id,omitempty"`
	Prompt        string        `json:"prompt"`
	ProjectID     string        `json:"project_id"`
	Skills        []string      `json:"skills"`
	Extensions    []string      `json:"extensions"`
	Schedule      *ScheduleBody `json:"schedule,omitempty"`
	Triggers      []TriggerBody `json:"triggers"`
	MaxLevel      int           `json:"max_level"`
	Budget        JobBudgetBody `json:"budget"`
	GuardPolicyID string        `json:"guard_policy_id,omitempty"`
	Model         string        `json:"model,omitempty"`
	Paths         []string      `json:"paths"`
	AssetIDs      []string      `json:"asset_ids"`
	Environment   string        `json:"environment,omitempty"`
	Memory        bool          `json:"memory"`
	Caps          JobCapsBody   `json:"caps"`
	SendResult    bool          `json:"send_result"`
	UsesModel     string        `json:"uses_model,omitempty"`
	State         string        `json:"state"`
	StateReason   string        `json:"state_reason,omitempty"`
	Running       bool          `json:"running"`
	Fingerprint   string        `json:"fingerprint"`
	Reviewed      bool          `json:"reviewed"`
	ReviewedBy    string        `json:"reviewed_by,omitempty"`
	ReviewedAt    *time.Time    `json:"reviewed_at,omitempty"`
	NextRunAt     *time.Time    `json:"next_run_at,omitempty"`
	LastRunAt     *time.Time    `json:"last_run_at,omitempty"`
	SpentTodayUSD float64       `json:"spent_today_usd"`
	SpentMonthUSD float64       `json:"spent_month_usd"`
	CreatedAt     time.Time     `json:"created_at"`
}

// ScheduledJobPresetView is a ready-made job.
type ScheduledJobPresetView struct {
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	Description string            `json:"description"`
	Defaults    ScheduledJobInput `json:"defaults"`
}

// ReviewJobBody records a review of the fingerprint the person saw.
type ReviewJobBody struct {
	Fingerprint string `json:"fingerprint"`
	Reason      string `json:"reason,omitempty"`
}

// ScheduledJobRunView is one run.
type ScheduledJobRunView struct {
	ID             string     `json:"id"`
	ScheduledJobID string     `json:"scheduled_job_id"`
	TaskID         string     `json:"thread_id,omitempty"`
	Cause          string     `json:"cause"`
	Status         string     `json:"status"`
	Source         string     `json:"source,omitempty"`
	Detail         string     `json:"detail,omitempty"`
	USD            float64    `json:"usd"`
	StartedAt      time.Time  `json:"started_at"`
	FinishedAt     *time.Time `json:"finished_at,omitempty"`
}

// ScheduledJobNoteView is one memory entry.
type ScheduledJobNoteView struct {
	Seq   int64     `json:"seq"`
	RunID string    `json:"run_id,omitempty"`
	At    time.Time `json:"at"`
	Text  string    `json:"text"`
}
