// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import "github.com/codefreex/kestiro/pkg/knowledge"

// Request and response types of docs/api/fragments/missions.openapi.yaml.
// Missions, turns, events and tool calls are served as the Go types of
// package missions, whose JSON follows the fragment's schemas.

// StartMissionRequest is the body of POST /missions.
type StartMissionRequest struct {
	Prompt     string              `json:"prompt"`
	Skills     []PinnedRef         `json:"skills,omitempty"`
	Extensions []PinnedRef         `json:"extensions,omitempty"`
	Scope      MissionScopeRequest `json:"scope"`
	MaxLevel   *int                `json:"max_level,omitempty"`
	Budget     *MissionBudgetBody  `json:"budget,omitempty"`
	Policy     *PolicyRefBody      `json:"guard_policy,omitempty"`
	// Model is the chosen provider:model; empty routes the thread model.
	Model string `json:"model,omitempty"`
	// RunsOn is where the thread runs: this_computer (the default),
	// kestiro_cloud or repository. A place that is not available is
	// refused with 409; the thread never falls back to another place.
	RunsOn string `json:"runs_on,omitempty"`
	// Context is what the person picked in the composer (files, findings,
	// skills). The server checks each item and adds them to the message.
	Context []ThreadContextItem `json:"context,omitempty"`
}

// MissionScopeRequest is the scope of a new mission.
type MissionScopeRequest struct {
	ProjectID   string   `json:"project_id"`
	Paths       []string `json:"paths,omitempty"`
	AssetIDs    []string `json:"asset_ids,omitempty"`
	Environment string   `json:"environment,omitempty"`
}

// PinnedRef is a skill or extension at a pinned version.
type PinnedRef struct {
	ID      string   `json:"id"`
	Version string   `json:"version,omitempty"`
	Tools   []string `json:"tools,omitempty"`
}

// MissionBudgetBody caps a mission; zero means the default.
type MissionBudgetBody struct {
	MaxUSD       float64 `json:"max_usd,omitempty"`
	MaxTurns     int     `json:"max_turns,omitempty"`
	MaxToolCalls int     `json:"max_tool_calls,omitempty"`
	MaxDurationS int64   `json:"max_duration_s,omitempty"`
}

// PolicyRefBody names a Guard policy.
type PolicyRefBody struct {
	ID      string `json:"id"`
	Version int    `json:"version,omitempty"`
}

// MissionMessageRequest is the body of POST /missions/{id}/messages.
type MissionMessageRequest struct {
	Text string `json:"text"`
	// Context is what the person picked in the composer for this message.
	Context []ThreadContextItem `json:"context,omitempty"`
}

// AddKnowledgeSourceRequest is the body of POST /knowledge/sources.
type AddKnowledgeSourceRequest struct {
	ProjectID string `json:"project_id"`
	Path      string `json:"path"`
	Label     string `json:"label,omitempty"`
}

// KnowledgeSearchRequest is the body of POST /knowledge/search.
type KnowledgeSearchRequest struct {
	Query     string   `json:"query"`
	ProjectID string   `json:"project_id,omitempty"`
	Kinds     []string `json:"kinds,omitempty"`
	Limit     int      `json:"limit,omitempty"`
}

// KnowledgeSourceOut is a source as served.
type KnowledgeSourceOut struct {
	knowledge.Source
	Error *Problem `json:"error,omitempty"`
}

// KnowledgeHitOut is a search hit as served.
type KnowledgeHitOut struct {
	CitationID string         `json:"citation_id"`
	SourceID   string         `json:"source_id"`
	Kind       knowledge.Kind `json:"kind"`
	Path       string         `json:"path,omitempty"`
	LineStart  int            `json:"line_start,omitempty"`
	LineEnd    int            `json:"line_end,omitempty"`
	Snippet    string         `json:"snippet"`
	Score      float64        `json:"score"`
	Suspicious bool           `json:"suspicious,omitempty"`
	Subject    *SubjectRef    `json:"subject,omitempty"`
}

// KnowledgeSearchResult is the response of POST /knowledge/search.
type KnowledgeSearchResult struct {
	Items []KnowledgeHitOut `json:"items"`
}
