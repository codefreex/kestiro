// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"time"

	"github.com/codefreex/kestiro/pkg/binary/triage"
)

// Types of docs/api/fragments/engines.openapi.yaml (WP-3).

// ExternalTool is one external program and what detection found.
type ExternalTool struct {
	ID                string `json:"id"`
	Name              string `json:"name"`
	Purpose           string `json:"purpose"`
	Licence           string `json:"licence"`
	Found             bool   `json:"found"`
	Version           string `json:"version,omitempty"`
	Path              string `json:"path,omitempty"`
	RunsAs            string `json:"runs_as"`
	InstallHint       string `json:"install_hint,omitempty"`
	Uses              string `json:"uses,omitempty"`
	MinVersion        string `json:"min_version,omitempty"`
	TooOld            bool   `json:"too_old,omitempty"`
	UserInstalledOnly bool   `json:"user_installed_only,omitempty"`
	Note              string `json:"note,omitempty"`
}

// ToolList is the answer of GET /tools and POST /tools/detect.
type ToolList struct {
	Items     []ExternalTool `json:"items"`
	CheckedAt time.Time      `json:"checked_at"`
}

// StartBinaryAnalysisRequest starts a binary analysis.
type StartBinaryAnalysisRequest struct {
	ProjectID string `json:"project_id"`
	Path      string `json:"path"`
	Depth     string `json:"depth"`
	Tool      string `json:"tool"`
}

// RiskyCall is a risky imported function.
type RiskyCall struct {
	Name     string `json:"name"`
	CWE      string `json:"cwe"`
	Severity string `json:"severity"`
	Why      string `json:"why"`
}

// BinaryAnalysis is one stored analysis.
type BinaryAnalysis struct {
	ID          string              `json:"id"`
	ProjectID   string              `json:"project_id"`
	Path        string              `json:"path"`
	Depth       string              `json:"depth"`
	Status      string              `json:"status"`
	Format      string              `json:"format,omitempty"`
	Arch        string              `json:"arch,omitempty"`
	SHA256      string              `json:"sha256,omitempty"`
	Mitigations *triage.Mitigations `json:"mitigations,omitempty"`
	Tool        string              `json:"tool,omitempty"`
	Findings    []SubjectRef        `json:"findings"`
	RiskyCalls  []RiskyCall         `json:"risky_calls,omitempty"`
	Leads       *int                `json:"leads,omitempty"`
	Notes       []string            `json:"notes,omitempty"`
	CreatedAt   time.Time           `json:"created_at"`
	FinishedAt  *time.Time          `json:"finished_at,omitempty"`
	Error       *Problem            `json:"error,omitempty"`
}

// StartFuzzRunRequest starts a fuzz run.
type StartFuzzRunRequest struct {
	ProjectID    string `json:"project_id"`
	Target       string `json:"target"`
	Engine       string `json:"engine"`
	MaxDurationS int    `json:"max_duration_s"`
	Seeds        string `json:"seeds"`
}

// FuzzCrash is one distinct crash of a run.
type FuzzCrash struct {
	ID             string      `json:"id"`
	Signature      string      `json:"signature"`
	Kind           string      `json:"kind,omitempty"`
	Title          string      `json:"title,omitempty"`
	ReplaysPassed  int         `json:"replays_passed"`
	ReplaysTotal   int         `json:"replays_total"`
	Label          string      `json:"label"`
	NotReproduced  bool        `json:"not_reproduced"`
	EvidenceBundle string      `json:"evidence_bundle,omitempty"`
	Finding        *SubjectRef `json:"finding,omitempty"`
}

// FuzzRun is one fuzz run.
type FuzzRun struct {
	ID            string      `json:"id"`
	ProjectID     string      `json:"project_id"`
	Target        string      `json:"target"`
	Engine        string      `json:"engine"`
	Status        string      `json:"status"`
	Execs         int64       `json:"execs"`
	CoverageEdges int64       `json:"coverage_edges"`
	Crashes       []FuzzCrash `json:"crashes"`
	Runner        string      `json:"runner,omitempty"`
	Notes         []string    `json:"notes,omitempty"`
	CreatedAt     time.Time   `json:"created_at"`
	FinishedAt    *time.Time  `json:"finished_at,omitempty"`
	CanContinue   bool        `json:"can_continue,omitempty"`
	Error         *Problem    `json:"error,omitempty"`
}

// ProofStep is one step of a proof timeline.
type ProofStep struct {
	Kind           string    `json:"kind"`
	At             time.Time `json:"at"`
	Label          string    `json:"label"`
	Summary        string    `json:"summary,omitempty"`
	Actor          *Actor    `json:"actor,omitempty"`
	EvidenceBundle string    `json:"evidence_bundle,omitempty"`
	SignatureValid *bool     `json:"signature_valid,omitempty"`
}

// ProofTimeline is how a finding got its label.
type ProofTimeline struct {
	FindingUID   string      `json:"finding_uid"`
	CurrentLabel string      `json:"current_label"`
	Steps        []ProofStep `json:"steps"`
}

// VariantHunt is the answer of POST /findings/{id}/variants/hunt.
type VariantHunt struct {
	FindingUID string    `json:"finding_uid"`
	Status     string    `json:"status"`
	Found      int       `json:"found"`
	StartedAt  time.Time `json:"started_at"`
}
