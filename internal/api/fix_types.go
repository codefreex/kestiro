// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"time"

	"github.com/codefreex/kestiro/pkg/fix"
	"github.com/codefreex/kestiro/pkg/fix/deliver"
)

// PullCheck is one check of the project's pipeline on a pull request.
type PullCheck struct {
	Name  string `json:"name"`
	State string `json:"state"`
	URL   string `json:"url,omitempty"`
}

// PullChecks is what the project's pipeline says about a pull request.
type PullChecks struct {
	State string      `json:"state"`
	Items []PullCheck `json:"items"`
}

// FixProduction is what the last check after a deploy showed.
type FixProduction struct {
	CheckID     string    `json:"check_id"`
	State       string    `json:"state"`
	Text        string    `json:"text"`
	Environment string    `json:"environment,omitempty"`
	At          time.Time `json:"at"`
}

// FixReview is the review of a candidate by another model.
type FixReview struct {
	Model       string  `json:"model"`
	Score       float64 `json:"score"`
	Approved    bool    `json:"approved"`
	Correctness string  `json:"correctness,omitempty"`
	Security    string  `json:"security,omitempty"`
	SideEffects string  `json:"side_effects,omitempty"`
	Notes       string  `json:"notes,omitempty"`
	// Objection is why the reviewer did not approve.
	Objection string `json:"objection,omitempty"`
	// StopsWorking are uses that worked before the change and do not any more.
	StopsWorking []string `json:"stops_working,omitempty"`
}

// FixUndo says how a fix was taken back.
type FixUndo struct {
	Kind string       `json:"kind"`
	By   string       `json:"by"`
	At   time.Time    `json:"at"`
	Text string       `json:"text"`
	PR   *PullRequest `json:"pr,omitempty"`
}

// pullMore is what a pull request on the code host adds to PullRequest.
type pullMore struct {
	Host        string      `json:"host,omitempty"`
	HostName    string      `json:"host_name,omitempty"`
	RequestName string      `json:"request_name,omitempty"`
	Repo        string      `json:"repo,omitempty"`
	Base        string      `json:"base,omitempty"`
	Draft       bool        `json:"draft,omitempty"`
	Blocked     string      `json:"blocked,omitempty"`
	Checks      *PullChecks `json:"checks,omitempty"`
	OpenedAt    *time.Time  `json:"opened_at,omitempty"`
	CheckedAt   *time.Time  `json:"checked_at,omitempty"`
}

type fixSummaryMore struct {
	StatusText string `json:"status_text,omitempty"`
	Origin     string `json:"origin,omitempty"`
	Package    string `json:"package,omitempty"`
	// ShownBy says how the chosen candidate was shown to work: failing_test,
	// own_check or none.
	ShownBy    string         `json:"shown_by,omitempty"`
	Production *FixProduction `json:"production,omitempty"`
}

type fixCandidateMore struct {
	ShownBy    string           `json:"shown_by,omitempty"`
	ShownText  string           `json:"shown_text,omitempty"`
	Discarded  string           `json:"discarded,omitempty"`
	Breaking   bool             `json:"breaking,omitempty"`
	Unreviewed bool             `json:"unreviewed,omitempty"`
	Review     *FixReview       `json:"review,omitempty"`
	Linters    []fix.LintResult `json:"linters,omitempty"`
	FileChecks []fix.FileCheck  `json:"file_checks,omitempty"`
	Upgrade    *fix.Upgrade     `json:"upgrade,omitempty"`
}

// fixMore is everything that happened to one fix.
type fixMore struct {
	Title     string `json:"title,omitempty"`
	StartedBy string `json:"started_by,omitempty"`
	RootCause string `json:"root_cause,omitempty"`
	Branch    string `json:"branch,omitempty"`
	// PublishedBranch is on the code host already, without a pull request.
	PublishedBranch string          `json:"published_branch,omitempty"`
	Isolation       string          `json:"isolation,omitempty"`
	TestCommand     string          `json:"test_command,omitempty"`
	TestsBefore     *TestSummary    `json:"tests_before,omitempty"`
	Notes           []string        `json:"notes,omitempty"`
	Steps           []fix.Step      `json:"steps,omitempty"`
	Merge           *deliver.Merge  `json:"merge,omitempty"`
	Undo            *FixUndo        `json:"undo,omitempty"`
	History         []deliver.Event `json:"history,omitempty"`
	// Actions are what a person can do with this fix now:
	// open_pull_request, refresh and undo.
	Actions []string `json:"actions,omitempty"`
}

// FixRules are the rules of a project for merging fixes by itself.
type FixRules struct {
	deliver.Policy
	ProjectID string          `json:"project_id"`
	UpdatedAt *time.Time      `json:"updated_at,omitempty"`
	UpdatedBy string          `json:"updated_by,omitempty"`
	Text      string          `json:"text"`
	Pending   *FixRulesWaits  `json:"pending,omitempty"`
	History   []deliver.Event `json:"history"`
	// Lowest is the lowest review score that can be asked for.
	Lowest float64 `json:"lowest_review"`
}

// FixRulesInput is a change of the rules. Fields that are left out stay.
type FixRulesInput struct {
	AutoMerge   *bool     `json:"auto_merge,omitempty"`
	Environment *string   `json:"environment,omitempty"`
	Production  *bool     `json:"allow_production,omitempty"`
	Kinds       *[]string `json:"kinds,omitempty"`
	MinReview   *float64  `json:"min_review,omitempty"`
	TwoPerson   *bool     `json:"two_person,omitempty"`
	MaxOpen     *int      `json:"max_open_pull_requests,omitempty"`
	// Confirmed is true when the person saw what the change allows more.
	Confirmed bool `json:"confirmed,omitempty"`
}

// FixRulesWaits is a change of the rules that waits for a second person.
type FixRulesWaits struct {
	deliver.Policy
	Text       string    `json:"text"`
	ApprovalID string    `json:"approval_id"`
	By         string    `json:"by"`
	At         time.Time `json:"at"`
}
