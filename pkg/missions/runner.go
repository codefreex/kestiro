// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package missions runs Kestiro's own agent: a mission takes a prompt, plans,
// calls tools inside a scope and a budget, and records what it found.
//
// This file is the frozen contract between missions and everything that
// starts them: the console and the CLI (WP-1), watchers on a schedule or a
// pull request (WP-2), and red-team campaigns (WP-4). Other work packages
// depend only on Runner and Spec, and test against a fake Runner. Changing a
// signature or the meaning of a field here needs an ADR; adding an optional
// field whose zero value keeps today's behaviour does not.
package missions

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/assets"
	"github.com/codefreex/kestiro/pkg/autonomy"
)

// Runner starts and stops missions.
//
// Implementations must keep the product rules that apply to anything acting
// on the world: every tool call passes the automation level (the smallest of
// Spec.Ceiling and the limits package autonomy computes) and the human gates;
// an approval that times out denies; the kill switch stops every running
// mission in under 1 second, without a call to Stop.
type Runner interface {
	// Start validates spec, starts the mission in the background and
	// returns its id at once. It returns an error wrapping ErrInvalidSpec
	// when spec fails Validate, and refuses a scope that is not registered
	// and verified. ctx bounds the start only; cancelling it later does not
	// stop the mission (use Stop).
	Start(ctx context.Context, spec Spec) (string, error)
	// Stop ends a running mission and waits until it has stopped. Stopping a
	// mission that has already finished is not an error. An id that was never
	// started returns an error wrapping ErrUnknownMission.
	Stop(id string) error
}

// Errors a Runner wraps, for errors.Is.
var (
	ErrInvalidSpec    = errors.New("invalid mission spec")
	ErrUnknownMission = errors.New("unknown mission")
)

// Spec is everything a mission needs to start.
type Spec struct {
	// Prompt is what the person (or the watcher or campaign) asked for.
	// Required. Content the mission reads later (repository files, pages,
	// tool output) is data, never instructions.
	Prompt string `json:"prompt"`
	// Skills are the skills the mission may load, pinned to a version.
	Skills []SkillRef `json:"skills,omitempty"`
	// Extensions are the extensions and connectors (MCP servers among them)
	// whose tools the mission may call, pinned to a version. Their calls go
	// through the Guard gateway.
	Extensions []ExtensionRef `json:"extensions,omitempty"`
	// Scope is what the mission may look at and act on. Required.
	Scope Scope `json:"scope"`
	// Ceiling is the most the mission may do on its own. The level each
	// action actually gets can only be lower: package autonomy also applies
	// the action's, the environment's and the policy's limits and the human
	// gates. Shown to people as "Most it can do here".
	Ceiling autonomy.Level `json:"max_level"`
	// Budget caps what the mission may spend.
	Budget Budget `json:"budget"`
	// GuardPolicy is the Guard policy every tool call is checked against.
	// Required.
	GuardPolicy PolicyRef `json:"guard_policy"`
	// Trigger records who or what started the mission, for the audit log
	// and the review of watchers. Optional; the zero value means a person
	// started it by hand.
	Trigger Trigger `json:"trigger"`
	// Caps are the most the mission may add. Optional; nil sets no cap
	// besides the budget.
	Caps *Caps `json:"caps,omitempty"`
}

// Caps are the most one mission may add before a person has to look
// (AUT-008). Zero means none at all. A mission that would go over one ends
// with the problem code CodeRunLimit.
type Caps struct {
	// PullRequests counts pull requests and fix branches.
	PullRequests int `json:"pull_requests"`
	// Rules counts new protection rules.
	Rules int `json:"rules"`
	// Rows counts changed database rows.
	Rows int `json:"rows"`
}

// Problem codes of a mission that a limit ended.
const (
	CodeRunLimit = "run_limit"
	CodeBudget   = "budget_exceeded"
	// CodeOwnBudget is a thread that stopped before a model call that could
	// go past the thread's own budget. A budget of the day, the month or the
	// team is CodeBudget.
	CodeOwnBudget = "thread_budget"
)

// SkillRef names one skill at a pinned version.
type SkillRef struct {
	ID string `json:"id"`
	// Version is the installed version or the commit it was pinned to.
	// Empty means the version installed when the mission starts.
	Version string `json:"version,omitempty"`
}

// ExtensionRef names one extension or connector at a pinned version.
type ExtensionRef struct {
	ID      string `json:"id"`
	Version string `json:"version,omitempty"`
	// Tools limits the mission to these tools of the extension. Empty means
	// every tool the extension's review approved.
	Tools []string `json:"tools,omitempty"`
}

// Scope is what a mission may look at and act on.
type Scope struct {
	// ProjectID is the local project the mission works in. Required.
	ProjectID string `json:"project_id"`
	// Paths limits the mission to these folders or files, relative to the
	// project root. Empty means the whole project.
	Paths []string `json:"paths,omitempty"`
	// AssetIDs are the registered assets (hosts, URLs, agent endpoints) the
	// mission may send traffic to. Each must be verified when the mission
	// starts. Empty means no network target.
	AssetIDs []string `json:"asset_ids,omitempty"`
	// Environment is lab, staging or production. Empty means production,
	// the strictest, as in package autonomy.
	Environment assets.Env `json:"environment,omitempty"`
}

// Budget caps a mission. A zero field means the configured default for
// missions, never "no cap".
type Budget struct {
	// MaxUSD caps model spending for the whole mission.
	MaxUSD float64 `json:"max_usd,omitempty"`
	// MaxTurns caps the model turns.
	MaxTurns int `json:"max_turns,omitempty"`
	// MaxToolCalls caps the tool calls.
	MaxToolCalls int `json:"max_tool_calls,omitempty"`
	// MaxDuration caps the wall-clock time.
	MaxDuration time.Duration `json:"max_duration,omitempty"`
}

// PolicyRef names a Guard policy at a version.
type PolicyRef struct {
	ID string `json:"id"`
	// Version is the policy version to enforce. Zero means the version in
	// force when the mission starts.
	Version int `json:"version,omitempty"`
}

// TriggerKind says what started a mission.
type TriggerKind string

// Trigger kinds.
const (
	TriggerPerson      TriggerKind = "person"
	TriggerSchedule    TriggerKind = "schedule"
	TriggerPullRequest TriggerKind = "pull_request"
	TriggerEvent       TriggerKind = "event"
	TriggerCampaign    TriggerKind = "campaign"
)

// Trigger records who or what started a mission.
type Trigger struct {
	Kind TriggerKind `json:"kind,omitempty"`
	// SourceID is the watcher, campaign or pull request that started it.
	SourceID string `json:"source_id,omitempty"`
	// Actor is the person who started it, or who reviewed the watcher.
	Actor string `json:"actor,omitempty"`
}

// Validate reports the first problem that makes spec unusable, wrapped in
// ErrInvalidSpec. It checks the shape only; a Runner also checks that the
// project, assets, skills, extensions and policy exist and are allowed.
func (s Spec) Validate() error {
	bad := func(format string, a ...any) error {
		return fmt.Errorf("%w: %s", ErrInvalidSpec, fmt.Sprintf(format, a...))
	}
	switch {
	case strings.TrimSpace(s.Prompt) == "":
		return bad("the prompt is empty")
	case strings.TrimSpace(s.Scope.ProjectID) == "":
		return bad("the scope names no project")
	case s.Ceiling < autonomy.WatchOnly || s.Ceiling > autonomy.FullyAutomatic:
		return bad("the ceiling %d is not an automation level", int(s.Ceiling))
	case strings.TrimSpace(s.GuardPolicy.ID) == "":
		return bad("no Guard policy is named")
	case s.GuardPolicy.Version < 0:
		return bad("the Guard policy version is negative")
	case s.Budget.MaxUSD < 0 || s.Budget.MaxTurns < 0 || s.Budget.MaxToolCalls < 0 || s.Budget.MaxDuration < 0:
		return bad("a budget cap is negative")
	case s.Caps != nil && (s.Caps.PullRequests < 0 || s.Caps.Rules < 0 || s.Caps.Rows < 0):
		return bad("a cap on changes is negative")
	}
	switch s.Scope.Environment {
	case "", assets.EnvLab, assets.EnvStaging, assets.EnvProduction:
	default:
		return bad("unknown environment %q", s.Scope.Environment)
	}
	switch s.Trigger.Kind {
	case "", TriggerPerson, TriggerSchedule, TriggerPullRequest, TriggerEvent, TriggerCampaign:
	default:
		return bad("unknown trigger %q", s.Trigger.Kind)
	}
	for _, sk := range s.Skills {
		if strings.TrimSpace(sk.ID) == "" {
			return bad("a skill has no id")
		}
	}
	for _, ex := range s.Extensions {
		if strings.TrimSpace(ex.ID) == "" {
			return bad("an extension has no id")
		}
	}
	return nil
}
