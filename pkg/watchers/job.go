// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package watchers runs scheduled jobs: custom agents that start a task on a
// schedule, on each new pull request, or when something happens (a new
// finding, a new dependency advisory). A job names its scope, skills,
// extensions, the most it may do on its own, a Guard policy and daily and
// monthly budgets. It is created paused. It runs only after a person has
// reviewed it as it is: its fingerprint covers everything a review covers,
// so changing any of it (including a new version or approval of a skill or
// extension it uses) clears the review and pauses it. "Stop agents" stops
// every running job within a second and keeps them stopped until a person
// resumes them. Jobs start tasks only through missions.Runner.
//
// Customers see these as "scheduled jobs"; the package keeps its older name.
package watchers

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/assets"
	"github.com/codefreex/kestiro/pkg/autonomy"
)

// Errors, for errors.Is.
var (
	ErrNotFound      = errors.New("no such scheduled job")
	ErrInvalid       = errors.New("invalid scheduled job")
	ErrNotReviewed   = errors.New("the scheduled job is not reviewed as it is now")
	ErrStaleReview   = errors.New("the scheduled job changed since you looked")
	ErrOverBudget    = errors.New("the scheduled job has used its budget")
	ErrStopped       = errors.New("agents are stopped")
	ErrRunning       = errors.New("a run of this scheduled job is still going")
	ErrUnknownPreset = errors.New("no such preset")
	ErrStartFailed   = errors.New("the run could not start")
)

// States.
const (
	StatePaused     = "paused"
	StateActive     = "active"
	StateKilled     = "stopped_by_kill_switch"
	StateOverBudget = "over_budget"
)

// Trigger kinds.
const (
	TriggerPullRequest = "pull_request"
	TriggerFinding     = "finding_created"
	TriggerAdvisory    = "dependency_advisory"
	// TriggerAdvisoryExploited is an advisory for a package the project uses
	// that is known to be exploited (CISA's list, or published exploit code
	// for a flaw the project can reach).
	TriggerAdvisoryExploited = "advisory_exploited"
	// TriggerGuardHold is an action Guard holds until a person answers.
	TriggerGuardHold = "guard_hold"
	// TriggerIncident is a new incident.
	TriggerIncident = "incident_opened"
	// TriggerRestoreFailed is a restore, or a check that a backup can be
	// restored, that did not work.
	TriggerRestoreFailed = "restore_failed"
	// TriggerDueSoon is a finding that used 80% of the time to fix it.
	TriggerDueSoon = "finding_due_soon"
)

// TriggerKinds are the kinds a job can wait for, in the order the console
// shows them.
var TriggerKinds = []string{TriggerPullRequest, TriggerFinding, TriggerDueSoon, TriggerAdvisory, TriggerAdvisoryExploited, TriggerGuardHold, TriggerIncident, TriggerRestoreFailed}

func knownTrigger(kind string) bool {
	for _, k := range TriggerKinds {
		if k == kind {
			return true
		}
	}
	return false
}

// Run causes and statuses.
const (
	CauseSchedule = "schedule"
	CauseTrigger  = "trigger"
	CauseManual   = "manual"

	RunRunning    = "running"
	RunFinished   = "finished"
	RunFailed     = "failed"
	RunStopped    = "stopped"
	RunOverBudget = "skipped_over_budget"
)

// Team is the Guard team every scheduled job's agent belongs to, so "Stop
// agents" for the team stops them all.
const Team = "scheduled-jobs"

// AgentPrefix starts the Guard agent name of every scheduled job.
const AgentPrefix = "scheduled-job-"

// AgentID is the Guard agent of one job.
func AgentID(jobID string) string { return AgentPrefix + jobID }

// Schedule is a cron expression in a time zone.
type Schedule struct {
	Cron     string `json:"cron"`
	Timezone string `json:"timezone,omitempty"`
}

// Trigger starts a run when something happens. Filter narrows it: the
// repository (owner/name) for pull requests, text to match otherwise.
type Trigger struct {
	Kind   string `json:"kind"`
	Filter string `json:"filter,omitempty"`
}

// Budget caps a job. Zero fields get the defaults below, never "no cap".
type Budget struct {
	PerRunUSD   float64 `json:"per_run_usd,omitempty"`
	PerDayUSD   float64 `json:"per_day_usd,omitempty"`
	PerMonthUSD float64 `json:"per_month_usd,omitempty"`
}

// DefaultBudget applies to zero fields.
var DefaultBudget = Budget{PerRunUSD: 1, PerDayUSD: 5, PerMonthUSD: 50}

func (b Budget) withDefaults() Budget {
	if b.PerRunUSD <= 0 {
		b.PerRunUSD = DefaultBudget.PerRunUSD
	}
	if b.PerDayUSD <= 0 {
		b.PerDayUSD = DefaultBudget.PerDayUSD
	}
	if b.PerMonthUSD <= 0 {
		b.PerMonthUSD = DefaultBudget.PerMonthUSD
	}
	return b
}

// Caps are the most a job may change before a person has to look. Zero
// fields get the defaults below, never "no cap".
type Caps struct {
	// PullRequests is the most pull requests the job may have open at once,
	// and the most one run may open. A fix branch counts as one.
	PullRequests int `json:"pull_requests,omitempty"`
	// Rules is the most protection rules one run may add.
	Rules int `json:"rules,omitempty"`
	// Rows is the most database rows one run may change.
	Rows int `json:"rows,omitempty"`
	// Failures is how many runs in a row may fail before the job is paused.
	Failures int `json:"failures,omitempty"`
}

// DefaultCaps applies to zero fields.
var DefaultCaps = Caps{PullRequests: 3, Rules: 5, Rows: 1000, Failures: 3}

// Filled returns the caps with the default for every one that is not set.
func (c Caps) Filled() Caps { return c.withDefaults() }

func (c Caps) withDefaults() Caps {
	if c.PullRequests == 0 {
		c.PullRequests = DefaultCaps.PullRequests
	}
	if c.Rules == 0 {
		c.Rules = DefaultCaps.Rules
	}
	if c.Rows == 0 {
		c.Rows = DefaultCaps.Rows
	}
	if c.Failures == 0 {
		c.Failures = DefaultCaps.Failures
	}
	return c
}

// Definition is everything a person decides about a job. A review covers
// all of it.
type Definition struct {
	Name          string         `json:"name"`
	PresetID      string         `json:"preset_id,omitempty"`
	Prompt        string         `json:"prompt"`
	Model         string         `json:"model,omitempty"`
	ProjectID     string         `json:"project_id"`
	Paths         []string       `json:"paths,omitempty"`
	AssetIDs      []string       `json:"asset_ids,omitempty"`
	Environment   assets.Env     `json:"environment,omitempty"`
	Skills        []string       `json:"skills,omitempty"`
	Extensions    []string       `json:"extensions,omitempty"`
	Schedule      *Schedule      `json:"schedule,omitempty"`
	Triggers      []Trigger      `json:"triggers,omitempty"`
	MaxLevel      autonomy.Level `json:"max_level"`
	Budget        Budget         `json:"budget"`
	Caps          Caps           `json:"caps"`
	GuardPolicyID string         `json:"guard_policy_id,omitempty"`
	// Memory keeps a journal of past runs and gives the latest entries to
	// the next run, as data.
	Memory bool `json:"memory"`
	// SendResult sends what each run reports to the alert channels.
	SendResult bool `json:"send_result"`
}

// Job is a stored scheduled job.
type Job struct {
	ID string `json:"id"`
	Definition
	State         string `json:"state"`
	StateReason   string `json:"state_reason,omitempty"`
	ReviewedPrint string `json:"reviewed_fingerprint,omitempty"`
	// ReviewedPins are the versions, the model and the policy the person
	// reviewed, so a pause can say which of them changed.
	ReviewedPins *Pins     `json:"reviewed_pins,omitempty"`
	ReviewedBy   string    `json:"reviewed_by,omitempty"`
	ReviewedAt   time.Time `json:"reviewed_at,omitempty"`
	// ResumedAt is when a person last let it run; failures before that do
	// not count.
	ResumedAt time.Time `json:"resumed_at,omitempty"`
	NextRunAt time.Time `json:"next_run_at,omitempty"`
	LastRunAt time.Time `json:"last_run_at,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	CreatedBy string    `json:"created_by,omitempty"`
}

var repoRe = regexp.MustCompile(`^[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+$`)

// Normalize trims and defaults a definition.
func (d Definition) Normalize() Definition {
	d.Name, d.Prompt, d.ProjectID = strings.TrimSpace(d.Name), strings.TrimSpace(d.Prompt), strings.TrimSpace(d.ProjectID)
	d.Model, d.GuardPolicyID = strings.TrimSpace(d.Model), strings.TrimSpace(d.GuardPolicyID)
	if d.GuardPolicyID == "" {
		d.GuardPolicyID = PolicyLocal
	}
	d.Budget = d.Budget.withDefaults()
	d.Caps = d.Caps.withDefaults()
	d.Skills, d.Extensions = uniq(d.Skills), uniq(d.Extensions)
	d.Paths, d.AssetIDs = uniq(d.Paths), uniq(d.AssetIDs)
	if d.Schedule != nil {
		d.Schedule.Cron = strings.Join(strings.Fields(d.Schedule.Cron), " ")
		if d.Schedule.Timezone == "" {
			d.Schedule.Timezone = "UTC"
		}
		if d.Schedule.Cron == "" {
			d.Schedule = nil
		}
	}
	return d
}

func uniq(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// FieldError names the field a problem is in.
type FieldError struct {
	Field   string
	Message string
}

func (e *FieldError) Error() string { return e.Message }
func (e *FieldError) Unwrap() error { return ErrInvalid }

func fieldErr(field, format string, a ...any) error {
	return &FieldError{Field: field, Message: fmt.Sprintf(format, a...)}
}

// Validate checks a normalised definition. now is used to check that the
// schedule leaves at least MinInterval between runs.
func (d Definition) Validate(now time.Time) error {
	switch {
	case d.Name == "":
		return fieldErr("name", "Give the scheduled job a name.")
	case len([]rune(d.Name)) > 80:
		return fieldErr("name", "Keep the name under 80 characters.")
	case d.Prompt == "":
		return fieldErr("prompt", "Say what the job should do on each run.")
	case len([]rune(d.Prompt)) > 20000:
		return fieldErr("prompt", "Keep the instructions under 20,000 characters.")
	case d.ProjectID == "":
		return fieldErr("project_id", "Choose a project.")
	case !d.MaxLevel.Valid():
		return fieldErr("max_level", "Choose Watch only, Suggest, Ask first, Act and tell me or Fully automatic.")
	case d.Budget.PerRunUSD < 0 || d.Budget.PerDayUSD < 0 || d.Budget.PerMonthUSD < 0:
		return fieldErr("budget", "Budgets cannot be negative.")
	case d.Budget.PerRunUSD > d.Budget.PerDayUSD:
		return fieldErr("budget.per_run_usd", "A run cannot cost more than the daily budget.")
	case d.Budget.PerDayUSD > d.Budget.PerMonthUSD:
		return fieldErr("budget.per_day_usd", "The daily budget cannot be more than the monthly budget.")
	case d.Caps.PullRequests < 0 || d.Caps.PullRequests > 50:
		return fieldErr("caps.pull_requests", "Allow between 1 and 50 open pull requests.")
	case d.Caps.Rules < 0 || d.Caps.Rules > 500:
		return fieldErr("caps.rules", "Allow between 1 and 500 new protection rules per run.")
	case d.Caps.Rows < 0 || d.Caps.Rows > 1_000_000:
		return fieldErr("caps.rows", "Allow between 1 and 1,000,000 changed rows per run.")
	case d.Caps.Failures < 0 || d.Caps.Failures > 20:
		return fieldErr("caps.failures", "Pause after 1 to 20 failed runs in a row.")
	case !validPolicyID(d.GuardPolicyID):
		return fieldErr("guard_policy_id", "Choose one of the Guard policies on this computer.")
	}
	switch d.Environment {
	case "", assets.EnvLab, assets.EnvStaging, assets.EnvProduction:
	default:
		return fieldErr("environment", "Use lab, staging or production.")
	}
	if d.Schedule != nil {
		c, err := ParseCron(d.Schedule.Cron, d.Schedule.Timezone)
		if err != nil {
			return fieldErr("schedule", "%s", capitalize(err.Error()))
		}
		if err := c.CheckInterval(now); err != nil {
			return fieldErr("schedule.cron", "%s", capitalize(err.Error()))
		}
	}
	seen := map[string]bool{}
	for i, t := range d.Triggers {
		f := fmt.Sprintf("triggers[%d]", i)
		switch {
		case t.Kind == TriggerPullRequest:
			if !repoRe.MatchString(strings.TrimSpace(t.Filter)) {
				return fieldErr(f+".filter", "Name the repository whose pull requests start a run, as owner/name.")
			}
		case !knownTrigger(t.Kind):
			return fieldErr(f+".kind", "Triggers are %s.", strings.Join(TriggerKinds, ", "))
		}
		k := t.Kind + "\x00" + t.Filter
		if seen[k] {
			return fieldErr(f, "This trigger is listed twice.")
		}
		seen[k] = true
	}
	return nil
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	s = strings.ToUpper(s[:1]) + s[1:]
	if !strings.HasSuffix(s, ".") {
		s += "."
	}
	return s
}

// Pins are the versions and approvals of what a job uses, read when the
// fingerprint is computed: a skill's pinned version, an extension's approved
// tools digest, or "unavailable" when it is missing, off or blocked.
type Pins struct {
	Skills     map[string]string `json:"skills"`
	Extensions map[string]string `json:"extensions"`
	// Model is the model a run uses, in order of use. For a job that names
	// none it is the default at this moment, so a new default needs a new
	// review (AUT-007).
	Model string `json:"model,omitempty"`
	// Policy is the digest of the chosen Guard policy. It is empty for the
	// policies in force on this computer, which the person changes for all
	// agents at once.
	Policy string `json:"policy,omitempty"`
}

// changedPins says in words what differs between a review and now, or ""
// when the difference is in the job itself.
func changedPins(was *Pins, now Pins) string {
	if was == nil {
		return ""
	}
	var out []string
	if was.Model != now.Model {
		out = append(out, fmt.Sprintf("the model changed from %s to %s", orNone(was.Model), orNone(now.Model)))
	}
	if was.Policy != now.Policy {
		out = append(out, "its Guard policy changed")
	}
	diff := func(what string, a, b map[string]string) {
		var ids []string
		for id, v := range b {
			if a[id] != v {
				ids = append(ids, id)
			}
		}
		sort.Strings(ids)
		for _, id := range ids {
			if b[id] == "unavailable" {
				out = append(out, fmt.Sprintf("the %s %s cannot be used any more", what, id))
			} else {
				out = append(out, fmt.Sprintf("the %s %s changed", what, id))
			}
		}
	}
	diff("skill", was.Skills, now.Skills)
	diff("extension", was.Extensions, now.Extensions)
	return strings.Join(out, ", ")
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

// Fingerprint is a hash of everything a review covers.
func Fingerprint(d Definition, p Pins) string {
	d = d.Normalize()
	sk := append([]string(nil), d.Skills...)
	ex := append([]string(nil), d.Extensions...)
	sort.Strings(sk)
	sort.Strings(ex)
	pa := append([]string(nil), d.Paths...)
	as := append([]string(nil), d.AssetIDs...)
	sort.Strings(pa)
	sort.Strings(as)
	tr := append([]Trigger(nil), d.Triggers...)
	sort.Slice(tr, func(i, j int) bool { return tr[i].Kind+tr[i].Filter < tr[j].Kind+tr[j].Filter })
	skills := map[string]string{}
	for _, s := range sk {
		skills[s] = p.Skills[s]
	}
	exts := map[string]string{}
	for _, e := range ex {
		exts[e] = p.Extensions[e]
	}
	b, _ := json.Marshal(map[string]any{
		"v": 2, "prompt": d.Prompt, "model": d.Model, "project": d.ProjectID, "paths": pa, "assets": as,
		"environment": d.Environment, "skills": skills, "extensions": exts, "schedule": d.Schedule, "triggers": tr,
		"max_level": int(d.MaxLevel), "budget": d.Budget, "guard_policy": d.GuardPolicyID, "memory": d.Memory, "send_result": d.SendResult,
		"caps": d.Caps, "uses_model": p.Model, "policy_digest": p.Policy,
	})
	h := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(h[:])
}
