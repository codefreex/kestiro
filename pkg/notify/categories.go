// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package notify

// Category groups alert types into the choices a person makes per channel.
type Category string

// The categories, in the order they are shown.
const (
	CatApprovals  Category = "approvals"
	CatAgents     Category = "agents"
	CatFindings   Category = "findings"
	CatAdvisories Category = "advisories"
	CatAttacks    Category = "attacks"
	CatIncidents  Category = "incidents"
	CatBudget     Category = "budget"
	CatJobs       Category = "jobs"
	CatRecovery   Category = "recovery"
	CatFixes      Category = "fixes"
	CatProtection Category = "protection"
)

// CategoryInfo describes a category to people.
type CategoryInfo struct {
	ID    Category `json:"id"`
	Label string   `json:"label"`
	About string   `json:"about"`
	// Default says whether a new channel gets it.
	Default bool `json:"default"`
}

// Categories lists every choice.
var Categories = []CategoryInfo{
	{CatApprovals, "Approvals", "An agent or Kestiro waits for your answer, a reminder before the time runs out, and what was denied because nobody answered.", true},
	{CatAgents, "Stopped agents", "Stop agents was used, or agents may work again.", true},
	{CatFindings, "Serious findings", "A new critical or high finding, and findings close to their due date.", true},
	{CatAdvisories, "Urgent advisories", "A flaw in one of your dependencies needs you now, for example because it is used in attacks.", true},
	{CatAttacks, "Attacks", "Runtime protection blocked or saw an attack, or someone touched a tripwire.", true},
	{CatIncidents, "Incidents", "An incident was opened, a reporting deadline started, or one of your sites went down, is back or has a problem that shows from the outside.", true},
	{CatBudget, "Budget", "Model spending reached 80% or 100% of a limit.", true},
	{CatJobs, "Scheduled jobs", "A scheduled job failed or was paused, and the report of a job that sends one.", true},
	{CatRecovery, "Recovery", "Data was restored, or a check of your recovery failed.", true},
	{CatFixes, "Fixes", "A fix pull request was opened, merged or checked after a deploy.", false},
	{CatProtection, "Protection changes", "A protection part stopped working or a defence was changed.", false},
}

// Known reports whether c is one of the categories.
func (c Category) Known() bool {
	for _, i := range Categories {
		if i.ID == c {
			return true
		}
	}
	return false
}

// DefaultCategories are the ones a new channel gets.
func DefaultCategories() []Category {
	var out []Category
	for _, i := range Categories {
		if i.Default {
			out = append(out, i.ID)
		}
	}
	return out
}

var categoryOf = map[string]Category{
	EventGuardApprovalRequested: CatApprovals, EventApprovalReminder: CatApprovals, EventApprovalExpired: CatApprovals, EventApprovalAnswered: CatApprovals,
	EventGuardKillSwitch: CatAgents, EventGuardBlocked: CatAgents,
	EventFindingCreated: CatFindings, EventFindingVerified: CatFindings, EventFindingOverdue: CatFindings,
	EventAdvisoryUrgent:      CatAdvisories,
	EventShieldAttackBlocked: CatAttacks, EventCanaryTriggered: CatAttacks, EventAttackSeen: CatAttacks,
	EventIncidentOpened: CatIncidents, EventIncidentClockStarted: CatIncidents, EventDisclosureAttention: CatIncidents,
	EventServiceDown: CatIncidents, EventServiceBack: CatIncidents, EventServiceProblem: CatIncidents,
	EventBudgetWarning: CatBudget, EventBudgetReached: CatBudget,
	EventJobFailed: CatJobs, EventJobPaused: CatJobs, EventJobResult: CatJobs,
	EventRewindIncidentOpened: CatRecovery, EventRewindRecoveryApplied: CatRecovery, EventRestoreFailed: CatRecovery, EventSecretRotated: CatRecovery,
	EventFixPROpened: CatFixes, EventFixMerged: CatFixes, EventFindingFixed: CatFixes, EventDisclosureSubmitted: CatFixes,
	EventMonitorAlert: CatProtection, EventAssetChanged: CatProtection, EventControlUnhealthy: CatProtection,
	EventDomeActionTaken: CatProtection, EventDomeActionUndone: CatProtection,
}

// CategoryOf is the category of an event type. A test has none.
func CategoryOf(eventType string) Category { return categoryOf[eventType] }
