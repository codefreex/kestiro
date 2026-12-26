// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import "net/http"

// routes registers every path of docs/api/local-api.openapi.yaml. Literal
// segments (bulk, views, lint, history) take precedence over wildcards in the
// Go 1.22 mux, so they are never read as ids.
func (s *Server) routes() {
	m := s.api
	h := func(pattern string, f http.HandlerFunc) { m.HandleFunc(pattern, f) }
	// person marks the actions only a person may take (see personOnly).
	person := func(pattern string, f http.HandlerFunc) { m.HandleFunc(pattern, s.personOnly(f)) }
	const v = "/api/v1"

	h("GET "+v+"/status", s.hStatus)
	h("POST "+v+"/auth/session", s.hCreateSession)
	h("DELETE "+v+"/auth/session", s.hDeleteSession)

	h("GET "+v+"/projects", s.hListProjects)
	h("POST "+v+"/projects", s.hCreateProject)
	h("GET "+v+"/projects/{project_id}", s.hGetProject)
	h("POST "+v+"/projects/{project_id}/scans", s.hStartScan)
	h("POST "+v+"/projects/{project_id}/scans/plan", s.hPlanScan)
	h("GET "+v+"/scans", s.hListScans)
	h("GET "+v+"/scans/{scan_id}", s.hGetScan)
	h("POST "+v+"/scans/{scan_id}/cancel", s.hCancelScan)

	h("GET "+v+"/findings", s.hListFindings)
	h("POST "+v+"/findings/bulk", s.hBulkStatus)
	h("POST "+v+"/findings/bulk/undo", s.hBulkUndo)
	h("GET "+v+"/findings/views", s.hListViews)
	h("POST "+v+"/findings/views", s.hSaveView)
	h("DELETE "+v+"/findings/views/{view_id}", s.hDeleteView)
	h("GET "+v+"/findings/{finding_id}", s.hGetFinding)
	h("PATCH "+v+"/findings/{finding_id}", s.hPatchFinding)
	h("POST "+v+"/findings/{finding_id}/verify", s.hVerifyFinding)
	h("POST "+v+"/findings/{finding_id}/fix", s.hStartFix)

	h("GET "+v+"/fixes", s.hListFixes)
	h("GET "+v+"/fixes/{fix_id}", s.hGetFix)
	h("GET "+v+"/fixes/{fix_id}/candidates/{candidate_no}/diff", s.hFixDiff)
	h("GET "+v+"/fixes/{fix_id}/candidates/{candidate_no}/tests", s.hFixTests)
	person("POST "+v+"/fixes/{fix_id}/pull-request", s.hFixPullRequest)

	h("GET "+v+"/guard/agents", s.hListAgents)
	h("GET "+v+"/guard/agents/{agent_id}", s.hGetAgent)
	person("PATCH "+v+"/guard/agents/{agent_id}", s.hSetAgentMode)
	h("GET "+v+"/guard/policies", s.hListPolicies)
	h("POST "+v+"/guard/policies/lint", s.hLintPolicy)
	h("GET "+v+"/guard/policies/{policy_id}", s.hGetPolicy)
	person("PUT "+v+"/guard/policies/{policy_id}", s.hPutPolicy)
	person("POST "+v+"/guard/policies/{policy_id}/sign", s.hSignPolicy)
	h("GET "+v+"/guard/sessions", s.hListSessions)
	h("GET "+v+"/guard/sessions/{session_id}", s.hGetSession)
	h("GET "+v+"/guard/sessions/{session_id}/calls", s.hListCalls)
	h("POST "+v+"/guard/sessions/{session_id}/replay", s.hReplay)
	h("GET "+v+"/guard/kill", s.hGetKill)
	h("POST "+v+"/guard/kill", s.hKill)
	person("POST "+v+"/guard/resume", s.hResume)
	h("GET "+v+"/guard/kill/history", s.hKillHistory)

	h("GET "+v+"/runtime/block-rules", s.hListBlockRules)
	person("POST "+v+"/runtime/block-rules/{rule_id}/remove", s.hRemoveBlockRule)

	h("GET "+v+"/approvals", s.hListApprovals)
	h("GET "+v+"/approvals/{approval_id}", s.hGetApproval)
	person("POST "+v+"/approvals/{approval_id}/decide", s.hDecideApproval)

	h("GET "+v+"/recovery/sources", s.hListSources)
	h("POST "+v+"/recovery/sources/{source_id}/check", s.hCheckSource)
	h("GET "+v+"/recovery/sessions", s.hListRecoverySessions)
	h("GET "+v+"/recoveries", s.hListRecoveries)
	h("POST "+v+"/recoveries", s.hCreateRecovery)
	h("GET "+v+"/recoveries/{recovery_id}", s.hGetRecovery)
	h("GET "+v+"/recoveries/{recovery_id}/preview", s.hRecoveryPreview)
	person("POST "+v+"/recoveries/{recovery_id}/apply", s.hApplyRecovery)
	person("POST "+v+"/recoveries/{recovery_id}/undo", s.hUndoRecovery)
	h("POST "+v+"/recoveries/{recovery_id}/verify", s.hVerifyRecovery)
	person("POST "+v+"/recoveries/{recovery_id}/continue", s.hContinueRecovery)

	h("GET "+v+"/events", s.hListEvents)
	h("GET "+v+"/events/stream", s.hStream)

	h("GET "+v+"/assets", s.hListAssets)
	h("POST "+v+"/assets", s.hAddAsset)
	h("GET "+v+"/assets/{asset_id}", s.hGetAsset)
	h("DELETE "+v+"/assets/{asset_id}", s.hRemoveAsset)
	h("POST "+v+"/assets/{asset_id}/verify", s.hVerifyAsset)

	h("GET "+v+"/reports", s.hListReports)
	h("POST "+v+"/reports", s.hGenerateReport)
	h("GET "+v+"/reports/{report_id}", s.hGetReport)
	h("GET "+v+"/reports/{report_id}/download", s.hDownloadReport)

	h("POST "+v+"/evidence/verify", s.hVerifyEvidence)

	h("GET "+v+"/settings/models", s.hGetModels)
	h("PUT "+v+"/settings/models", s.hPutModels)
	h("POST "+v+"/settings/models/test", s.hTestModel)
	person("PUT "+v+"/settings/models/providers/{provider}/key", s.hPutProviderKey)
	h("GET "+v+"/settings/budget", s.hGetBudget)
	h("PUT "+v+"/settings/budget", s.hPutBudget)
	h("GET "+v+"/settings/guard", s.hGetGuardSettings)
	person("PUT "+v+"/settings/guard", s.hPutGuardSettings)
	h("GET "+v+"/settings/automation", s.hGetAutomation)
	person("PUT "+v+"/settings/automation/{environment}", s.hPutAutomationLevel)
	person("PUT "+v+"/settings/automation/{environment}/maximum", s.hPutAutomationMaximum)
	h("GET "+v+"/settings/notifications", s.hGetNotifications)
	person("PUT "+v+"/settings/notifications", s.hPutNotifications)
	h("POST "+v+"/settings/notifications/test", s.hTestNotification)
	h("GET "+v+"/settings/preferences", s.hGetPreferences)
	h("PUT "+v+"/settings/preferences", s.hPutPreferences)

	h("GET "+v+"/coverage", s.hCoverage)
	h("GET "+v+"/coverage/controls", s.hListControls)
	h("GET "+v+"/coverage/playbooks", s.hListPlaybooks)
	h("POST "+v+"/coverage/playbooks/{playbook_id}/simulate", s.hSimulatePlaybook)
	h("GET "+v+"/coverage/intel/alerts", s.hListIntelAlerts)
	h("POST "+v+"/coverage/intel/alerts/{alert_id}/ack", s.hAckIntelAlert)

	h("GET "+v+"/incidents", s.hListIncidents)
	h("GET "+v+"/incidents/{incident_id}", s.hGetIncident)
	h("GET "+v+"/incidents/{incident_id}/timeline", s.hIncidentTimeline)
	h("GET "+v+"/incidents/{incident_id}/deadlines", s.hIncidentDeadlines)
	h("GET "+v+"/incidents/{incident_id}/deadlines/{deadline_id}/draft", s.hDeadlineDraft)
	h("POST "+v+"/incidents/{incident_id}/deadlines/{deadline_id}/filed", s.hDeadlineFiled)

	h("GET "+v+"/jobs/{job_id}", s.hGetJob)

	// Feature hooks: each work package registers its own paths in its own
	// file (docs/analysis/parity-work-packages.md), so none of them edits
	// this one.
	s.mountMissions(m)
	s.mountAutomation(m)
	s.mountEngines(m)
	s.mountEvals(m)
	s.mountCodemap(m)
	s.mountScanVerify(m)
	s.mountSessions(m)
	s.mountDevices(m)
	s.mountPentest(m)
	s.mountProtection(m)
	s.mountScanDepth(m)
	s.mountFixes(m)
	s.mountDesk(m)
	s.mountAlerts(m)
	s.mountValidate(m)
	s.mountPosture(m)
	s.mountResilience(m)
	s.mountOwners(m)
	s.mountFixMemory(m)

	h("/api/", s.notFoundAPI)
}
