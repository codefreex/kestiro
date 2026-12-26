// One function per endpoint of docs/api/local-api.openapi.yaml. Hooks in ./hooks call these;
// call them directly only outside React (tests, the service worker bridge).
import { api, type Query } from "./client";
import type * as T from "./types";

const enc = encodeURIComponent;
type Sig = { signal?: AbortSignal };

function q(params: object | undefined): Query | undefined {
  return params as Query | undefined;
}

export const endpoints = {
  status: {
    get: (o?: Sig) => api.get<T.Status>("status", undefined, o),
  },
  auth: {
    createSession: (token: string) => api.post<void>("auth/session", { token }),
    deleteSession: () => api.del("auth/session"),
  },
  projects: {
    list: (p?: T.ListParams, o?: Sig) => api.get<T.Page<T.Project>>("projects", q(p), o),
    get: (id: string, o?: Sig) => api.get<T.Project>(`projects/${enc(id)}`, undefined, o),
    create: (body: { path: string; name?: string }) => api.post<T.Project>("projects", body),
  },
  scans: {
    start: (projectId: string, body: T.StartScanRequest) => api.post<T.Scan>(`projects/${enc(projectId)}/scans`, body),
    plan: (projectId: string, body: T.StartScanRequest) => api.post<T.ScanPlan>(`projects/${enc(projectId)}/scans/plan`, body),
    list: (p?: T.ListParams & { project?: string; status?: T.ScanStatus }, o?: Sig) => api.get<T.Page<T.Scan>>("scans", q(p), o),
    get: (id: string, o?: Sig) => api.get<T.Scan>(`scans/${enc(id)}`, undefined, o),
    cancel: (id: string) => api.post<T.Scan>(`scans/${enc(id)}/cancel`),
    verify: (id: string) => api.post<T.Scan>(`scans/${enc(id)}/verify`),
  },
  findings: {
    list: (p?: T.FindingFilters, o?: Sig) => api.get<T.FindingPage>("findings", q(p), o),
    get: (id: string, o?: Sig) => api.get<T.FindingDetail>(`findings/${enc(id)}`, undefined, o),
    update: (id: string, body: T.UpdateFindingRequest) => api.patch<T.FindingDetail>(`findings/${enc(id)}`, body),
    verify: (id: string) => api.post<T.Job>(`findings/${enc(id)}/verify`),
    startFix: (id: string, body?: { candidates?: number; budget_usd?: number }) => api.post<T.Fix>(`findings/${enc(id)}/fix`, body ?? {}),
    bulkUpdate: (body: T.BulkStatusRequest) => api.post<T.BulkStatusResult>("findings/bulk", body),
    undoBulk: (undoToken: string) => api.post<T.BulkStatusResult>("findings/bulk/undo", { undo_token: undoToken }),
    views: (o?: Sig) => api.get<T.ItemList<T.SavedView>>("findings/views", undefined, o),
    saveView: (body: T.SavedViewInput) => api.post<T.SavedView>("findings/views", body),
    deleteView: (id: string) => api.del(`findings/views/${enc(id)}`),
  },
  fixes: {
    list: (p?: T.FixFilters, o?: Sig) => api.get<T.Page<T.FixSummary>>("fixes", q(p), o),
    get: (id: string, o?: Sig) => api.get<T.Fix>(`fixes/${enc(id)}`, undefined, o),
    diff: (id: string, no: number, o?: Sig) => api.get<string>(`fixes/${enc(id)}/candidates/${no}/diff`, undefined, { ...o, accept: "text" }),
    tests: (id: string, no: number, o?: Sig) => api.get<T.TestRun>(`fixes/${enc(id)}/candidates/${no}/tests`, undefined, o),
    openPullRequest: (id: string, candidateNo: number, ready?: boolean) => api.post<T.Fix>(`fixes/${enc(id)}/pull-request`, { candidate_no: candidateNo, ...(ready ? { ready } : {}) }),
  },
  guard: {
    agents: (p?: T.AgentFilters, o?: Sig) => api.get<T.Page<T.Agent>>("guard/agents", q(p), o),
    agent: (id: string, o?: Sig) => api.get<T.Agent>(`guard/agents/${enc(id)}`, undefined, o),
    setAgentMode: (id: string, body: T.SetAgentModeRequest) => api.patch<T.Agent>(`guard/agents/${enc(id)}`, body),
    policies: (o?: Sig) => api.get<T.ItemList<T.PolicySummary>>("guard/policies", undefined, o),
    policy: (id: string, o?: Sig) => api.get<T.Policy>(`guard/policies/${enc(id)}`, undefined, o),
    putPolicy: (id: string, body: { yaml: string; base_version: number; reason?: string }) => api.put<T.Policy>(`guard/policies/${enc(id)}`, body),
    lintPolicy: (yaml: string) => api.post<T.PolicyLintResult>("guard/policies/lint", { yaml }),
    signPolicy: (id: string, body: T.SignPolicyRequest) => api.post<T.Policy>(`guard/policies/${enc(id)}/sign`, body),
    sessions: (p?: T.GuardSessionFilters, o?: Sig) => api.get<T.Page<T.GuardSession>>("guard/sessions", q(p), o),
    session: (id: string, o?: Sig) => api.get<T.GuardSessionDetail>(`guard/sessions/${enc(id)}`, undefined, o),
    calls: (id: string, p?: T.ListParams & { decision?: T.GuardDecision }, o?: Sig) => api.get<T.Page<T.GuardCall>>(`guard/sessions/${enc(id)}/calls`, q(p), o),
    replay: (id: string, policyYaml?: string) => api.post<T.ReplayResult>(`guard/sessions/${enc(id)}/replay`, policyYaml ? { policy_yaml: policyYaml } : {}),
    killState: (o?: Sig) => api.get<T.KillState>("guard/kill", undefined, o),
    // The kill switch must answer in under a second; give it a short timeout so a hung server
    // shows the error (and the terminal command) quickly.
    kill: (body: T.KillRequest) => api.post<T.KillResult>("guard/kill", body, { timeoutMs: 5000 }),
    resume: (body: T.ResumeRequest) => api.post<T.KillState>("guard/resume", body),
    killHistory: (p?: T.KillHistoryFilters, o?: Sig) => api.get<T.Page<T.KillEvent>>("guard/kill/history", q(p), o),
  },
  approvals: {
    list: (p?: T.ListParams & { state?: "pending" | "decided" | "all" }, o?: Sig) => api.get<T.Page<T.Approval>>("approvals", q(p), o),
    get: (id: string, o?: Sig) => api.get<T.Approval>(`approvals/${enc(id)}`, undefined, o),
    decide: (id: string, body: T.DecideApprovalRequest) => api.post<T.Approval>(`approvals/${enc(id)}/decide`, body),
  },
  recovery: {
    sources: (o?: Sig) => api.get<T.ItemList<T.CaptureSource>>("recovery/sources", undefined, o),
    checkSource: (id: string) => api.post<T.CaptureSource>(`recovery/sources/${enc(id)}/check`),
    sessions: (p?: T.ListParams & { agent?: string; source?: string }, o?: Sig) => api.get<T.Page<T.RecoverySession>>("recovery/sessions", q(p), o),
    list: (p?: T.ListParams & { status?: T.RecoveryStatus }, o?: Sig) => api.get<T.Page<T.Recovery>>("recoveries", q(p), o),
    get: (id: string, o?: Sig) => api.get<T.Recovery>(`recoveries/${enc(id)}`, undefined, o),
    create: (body: { session_ids: string[]; incident_id?: string }) => api.post<T.Recovery>("recoveries", body),
    preview: (id: string, p?: T.ListParams & { action?: T.RecoveryAction }, o?: Sig) => api.get<T.RecoveryPreview>(`recoveries/${enc(id)}/preview`, q(p), o),
    apply: (id: string, body: T.ApplyRecoveryRequest) => api.post<T.Recovery>(`recoveries/${enc(id)}/apply`, body),
    undo: (id: string, reason: string, approvalId?: string) => api.post<T.Recovery>(`recoveries/${enc(id)}/undo`, { reason, approval_id: approvalId }),
    verify: (id: string) => api.post<T.RecoveryCheckResult>(`recoveries/${enc(id)}/verify`),
    resume: (id: string) => api.post<T.Recovery>(`recoveries/${enc(id)}/continue`),
  },
  events: {
    list: (p?: T.EventFilters, o?: Sig) => api.get<T.Page<T.RuntimeEvent>>("events", q(p), o),
  },
  runtime: {
    blockRules: (p?: { state?: "active" | "ended" | "all" }, o?: Sig) => api.get<T.ItemList<T.BlockRule>>("runtime/block-rules", q(p), o),
    removeBlockRule: (id: string, reason: string) => api.post<T.BlockRule>(`runtime/block-rules/${enc(id)}/remove`, { reason }),
  },
  assets: {
    list: (p?: T.AssetFilters, o?: Sig) => api.get<T.Page<T.Asset>>("assets", q(p), o),
    get: (id: string, o?: Sig) => api.get<T.Asset>(`assets/${enc(id)}`, undefined, o),
    add: (body: T.AddAssetRequest) => api.post<T.Asset>("assets", body),
    verify: (id: string, method: "auto" | "dns" | "file" | "cloud" = "auto") => api.post<T.AssetVerifyResult>(`assets/${enc(id)}/verify`, { method }),
    remove: (id: string) => api.del(`assets/${enc(id)}`),
  },
  reports: {
    list: (p?: T.ListParams, o?: Sig) => api.get<T.Page<T.Report>>("reports", q(p), o),
    get: (id: string, o?: Sig) => api.get<T.Report>(`reports/${enc(id)}`, undefined, o),
    generate: (body: T.GenerateReportRequest) => api.post<T.Report>("reports", body),
    download: (id: string) => api.get<Blob>(`reports/${enc(id)}/download`, undefined, { accept: "blob", timeoutMs: 120_000 }),
  },
  evidence: {
    verify: (body: T.VerifyEvidenceRequest) => api.post<T.EvidenceVerification>("evidence/verify", body),
  },
  settings: {
    models: (o?: Sig) => api.get<T.ModelSettings>("settings/models", undefined, o),
    putModels: (body: T.ModelChoice) => api.put<T.ModelSettings>("settings/models", body),
    testModel: (model: string) => api.post<T.ModelTestResult>("settings/models/test", { model }, { timeoutMs: 60_000 }),
    /** Stores the person's key for a model provider in the keychain; never returned. */
    putProviderKey: (provider: string, key: string) => api.put<T.ModelSettings>(`settings/models/providers/${encodeURIComponent(provider)}/key`, { key }),
    budget: (o?: Sig) => api.get<T.BudgetSettings>("settings/budget", undefined, o),
    putBudget: (body: T.BudgetLimits) => api.put<T.BudgetSettings>("settings/budget", body),
    guard: (o?: Sig) => api.get<T.GuardSettings>("settings/guard", undefined, o),
    putGuard: (body: T.AICheckSettings) => api.put<T.GuardSettings>("settings/guard", body),
    automation: (o?: Sig) => api.get<T.AutomationSettings>("settings/automation", undefined, o),
    putAutomationLevel: (env: T.Environment, level: T.AutomationLevel) => api.put<T.AutomationSettings>(`settings/automation/${env}`, { level }),
    putAutomationMaximum: (env: T.Environment, maxLevel: T.AutomationLevel, reason?: string, approvalId?: string) =>
      api.put<T.AutomationSettings>(`settings/automation/${env}/maximum`, { max_level: maxLevel, reason, approval_id: approvalId }),
    notifications: (o?: Sig) => api.get<T.NotificationSettings>("settings/notifications", undefined, o),
    putNotifications: (body: T.NotificationEvents) => api.put<T.NotificationSettings>("settings/notifications", body),
    testNotification: (channel: T.NotificationChannel) => api.post<T.NotificationTestResult>("settings/notifications/test", { channel }),
    preferences: (o?: Sig) => api.get<T.Preferences>("settings/preferences", undefined, o),
    putPreferences: (body: T.Preferences) => api.put<T.Preferences>("settings/preferences", body),
  },
  coverage: {
    get: (o?: Sig) => api.get<T.Coverage>("coverage", undefined, o),
    controls: (p?: T.ControlFilters, o?: Sig) => api.get<T.Page<T.Control>>("coverage/controls", q(p), o),
    playbooks: (o?: Sig) => api.get<T.ItemList<T.Playbook>>("coverage/playbooks", undefined, o),
    simulate: (id: string) => api.post<T.Job>(`coverage/playbooks/${enc(id)}/simulate`),
    intelAlerts: (p?: T.IntelAlertFilters, o?: Sig) => api.get<T.ItemList<T.IntelAlert>>("coverage/intel/alerts", q(p), o),
    ackIntelAlert: (id: string) => api.post<void>(`coverage/intel/alerts/${enc(id)}/ack`),
  },
  incidents: {
    list: (p?: T.ListParams & { status?: T.IncidentStatus }, o?: Sig) => api.get<T.Page<T.Incident>>("incidents", q(p), o),
    get: (id: string, o?: Sig) => api.get<T.Incident>(`incidents/${enc(id)}`, undefined, o),
    timeline: (id: string, p?: T.ListParams, o?: Sig) => api.get<T.Page<T.TimelineEntry>>(`incidents/${enc(id)}/timeline`, q(p), o),
    deadlines: (id: string, o?: Sig) => api.get<T.ItemList<T.Deadline>>(`incidents/${enc(id)}/deadlines`, undefined, o),
    markFiled: (id: string, deadlineId: string, reference: string, by?: string) =>
      api.post<T.Deadline>(`incidents/${enc(id)}/deadlines/${enc(deadlineId)}/filed`, by ? { reference, by } : { reference }),
    draft: (id: string, deadlineId: string, o?: Sig) =>
      api.get<string>(`incidents/${enc(id)}/deadlines/${enc(deadlineId)}/draft`, undefined, { ...o, accept: "text" }),
  },
  jobs: {
    get: (id: string, o?: Sig) => api.get<T.Job>(`jobs/${enc(id)}`, undefined, o),
  },
};
