// Test fixtures for the Protect screens (agents, sessions, policies, approvals, stop, recovery,
// runtime monitoring, protection map), shaped exactly like docs/api/local-api.openapi.yaml. Test-only.
import type {
  Agent,
  Approval,
  BlockRule,
  CaptureSource,
  Coverage,
  GuardCall,
  GuardSession,
  GuardSessionDetail,
  KillEvent,
  Policy,
  PolicyLintResult,
  Recovery,
  RecoveryPreview,
  RecoverySession,
  RuntimeEvent,
} from "../src/api/types";
import { eventsFixture, killOff, page, prefsFixture, statusFixture } from "./fixtures";

const inMinutes = (m: number) => new Date(Date.now() + m * 60_000).toISOString();

export const agentsFixture: Agent[] = [
  {
    id: "agt_billing",
    name: "billing-bot",
    owner: "Priya",
    team: "payments",
    kind: "sdk",
    mode: "enforce",
    status: "live",
    guarded: true,
    environment: "production",
    policy_id: "pol_billing",
    policy_version: 4,
    hooks_installed: true,
    last_seen_at: "2026-12-20T09:59:00Z",
    calls_24h: 1204,
    blocked_24h: 7,
    cost_usd_24h: 3.21,
    created_at: "2026-11-02T10:00:00Z",
  },
  {
    id: "agt_coder",
    name: "claude-code on laptop",
    kind: "coding_tool",
    tool: "claude-code",
    mode: "monitor",
    status: "idle",
    guarded: true,
    // Coding agents run on Guard's built-in rules: the server sends no policy_id.
    hooks_installed: true,
    last_seen_at: "2026-12-20T08:00:00Z",
    calls_24h: 88,
    blocked_24h: 0,
    created_at: "2026-12-01T10:00:00Z",
  },
];

export const sessionsFixture: GuardSession[] = [
  {
    id: "ses_91",
    agent_id: "agt_billing",
    agent_name: "billing-bot",
    started_at: "2026-12-20T09:40:00Z",
    ended_at: "2026-12-20T09:58:00Z",
    calls: 3,
    cost_usd: 0.42,
    decisions: { allowed: 1, denied: 1, approved: 1, denied_by_person: 0, timed_out: 0, quarantined: 0, stopped: 0 },
    hash_head: "9f2c4a1be0d3c55e7a8b9c0d1e2f3a4b5c6d7e8f90a1b2c3d4e5f60718293a4b",
    changed_data: true,
  },
];

export const sessionDetailFixture: GuardSessionDetail = {
  ...sessionsFixture[0]!,
  chain: { result: "valid", checked_calls: 3, head_hash: sessionsFixture[0]!.hash_head, checked_at: "2026-12-20T10:00:00Z" },
  policy_id: "pol_billing",
  policy_version: 4,
};

export const callsFixture: GuardCall[] = [
  {
    seq: 1,
    ts: "2026-12-20T09:41:00Z",
    tool: "orders.list",
    args_redacted: { status: "refund_requested", limit: 50 },
    decision: "allowed",
    latency_ms: 3,
    prev_hash: "0".repeat(64),
    hash: "a".repeat(64),
  },
  {
    seq: 2,
    ts: "2026-12-20T09:50:00Z",
    tool: "db.delete_rows",
    args_redacted: { table: "orders", where: "created_at < '2026-12-01'", api_key: "[redacted]" },
    decision: "denied",
    rule_id: "no-bulk-delete",
    reason: "Deleting more than 100 rows needs a person.",
    latency_ms: 4,
    prev_hash: "a".repeat(64),
    hash: "b".repeat(64),
  },
  {
    seq: 3,
    ts: "2026-12-20T09:55:00Z",
    tool: "payments.refund",
    args_redacted: { order: "88231", amount: 820 },
    decision: "approved",
    rule_id: "refund-over-500",
    approval_id: "apr_1",
    latency_ms: 61_000,
    prev_hash: "b".repeat(64),
    hash: "c".repeat(64),
  },
];

export const policyYaml = `version: 1
mode: enforce
rules:
  - id: no-bulk-delete
    match: { tool: db.delete_rows }
    decide: ask
`;

export const policyFixture: Policy = {
  id: "pol_billing",
  scope: "agent",
  target: "billing-bot",
  version: 4,
  mode: "enforce",
  effective_mode: "monitor",
  signed: false,
  rules: 1,
  updated_at: "2026-12-19T10:00:00Z",
  updated_by: "Priya",
  yaml: policyYaml,
};

export const lintOk: PolicyLintResult = { valid: true, mode: "enforce", rules: 1, issues: [] };
export const lintBad: PolicyLintResult = { valid: false, rules: 1, issues: [{ severity: "error", message: "Unknown decision “maybe”. Use allow, deny or ask.", line: 6, column: 13, rule_id: "no-bulk-delete" }] };

export function approvalFixture(over: Partial<Approval> = {}): Approval {
  return {
    id: "apr_1",
    kind: "guard_call",
    title: "Refund $820.00 to order #88231",
    requested_by: { kind: "agent", id: "agt_billing", name: "billing-bot" },
    subject: { type: "guard_session", id: "ses_91", label: "billing-bot session" },
    environment: "staging",
    level: 2,
    tool_call: { tool: "payments.refund", args_redacted: { order: "88231", amount: 820 } },
    policy_rule_id: "refund-over-500",
    undo: "Not reversible once sent. Card refunds cannot be recalled.",
    state: "pending",
    created_at: "2026-12-20T09:55:00Z",
    expires_at: inMinutes(14),
    on_timeout: "deny",
    ...over,
  };
}

export const killHistoryFixture: KillEvent[] = [
  {
    id: "kill_2",
    scope: "agent",
    target: "agt_billing",
    target_label: "billing-bot",
    engaged_at: "2026-12-19T22:10:00Z",
    engaged_by: { kind: "human", name: "Priya" },
    trigger: "phone",
    reason: "Refund loop",
    stopped_agents: 1,
    ms: 210,
    resumed_at: "2026-12-19T22:40:00Z",
    resumed_by: { kind: "human", name: "Sam" },
    resume_reason: "Loop fixed in v1.4.2",
  },
];

export const recoverySessionsFixture: RecoverySession[] = [
  { session_id: "ses_91", agent_id: "agt_billing", agent_name: "billing-bot", started_at: "2026-12-20T09:40:00Z", ended_at: "2026-12-20T09:58:00Z", changes: 321, sources: ["shop-db"], tables: ["orders", "customers"] },
  { session_id: "ses_80", agent_id: "agt_billing", agent_name: "billing-bot", started_at: "2026-12-19T09:40:00Z", changes: 12, sources: ["shop-db"], tables: ["orders"] },
];

export const sourcesFixture: CaptureSource[] = [
  {
    id: "src_shop",
    kind: "postgres",
    name: "shop-db",
    status: "not_ready",
    checks: [
      { name: "Change history", ok: false, message: "wal_level is replica; it must be logical.", fix_command: "kestiro recover connect postgres --fix" },
      { name: "Permissions", ok: true },
    ],
    retention_days: 30,
  },
];

export const recoveryFixture: Recovery = {
  id: "rec_1",
  session_ids: ["ses_91"],
  status: "draft",
  plan_hash: "5e1f0c2d9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d",
  totals: { restore: 312, merge: 9, conflict: 1, delete: 0, void: 0, reinsert: 0 },
  created_at: "2026-12-20T10:00:00Z",
};

export const previewFixture: RecoveryPreview = {
  recovery_id: "rec_1",
  plan_hash: recoveryFixture.plan_hash!,
  generated_at: "2026-12-20T10:00:30Z",
  totals: recoveryFixture.totals!,
  impact: { rows: 322, customers: 41, orders: 312, money: [{ amount_minor: 124000, currency: "USD", direction: "refund" }] },
  money_tasks: [{ amount: { amount_minor: 82000, currency: "USD" }, order: "88231", reason: "Card refund already sent; recall it in Stripe." }],
  operations: [
    { seq: 1, action: "restore", source: "shop-db", table: "orders", pk: { id: 88231 }, fields_restored: ["status"], current: { status: "refunded" }, target: { status: "paid" } },
    { seq: 2, action: "merge", source: "shop-db", table: "customers", pk: { id: 7 }, fields_restored: ["credit"], human_edits_kept: ["email"], current: { credit: 0 }, target: { credit: 25 } },
    {
      seq: 3,
      action: "conflict",
      source: "shop-db",
      table: "orders",
      pk: { id: 90001 },
      conflicts: [{ field: "address", original: "1 Old Road", agent_value: "", later_value: "9 New Street", later_actor: { kind: "human", name: "Support desk" }, default_keep: "current" }],
    },
  ],
  next_cursor: null,
};

export const blockRulesFixture: BlockRule[] = [
  {
    id: "br_1",
    title: "Block refunds above $500 from billing-bot",
    kind: "tool_call",
    match: "payments.refund amount > 500",
    scope: "billing-bot",
    state: "active",
    finding: { type: "finding", id: "f_12", label: "KST-12 · Refund amount not checked" },
    created_by: { kind: "kestiro", name: "Kestiro" },
    created_at: "2026-12-20T08:00:00Z",
    expires_at: "2026-12-27T08:00:00Z",
    hits_24h: 4,
  },
];

export const coverageFixture: Coverage = {
  summary: { protected: 6, can_act: 2, monitored: 2, not_covered: 2 },
  domains: [
    { key: "code_supply_chain", name: "Code and supply chain", state: "protected", controls: 3, open_findings: 2 },
    { key: "ci_cd", name: "CI/CD", state: "can_act", controls: 1, open_findings: 0 },
    { key: "apps_apis", name: "Applications and APIs", state: "protected", controls: 2, open_findings: 3, open_confirmed_critical: 1 },
    { key: "ai_agents", name: "AI agents and models", state: "protected", controls: 2, open_findings: 0 },
    { key: "identity", name: "Identity", state: "monitored", controls: 1, open_findings: 0 },
    { key: "cloud_kubernetes", name: "Cloud and Kubernetes", state: "protected", controls: 1, open_findings: 0 },
    { key: "endpoints_servers", name: "Endpoints and servers", state: "protected", controls: 1, open_findings: 0 },
    { key: "network_edge", name: "Network and edge", state: "can_act", controls: 1, open_findings: 0 },
    { key: "data_saas", name: "Data stores and SaaS", state: "protected", controls: 2, open_findings: 0 },
    { key: "email_domains", name: "Email and domains", state: "not_covered", controls: 0, open_findings: 0, how_to_cover: { title: "Check your domains", command: "kestiro assets add domain example.com" } },
    { key: "backups_recovery", name: "Backups and recovery", state: "monitored", controls: 1, open_findings: 0 },
    { key: "third_parties", name: "Third parties", state: "not_covered", controls: 0, open_findings: 0 },
  ],
};

export const blockedEvent: RuntimeEvent = {
  id: "01JFQAAAAAAAAAAAAAAAAAAAAB",
  // Relative to now: the live view only shows events inside its time window, so a fixed date goes stale.
  ts: new Date(Date.now() - 5_000).toISOString(),
  source: "guard",
  kind: "guard.blocked",
  severity: "high",
  actor_kind: "agent",
  actor_name: "billing-bot",
  agent_id: "agt_billing",
  title: "Guard blocked billing-bot from refunding $9,000",
};

/** Routes every Protect page needs (the shell's own calls included). */
export function protectRoutes(over: Record<string, unknown> = {}) {
  return {
    "GET status": statusFixture(),
    "GET guard/kill": killOff,
    "GET events": page(eventsFixture),
    "GET settings/preferences": prefsFixture,
    "GET guard/agents": page(agentsFixture),
    "GET guard/agents/agt_billing": { body: agentsFixture[0] },
    "GET guard/sessions": page(sessionsFixture),
    "GET guard/sessions/ses_91": sessionDetailFixture,
    "GET guard/sessions/ses_91/calls": page(callsFixture),
    "GET guard/policies": { items: [policyFixture] },
    "GET guard/policies/pol_billing": policyFixture,
    "POST guard/policies/lint": lintOk,
    "GET guard/kill/history": page(killHistoryFixture),
    "GET approvals": page([approvalFixture()]),
    "GET approvals/apr_1": approvalFixture(),
    "GET recoveries": page([recoveryFixture]),
    "GET recovery/sessions": page(recoverySessionsFixture),
    "GET recovery/sources": { items: sourcesFixture },
    "GET recoveries/rec_1": { body: recoveryFixture },
    "GET recoveries/rec_1/preview": previewFixture,
    "GET runtime/block-rules": { items: blockRulesFixture },
    "GET coverage": coverageFixture,
    ...over,
  };
}
