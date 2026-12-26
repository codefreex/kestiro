// Test fixtures shaped exactly like the contract (docs/api/local-api.openapi.yaml). Test-only.
import type { AutomationSettings, KillState, ModelSettings, NotificationSettings, Page, Preferences, RuntimeEvent, Status, BudgetSettings } from "../src/api/types";

export const killOff: KillState = { global_engaged: false, switches: [] };

export function statusFixture(over: Partial<Status> = {}): Status {
  return {
    version: "0.1.0",
    api_version: "1",
    now: "2026-12-20T10:00:00Z",
    engines: [{ id: "scan", available: true }],
    model: { connected: true, default: "anthropic:claude-opus-5-5", provider: "anthropic" },
    sandbox: { available: true, kind: "microvm" },
    cloud: { linked: false },
    guard: { agents_guarded: 3, agents_total: 4, hooks_installed: true },
    findings: { open_confirmed: 5, open_critical_confirmed: 2, open_total: 17 },
    approvals: { pending: 1, next_expires_at: "2026-12-20T10:14:00Z" },
    kill: killOff,
    automation: [
      { environment: "production", level: 2, max_level: 2, default_max_level: 2 },
      { environment: "staging", level: 3, max_level: 3, default_max_level: 3 },
      { environment: "lab", level: 4, max_level: 4, default_max_level: 4 },
    ],
    setup: { model_connected: true, agent_hooks_installed: true, first_scan_done: true },
    ...over,
  };
}

export function page<T>(items: T[], next: string | null = null): Page<T> {
  return { items, next_cursor: next };
}

export const eventsFixture: RuntimeEvent[] = [
  {
    id: "01JFQ9V3T0Q6M3W7T2B5Z9X4KD",
    ts: "2026-12-20T09:58:00Z",
    source: "guard",
    kind: "guard.blocked",
    severity: "high",
    actor_kind: "agent",
    actor_name: "billing-bot",
    title: "Guard blocked billing-bot from deleting 1,204 rows",
    subject: { type: "guard_session", id: "ses_91", label: "billing-bot session" },
  },
  {
    id: "01JFQ9V3T0Q6M3W7T2B5Z9X4KC",
    ts: "2026-12-20T09:40:00Z",
    source: "scan",
    kind: "scan.finished",
    actor_kind: "kestiro",
    actor_name: "Kestiro",
    title: "Finished scanning payments-api",
    summary: "5 findings. 3 new findings.",
    subject: { type: "scan", id: "scn_7", label: "Scan of payments-api" },
    payload: { findings: 5, new_findings: 3 },
  },
  {
    id: "01JFQ9V3T0Q6M3W7T2B5Z9X4KB",
    ts: "2026-12-20T09:30:00Z",
    source: "guard",
    kind: "guard.checked",
    actor_kind: "agent",
    actor_name: "claude-code",
    agent_id: "claude-code",
    title: "Guard checked and allowed 12 actions from claude-code",
    summary: "11 allowed, 1 approved by a person. 2 actions would have been blocked in enforce mode; Guard is only watching this agent.",
    subject: { type: "guard_session", id: "ses_12", label: "claude-code session" },
    payload: { allowed: 11, approved: 1, would_block: 2, from_seq: 1, through_seq: 14 },
  },
];

export const automationFixture: AutomationSettings = {
  environments: [
    { environment: "production", level: 2, max_level: 2, default_max_level: 2 },
    { environment: "staging", level: 3, max_level: 3, default_max_level: 3 },
    { environment: "lab", level: 4, max_level: 4, default_max_level: 4 },
  ],
  can_raise: true,
};

export const modelsFixture: ModelSettings = {
  default: "anthropic:claude-opus-5-5",
  providers: [
    { id: "anthropic", kind: "anthropic", name: "Anthropic", key_configured: true, key_source: "keychain", local: false },
    { id: "openai", kind: "openai", name: "OpenAI", key_configured: false, key_source: "none", local: false },
  ],
  models: [
    { ref: "anthropic:claude-opus-5-5", provider: "anthropic", model: "claude-opus-5-5", label: "Claude Opus 5.5", local: false, price_known: true, input_per_mtok: 5, output_per_mtok: 25 },
  ],
};

export const noModelsFixture: ModelSettings = {
  providers: [{ id: "anthropic", kind: "anthropic", name: "Anthropic", key_configured: false, key_source: "none", local: false }],
  models: [],
};

export const budgetFixture: BudgetSettings = {
  per_command_usd: 2,
  per_day_usd: 10,
  per_month_usd: 100,
  alert_at: 0.8,
  windows: [{ window: "day", period: "2026-12-20", limit_usd: 10, spent_usd: 1.4, remaining_usd: 8.6 }],
  usage: [{ provider: "anthropic", model: "claude-opus-5-5", calls: 12, input_tokens: 48000, output_tokens: 9000, cost_usd: 1.4 }],
};

export const notificationsFixture: NotificationSettings = {
  critical_findings: true,
  approvals: true,
  kill_switch: true,
  budget: false,
  recovery: true,
  desktop: false,
  channels: [
    { channel: "slack", configured: true, label: "#security" },
    { channel: "email", configured: false },
  ],
};

export const prefsFixture: Preferences = { sound_enabled: false, theme: "dark", quality_3d: "low" };
