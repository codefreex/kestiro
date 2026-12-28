import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../../api/client";

// Types and hooks of docs/api/fragments/alerts.openapi.yaml: where alerts go, which ones, when,
// and who may answer held actions.

export type ChannelKind = "slack" | "slack-app" | "teams" | "discord" | "email" | "webhook" | "pagerduty" | "desktop";

export interface ChannelSettings {
  label?: string;
  host?: string;
  port?: number;
  security?: string;
  username?: string;
  from?: string;
  to?: string[];
  url?: string;
  slack_channel?: string;
  env?: Record<string, string>;
}

export interface AlertChannel {
  id: string;
  kind: ChannelKind;
  kind_label: string;
  name: string;
  enabled: boolean;
  categories: string[];
  ignore_quiet: boolean;
  settings: ChannelSettings;
  from_file: boolean;
  problem?: string;
  last_delivery?: { event_type: string; ok: boolean; error?: string; at: string };
}

export interface AlertCategory {
  id: string;
  label: string;
  about: string;
  default: boolean;
}

export interface AlertRules {
  quiet: { enabled: boolean; from: string; to: string; zone?: string; hold_urgent: boolean };
  group_seconds: number;
  max_per_minute: number;
  reminder_minutes: number;
  console_url?: string;
  due_days: { critical: number; high: number; medium: number; low: number };
}

export interface Approver {
  name: string;
  email?: string;
  slack_team?: string;
  slack_user?: string;
  roles: string[];
}

export interface Alerts {
  channels: AlertChannel[];
  rules: AlertRules;
  categories: AlertCategory[];
  people: Approver[];
  waiting: number;
}

export interface ChannelInput {
  kind?: ChannelKind;
  enabled?: boolean;
  categories?: string[];
  ignore_quiet?: boolean;
  settings?: ChannelSettings;
  secrets?: Record<string, string>;
}

export interface ChannelSaved {
  channel: AlertChannel;
  signing_secret?: string;
}

export interface AlertSent {
  channel: string;
  channel_name: string;
  event_type: string;
  title?: string;
  ok: boolean;
  waiting: boolean;
  attempts: number;
  error?: string;
  at: string;
}

const enc = encodeURIComponent;

export const alertKeys = {
  all: () => ["alerts"] as const,
  settings: () => ["alerts", "settings"] as const,
  sent: (approval?: string) => ["alerts", "sent", approval ?? ""] as const,
};

export const alertEndpoints = {
  get: (o: { signal?: AbortSignal }) => api.get<Alerts>("alerts", undefined, o),
  rules: (body: AlertRules) => api.put<AlertRules>("alerts/rules", body),
  add: (body: ChannelInput) => api.post<ChannelSaved>("alerts/channels", body),
  change: (id: string, body: ChannelInput) => api.patch<ChannelSaved>(`alerts/channels/${enc(id)}`, body),
  remove: (id: string) => api.del(`alerts/channels/${enc(id)}`),
  test: (id: string) => api.post<{ ok: boolean; message: string }>(`alerts/channels/${enc(id)}/test`),
  sent: (approval: string | undefined, o: { signal?: AbortSignal }) => api.get<{ items: AlertSent[] }>("alerts/sent", { approval_id: approval }, o),
  savePerson: (p: Approver) => api.put<Approver>(`alerts/people/${enc(p.name)}`, { email: p.email, slack_team: p.slack_team, slack_user: p.slack_user, roles: p.roles }),
  removePerson: (name: string) => api.del(`alerts/people/${enc(name)}`),
};

export function useAlerts() {
  return useQuery({ queryKey: alertKeys.settings(), queryFn: ({ signal }) => alertEndpoints.get({ signal }) });
}

/** The last messages, or every alert about one approval. */
export function useAlertsSent(approval?: string, live = false) {
  return useQuery({
    queryKey: alertKeys.sent(approval),
    queryFn: ({ signal }) => alertEndpoints.sent(approval, { signal }),
    refetchInterval: live ? 5000 : false,
  });
}

export function useAlertAction<A, R>(fn: (a: A) => Promise<R>) {
  const qc = useQueryClient();
  return useMutation({ mutationFn: fn, onSuccess: () => void qc.invalidateQueries({ queryKey: alertKeys.all() }) });
}

/** What an alert was about, in words. */
const eventWords: Record<string, string> = {
  "guard.approval_requested": "Approval needed",
  "approval.reminder": "Reminder before the time ran out",
  "approval.expired": "Timed out, denied",
  "approval.answered": "Answered",
  "guard.kill_switch": "Stop agents was used",
  "guard.blocked": "Guard blocked an action",
  "finding.created": "New serious finding",
  "finding.verified": "Finding confirmed",
  "finding.due_soon": "Finding close to its due date",
  "advisory.urgent": "Urgent advisory",
  "shield.attack_blocked": "Attack blocked",
  "attack.seen": "Attack seen",
  "canary.triggered": "A tripwire was touched",
  "incident.opened": "Incident opened",
  "incident.clock_started": "A reporting deadline started",
  "service.down": "A site went down",
  "service.back": "A site works again",
  "service.problem": "A site has a problem",
  "budget.warning": "80% of a budget used",
  "budget.reached": "Budget reached",
  "job.failed": "A scheduled job failed",
  "job.paused": "A scheduled job was paused",
  "job.result": "Report of a scheduled job",
  "recovery.check_failed": "A recovery check failed",
  "rewind.recovery_applied": "Data restored",
  "rewind.incident_opened": "Damage found",
  "kestiro.test": "Test alert",
};

export function alertWords(type: string): string {
  if (eventWords[type]) return eventWords[type];
  const s = type.replace(/[._]/g, " ");
  return s ? s[0]!.toUpperCase() + s.slice(1) : "Alert";
}
