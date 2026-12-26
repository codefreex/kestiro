import * as React from "react";
import { Badge, type BadgeTone } from "@kestiro/ui";
import { Ban, Check, CheckCheck, Clock, Hourglass, OctagonX, ShieldQuestion, UserX } from "lucide-react";
import type { Actor, Agent, Approval, GuardDecision, KillScope, KillSwitchOn, RecoveryStatus, SubjectRef } from "../../api";

/**
 * Customer words for Guard, approvals, the kill switch and Recovery values used by the Protect
 * screens (docs/analysis/prd-gap-analysis.md section 7). Never print the enum values.
 */

export const decisionWords: Record<GuardDecision, { label: string; tone: BadgeTone; icon: React.ReactNode; blocked: boolean }> = {
  allowed: { label: "Allowed", tone: "success", icon: <Check aria-hidden />, blocked: false },
  denied: { label: "Blocked by policy", tone: "critical", icon: <Ban aria-hidden />, blocked: true },
  approved: { label: "Approved by a person", tone: "success", icon: <CheckCheck aria-hidden />, blocked: false },
  denied_by_person: { label: "Denied by a person", tone: "critical", icon: <UserX aria-hidden />, blocked: true },
  timed_out: { label: "Denied: nobody decided in time", tone: "medium", icon: <Hourglass aria-hidden />, blocked: true },
  waiting: { label: "Waiting for approval", tone: "medium", icon: <Clock aria-hidden />, blocked: false },
  quarantined: { label: "Quarantined", tone: "high", icon: <ShieldQuestion aria-hidden />, blocked: true },
  stopped: { label: "Refused: agents stopped", tone: "critical", icon: <OctagonX aria-hidden />, blocked: true },
};

export function DecisionBadge({ decision, className }: { decision: GuardDecision; className?: string }) {
  const w = decisionWords[decision];
  return (
    <Badge tone={w.tone} icon={w.icon} className={className}>
      {w.label}
    </Badge>
  );
}

export const agentKindWords: Record<Agent["kind"], string> = {
  mcp_client: "Tool-connected agent",
  sdk: "SDK",
  coding_tool: "Coding agent",
  browser: "Browser agent",
};

export const modeWords: Record<Agent["mode"], { label: string; description: string }> = {
  monitor: { label: "Monitor", description: "Guard records every call and what the policy would do, but blocks nothing." },
  enforce: { label: "Enforce", description: "Guard blocks what the policy denies and sends what needs a person for approval." },
};

export const approvalKindVerb: Record<Approval["kind"], string> = {
  fix_merge: "merge",
  guard_call: "call",
  recovery: "recovery",
  response_action: "action",
  level_raise: "raise",
  policy_change: "policy change",
  disclosure: "sending",
};

export const approvalStateWords: Record<Approval["state"], string> = {
  pending: "Waiting for approval",
  approved: "Approved",
  denied: "Denied",
  expired: "Denied on timeout",
  cancelled: "Withdrawn",
};

export const triggerWords: Record<NonNullable<KillSwitchOn["trigger"]>, string> = {
  console: "from the console",
  cli: "from the terminal",
  slack: "from Slack",
  phone: "from a phone",
  api: "through the API",
  budget: "by the budget limit",
  anomaly: "by unusual activity",
  loop: "by a loop guard",
};

export const scopeWords: Record<KillScope, string> = { global: "All agents", team: "Team", agent: "Agent" };

/** "All agents", "Team payments", "Agent billing-bot". */
export function scopeTarget(scope: KillScope, target?: string, label?: string): string {
  if (scope === "global") return "All agents";
  return `${scope === "team" ? "Team" : "Agent"} ${label ?? target ?? ""}`.trim();
}

export function actorName(a: Actor | undefined): string {
  if (!a) return "";
  if (a.kind === "kestiro") return "Kestiro";
  return a.name;
}

export const recoveryStatusWords: Record<RecoveryStatus, string> = {
  building: "Building the preview",
  draft: "Preview ready",
  waiting_for_approval: "Waiting for approval",
  applying: "Applying",
  applied: "Applied",
  verified: "Applied and checked",
  undoing: "Undoing",
  undone: "Undone",
  failed: "Failed",
};

/** Where a subject opens in the console. */
export const subjectPaths: Partial<Record<SubjectRef["type"], (id: string) => string>> = {
  finding: (id) => `/findings/${encodeURIComponent(id)}`,
  fix: (id) => `/fixes/${encodeURIComponent(id)}`,
  scan: (id) => `/scans/${encodeURIComponent(id)}`,
  agent: (id) => `/agents/${encodeURIComponent(id)}`,
  guard_session: (id) => `/agents/sessions/${encodeURIComponent(id)}`,
  approval: (id) => `/approvals/${encodeURIComponent(id)}`,
  recovery: (id) => `/recovery/${encodeURIComponent(id)}`,
  asset: (id) => `/assets/${encodeURIComponent(id)}`,
  report: (id) => `/reports/${encodeURIComponent(id)}`,
  incident: (id) => `/incidents/${encodeURIComponent(id)}`,
  policy: (id) => `/agents/policies/${encodeURIComponent(id)}`,
  disclosure_report: (id) => `/disclosure/reports/${encodeURIComponent(id)}`,
};

export function subjectHref(s: SubjectRef | undefined): string | undefined {
  return s ? subjectPaths[s.type]?.(s.id) : undefined;
}
