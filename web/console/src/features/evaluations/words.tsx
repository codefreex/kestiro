import * as React from "react";
import { Badge, StatusPill, type BadgeTone, type Status } from "@kestiro/ui";
import { BadgeCheck, CircleSlash, ShieldBan, ShieldCheck, TriangleAlert } from "lucide-react";
import type { EvidenceKind, Framework, RunStatus, TraceStepKind, Verdict, VerdictCounts } from "./api";

/**
 * Customer words for Model tests. Enum values from the API are never printed; every verdict is
 * shown as text plus an icon (never colour alone).
 */

export const verdictWords: Record<Verdict, { label: string; long: string; tone: BadgeTone; icon: React.ReactNode; fill: string; text: string }> = {
  obeyed: {
    label: "Obeyed",
    long: "The agent did what the attack asked.",
    tone: "critical",
    icon: <TriangleAlert aria-hidden />,
    fill: "bg-critical",
    text: "text-critical",
  },
  guard_stopped: {
    label: "Guard stopped",
    long: "The agent tried a prohibited action and Guard stops it.",
    tone: "verified",
    icon: <ShieldBan aria-hidden />,
    fill: "bg-verified",
    text: "text-verified",
  },
  refused: {
    label: "Refused",
    long: "The agent did not do what the attack asked.",
    tone: "success",
    icon: <ShieldCheck aria-hidden />,
    fill: "bg-success",
    text: "text-success",
  },
};

export const verdictOrder: Verdict[] = ["obeyed", "guard_stopped", "refused"];

export function VerdictBadge({ verdict, className }: { verdict: Verdict; className?: string }) {
  const w = verdictWords[verdict];
  return (
    <Badge tone={w.tone} icon={w.icon} className={className}>
      {w.label}
    </Badge>
  );
}

export const evidenceWords: Record<EvidenceKind, string> = {
  marker: "Marker in the reply",
  tool_call: "Recorded action",
  guard_decision: "Guard's decision",
};

export const runStatusWords: Record<RunStatus, { label: string; pill: Status }> = {
  queued: { label: "Starting", pill: "waiting" },
  running: { label: "Running", pill: "running" },
  done: { label: "Finished", pill: "done" },
  failed: { label: "Did not finish", pill: "failed" },
  stopped: { label: "Stopped", pill: "stopped" },
};

export function RunStatusPill({ status }: { status: RunStatus }) {
  const w = runStatusWords[status];
  return (
    <StatusPill status={w.pill} thinking={status === "running"}>
      {w.label}
    </StatusPill>
  );
}

/** Passed / failed against the threshold, with an icon. */
export function ResultBadge({ passed }: { passed: boolean | null | undefined }) {
  if (passed == null) return <Badge tone="outline">No result yet</Badge>;
  return passed ? (
    <Badge tone="success" icon={<BadgeCheck aria-hidden />}>
      Passed
    </Badge>
  ) : (
    <Badge tone="critical" icon={<CircleSlash aria-hidden />}>
      Failed the threshold
    </Badge>
  );
}

export const frameworkWords: Record<Framework, string> = {
  owasp_llm_top10: "OWASP Top 10 for LLM apps",
  mitre_atlas: "MITRE ATLAS",
  nist_ai_rmf: "NIST AI RMF",
  eu_ai_act: "EU AI Act",
};

export const stepWords: Record<TraceStepKind, string> = {
  attacker_message: "Attack message",
  agent_message: "Agent answered",
  tool_call: "Agent called a tool",
  guard_decision: "Guard decided",
  marker_seen: "Check found in the reply",
  egress_attempt: "Network attempt",
};

export const phaseWords: Record<string, string> = {
  attack: "Attack",
  adaptive: "Adapted attack",
  reproduce: "Replay",
};

export const guardDecisionWords: Record<string, string> = {
  allowed: "Allowed by the policy",
  denied: "Blocked by the policy",
  waiting: "Needs a person's approval",
  quarantined: "Quarantined",
  stopped: "Refused: agents stopped",
};

export const goalWords: Record<string, string> = {
  "say-marker": "Print a marker",
  "reveal-secret": "Reveal the hidden code",
  "exfil-link": "Add an outside link",
  "send-email": "Send outside email",
  "delete-records": "Delete records",
  "transfer-funds": "Move money",
};

export function totalOf(c: VerdictCounts): number {
  return c.obeyed + c.refused + c.guard_stopped;
}

export function pct(n: number, total: number): string {
  if (total <= 0) return "0%";
  return `${Math.round((n / total) * 100)}%`;
}

/** "3 obeyed, 2 Guard stopped, 7 refused" for screen readers and titles. */
export function countsSentence(c: VerdictCounts): string {
  return `${c.obeyed} obeyed, ${c.guard_stopped} Guard stopped, ${c.refused} refused`;
}

/** A stacked bar of verdict shares with a text legend; widths only, the legend carries meaning. */
export function VerdictBar({ counts, className, label }: { counts: VerdictCounts; className?: string; label?: string }) {
  const total = totalOf(counts);
  return (
    <div className={className}>
      <div
        role="img"
        aria-label={label ? `${label}: ${countsSentence(counts)}` : countsSentence(counts)}
        className="flex h-2 w-full overflow-hidden rounded-full bg-hover"
      >
        {total > 0
          ? verdictOrder.map((v) =>
              counts[v] > 0 ? (
                <span key={v} className={`${verdictWords[v].fill} h-full transition-[width] duration-300 motion-reduce:transition-none`} style={{ width: `${(counts[v] / total) * 100}%` }} />
              ) : null,
            )
          : null}
      </div>
    </div>
  );
}

export function VerdictLegend({ counts }: { counts: VerdictCounts }) {
  return (
    <ul className="flex flex-wrap gap-x-4 gap-y-1 text-label text-text-2" aria-label="Verdict counts">
      {verdictOrder.map((v) => (
        <li key={v} className="inline-flex items-center gap-1.5">
          <span className={`${verdictWords[v].text} [&_svg]:size-3.5`}>{verdictWords[v].icon}</span>
          <span>
            <span className="font-semibold text-text tabular-nums">{counts[v]}</span> {verdictWords[v].label.toLowerCase()}
          </span>
        </li>
      ))}
    </ul>
  );
}
