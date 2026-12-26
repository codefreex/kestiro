import * as React from "react";
import { LoadingState, cn } from "@kestiro/ui";
import { CheckCircle2, Hand, OctagonX, Clock3 } from "lucide-react";
import { describeError } from "../../api";
import { count } from "../../lib/format";
import { useDecisionTotals, type DecisionTotals } from "./api";

export interface GuardrailFunnelProps {
  hours?: number;
  className?: string;
}

type Branch = "allowed" | "held" | "blocked" | "waiting";

interface Part {
  key: string;
  label: string;
  n: number;
}

interface Group {
  key: Branch;
  label: string;
  n: number;
  parts: Part[];
}

const branchStyle: Record<Branch, { bar: string; text: string; icon: React.ReactNode }> = {
  allowed: { bar: "bg-success/70", text: "text-success", icon: <CheckCircle2 aria-hidden className="size-3.5" /> },
  held: { bar: "bg-medium/70", text: "text-medium", icon: <Hand aria-hidden className="size-3.5" /> },
  blocked: { bar: "bg-critical/70", text: "text-critical", icon: <OctagonX aria-hidden className="size-3.5" /> },
  waiting: { bar: "bg-text-3/50", text: "text-text-2", icon: <Clock3 aria-hidden className="size-3.5" /> },
};

/** Groups the recorded decisions the way a person reads them: allowed, held for a person, blocked. */
export function funnelGroups(t: DecisionTotals): Group[] {
  const d = t.decisions;
  const held = d.approved + d.denied_by_person + d.timed_out;
  const blocked = d.denied + d.quarantined + d.stopped;
  const decided = d.allowed + held + blocked;
  const waiting = Math.max(0, t.calls - decided);
  const groups: Group[] = [
    { key: "allowed", label: "Allowed by a rule", n: d.allowed, parts: [] },
    {
      key: "held",
      label: "Held for a person",
      n: held,
      parts: [
        { key: "approved", label: "Approved", n: d.approved },
        { key: "denied_by_person", label: "Denied by a person", n: d.denied_by_person },
        { key: "timed_out", label: "No answer in time, denied", n: d.timed_out },
      ],
    },
    {
      key: "blocked",
      label: "Blocked",
      n: blocked,
      parts: [
        { key: "denied", label: "By a rule", n: d.denied },
        { key: "quarantined", label: "Quarantined", n: d.quarantined },
        { key: "stopped", label: "Agents were stopped", n: d.stopped },
      ],
    },
  ];
  if (waiting > 0) groups.push({ key: "waiting", label: "Still waiting", n: waiting, parts: [] });
  return groups;
}

/**
 * Agent calls in the last day and what happened to them: every call, then allowed, held for a
 * person (approved, denied, timed out) and blocked (by a rule, quarantined, stopped). From the
 * recorded decisions of each agent session; nothing is estimated.
 */
export function GuardrailFunnel({ hours = 24, className }: GuardrailFunnelProps) {
  const q = useDecisionTotals(hours);
  const period = hours === 24 ? "the last 24 hours" : `the last ${hours} hours`;
  return (
    <section aria-labelledby="guardrail-funnel" className={cn("flex flex-col gap-3", className)}>
      <h2 id="guardrail-funnel" className="text-subheading font-medium text-text">
        What happened to agent calls
      </h2>
      {q.isPending ? <LoadingState loading variant="skeleton" rows={3} label="Adding up agent calls" /> : null}
      {q.isError ? <p className="text-body-sm text-text-2">{describeError(q.error).detail ?? "Could not add up agent calls."}</p> : null}
      {q.data ? <FunnelBody t={q.data} period={period} /> : null}
    </section>
  );
}

function FunnelBody({ t, period }: { t: DecisionTotals; period: string }) {
  if (t.calls === 0) return <p className="text-body-sm text-text-2">No agent calls in {period}.</p>;
  const groups = funnelGroups(t);
  const total = Math.max(1, groups.reduce((s, g) => s + g.n, 0));
  const pct = (n: number) => `${(n / total) * 100}%`;
  return (
    <div className="flex flex-col gap-3">
      <p className="text-body-sm text-text-2">
        <span className="font-medium text-text tabular-nums">{count(t.calls)}</span> {t.calls === 1 ? "call" : "calls"} from{" "}
        <span className="tabular-nums">{count(t.sessions)}</span> agent {t.sessions === 1 ? "session" : "sessions"} in {period}
        {t.partial ? " (the busiest sessions only; there were more)" : ""}.
      </p>
      {/* The bars repeat the list below for sighted readers; the list carries the numbers. */}
      {/* One track for every call, with what happened stacked on it; a second line splits the held and blocked calls. */}
      <div aria-hidden className="flex flex-col gap-1">
        <div className="flex h-2.5 w-full gap-px overflow-hidden rounded-sm bg-text-3/40">
          {groups.map((g) => (g.n > 0 ? <div key={g.key} className={branchStyle[g.key].bar} style={{ width: pct(g.n) }} /> : null))}
        </div>
        {groups.some((g) => g.parts.some((p) => p.n > 0)) ? (
        <div className="flex h-2.5 w-full gap-px overflow-hidden rounded-sm">
          {groups.map((g) =>
            g.n === 0 ? null : g.parts.length === 0 ? (
              <div key={g.key} style={{ width: pct(g.n) }} />
            ) : (
              g.parts.map((p, i) => (p.n > 0 ? <div key={p.key} className={cn(branchStyle[g.key].bar, i > 0 && "opacity-60")} style={{ width: pct(p.n) }} /> : null))
            ),
          )}
        </div>
        ) : null}
      </div>
      <ul className="grid gap-x-6 gap-y-2 text-body-sm sm:grid-cols-2">
        {groups.map((g) => (
          <li key={g.key} className="flex flex-col gap-0.5">
            <span className="flex items-center gap-1.5">
              <span className={branchStyle[g.key].text}>{branchStyle[g.key].icon}</span>
              <span className="text-text">{g.label}</span>
              <span className="ml-auto font-medium text-text tabular-nums">{count(g.n)}</span>
            </span>
            {g.parts.some((p) => p.n > 0) ? (
              <ul className="flex flex-col gap-0.5 pl-5 text-label text-text-2">
                {g.parts
                  .filter((p) => p.n > 0)
                  .map((p) => (
                    <li key={p.key} className="flex justify-between gap-2">
                      <span>{p.label}</span>
                      <span className="tabular-nums">{count(p.n)}</span>
                    </li>
                  ))}
              </ul>
            ) : null}
          </li>
        ))}
      </ul>
    </div>
  );
}
