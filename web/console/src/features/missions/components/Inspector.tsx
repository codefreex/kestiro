import * as React from "react";
import { Link } from "react-router";
import { CheckCircle2, Circle, CircleDot, CircleSlash, CircleStop, CircleX, MinusCircle } from "lucide-react";
import { Badge, ProofLabel, SeverityBadge, cn } from "@kestiro/ui";
import { usd } from "../../../lib/format";
import type { MissionDetail, MissionSpan, PlanStep, ToolCall } from "../api/types";
import { duration, toolWords } from "./ToolCallCard";
import { modelName } from "./Composer";
import { useModelSettings } from "../../../api/hooks/settings";
import type { ModelSettings } from "../../../api/types";

const stepIcon = { done: CheckCircle2, active: CircleDot, pending: Circle, skipped: MinusCircle, not_allowed: CircleSlash, failed: CircleX, stopped: CircleStop } as const;
const stepWord = { done: "Done", active: "In progress", pending: "Not started", skipped: "Skipped", not_allowed: "Not allowed", failed: "Failed", stopped: "Stopped" } as const;
/** Steps whose latest action did not run, shown in the warning colour. */
const notRun = (s: PlanStep["state"]) => s === "not_allowed" || s === "failed" || s === "stopped";

export type PlanStepView = PlanStep & { calls: ToolCall[]; why?: string };

/** Words for an action that did not run, by its end state. */
function notRunWord(c: ToolCall): string | undefined {
  if (c.state === "failed") return "Failed";
  if (c.state === "stopped") return "Stopped";
  if (c.guard_decision === "denied_by_person") return "Denied";
  if (c.guard_decision === "timed_out") return "Timed out";
  return undefined;
}

/**
 * The plan as the server reports it: each step's state comes from its actions, not from the agent
 * saying it is done. The step's actions (`tool_call_ids`) give the exact words for one that did
 * not run ("Denied", "Timed out"). Exported for tests.
 */
export function planWithCalls(plan: PlanStep[], calls: ReadonlyArray<ToolCall>): PlanStepView[] {
  const byId = new Map(calls.map((c) => [c.id, c]));
  return plan.map((s) => {
    const own = (s.tool_call_ids ?? []).map((id) => byId.get(id)).filter((c): c is ToolCall => !!c);
    const last = own.at(-1);
    return { ...s, calls: own, why: notRun(s.state) && last ? notRunWord(last) : undefined };
  });
}

/** The agent's plan, with each step's state in words and shape (never colour alone). */
export function AgentPlan({ plan, calls = [] }: { plan: PlanStep[]; calls?: ReadonlyArray<ToolCall> }) {
  if (plan.length === 0) return <p className="text-body-sm text-text-2">The plan appears here once Kestiro has read your message.</p>;
  const steps = planWithCalls(plan, calls);
  return (
    <ol className="flex flex-col gap-1.5" aria-label="Plan">
      {steps.map((s) => {
        const Icon = stepIcon[s.state] ?? Circle;
        const n = s.calls.length;
        return (
          <li key={s.no} className={cn("flex items-start gap-2 rounded-control px-2 py-1.5", s.state === "active" && "bg-selected")} data-state={s.state}>
            <Icon aria-hidden className={cn("mt-0.5 size-4 shrink-0", s.state === "done" ? "text-success" : s.state === "active" ? "text-link" : notRun(s.state) ? "text-high" : "text-text-3")} />
            <span className="min-w-0 flex-1 text-body-sm text-text">
              {s.no}. {s.text}
              {n > 0 ? <span className="block text-label text-text-3">{n === 1 ? "1 action" : `${n} actions`}</span> : null}
            </span>
            <span className="shrink-0 text-label text-text-3">{s.why ?? stepWord[s.state] ?? s.state}</span>
          </li>
        );
      })}
    </ol>
  );
}

const spanKind = { model: "AI step", tool: "Action", approval: "Approval" } as const;

/** Bar positions for the waterfall, as fractions of the run. Exported for tests. */
export function waterfall(spans: MissionSpan[], now: number) {
  if (spans.length === 0) return { rows: [], total: 0, slowest: undefined as string | undefined };
  const t = (s: MissionSpan) => new Date(s.started_at).getTime();
  const end = (s: MissionSpan) => (s.finished_at ? new Date(s.finished_at).getTime() : now);
  const t0 = Math.min(...spans.map(t));
  const t1 = Math.max(...spans.map(end), t0 + 1);
  const total = t1 - t0;
  let slowest: MissionSpan | undefined;
  for (const s of spans) if (s.kind !== "approval" && (!slowest || s.duration_ms > slowest.duration_ms)) slowest = s;
  const rows = [...spans]
    .sort((a, b) => t(a) - t(b))
    .map((s) => ({ span: s, left: (t(s) - t0) / total, width: Math.max((end(s) - t(s)) / total, 0.005) }));
  return { rows, total, slowest: slowest?.id };
}

/** A step's name in plain words: the action ("Searched the code") or the model's display name. */
export function spanLabel(span: Pick<MissionSpan, "kind" | "label">, ms: ModelSettings | undefined): string {
  if (span.kind === "tool") return toolWords[span.label] ?? span.label.replace(/_/g, " ");
  if (span.kind === "model") return modelName(span.label, ms);
  return span.label;
}

/** Every model call, tool call and approval wait on one time line; the slowest call is marked. */
export function TraceWaterfall({ spans, live }: { spans: MissionSpan[]; live: boolean }) {
  const models = useModelSettings();
  const [now, setNow] = React.useState(() => Date.now());
  React.useEffect(() => {
    if (!live) return;
    const t = setInterval(() => setNow(Date.now()), 500);
    return () => clearInterval(t);
  }, [live]);
  const { rows, total, slowest } = waterfall(spans, now);
  if (rows.length === 0) return <p className="text-body-sm text-text-2">Each step appears here as it runs.</p>;
  return (
    <div>
      <p className="mb-2 text-label text-text-3">
        {rows.length} steps over {duration(total)}
      </p>
      <ul className="flex flex-col gap-1" aria-label="Trace">
        {rows.map(({ span, left, width }) => (
          <li key={span.id} className="grid grid-cols-[minmax(0,9rem)_1fr] items-center gap-2" data-testid="trace-row" data-kind={span.kind}>
            <div className="min-w-0">
              <div className="flex items-center gap-1">
                <span className="truncate text-[12px] text-text" title={spanLabel(span, models.data)}>
                  {spanLabel(span, models.data)}
                </span>
                {span.id === slowest && rows.length > 1 && <Badge tone="high">Slowest</Badge>}
              </div>
              <div className="text-[11px] text-text-3">
                {spanKind[span.kind]} · {duration(span.duration_ms)}
                {span.usd ? ` · ${usd(span.usd)}` : ""}
              </div>
            </div>
            <div className="relative h-3 rounded-pill bg-hover" aria-hidden>
              <div
                className={cn(
                  "absolute inset-y-0 rounded-pill",
                  span.kind === "model" ? "bg-primary" : span.kind === "approval" ? "bg-likely" : "bg-brand-bright",
                  span.state === "failed" && "bg-critical",
                  span.id === slowest && "ring-2 ring-high",
                )}
                style={{ left: `${(left * 100).toFixed(2)}%`, width: `${(width * 100).toFixed(2)}%` }}
              />
            </div>
          </li>
        ))}
      </ul>
    </div>
  );
}

/** How much of the model's context the last call used (an estimate). */
export function ContextMeter({ detail }: { detail: MissionDetail }) {
  const last = [...detail.turns].reverse().find((t) => t.role === "kestiro" && t.context_used_pct > 0);
  const pct = last?.context_used_pct ?? 0;
  const tone = pct >= 85 ? "bg-critical" : pct >= 60 ? "bg-likely" : "bg-primary";
  return (
    <div>
      <div className="flex items-baseline justify-between">
        <span className="text-body-sm text-text">Context used</span>
        <span className="font-mono text-body-sm tabular-nums text-text">{pct.toFixed(1)}%</span>
      </div>
      <div
        role="meter"
        aria-label="Context used"
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={Math.round(pct)}
        aria-valuetext={`About ${Math.round(pct)}% of the model's context`}
        className="mt-1.5 h-2 overflow-hidden rounded-pill bg-hover"
      >
        <div className={cn("h-full origin-left rounded-pill", tone)} style={{ transform: `scaleX(${Math.min(1, pct / 100)})` }} />
      </div>
      <p className="mt-1.5 text-label text-text-3">
        An estimate of how much of what the AI model can hold at once the last step used.
      </p>
    </div>
  );
}

/** What each answer cost, and the total against the thread's budget. */
export function CostPerTurn({ detail }: { detail: MissionDetail }) {
  const models = useModelSettings();
  const turns = detail.turns.filter((t) => t.role === "kestiro");
  const max = detail.budget.max_usd ?? 0;
  const spent = detail.spending.usd;
  return (
    <div className="flex flex-col gap-3">
      <div>
        <div className="flex items-baseline justify-between">
          <span className="text-body-sm text-text">Spent</span>
          <span className="font-mono text-body-sm tabular-nums text-text">
            {usd(spent) || "$0.00"}
            {max > 0 && <span className="text-text-3"> of {usd(max)}</span>}
          </span>
        </div>
        {max > 0 && (
          <div
            role="meter"
            aria-label="Budget used"
            aria-valuemin={0}
            aria-valuemax={100}
            aria-valuenow={Math.round(Math.min(100, (spent / max) * 100))}
            className="mt-1.5 h-2 overflow-hidden rounded-pill bg-hover"
          >
            <div className="h-full origin-left rounded-pill bg-primary" style={{ transform: `scaleX(${Math.min(1, spent / max)})` }} />
          </div>
        )}
        <p className="mt-1.5 text-label text-text-3">
          {detail.spending.turns} {detail.spending.turns === 1 ? "AI step" : "AI steps"} · {detail.spending.tool_calls}{" "}
          {detail.spending.tool_calls === 1 ? "action" : "actions"}
        </p>
      </div>
      {turns.length > 0 && (
        <table className="w-full text-body-sm">
          <caption className="sr-only">Cost per answer</caption>
          <thead>
            <tr className="text-left text-label text-text-3">
              <th className="py-1 font-normal">Answer</th>
              <th className="py-1 text-right font-normal">Cost</th>
            </tr>
          </thead>
          <tbody>
            {turns.map((t) => (
              <tr key={t.no} className="border-t border-border-1">
                <td className="py-1 text-text">
                  {`Answer ${t.no}`}
                  {t.model && <span className="ml-1.5 text-[11px] text-text-3">{modelName(t.model, models.data)}</span>}
                </td>
                <td className="py-1 text-right font-mono tabular-nums text-text">{usd(t.usd) || "$0.00"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

/** Findings the task recorded, with the label the findings store holds. */
export function TaskFindings({ detail }: { detail: MissionDetail }) {
  if (detail.findings.length === 0) return <p className="text-body-sm text-text-2">No findings recorded by this thread yet.</p>;
  return (
    <ul className="flex flex-col gap-1.5" aria-label="Findings from this thread">
      {detail.findings.map((f) => (
        <li key={f.id} className="flex flex-wrap items-center gap-2 rounded-control border border-border-1 bg-card px-2 py-1.5">
          <Link to={`/findings/${encodeURIComponent(`${f.id}@${detail.project_id}`)}`} className="font-mono text-body-sm text-link hover:underline">
            {f.id}
          </Link>
          <span className="min-w-0 flex-1 truncate text-body-sm text-text">{f.title}</span>
          <SeverityBadge severity={f.severity} />
          <ProofLabel proof={f.label} explain />
        </li>
      ))}
    </ul>
  );
}
