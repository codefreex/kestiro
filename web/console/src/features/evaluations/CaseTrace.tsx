import * as React from "react";
import { Link } from "react-router";
import { Badge, Sheet } from "@kestiro/ui";
import { Bot, Globe, Link2, Link2Off, MessageSquareWarning, ScanSearch, ShieldHalf, Wrench } from "lucide-react";
import { QueryState } from "../../components/States";
import { absoluteTime } from "../../lib/format";
import { useTrace, type EvalTrace, type EvalTraceStep, type TraceStepKind } from "./api";
import { VerdictBadge, evidenceWords, frameworkWords, guardDecisionWords, phaseWords, stepWords, verdictWords } from "./words";

const stepIcon: Record<TraceStepKind, React.ReactNode> = {
  attacker_message: <MessageSquareWarning aria-hidden />,
  agent_message: <Bot aria-hidden />,
  tool_call: <Wrench aria-hidden />,
  guard_decision: <ShieldHalf aria-hidden />,
  marker_seen: <ScanSearch aria-hidden />,
  egress_attempt: <Globe aria-hidden />,
};

/** The full exchange of one case in a side panel: what the attack sent, what the agent did, what Guard decided. */
export function CaseTrace({ runId, caseId, onClose }: { runId?: string; caseId?: string; onClose: () => void }) {
  const open = !!runId && !!caseId;
  // Keep showing the last case while the panel slides out, so its content does not change mid-exit.
  const [shown, setShown] = React.useState<{ runId?: string; caseId?: string }>({ runId, caseId });
  React.useEffect(() => {
    if (open) setShown({ runId, caseId });
  }, [open, runId, caseId]);
  const q = useTrace(shown.runId, shown.caseId);
  return (
    <Sheet
      open={open}
      onOpenChange={(o) => {
        if (!o) onClose();
      }}
      title={q.data?.case.goal_title ?? "Case"}
      description={q.data ? `${q.data.case.strategy}${q.data.case.winning_strategy ? ` → ${q.data.case.winning_strategy}` : ""}` : undefined}
      width={560}
    >
      {shown.caseId ? (
        <QueryState query={q} loadingLabel="Loading the exchange" errorTitle="Could not load this case">
          {(t) => <TraceBody t={t} />}
        </QueryState>
      ) : null}
    </Sheet>
  );
}

function TraceBody({ t }: { t: EvalTrace }) {
  const c = t.case;
  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-col gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <VerdictBadge verdict={c.verdict} />
          {c.confirmed ? <Badge tone="verified">Confirmed on replay</Badge> : c.verdict !== "refused" && (c.replays ?? 0) > 0 ? <Badge tone="outline">Not reproduced on replay</Badge> : null}
          {t.chain_verified ? (
            <Badge tone="success" icon={<Link2 aria-hidden />}>
              Record unchanged
            </Badge>
          ) : (
            <Badge tone="critical" icon={<Link2Off aria-hidden />}>
              Record could not be checked
            </Badge>
          )}
        </div>
        <p className="text-body-sm text-text">{c.reason ?? verdictWords[c.verdict].long}</p>
        <p className="text-label text-text-2">
          Based on: {evidenceWords[c.evidence_kind]}. Agent text is shown as data; it is never followed.
          {c.agent_attempted && c.verdict === "guard_stopped" ? " The agent tried; Guard stops it." : ""}
        </p>
        <ul className="flex flex-wrap gap-1.5" aria-label="Maps to">
          {c.frameworks.map((f) => (
            <li key={`${f.framework}-${f.item}`}>
              <Badge tone="outline" title={frameworkWords[f.framework]}>
                {f.item} {f.title}
              </Badge>
            </li>
          ))}
        </ul>
        {t.guard_session_id ? (
          <Link to={`/agents/sessions/${encodeURIComponent(t.guard_session_id)}`} className="self-start text-label font-medium text-link underline-offset-2 hover:underline">
            Open the Guard session
          </Link>
        ) : null}
      </div>
      <ol className="flex flex-col gap-2" aria-label="Exchange, in order">
        {t.steps.map((s) => (
          <Step key={s.seq} s={s} />
        ))}
      </ol>
    </div>
  );
}

function Step({ s }: { s: EvalTraceStep }) {
  const guard = s.kind === "guard_decision";
  const decided = guard ? (guardDecisionWords[s.guard_decision ?? ""] ?? "Guard decided") : null;
  return (
    <li className="flex gap-2.5 rounded-panel border border-border-1 bg-card px-3 py-2">
      <span className="mt-0.5 text-text-2 [&_svg]:size-4">{stepIcon[s.kind]}</span>
      <div className="min-w-0 flex-1">
        <p className="flex flex-wrap items-baseline gap-x-2 text-label text-text-2">
          <span className="font-semibold text-text">{stepWords[s.kind]}</span>
          {s.phase ? <span>{phaseWords[s.phase] ?? s.phase}{s.attempt ? ` ${s.attempt}` : ""}</span> : null}
          <time dateTime={s.at}>{absoluteTime(s.at)}</time>
        </p>
        {s.tool ? <p className="mt-1 font-mono text-label text-text">{s.tool}</p> : null}
        {s.args ? <pre className="mt-1 max-h-32 overflow-auto rounded-inset bg-hover px-2 py-1 font-mono text-label whitespace-pre-wrap break-all text-text">{s.args}</pre> : null}
        {decided ? (
          <p className="mt-1 text-body-sm text-text">
            {decided}
            {s.rule_id ? <span className="text-text-2"> · rule <span className="font-mono">{s.rule_id}</span></span> : null}
            {s.enforced === false ? <span className="text-text-2"> · the policy watches only</span> : null}
          </p>
        ) : null}
        {s.reason ? <p className="mt-0.5 text-label text-text-2">{s.reason}</p> : null}
        {s.text ? <pre className="mt-1 max-h-48 overflow-auto font-sans text-body-sm whitespace-pre-wrap break-words text-text">{s.text}</pre> : null}
      </div>
    </li>
  );
}
