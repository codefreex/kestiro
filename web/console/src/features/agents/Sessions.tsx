import * as React from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router";
import { Badge, Banner, Button, Card, DataTable, EmptyState, Field, PageHeader, Select, Stat, Tabs, useMediaQuery, useToast, type DataTableColumn } from "@kestiro/ui";
import { History, Link2, Link2Off, ListTree, Play, RotateCcw } from "lucide-react";
import {
  describeError,
  pageItems,
  useCreateRecovery,
  useGuardCalls,
  useGuardSession,
  useGuardSessions,
  useReplaySession,
  type ChainVerification,
  type DecisionCounts,
  type GuardCall,
  type GuardDecision,
  type GuardSession,
  type GuardSessionDetail,
  type ReplayResult,
} from "../../api";
import { QueryState } from "../../components/States";
import { usePageTitle } from "../../components/usePageTitle";
import { absoluteTime, count, usd } from "../../lib/format";
import { sound } from "../../lib/sound";
import { plural } from "../../lib/words";
import { BackLink, RedactedJson } from "../protect/parts";
import { DecisionBadge, decisionWords } from "../protect/words";
import { SessionSteps } from "./SessionSteps";
import { ActivityLog } from "./session/ActivityLog";
import { CallsTable } from "./session/CallsTable";

/** Calls Guard refused in one way or another. */
export function blockedCount(d: DecisionCounts): number {
  return d.denied + d.denied_by_person + d.timed_out + d.quarantined + d.stopped;
}

function duration(start: string, end?: string): string {
  if (!end) return "Still running";
  const s = Math.max(0, Math.round((new Date(end).getTime() - new Date(start).getTime()) / 1000));
  if (s < 60) return `${s} s`;
  const m = Math.round(s / 60);
  return m < 60 ? `${m} min` : `${Math.floor(m / 60)} h ${m % 60} min`;
}

/** "4 ms", "1.2 s", "61 s": how long Guard took to decide (a person's approval included). */
export function latency(ms: number): string {
  if (ms < 1000) return `${ms} ms`;
  const s = ms / 1000;
  return s < 10 ? `${s.toFixed(1)} s` : `${Math.round(s)} s`;
}

/* ------------------------------------------------------------ list */

const columns: DataTableColumn<GuardSession>[] = [
  {
    id: "started",
    header: "Started",
    width: 170,
    sortValue: (s) => s.started_at,
    cell: (s) => (
      <Link to={`/agents/sessions/${encodeURIComponent(s.id)}`} className="font-medium text-text underline-offset-2 hover:underline">
        {absoluteTime(s.started_at)}
      </Link>
    ),
  },
  { id: "agent", header: "Agent", sortValue: (s) => s.agent_name, cell: (s) => s.agent_name },
  { id: "length", header: "Length", width: 120, cell: (s) => duration(s.started_at, s.ended_at) },
  { id: "calls", header: "Calls", width: 90, align: "right", sortValue: (s) => s.calls, cell: (s) => count(s.calls) },
  { id: "blocked", header: "Blocked", width: 100, align: "right", sortValue: (s) => blockedCount(s.decisions), cell: (s) => count(blockedCount(s.decisions)) },
  { id: "cost", header: "Cost", width: 100, align: "right", sortValue: (s) => s.cost_usd, cell: (s) => usd(s.cost_usd) },
  // Only connected databases are known here, and only when they can be read: never claim that nothing changed.
  { id: "data", header: "Database changes", width: 170, cell: (s) => (s.changed_data ? <Badge tone="outline">Changed data</Badge> : "None recorded") },
];

export function SessionList() {
  const navigate = useNavigate();
  const phone = useMediaQuery("(max-width: 639px)");
  const [params] = useSearchParams();
  const agent = params.get("agent") ?? undefined;
  const q = useGuardSessions({ agent, limit: 50 });
  const items = q.data ? pageItems(q.data) : undefined;
  return (
    <div className="flex flex-col gap-3">
      {agent ? (
        <p className="text-body-sm text-text-2">
          Sessions of one agent.{" "}
          <Link to="/agents/sessions" className="font-semibold text-link underline-offset-2 hover:underline">
            Show every agent
          </Link>
        </p>
      ) : null}
      <QueryState
        query={{ ...q, data: items }}
        loadingLabel="Loading sessions"
        errorTitle="Could not load sessions"
        loadingVariant="table"
        what="sessions"
        isEmpty={(xs) => xs.length === 0}
        empty={
          <EmptyState
            icon={<ListTree />}
            title="No sessions yet"
            description="Each run of an agent is a session. Guard records every action in it with its decision, in a record that shows if anything was changed later."
            command="kestiro guard sessions"
          />
        }
      >
        {(xs) =>
          phone ? (
            <ul className="flex flex-col gap-2" aria-label="Sessions">
              {xs.map((s) => (
                <li key={s.id} className="rounded-panel border border-border-1 bg-card px-3 py-2.5">
                  <Link to={`/agents/sessions/${encodeURIComponent(s.id)}`} className="text-body-sm font-semibold text-text underline-offset-2 hover:underline">
                    {s.agent_name} · {absoluteTime(s.started_at)}
                  </Link>
                  <p className="text-label font-normal text-text-2">
                    {plural(s.calls, "call")} · {count(blockedCount(s.decisions))} blocked · {usd(s.cost_usd)}
                    {s.changed_data ? " · Changed data" : ""}
                  </p>
                </li>
              ))}
            </ul>
          ) : (
            <>
              <DataTable aria-label="Sessions" rows={xs} columns={columns} getRowId={(s) => s.id} onRowOpen={(s) => navigate(`/agents/sessions/${encodeURIComponent(s.id)}`)} height="auto" manualSort />
              {q.hasNextPage ? (
                <Button className="self-start" loading={q.isFetchingNextPage} onClick={() => void q.fetchNextPage()}>
                  Show older sessions
                </Button>
              ) : null}
            </>
          )
        }
      </QueryState>
    </div>
  );
}

/* ------------------------------------------------------------ detail */

export function ChainBadge({ chain }: { chain: ChainVerification }) {
  if (chain.result === "valid")
    return (
      <Badge tone="success" icon={<Link2 aria-hidden />}>
        Record intact · {plural(chain.checked_calls, "entry", "entries")}
      </Badge>
    );
  if (chain.result === "broken")
    return (
      <Badge tone="critical" icon={<Link2Off aria-hidden />}>
        Record changed{chain.broken_at_seq !== undefined ? ` at call ${chain.broken_at_seq}` : ""}
      </Badge>
    );
  return (
    <Badge tone="medium" icon={<Link2Off aria-hidden />}>
      Record could not be checked
    </Badge>
  );
}

const decisionFilter: { value: "all" | GuardDecision; label: string }[] = [
  { value: "all", label: "Every decision" },
  ...(Object.keys(decisionWords) as GuardDecision[]).map((d) => ({ value: d, label: decisionWords[d].label })),
];

export function SessionDetail() {
  const { id } = useParams();
  const q = useGuardSession(id);
  usePageTitle(q.data ? `Session of ${q.data.agent_name}` : "Session");
  return (
    <div className="flex flex-col gap-4">
      <BackLink to="/agents/sessions">All sessions</BackLink>
      <QueryState query={q} loadingLabel="Loading the session" errorTitle="Could not load this session" what="this session">
        {(s) => <SessionView session={s} />}
      </QueryState>
    </div>
  );
}

function SessionView({ session: s }: { session: GuardSessionDetail }) {
  const navigate = useNavigate();
  const toast = useToast();
  const replay = useReplaySession();
  const createRecovery = useCreateRecovery();
  const [result, setResult] = React.useState<ReplayResult | null>(null);
  const blocked = blockedCount(s.decisions);

  return (
    <>
      <PageHeader
        title={`Session of ${s.agent_name}`}
        description={`${absoluteTime(s.started_at)} · ${duration(s.started_at, s.ended_at)}`}
        meta={<ChainBadge chain={s.chain} />}
        actions={
          <>
            <Button
              icon={<Play aria-hidden />}
              loading={replay.isPending}
              loadingLabel="Replaying…"
              onClick={async () => {
                sound.play("scan-start");
                try {
                  setResult(await replay.mutateAsync({ id: s.id }));
                } catch (e) {
                  const d = describeError(e);
                  toast.show({ tone: "error", title: "Could not replay the session", description: d.detail ?? d.title });
                }
              }}
            >
              Replay under the current policy
            </Button>
            {s.changed_data ? (
              <Button
                variant="primary"
                icon={<RotateCcw aria-hidden />}
                loading={createRecovery.isPending}
                loadingLabel="Building the preview…"
                onClick={async () => {
                  try {
                    const r = await createRecovery.mutateAsync({ session_ids: [s.id] });
                    navigate(`/recovery/${encodeURIComponent(r.id)}`);
                  } catch (e) {
                    const d = describeError(e);
                    toast.show({ tone: "error", title: "Could not start a recovery", description: d.detail ?? d.title });
                  }
                }}
              >
                Undo this session
              </Button>
            ) : null}
          </>
        }
      />
      {s.chain.result === "broken" ? (
        <Banner tone="danger" title="This session's record was changed after it was written">
          {s.chain.reasons?.join(" ") ?? "A call does not match the one before it, so something was changed after it was recorded. Treat this record as unreliable and keep the evidence file."}
        </Banner>
      ) : null}
      <ul className="grid grid-cols-2 gap-3 lg:grid-cols-4" aria-label="Session totals">
        <li>
          <Stat label="Calls" value={count(s.calls)} />
        </li>
        <li>
          <Stat label="Blocked" value={count(blocked)} hint={blocked > 0 ? "Refused by policy, a person, a timeout or the kill switch." : "Nothing was refused."} />
        </li>
        <li>
          <Stat label="Approved by a person" value={count(s.decisions.approved)} />
        </li>
        <li>
          <Stat label="Model cost" value={usd(s.cost_usd)} />
        </li>
      </ul>
      {result ? <ReplayPanel result={result} onClose={() => setResult(null)} /> : null}
      <Tabs
        variant="segmented"
        aria-label="How to read the session"
        items={[
          { value: "calls", label: "All calls", content: <CallTimeline session={s} /> },
          { value: "activity", label: "Activity", content: <SessionActivity session={s} /> },
          { value: "timing", label: "Calls", content: <SessionCalls session={s} /> },
          { value: "steps", label: "Step by step", content: <SessionSteps id={s.id} live={!s.ended_at} /> },
        ]}
      />
      <p className="text-label font-normal break-all text-text-2">
        Last hash <span className="font-mono">{s.chain.head_hash}</span>
        {s.chain.checked_at ? ` · checked ${absoluteTime(s.chain.checked_at)}` : ""}
        {s.policy_version ? ` · policy version ${s.policy_version}` : ""}
      </p>
    </>
  );
}

function ReplayPanel({ result: r, onClose }: { result: ReplayResult; onClose: () => void }) {
  return (
    <Card as="section" aria-labelledby="replay-title" className="flex flex-col gap-3" attention={r.changed.length > 0}>
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h2 id="replay-title" className="text-subheading text-text">
            Safety replay
          </h2>
          <p className="text-body-sm text-text-2" role="status">
            Re-decided {plural(r.calls, "recorded call")}
            {r.policy_version ? ` under policy version ${r.policy_version}` : " under the current policy"}. No tool was called. Would allow {count(r.summary.would_allow)}, block{" "}
            {count(r.summary.would_deny)}, send {count(r.summary.would_hold)} to a person for approval.
          </p>
        </div>
        <Button variant="ghost" size="sm" onClick={onClose}>
          Close
        </Button>
      </div>
      {r.changed.length === 0 ? (
        <p className="text-body-sm text-text">Every call would get the same decision today.</p>
      ) : (
        <ul aria-label="Calls that would be decided differently" className="flex flex-col gap-1.5">
          {r.changed.map((c) => (
            <li key={c.seq} className="flex flex-wrap items-center gap-2 text-body-sm">
              <span className="font-mono text-[12px] text-text-2">#{c.seq}</span>
              <span className="font-mono text-[12px] text-text">{c.tool}</span>
              <span className="text-text-2">was</span>
              <DecisionBadge decision={c.recorded} />
              <span className="text-text-2">now</span>
              <DecisionBadge decision={c.replayed === "denied" ? "denied" : c.replayed === "waiting" ? "waiting" : "allowed"} />
              {c.rule_id ? <span className="font-mono text-[12px] text-text-2">rule {c.rule_id}</span> : null}
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

function CallRow({ call: c }: { call: GuardCall }) {
  return (
    <li className="relative flex gap-3 pb-4 pl-1 last:pb-0">
      <span aria-hidden className="absolute top-6 bottom-0 left-[15px] w-px bg-border-1 last:hidden" />
      <span aria-hidden className="z-[1] mt-1 flex size-[22px] shrink-0 items-center justify-center rounded-full border border-border-2 bg-panel font-mono text-[10px] text-text-2">
        {c.seq}
      </span>
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-center gap-2">
          <span className="sr-only">Call {c.seq}:</span>
          <span className="font-mono text-[12.5px] break-all text-text">{c.tool}</span>
          <DecisionBadge decision={c.decision} />
        </div>
        <p className="text-label font-normal text-text-2">
          <time dateTime={c.ts}>{new Date(c.ts).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit", second: "2-digit" })}</time>
          {` · ${latency(c.latency_ms)}`}
          {c.cost_usd !== undefined ? ` · ${usd(c.cost_usd)}` : ""}
          {c.rule_id ? (
            <>
              {" · rule "}
              <span className="font-mono">{c.rule_id}</span>
            </>
          ) : null}
          {c.approval_id ? (
            <>
              {" · "}
              <Link to={`/approvals/${encodeURIComponent(c.approval_id)}`} className="text-link underline-offset-2 hover:underline">
                the approval
              </Link>
            </>
          ) : null}
        </p>
        {c.reason ? <p className="text-body-sm text-text">{c.reason}</p> : null}
        {c.args_redacted || c.result_redacted ? (
          <details className="mt-1.5 group">
            <summary className="w-fit cursor-pointer rounded-control text-label font-semibold text-link focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus">
              Arguments{c.result_redacted ? " and result" : ""} (secrets removed)
            </summary>
            <div className="mt-2 flex flex-col gap-2">
              {c.args_redacted ? <RedactedJson value={c.args_redacted} label="Arguments" /> : null}
              {c.result_redacted ? <RedactedJson value={c.result_redacted} label="Result" /> : null}
            </div>
          </details>
        ) : null}
      </div>
    </li>
  );
}

function SessionActivity({ session: s }: { session: GuardSessionDetail }) {
  const calls = useGuardCalls(s.id, { limit: 100 });
  const items = calls.data ? pageItems(calls.data) : undefined;
  return (
    <QueryState query={{ ...calls, data: items }} loadingLabel="Loading activity" errorTitle="Could not load activity" what="this activity" isEmpty={(xs) => xs.length === 0} empty={<EmptyState framed={false} level={3} icon={<History />} title="No activity yet" description="The agent started a session but has not called a tool yet." />}>
      {(xs) => <ActivityLog calls={xs} />}
    </QueryState>
  );
}

function SessionCalls({ session: s }: { session: GuardSessionDetail }) {
  const calls = useGuardCalls(s.id, { limit: 100 });
  const items = calls.data ? pageItems(calls.data) : undefined;
  return (
    <QueryState query={{ ...calls, data: items }} loadingLabel="Loading calls" errorTitle="Could not load the calls" what="these calls" isEmpty={(xs) => xs.length === 0} empty={<EmptyState framed={false} level={3} icon={<History />} title="No calls recorded" description="The agent started a session but has not called a tool yet." />}>
      {(xs) => <CallsTable calls={xs} />}
    </QueryState>
  );
}

function CallTimeline({ session: s }: { session: GuardSessionDetail }) {
  const [decision, setDecision] = React.useState<"all" | GuardDecision>("all");
  const calls = useGuardCalls(s.id, { decision: decision === "all" ? undefined : decision, limit: 100 });
  const items = calls.data ? pageItems(calls.data) : undefined;
  return (
    <Card as="section" aria-labelledby="calls-title" className="flex flex-col gap-3">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h2 id="calls-title" className="text-subheading text-text">
            Recorded calls
          </h2>
          <p className="text-label font-normal text-text-2">In order. Each call is linked to the one before it, so a change to any of them shows.</p>
        </div>
        <Field label="Decision" className="w-[240px]">
          <Select value={decision} onValueChange={(v) => setDecision(v ?? "all")} options={decisionFilter} />
        </Field>
      </div>
      <QueryState
        query={{ ...calls, data: items }}
        loadingLabel="Loading calls"
        errorTitle="Could not load the calls"
        what="these calls"
        isEmpty={(xs) => xs.length === 0}
        empty={<EmptyState framed={false} level={3} icon={<History />} title={decision === "all" ? "No calls recorded" : "No calls with this decision"} description={decision === "all" ? "The agent started a session but has not called a tool yet." : "Choose another decision to see more calls."} />}
      >
        {(xs) => (
          <>
            <ol aria-label="Recorded calls" className="flex flex-col">
              {xs.map((c) => (
                <CallRow key={c.seq} call={c} />
              ))}
            </ol>
            {calls.hasNextPage ? (
              <Button className="self-start" loading={calls.isFetchingNextPage} onClick={() => void calls.fetchNextPage()}>
                Show more calls
              </Button>
            ) : null}
          </>
        )}
      </QueryState>
    </Card>
  );
}
