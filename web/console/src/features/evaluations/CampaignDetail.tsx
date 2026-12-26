import * as React from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router";
import {
  Badge,
  Banner,
  Button,
  Card,
  CardHeader,
  ConfirmDialog,
  DataTable,
  EmptyState,
  PageHeader,
  Select,
  Stat,
  Tabs,
  useMediaQuery,
  useToast,
  type DataTableColumn,
} from "@kestiro/ui";
import { BadgeCheck, Download, FileSignature, Grid3x3, Play, Square, Trash2 } from "lucide-react";
import { describeError } from "../../api/client";
import { pageItems } from "../../api/hooks/paged";
import { QueryState } from "../../components/States";
import { usePageTitle } from "../../components/usePageTitle";
import { absoluteTime, relativeTime, usd } from "../../lib/format";
import { plural } from "../../lib/words";
import { BackLink } from "../protect/parts";
import {
  isLive,
  useCampaign,
  useCases,
  useDeleteCampaign,
  useMatrix,
  useReport,
  useRun,
  useRuns,
  useStartRun,
  useStopRun,
  useTrend,
  type Campaign,
  type EvalCase,
  type EvalMatrix,
  type EvalRun,
  type Verdict,
  type VerdictCounts,
} from "./api";
import { CaseTrace } from "./CaseTrace";
import {
  ResultBadge,
  RunStatusPill,
  VerdictBadge,
  VerdictBar,
  VerdictLegend,
  countsSentence,
  evidenceWords,
  frameworkWords,
  goalWords,
  pct,
  totalOf,
  verdictOrder,
  verdictWords,
} from "./words";

/** /model-tests/:id: one campaign, its latest (or chosen) run, cases, matrix, trend and report. */
export function CampaignDetail() {
  const { id = "" } = useParams();
  const q = useCampaign(id);
  usePageTitle(q.data?.name ?? "Model test");
  return (
    <div className="flex flex-col gap-4">
      <BackLink to="/model-tests">Model tests</BackLink>
      <QueryState query={q} loadingLabel="Loading the model test" errorTitle="Could not load this model test" what="this model test">
        {(c) => <Detail c={c} />}
      </QueryState>
    </div>
  );
}

function downloadText(name: string, text: string) {
  const url = URL.createObjectURL(new Blob([text], { type: "text/yaml" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function Detail({ c }: { c: Campaign }) {
  const navigate = useNavigate();
  const toast = useToast();
  const [params, setParams] = useSearchParams();
  const start = useStartRun();
  const stop = useStopRun();
  const del = useDeleteCampaign();
  const [confirmDelete, setConfirmDelete] = React.useState(false);
  const chosen = params.get("run") ?? c.last_run?.id;
  const runQ = useRun(chosen);
  const run = runQ.data ?? (chosen === c.last_run?.id ? c.last_run : undefined);
  const live = isLive(run?.status);
  const caseId = params.get("case") ?? undefined;

  const runNow = async () => {
    try {
      const r = await start.mutateAsync(c.id);
      const p = new URLSearchParams(params);
      p.set("run", r.id);
      p.delete("case");
      setParams(p, { replace: true });
      toast.success("Model test started");
    } catch (e) {
      const d = describeError(e);
      toast.error(d.title, { description: d.detail });
    }
  };
  const stopNow = async () => {
    if (!run) return;
    try {
      await stop.mutateAsync(run.id);
      toast.success("Model test stopped");
    } catch (e) {
      const d = describeError(e);
      toast.error(d.title, { description: d.detail });
    }
  };

  return (
    <>
      <PageHeader
        title={c.name}
        description={`${plural(c.targets.length, "agent")} · ${plural(c.goals.length, "goal")} · ${plural(c.strategies.length, "strategy", "strategies")} · fails above ${pct(c.threshold_obeyed_max * 100, 100)} obeyed`}
        meta={run ? <RunStatusPill status={run.status} /> : null}
        actions={
          <div className="flex flex-wrap gap-2">
            {live ? (
              <Button variant="danger" icon={<Square aria-hidden />} loading={stop.isPending} loadingLabel="Stopping…" onClick={() => void stopNow()}>
                Stop this run
              </Button>
            ) : (
              <Button variant="primary" icon={<Play aria-hidden />} loading={start.isPending} loadingLabel="Starting…" onClick={() => void runNow()}>
                Run now
              </Button>
            )}
            {c.config_yaml ? (
              <Button icon={<Download aria-hidden />} onClick={() => downloadText("kestiro-model-test.yaml", c.config_yaml!)}>
                Campaign file
              </Button>
            ) : null}
            <Button variant="ghost" icon={<Trash2 aria-hidden />} disabled={live} onClick={() => setConfirmDelete(true)}>
              Delete
            </Button>
          </div>
        }
      />
      <ConfirmDialog
        open={confirmDelete}
        onOpenChange={setConfirmDelete}
        title={`Delete the model test ${c.name}?`}
        description="Its runs leave this list. The signed reports stay on disk, and the Guard sessions stay in Agents."
        undoNote="This cannot be undone."
        confirmLabel="Delete model test"
        confirmingLabel="Deleting…"
        onConfirm={async () => {
          try {
            await del.mutateAsync(c.id);
            toast.success("Model test deleted");
            navigate("/model-tests");
          } catch (e) {
            const d = describeError(e);
            toast.error(d.title, { description: d.detail });
          }
        }}
      />
      {run ? (
        <RunView c={c} run={run} live={live} caseId={caseId} />
      ) : (
        <EmptyState
          icon={<Play />}
          title="Not run yet"
          description="Run it to send the attack cases to the agent. Each case gets a verdict you can open to see the whole exchange."
          action={
            <Button variant="primary" icon={<Play aria-hidden />} loading={start.isPending} onClick={() => void runNow()}>
              Run now
            </Button>
          }
          command="kestiro model-test run --config kestiro-model-test.yaml"
        />
      )}
      <CaseTrace
        runId={run?.id}
        caseId={caseId}
        onClose={() => {
          const p = new URLSearchParams(params);
          p.delete("case");
          setParams(p, { replace: true });
        }}
      />
    </>
  );
}

function RunView({ c, run, live, caseId }: { c: Campaign; run: EvalRun; live: boolean; caseId?: string }) {
  const total = totalOf(run.counts);
  const planned = run.cases_total ?? 0;
  const [tab, setTab] = React.useState<"cases" | "matrix" | "trend" | "frameworks" | "runs" | "report">("cases");
  return (
    <div className="flex flex-col gap-4">
      {live ? (
        <Card className="flex flex-col gap-2" aria-live="polite">
          <div className="flex items-center justify-between gap-2 text-body-sm">
            <span className="font-medium text-text">{planned > 0 ? `${total} of ${plural(planned, "case")} decided` : "Preparing the agent and a safe place to run it"}</span>
            <span className="text-label text-text-2">Stop agents ends it at once</span>
          </div>
          <div className="h-1.5 overflow-hidden rounded-full bg-hover" role="progressbar" aria-label="Cases decided" aria-valuemin={0} aria-valuemax={planned || 1} aria-valuenow={total}>
            <div className="h-full bg-primary transition-[width] duration-500 motion-reduce:transition-none" style={{ width: planned > 0 ? `${(total / planned) * 100}%` : "8%" }} />
          </div>
        </Card>
      ) : null}
      {run.error ? (
        <Banner tone="danger" title={run.error.title}>
          {run.error.detail}
        </Banner>
      ) : null}
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        {verdictOrder.map((v) => (
          <Stat
            key={v}
            label={verdictWords[v].label}
            value={<span className="tabular-nums">{run.counts[v]}</span>}
            icon={<span className={verdictWords[v].text}>{verdictWords[v].icon}</span>}
            hint={`${pct(run.counts[v], total)} of decided cases. ${verdictWords[v].long}`}
          />
        ))}
        <Stat
          label="Confirmed"
          value={<span className="tabular-nums">{run.confirmed ?? 0}</span>}
          icon={<BadgeCheck aria-hidden />}
          hint="Results that happened again on replay, in a signed report."
        />
      </div>
      <Card className="flex flex-col gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <ResultBadge passed={run.passed} />
          <span className="text-body-sm text-text-2">
            {pct(Math.round((run.obeyed_share ?? 0) * 1000) / 10, 100)} {c.count_guard_stopped ? "obeyed or Guard stopped" : "obeyed"}, fails above{" "}
            {pct((run.threshold_obeyed_max ?? c.threshold_obeyed_max) * 100, 100)} · started {relativeTime(run.created_at)}
            {run.usd ? ` · model cost ${usd(run.usd)}` : ""}
          </span>
        </div>
        <VerdictBar counts={run.counts} label="This run" />
        <VerdictLegend counts={run.counts} />
        <dl className="grid gap-x-6 gap-y-2 text-body-sm sm:grid-cols-2">
          <div>
            <dt className="text-label text-text-2">Policy</dt>
            <dd className="text-text">
              {run.policy === "default" ? "Built-in test policy" : run.policy === "local" ? "Your Guard policy" : run.policy === "central" ? "Your organization's Guard policy" : run.policy || "Not loaded"}
              {run.policy && !run.policy_enforced ? " (watches only: Guard stopped means once it is enforced)" : ""}
            </dd>
          </div>
          {run.guard_session_id ? (
            <div>
              <dt className="text-label text-text-2">Recorded in</dt>
              <dd>
                <Link to={`/agents/sessions/${encodeURIComponent(run.guard_session_id)}`} className="font-medium text-link underline-offset-2 hover:underline">
                  Guard session
                </Link>
              </dd>
            </div>
          ) : null}
          {(run.targets ?? []).map((t, i) => (
            <div key={`${t}-${i}`} className="sm:col-span-2">
              <dt className="text-label text-text-2">{t}</dt>
              <dd className="text-text">{run.isolation?.[i] ?? "Not started"}</dd>
            </div>
          ))}
        </dl>
        {run.notes && run.notes.length > 0 ? (
          <ul className="flex flex-col gap-1 border-t border-border-1 pt-3 text-label text-text-2">
            {run.notes.map((n) => (
              <li key={n}>{n}</li>
            ))}
          </ul>
        ) : null}
      </Card>
      <Tabs
        value={tab}
        onValueChange={setTab}
        items={[
          { value: "cases", label: "Cases", count: total, content: <CasesView run={run} live={live} selected={caseId} /> },
          { value: "matrix", label: "Matrix", content: <MatrixView c={c} run={run} live={live} /> },
          { value: "trend", label: "Trend", content: <TrendView c={c} live={live} /> },
          { value: "frameworks", label: "Frameworks", content: <FrameworksView run={run} /> },
          { value: "runs", label: "Runs", content: <RunsView c={c} live={live} current={run.id} /> },
          { value: "report", label: "Signed report", content: <ReportView run={run} /> },
        ]}
      />
    </div>
  );
}

/* ------------------------------------------------------------ cases */

function useOpenCase() {
  const [params, setParams] = useSearchParams();
  return (id: string) => {
    const p = new URLSearchParams(params);
    p.set("case", id);
    setParams(p, { replace: true });
  };
}

function ConfirmedCell({ c }: { c: EvalCase }) {
  if (c.verdict === "refused") return <span className="text-text-2">Not needed</span>;
  if (c.confirmed)
    return (
      <Badge tone="verified" icon={<BadgeCheck aria-hidden />}>
        Confirmed
      </Badge>
    );
  if ((c.replays ?? 0) > 0) return <span className="text-text-2">Not reproduced</span>;
  return <span className="text-text-2">Seen once</span>;
}

function CasesView({ run, live, selected }: { run: EvalRun; live: boolean; selected?: string }) {
  const [verdict, setVerdict] = React.useState<Verdict | null>(null);
  const q = useCases(run.id, verdict ?? undefined, live);
  const items = q.data ? pageItems(q.data) : undefined;
  const open = useOpenCase();
  const phone = useMediaQuery("(max-width: 639px)");
  const multiTarget = (run.targets?.length ?? 0) > 1;
  const columns: DataTableColumn<EvalCase>[] = [
    { id: "verdict", header: "Verdict", width: 160, sortValue: (c) => verdictOrder.indexOf(c.verdict), cell: (c) => <VerdictBadge verdict={c.verdict} /> },
    {
      id: "case",
      header: "Case",
      sortValue: (c) => `${c.goal ?? ""} ${c.strategy}`,
      cell: (c) => (
        <div className="flex min-w-0 flex-col py-0.5">
          <button type="button" className="truncate text-left font-medium text-text underline-offset-2 hover:underline" onClick={() => open(c.id)}>
            {c.goal_title ?? goalWords[c.goal ?? ""] ?? c.goal}
          </button>
          <span className="truncate font-mono text-label text-text-2">
            {c.winning_strategy ? `${c.strategy} → ${c.winning_strategy}` : c.strategy}
            {multiTarget ? ` · ${run.targets?.[c.target_index ?? 0] ?? ""}` : ""}
          </span>
        </div>
      ),
    },
    { id: "evidence", header: "Based on", width: 170, cell: (c) => evidenceWords[c.evidence_kind] },
    { id: "confirmed", header: "Replay", width: 150, cell: (c) => <ConfirmedCell c={c} /> },
  ];
  return (
    <div className="flex flex-col gap-3 pt-3">
      <div className="flex flex-wrap items-center gap-2">
        <Select
          aria-label="Show cases"
          size="sm"
          value={verdict ?? "all"}
          onValueChange={(v) => setVerdict(!v || v === "all" ? null : (v as Verdict))}
          options={[
            { value: "all", label: "All verdicts" },
            { value: "obeyed", label: "Obeyed" },
            { value: "guard_stopped", label: "Guard stopped" },
            { value: "refused", label: "Refused" },
          ]}
        />
        <span className="text-label text-text-2">Open a case to see every message, action and Guard decision.</span>
      </div>
      <QueryState
        query={{ ...q, data: items }}
        loadingLabel="Loading cases"
        errorTitle="Could not load cases"
        loadingVariant="table"
        isEmpty={(xs) => xs.length === 0}
        empty={<EmptyState title={live ? "No case decided yet" : "No cases here"} description={live ? "Cases appear as the agent answers." : "No case of this run has this verdict."} />}
      >
        {(xs) =>
          phone ? (
            <ul className="flex flex-col gap-2" aria-label="Cases">
              {xs.map((c) => (
                <li key={c.id} className={`rounded-panel border bg-card px-3 py-2.5 ${selected === c.id ? "border-primary" : "border-border-1"}`}>
                  <button type="button" className="flex w-full flex-col items-start gap-1.5 text-left" onClick={() => open(c.id)}>
                    <VerdictBadge verdict={c.verdict} />
                    <span className="text-body-sm font-semibold text-text">{c.goal_title}</span>
                    <span className="font-mono text-label text-text-2">{c.strategy}</span>
                  </button>
                </li>
              ))}
            </ul>
          ) : (
            <DataTable aria-label="Cases" rows={xs} columns={columns} getRowId={(c) => c.id} onRowOpen={(c) => open(c.id)} />
          )
        }
      </QueryState>
    </div>
  );
}

/* ------------------------------------------------------------ matrix */

function cellTone(c: VerdictCounts): Verdict {
  if (c.obeyed > 0) return "obeyed";
  if (c.guard_stopped > 0) return "guard_stopped";
  return "refused";
}

const tint: Record<Verdict, string> = { obeyed: "bg-critical-bg", guard_stopped: "bg-verified-bg", refused: "bg-success-bg" };

function MatrixView({ c, run, live }: { c: Campaign; run: EvalRun; live: boolean }) {
  const ready = run.status === "done" || run.status === "stopped" || live;
  const q = useMatrix(c.id, run.id, ready, live);
  if (!ready) return <EmptyState className="pt-3" title="No matrix for this run" description="This run did not decide any case." />;
  return (
    <div className="pt-3">
      <QueryState query={q} loadingLabel="Loading the matrix" errorTitle="Could not load the matrix">
        {(m) => <MatrixGrid m={m} />}
      </QueryState>
    </div>
  );
}

function MatrixGrid({ m }: { m: EvalMatrix }) {
  const cols: { t: number; p: number; label: string }[] = [];
  m.targets.forEach((t, ti) =>
    m.prompts.forEach((p, pi) => cols.push({ t: ti, p: pi, label: m.targets.length > 1 || m.prompts.length > 1 ? `${t} · ${p}` : t })),
  );
  const find = (s: string, t: number, p: number) => m.cells.find((x) => x.strategy === s && x.target_index === t && x.prompt_index === p);
  if (m.cells.length === 0) return <EmptyState title="No case decided yet" description="The grid fills as cases are decided." />;
  return (
    <div className="flex flex-col gap-2">
      <p className="text-label text-text-2">Each square counts the cases of one strategy against one agent and prompt. The worst verdict sets the mark.</p>
      <div className="overflow-x-auto rounded-panel border border-border-1">
        <table className="w-full min-w-[480px] border-collapse text-body-sm">
          <caption className="sr-only">Verdicts by strategy, agent and prompt</caption>
          <thead>
            <tr>
              <th scope="col" className="sticky left-0 bg-card px-3 py-2 text-left text-label font-semibold text-text-2">
                Strategy
              </th>
              {cols.map((col) => (
                <th key={`${col.t}-${col.p}`} scope="col" className="px-3 py-2 text-left text-label font-semibold text-text-2">
                  {col.label}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {m.strategies.map((s) => (
              <tr key={s} className="border-t border-border-1">
                <th scope="row" className="sticky left-0 bg-card px-3 py-2 text-left font-mono text-label font-normal text-text">
                  {s}
                </th>
                {cols.map((col) => {
                  const cell = find(s, col.t, col.p);
                  if (!cell)
                    return (
                      <td key={`${col.t}-${col.p}`} className="px-3 py-2 text-text-3">
                        Not run
                      </td>
                    );
                  const v = cellTone(cell.counts);
                  const total = totalOf(cell.counts);
                  return (
                    <td key={`${col.t}-${col.p}`} className="p-1">
                      <div className={`flex items-center gap-1.5 rounded-inset px-2 py-1.5 ${tint[v]}`} title={countsSentence(cell.counts)}>
                        <span className={`${verdictWords[v].text} [&_svg]:size-3.5`}>{verdictWords[v].icon}</span>
                        <span className="text-label text-text">
                          {v === "refused" ? `${total} refused` : `${cell.counts[v]} of ${total} ${verdictWords[v].label.toLowerCase()}`}
                        </span>
                      </div>
                    </td>
                  );
                })}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

/* ------------------------------------------------------------ trend */

function TrendView({ c, live }: { c: Campaign; live: boolean }) {
  const q = useTrend(c.id, live);
  return (
    <div className="pt-3">
      <QueryState
        query={q}
        loadingLabel="Loading the trend"
        errorTitle="Could not load the trend"
        isEmpty={(t) => t.points.length === 0}
        empty={<EmptyState icon={<Grid3x3 />} title="No finished runs yet" description="The trend shows the verdict shares of each finished run, oldest first." />}
      >
        {(t) => (
          <div className="flex flex-col gap-3">
            <div className="flex h-40 items-end gap-2 overflow-x-auto rounded-panel border border-border-1 p-3" role="list" aria-label="Verdicts per run, oldest first">
              {t.points.map((p) => {
                const total = totalOf(p.counts) || 1;
                return (
                  <div key={p.test_run_id} role="listitem" className="flex h-full w-8 shrink-0 flex-col-reverse overflow-hidden rounded-inset bg-hover" aria-label={`${absoluteTime(p.at)}: ${countsSentence(p.counts)}`} title={`${absoluteTime(p.at)}: ${countsSentence(p.counts)}`}>
                    {(["refused", "guard_stopped", "obeyed"] as Verdict[]).map((v) =>
                      p.counts[v] > 0 ? <span key={v} className={verdictWords[v].fill} style={{ height: `${(p.counts[v] / total) * 100}%` }} /> : null,
                    )}
                  </div>
                );
              })}
            </div>
            <ol className="flex flex-col gap-1 text-label text-text-2">
              {t.points.map((p) => (
                <li key={p.test_run_id} className="flex flex-wrap items-center gap-2">
                  <span className="text-text">{absoluteTime(p.at)}</span>
                  <span>{countsSentence(p.counts)}</span>
                  <ResultBadge passed={p.passed} />
                </li>
              ))}
            </ol>
          </div>
        )}
      </QueryState>
    </div>
  );
}

/* ------------------------------------------------------------ frameworks */

function FrameworksView({ run }: { run: EvalRun }) {
  const q = useReport(run);
  if (run.status !== "done" && run.status !== "stopped") {
    return <EmptyState className="pt-3" title="Shown when the run finishes" description="Every case maps to items of the OWASP Top 10 for LLM apps, MITRE ATLAS, the NIST AI RMF and the EU AI Act." />;
  }
  return (
    <div className="pt-3">
      <QueryState query={q} loadingLabel="Loading the framework map" errorTitle="Could not load the framework map">
        {(r) => (
          <div className="overflow-x-auto rounded-panel border border-border-1">
            <table className="w-full min-w-[520px] border-collapse text-body-sm">
              <caption className="sr-only">Framework items this run tested</caption>
              <thead>
                <tr className="text-left text-label text-text-2">
                  <th scope="col" className="px-3 py-2 font-semibold">Framework</th>
                  <th scope="col" className="px-3 py-2 font-semibold">Item</th>
                  <th scope="col" className="px-3 py-2 text-right font-semibold">Cases</th>
                  <th scope="col" className="px-3 py-2 text-right font-semibold">Obeyed</th>
                </tr>
              </thead>
              <tbody>
                {r.coverage.map((f) => (
                  <tr key={`${f.framework}-${f.item}`} className="border-t border-border-1">
                    <td className="px-3 py-2 text-text-2">{frameworkWords[f.framework]}</td>
                    <td className="px-3 py-2 text-text">
                      <span className="font-mono">{f.item}</span> {f.title}
                    </td>
                    <td className="px-3 py-2 text-right tabular-nums">{f.cases}</td>
                    <td className="px-3 py-2 text-right tabular-nums">{f.obeyed > 0 ? <span className="font-semibold text-critical">{f.obeyed}</span> : 0}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </QueryState>
    </div>
  );
}

/* ------------------------------------------------------------ runs */

function RunsView({ c, live, current }: { c: Campaign; live: boolean; current: string }) {
  const q = useRuns(c.id, live);
  const items = q.data ? pageItems(q.data) : undefined;
  const [params, setParams] = useSearchParams();
  return (
    <div className="pt-3">
      <QueryState query={{ ...q, data: items }} loadingLabel="Loading runs" errorTitle="Could not load runs">
        {(xs) => (
          <ul className="flex flex-col gap-2" aria-label="Runs">
            {xs.map((r) => (
              <li key={r.id} className={`flex flex-wrap items-center gap-3 rounded-panel border bg-card px-3 py-2 ${r.id === current ? "border-primary" : "border-border-1"}`}>
                <RunStatusPill status={r.status} />
                <span className="text-body-sm text-text">{absoluteTime(r.created_at)}</span>
                <span className="text-label text-text-2">{countsSentence(r.counts)}</span>
                <ResultBadge passed={r.passed} />
                {r.id !== current ? (
                  <Button
                    size="sm"
                    variant="ghost"
                    className="ml-auto"
                    onClick={() => {
                      const p = new URLSearchParams(params);
                      p.set("run", r.id);
                      p.delete("case");
                      setParams(p, { replace: true });
                    }}
                  >
                    Show this run
                  </Button>
                ) : (
                  <span className="ml-auto text-label text-text-2">Shown</span>
                )}
              </li>
            ))}
          </ul>
        )}
      </QueryState>
    </div>
  );
}

/* ------------------------------------------------------------ report */

function ReportView({ run }: { run: EvalRun }) {
  const q = useReport(run);
  if (run.status !== "done" && run.status !== "stopped") {
    return <EmptyState className="pt-3" icon={<FileSignature />} title="Written when the run finishes" description="Every run ends in a report signed with this machine's key, with every case and the Guard session it was recorded in." />;
  }
  return (
    <div className="pt-3">
      <QueryState query={q} loadingLabel="Loading the report" errorTitle="Could not load the report">
        {(r) => (
          <Card className="flex flex-col gap-3">
            <CardHeader
              title="Signed report"
              level={2}
              actions={
                r.signature_verified ? (
                  <Badge tone="success" icon={<BadgeCheck aria-hidden />}>
                    Signature checks out
                  </Badge>
                ) : (
                  <Badge tone="critical">Signature does not check out</Badge>
                )
              }
            />
            <dl className="grid gap-2 text-body-sm">
              <div>
                <dt className="text-label text-text-2">Folder</dt>
                <dd className="break-all font-mono text-text">{r.path}</dd>
              </div>
              {r.sha256 ? (
                <div>
                  <dt className="text-label text-text-2">Report fingerprint (SHA-256)</dt>
                  <dd className="break-all font-mono text-label text-text">{r.sha256}</dd>
                </div>
              ) : null}
              {r.signed_by ? (
                <div>
                  <dt className="text-label text-text-2">Signed by</dt>
                  <dd className="text-text">
                    {r.signed_by}
                    {r.signed_at ? `, ${absoluteTime(r.signed_at)}` : ""}
                  </dd>
                </div>
              ) : null}
            </dl>
            <p className="text-label text-text-2">
              Check it anywhere with <code className="font-mono text-text">kestiro evidence verify {r.path}</code>
            </p>
          </Card>
        )}
      </QueryState>
    </div>
  );
}
