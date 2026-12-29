import * as React from "react";
import { Link, useNavigate, useParams } from "react-router";
import { Badge, Banner, Button, DropdownMenu, EmptyState, IconButton, Sheet, Tabs, Tooltip, cn, copyText, useMediaQuery, usePersistentState, useToast } from "@kestiro/ui";
import { BookOpen, Bug, ChevronRight, CircleAlert, CircleDashed, Copy, FileCode, GitFork, MoreHorizontal, PanelRightClose, PanelRightOpen, Plus, RotateCcw, SearchX, ShieldAlert, Square, Terminal } from "lucide-react";
import { describeError, isApiError } from "../../../api/client";
import { pageItems, useProject, useProjects } from "../../../api";
import { QueryState } from "../../../components/States";
import { usePageTitle } from "../../../components/usePageTitle";
import { PageChrome } from "../../../app/workspace/chrome";
import { NEW_THREAD_PATH } from "../../../app/routeMeta";
import { elapsed, usd } from "../../../lib/format";
import { proofWords } from "../../../lib/words";
import { useMissionActions, useMissionRun, useRunLocations } from "../api/hooks";
import { isActive, type RunState } from "../api/reduce";
import { connectorOf, type MissionDetail, type MissionFinding, type MissionTurn, type RunsOn, type ThreadContextItem, type ToolCall } from "../api/types";
import { splitAttached } from "./attachedContext";
import { AnswerText, SourceCard, findingRef } from "../components/Answer";
import { modelName } from "../components/Composer";
import { useModelSettings } from "../../../api/hooks/settings";
import { AgentPlan, ContextMeter, CostPerTurn, TraceWaterfall } from "../components/Inspector";
import { InlineApproval, ToolCallCard } from "../components/ToolCallCard";
import { FindingPane } from "../../findings/triage/FindingPane";
import { ChangesPanel, useThreadFixes } from "./Changes";
import { ChangeLedger, Checkpoints, ReviewQueue } from "./Panels";
import { dividerTime, needsDivider, stepSummary } from "./summary";
import { ThreadComposer } from "./ThreadComposer";
import { splitFindings } from "./savedFindings";
import { statusPill } from "../statusWords";
import { findingTitle } from "../../../lib/findingTitle";

const focusRing = "focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus";

function useNow(on: boolean, every = 1000) {
  const [now, setNow] = React.useState(() => Date.now());
  React.useEffect(() => {
    if (!on) return;
    const t = setInterval(() => setNow(Date.now()), every);
    return () => clearInterval(t);
  }, [on, every]);
  return now;
}

function TimeDivider({ iso }: { iso: string }) {
  return (
    <div className="flex justify-center py-1" role="separator" aria-label={dividerTime(iso)}>
      <time dateTime={iso} className="font-mono text-[11px] text-text-3">
        {dividerTime(iso)}
      </time>
    </div>
  );
}

const attachedIcon = { file: <FileCode aria-hidden />, finding: <Bug aria-hidden />, skill: <BookOpen aria-hidden /> };

function PersonMessage({ turn }: { turn: MissionTurn }) {
  // What the person attached in the composer comes back from the server as a block after the text.
  const { text, items } = splitAttached(turn.text);
  return (
    <div className="ws-fade flex justify-end" data-testid="person-turn">
      <div className="max-w-[85%] rounded-panel border border-border-1 bg-[var(--ws-surface-2)] px-3.5 py-2.5">
        {turn.steer ? <span className="mb-0.5 block text-label text-text-3">Sent while it worked</span> : null}
        <p className="text-body whitespace-pre-wrap text-text">{text}</p>
        {items.length ? (
          <ul aria-label="Attached" className="mt-2 flex flex-wrap gap-1" data-testid="turn-attached">
            {items.map((x, i) => (
              <li key={i} className="inline-flex h-6 max-w-[16rem] min-w-0 items-center gap-1 rounded-control border border-border-1 px-1.5 text-label text-text-2 [&_svg]:size-3.5 [&_svg]:shrink-0" title={x.label}>
                {attachedIcon[x.kind]}
                <span className={cn("truncate", x.kind !== "skill" && "font-mono text-[12px]")}>{x.label}</span>
              </li>
            ))}
          </ul>
        ) : null}
      </div>
    </div>
  );
}

/** "Working 21s ›" while it runs, "Worked 1m 05s ›" after; opens into the tool calls. */
function WorkLine({ turn, calls, live, open, onToggle }: { turn: MissionTurn; calls: ToolCall[]; live: boolean; open: boolean; onToggle: () => void }) {
  const now = useNow(live);
  const end = turn.finished_at ? new Date(turn.finished_at).getTime() : live ? now : new Date(calls.at(-1)?.finished_at ?? turn.created_at).getTime();
  const took = elapsed(end - new Date(turn.created_at).getTime());
  const sum = stepSummary(calls);
  const label = live ? `Working ${took}` : `Worked ${took}`;
  return (
    <div className="flex flex-col gap-1" data-testid="work-line">
      <button type="button" aria-expanded={open} onClick={onToggle} className={cn("group flex w-full cursor-pointer items-center gap-3 py-1", focusRing)}>
        <span aria-hidden className="h-px flex-1 bg-border-1" />
        <span className={cn("inline-flex items-center gap-1 text-label tabular-nums", live ? "text-text-2" : "text-text-3")}>
          {live ? <span aria-hidden className="size-1.5 animate-k-pulse rounded-pill bg-link motion-reduce:animate-none" /> : null}
          {label}
          <ChevronRight aria-hidden className={cn("size-3.5 transition-transform duration-120", open && "rotate-90")} />
        </span>
        <span aria-hidden className="h-px flex-1 bg-border-1" />
      </button>
      {sum ? (
        <p className="text-body-sm text-text-2" aria-live={live ? "polite" : undefined} data-testid="step-summary">
          <span className="font-medium text-text">{sum.verb}</span> {sum.rest}
        </p>
      ) : live ? (
        <p className="text-body-sm text-text-3">Planning the first step…</p>
      ) : null}
      {open ? (
        <div className="ws-fade mt-1 flex flex-col gap-2">
          {calls.length ? calls.map((c) => <ToolCallCard key={c.id} call={c} active={live} />) : <p className="text-label text-text-3">No tools were used in this answer.</p>}
        </div>
      ) : null}
    </div>
  );
}

function KestiroAnswer({ turn, projectId, calls, active, onOpenSource, openSource, production }: { turn: MissionTurn; projectId: string; calls: ToolCall[]; active: boolean; onOpenSource: (id: string) => void; openSource: string | null; production: boolean }) {
  const models = useModelSettings();
  const streaming = turn.state === "streaming" && active;
  const live = active && (turn.state === "streaming" || turn.state === "queued" || !turn.finished_at);
  const [open, setOpen] = React.useState(false);
  const cits = turn.citations ?? [];
  const waiting = calls.filter((c) => c.state === "waiting_for_approval" && active);
  return (
    <article className="flex flex-col gap-3" aria-label={`Answer ${turn.no}`} data-testid="kestiro-turn">
      {calls.length || live ? <WorkLine turn={turn} calls={calls} live={live} open={open} onToggle={() => setOpen(!open)} /> : null}
      {waiting.map((c) => (
        <InlineApproval key={c.id} call={c} requireReason={production} />
      ))}
      {turn.text || streaming ? (
        <div className="text-body text-text" data-testid="answer">
          {turn.text ? <AnswerText text={turn.text} citations={cits} projectId={projectId} onOpen={onOpenSource} /> : null}
          {streaming ? (
            <span className="ml-0.5 inline-block size-2 animate-k-pulse rounded-pill bg-text align-middle motion-reduce:animate-none">
              <span className="sr-only">Still writing</span>
            </span>
          ) : null}
        </div>
      ) : null}
      {cits.length > 0 && openSource && cits.some((c) => c.citation_id === openSource) ? (
        <div className="flex flex-col gap-2" aria-label="Source">
          {cits
            .filter((c) => c.citation_id === openSource)
            .map((c) => (
              <SourceCard key={c.citation_id} citation={c} projectId={projectId} highlighted />
            ))}
        </div>
      ) : null}
      {!streaming && (turn.usd > 0 || turn.model) ? (
        <p className="text-label text-text-3" data-testid="turn-cost">
          {usd(turn.usd) || "$0.00"} for this answer{turn.model ? ` · ${modelName(turn.model, models.data)}` : ""}
        </p>
      ) : null}
    </article>
  );
}

function FindingCard({ f, onOpen, saved }: { f: MissionFinding; onOpen: (id: string) => void; saved: boolean }) {
  return (
    <li className="ws-fade flex h-11 items-center gap-2.5 rounded-control border border-border-1 bg-[var(--ws-surface)] pr-1.5 pl-3" data-testid="finding-card">
      <CircleDashed aria-hidden className="size-4 shrink-0 text-text-3" />
      <span className="min-w-0 flex-1 truncate text-body-sm text-text">{findingTitle(f.title)}</span>
      <span className="font-mono text-[11px] text-text-3">{f.id}</span>
      {saved ? <Badge tone="outline">Saved</Badge> : null}
      <span className="sr-only">{`, ${proofWords[f.label].label}`}</span>
      <button type="button" onClick={() => onOpen(f.id)} className={cn("h-7 cursor-pointer rounded-control px-2 text-label font-medium text-text-2 hover:bg-hover hover:text-text", focusRing)} aria-label={`Open ${f.id}`}>
        Open
      </button>
    </li>
  );
}

function Transcript({ state, onOpenFinding }: { state: RunState; onOpenFinding: (id: string) => void }) {
  const { detail, calls } = state;
  const active = isActive(detail.status);
  // Threads without an environment run under production rules (the strictest).
  const production = (detail.scope.environment ?? "production") === "production";
  const [openSource, setOpenSource] = React.useState<string | null>(null);
  const byTurn = new Map<number, ToolCall[]>();
  for (const c of calls) byTurn.set(c.turn_no, [...(byTurn.get(c.turn_no) ?? []), c]);
  const turnNos = new Set(detail.turns.map((t) => t.no));
  const orphan = calls.filter((c) => !turnNos.has(c.turn_no));
  let lastPerson: string | undefined;
  const lastKestiro = [...detail.turns].reverse().find((t) => t.role === "kestiro");
  const found = splitFindings(detail.findings);
  return (
    <div className="flex flex-col gap-5">
      <h2 className="sr-only">Conversation</h2>
      {detail.turns.map((t) => {
        if (t.role === "person") {
          const divider = needsDivider(lastPerson, t.created_at);
          lastPerson = t.created_at;
          return (
            <React.Fragment key={t.no}>
              {divider ? <TimeDivider iso={t.created_at} /> : null}
              <PersonMessage turn={t} />
            </React.Fragment>
          );
        }
        return <KestiroAnswer key={t.no} turn={t} projectId={detail.project_id} calls={byTurn.get(t.no) ?? []} active={active && t.no === lastKestiro?.no} onOpenSource={(id) => setOpenSource((c) => (c === id ? null : id))} openSource={openSource} production={production} />;
      })}
      {orphan.length ? (
        <div className="flex flex-col gap-2">
          {orphan.map((c) => (
            <React.Fragment key={c.id}>
              <ToolCallCard call={c} active={active} />
              {c.state === "waiting_for_approval" && active ? <InlineApproval call={c} requireReason={production} /> : null}
            </React.Fragment>
          ))}
        </div>
      ) : null}
      {active && (!lastKestiro || lastKestiro.no < (detail.turns.at(-1)?.no ?? 0)) && orphan.length === 0 ? (
        <WorkLine turn={{ no: 0, role: "kestiro", text: "", usd: 0, context_used_pct: 0, created_at: detail.turns.at(-1)?.created_at ?? detail.created_at }} calls={[]} live open={false} onToggle={() => undefined} />
      ) : null}
      {found.saved.length ? (
        <section aria-labelledby={`saved-${detail.id}`} className="flex flex-col gap-1.5">
          <h3 id={`saved-${detail.id}`} className="mt-2 text-label font-medium text-text-2">
            Saved by this thread
          </h3>
          <ul className="flex flex-col gap-1.5" aria-label="Findings saved by this thread">
            {found.saved.map((f) => (
              <FindingCard key={f.id} f={f} saved onOpen={onOpenFinding} />
            ))}
          </ul>
        </section>
      ) : null}
      {found.referenced.length ? (
        <section aria-labelledby={`referenced-${detail.id}`} className="flex flex-col gap-1.5">
          <h3 id={`referenced-${detail.id}`} className="mt-2 text-label font-medium text-text-2">
            Referenced in this thread
          </h3>
          <ul className="flex flex-col gap-1.5" aria-label="Findings referenced in this thread" data-testid="referenced-findings">
            {found.referenced.map((f) => (
              <FindingCard key={f.id} f={f} saved={false} onOpen={onOpenFinding} />
            ))}
          </ul>
        </section>
      ) : null}
    </div>
  );
}

/** Why the thread stopped or failed, at the end of the conversation (where the view scrolls to), with the way forward. */
function EndedBanner({ error, onRetry, retrying }: { error: NonNullable<MissionDetail["error"]>; onRetry: () => void; retrying: boolean }) {
  const killed = error.code === "kill_switch";
  const model = error.code === "model_failed" || /provider|model/i.test(error.detail ?? "");
  return (
    <div role="alert" data-testid="thread-ended">
      <Banner
        tone={killed ? "danger" : "warn"}
        title={error.title}
        action={
          killed ? (
            <Link to="/stop" className="text-label font-semibold text-link underline-offset-2 hover:underline">
              Open Stop agents
            </Link>
          ) : model ? (
            <Link to="/settings?section=models" className="text-label font-semibold text-link underline-offset-2 hover:underline">
              Open Settings › Models
            </Link>
          ) : (
            <Button size="sm" variant="secondary" icon={<RotateCcw />} loading={retrying} onClick={onRetry}>
              Try again
            </Button>
          )
        }
      >
        {killed ? "Every agent was stopped. Resume agents, then try again." : model ? "Kestiro could not reach the AI model for this thread. Check the model in Settings, then try again." : error.detail}
      </Banner>
    </div>
  );
}

type PanelTab = "changes" | "review" | "checkpoints" | "ledger" | "run" | "finding";

export function ThreadView() {
  const { id = "" } = useParams();
  const navigate = useNavigate();
  const toast = useToast();
  const run = useMissionRun(id);
  const actions = useMissionActions(id);
  const wide = useMediaQuery("(min-width: 1180px)");
  const phone = useMediaQuery("(max-width: 639px)");
  const [panelOpen, setPanelOpen] = usePersistentState<boolean>("kestiro.thread.panel", true);
  const [sheetOpen, setSheetOpen] = React.useState(false);
  const [tab, setTab] = React.useState<PanelTab>("changes");
  const [finding, setFinding] = React.useState<string | null>(null);
  const scroller = React.useRef<HTMLDivElement>(null);
  const inputRef = React.useRef<HTMLTextAreaElement>(null);
  const stick = React.useRef(true);
  // Another thread (a fork, a link from the sidebar): start from a closed sheet and the first tab.
  React.useEffect(() => {
    setSheetOpen(false);
    setFinding(null);
    setTab("changes");
    stick.current = true;
  }, [id]);
  const state = run.state;
  const d = state?.detail;
  usePageTitle(d ? d.title : run.detail.isError ? "Thread not found" : "Thread");
  const project = useProject(d?.project_id);
  const projects = useProjects();
  const locations = useRunLocations(d?.project_id);
  const fixes = useThreadFixes(d ?? ({ findings: [] } as never));

  // Follow the answer as it streams, unless the person scrolled up to read.
  React.useEffect(() => {
    const el = scroller.current;
    if (el && stick.current) el.scrollTop = el.scrollHeight;
  });

  const active = d ? isActive(d.status) : false;
  const send = async (text: string, context?: ThreadContextItem[]) => {
    try {
      await actions.send.mutateAsync({ text, context: context?.length ? context : undefined });
      if (d && !isActive(d.status)) run.restart();
    } catch (e) {
      const x = describeError(e);
      toast.show({ tone: "error", title: x.title, description: x.detail });
      throw e;
    }
  };
  const act = async (what: "stop" | "retry") => {
    try {
      if (what === "stop") await actions.stop.mutateAsync();
      else {
        await actions.retry.mutateAsync();
        run.restart();
      }
    } catch (e) {
      const x = describeError(e);
      toast.show({ tone: "error", title: x.title, description: x.detail });
    }
  };
  const openFinding = (fid: string) => {
    setFinding(fid);
    setTab("finding");
    if (wide) setPanelOpen(true);
    else setSheetOpen(true);
    // Focus follows the finding into the panel.
    setTimeout(() => document.querySelector<HTMLElement>('[data-testid="finding-pane"] h2')?.focus(), 60);
  };
  const closeFinding = () => {
    setFinding(null);
    setTab("review");
    setTimeout(() => document.querySelector<HTMLElement>('[role="tab"][aria-selected="true"]')?.focus(), 30);
  };

  const waitingCount = state ? state.calls.filter((c) => c.state === "waiting_for_approval").length + fixes.filter((f) => f.status === "ready" && !f.pr).length : 0;
  // The findings in the order the conversation lists them, for the arrows in the panel.
  const { saved, referenced } = splitFindings(state?.detail.findings ?? []);
  const shown = [...saved, ...referenced];
  const at = shown.findIndex((f) => f.id === finding);
  const panel = state ? (
    <div className="flex h-full min-h-0 flex-col">
      <Tabs
        aria-label="Thread panel"
        value={tab}
        onValueChange={(v) => setTab(v as PanelTab)}
        className="flex min-h-0 flex-1 flex-col"
        panelClassName="min-h-0 flex-1 overflow-y-auto px-3 py-3"
        items={[
          { value: "changes", label: "Changes", count: fixes.length || undefined, content: <ChangesPanel detail={state.detail} onAskRedo={send} /> },
          {
            value: "review",
            label: "Review",
            count: waitingCount || undefined,
            content: (
              <ReviewQueue
                detail={state.detail}
                calls={state.calls}
                fixes={fixes}
                onOpenFinding={openFinding}
                onOpenChanges={() => setTab("changes")}
                onNeedsReason={(approvalId) => {
                  setSheetOpen(false);
                  requestAnimationFrame(() => {
                    const card = document.querySelector<HTMLElement>(`[data-approval-id="${CSS.escape(approvalId)}"]`);
                    card?.scrollIntoView({ block: "center" });
                    (card?.querySelector<HTMLElement>("textarea, input") ?? card?.querySelector<HTMLElement>("button"))?.focus();
                  });
                }}
              />
            ),
          },
          { value: "checkpoints", label: "Checkpoints", content: <Checkpoints detail={state.detail} active={active} /> },
          { value: "ledger", label: "History", content: <ChangeLedger calls={state.calls} /> },
          {
            value: "run",
            label: "Run",
            content: (
              <div className="flex flex-col gap-5">
                <AgentPlan plan={state.detail.plan} calls={state.calls} />
                <TraceWaterfall spans={state.detail.spans} live={active} />
                <CostPerTurn detail={state.detail} />
                <ContextMeter detail={state.detail} />
              </div>
            ),
          },
          ...(finding
            ? [
                {
                  value: "finding",
                  label: finding,
                  content: (
                    <div className="-mx-3 -my-3 h-full">
                      <FindingPane
                        uid={findingRef(finding, state.detail.project_id)}
                        onClose={closeFinding}
                        position={at >= 0 ? `${at + 1} of ${shown.length}` : undefined}
                        onPrev={at > 0 ? () => setFinding(shown[at - 1]!.id) : undefined}
                        onNext={at >= 0 && at < shown.length - 1 ? () => setFinding(shown[at + 1]!.id) : undefined}
                      />
                    </div>
                  ),
                },
              ]
            : []),
        ]}
      />
    </div>
  ) : null;

  const s = d ? statusPill(d.status) : null;
  const lastCtx = d ? [...d.turns].reverse().find((t) => t.role === "kestiro")?.context_used_pct : undefined;
  const place = (d?.runs_on ?? "this_computer") as RunsOn;

  return (
    <>
      <PageChrome
        bleed
        title={
          d ? (
            <h1 className="flex min-w-0 items-center gap-2">
              <span className="max-w-[46ch] min-w-0 truncate rounded-control bg-hover px-2 py-0.5 text-body-sm font-medium text-text" title={d.title}>
                {d.title}
              </span>
              {s && d.status !== "finished" ? (
                <span className="hidden shrink-0 items-center gap-1 text-label text-text-2 sm:inline-flex" data-testid="thread-status">
                  {d.status === "waiting_for_approval" ? <CircleAlert aria-hidden className="size-3.5 text-medium" /> : null}
                  {s.text}
                </span>
              ) : null}
            </h1>
          ) : (
            <h1 className="text-body-sm font-medium text-text">Thread</h1>
          )
        }
        actions={
          d ? (
            <>
              {!phone ? (
                <Tooltip content="What this thread has spent so far">
                  <span className="rounded-control px-1.5 font-mono text-label tabular-nums text-text-2" data-testid="thread-cost" aria-label={`Spent ${usd(d.spending.usd) || "$0.00"}`}>
                    {usd(d.spending.usd) || "$0.00"}
                  </span>
                </Tooltip>
              ) : null}
              <DropdownMenu
                align="end"
                width={260}
                trigger={<IconButton label="Thread actions" icon={<MoreHorizontal />} size="sm" variant="ghost" />}
                items={[
                  ...(phone
                    ? [
                        { type: "label" as const, label: `Spent ${usd(d.spending.usd) || "$0.00"}` },
                        { key: "panel", label: "Open the side panel", icon: <PanelRightOpen />, onSelect: () => setSheetOpen(true) },
                      ]
                    : []),
                  ...(active ? [{ key: "stop", label: "Stop this thread", icon: <Square />, danger: true, onSelect: () => void act("stop") }] : []),
                  ...(d.status === "failed" || d.status === "stopped" ? [{ key: "retry", label: "Try again", icon: <RotateCcw />, onSelect: () => void act("retry") }] : []),
                  { key: "fork", label: "Start again from a checkpoint", icon: <GitFork />, onSelect: () => (setTab("checkpoints"), wide ? setPanelOpen(true) : setSheetOpen(true)) },
                  { key: "new", label: "New thread", icon: <Plus />, onSelect: () => navigate(NEW_THREAD_PATH) },
                  { type: "separator" as const },
                  { key: "link", label: "Copy link", icon: <Copy />, onSelect: () => void copyText(window.location.href) },
                  { key: "cli", label: "Copy terminal command", description: `kestiro threads show ${d.id}`, icon: <Terminal />, onSelect: () => void copyText(`kestiro threads show ${d.id}`) },
                ]}
              />
              {phone ? null : <IconButton
                label={wide ? (panelOpen ? "Hide the side panel" : "Show the side panel") : "Open the side panel"}
                icon={wide && panelOpen ? <PanelRightClose /> : <PanelRightOpen />}
                size="sm"
                variant="ghost"
                onClick={() => (wide ? setPanelOpen(!panelOpen) : setSheetOpen(true))}
              />}
            </>
          ) : null
        }
      />
      {run.detail.isError && isApiError(run.detail.error) && run.detail.error.kind === "not_found" ? (
        <div className="flex flex-1 items-center justify-center px-4 py-10" data-testid="thread-not-found">
          <EmptyState
            icon={<SearchX />}
            title="This thread doesn't exist"
            description="It may have been deleted, or the link is wrong. Your threads are listed in the sidebar."
            action={
              <Link to="/threads" className="text-body-sm font-medium text-link">
                Go to Threads
              </Link>
            }
          />
        </div>
      ) : (
      <QueryState query={run.detail} loadingLabel="Loading the thread" errorTitle="Could not load this thread" what="this thread">
        {() =>
          !state || !d ? null : (
            <div className="ws-fade flex min-h-0 flex-1">
              <div className="flex min-w-0 flex-1 flex-col">
                <div
                  ref={scroller}
                  className="min-h-0 flex-1 overflow-y-auto"
                  onScroll={(e) => {
                    const el = e.currentTarget;
                    stick.current = el.scrollHeight - el.scrollTop - el.clientHeight < 80;
                  }}
                >
                  <div className="mx-auto flex w-full max-w-3xl flex-col gap-4 px-4 py-6">
                    {state.notices.map((n) => (
                      <Banner key={n.seq} tone="warn" icon={<ShieldAlert />} title={n.kind === "budget" ? "Budget" : `${n.label} reads like instructions to an agent`}>
                        {n.kind === "budget" ? n.text : "Kestiro treats it as data and does not follow it."}
                      </Banner>
                    ))}
                    {run.conn === "reconnecting" ? <Badge tone="likely">Reconnecting…</Badge> : null}
                    <Transcript state={state} onOpenFinding={openFinding} />
                    <span className="sr-only" role="status" aria-live="polite">
                      {d.status === "finished" ? "The thread finished." : d.status === "failed" ? `The thread failed: ${d.error?.title ?? ""}` : d.status === "stopped" ? "The thread stopped." : d.status === "waiting_for_approval" ? "The thread is waiting for your approval." : "Kestiro is working."}
                    </span>
                    {d.error ? <EndedBanner error={d.error} onRetry={() => void act("retry")} retrying={actions.retry.isPending} /> : null}
                  </div>
                </div>
                <div className="mx-auto w-full max-w-3xl shrink-0 px-4 pb-3">
                  <ThreadComposer
                    state={active ? "running" : "idle"}
                    onSubmit={(v) => send(v.text, v.context)}
                    onStop={() => void act("stop")}
                    stopping={actions.stop.isPending}
                    busy={actions.send.isPending}
                    inputRef={inputRef}
                    place={place}
                    locations={locations.data?.items}
                    project={project.data ?? pageItems(projects.data).find((p) => p.id === d.project_id)}
                    contextPct={lastCtx}
                    fixedModel={d.model ?? ""}
                    fixedLevel={d.max_level}
                    fixedConnectors={(d.extensions ?? []).map((e) => connectorOf(e.id)).filter((x): x is string => !!x)}
                  />
                </div>
              </div>
              {wide && panelOpen ? <aside aria-label="Thread side panel" className="ws-slide flex w-[440px] shrink-0 flex-col border-l border-border-1 bg-[var(--ws-surface)]">{panel}</aside> : null}
              {!wide ? (
                <Sheet open={sheetOpen} onOpenChange={setSheetOpen} side="right" width={480} title="Thread side panel">
                  {panel}
                </Sheet>
              ) : null}
            </div>
          )
        }
      </QueryState>
      )}
    </>
  );
}
