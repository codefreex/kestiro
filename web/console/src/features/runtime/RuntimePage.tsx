import * as React from "react";
import { Link, Route, Routes, useNavigate } from "react-router";
import { Badge, Banner, Button, Card, EmptyState, Field, GlyphListening, PageHeader, Select, SeverityShape, Tabs, useShortcut, useToast } from "@kestiro/ui";
import { Activity, ClipboardCheck, Globe, History, Pause, Play, Search, ShieldBan, ShieldCheck, Siren, Wrench, type LucideIcon } from "lucide-react";
import {
  pageItems,
  useBlockRules,
  useEventStreamConnected,
  useEvents,
  useRemoveBlockRule,
  useRuntimeEvents,
  type ActorKind,
  type BlockRule,
  type EventFilters,
  type EventSourceKind,
  type RuntimeEvent,
} from "../../api";
import { routeById } from "../../app/routeMeta";
import { QueryState } from "../../components/States";
import { usePageTitle } from "../../components/usePageTitle";
import { absoluteTime, count } from "../../lib/format";
import { sound } from "../../lib/sound";
import { plural, severityWords } from "../../lib/words";
import { ReasonDialog, When } from "../protect/parts";
import { actorName, subjectHref } from "../protect/words";
import { EventDetail, hasDetail } from "./EventDetail";
import { ProtectionView } from "./ProtectionView";

/**
 * /runtime: live events from Guard, scans and sensors (through the shell's one event stream),
 * with pause, filters, and the temporary block rules that stop attacks until a fix ships.
 */
export default function RuntimePage() {
  return (
    <Routes>
      <Route index element={<RuntimeHome />} />
      <Route path="protection" element={<RuntimeHome tab="protection" />} />
      <Route path="*" element={<RuntimeHome />} />
    </Routes>
  );
}

export const sourceWords: Record<EventSourceKind, string> = {
  guard: "Guard",
  scan: "Scans",
  fix: "Fixes",
  approval: "Approvals",
  recovery: "Recovery",
  asset: "Assets",
  sensor: "Sensors",
  sdk: "Inside your apps",
  proxy: "Proxy",
  log: "Logs",
  uptime: "Uptime checks",
  system: "Kestiro",
};

const sourceIcons: Partial<Record<EventSourceKind, LucideIcon>> = {
  guard: ShieldCheck,
  scan: Search,
  fix: Wrench,
  approval: ClipboardCheck,
  recovery: History,
  asset: Globe,
  sensor: Siren,
};

const actorOptions: { value: "all" | ActorKind; label: string }[] = [
  { value: "all", label: "Anyone" },
  { value: "agent", label: "Agents" },
  { value: "human", label: "People" },
  { value: "kestiro", label: "Kestiro" },
  { value: "system", label: "Systems" },
];

const timeOptions = [
  { value: "1h", label: "Last hour", ms: 3600_000 },
  { value: "24h", label: "Last 24 hours", ms: 24 * 3600_000 },
  { value: "7d", label: "Last 7 days", ms: 7 * 24 * 3600_000 },
  { value: "all", label: "Any time", ms: 0 },
] as const;

type TimeValue = (typeof timeOptions)[number]["value"];

/** Kinds that mean Guard refused a call (the "blocked" sound plays for these while you watch). */
export function isBlockEvent(e: RuntimeEvent): boolean {
  return e.kind === "guard.blocked" || e.kind === "guard.denied" || e.kind === "guard.call_denied";
}

export function matchesFilters(e: RuntimeEvent, f: EventFilters): boolean {
  if (f.source?.length && !f.source.includes(e.source)) return false;
  if (f.actor && e.actor_kind !== f.actor) return false;
  if (f.agent && e.agent_id !== f.agent) return false;
  if (f.kind && !e.kind.startsWith(f.kind)) return false;
  if (f.since && e.ts < f.since) return false;
  return true;
}

function EventRow({ event: e, onOpen }: { event: RuntimeEvent; onOpen: (e: RuntimeEvent) => void }) {
  const Icon = sourceIcons[e.source] ?? Activity;
  const to = subjectHref(e.subject);
  return (
    <li className="flex items-start gap-3 border-b border-border-1 py-2.5 last:border-b-0">
      <span aria-hidden className="mt-0.5 flex size-7 shrink-0 items-center justify-center rounded-menu bg-hover text-text-2 [&_svg]:size-4">
        <Icon />
      </span>
      <div className="min-w-0 flex-1">
        <p className="text-body-sm break-words text-text">
          {to ? (
            <Link to={to} className="text-text underline-offset-2 hover:underline">
              {e.title}
            </Link>
          ) : hasDetail(e) ? (
            <button type="button" aria-haspopup="dialog" onClick={() => onOpen(e)} className="cursor-pointer text-left text-text underline-offset-2 hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus">
              {e.title}
            </button>
          ) : (
            e.title
          )}
        </p>
        {e.summary ? <p className="text-body-sm text-text-2">{e.summary}</p> : null}
        <p className="text-label font-normal text-text-2">
          {sourceWords[e.source]}
          {e.actor_name ? ` · ${e.actor_name}` : ""} · <When iso={e.ts} />
        </p>
      </div>
      {e.severity && e.severity !== "info" ? (
        <Badge tone={e.severity} icon={<SeverityShape severity={e.severity} />} className="shrink-0">
          {severityWords[e.severity]}
        </Badge>
      ) : null}
    </li>
  );
}

function LiveEvents() {
  const [source, setSource] = React.useState<"all" | EventSourceKind>("all");
  const [actor, setActor] = React.useState<"all" | ActorKind>("all");
  const [time, setTime] = React.useState<TimeValue>("24h");
  const [paused, setPaused] = React.useState(false);
  const [frozen, setFrozen] = React.useState<RuntimeEvent[] | null>(null);
  const [missed, setMissed] = React.useState(0);
  const [open, setOpen] = React.useState<RuntimeEvent | null>(null);

  const since = React.useMemo(() => {
    const opt = timeOptions.find((t) => t.value === time)!;
    return opt.ms ? new Date(Date.now() - opt.ms).toISOString() : undefined;
  }, [time]);
  const filters: EventFilters = { source: source === "all" ? undefined : [source], actor: actor === "all" ? undefined : actor, since, limit: 50 };
  const q = useEvents(filters);
  const items = q.data ? pageItems(q.data) : undefined;
  const filtersRef = React.useRef(filters);
  filtersRef.current = filters;
  const pausedRef = React.useRef(paused);
  pausedRef.current = paused;

  useRuntimeEvents((e) => {
    if (!matchesFilters(e, filtersRef.current)) return;
    if (pausedRef.current) {
      setMissed((n) => n + 1);
      return;
    }
    // Docs/prd/24 section 6: Guard blocking a call the person is watching. The new row is the visual equivalent.
    if (isBlockEvent(e)) sound.play("blocked", e.id);
  });

  const toggle = React.useCallback(() => {
    setPaused((p) => {
      if (p) {
        setFrozen(null);
        setMissed(0);
      } else {
        setFrozen(items ?? []);
      }
      return !p;
    });
  }, [items]);

  useShortcut({ id: "runtime.pause", keys: "p", description: "Pause or resume live events", group: "Runtime monitoring", handler: toggle });

  const shown = paused && frozen ? frozen : items;
  const filtered = source !== "all" || actor !== "all" || time !== "24h";
  const streamConnected = useEventStreamConnected();

  return (
    <section aria-labelledby="live-title" className="flex flex-col gap-3">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h2 id="live-title" className="text-heading text-text">
            Live events
          </h2>
          <p className="text-body-sm text-text-2">{paused ? "Paused. New events are counted, not shown." : "New events appear at the top as they happen."}</p>
        </div>
        <Button variant={paused ? "primary" : "secondary"} icon={paused ? <Play aria-hidden /> : <Pause aria-hidden />} onClick={toggle} aria-keyshortcuts="p">
          {paused ? "Resume live events" : "Pause live events"}
        </Button>
      </div>
      <div className="flex flex-wrap items-end gap-3">
        <Field label="Source" className="w-[180px]">
          <Select
            value={source}
            onValueChange={(v) => setSource(v ?? "all")}
            options={[{ value: "all", label: "Every source" }, ...(Object.keys(sourceWords) as EventSourceKind[]).map((s) => ({ value: s, label: sourceWords[s] }))]}
          />
        </Field>
        <Field label="Who" className="w-[160px]">
          <Select value={actor} onValueChange={(v) => setActor(v ?? "all")} options={actorOptions} />
        </Field>
        <Field label="When" className="w-[170px]">
          <Select value={time} onValueChange={(v) => setTime(v ?? "24h")} options={timeOptions.map((t) => ({ value: t.value, label: t.label }))} />
        </Field>
        {filtered ? (
          <Button
            variant="ghost"
            onClick={() => {
              setSource("all");
              setActor("all");
              setTime("24h");
            }}
          >
            Clear the filters
          </Button>
        ) : null}
      </div>
      {paused ? (
        <Banner tone="info" role="status" title={missed > 0 ? `${plural(missed, "new event")} while paused` : "Live events are paused"} action={<Button size="sm" onClick={toggle}>Resume</Button>}>
          The list stays still so you can read it. Press P to resume.
        </Banner>
      ) : null}
      <Card padding="sm">
        <QueryState
          query={{ ...q, data: shown }}
          loadingLabel="Loading events"
          errorTitle="Could not load events"
          what="events"
          isEmpty={(xs) => xs.length === 0}
          empty={
            filtered ? (
              <EmptyState level={3} icon={<Activity />} title="No events match" description="No event fits this source, person and time range. Try another, or clear the filters." />
            ) : (
              <EmptyState
                level={3}
                glyph={<GlyphListening connected={streamConnected} />}
                title="No events in the last 24 hours"
                description={
                  streamConnected
                    ? "Listening for new ones. Guard decisions, scans, approvals, recoveries and sensor alerts show up here the moment they happen."
                    : "The live connection is not open, so new events appear when it reconnects. Guard decisions, scans, approvals, recoveries and sensor alerts all show up here."
                }
                command={routeById("runtime").command}
              />
            )
          }
        >
          {(xs) => (
            <>
              <ul aria-label="Events" aria-live={paused ? "off" : "polite"} aria-relevant="additions">
                {xs.map((e) => (
                  <EventRow key={e.id} event={e} onOpen={setOpen} />
                ))}
              </ul>
              {!paused && q.hasNextPage ? (
                <Button variant="ghost" className="mt-2" loading={q.isFetchingNextPage} onClick={() => void q.fetchNextPage()}>
                  Show older events
                </Button>
              ) : null}
            </>
          )}
        </QueryState>
      </Card>
      <EventDetail event={open} onClose={() => setOpen(null)} />
    </section>
  );
}

/* ------------------------------------------------------------ temporary block rules */

const ruleKindWords: Record<BlockRule["kind"], string> = { http: "Web request", tool_call: "Agent action", sql: "Database query", package: "Package install" };

function RuleRow({ rule: r, onRemove }: { rule: BlockRule; onRemove: (r: BlockRule) => void }) {
  const finding = subjectHref(r.finding);
  return (
    <li className="flex flex-col gap-1.5 border-b border-border-1 py-3 last:border-b-0">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-body-sm font-semibold text-text">{r.title}</span>
        <Badge tone="outline">{ruleKindWords[r.kind]}</Badge>
        {r.state === "active" ? (
          <Badge tone="verified" icon={<ShieldBan aria-hidden />}>
            Blocking
          </Badge>
        ) : (
          <Badge tone="neutral">{r.state === "expired" ? "Expired" : "Removed"}</Badge>
        )}
        {r.state === "active" ? (
          <Button size="sm" variant="ghost" className="ml-auto" onClick={() => onRemove(r)}>
            End this rule
          </Button>
        ) : null}
      </div>
      <p className="font-mono text-label break-all text-text">{r.match}</p>
      <p className="text-label font-normal text-text-2">
        {r.scope ? `${r.scope} · ` : ""}Added by {actorName(r.created_by)} {absoluteTime(r.created_at)}
        {r.expires_at && r.state === "active" ? ` · ends ${absoluteTime(r.expires_at)}` : ""}
        {r.hits_24h !== undefined ? ` · ${count(r.hits_24h)} blocked in 24 h` : ""}
        {r.last_hit_at ? (
          <>
            {" · last "}
            <When iso={r.last_hit_at} />
          </>
        ) : null}
        {finding && r.finding ? (
          <>
            {" · "}
            <Link to={finding} className="text-link underline-offset-2 hover:underline">
              {r.finding.label}
            </Link>
          </>
        ) : null}
      </p>
      {r.state !== "active" && (r.ended_by || r.end_reason) ? (
        <p className="text-label font-normal text-text-2">
          Ended{r.ended_by ? ` by ${actorName(r.ended_by)}` : ""}
          {r.ended_at ? ` ${absoluteTime(r.ended_at)}` : ""}
          {r.end_reason ? ` · “${r.end_reason}”` : ""}
        </p>
      ) : null}
    </li>
  );
}

function BlockRules() {
  const [state, setState] = React.useState<"active" | "ended">("active");
  const q = useBlockRules(state);
  const remove = useRemoveBlockRule();
  const toast = useToast();
  const [removing, setRemoving] = React.useState<BlockRule | null>(null);
  return (
    <section aria-labelledby="rules-title" className="flex flex-col gap-3">
      <div>
        <h2 id="rules-title" className="text-heading text-text">
          Temporary block rules
        </h2>
        <p className="text-body-sm text-text-2">Rules that refuse an attack until the real fix ships. Each one ends by itself, or when you end it.</p>
      </div>
      <Tabs
        aria-label="Which block rules"
        variant="segmented"
        value={state}
        onValueChange={setState}
        items={[
          { value: "active", label: "Active" },
          { value: "ended", label: "Ended" },
        ]}
        panelClassName="hidden"
      />
      <Card padding="sm">
        <QueryState
          query={{ ...q, data: q.data?.items }}
          loadingLabel="Loading block rules"
          errorTitle="Could not load block rules"
          what="block rules"
          isEmpty={(xs) => xs.length === 0}
          empty={
            <EmptyState
              framed={false}
              level={3}
              icon={<ShieldBan />}
              title={state === "active" ? "No temporary block rules are active" : "No rules have ended yet"}
              description="When a confirmed finding can be attacked before its fix ships, Kestiro can add a rule that refuses the attack. It shows here with what it blocks."
            />
          }
        >
          {(xs) => (
            <ul aria-label={state === "active" ? "Active block rules" : "Ended block rules"}>
              {xs.map((r) => (
                <RuleRow key={r.id} rule={r} onRemove={setRemoving} />
              ))}
            </ul>
          )}
        </QueryState>
      </Card>
      <ReasonDialog
        open={!!removing}
        onOpenChange={(o) => !o && setRemoving(null)}
        tone="danger"
        title={removing ? `End “${removing.title}”?` : "End this rule"}
        description="Requests and calls it blocks are allowed again right away. Do this once the real fix is live."
        confirmLabel="End the rule"
        confirmingLabel="Ending…"
        onConfirm={async (reason) => {
          if (!removing) return;
          await remove.mutateAsync({ id: removing.id, reason });
          toast.show({ title: "Ended the block rule", description: removing.title });
        }}
      />
    </section>
  );
}

type RuntimeTab = "live" | "protection";

function RuntimeHome({ tab = "live" }: { tab?: RuntimeTab }) {
  const meta = routeById("runtime");
  const navigate = useNavigate();
  usePageTitle(tab === "protection" ? "Protection" : meta.title);
  return (
    <div className="flex flex-col gap-6">
      <PageHeader title={meta.title} description={meta.description} />
      <Tabs
        aria-label="Runtime monitoring"
        value={tab}
        onValueChange={(v) => void navigate(v === "protection" ? "/runtime/protection" : "/runtime")}
        items={[
          { value: "live", label: "Live" },
          { value: "protection", label: "Protection" },
        ]}
        panelClassName="hidden"
      />
      {tab === "protection" ? (
        <ProtectionView />
      ) : (
        <div className="grid grid-cols-1 gap-6 2xl:grid-cols-[minmax(0,1fr)_440px]">
          <LiveEvents />
          <BlockRules />
        </div>
      )}
    </div>
  );
}
