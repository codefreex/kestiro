import * as React from "react";
import { Link, Route, Routes, useNavigate, useParams, useSearchParams } from "react-router";
import { Badge, Banner, Button, Card, CodeBlock, DataTable, EmptyState, PageHeader, SeverityShape, Tabs, useToast, type BadgeTone, type DataTableColumn } from "@kestiro/ui";
import { Eye, Gauge, PlayCircle, SearchX, ShieldAlert, ShieldCheck, ShieldOff, Zap } from "lucide-react";
import { useQueryClient } from "@tanstack/react-query";
import {
  describeError,
  pageItems,
  qk,
  useAckIntelAlert,
  useControls,
  useCoverage,
  useIntelAlerts,
  useJob,
  usePlaybooks,
  useSimulatePlaybook,
  type Control,
  type CoverageDomain,
  type CoverageDomainKey,
  type CoverageState,
  type IntelAlert,
  type Playbook,
} from "../../api";
import { QueryState } from "../../components/States";
import { usePageTitle } from "../../components/usePageTitle";
import { routeById } from "../../app/routeMeta";
import { levelLabel } from "../../lib/automation";
import { absoluteTime, count, relativeTime } from "../../lib/format";
import { controlHealthWords, coverageWords, plural } from "../../lib/words";
import { Facts, ProgressBar, Section, useCrumbs } from "../findings/parts";
import { ProtectionMap } from "./protection-map/ProtectionMap";

/** Route module for /coverage/*: the twelve areas and playbooks, and one area at /coverage/:key. */
export default function CoveragePage() {
  return (
    <Routes>
      <Route index element={<CoverageHome />} />
      <Route path=":key" element={<AreaDetail />} />
    </Routes>
  );
}

const stateIcon: Record<CoverageState, React.ReactNode> = {
  protected: <ShieldCheck aria-hidden className="size-4 text-success" />,
  can_act: <Zap aria-hidden className="size-4 text-link" />,
  monitored: <Eye aria-hidden className="size-4 text-medium" />,
  not_covered: <ShieldOff aria-hidden className="size-4 text-critical" />,
};

const stateOrder: CoverageState[] = ["protected", "can_act", "monitored", "not_covered"];

export const stateExplain: Record<CoverageState, string> = {
  protected: "Covered by controls that are working, and Kestiro can respond.",
  can_act: "Kestiro can take action here through a connected control.",
  monitored: "Kestiro sees events here but cannot act on them.",
  not_covered: "Nothing watches this area yet.",
};

/** Coverage state as an icon plus the customer words (never colour alone). */
export function CoverageStateText({ state }: { state: CoverageState }) {
  return (
    <span className="inline-flex items-center gap-1.5 text-body-sm text-text">
      {stateIcon[state]}
      {coverageWords[state]}
    </span>
  );
}

function CoverageHome() {
  const route = routeById("coverage");
  usePageTitle(route.title);
  const [search, setSearch] = useSearchParams();
  const t = search.get("tab");
  const tab = t === "playbooks" || t === "map" || t === "advisories" ? t : "areas";
  return (
    <>
      <PageHeader title={route.title} description={route.description} />
      <Tabs listClassName="overflow-x-auto overflow-y-hidden"
        aria-label="Coverage sections"
        value={tab}
        onValueChange={(v) => {
          const sp = new URLSearchParams(search);
          if (v === "areas") sp.delete("tab");
          else sp.set("tab", v);
          setSearch(sp, { replace: true });
        }}
        items={[
          { value: "areas", label: "Areas", content: <Areas /> },
          { value: "playbooks", label: "Playbooks", content: <Playbooks /> },
          // New public advisories affecting this project's dependencies, from the continuous intel watch.
          { value: "advisories", label: "Early warning", content: <Advisories /> },
          // Protection map (3D and list), built by the Protect screens: features/coverage/protection-map.
          { value: "map", label: "Protection map", content: <ProtectionMap /> },
        ]}
      />
    </>
  );
}

/** Each advisory maps to a severity-style badge tone; the words are always shown, never colour alone. */
const priorityTone: Record<IntelAlert["priority"], BadgeTone> = {
  P0: "critical",
  P1: "high",
  P2: "medium",
  P3: "low",
};

/** Early-warning advisories: new public flaws found in this project's dependencies by the continuous
 * intel watch. Each is a lead until someone reproduces it, so none is shown as a confirmed finding. */
function Advisories() {
  const q = useIntelAlerts();
  return (
    <QueryState
      query={q}
      loadingLabel="Loading advisories"
      errorTitle="Could not load advisories"
      what="advisories"
      isEmpty={(d) => d.items.length === 0}
      empty={
        <EmptyState
          icon={<ShieldAlert />}
          title="No advisories yet"
          description="Kestiro watches public advisory feeds and warns you here when a new flaw affects a dependency you use. A flaw being exploited in the wild is raised to Act now. Start the watch to see advisories land."
          command="kestiro coverage intel watch"
        />
      }
    >
      {(d) => (
        <div className="flex flex-col gap-3">
          <p className="text-body-sm text-text-2">
            New public advisories affecting your dependencies. Each is a lead until someone reproduces it.
          </p>
          <ul className="flex flex-col gap-3" aria-label="Advisories">
            {d.items.map((a) => (
              <li key={a.id}>
                <AdvisoryCard a={a} />
              </li>
            ))}
          </ul>
        </div>
      )}
    </QueryState>
  );
}

function AdvisoryCard({ a }: { a: IntelAlert }) {
  const ack = useAckIntelAlert();
  const toast = useToast();
  const onSeen = async () => {
    try {
      await ack.mutateAsync(a.id);
      toast.show({ tone: "success", title: `Marked the ${a.package} advisory as seen` });
    } catch (e) {
      const dsc = describeError(e);
      toast.show({ tone: "error", title: "Could not mark it as seen", description: dsc.detail ?? dsc.title });
    }
  };
  return (
    <Card as="article" padding="md" className="flex flex-col gap-2" aria-labelledby={`adv-${a.id}`}>
      <div className="flex flex-wrap items-start justify-between gap-2">
        <h2 id={`adv-${a.id}`} className="min-w-0 text-body font-medium text-text">
          {a.title}
        </h2>
        <div className="flex shrink-0 items-center gap-1.5">
          <Badge tone={priorityTone[a.priority]} icon={<SeverityShape severity={a.priority === "P0" ? "critical" : a.priority === "P1" ? "high" : a.priority === "P2" ? "medium" : "low"} />}>
            {a.priority_text}
          </Badge>
          <Badge tone="lead">Lead</Badge>
        </div>
      </div>
      <Facts
        items={[
          ["Package", `${a.package} ${a.version}${a.ecosystem ? ` (${a.ecosystem})` : ""}`],
          ["Advisory", a.advisory],
          ["First seen", <time key="t" dateTime={a.signal_at} title={absoluteTime(a.signal_at)}>{relativeTime(a.signal_at)}</time>],
        ]}
      />
      {a.reason ? <p className="text-body-sm text-text-2">{a.reason}</p> : null}
      <div className="mt-1 flex items-center justify-between gap-2 border-t border-border-1 pt-3">
        {a.acknowledged ? (
          <span className="text-label text-text-2">
            Seen{a.acknowledged_at ? <> {relativeTime(a.acknowledged_at)}</> : null}
          </span>
        ) : (
          <span className="text-label text-text-3">Not seen yet</span>
        )}
        <Button size="sm" variant="ghost" loading={ack.isPending} loadingLabel="Saving…" disabled={a.acknowledged} onClick={onSeen}>
          Mark as seen
        </Button>
      </div>
    </Card>
  );
}

/** A control the server lists for one of Kestiro's own running layers (Guard, Recovery, scans). */
export const isKestiroLayer = (c: Pick<Control, "vendor">) => c.vendor === "kestiro";

/** What Kestiro's own layers do in each area, in the server's words (`detail` of `vendor: kestiro` controls). */
function useOwnLayers(): Map<CoverageDomainKey, string[]> {
  const q = useControls({ limit: 200 });
  const byDomain = new Map<CoverageDomainKey, string[]>();
  for (const c of pageItems(q.data)) {
    if (!isKestiroLayer(c) || !c.detail) continue;
    byDomain.set(c.domain, [...(byDomain.get(c.domain) ?? []), c.detail]);
  }
  return byDomain;
}

function Areas() {
  const q = useCoverage();
  const own = useOwnLayers();
  const navigate = useNavigate();
  return (
    <QueryState
      query={q}
      loadingLabel="Loading coverage"
      errorTitle="Could not load coverage"
      what="coverage"
      isEmpty={(d) => d.domains.length === 0}
      empty={<EmptyState icon={<Gauge />} title="Coverage is not available yet" description="Kestiro builds the coverage map after the first scan and when controls are connected." command={routeById("coverage").command} />}
    >
      {(c) => (
        <div className="flex flex-col gap-4">
          <ul className="grid grid-cols-2 gap-3 lg:grid-cols-4" aria-label="Summary">
            {stateOrder.map((s) => (
              <li key={s}>
                <Card padding="sm" className="flex h-full flex-col gap-1">
                  <CoverageStateText state={s} />
                  <span className="font-display text-title text-text tabular-nums">{count(c.summary[s])}</span>
                  <span className="text-label text-text-2">{plural(c.summary[s], "area")}</span>
                </Card>
              </li>
            ))}
          </ul>
          <div className="flex flex-col rounded-panel border border-border-1 bg-card">
          <div aria-hidden className="hidden gap-4 border-b border-border-1 px-4 py-2 text-label text-text-2 sm:flex">
            <span className="min-w-0 flex-1">Area</span>
            <span className="w-44 shrink-0">Coverage</span>
            <span className="shrink-0 sm:w-80">How Kestiro covers it</span>
          </div>
          <ul className="flex flex-col divide-y divide-border-1" aria-label="Protection areas">
            {c.domains.map((d) => (
              <li key={d.key}>
                <AreaRow d={d} own={own.get(d.key)} onOpen={() => navigate(`/coverage/${d.key}`)} />
              </li>
            ))}
          </ul>
          </div>
        </div>
      )}
    </QueryState>
  );
}

/** The server's hint names Kestiro's own layer after a long prefix; the column header says it once. */
const LAYER_PREFIX = "Kestiro layer for this area: ";
export function coverHint(title: string | undefined): string | undefined {
  if (!title) return undefined;
  return title.startsWith(LAYER_PREFIX) ? title.slice(LAYER_PREFIX.length) : title;
}

function AreaRow({ d, own, onOpen }: { d: CoverageDomain; own?: string[]; onOpen: () => void }) {
  const hint = coverHint(d.how_to_cover?.title);
  return (
    <div className="flex flex-col gap-2 px-4 py-3 sm:flex-row sm:items-center sm:gap-4">
      <div className="min-w-0 flex-1">
        <Link to={`/coverage/${d.key}`} className="text-body font-medium text-text no-underline hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus">
          {d.name}
        </Link>
        <p className="text-label text-text-2">
          {`${plural(d.controls, "control")} · ${plural(d.open_findings, "open finding")}`}
          {d.open_confirmed_critical ? (
            <Badge tone="critical" icon={<SeverityShape severity="critical" />} className="ml-2 align-middle">
              {`${d.open_confirmed_critical} confirmed critical`}
            </Badge>
          ) : null}
        </p>
        {own?.map((text) => (
          <p key={text} className="text-label text-text" data-testid="own-layer">
            {text}
          </p>
        ))}
      </div>
      <div className="w-44 shrink-0">
        <CoverageStateText state={d.state} />
      </div>
      {d.how_to_cover && d.state !== "protected" ? (
        <div className="flex min-w-0 shrink-0 flex-col gap-1 sm:w-80">
          {hint ? (
            <span className="text-label text-text-2">
              <span className="sm:sr-only">How Kestiro covers it: </span>
              {hint}
            </span>
          ) : null}
          {d.how_to_cover.command ? <CodeBlock compact language="shell" code={d.how_to_cover.command} label={`How to cover ${d.name}`} /> : null}
        </div>
      ) : (
        <Button size="sm" variant="ghost" className="shrink-0 sm:w-80 sm:justify-end" onClick={onOpen} aria-label={`See the controls for ${d.name}`}>
          See the controls
        </Button>
      )}
    </div>
  );
}

function AreaDetail() {
  const { key = "" } = useParams();
  const coverage = useCoverage();
  const domain = coverage.data?.domains.find((d) => d.key === key);
  const crumbs = useCrumbs([{ label: "Coverage", to: "/coverage" }, { label: domain?.name ?? "Area" }]);
  usePageTitle(domain?.name ?? "Coverage area");
  return (
    <QueryState query={coverage} loadingLabel="Loading the area" errorTitle="Could not load this area" what="coverage">
      {() =>
        domain ? (
          <>
            <PageHeader breadcrumbs={crumbs} title={domain.name} meta={<CoverageStateText state={domain.state} />} description={stateExplain[domain.state]} />
            {domain.how_to_cover && domain.state !== "protected" ? (
              <Banner tone={domain.state === "not_covered" ? "warn" : "info"} title={coverHint(domain.how_to_cover.title) ? `How Kestiro covers it: ${coverHint(domain.how_to_cover.title)}` : "How to cover this area"} className="mb-4">
                {domain.how_to_cover.command ? <CodeBlock compact language="shell" className="mt-2 max-w-xl" code={domain.how_to_cover.command} label="Command" /> : null}
                {domain.how_to_cover.doc_url ? (
                  <a href={domain.how_to_cover.doc_url} target="_blank" rel="noreferrer noopener" className="mt-2 inline-block text-link">
                    Read how to cover it
                  </a>
                ) : null}
              </Banner>
            ) : null}
            <Controls domain={domain.key} />
          </>
        ) : (
          <>
            <PageHeader title="Area not found" breadcrumbs={crumbs} />
            <EmptyState icon={<SearchX />} title="There is no coverage area with this name" action={<Link to="/coverage" className="text-body-sm font-medium text-link">Go to Coverage</Link>} />
          </>
        )
      }
    </QueryState>
  );
}

function Controls({ domain }: { domain: CoverageDomainKey }) {
  const q = useControls({ domain });
  const rows = pageItems(q.data);
  const columns: DataTableColumn<Control>[] = [
    {
      id: "name",
      header: "Control",
      cell: (c) =>
        isKestiroLayer(c) ? (
          // One of Kestiro's own layers: the server says what it does here, in plain words.
          <span className="flex flex-col gap-0.5" data-testid="kestiro-layer">
            <span className="inline-flex flex-wrap items-center gap-1.5">
              {c.name}
              <Badge tone="outline">Kestiro</Badge>
            </span>
            {c.kind === "kestiro" ? <span className="text-label text-text-3">Running now, not named in controls.yaml</span> : null}
            {c.detail ? <span className="text-label text-text-2">{c.detail}</span> : null}
          </span>
        ) : (
          <span title={c.detail ?? c.name}>{c.vendor ? `${c.name} (${c.vendor})` : c.name}</span>
        ),
    },
    { id: "state", header: "Coverage", width: 190, cell: (c) => <CoverageStateText state={c.state} /> },
    { id: "health", header: "Health", width: 150, cell: (c) => controlHealthWords[c.health] },
    { id: "checked", header: "Last checked", width: 140, cell: (c) => (c.last_verified_at ? <time dateTime={c.last_verified_at} title={absoluteTime(c.last_verified_at)}>{relativeTime(c.last_verified_at)}</time> : <span className="text-text-2">Never</span>) },
  ];
  return (
    <Section title="Controls" id="area-controls" description="The tools Kestiro watches or acts through in this area.">
      <QueryState
        query={q}
        loadingLabel="Loading controls"
        errorTitle="Could not load the controls"
        loadingVariant="table"
        isEmpty={(d) => pageItems(d).length === 0}
        empty={<p className="text-body-sm text-text-2">No control covers this area yet.</p>}
      >
        {() => <DataTable aria-label="Controls" rows={rows} columns={columns} getRowId={(c) => c.id} />}
      </QueryState>
    </Section>
  );
}

function Playbooks() {
  const q = usePlaybooks();
  return (
    <QueryState
      query={q}
      loadingLabel="Loading playbooks"
      errorTitle="Could not load playbooks"
      what="playbooks"
      isEmpty={(d) => d.items.length === 0}
      empty={
        <EmptyState
          icon={<PlayCircle />}
          title="No playbooks yet"
          description="Playbooks say what Kestiro does when something happens, at an automation level you choose. Run a Safety replay to see what one would have done before turning it on."
          command="kestiro coverage --help"
        />
      }
    >
      {(d) => (
        <ul className="grid grid-cols-1 gap-3 lg:grid-cols-2" aria-label="Playbooks">
          {d.items.map((p) => (
            <li key={p.id}>
              <PlaybookCard p={p} />
            </li>
          ))}
        </ul>
      )}
    </QueryState>
  );
}

function PlaybookCard({ p }: { p: Playbook }) {
  const simulate = useSimulatePlaybook();
  const toast = useToast();
  const qc = useQueryClient();
  const [jobId, setJobId] = React.useState<string | undefined>();
  const job = useJob(jobId);
  const status = job.data?.status;
  React.useEffect(() => {
    if (!jobId || !status || status === "queued" || status === "running") return;
    void qc.invalidateQueries({ queryKey: qk.coverage.playbooks() });
    if (status === "done") toast.show({ tone: "success", title: `Finished the Safety replay of ${p.name}` });
    else toast.show({ tone: "error", title: `The Safety replay of ${p.name} did not finish`, description: job.data?.error?.detail });
    setJobId(undefined);
  }, [jobId, status, qc, toast, p.name, job.data?.error]);
  const running = !!jobId || p.simulation?.status === "running";
  const sim = p.simulation;

  const onReplay = async () => {
    try {
      const j = await simulate.mutateAsync(p.id);
      setJobId(j.id);
      toast.show({ title: `Started a Safety replay of ${p.name}`, description: "It replays the last 30 days of events and changes nothing." });
    } catch (e) {
      const d = describeError(e);
      toast.show({ tone: "error", title: "Could not start the Safety replay", description: d.detail ?? d.title });
    }
  };

  return (
    <Card as="article" padding="md" className="flex h-full flex-col gap-3" aria-labelledby={`pb-${p.id}`}>
      <div className="flex flex-wrap items-start justify-between gap-2">
        <h2 id={`pb-${p.id}`} className="text-subheading font-medium text-text">
          {p.name}
        </h2>
        <Badge tone={p.enabled ? "success" : "outline"}>{p.enabled ? "On" : "Off"}</Badge>
      </div>
      <Facts
        items={[
          ["When", p.trigger],
          ["Automation level", levelLabel(p.level)],
          ["Maximum allowed", levelLabel(p.max_level)],
          p.scope ? ["May touch", p.scope] : null,
          p.approved_by ? ["Approved by", p.approved_by.name] : null,
        ]}
      />
      {p.actions.length > 0 ? (
        <div>
          <h3 className="text-label font-medium text-text-2">What it does</h3>
          <ol className="mt-1 flex list-decimal flex-col gap-0.5 pl-5 text-body-sm text-text">
            {p.actions.map((a, i) => (
              <li key={i}>{a}</li>
            ))}
          </ol>
        </div>
      ) : null}
      <div className="mt-auto flex flex-col gap-2 border-t border-border-1 pt-3">
        {running ? (
          <ProgressBar value={job.data?.progress_pct} label={`Safety replay of ${p.name}`} />
        ) : sim && sim.status === "done" ? (
          <p className="text-body-sm text-text">
            {`Last Safety replay ${sim.ran_at ? relativeTime(sim.ran_at) : ""}: ${plural(sim.events_replayed ?? 0, "event")} replayed. It would have acted ${plural(sim.would_act ?? 0, "time")} and waited for approval ${plural(sim.would_hold ?? 0, "time")}.`}
            {sim.report_id ? (
              <>
                {" "}
                <Link to={`/reports/${encodeURIComponent(sim.report_id)}`} className="text-link">
                  Open the report
                </Link>
              </>
            ) : null}
          </p>
        ) : sim && sim.status === "failed" ? (
          <p className="text-body-sm text-text-2">The last Safety replay did not finish.</p>
        ) : (
          <p className="text-body-sm text-text-2">No Safety replay yet. Run one before turning this playbook on.</p>
        )}
        <div>
          <Button size="sm" icon={<PlayCircle />} loading={simulate.isPending || running} loadingLabel="Replaying…" onClick={onReplay}>
            Safety replay
          </Button>
        </div>
      </div>
    </Card>
  );
}
