import * as React from "react";
import { Link } from "react-router";
import { Badge, Button, Card, CodeBlock, EmptyState, SeverityShape, Stat, Tabs, cn, useReducedMotion, useShortcut, useTheme } from "@kestiro/ui";
import { Box, CircleDashed, CircleDot, Eye, List, Pause, Play, ShieldCheck, ShieldOff, TriangleAlert, Zap } from "lucide-react";
import { useCoverage, usePreferences, useStatus, type Coverage, type CoverageState } from "../../../api";
import { routeById } from "../../../app/routeMeta";
import { QueryState } from "../../../components/States";
import { count } from "../../../lib/format";
import { sound, useSoundEnabled, type SoundHandle } from "../../../lib/sound";
import { coverageWords, plural } from "../../../lib/words";
import { headline, moduleStatusWords, moduleViews, type ModuleId, type ModuleStatus, type ModuleView } from "./mapping";

// three.js and the loaders are a separate chunk, fetched only when the 3D view opens (24 §1.5).
const Scene = React.lazy(() => import("./ProtectionMapScene"));

const VIEW_KEY = "kestiro.protection-map.view";

/**
 * The stage behind the 3D view: the theme's canvas with a soft radial "stage" glow under the
 * modules, from tokens. No picture (redesign spec 5.1).
 */
export function stageBackground(dark: boolean): string {
  const glow = dark ? "color-mix(in srgb, var(--k-brand) 22%, transparent)" : "color-mix(in srgb, var(--k-brand) 10%, transparent)";
  return `radial-gradient(ellipse 70% 55% at 50% 72%, ${glow}, transparent 70%), var(--k-bg)`;
}

/** While the models load: the outline of the stage (a floor ellipse and seven module blocks), still. */
function StageSkeleton() {
  const blocks = [
    [18, 52, 10, 16],
    [32, 44, 10, 22],
    [46, 38, 9, 26],
    [58, 42, 10, 22],
    [71, 50, 10, 17],
    [38, 60, 8, 12],
    [56, 62, 8, 11],
  ];
  return (
    <svg aria-hidden viewBox="0 0 100 100" preserveAspectRatio="xMidYMid meet" className="h-full w-full">
      <ellipse cx="50" cy="74" rx="40" ry="10" fill="none" stroke="var(--k-border-2)" strokeWidth="0.4" />
      {blocks.map(([x, y, w, h], i) => (
        <rect key={i} x={x} y={y} width={w} height={h} rx="1.2" fill="var(--k-hover)" stroke="var(--k-border-1)" strokeWidth="0.3" />
      ))}
    </svg>
  );
}

export function webglAvailable(): boolean {
  if (typeof window === "undefined" || typeof WebGL2RenderingContext === "undefined") return false;
  try {
    return !!document.createElement("canvas").getContext("webgl2");
  } catch {
    return false;
  }
}

const stateIcon: Record<CoverageState, React.ReactNode> = {
  protected: <ShieldCheck aria-hidden className="size-3.5 text-success" />,
  can_act: <Zap aria-hidden className="size-3.5 text-link" />,
  monitored: <Eye aria-hidden className="size-3.5 text-medium" />,
  not_covered: <ShieldOff aria-hidden className="size-3.5 text-critical" />,
};

export function ModuleStatusBadge({ status, critical }: { status: ModuleStatus; critical?: number }) {
  if (status === "critical")
    return (
      <Badge tone="critical" icon={<SeverityShape severity="critical" />}>
        {critical && critical > 1 ? `${count(critical)} confirmed critical` : moduleStatusWords.critical}
      </Badge>
    );
  if (status === "needs_work")
    return (
      <Badge tone="medium" icon={<TriangleAlert aria-hidden />}>
        {moduleStatusWords.needs_work}
      </Badge>
    );
  if (status === "holding")
    return (
      <Badge tone="success" icon={<CircleDot aria-hidden />}>
        {moduleStatusWords.holding}
      </Badge>
    );
  return (
    <Badge tone="neutral" icon={<CircleDashed aria-hidden />}>
      {moduleStatusWords.unknown}
    </Badge>
  );
}

/* ------------------------------------------------------------ list view (every value of the 3D view) */

export function ProtectionList({ views }: { views: ModuleView[] }) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[640px] border-collapse text-left text-body-sm">
        <caption className="sr-only">Protection map as a list: each module, its areas, coverage and open findings</caption>
        <thead>
          <tr className="border-b border-border-2 text-label text-text-2">
            <th scope="col" className="py-2 pr-3 font-medium">
              Area
            </th>
            <th scope="col" className="py-2 pr-3 font-medium">
              Coverage
            </th>
            <th scope="col" className="py-2 pr-3 text-right font-medium">
              Controls
            </th>
            <th scope="col" className="py-2 pr-3 text-right font-medium">
              Open findings
            </th>
            <th scope="col" className="py-2 text-right font-medium">
              Confirmed critical
            </th>
          </tr>
        </thead>
        {views.map((v) => (
          <tbody key={v.id}>
            <tr className="border-b border-border-1 bg-hover">
              <th scope="rowgroup" colSpan={5} className="py-2 pr-3 text-left font-semibold text-text">
                <span className="inline-flex flex-wrap items-center gap-2">
                  <span className="font-mono text-label text-text-2">{v.key}</span>
                  {v.name}
                  <ModuleStatusBadge status={v.status} critical={v.openCritical} />
                </span>
              </th>
            </tr>
            {v.areas.length === 0 ? (
              <tr className="border-b border-border-1">
                <td colSpan={5} className="py-2 pr-3 text-text-2">
                  Kestiro does not report a status for this module yet.
                </td>
              </tr>
            ) : (
              v.areas.map((d) => (
                <tr key={d.key} className="border-b border-border-1 align-top">
                  <th scope="row" className="py-2 pr-3 font-normal">
                    <Link to={`/coverage/${encodeURIComponent(d.key)}`} className="text-text underline-offset-2 hover:underline">
                      {d.name}
                    </Link>
                  </th>
                  <td className="py-2 pr-3">
                    <span className="inline-flex items-center gap-1.5 text-text">
                      {stateIcon[d.state]}
                      {coverageWords[d.state]}
                    </span>
                  </td>
                  <td className="py-2 pr-3 text-right text-text">{count(d.controls)}</td>
                  <td className="py-2 pr-3 text-right text-text">{count(d.open_findings)}</td>
                  <td className="py-2 text-right text-text">{count(d.open_confirmed_critical ?? 0)}</td>
                </tr>
              ))
            )}
          </tbody>
        ))}
      </table>
    </div>
  );
}

/* ------------------------------------------------------------ inspector */

function Inspector({ view: v, onClose }: { view: ModuleView; onClose: () => void }) {
  return (
    <Card as="section" aria-labelledby="inspector-title" className="flex flex-col gap-3">
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0">
          <h3 id="inspector-title" className="text-subheading text-text">
            {v.name}
          </h3>
          <div className="mt-1">
            <ModuleStatusBadge status={v.status} critical={v.openCritical} />
          </div>
        </div>
        <Button size="sm" variant="ghost" onClick={onClose}>
          Back to overview
        </Button>
      </div>
      {v.areas.length === 0 ? (
        <p className="text-body-sm text-text-2">Kestiro does not report a status for continuous validation yet.</p>
      ) : (
        <ul className="flex flex-col gap-2.5" aria-label={`Areas in ${v.name}`}>
          {v.areas.map((d) => (
            <li key={d.key} className="flex flex-col gap-1">
              <div className="flex flex-wrap items-center gap-2">
                <Link to={`/coverage/${encodeURIComponent(d.key)}`} className="text-body-sm font-medium text-text underline-offset-2 hover:underline">
                  {d.name}
                </Link>
                <span className="inline-flex items-center gap-1 text-label text-text-2">
                  {stateIcon[d.state]}
                  {coverageWords[d.state]}
                </span>
              </div>
              <p className="text-label font-normal text-text-2">
                {plural(d.controls, "control")} · {plural(d.open_findings, "open finding")}
                {d.open_confirmed_critical ? ` · ${count(d.open_confirmed_critical)} confirmed critical` : ""}
              </p>
              {d.state === "not_covered" && d.how_to_cover?.command ? <CodeBlock code={d.how_to_cover.command} language="shell" compact label={d.how_to_cover.title ?? `Cover ${d.name}`} /> : null}
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

/* ------------------------------------------------------------ 3D stage */

function Stage({ views, coverage, quality, onFallback }: { views: ModuleView[]; coverage: Coverage; quality: "low" | "high"; onFallback: (why: string) => void }) {
  const theme = useTheme();
  const reduced = useReducedMotion();
  const status = useStatus();
  const [soundOn] = useSoundEnabled();
  const [paused, setPaused] = React.useState(false);
  const [selected, setSelected] = React.useState<ModuleId | null>(null);
  const [progress, setProgress] = React.useState<{ loaded: number; total: number } | null>(null);
  const [ready, setReady] = React.useState<number | null>(null);
  const hotspots = React.useRef(new Map<ModuleId, HTMLElement>());
  const kill = status.data?.kill.global_engaged ?? false;
  const motion = !reduced && !paused;
  const selectedView = views.find((v) => v.id === selected);

  useShortcut({ id: "map.motion", keys: "m", description: "Pause or resume motion in the 3D view", group: "Protection map", handler: () => setPaused((p) => !p) });

  // The ambient bed plays only while the 3D view is open, drawn, and sound is on (24 §6).
  React.useEffect(() => {
    if (!soundOn || ready === null) return;
    let h: SoundHandle | null = sound.start("dome-ambient-loop", { loop: true });
    return () => {
      h?.stop();
      h = null;
    };
  }, [soundOn, ready]);

  const known = !!progress && progress.total > 0;
  const pct = known ? Math.min(100, Math.round((progress.loaded * 100) / progress.total)) : null;
  const megabytes = (n: number) => (n / 1e6).toFixed(1);
  const loadedText = known ? `${megabytes(progress.loaded)} of ${megabytes(progress.total)} MB` : null;
  const dark = theme.theme !== "light";
  const s = coverage.summary;

  return (
    <div className="flex flex-col gap-3">
      <div className="grid grid-cols-1 gap-3 xl:grid-cols-[minmax(0,1fr)_380px]">
        <div
          className="relative h-[62vh] max-h-[560px] min-h-[320px] overflow-hidden rounded-panel border border-border-1"
          style={{ background: stageBackground(dark) }}
          onKeyDown={(e) => {
            const v = views.find((x) => x.key === e.key);
            if (v && !e.altKey && !e.ctrlKey && !e.metaKey) {
              e.preventDefault();
              setSelected(v.id);
            } else if (e.key === "Escape" && selected) setSelected(null);
          }}
        >
          {ready === null ? (
            <div className="absolute inset-0" data-testid="map-skeleton">
              <StageSkeleton />
              <div className="absolute inset-x-6 bottom-6 flex flex-col gap-1.5">
                <div
                  role="progressbar"
                  aria-label="Loading the 3D models"
                  aria-valuemin={0}
                  aria-valuemax={100}
                  aria-valuenow={pct ?? undefined}
                  aria-valuetext={loadedText ?? "Starting"}
                  className="h-1.5 w-full overflow-hidden rounded-full bg-hover"
                >
                  <div className="h-full origin-left bg-primary transition-transform duration-[160ms]" style={{ transform: `scaleX(${(pct ?? 2) / 100})` }} />
                </div>
                <p className="text-label font-normal text-text">{loadedText ? `Loading the 3D models: ${loadedText}` : "Loading the 3D models…"}</p>
              </div>
            </div>
          ) : null}
          <React.Suspense fallback={null}>
            <Scene
              key={quality}
              modules={views}
              selected={selected}
              theme={dark ? "dark" : "light"}
              motion={motion}
              quality={quality}
              killEngaged={kill}
              hotspots={hotspots}
              onProgress={setProgress}
              onReady={(i) => setReady(i.firstFrameMs)}
              onError={onFallback}
            />
          </React.Suspense>
          <p className="pointer-events-none absolute top-3 right-3 left-3 max-w-[560px] text-body font-semibold text-text [text-shadow:0_1px_2px_var(--k-bg)]">{headline(views)}</p>
          {ready !== null
            ? views.map((v) => (
                <button
                  key={v.id}
                  type="button"
                  ref={(el) => {
                    if (el) hotspots.current.set(v.id, el);
                    else hotspots.current.delete(v.id);
                  }}
                  aria-pressed={selected === v.id}
                  aria-keyshortcuts={v.key}
                  onClick={() => setSelected(selected === v.id ? null : v.id)}
                  className={cn(
                    "absolute top-0 left-0 inline-flex items-center gap-1.5 rounded-control border bg-popover px-2 py-1 text-label font-semibold whitespace-nowrap text-text shadow-popover will-change-transform",
                    "focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus",
                    selected === v.id ? "border-primary" : "border-border-2",
                  )}
                  style={{ transform: "translate(-50%, -100%)" }}
                >
                  <StatusDot status={v.status} />
                  {/* Phones show only the status and count; the selected module shows its name (24 §4). */}
                  <span aria-hidden className={cn(selected !== v.id && "max-sm:hidden")}>
                    {v.name}
                  </span>
                  <span className="sr-only">{`${v.name}: ${moduleStatusWords[v.status]}${v.openFindings > 0 ? `, ${plural(v.openFindings, "open finding")}` : ""}`}</span>
                  {v.openFindings > 0 ? (
                    <span aria-hidden className="font-mono text-[11px] text-text-2">
                      {count(v.openFindings)}
                    </span>
                  ) : null}
                </button>
              ))
            : null}
          <div className="absolute right-3 bottom-3 flex gap-2">
            <Button size="sm" variant="secondary" icon={motion ? <Pause aria-hidden /> : <Play aria-hidden />} aria-pressed={paused} disabled={reduced} onClick={() => setPaused((p) => !p)} aria-keyshortcuts="m">
              {reduced ? "Motion is reduced" : paused ? "Resume motion" : "Pause motion"}
            </Button>
          </div>
        </div>
        <div className="flex min-w-0 flex-col gap-3">
          {selectedView ? (
            <Inspector view={selectedView} onClose={() => setSelected(null)} />
          ) : (
            <Card className="flex flex-col gap-2">
              <h3 className="text-subheading text-text">Pick a module</h3>
              <p className="text-body-sm text-text-2">Select a label on the map, or press 1 to 7 while the map has focus, to see its areas. Press Escape to go back. Drag to turn the view.</p>
              {kill ? <p className="text-body-sm font-semibold text-text">Every agent is stopped, so the map is dimmed and its motion has stopped.</p> : null}
            </Card>
          )}
        </div>
      </div>
      <ul className="grid grid-cols-2 gap-3 lg:grid-cols-4" aria-label="Protection totals">
        <li>
          <Stat label="Areas covered" value={`${count(coverage.domains.length - s.not_covered)} of ${count(coverage.domains.length)}`} hint={`${count(s.protected)} protected · ${count(s.can_act)} Kestiro can act · ${count(s.monitored)} monitored only`} />
        </li>
        <li>
          <Stat label="Confirmed critical" value={count(views.reduce((n, v) => n + v.openCritical, 0))} />
        </li>
        <li>
          <Stat label="Open findings" value={count(views.reduce((n, v) => n + v.openFindings, 0))} />
        </li>
        <li>
          <Stat label="Agents under Guard" value={status.data ? `${count(status.data.guard.agents_guarded)} of ${count(status.data.guard.agents_total)}` : "—"} />
        </li>
      </ul>
    </div>
  );
}

function StatusDot({ status }: { status: ModuleStatus }) {
  if (status === "critical") return <SeverityShape severity="critical" size={10} />;
  if (status === "needs_work") return <TriangleAlert aria-hidden className="size-3 text-medium" />;
  if (status === "holding") return <CircleDot aria-hidden className="size-3 text-success" />;
  return <CircleDashed aria-hidden className="size-3 text-text-2" />;
}

/* ------------------------------------------------------------ the section */

/**
 * The Protection map: the seven modules of 24 §3 over the twelve coverage areas, as a 3D view and
 * a list view from the same data (D3D-001). The 3D view is optional: quality "off" in Settings,
 * no WebGL or a load failure show the list with one sentence saying why.
 */
export function ProtectionMap() {
  const coverage = useCoverage();
  const prefs = usePreferences();
  const quality = prefs.data?.quality_3d ?? "low";
  const [view, setView] = React.useState<"3d" | "list">(() => {
    try {
      // The list is the default: it reads fastest and loads nothing extra. The 3D view stays one click away.
      return localStorage.getItem(VIEW_KEY) === "3d" ? "3d" : "list";
    } catch {
      return "list";
    }
  });
  const [failure, setFailure] = React.useState<string | null>(() => (webglAvailable() ? null : "This browser cannot draw 3D graphics, so the map shows as a list."));
  const choose = (v: "3d" | "list") => {
    setView(v);
    try {
      localStorage.setItem(VIEW_KEY, v);
    } catch {
      /* the choice still applies for this visit */
    }
  };
  useShortcut({ id: "map.list", keys: "l", description: "Switch the Protection map between 3D and list", group: "Protection map", handler: () => choose(view === "3d" ? "list" : "3d") });

  const off = quality === "off";
  const reason = off ? "3D is turned off in Settings, so the map shows as a list." : failure;
  const show3d = view === "3d" && !reason;

  return (
    <section aria-labelledby="protection-map-title" className="flex flex-col gap-3">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h2 id="protection-map-title" className="text-heading text-text">
            Protection map
          </h2>
          <p className="text-body-sm text-text-2">Seven modules, each standing for the areas it protects. The list and the 3D view show the same numbers.</p>
        </div>
        {!reason ? (
          <Tabs
            aria-label="How to show the map"
            variant="segmented"
            value={view}
            onValueChange={choose}
            items={[
              { value: "list", label: <span className="inline-flex items-center gap-1"><List aria-hidden className="size-3.5" />List view</span> },
              { value: "3d", label: <span className="inline-flex items-center gap-1"><Box aria-hidden className="size-3.5" />3D view</span> },
            ]}
          />
        ) : null}
      </div>
      <QueryState
        query={coverage}
        loadingLabel="Loading the protection map"
        errorTitle="Could not load the protection map"
        what="coverage"
        isEmpty={(c) => c.domains.length === 0}
        empty={<EmptyState icon={<Box />} title="Nothing to map yet" description="Kestiro draws the map after the first scan and when controls are connected." command={routeById("coverage").command} />}
      >
        {(c) => {
          const views = moduleViews(c);
          return (
            <>
              {reason ? (
                <p className="text-body-sm text-text-2" role="note">
                  {reason}
                  {off ? (
                    <>
                      {" "}
                      <Link to="/settings?section=appearance" className="font-semibold text-link underline-offset-2 hover:underline">
                        Change it in Settings
                      </Link>
                    </>
                  ) : null}
                </p>
              ) : null}
              {show3d ? (
                <Stage views={views} coverage={c} quality={quality === "high" ? "high" : "low"} onFallback={(why) => setFailure(`${why} The map shows as a list.`)} />
              ) : (
                <>
                  <p className="text-body font-semibold text-text">{headline(views)}</p>
                  <Card padding="sm">
                    <ProtectionList views={views} />
                  </Card>
                </>
              )}
            </>
          );
        }}
      </QueryState>
    </section>
  );
}

export default ProtectionMap;
