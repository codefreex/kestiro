import * as React from "react";
import { Link, Route, Routes, useNavigate, useParams } from "react-router";
import {
  Banner,
  Button,
  Card,
  Checkbox,
  ConfirmDialog,
  DataTable,
  EmptyState,
  ErrorState,
  Field,
  Input,
  LoadingState,
  PageHeader,
  Select,
  SeverityBadge,
  UsageMeter,
  useMediaQuery,
  useToast,
  type DataTableColumn,
} from "@kestiro/ui";
import { FolderGit2, Radar, SearchX, ShieldAlert, Square } from "lucide-react";
import {
  describeError,
  isApiError,
  pageItems,
  useCancelScan,
  useProjects,
  useScan,
  useScanPlan,
  useScans,
  useStartScan,
  useStatus,
  type Scan,
  type ScanKind,
  type ScanPlan,
  type ScanStep,
  type Severity,
  type StartScanRequest,
} from "../../api";
import { QueryState } from "../../components/States";
import { usePageTitle } from "../../components/usePageTitle";
import { routeById } from "../../app/routeMeta";
import { absoluteTime, count, relativeTime, usd } from "../../lib/format";
import { sound } from "../../lib/sound";
import { plural, scanKindWords, scanStatusWords, scanStopWords, severityWords } from "../../lib/words";
import { Facts, Pill, ProgressBar, Section, useCrumbs } from "../findings/parts";
import { ReproduceSection } from "./Reproduce";
import { ProfilePicker, SaveAsProfile } from "./ProfilePicker";

/** Route module for /scans/*: the list, the launcher at /scans/new and live progress at /scans/:id. */
export default function ScansPage() {
  return (
    <Routes>
      <Route index element={<ScansList />} />
      <Route path="new" element={<ScanLauncher />} />
      <Route path=":id" element={<ScanLive />} />
    </Routes>
  );
}

export const allKinds: ScanKind[] = ["code", "secrets", "deps", "config", "ci", "ai", "mcp"];
/** A check's name; a kind this console does not know yet shows as sent instead of breaking the page. */
const kindLabel = (k: string) => scanKindWords[k as ScanKind]?.label ?? k;
const everyKind = (kinds: string[]) => allKinds.every((k) => kinds.includes(k));
const severities: Severity[] = ["critical", "high", "medium", "low", "info"];
const activeScan = (s: Scan) => s.status === "queued" || s.status === "running";

export function scanPill(s: Scan) {
  const map = { queued: "idle", running: "running", done: "done", partial: "waiting", failed: "failed", cancelled: "stopped" } as const;
  const text = s.status === "running" && s.progress_pct !== undefined ? `Running ${Math.round(s.progress_pct)}%` : scanStatusWords[s.status];
  return <Pill status={map[s.status]}>{text}</Pill>;
}

function totalFound(s: Scan): number | undefined {
  if (!s.counts) return undefined;
  return severities.reduce((n, k) => n + (s.counts?.[k] ?? 0), 0);
}

/* ------------------------------------------------------------------ list */

function ScansList() {
  const route = routeById("scans");
  usePageTitle(route.title);
  const navigate = useNavigate();
  const narrow = useMediaQuery("(max-width: 720px)");
  const q = useScans();
  const rows = pageItems(q.data);
  const columns: DataTableColumn<Scan>[] = [
    {
      id: "started",
      header: "Scan",
      cell: (s) => (
        <Link to={`/scans/${encodeURIComponent(s.id)}`} className="text-text no-underline hover:underline">
          {`Started ${relativeTime(s.started_at ?? s.created_at)}`}
        </Link>
      ),
    },
    { id: "status", header: "Status", width: 160, cell: (s) => scanPill(s) },
    ...(narrow
      ? []
      : ([
          { id: "kinds", header: "Checks", width: 240, cell: (s: Scan) => <span title={s.kinds.map(kindLabel).join(", ")}>{everyKind(s.kinds) ? "Every check" : s.kinds.map(kindLabel).join(", ")}</span> },
          { id: "found", header: "Found", width: 110, align: "right", cell: (s: Scan) => (totalFound(s) === undefined ? "" : count(totalFound(s))) },
          { id: "spent", header: "Model cost", width: 130, align: "right", cell: (s: Scan) => (s.spent_usd === undefined ? "" : usd(s.spent_usd)) },
        ] satisfies DataTableColumn<Scan>[])),
  ];
  return (
    <>
      <PageHeader
        title={route.title}
        description={route.description}
        actions={
          <Button variant="primary" icon={<Radar />} onClick={() => navigate("/scans/new")}>
            New scan
          </Button>
        }
      />
      <QueryState
        query={q}
        loadingLabel="Loading scans"
        errorTitle="Could not load scans"
        loadingVariant="table"
        what="scans"
        isEmpty={(d) => pageItems(d).length === 0}
        empty={<FirstScan />}
      >
        {() => <DataTable aria-label="Scans" rows={rows} columns={columns} getRowId={(s) => s.id} onRowOpen={(s) => navigate(`/scans/${encodeURIComponent(s.id)}`)} />}
      </QueryState>
      {q.hasNextPage ? (
        <div className="mt-3 flex justify-center">
          <Button loading={q.isFetchingNextPage} onClick={() => void q.fetchNextPage()}>
            Load more
          </Button>
        </div>
      ) : null}
    </>
  );
}

/* ------------------------------------------------------------------ launcher */

function useDebounced<T>(value: T, ms: number): T {
  const [v, setV] = React.useState(value);
  React.useEffect(() => {
    const t = window.setTimeout(() => setV(value), ms);
    return () => window.clearTimeout(t);
  }, [value, ms]);
  return v;
}

/** No scans yet: the empty state is the scan launcher itself (redesign spec 5.1). */
function FirstScan() {
  return (
    <section aria-labelledby="first-scan-title" className="flex flex-col gap-4">
      <div className="flex flex-col gap-1">
        <h2 id="first-scan-title" className="text-subheading text-text">
          No scans yet
        </h2>
        <p className="max-w-[640px] text-body-sm text-text-2">
          A scan reads your code, secrets, dependencies and settings, then lists what it finds under Findings. Choose what it checks and how much it may spend, then start the first one below.
        </p>
      </div>
      <ScanLauncherForm />
    </section>
  );
}

function ScanLauncher() {
  usePageTitle("New scan");
  const crumbs = useCrumbs([{ label: "Scans", to: "/scans" }, { label: "New scan" }]);
  return (
    <>
      <PageHeader breadcrumbs={crumbs} title="New scan" description="Choose what to check and how much the scan may spend on AI use. Checks that use no AI cost nothing." />
      <ScanLauncherForm />
    </>
  );
}

/** What to scan, the budget and the cost plan, with the Start button. Used on /scans/new and on an empty Scans page. */
function ScanLauncherForm() {
  const navigate = useNavigate();
  const toast = useToast();
  const status = useStatus();
  const projects = useProjects();
  const start = useStartScan();
  const list = pageItems(projects.data);
  const [projectId, setProjectId] = React.useState<string | undefined>();
  const [kinds, setKinds] = React.useState<ScanKind[]>(allKinds);
  const [budget, setBudget] = React.useState("");
  const [diffBase, setDiffBase] = React.useState("");
  const [reproduce, setReproduce] = React.useState(true);
  const [profile, setProfile] = React.useState("");

  React.useEffect(() => {
    if (projectId || list.length === 0) return;
    const current = status.data?.project?.id;
    setProjectId(current && list.some((p) => p.id === current) ? current : list[0]!.id);
  }, [projectId, list, status.data?.project?.id]);

  const budgetNum = budget.trim() === "" ? undefined : Number(budget);
  const budgetError = budgetNum !== undefined && (!Number.isFinite(budgetNum) || budgetNum < 0) ? "Enter an amount in US dollars, such as 2 or 0.50." : undefined;
  const body: StartScanRequest = React.useMemo(
    () => ({
      ...(profile ? { profile } : { kinds: [...kinds].sort() }),
      ...(budgetNum !== undefined && !budgetError ? { budget_usd: budgetNum } : {}),
      ...(diffBase.trim() ? { diff_base: diffBase.trim() } : {}),
    }),
    [profile, kinds, budgetNum, budgetError, diffBase],
  );
  const nothing = !profile && kinds.length === 0;
  const planBody = useDebounced(body, 350);
  const plan = useScanPlan(projectId, planBody, { enabled: !nothing });

  const toggle = (k: ScanKind, on: boolean) => setKinds((prev) => (on ? [...new Set([...prev, k])] : prev.filter((x) => x !== k)));

  const onStart = async () => {
    if (!projectId || nothing || budgetError) return;
    try {
      const scan = await start.mutateAsync({ projectId, ...body, ...(reproduce ? {} : { verify: false }) });
      sound.play("scan-start", scan.id);
      toast.show({ tone: "success", title: "Started the scan" });
      navigate(`/scans/${encodeURIComponent(scan.id)}`);
    } catch (e) {
      const d = describeError(e);
      toast.show({ tone: "error", title: isApiError(e) && e.kind === "budget" ? "The budget does not allow this scan" : "Could not start the scan", description: d.detail ?? d.title });
    }
  };

  return (
    <QueryState
        query={projects}
        loadingLabel="Loading projects"
        errorTitle="Could not load projects"
        what="projects"
        isEmpty={(d) => pageItems(d).length === 0}
        empty={
          <EmptyState
            icon={<FolderGit2 />}
            title="No project yet"
            description="Kestiro scans a project folder. Set one up in the terminal, in the folder you want to scan."
            command="kestiro init"
          />
        }
      >
        {() => (
          <div className="grid grid-cols-1 gap-4 xl:grid-cols-[minmax(0,1fr)_400px]">
            <div className="flex min-w-0 flex-col gap-4">
              <Section title="What to scan" id="scan-what">
                <Field label="Project">
                  <Select
                    value={projectId ?? null}
                    onValueChange={(v) => {
                      if (!v) return;
                      setProjectId(v);
                      setProfile("");
                    }}
                    options={list.map((p) => ({ value: p.id, label: p.name, description: p.path }))}
                  />
                </Field>
                <ProfilePicker projectId={projectId} value={profile} onChange={setProfile} />
                <fieldset className="flex flex-col gap-2" hidden={!!profile}>
                  <legend className="mb-1 text-label text-text-2">Checks</legend>
                  <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
                    {allKinds.map((k) => (
                      <Checkbox key={k} checked={kinds.includes(k)} onCheckedChange={(c) => toggle(k, c)} label={scanKindWords[k].label} description={scanKindWords[k].description} />
                    ))}
                  </div>
                  {kinds.length === 0 ? <p role="alert" className="text-label text-critical">Choose at least one check.</p> : null}
                  <SaveAsProfile projectId={projectId} checks={[...kinds].sort()} budget={budgetError ? undefined : budgetNum} onSaved={setProfile} />
                </fieldset>
                <Checkbox
                  checked={reproduce}
                  onCheckedChange={setReproduce}
                  label="Reproduce the serious findings"
                  description="After the checks, Kestiro downloads your project's packages from their registries, then writes a test for up to 10 critical and high findings and runs your project with it in an isolated container with the network off. Uses the same budget and needs Docker or Podman."
                />
                <Field label="Only changes since" optional description="A branch, tag or commit. Leave empty to scan everything.">
                  <Input mono value={diffBase} onChange={(e) => setDiffBase(e.target.value)} placeholder="main" spellCheck={false} />
                </Field>
              </Section>
              <Section title="Budget" id="scan-budget">
                <Field
                  label="Most this scan may spend (US dollars)"
                  optional
                  error={budgetError}
                  description={plan.data?.budget_usd !== undefined && budgetNum === undefined ? `Leave empty to use your limit per command, ${usd(plan.data.budget_usd)}.` : "The scan stops when it reaches the budget and keeps what it found."}
                >
                  <Input inputMode="decimal" value={budget} onChange={(e) => setBudget(e.target.value)} leading="$" placeholder={plan.data?.budget_usd !== undefined ? String(plan.data.budget_usd) : ""} />
                </Field>
              </Section>
            </div>
            <div className="flex min-w-0 flex-col gap-4">
              <Section title="Cost plan" id="scan-plan" description="An estimate from the files to read and your model's prices. Nothing runs until you start.">
                {nothing ? (
                  <p className="text-body-sm text-text-2">Choose at least one check to see the plan.</p>
                ) : (
                  <QueryState query={plan} loadingLabel="Working out the cost" errorTitle="Could not work out the cost">
                    {(p) => <PlanView plan={p} />}
                  </QueryState>
                )}
              </Section>
              <Button variant="primary" size="lg" block icon={<Radar />} loading={start.isPending} loadingLabel="Starting…" disabled={!projectId || nothing || !!budgetError} onClick={onStart}>
                Start the scan
              </Button>
              <p className="text-label text-text-2">
                Or from the terminal: <code className="font-mono">kestiro scan .</code>
              </p>
            </div>
          </div>
        )}
      </QueryState>
  );
}

function PlanView({ plan }: { plan: ScanPlan }) {
  const range =
    plan.estimated_usd_low !== undefined && plan.estimated_usd_high !== undefined
      ? plan.estimated_usd_low === plan.estimated_usd_high
        ? usd(plan.estimated_usd_high)
        : `${usd(plan.estimated_usd_low)} to ${usd(plan.estimated_usd_high)}`
      : undefined;
  return (
    <div className="flex flex-col gap-3">
      <ul className="flex flex-col divide-y divide-border-1 text-body-sm" aria-label="Cost per check">
        {plan.kinds.map((k) => (
          <li key={k.kind} className="flex items-baseline justify-between gap-3 py-1.5">
            <span className="min-w-0">
              <span className="text-text">{kindLabel(k.kind)}</span>
              <span className="text-text-2">{` · ${plural(k.files, "file")}`}</span>
              {k.note ? <span className="block text-label text-text-2">{k.note}</span> : null}
            </span>
            <span className="shrink-0 tabular-nums text-text">{!k.uses_model ? "Free, no AI use" : k.estimated_usd !== undefined ? `About ${usd(k.estimated_usd)}` : "Not estimated"}</span>
          </li>
        ))}
      </ul>
      {plan.price_known ? (
        range ? (
          <p className="text-body text-text">
            <span className="text-text-2">Estimated total: </span>
            <span className="font-medium tabular-nums">{range}</span>
          </p>
        ) : null
      ) : (
        <Banner tone="info" title="Kestiro cannot estimate the model cost">
          {`The price of ${plan.model ?? "your model"} is not in Kestiro's price table. The budget still stops the scan when it is reached.`}
        </Banner>
      )}
      <Facts
        items={[
          ["Files to read", count(plan.files_total)],
          plan.model ? ["Model", <span className="font-mono text-[12px] break-all">{plan.model}</span>] : null,
          plan.budget_usd !== undefined ? ["Budget", usd(plan.budget_usd)] : null,
          plan.day_remaining_usd !== undefined ? ["Left today", usd(plan.day_remaining_usd)] : null,
          plan.month_remaining_usd !== undefined ? ["Left this month", usd(plan.month_remaining_usd)] : null,
        ]}
      />
      {plan.within_budget ? (
        <Banner tone="success" title="Fits the budget">
          The estimate is within the budget and what is left today and this month.
        </Banner>
      ) : (
        <Banner tone="warn" title="May not fit the budget">
          The estimate is above the budget or what is left today or this month. The scan stops at the budget and keeps what it found. Raise the budget, or choose fewer checks.
        </Banner>
      )}
    </div>
  );
}

/* ------------------------------------------------------------------ live progress */

const stepPill: Record<ScanStep["status"], { status: "idle" | "running" | "done" | "stopped" | "failed"; text: string }> = {
  queued: { status: "idle", text: "Waiting" },
  running: { status: "running", text: "Running" },
  done: { status: "done", text: "Done" },
  skipped: { status: "stopped", text: "Skipped" },
  failed: { status: "failed", text: "Failed" },
};

function ScanLive() {
  const { id = "" } = useParams();
  const q = useScan(id);
  const crumbs = useCrumbs([{ label: "Scans", to: "/scans" }, { label: "Scan" }]);
  usePageTitle("Scan");
  if (q.isError && isApiError(q.error) && q.error.kind === "not_found") {
    return (
      <>
        <PageHeader title="Scan not found" breadcrumbs={crumbs} />
        <EmptyState icon={<SearchX />} title="There is no scan with this id" action={<Link to="/scans" className="text-body-sm font-medium text-link">Go to Scans</Link>} />
      </>
    );
  }
  return (
    <QueryState query={q} loadingLabel="Loading the scan" errorTitle="Could not load this scan" what="this scan">
      {(s) => <ScanView s={s} crumbs={crumbs} />}
    </QueryState>
  );
}

/** What a scan that just ended says. */
function finishedToast(s: Scan, findings: string): { tone: "error" | "success" | "info"; title: string } {
  if (s.status === "failed") return { tone: "error", title: "The scan failed" };
  if (s.status === "cancelled") return { tone: "info", title: `The scan was canceled: ${findings} so far` };
  if (s.status === "partial") return { tone: "info", title: `The scan stopped early: ${findings} so far` };
  return { tone: "success", title: `Scan finished: ${findings}` };
}

function ScanView({ s, crumbs }: { s: Scan; crumbs: ReturnType<typeof useCrumbs> }) {
  const navigate = useNavigate();
  const toast = useToast();
  const cancel = useCancelScan();
  const [confirm, setConfirm] = React.useState(false);
  const active = activeScan(s);
  const found = totalFound(s);
  // The checks are done; Kestiro is reproducing what they found.
  const reproducing = active && s.verification?.status === "running";

  // One sound and one toast when this scan finishes while the page is open.
  const wasActive = React.useRef(active);
  const canceledHere = React.useRef(false);
  React.useEffect(() => {
    if (wasActive.current && !active) {
      if (s.status === "done" || s.status === "partial") sound.play("mission-complete", `scan-${s.id}`);
      const t = finishedToast(s, plural(found ?? 0, "finding"));
      // Canceling from this page has already said so.
      if (s.status !== "cancelled" || !canceledHere.current) toast.show(t);
    }
    wasActive.current = active;
  }, [active, s.status, s.id, found, toast]);

  return (
    <>
      <PageHeader
        breadcrumbs={crumbs}
        title={`Scan started ${relativeTime(s.started_at ?? s.created_at)}`}
        meta={scanPill(s)}
        description={s.commit ? `Commit ${s.commit.slice(0, 12)}` : undefined}
        actions={
          active ? (
            <Button variant="danger" icon={<Square />} onClick={() => setConfirm(true)}>
              Cancel the scan
            </Button>
          ) : (
            <>
              <Button icon={<Radar />} onClick={() => navigate("/scans/new")}>
                New scan
              </Button>
              <Button variant="primary" icon={<ShieldAlert />} onClick={() => navigate("/findings")}>
                See the findings
              </Button>
            </>
          )
        }
      />
      <p className="sr-only" aria-live="polite">
        {active ? `Scan ${s.progress_pct !== undefined ? `${Math.round(s.progress_pct)}% done` : "running"}` : `Scan ${scanStatusWords[s.status].toLowerCase()}`}
      </p>
      {s.status === "partial" ? (
        <Banner tone="warn" title="The scan stopped early" className="mb-4">
          {`It stopped because ${s.stop_reason ? scanStopWords[s.stop_reason] : "it could not finish"}. What it found so far is kept under Findings.`}
        </Banner>
      ) : null}
      {s.status === "failed" ? <ErrorState inline className="mb-4" title="The scan failed" description={s.stop_reason ? `It stopped because ${scanStopWords[s.stop_reason]}.` : "Run it again. If it keeps failing, run kestiro scan . in the terminal to see the error."} /> : null}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-[minmax(0,1fr)_380px]">
        <div className="flex min-w-0 flex-col gap-4">
          <Section title="Progress" id="scan-progress">
            <ProgressBar value={s.status === "done" || reproducing ? 100 : s.progress_pct} label="Scan progress" />
            <Facts
              items={[
                s.files_total !== undefined ? ["Files", `${count(s.files_done ?? 0)} of ${count(s.files_total)} read`] : null,
                s.coverage_pct !== undefined ? ["Code covered", `${Math.round(s.coverage_pct)}%`] : null,
                s.started_at ? ["Started", absoluteTime(s.started_at)] : null,
                s.finished_at ? ["Finished", absoluteTime(s.finished_at)] : null,
              ]}
            />
            {s.steps && s.steps.length > 0 ? (
              <ul className="flex flex-col divide-y divide-border-1" aria-label="Checks">
                {s.steps.map((st) => (
                  <li key={st.kind} className="flex flex-wrap items-center justify-between gap-2 py-2 text-body-sm">
                    <span className="min-w-0">
                      <span className="text-text">{kindLabel(st.kind)}</span>
                      {st.reason ? <span className="block text-label text-text-2">{st.reason}</span> : null}
                    </span>
                    <span className="flex items-center gap-3">
                      {st.findings !== undefined ? <span className="text-text-2">{plural(st.findings, "finding")}</span> : null}
                      <Pill status={stepPill[st.status].status}>{st.status === "running" && st.progress_pct !== undefined ? `Running ${Math.round(st.progress_pct)}%` : stepPill[st.status].text}</Pill>
                    </span>
                  </li>
                ))}
              </ul>
            ) : active && !reproducing ? (
              <LoadingState loading label="Getting ready" delay={0} />
            ) : null}
          </Section>
          <ReproduceSection s={s} />
        </div>
        <div className="flex min-w-0 flex-col gap-4">
          <Section title="Found so far" id="scan-found">
            {s.counts ? (
              <ul className="flex flex-wrap gap-2" aria-label="Findings by severity">
                {severities.map((k) => (
                  <li key={k}>
                    <SeverityBadge severity={k}>{`${count(s.counts![k])} ${severityWords[k].toLowerCase()}`}</SeverityBadge>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-body-sm text-text-2">Nothing yet.</p>
            )}
          </Section>
          <Card padding="md" className="flex flex-col gap-2">
            {s.budget_usd !== undefined ? (
              <UsageMeter label="Model cost" used={s.spent_usd ?? 0} limit={s.budget_usd} format={(n) => usd(n)} hint="The scan stops when it reaches the budget." />
            ) : (
              <p className="text-body-sm text-text">{`Model cost: ${usd(s.spent_usd ?? 0)}`}</p>
            )}
          </Card>
        </div>
      </div>
      <ConfirmDialog
        open={confirm}
        onOpenChange={setConfirm}
        title="Cancel this scan?"
        description={
          reproducing
            ? "The checks are done, and what they found is kept under Findings. The test that runs now stops, and what is already confirmed stays confirmed."
            : "It stops after the file it is reading. Everything it found so far is kept under Findings."
        }
        undoNote={reproducing ? "You can continue from this page at any time." : "You can start a new scan at any time."}
        confirmLabel="Cancel the scan"
        confirmingLabel="Cancelling…"
        cancelLabel="Keep scanning"
        onConfirm={async () => {
          canceledHere.current = true;
          try {
            await cancel.mutateAsync(s.id);
            toast.show({ title: "Canceled the scan", description: "What it found so far is kept." });
          } catch (e) {
            canceledHere.current = false;
            const d = describeError(e);
            toast.show({ tone: "error", title: "Could not cancel the scan", description: d.detail ?? d.title });
          }
        }}
      />
    </>
  );
}
