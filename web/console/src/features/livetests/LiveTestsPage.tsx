import * as React from "react";
import { Link, Route, Routes, useParams, useSearchParams } from "react-router";
import {
  Badge,
  Button,
  ConfirmDialog,
  DataTable,
  EmptyState,
  PageHeader,
  SeverityBadge,
  Tabs,
  useToast,
  type DataTableColumn,
} from "@kestiro/ui";
import { Crosshair, Network, RefreshCw, RotateCw, SearchX } from "lucide-react";
import { describeError } from "../../api";
import { QueryState } from "../../components/States";
import { usePageTitle } from "../../components/usePageTitle";
import { routeById } from "../../app/routeMeta";
import { absoluteTime, relativeTime } from "../../lib/format";
import { Facts, Pill, ProofBadge, Section, useCrumbs } from "../findings/parts";
import { ProofPlayer } from "./ProofPlayer";
import {
  modeWords,
  proofStatusWords,
  useAttackMap,
  useDeployHook,
  usePentestRun,
  usePentestRuns,
  useRetestFinding,
  type AttackMap,
  type AttackMapEndpoint,
  type PentestRun,
  type PentestRunSummary,
  type ProofStatus,
} from "./api";

/** pathOf returns the path of a finding URL for the deploy hook's changed-endpoint list. */
function pathOf(u: string): string {
  try {
    return new URL(u).pathname;
  } catch {
    return "";
  }
}

/** Route module for /live-tests/*: the run list, and one run at /live-tests/:run. */
export default function LiveTestsPage() {
  return (
    <Routes>
      <Route index element={<RunList />} />
      <Route path=":run" element={<RunDetail />} />
    </Routes>
  );
}

function proofPill(p: ProofStatus) {
  if (p === "valid") return <Pill status="done">Signed proof</Pill>;
  if (p === "invalid") return <Pill status="failed">Proof broke</Pill>;
  return <Pill status="running" outlined>No proof</Pill>;
}

function RunList() {
  const meta = routeById("live-tests");
  usePageTitle(meta.title);
  const runs = usePentestRuns();

  const columns: DataTableColumn<PentestRunSummary>[] = [
    {
      id: "target",
      header: "Target",
      cell: (r) => (
        <Link to={r.run} className="font-medium text-text hover:text-link">
          {r.target}
        </Link>
      ),
      sortValue: (r) => r.target,
    },
    {
      id: "environment",
      header: "Where",
      cell: (r) => <Badge>{r.environment}</Badge>,
      hideBelow: "sm",
    },
    {
      id: "mode",
      header: "Mode",
      cell: (r) => <span className="text-text-2">{modeWords[r.mode].label}</span>,
      hideBelow: "md",
    },
    {
      id: "issues",
      header: "Findings",
      align: "right",
      cell: (r) => r.issues,
      sortValue: (r) => r.issues,
    },
    {
      id: "proof",
      header: "Proof",
      cell: (r) => proofPill(r.proof),
      hideBelow: "md",
    },
    {
      id: "started",
      header: "Started",
      cell: (r) => <span title={absoluteTime(r.started_at)}>{relativeTime(r.started_at)}</span>,
      sortValue: (r) => r.started_at,
      hideBelow: "sm",
    },
  ];

  return (
    <div className="space-y-6">
      <PageHeader title={meta.title} description={meta.description} breadcrumbs={useCrumbs([{ label: meta.title }])} />
      <QueryState
        query={runs}
        what="live tests"
        loadingLabel="Loading live tests…"
        errorTitle="Could not load live tests"
        isEmpty={(d) => d.pages.every((p) => p.items.length === 0)}
        empty={
          <EmptyState
            icon={<Crosshair />}
            title="No live tests yet"
            description="Test a verified web app or API for real attacks. Run kestiro pentest run --deep against a target you registered."
          />
        }
      >
        {(data) => (
          <DataTable
            aria-label="Live tests"
            rows={data.pages.flatMap((p) => p.items)}
            columns={columns}
            getRowId={(r) => r.run}
          />
        )}
      </QueryState>
    </div>
  );
}

function RunDetail() {
  const { run = "" } = useParams();
  const query = usePentestRun(run);
  usePageTitle("Live test");
  return (
    <QueryState query={query} what="this live test" loadingLabel="Loading the test…" errorTitle="Could not load this live test">
      {(data) => <RunView run={run} data={data} />}
    </QueryState>
  );
}

type TabValue = "findings" | "map" | "run";

export function RunView({ run, data }: { run: string; data: PentestRun }) {
  const [params, setParams] = useSearchParams();
  const ruleId = params.get("rule_id") ?? undefined;
  const tab = (params.get("tab") as TabValue) ?? "findings";
  const map = useAttackMap(run);

  const setTab = (t: TabValue) => {
    const next = new URLSearchParams(params);
    next.set("tab", t);
    next.delete("rule_id");
    setParams(next, { replace: true });
  };
  const openProof = (rule: string) => {
    const next = new URLSearchParams(params);
    next.set("tab", "findings");
    next.set("rule_id", rule);
    setParams(next);
  };

  const crumbs = useCrumbs([{ label: "Live tests", to: "/live-tests" }, { label: data.target }]);
  const ran = data.checks.filter((c) => c.ran).length;
  const changedPaths = React.useMemo(
    () => Array.from(new Set(data.results.map((r) => pathOf(r.url)).filter((p) => p !== ""))),
    [data.results],
  );

  return (
    <div className="space-y-6">
      <PageHeader
        title={data.target}
        description={`${data.requests} requests, ${ran} checks run`}
        breadcrumbs={crumbs}
        actions={<ReRunButton data={data} changedPaths={changedPaths} />}
        meta={
          <div className="flex items-center gap-2">
            <Badge>{data.environment}</Badge>
            <Badge title={modeWords[data.mode].description}>{modeWords[data.mode].label}</Badge>
            {proofPill(data.proof)}
          </div>
        }
      />
      <Facts
        items={[
          ["Started", absoluteTime(data.started_at)],
          data.finished_at ? ["Finished", absoluteTime(data.finished_at)] : null,
          ["Proof", proofStatusWords[data.proof]],
          data.non_destructive_only ? ["Scope", "Read-only (production)"] : null,
          data.partial ? ["Note", "Stopped early"] : null,
        ]}
      />
      <Tabs
        aria-label="This live test"
        value={tab}
        onValueChange={(v) => setTab(v as TabValue)}
        items={[
          { value: "findings", label: "Findings", count: data.results.length },
          { value: "map", label: "Attack map", count: map.data?.discovered },
          { value: "run", label: "Checks", count: data.checks.length },
        ]}
      />
      {tab === "findings" && <Findings run={run} data={data} ruleId={ruleId} onOpenProof={openProof} />}
      {tab === "map" && <AttackMapView query={map} />}
      {tab === "run" && <Checks data={data} />}
    </div>
  );
}

/**
 * ReRunButton re-tests the target's changed endpoints (CMP-028 deploy trigger, run by a person
 * from the console). On a production target it asks the person to confirm they own it first; the
 * server re-checks the scope and runs read-only there regardless.
 */
function ReRunButton({ data, changedPaths }: { data: PentestRun; changedPaths: string[] }) {
  const deploy = useDeployHook();
  const toast = useToast();
  const [confirm, setConfirm] = React.useState(false);
  const prod = data.environment === "production";
  const start = async (ownProd: boolean) => {
    try {
      await deploy.mutateAsync({
        target: data.target,
        environment: data.environment,
        changed_endpoints: changedPaths.length > 0 ? changedPaths : undefined,
        i_own_this_production_system: ownProd || undefined,
      });
      toast.show({
        tone: "success",
        title: "Re-test started",
        description:
          changedPaths.length > 0
            ? `Testing ${changedPaths.length} changed ${changedPaths.length === 1 ? "endpoint" : "endpoints"} again.`
            : "Testing this target again.",
      });
    } catch (e) {
      const d = describeError(e);
      toast.show({ tone: "error", title: "Could not start the re-test", description: d.detail ?? d.title });
    }
  };
  return (
    <>
      <Button
        size="sm"
        variant="secondary"
        icon={<RefreshCw />}
        loading={deploy.isPending}
        loadingLabel="Starting…"
        onClick={() => (prod ? setConfirm(true) : void start(false))}
      >
        Re-test changed endpoints
      </Button>
      <ConfirmDialog
        open={confirm}
        onOpenChange={setConfirm}
        tone="primary"
        title="Re-test a production system?"
        description="This runs the read-only checks again on the changed endpoints of a production target you registered. No data is changed, and the scope rules still apply."
        confirmLabel="I own this system, re-test"
        onConfirm={() => {
          setConfirm(false);
          void start(true);
        }}
      />
    </>
  );
}

function Findings({
  run,
  data,
  ruleId,
  onOpenProof,
}: {
  run: string;
  data: PentestRun;
  ruleId?: string;
  onOpenProof: (rule: string) => void;
}) {
  const retest = useRetestFinding(run);
  const toast = useToast();
  const onRetest = async (rule: string) => {
    try {
      await retest.mutateAsync({ rule_id: rule });
      toast.show({ tone: "success", title: "Re-test started", description: "Checking this one finding again on the target." });
    } catch (e) {
      const d = describeError(e);
      toast.show({ tone: "error", title: "Could not start the re-test", description: d.detail ?? d.title });
    }
  };
  if (data.results.length === 0) {
    return (
      <Section title="Findings">
        <EmptyState icon={<SearchX />} title="Nothing found" description="This target passed every check that ran." />
      </Section>
    );
  }
  return (
    <div className="space-y-4">
      <ul className="space-y-3" aria-label="Findings">
        {data.results.map((r) => {
          const open = r.rule_id === ruleId;
          const retesting = retest.isPending && retest.variables?.rule_id === r.rule_id;
          return (
            <li key={r.rule_id} className="rounded-lg border border-border-1 bg-card p-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <SeverityBadge severity={r.severity} />
                  <span className="font-medium text-text">{r.title}</span>
                  <ProofBadge label={r.label} />
                </div>
                <div className="flex items-center gap-3">
                  <Button
                    size="sm"
                    variant="ghost"
                    icon={<RotateCw />}
                    loading={retesting}
                    loadingLabel="Re-testing…"
                    onClick={() => void onRetest(r.rule_id)}
                  >
                    Re-test
                  </Button>
                  <button
                    type="button"
                    className="text-sm text-link hover:underline"
                    aria-expanded={open}
                    onClick={() => (open ? onOpenProof("") : onOpenProof(r.rule_id))}
                  >
                    {open ? "Hide proof" : "Play proof"}
                  </button>
                </div>
              </div>
              <Facts
                className="mt-3"
                items={[
                  ["Where", <span className="font-mono text-xs break-all">{r.url}</span>],
                  r.locator ? ["Parameter", r.locator] : null,
                  r.cwe ? ["Weakness", r.cwe] : null,
                  r.detail ? ["Detail", r.detail] : null,
                  r.remediation ? ["Fix", r.remediation] : null,
                ]}
              />
              {open && <ProofPlayer run={run} ruleId={r.rule_id} />}
            </li>
          );
        })}
      </ul>
    </div>
  );
}

function sevRank(s?: string): number {
  return { critical: 5, high: 4, medium: 3, low: 2, info: 1 }[s ?? ""] ?? 0;
}

function AttackMapView({ query }: { query: ReturnType<typeof useAttackMap> }) {
  return (
    <QueryState query={query} what="the attack map" loadingLabel="Loading the map…" errorTitle="Could not load the attack map">
      {(map: AttackMap) => {
        if (map.endpoints.length === 0) {
          return (
            <Section title="Attack map">
              <EmptyState icon={<Network />} title="No endpoints discovered" description="Nothing was reachable in scope." />
            </Section>
          );
        }
        const columns: DataTableColumn<AttackMapEndpoint>[] = [
          { id: "method", header: "Method", cell: (e) => <span className="font-mono text-xs">{e.method}</span>, width: 80 },
          {
            id: "path",
            header: "Endpoint",
            mono: true,
            cell: (e) => (
              <span className="font-mono text-xs break-all">
                {e.path}
                {e.params && e.params.length > 0 ? <span className="text-text-2"> ?{e.params.join("&")}</span> : null}
              </span>
            ),
            sortValue: (e) => e.path,
          },
          { id: "auth", header: "Auth", cell: (e) => <span className="text-text-2">{e.auth || "-"}</span>, hideBelow: "md" },
          {
            id: "tested",
            header: "Tested",
            cell: (e) => (e.tested ? <Pill status="done">Tested</Pill> : <Pill status="running" outlined>Skipped</Pill>),
            hideBelow: "sm",
          },
          {
            id: "findings",
            header: "Findings",
            align: "right",
            cell: (e) =>
              e.findings > 0 ? (
                <span className="inline-flex items-center gap-1">
                  {e.top_severity ? <SeverityBadge severity={e.top_severity}>{e.findings}</SeverityBadge> : e.findings}
                </span>
              ) : (
                <span className="text-text-2">0</span>
              ),
            sortValue: (e) => e.findings * 10 + sevRank(e.top_severity),
          },
        ];
        return (
          <div className="space-y-4">
            <Facts
              items={[
                ["Hosts", map.hosts.join(", ") || "-"],
                ["Discovered", String(map.discovered)],
                ["Tested", String(map.tested)],
                ["With findings", String(map.findings)],
              ]}
            />
            <DataTable aria-label="Attack map" rows={map.endpoints} columns={columns} getRowId={(e) => `${e.method} ${e.path}`} />
          </div>
        );
      }}
    </QueryState>
  );
}

function Checks({ data }: { data: PentestRun }) {
  return (
    <Section title="Checks">
      <ul className="divide-y divide-border-1" aria-label="Checks">
        {data.checks.map((c) => (
          <li key={c.check} className="flex items-center justify-between gap-3 py-2">
            <span className="text-text">{c.title ?? c.check}</span>
            {c.ran ? <Pill status="done">Ran</Pill> : <Pill status="running" outlined>{c.note || "Skipped"}</Pill>}
          </li>
        ))}
      </ul>
    </Section>
  );
}
