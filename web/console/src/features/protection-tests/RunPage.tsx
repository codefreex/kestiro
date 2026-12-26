import { Link, useParams } from "react-router";
import { Badge, Banner, Card, EmptyState, PageHeader, cn } from "@kestiro/ui";
import { Hourglass } from "lucide-react";
import { QueryState } from "../../components/States";
import { usePageTitle } from "../../components/usePageTitle";
import { absoluteTime } from "../../lib/format";
import { BackLink, Detail, Details } from "../protect/parts";
import { useProtectionTestRun, type ProtectionTestResult, type ProtectionTestRun } from "./api";
import { AreaIcon, outcomeTone, RunSummary, Techniques } from "./parts";

/** /protection-tests/:id: one run, live while it goes on. */
export function RunPage() {
  const { runId = "" } = useParams();
  const q = useProtectionTestRun(runId);
  const title = q.data ? `Protection tests, ${absoluteTime(q.data.started_at)}` : "Protection tests";
  usePageTitle(title);
  return (
    <div className="flex flex-col gap-6">
      <BackLink to="/protection-tests">Back to protection tests</BackLink>
      <PageHeader title={title} description={q.data ? `Started by ${q.data.started_by} on ${q.data.computer}.` : undefined} />
      <QueryState query={q} loadingLabel="Loading the run" errorTitle="Could not load the run" what="this run">
        {(r) => <RunBody run={r} />}
      </QueryState>
    </div>
  );
}

function RunBody({ run }: { run: ProtectionTestRun }) {
  const running = run.state === "running";
  return (
    <>
      <div className="flex flex-wrap items-center gap-3" role="status">
        <RunSummary run={run} />
        <p className="text-body-sm text-text-2">
          {running ? `${run.results.length} done so far. Stop agents ends the run and removes what the tests made.` : run.note}
        </p>
      </div>
      <Track run={run} />
      {run.results.length === 0 ? (
        <Card>
          <EmptyState level={3} icon={<Hourglass />} title="The first test is running" description="Results appear here one by one." />
        </Card>
      ) : (
        <Card padding="none">
          <ol aria-label="Results">
            {sorted(run.results, running).map((r) => (
              <ResultRow key={r.id} result={r} />
            ))}
          </ol>
        </Card>
      )}
      {run.signed_ref ? (
        <Details>
          <Detail term="Signed result">
            <span className="font-mono text-label break-all">{run.signed_ref}</span>
          </Detail>
          {run.signed_by ? (
            <Detail term="Signing key">
              <span className="font-mono text-label break-all">{run.signed_by}</span>
            </Detail>
          ) : null}
        </Details>
      ) : running ? null : (
        <Banner tone="warn">This result is not signed.</Banner>
      )}
    </>
  );
}

/** What needs a look comes first once the run is over; while it goes on the order stays. */
function sorted(rs: ProtectionTestResult[], running: boolean): ProtectionTestResult[] {
  if (running) return rs;
  const rank = (r: ProtectionTestResult) => (!r.counts ? 2 : r.good ? 1 : 0);
  return [...rs].sort((a, b) => rank(a) - rank(b));
}

interface Stop {
  area: string;
  name: string;
  good: number;
  bad: number;
  last: boolean;
}

/** The layers in the order the tests reach them. The line fills as results come in, and the layer under test pulses. */
function Track({ run }: { run: ProtectionTestRun }) {
  const running = run.state === "running";
  const stops: Stop[] = [];
  for (const r of run.results) {
    if (!r.counts) continue;
    let s = stops.find((x) => x.area === r.expected_layer);
    if (!s) {
      s = { area: r.expected_layer, name: r.expected_layer_name, good: 0, bad: 0, last: false };
      stops.push(s);
    }
    if (r.good) s.good++;
    else s.bad++;
  }
  if (!stops.length) return null;
  stops[stops.length - 1]!.last = running;
  return (
    <ol aria-label="Layers tested" className="grid grid-cols-[repeat(auto-fit,minmax(148px,1fr))] gap-x-2 gap-y-4">
      {stops.map((s) => (
        <li key={s.area} className="flex min-w-0 animate-k-in flex-col gap-2 motion-reduce:animate-none">
          <span aria-hidden className="relative flex items-center">
            <span className={cn("relative flex size-9 shrink-0 items-center justify-center rounded-pill border", s.bad ? "border-critical bg-critical-bg" : "border-success bg-success-bg")}>
              {s.last ? <span className="absolute inset-0 animate-k-ring rounded-pill border border-verified motion-reduce:animate-none" /> : null}
              <AreaIcon area={s.area} className="mt-0 bg-transparent text-text" />
            </span>
            <span className="relative ml-2 h-px flex-1 overflow-hidden bg-border-2">
              <span className={cn("absolute inset-0 origin-left transition-transform duration-500 motion-reduce:transition-none", s.bad ? "bg-critical" : "bg-success", s.last && "scale-x-50")} />
            </span>
          </span>
          <span className="min-w-0">
            <span className="block text-label font-semibold break-words text-text">{s.name}</span>
            <span className="block text-label font-normal text-text-2">{s.bad ? `${s.bad} of ${s.good + s.bad} to look at` : `${s.good} of ${s.good} good`}</span>
          </span>
        </li>
      ))}
    </ol>
  );
}

const seconds = (ms: number) => (ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(1)} s`);

function ResultRow({ result: r }: { result: ProtectionTestResult }) {
  const elsewhere = r.observed_layer_name && r.observed_layer !== r.expected_layer;
  return (
    <li className="flex animate-k-in items-start gap-3 border-b border-border-1 px-4 py-3 last:border-b-0 motion-reduce:animate-none">
      <AreaIcon area={r.expected_layer} />
      <div className="flex min-w-0 flex-1 flex-col gap-1">
        <div className="flex flex-wrap items-center gap-2">
          <h2 className="text-body-sm font-semibold text-text">{r.title}</h2>
          <Badge tone={outcomeTone(r.result, r.good, r.counts)}>{r.result_label}</Badge>
        </div>
        <p className="text-body-sm break-words text-text-2">{r.why}</p>
        {r.fix ? <p className="text-body-sm break-words text-text">{r.fix}</p> : null}
        {r.left_behind ? <Banner tone="warn" title="Something was left behind">{r.left_behind}</Banner> : null}
        <p className="text-label font-normal break-words text-text-2">
          {r.expected_layer_name}
          {elsewhere ? `, seen by ${r.observed_layer_name}` : ""}
          {r.target ? ` · ${r.target}` : ""}
          {r.noticed_ms !== undefined ? ` · noticed after ${seconds(r.noticed_ms)}` : ""}
        </p>
        {r.finding ? (
          <Link className="w-fit text-label font-semibold text-link underline-offset-2 hover:underline" to={`/findings/${encodeURIComponent(r.finding)}`}>
            Open the finding
          </Link>
        ) : null}
        <Techniques items={r.techniques} />
      </div>
    </li>
  );
}
