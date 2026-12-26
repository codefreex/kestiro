import * as React from "react";
import { Link, useNavigate } from "react-router";
import { Button, DataTable, EmptyState, PageHeader, Select, useMediaQuery, type DataTableColumn } from "@kestiro/ui";
import { ExternalLink, Wrench } from "lucide-react";
import { pageItems, useFixes, useStatus, type FixStatus, type FixSummary } from "../../api";
import { QueryState } from "../../components/States";
import { usePageTitle } from "../../components/usePageTitle";
import { routeById } from "../../app/routeMeta";
import { absoluteTime, relativeTime } from "../../lib/format";
import { fixStatusWords } from "../../lib/words";
import { Pill } from "../findings/parts";
import { DeployCheckDialog } from "./DeployCheckDialog";
import { FixRulesDialog } from "./FixRulesDialog";
import { fixPill, fixStatusText } from "./fixWords";
import { ProductionBadge } from "./PullState";

const ALL = "all";

export default function FixesList() {
  const route = routeById("fixes");
  usePageTitle(route.title);
  const navigate = useNavigate();
  const narrow = useMediaQuery("(max-width: 720px)");
  const [status, setStatus] = React.useState<FixStatus | typeof ALL>(ALL);
  const q = useFixes(status === ALL ? {} : { status });
  const rows = pageItems(q.data);
  const project = useStatus().data?.project;
  const [dialog, setDialog] = React.useState<"rules" | "deploy">();

  const columns: DataTableColumn<FixSummary>[] = [
    {
      id: "finding",
      header: "Finding",
      cell: (r) => (
        <Link to={`/fixes/${encodeURIComponent(r.id)}`} className="text-text no-underline hover:underline" title={r.finding_title}>
          <span className="mr-1.5 font-mono text-[12px] text-text-2">{r.finding_id}</span>
          {r.finding_title ?? "Fix"}
          {r.package ? <span className="ml-1.5 text-text-2">{r.package}</span> : null}
        </Link>
      ),
    },
    { id: "status", header: "Status", width: 200, cell: (r) => <Pill status={fixPill[r.status]}>{fixStatusText(r)}</Pill> },
    ...(narrow
      ? []
      : ([
          {
            id: "pr",
            header: "Pull request",
            width: 150,
            cell: (r: FixSummary) =>
              r.pr ? (
                <a href={r.pr.url} target="_blank" rel="noreferrer noopener" className="inline-flex items-center gap-1 text-link">
                  {`#${r.pr.number}`}
                  <ExternalLink aria-hidden className="size-3.5" />
                  <span className="sr-only">(opens in a new tab)</span>
                </a>
              ) : (
                <span className="text-text-2">None yet</span>
              ),
          },
          {
            id: "production",
            header: "After the deploy",
            width: 190,
            cell: (r: FixSummary) => (r.production ? <ProductionBadge p={r.production} /> : <span className="text-text-2">Not checked</span>),
          },
          {
            id: "created",
            header: "Started",
            width: 130,
            cell: (r: FixSummary) => (
              <time dateTime={r.created_at} title={absoluteTime(r.created_at)}>
                {relativeTime(r.created_at)}
              </time>
            ),
          },
        ] satisfies DataTableColumn<FixSummary>[])),
  ];

  return (
    <>
      <PageHeader
        title={route.title}
        description={route.description}
        actions={
          <>
            {project ? (
              <>
                <Button size="sm" onClick={() => setDialog("rules")}>
                  Rules for fixes
                </Button>
                <Button size="sm" onClick={() => setDialog("deploy")}>
                  Check a deploy
                </Button>
              </>
            ) : null}
            <div className="w-52">
              <Select
                aria-label="Show fixes with status"
                size="sm"
                value={status}
                onValueChange={(v) => v && setStatus(v as FixStatus | typeof ALL)}
                options={[{ value: ALL, label: "All statuses" }, ...(Object.keys(fixStatusWords) as FixStatus[]).map((s) => ({ value: s, label: fixStatusWords[s] }))]}
              />
            </div>
          </>
        }
      />
      <QueryState
        query={q}
        loadingLabel="Loading fixes"
        errorTitle="Could not load fixes"
        loadingVariant="table"
        what="fixes"
        isEmpty={(d) => pageItems(d).length === 0}
        empty={
          status !== ALL ? (
            <EmptyState icon={<Wrench />} title={`No fixes with the status “${fixStatusWords[status]}”`} action={<Button onClick={() => setStatus(ALL)}>Show all fixes</Button>} />
          ) : (
            <EmptyState
              icon={<Wrench />}
              title="No fixes yet"
              description="Open a finding and choose Fix. Kestiro writes candidates, runs your tests on each and replays the proof against them."
              action={<Button onClick={() => navigate("/findings")}>Go to Findings</Button>}
              command={route.command}
            />
          )
        }
      >
        {() => (
          <DataTable
            aria-label="Fixes"
            rows={rows}
            columns={columns}
            getRowId={(r) => r.id}
            onRowOpen={(r) => navigate(`/fixes/${encodeURIComponent(r.id)}`)}
          />
        )}
      </QueryState>
      {q.hasNextPage ? (
        <div className="mt-3 flex justify-center">
          <Button loading={q.isFetchingNextPage} onClick={() => void q.fetchNextPage()}>
            Load more
          </Button>
        </div>
      ) : null}
      {project ? (
        <>
          <FixRulesDialog projectId={project.id} projectName={project.name} open={dialog === "rules"} onOpenChange={(o) => setDialog(o ? "rules" : undefined)} />
          <DeployCheckDialog projectId={project.id} open={dialog === "deploy"} onOpenChange={(o) => setDialog(o ? "deploy" : undefined)} />
        </>
      ) : null}
    </>
  );
}
