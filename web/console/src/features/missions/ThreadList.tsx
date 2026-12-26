import { Link } from "react-router";
import { MessagesSquare, SquarePen } from "lucide-react";
import { buttonVariants, Card, EmptyState, PageHeader, ProofLabel, StatusPill } from "@kestiro/ui";
import { pageItems } from "../../api/hooks/paged";
import { useProjects } from "../../api/hooks/projects";
import { NEW_THREAD_PATH } from "../../app/routeMeta";
import { QueryState } from "../../components/States";
import { usePageTitle } from "../../components/usePageTitle";
import { relativeTime, usd } from "../../lib/format";
import { useMissions } from "./api/hooks";
import type { Mission } from "./api/types";
import { statusPill } from "./statusWords";

function ThreadRow({ m, project }: { m: Mission; project?: string }) {
  const s = statusPill(m.status);
  const fc = m.finding_counts;
  return (
    <li>
      <Link
        to={`/threads/${encodeURIComponent(m.id)}`}
        className="flex flex-col gap-1.5 rounded-panel border border-border-1 bg-card px-3 py-2.5 hover:border-border-3 hover:bg-card-hover focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus sm:flex-row sm:items-center sm:gap-3"
        data-testid="thread-history-row"
      >
        <span className="flex min-w-0 flex-1 flex-col">
          <span className="truncate text-body text-text">{m.title}</span>
          <span className="truncate text-label text-text-3">{[project, "This computer"].filter(Boolean).join(" · ")}</span>
        </span>
        <span className="flex flex-wrap items-center gap-2">
          <StatusPill status={s.status} thinking={s.status === "running"}>
            {s.text}
          </StatusPill>
          {fc.verified > 0 && <ProofLabel proof="verified">{`${fc.verified} confirmed`}</ProofLabel>}
          {fc.likely > 0 && <ProofLabel proof="likely">{`${fc.likely} likely`}</ProofLabel>}
          {fc.lead > 0 && <ProofLabel proof="lead">{`${fc.lead} unconfirmed`}</ProofLabel>}
          <span className="font-mono text-label tabular-nums text-text-2">{usd(m.spending.usd) || "$0.00"}</span>
          <span className="text-label text-text-3">{relativeTime(m.created_at)}</span>
        </span>
      </Link>
    </li>
  );
}

export function ThreadList() {
  usePageTitle("Threads");
  const projects = useProjects();
  const names = new Map(pageItems(projects.data).map((p) => [p.id, p.name]));
  const threads = useMissions();
  return (
    <>
      <PageHeader
        title="Threads"
        description="Conversations with Kestiro about security jobs, with every step, approval and cost."
        actions={
          <Link to={NEW_THREAD_PATH} className={buttonVariants({ variant: "primary" })}>
            <SquarePen aria-hidden className="size-4" />
            New thread
          </Link>
        }
      />
      <QueryState
        query={threads}
        loadingLabel="Loading threads"
        errorTitle="Could not load threads"
        what="threads"
        isEmpty={(d) => d.items.length === 0}
        empty={
          <Card padding="none">
            <EmptyState
              icon={<MessagesSquare />}
              title="No threads yet"
              description="Start a thread with a job in plain words, such as checking one service for injection bugs. Its plan, actions, approvals and cost show up here."
              command='kestiro ask "find auth bugs and reproduce them"'
            />
          </Card>
        }
      >
        {(d) => (
          <ul className="flex max-w-[960px] flex-col gap-2" aria-label="Threads">
            {d.items.map((m) => (
              <ThreadRow key={m.id} m={m} project={names.get(m.project_id)} />
            ))}
          </ul>
        )}
      </QueryState>
    </>
  );
}
