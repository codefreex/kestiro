import { Link } from "react-router";
import { Button, DataTable, EmptyState, SeverityBadge, type DataTableColumn } from "@kestiro/ui";
import { Send } from "lucide-react";
import { pageItems } from "../../api/hooks/paged";
import { QueryState } from "../../components/States";
import { absoluteTime, relativeTime } from "../../lib/format";
import { useDisclosureReports, type DisclosureOverview, type DisclosureReport } from "./api";
import { Frame, whereOf } from "./parts";
import { daysLeft, outcomeWords, platformNames } from "./words";

const deadline = (r: DisclosureReport) => r.clock?.extended_to ?? r.clock?.deadline_at;

function next(r: DisclosureReport): string {
  if (r.publication) return "Published";
  if (r.clock?.fix_at) return "Fixed, may be published";
  const d = deadline(r);
  return d ? daysLeft(d) : "No deadline";
}

const columns: DataTableColumn<DisclosureReport>[] = [
  {
    id: "title",
    header: "Report",
    minWidth: 220,
    sortValue: (r) => r.draft.title,
    cell: (r) => (
      <Link to={`/disclosure/reports/${encodeURIComponent(r.id)}`} state={{ from: "/disclosure/tracker" }} className="font-medium text-text hover:text-link">
        {r.draft.title}
      </Link>
    ),
  },
  { id: "where", header: "Project", cell: whereOf, sortValue: whereOf, hideBelow: "md" },
  { id: "severity", header: "Severity", width: 110, cell: (r) => <SeverityBadge severity={r.severity} />, hideBelow: "md" },
  { id: "to", header: "Sent to", cell: (r) => platformNames[r.platform], sortValue: (r) => platformNames[r.platform], hideBelow: "lg" },
  { id: "sent", header: "Sent", width: 120, cell: (r) => (r.sent ? <span title={absoluteTime(r.sent.at)}>{relativeTime(r.sent.at)}</span> : ""), sortValue: (r) => r.sent?.at, hideBelow: "sm" },
  {
    id: "answer",
    header: "Answer",
    width: 130,
    cell: (r) => (r.outcome ? (outcomeWords[r.outcome]?.label ?? r.outcome) : r.clock?.replied_at ? "Replied" : "Waiting"),
    sortValue: (r) => r.outcome ?? "",
  },
  { id: "deadline", header: "Next", width: 170, cell: next, sortValue: deadline, hideBelow: "sm" },
];

const out = (r: DisclosureReport) => !!r.sent && (r.state === "sent" || r.state === "closed");

/** Every report that went out, and what happened to it. */
export function Tracker({ overview }: { overview: DisclosureOverview }) {
  const q = useDisclosureReports({});
  return (
    <Frame section="tracker" overview={overview}>
      <QueryState
        query={q}
        what="reports"
        loadingVariant="table"
        loadingLabel="Loading reports"
        errorTitle="Could not load reports"
        isEmpty={(d) => !pageItems(d).some(out)}
        empty={<EmptyState icon={<Send />} title="Nothing sent yet" description="Reports you send show up here with their answer and the day the flaw may become public." />}
      >
        {(d) => <DataTable aria-label="Sent reports" rows={pageItems(d).filter(out)} columns={columns} getRowId={(r) => r.id} />}
      </QueryState>
      {q.hasNextPage ? (
        <Button variant="ghost" loading={q.isFetchingNextPage} onClick={() => void q.fetchNextPage()}>
          Show more
        </Button>
      ) : null}
    </Frame>
  );
}
