import { Link, useParams } from "react-router";
import { EmptyState, PageHeader } from "@kestiro/ui";
import { SearchX } from "lucide-react";
import { isApiError, useFinding } from "../../api";
import { QueryState } from "../../components/States";
import { usePageTitle } from "../../components/usePageTitle";
import { useCrumbs } from "./parts";
import { findingTitle } from "../../lib/findingTitle";
import { FindingBody } from "./detail/FindingBody";

// The pieces below moved to ./detail/sections (shared with the side pane); kept here for imports.
export { History, actorName, eventText } from "./detail/sections";

/** /findings/:id: one finding on its own page. The content is FindingBody, shared with the side pane. */
export default function FindingDetail() {
  const { id = "" } = useParams();
  const q = useFinding(id);
  const crumbs = useCrumbs([{ label: "Findings", to: "/findings" }, { label: q.data?.id ?? "Finding" }]);
  usePageTitle(q.data ? `${q.data.id} · ${findingTitle(q.data.title, q.data.rule_id)}` : "Finding");

  if (q.isError && isApiError(q.error) && q.error.kind === "not_found") {
    return (
      <>
        <PageHeader title="Finding not found" breadcrumbs={crumbs} />
        <EmptyState
          icon={<SearchX />}
          title="There is no finding with this id"
          description="It may belong to another project, or the link is wrong. The findings list shows everything in this project."
          action={
            <Link to="/findings" className="text-body-sm font-medium text-link">
              Go to Findings
            </Link>
          }
          command="kestiro findings list"
        />
      </>
    );
  }

  return (
    <QueryState query={q} loadingLabel="Loading the finding" errorTitle="Could not load this finding" what="this finding">
      {(f) => <FindingBody key={f.uid} f={f} layout="page" crumbs={crumbs} />}
    </QueryState>
  );
}
