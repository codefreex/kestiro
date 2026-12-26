import { Button, EmptyState } from "@kestiro/ui";
import { Inbox } from "lucide-react";
import { pageItems } from "../../api/hooks/paged";
import { QueryState } from "../../components/States";
import { useDisclosureReports, type DisclosureOverview } from "./api";
import { Frame, LinkText, ReportCard } from "./parts";

const waiting = ["ready", "handed", "review"];

/** Everything that waits for a person, what is closest to done first. */
export function Review({ overview }: { overview: DisclosureOverview }) {
  const q = useDisclosureReports({});
  return (
    <Frame section="review" overview={overview}>
      <QueryState
        query={q}
        what="reports"
        loadingLabel="Loading reports"
        errorTitle="Could not load reports"
        isEmpty={(d) => !d.pages.some((p) => p.items.some((r) => waiting.includes(r.state)))}
        empty={
          <EmptyState
            icon={<Inbox />}
            title="Nothing waits for you"
            description="Reports arrive here when research reproduced a flaw and it is not known yet. You read each one before it can be sent."
            action={<LinkText to="/disclosure/research">Start research</LinkText>}
          />
        }
      >
        {(d) => (
          <>
            <ul className="flex flex-col gap-3" aria-label="Reports to read">
              {pageItems(d)
                .filter((r) => waiting.includes(r.state))
                .sort((a, b) => waiting.indexOf(a.state) - waiting.indexOf(b.state) || a.created_at.localeCompare(b.created_at))
                .map((r) => (
                  <ReportCard key={r.id} report={r} />
                ))}
            </ul>
            {q.hasNextPage ? (
              <Button variant="ghost" loading={q.isFetchingNextPage} onClick={() => void q.fetchNextPage()}>
                Show more
              </Button>
            ) : null}
          </>
        )}
      </QueryState>
    </Frame>
  );
}
