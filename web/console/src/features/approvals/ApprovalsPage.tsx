import { Link, Route, Routes, useParams, useSearchParams } from "react-router";
import { Button, Card, EmptyState, GlyphAllClear, PageHeader, Tabs } from "@kestiro/ui";
import { History } from "lucide-react";
import { pageItems, useApproval, useApprovals, type Approval } from "../../api";
import { routeById } from "../../app/routeMeta";
import { QueryState } from "../../components/States";
import { usePageTitle } from "../../components/usePageTitle";
import { absoluteTime } from "../../lib/format";
import { plural } from "../../lib/words";
import { environmentLabels } from "../../lib/automation";
import { BackLink, Detail, Details, RedactedJson } from "../protect/parts";
import { actorName, approvalStateWords, subjectHref } from "../protect/words";
import { ApprovalItem, DecidedRow } from "./ApprovalItem";
import { WhoWasTold } from "./WhoWasTold";

/**
 * /approvals: actions waiting for a person, soonest deadline first, and what was decided.
 * Also the installable phone view (UI-016): one column, big buttons, works at 390 px.
 */
export default function ApprovalsPage() {
  return (
    <Routes>
      <Route index element={<ApprovalsList />} />
      <Route path=":id" element={<ApprovalDetail />} />
    </Routes>
  );
}

function WaitingEmpty() {
  return (
    <EmptyState
      glyph={<GlyphAllClear />}
      title="Nothing is waiting for you"
      description="When an agent or Kestiro wants to do something above the automation level allowed, it waits here for a person. Anything not decided in time is denied."
      command="kestiro guard approvals"
    />
  );
}

function Waiting() {
  const q = useApprovals({ state: "pending" });
  const items = q.data ? pageItems(q.data) : undefined;
  return (
    <section aria-labelledby="waiting-title" className="flex flex-col gap-3">
      <h2 id="waiting-title" className="sr-only">
        Waiting for you
      </h2>
      <QueryState
        query={{ ...q, data: items }}
        loadingLabel="Loading approvals"
        errorTitle="Could not load approvals"
        what="approvals"
        isEmpty={(xs) => xs.length === 0}
        empty={<WaitingEmpty />}
      >
        {(xs) => (
          <>
            <p className="text-body-sm text-text-2" aria-live="polite">
              {plural(xs.length, "approval")} waiting. The one that times out first is at the top.
            </p>
            <ul className="flex flex-col gap-3" aria-label="Approvals waiting">
              {xs.map((a) => (
                <li key={a.id}>
                  <ApprovalItem approval={a} />
                </li>
              ))}
            </ul>
            {q.hasNextPage ? (
              <Button className="self-start" loading={q.isFetchingNextPage} onClick={() => void q.fetchNextPage()}>
                Show more
              </Button>
            ) : null}
          </>
        )}
      </QueryState>
    </section>
  );
}

function Decided() {
  const q = useApprovals({ state: "decided" });
  const items = q.data ? pageItems(q.data) : undefined;
  return (
    <section aria-labelledby="decided-title" className="flex flex-col gap-3">
      <h2 id="decided-title" className="sr-only">
        Decided
      </h2>
      <QueryState
        query={{ ...q, data: items }}
        loadingLabel="Loading decided approvals"
        errorTitle="Could not load decided approvals"
        what="approvals"
        isEmpty={(xs) => xs.length === 0}
        empty={<EmptyState icon={<History />} title="No decisions yet" description="Approvals you and others decide, and the ones denied on timeout, are listed here with who decided and why." />}
      >
        {(xs) => (
          <Card padding="sm">
            <ul aria-label="Decided approvals">
              {xs.map((a) => (
                <DecidedRow key={a.id} approval={a} />
              ))}
            </ul>
            {q.hasNextPage ? (
              <Button variant="ghost" className="mt-2" loading={q.isFetchingNextPage} onClick={() => void q.fetchNextPage()}>
                Show more
              </Button>
            ) : null}
          </Card>
        )}
      </QueryState>
    </section>
  );
}

function ApprovalsList() {
  const meta = routeById("approvals");
  usePageTitle(meta.title);
  const [params, setParams] = useSearchParams();
  const tab = params.get("show") === "decided" ? "decided" : "waiting";
  return (
    <div className="flex w-full max-w-[760px] flex-col gap-4">
      <PageHeader title={meta.title} description={meta.description} />
      <Tabs listClassName="overflow-x-auto overflow-y-hidden"
        aria-label="Approvals"
        value={tab}
        onValueChange={(v) => setParams(v === "decided" ? { show: "decided" } : {}, { replace: true })}
        items={[
          { value: "waiting", label: "Waiting", content: <Waiting /> },
          { value: "decided", label: "Decided", content: <Decided /> },
        ]}
      />
    </div>
  );
}

function ApprovalDetail() {
  const { id } = useParams();
  const q = useApproval(id);
  usePageTitle(q.data ? q.data.title : "Approval");
  return (
    <div className="flex w-full max-w-[760px] flex-col gap-4">
      <BackLink to="/approvals">All approvals</BackLink>
      <QueryState query={q} loadingLabel="Loading the approval" errorTitle="Could not load this approval" what="this approval">
        {(a) => <ApprovalFull approval={a} />}
      </QueryState>
    </div>
  );
}

function ApprovalFull({ approval: a }: { approval: Approval }) {
  const subject = subjectHref(a.subject);
  return (
    <>
      <PageHeader title={a.title} description={approvalStateWords[a.state]} />
      <section aria-labelledby="request-title" className="flex flex-col gap-3">
        <h2 id="request-title" className="sr-only">
          The request
        </h2>
        <ApprovalItem approval={a} />
      </section>
      <Card as="section" aria-labelledby="details-title" className="flex flex-col gap-3">
        <h2 id="details-title" className="text-subheading text-text">
          Details
        </h2>
        <Details>
          <Detail term="Asked">{absoluteTime(a.created_at)}</Detail>
          <Detail term="Denied automatically at">{absoluteTime(a.expires_at)}</Detail>
          {a.environment ? <Detail term="Environment">{environmentLabels[a.environment]}</Detail> : null}
          {a.subject ? (
            <Detail term="About">
              {subject ? (
                <Link to={subject} className="text-link underline-offset-2 hover:underline">
                  {a.subject.label}
                </Link>
              ) : (
                a.subject.label
              )}
            </Detail>
          ) : null}
          {a.approvers && a.approvers.length > 0 ? <Detail term="Who can approve">{a.approvers.join(", ")}</Detail> : null}
          {a.decided_by ? (
            <Detail term="Decided by">
              {actorName(a.decided_by)}
              {a.decided_at ? ` · ${absoluteTime(a.decided_at)}` : ""}
            </Detail>
          ) : null}
          {a.reason ? <Detail term="Reason given">{a.reason}</Detail> : null}
        </Details>
        {a.tool_call?.args_redacted ? <RedactedJson value={a.tool_call.args_redacted} label={`Arguments of ${a.tool_call.tool ?? "the call"} (secrets removed)`} /> : null}
      </Card>
      <WhoWasTold approval={a} />
    </>
  );
}
