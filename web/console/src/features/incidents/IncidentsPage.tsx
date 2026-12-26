import * as React from "react";
import { Link, Route, Routes, useNavigate, useParams } from "react-router";
import {
  Banner,
  Button,
  Card,
  CodeBlock,
  DataTable,
  Dialog,
  EmptyState,
  Field,
  Input,
  PageHeader,
  SeverityBadge,
  useCountdown,
  useMediaQuery,
  useToast,
  type DataTableColumn,
} from "@kestiro/ui";
import { CheckCircle2, Download, FileText, Flame, Hourglass, Scale, SearchX, TimerOff } from "lucide-react";
import {
  describeError,
  isApiError,
  pageItems,
  useDeadlineDraft,
  useIncident,
  useIncidentDeadlines,
  useIncidentTimeline,
  useIncidents,
  useMarkDeadlineFiled,
  type Deadline,
  type Incident,
  type Money,
} from "../../api";
import { QueryState } from "../../components/States";
import { usePageTitle } from "../../components/usePageTitle";
import { routeById } from "../../app/routeMeta";
import { absoluteTime, count, relativeTime } from "../../lib/format";
import { deadlineStatusWords, incidentStatusWords } from "../../lib/words";
import { Facts, Pill, Section, useCrumbs } from "../findings/parts";

/** Route module for /incidents/*: the list, and one incident at /incidents/:id. */
export default function IncidentsPage() {
  return (
    <Routes>
      <Route index element={<IncidentsList />} />
      <Route path=":id" element={<IncidentDetail />} />
    </Routes>
  );
}

function incidentPill(i: Incident) {
  const s = i.status === "open" ? "failed" : i.status === "contained" ? "waiting" : "done";
  return <Pill status={s}>{incidentStatusWords[i.status]}</Pill>;
}

/** "2 days 4 hours", "3 hours 12 minutes", "45 minutes". */
export function remainingWords(totalSeconds: number): string {
  const s = Math.max(0, Math.floor(totalSeconds));
  const d = Math.floor(s / 86_400);
  const h = Math.floor((s % 86_400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  const unit = (n: number, one: string) => `${n.toLocaleString("en-US")} ${n === 1 ? one : `${one}s`}`;
  if (d > 0) return h > 0 ? `${unit(d, "day")} ${unit(h, "hour")}` : unit(d, "day");
  if (h > 0) return m > 0 ? `${unit(h, "hour")} ${unit(m, "minute")}` : unit(h, "hour");
  if (m > 0) return unit(m, "minute");
  return unit(s, "second");
}

/** A live countdown to a deadline, in words; "Overdue by …" after it passes. */
export function Countdown({ due, done }: { due: string; done?: boolean }) {
  const t = new Date(due).getTime();
  const left = useCountdown(Number.isNaN(t) ? undefined : t);
  if (Number.isNaN(t)) return null;
  if (done) return <span className="text-text-2">{`Was due ${absoluteTime(due)}`}</span>;
  if (left !== undefined && left > 0) {
    const urgent = left < 24 * 3600;
    return (
      <span className={urgent ? "inline-flex items-center gap-1.5 font-medium text-text" : "inline-flex items-center gap-1.5 text-text"}>
        <Hourglass aria-hidden className={urgent ? "size-3.5 text-critical" : "size-3.5 text-medium"} />
        {`${remainingWords(left)} left`}
      </span>
    );
  }
  const over = Math.max(0, Math.round((Date.now() - t) / 1000));
  return (
    <span className="inline-flex items-center gap-1.5 font-medium text-text">
      <TimerOff aria-hidden className="size-3.5 text-critical" />
      {`Overdue by ${remainingWords(over)}`}
    </span>
  );
}

export function money(m: Money | undefined): string {
  if (!m) return "";
  try {
    return new Intl.NumberFormat("en-US", { style: "currency", currency: m.currency }).format(m.amount_minor / 100);
  } catch {
    return `${(m.amount_minor / 100).toFixed(2)} ${m.currency}`;
  }
}

function IncidentsList() {
  const route = routeById("incidents");
  usePageTitle(route.title);
  const navigate = useNavigate();
  const narrow = useMediaQuery("(max-width: 720px)");
  const q = useIncidents();
  const rows = pageItems(q.data);
  const columns: DataTableColumn<Incident>[] = [
    {
      id: "title",
      header: "Incident",
      cell: (i) => (
        <Link to={`/incidents/${encodeURIComponent(i.id)}`} className="text-text no-underline hover:underline" title={i.title}>
          {i.title}
        </Link>
      ),
    },
    { id: "severity", header: "Severity", width: 112, cell: (i) => <SeverityBadge severity={i.severity} /> },
    { id: "status", header: "Status", width: 130, cell: (i) => incidentPill(i) },
    ...(narrow
      ? []
      : ([
          { id: "started", header: "Started", width: 130, cell: (i: Incident) => <time dateTime={i.started_at} title={absoluteTime(i.started_at)}>{relativeTime(i.started_at)}</time> },
          { id: "deadline", header: "Next deadline", width: 200, cell: (i: Incident) => (i.next_deadline_at ? <Countdown due={i.next_deadline_at} /> : <span className="text-text-2">None</span>) },
        ] satisfies DataTableColumn<Incident>[])),
  ];
  return (
    <>
      <PageHeader title={route.title} description={route.description} />
      <QueryState
        query={q}
        loadingLabel="Loading incidents"
        errorTitle="Could not load incidents"
        loadingVariant="table"
        what="incidents"
        isEmpty={(d) => pageItems(d).length === 0}
        empty={
          <EmptyState
            icon={<Flame />}
            title="No incidents"
            description="When something goes wrong, open an incident from the terminal. Kestiro keeps the timeline, works out the notification deadlines that apply and drafts each notice for a person to file."
            command={route.command}
          />
        }
      >
        {() => <DataTable aria-label="Incidents" rows={rows} columns={columns} getRowId={(i) => i.id} onRowOpen={(i) => navigate(`/incidents/${encodeURIComponent(i.id)}`)} />}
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

function IncidentDetail() {
  const { id = "" } = useParams();
  const q = useIncident(id);
  const crumbs = useCrumbs([{ label: "Incidents", to: "/incidents" }, { label: q.data?.title ?? "Incident" }]);
  usePageTitle(q.data?.title ?? "Incident");
  if (q.isError && isApiError(q.error) && q.error.kind === "not_found") {
    return (
      <>
        <PageHeader title="Incident not found" breadcrumbs={crumbs} />
        <EmptyState icon={<SearchX />} title="There is no incident with this id" description="The link may be wrong." action={<Link to="/incidents" className="text-body-sm font-medium text-link">Go to Incidents</Link>} />
      </>
    );
  }
  return (
    <QueryState query={q} loadingLabel="Loading the incident" errorTitle="Could not load this incident" what="this incident">
      {(i) => (
        <>
          <PageHeader breadcrumbs={crumbs} title={i.title} meta={<><SeverityBadge severity={i.severity} />{incidentPill(i)}</>} description={i.kind} />
          <div className="grid grid-cols-1 gap-4 xl:grid-cols-[minmax(0,1fr)_360px]">
            <div className="flex min-w-0 flex-col gap-4">
              <Deadlines incidentId={i.id} />
              <Timeline incidentId={i.id} />
            </div>
            <Section title="Details" id="incident-details">
              <Facts
                items={[
                  ["Started", absoluteTime(i.started_at)],
                  i.detected_at ? ["Detected", absoluteTime(i.detected_at)] : null,
                  i.detected_by ? ["Detected by", i.detected_by] : null,
                  i.contained_at ? ["Contained", absoluteTime(i.contained_at)] : null,
                  i.closed_at ? ["Closed", absoluteTime(i.closed_at)] : null,
                  i.impact_customers !== undefined ? ["Customers affected", count(i.impact_customers)] : null,
                  i.impact_revenue ? ["Revenue affected", money(i.impact_revenue)] : null,
                  i.recovery_ids && i.recovery_ids.length > 0
                    ? [
                        "Recovery",
                        <span className="flex flex-col gap-1">
                          {i.recovery_ids.map((r) => (
                            <Link key={r} to={`/recovery/${encodeURIComponent(r)}`} className="text-link">
                              {`Open recovery ${r}`}
                            </Link>
                          ))}
                        </span>,
                      ]
                    : null,
                ]}
              />
            </Section>
          </div>
        </>
      )}
    </QueryState>
  );
}

function Deadlines({ incidentId }: { incidentId: string }) {
  const q = useIncidentDeadlines(incidentId);
  const [draftFor, setDraftFor] = React.useState<Deadline | null>(null);
  const [fileFor, setFileFor] = React.useState<Deadline | null>(null);
  return (
    <Section
      title="Notification deadlines"
      id="incident-deadlines"
      description="Deadlines for the rules your organization declared. Kestiro drafts each notice; a person checks it and files it."
    >
      <QueryState
        query={q}
        loadingLabel="Loading deadlines"
        errorTitle="Could not load the deadlines"
        isEmpty={(d) => d.items.length === 0}
        empty={
          <EmptyState
            framed={false}
            level={3}
            icon={<Scale />}
            title="No notification deadlines"
            description="No declared rule needs a notice for this incident. Declare the rules that apply to you from the terminal."
            command="kestiro incident --help"
          />
        }
      >
        {(d) => (
          <ul className="flex flex-col gap-3" aria-label="Deadlines">
            {d.items.map((dl) => (
              <li key={dl.id}>
                <DeadlineCard d={dl} onDraft={() => setDraftFor(dl)} onFile={() => setFileFor(dl)} />
              </li>
            ))}
          </ul>
        )}
      </QueryState>
      <DraftDialog incidentId={incidentId} deadline={draftFor} onClose={() => setDraftFor(null)} />
      <FiledDialog incidentId={incidentId} deadline={fileFor} onClose={() => setFileFor(null)} />
    </Section>
  );
}

function deadlinePill(d: Deadline) {
  const s = d.status === "filed" ? "done" : d.status === "missed" ? "failed" : d.status === "not_required" ? "idle" : d.status === "drafted" ? "waiting" : "running";
  return <Pill status={s}>{deadlineStatusWords[d.status]}</Pill>;
}

function DeadlineCard({ d, onDraft, onFile }: { d: Deadline; onDraft: () => void; onFile: () => void }) {
  const done = d.status === "filed" || d.status === "not_required";
  return (
    <Card padding="sm" attention={!done} className="flex flex-col gap-2">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <h3 className="text-body font-medium text-text">{d.label}</h3>
          <p className="text-label text-text-2">{[d.legal_reference, d.recipient ? `To: ${d.recipient}` : undefined].filter(Boolean).join(" · ")}</p>
        </div>
        {deadlinePill(d)}
      </div>
      <p className="text-body-sm">
        <Countdown due={d.due_at} done={done} />
        <span className="text-text-2">{` · Due ${absoluteTime(d.due_at)}`}</span>
      </p>
      {d.content ? <p className="text-body-sm text-text-2">{d.content}</p> : null}
      {d.note ? <p className="text-body-sm text-text-2">{d.note}</p> : null}
      {d.status === "filed" ? (
        <p className="inline-flex items-center gap-1.5 text-body-sm text-text">
          <CheckCircle2 aria-hidden className="size-3.5 text-success" />
          {`Filed${d.filed_by ? ` by ${d.filed_by.name}` : ""}${d.filed_at ? ` on ${absoluteTime(d.filed_at)}` : ""}${d.reference ? `. Reference ${d.reference}` : ""}`}
        </p>
      ) : null}
      {d.status !== "not_required" ? (
        <div className="flex flex-wrap gap-2">
          <Button size="sm" icon={<FileText />} onClick={onDraft}>
            Read the draft notice
          </Button>
          {d.status !== "filed" ? (
            <Button size="sm" variant="ghost" icon={<CheckCircle2 />} onClick={onFile}>
              Record that it was filed
            </Button>
          ) : null}
        </div>
      ) : null}
    </Card>
  );
}

function DraftDialog({ incidentId, deadline, onClose }: { incidentId: string; deadline: Deadline | null; onClose: () => void }) {
  const q = useDeadlineDraft(deadline ? incidentId : undefined, deadline?.id);
  const download = (text: string) => {
    const url = URL.createObjectURL(new Blob([text], { type: "text/markdown" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = `draft-${deadline?.regime ?? "notice"}-${deadline?.id ?? ""}.md`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };
  return (
    <Dialog
      open={!!deadline}
      onOpenChange={(o) => !o && onClose()}
      size="lg"
      title={deadline ? `Draft: ${deadline.label}` : "Draft"}
      description="Kestiro does not send this. Check it with your counsel, add what is missing and file it with the recipient yourself."
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Close
          </Button>
          <Button icon={<Download />} disabled={!q.data} onClick={() => q.data && download(q.data)}>
            Download the draft
          </Button>
        </>
      }
    >
      <QueryState query={q} loadingLabel="Loading the draft" errorTitle="Could not load the draft">
        {(text) => <CodeBlock code={text} label="Draft notice (Markdown)" wrap maxHeight={420} />}
      </QueryState>
    </Dialog>
  );
}

function FiledDialog({ incidentId, deadline, onClose }: { incidentId: string; deadline: Deadline | null; onClose: () => void }) {
  const mark = useMarkDeadlineFiled();
  const toast = useToast();
  const [reference, setReference] = React.useState("");
  const [by, setBy] = React.useState("");
  const [tried, setTried] = React.useState(false);
  React.useEffect(() => {
    if (deadline) {
      setReference("");
      setBy("");
      setTried(false);
      mark.reset();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [deadline?.id]);
  const refError = reference.trim() === "" ? "Enter the receipt or case number the recipient gave you." : undefined;
  const err = mark.isError ? describeError(mark.error) : null;
  const submit = async () => {
    setTried(true);
    if (refError || !deadline) return;
    try {
      await mark.mutateAsync({ incidentId, deadlineId: deadline.id, reference: reference.trim(), by: by.trim() || undefined });
      toast.show({ tone: "success", title: `Recorded the filing for ${deadline.label}` });
      onClose();
    } catch {
      // Shown in the dialog.
    }
  };
  return (
    <Dialog
      open={!!deadline}
      onOpenChange={(o) => !o && onClose()}
      title="Record that the notice was filed"
      description="Only after a person filed it with the recipient. This goes into the incident timeline."
      disablePointerDismissal
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button variant="primary" loading={mark.isPending} loadingLabel="Saving…" onClick={submit}>
            Record the filing
          </Button>
        </>
      }
    >
      <form
        className="flex flex-col gap-4"
        onSubmit={(e) => {
          e.preventDefault();
          void submit();
        }}
      >
        <Field label="Receipt or case number" error={tried ? refError : undefined}>
          <Input value={reference} onChange={(e) => setReference(e.target.value)} mono />
        </Field>
        <Field label="Filed by" optional description="Leave empty to use your name.">
          <Input value={by} onChange={(e) => setBy(e.target.value)} autoComplete="name" />
        </Field>
        {err ? (
          <Banner tone="danger" title="Could not record the filing">
            {err.detail ?? err.title}
          </Banner>
        ) : null}
      </form>
    </Dialog>
  );
}

function Timeline({ incidentId }: { incidentId: string }) {
  const q = useIncidentTimeline(incidentId);
  const items = pageItems(q.data);
  return (
    <Section title="Timeline" id="incident-timeline" description="Oldest first.">
      <QueryState
        query={q}
        loadingLabel="Loading the timeline"
        errorTitle="Could not load the timeline"
        isEmpty={(d) => pageItems(d).length === 0}
        empty={<p className="text-body-sm text-text-2">Nothing is on the timeline yet.</p>}
      >
        {() => (
          <ol className="flex flex-col gap-3" aria-label="Timeline">
            {items.map((e) => (
              <li key={e.id} className="flex flex-col gap-0.5 border-l-2 border-border-2 pl-3">
                <p className="text-body-sm text-text">
                  <span className="font-medium">{e.title}</span>
                  <span className="text-text-2">{` · ${e.actor.name}`}</span>
                </p>
                {e.detail ? <p className="text-body-sm text-text-2">{e.detail}</p> : null}
                <time dateTime={e.ts} className="text-label text-text-3">
                  {absoluteTime(e.ts)}
                </time>
              </li>
            ))}
          </ol>
        )}
      </QueryState>
      {q.hasNextPage ? (
        <Button size="sm" loading={q.isFetchingNextPage} onClick={() => void q.fetchNextPage()}>
          Show later entries
        </Button>
      ) : null}
    </Section>
  );
}
