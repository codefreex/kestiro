import * as React from "react";
import { Link, Route, Routes, useNavigate, useParams, useSearchParams } from "react-router";
import { Banner, Button, DataTable, Dialog, EmptyState, ErrorState, Field, PageHeader, RadioGroup, Select, useMediaQuery, useToast, type DataTableColumn } from "@kestiro/ui";
import { Download, FilePlus2, FileText, FileSignature, SearchX } from "lucide-react";
import {
  describeError,
  isApiError,
  pageItems,
  useDownloadReport,
  useGenerateReport,
  useReport,
  useReports,
  type GenerateReportRequest,
  type Report,
} from "../../api";
import { QueryState } from "../../components/States";
import { usePageTitle } from "../../components/usePageTitle";
import { routeById } from "../../app/routeMeta";
import { absoluteTime, relativeTime } from "../../lib/format";
import { reportFormatWords, reportKindWords } from "../../lib/words";
import { Facts, Pill, Section, useCrumbs } from "../findings/parts";

/** Route module for /reports/*: the list with the generator, and one report at /reports/:id. */
export default function ReportsPage() {
  return (
    <Routes>
      <Route index element={<ReportsList />} />
      <Route path=":id" element={<ReportDetail />} />
    </Routes>
  );
}

type Kind = GenerateReportRequest["kind"];
type Format = GenerateReportRequest["format"];

/** Reports people make from this page, and the formats each one comes in. */
export const generatorKinds: { kind: Kind; formats: Format[] }[] = [
  { kind: "findings", formats: ["md", "html", "pdf", "docx", "json", "sarif", "csv"] },
  { kind: "executive", formats: ["md", "html", "pdf", "docx"] },
];

const pending = (r: Report) => r.status === "queued" || r.status === "generating";

export function reportPill(r: Report) {
  if (r.status === "ready") return <Pill status="done">Ready</Pill>;
  if (r.status === "failed") return <Pill status="failed">Failed</Pill>;
  return <Pill status="running">{r.status === "queued" ? "Queued" : "Generating"}</Pill>;
}

export function reportTitle(r: Report): string {
  return r.title ?? (reportKindWords as Record<string, { label: string }>)[r.kind]?.label ?? "Report";
}

export function formatLabel(format: string): string {
  return (reportFormatWords as Record<string, { label: string }>)[format]?.label ?? format.toUpperCase();
}

export function fileSize(bytes: number | undefined): string {
  if (bytes === undefined) return "";
  if (bytes < 1024) return `${bytes} bytes`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function DownloadButton({ r, size = "sm" }: { r: Report; size?: "sm" | "md" }) {
  const download = useDownloadReport();
  const toast = useToast();
  return (
    <Button
      size={size}
      icon={<Download />}
      loading={download.isPending}
      loadingLabel="Downloading…"
      disabled={r.status !== "ready"}
      aria-label={size === "sm" ? `Download ${reportTitle(r)} (${formatLabel(r.format)})` : undefined}
      onClick={() =>
        download.mutate(
          { id: r.id, filename: r.filename },
          {
            onError: (e) => {
              const d = describeError(e);
              toast.show({ tone: "error", title: "Could not download the report", description: d.detail ?? d.title });
            },
          },
        )
      }
    >
      Download
    </Button>
  );
}

function ReportsList() {
  const route = routeById("reports");
  usePageTitle(route.title);
  const navigate = useNavigate();
  const narrow = useMediaQuery("(max-width: 720px)");
  const [search, setSearch] = useSearchParams();
  const [poll, setPoll] = React.useState(false);
  const q = useReports({}, { refetchInterval: poll ? 2000 : false });
  const rows = pageItems(q.data);
  const anyPending = rows.some(pending);
  React.useEffect(() => setPoll(anyPending), [anyPending]);
  const generatorOpen = search.get("new") === "1";
  const setGeneratorOpen = (open: boolean) => {
    const sp = new URLSearchParams(search);
    if (open) sp.set("new", "1");
    else sp.delete("new");
    setSearch(sp, { replace: true });
  };

  const columns: DataTableColumn<Report>[] = [
    {
      id: "title",
      header: "Report",
      cell: (r) => (
        <Link to={`/reports/${encodeURIComponent(r.id)}`} className="text-text no-underline hover:underline">
          {reportTitle(r)}
        </Link>
      ),
    },
    { id: "format", header: "Format", width: 110, cell: (r) => formatLabel(r.format) },
    { id: "status", header: "Status", width: 140, cell: (r) => reportPill(r) },
    ...(narrow
      ? []
      : ([
          { id: "size", header: "Size", width: 100, align: "right", cell: (r: Report) => fileSize(r.size_bytes) },
          {
            id: "created",
            header: "Made",
            width: 130,
            cell: (r: Report) => (
              <time dateTime={r.created_at} title={absoluteTime(r.created_at)}>
                {relativeTime(r.created_at)}
              </time>
            ),
          },
        ] satisfies DataTableColumn<Report>[])),
    { id: "download", header: "Download", label: "Download", width: 130, cell: (r) => <DownloadButton r={r} /> },
  ];

  return (
    <>
      <PageHeader
        title={route.title}
        description={route.description}
        actions={
          <Button variant="primary" icon={<FilePlus2 />} onClick={() => setGeneratorOpen(true)}>
            Make a report
          </Button>
        }
      />
      <QueryState
        query={q}
        loadingLabel="Loading reports"
        errorTitle="Could not load reports"
        loadingVariant="table"
        what="reports"
        isEmpty={(d) => pageItems(d).length === 0}
        empty={
          <EmptyState
            icon={<FileText />}
            title="No reports yet"
            description="Make a report of your findings in Markdown, HTML, JSON, SARIF or CSV to share or import into other tools."
            action={
              <Button variant="primary" onClick={() => setGeneratorOpen(true)}>
                Make a report
              </Button>
            }
            command={route.command}
          />
        }
      >
        {() => <DataTable aria-label="Reports" rows={rows} columns={columns} getRowId={(r) => r.id} onRowOpen={(r) => navigate(`/reports/${encodeURIComponent(r.id)}`)} />}
      </QueryState>
      {q.hasNextPage ? (
        <div className="mt-3 flex justify-center">
          <Button loading={q.isFetchingNextPage} onClick={() => void q.fetchNextPage()}>
            Load more
          </Button>
        </div>
      ) : null}
      <GenerateReportDialog open={generatorOpen} onOpenChange={setGeneratorOpen} />
    </>
  );
}

export function GenerateReportDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  const toast = useToast();
  const navigate = useNavigate();
  const generate = useGenerateReport();
  const [kind, setKind] = React.useState<Kind>("findings");
  const [format, setFormat] = React.useState<Format>("md");
  const [scope, setScope] = React.useState<"open" | "all">("open");
  const formats = generatorKinds.find((k) => k.kind === kind)?.formats ?? [];

  React.useEffect(() => {
    if (open) generate.reset();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);
  React.useEffect(() => {
    if (!formats.includes(format)) setFormat(formats[0] ?? "md");
  }, [formats, format]);

  const submit = async () => {
    try {
      const r = await generate.mutateAsync({ kind, format, filters: kind === "findings" && scope === "open" ? { status: ["open"] } : undefined });
      onOpenChange(false);
      toast.show({ tone: "success", title: `Started the ${formatLabel(format)} report`, description: "It downloads from the list when it is ready.", action: { label: "Open", onClick: () => navigate(`/reports/${encodeURIComponent(r.id)}`) } });
    } catch {
      // Shown in the dialog.
    }
  };

  const err = generate.isError ? describeError(generate.error) : null;
  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title="Make a report"
      description="Kestiro writes the report on this computer. Nothing is uploaded."
      footer={
        <>
          <Button variant="ghost" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button variant="primary" loading={generate.isPending} loadingLabel="Starting…" onClick={submit}>
            Make the report
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-4">
        <Field label="Report">
          <Select
            value={kind}
            onValueChange={(v) => v && setKind(v as Kind)}
            options={generatorKinds.map((k) => ({ value: k.kind, label: reportKindWords[k.kind].label, description: reportKindWords[k.kind].description }))}
          />
        </Field>
        {kind === "findings" ? (
          <RadioGroup
            label="Which findings"
            orientation="horizontal"
            value={scope}
            onValueChange={(v) => setScope(v as "open" | "all")}
            options={[
              { value: "open", label: "Open findings" },
              { value: "all", label: "Every finding" },
            ]}
          />
        ) : null}
        <RadioGroup
          label="Format"
          value={format}
          onValueChange={(v) => setFormat(v as Format)}
          options={formats.map((f) => ({ value: f, label: reportFormatWords[f].label, description: reportFormatWords[f].description }))}
        />
        {err ? (
          <Banner tone="danger" title="Could not start the report">
            {err.detail ?? err.title}
          </Banner>
        ) : null}
      </div>
    </Dialog>
  );
}

function ReportDetail() {
  const { id = "" } = useParams();
  const q = useReport(id);
  const crumbs = useCrumbs([{ label: "Reports", to: "/reports" }, { label: q.data ? reportTitle(q.data) : "Report" }]);
  usePageTitle(q.data ? reportTitle(q.data) : "Report");
  if (q.isError && isApiError(q.error) && q.error.kind === "not_found") {
    return (
      <>
        <PageHeader title="Report not found" breadcrumbs={crumbs} />
        <EmptyState icon={<SearchX />} title="There is no report with this id" description="It may have been deleted, or the link is wrong." action={<Link to="/reports" className="text-body-sm font-medium text-link">Go to Reports</Link>} />
      </>
    );
  }
  return (
    <QueryState query={q} loadingLabel="Loading the report" errorTitle="Could not load this report" what="this report">
      {(r) => (
        <>
          <PageHeader breadcrumbs={crumbs} title={reportTitle(r)} meta={reportPill(r)} actions={<DownloadButton r={r} size="md" />} />
          {r.status === "failed" ? (
            <ErrorState inline className="mb-4" title="The report could not be made" description={r.error?.detail ?? r.error?.title ?? "Try making it again."} reference={r.error?.request_id ? `Request ${r.error.request_id}` : undefined} />
          ) : null}
          {pending(r) ? (
            <Banner tone="info" title="Kestiro is writing this report" className="mb-4">
              It can be downloaded as soon as it is ready. This page updates by itself.
            </Banner>
          ) : null}
          <Section title="Details" id="report-details" className="max-w-2xl">
            <Facts
              items={[
                ["Kind", (reportKindWords as Record<string, { label: string }>)[r.kind]?.label ?? r.kind],
                ["Format", formatLabel(r.format)],
                r.filename ? ["File", <span className="font-mono text-[12px] break-all">{r.filename}</span>] : null,
                r.size_bytes !== undefined ? ["Size", fileSize(r.size_bytes)] : null,
                ["Started", absoluteTime(r.created_at)],
                r.ready_at ? ["Ready", absoluteTime(r.ready_at)] : null,
                [
                  "Signed evidence",
                  r.signed ? (
                    <span className="inline-flex items-center gap-1.5">
                      <FileSignature aria-hidden className="size-3.5 text-success" />
                      Comes with a signed evidence file
                    </span>
                  ) : (
                    "No"
                  ),
                ],
              ]}
            />
          </Section>
        </>
      )}
    </QueryState>
  );
}
