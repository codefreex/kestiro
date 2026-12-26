import { Link } from "react-router";
import { CodeBlock, DataTable, EmptyState, SeverityBadge, Stat, type DataTableColumn } from "@kestiro/ui";
import { BookOpenText } from "lucide-react";
import type { Severity } from "../../api";
import { pageItems } from "../../api/hooks/paged";
import { QueryState } from "../../components/States";
import { Section } from "../findings/parts";
import { useDisclosurePages, useDisclosureReports, type DisclosureOverview, type DisclosurePage, type DisclosureReport } from "./api";
import { Frame } from "./parts";
import { dayText } from "./words";

const columns: DataTableColumn<DisclosurePage>[] = [
  { id: "title", header: "Page", minWidth: 220, cell: (p) => <span className="font-medium text-text">{p.title}</span>, sortValue: (p) => p.title },
  { id: "project", header: "Project", cell: (p) => p.project, sortValue: (p) => p.project, hideBelow: "sm" },
  { id: "severity", header: "Severity", width: 110, cell: (p) => <SeverityBadge severity={p.severity as Severity} />, hideBelow: "md" },
  { id: "cve", header: "CVE", width: 150, mono: true, cell: (p) => p.cve ?? "None", sortValue: (p) => p.cve },
  { id: "days", header: "Days to fix", width: 110, align: "right", cell: (p) => (p.days_to_fix === undefined ? "" : p.days_to_fix === 1 ? "1 day" : `${p.days_to_fix} days`), sortValue: (p) => p.days_to_fix, hideBelow: "md" },
  { id: "published", header: "Published", width: 170, cell: (p) => dayText(p.published_at), sortValue: (p) => p.published_at, hideBelow: "sm" },
];

const mayPublish = (r: DisclosureReport, now = Date.now()) => !!r.clock && !r.publication && (!!r.clock.fix_at || new Date(r.clock.extended_to ?? r.clock.deadline_at).getTime() <= now);

/** The pages and the CVE list, prepared as files. Kestiro uploads nothing. */
export function Publishing({ overview: o }: { overview: DisclosureOverview }) {
  const q = useDisclosurePages();
  const ready = pageItems(useDisclosureReports({}).data).filter((r) => mayPublish(r));
  return (
    <Frame section="publishing" overview={o}>
      {ready.length ? (
        <Section id="ready" title="Fixed or due" description="Open the report, look at its page and publish it. Each page is a click of its own.">
          <ul className="flex flex-col">
            {ready.map((r) => (
              <li key={r.id} className="flex min-h-11 items-center border-b border-border-1 last:border-b-0">
                <Link to={`/disclosure/reports/${encodeURIComponent(r.id)}`} state={{ from: "/disclosure/publishing" }} className="text-body-sm font-medium text-text hover:text-link">
                  {r.draft.title}
                </Link>
              </li>
            ))}
          </ul>
        </Section>
      ) : null}
      <QueryState
        query={q}
        what="the pages"
        loadingLabel="Loading the pages"
        errorTitle="Could not load the pages"
        isEmpty={(l) => l.findings.length === 0}
        empty={
          <EmptyState
            icon={<BookOpenText />}
            title="No public pages yet"
            description="When a flaw is fixed or its deadline has passed, you can publish a page about it. Only flaws with a signed proof get one."
          />
        }
      >
        {(l) => (
          <>
            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
              <Stat label="Pages" value={l.findings.length} />
              <Stat label="CVE numbers" value={l.cves} />
              <Stat label="Projects helped" value={l.projects} />
              <Stat label="Fixes sent" value={l.fixes_sent} hint={`${l.fixed} fixed`} />
            </div>
            <DataTable aria-label="Public pages" rows={l.findings} columns={columns} getRowId={(p) => p.slug} />
          </>
        )}
      </QueryState>
      <Section id="folder" title="The files" description="Pages, a short post for each, the CVE list and a badge for your README. Upload this folder to your website. Kestiro uploads nothing.">
        <CodeBlock compact code={o.public_folder} />
      </Section>
    </Frame>
  );
}
