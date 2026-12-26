import * as React from "react";
import { Link, useLocation, useNavigate } from "react-router";
import { Banner, Button, Card, Dialog, PageHeader, SeverityBadge, Tabs, useToast } from "@kestiro/ui";
import { describeError, isApiError } from "../../api";
import { routeById } from "../../app/routeMeta";
import { usePageTitle } from "../../components/usePageTitle";
import { shortAge } from "../../lib/format";
import { Pill } from "../findings/parts";
import type { DisclosureOverview, DisclosureReport } from "./api";
import { outcomeWords, platformNames, reportStateWords } from "./words";

const sections = [
  { value: "", label: "Overview" },
  { value: "review", label: "Review" },
  { value: "research", label: "Research" },
  { value: "programmes", label: "Programmes" },
  { value: "tracker", label: "Tracker" },
  { value: "limits", label: "Limits" },
  { value: "publishing", label: "Publishing" },
] as const;

type SectionId = (typeof sections)[number]["value"];

/** The page frame: one title, and the seven sections as links in a row. */
export function Frame({ section, overview, actions, children }: { section: SectionId; overview?: DisclosureOverview; actions?: React.ReactNode; children: React.ReactNode }) {
  const meta = routeById("disclosure");
  const label = sections.find((s) => s.value === section)!.label;
  usePageTitle(section ? `${label} · ${meta.title}` : meta.title);
  const navigate = useNavigate();
  const waiting = (overview?.reports.review ?? 0) + (overview?.reports.ready ?? 0) + (overview?.reports.handed ?? 0);
  return (
    <div className="flex w-full max-w-[1080px] flex-col gap-5">
      <PageHeader title={meta.title} description={meta.description} actions={actions} />
      <Tabs
        aria-label="Disclosure sections"
        listClassName="overflow-x-auto overflow-y-hidden"
        value={section}
        onValueChange={(v) => navigate(v ? `/disclosure/${v}` : "/disclosure")}
        items={sections.map((s) => ({ value: s.value, label: s.label, count: s.value === "review" && waiting ? waiting : undefined, content: s.value === section ? <div className="flex flex-col gap-5 pt-1">{children}</div> : null }))}
      />
    </div>
  );
}

/** Runs a change and says what happened. Refusals read like the sentence the server wrote. */
export function useRun() {
  const toast = useToast();
  return React.useCallback(
    async (run: () => Promise<unknown>, done?: string): Promise<boolean> => {
      try {
        await run();
        if (done) toast.show({ tone: "success", title: done });
        return true;
      } catch (e) {
        if (isApiError(e) && e.kind === "aborted") {
          toast.show({ title: e.problem.title, description: e.problem.detail });
          return false;
        }
        const d = describeError(e);
        toast.show({ tone: "error", title: d.title, description: d.detail });
        return false;
      }
    },
    [toast],
  );
}

export interface FormDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: string;
  description?: React.ReactNode;
  confirmLabel: string;
  confirmingLabel: string;
  disabled?: boolean;
  size?: "sm" | "md" | "lg";
  /** Closes the dialog when it resolves; an error stays in the dialog so nothing typed is lost. */
  onConfirm: () => Promise<unknown>;
  children: React.ReactNode;
}

export function FormDialog({ open, onOpenChange, title, description, confirmLabel, confirmingLabel, disabled, size, onConfirm, children }: FormDialogProps) {
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState<string>();
  React.useEffect(() => {
    if (!open) setError(undefined);
  }, [open]);
  const submit = async () => {
    setBusy(true);
    setError(undefined);
    try {
      await onConfirm();
      onOpenChange(false);
    } catch (e) {
      const d = describeError(e);
      setError(d.detail ?? d.title);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Dialog
      open={open}
      onOpenChange={(o) => !busy && onOpenChange(o)}
      title={title}
      description={description}
      size={size}
      disablePointerDismissal
      footer={
        <>
          <Button variant="ghost" disabled={busy} onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button variant="primary" disabled={disabled} loading={busy} loadingLabel={confirmingLabel} onClick={() => void submit()}>
            {confirmLabel}
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-4">
        {error ? <Banner tone="danger" title={error} role="alert" /> : null}
        {children}
      </div>
    </Dialog>
  );
}

export const LinkText = ({ to, children }: { to: string; children: React.ReactNode }) => (
  <Link to={to} className="text-link underline-offset-2 hover:underline">
    {children}
  </Link>
);

/** A link to the outside, only for http addresses. */
export function OutLink({ href, children }: { href?: string; children: React.ReactNode }) {
  if (!href || !/^https?:\/\//i.test(href)) return <>{children}</>;
  return (
    <a href={href} target="_blank" rel="noreferrer noopener" className="break-all text-link underline-offset-2 hover:underline">
      {children}
    </a>
  );
}

export function whereOf(r: DisclosureReport): string {
  return r.package?.name ?? r.target ?? (r.repo ?? "").replace(/^https?:\/\//, "");
}

/** One report in a list. The whole card opens it, so a thumb can hit it. */
export function ReportCard({ report: r, extra }: { report: DisclosureReport; extra?: React.ReactNode }) {
  const from = useLocation().pathname;
  const state = reportStateWords[r.state];
  return (
    <Card as="li" interactive padding="none" className="relative">
      <div className="flex flex-col gap-2 p-4">
        <div className="flex flex-wrap items-center gap-2">
          <SeverityBadge severity={r.severity} />
          <Pill status={state.pill}>{r.outcome ? (outcomeWords[r.outcome]?.label ?? r.outcome) : state.label}</Pill>
          <span className="ml-auto text-label font-normal text-text-2">{shortAge(r.created_at)}</span>
        </div>
        <Link
          to={`/disclosure/reports/${encodeURIComponent(r.id)}`}
          state={{ from }}
          className="text-body font-medium text-text after:absolute after:inset-0 after:rounded-card hover:text-link focus-visible:outline-none focus-visible:after:outline-2 focus-visible:after:outline-focus"
        >
          {r.draft.title}
        </Link>
        <p className="min-w-0 text-body-sm break-words text-text-2">
          {whereOf(r)} · {platformNames[r.platform]}
          {r.duplicate.score >= 0.5 && !r.duplicate.override ? " · may be known already" : ""}
        </p>
        {extra}
      </div>
    </Card>
  );
}
