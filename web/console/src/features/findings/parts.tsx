// Small pieces shared by the find-and-fix pages (findings, fixes, scans, reports, assets,
// incidents, coverage). Everything visual comes from @kestiro/ui; this file only maps API values
// to customer words and wires the router.
import * as React from "react";
import { useNavigate } from "react-router";
import { Card, CardHeader, ProofLabel, StatusPill, cn, type Crumb, type Status as PillStatus } from "@kestiro/ui";
import { CheckCircle2, CircleDashed, CircleDot, CircleSlash, ShieldCheck, Wrench } from "lucide-react";
import type { FindingStatus, ProofLabel as ProofValue } from "../../api";
import { findingStatusWords, proofWords } from "../../lib/words";

/** Proof label in customer words: Confirmed (proof attached), Likely, Unconfirmed. */
export function ProofBadge({ label, long }: { label: ProofValue; long?: boolean }) {
  const w = proofWords[label];
  return (
    <ProofLabel proof={label} title={w.description}>
      {long ? w.long : w.label}
    </ProofLabel>
  );
}

const statusIcon: Record<FindingStatus, React.ReactNode> = {
  open: <CircleDot aria-hidden className="size-3.5 text-text-2" />,
  fixing: <Wrench aria-hidden className="size-3.5 text-link" />,
  fixed: <CheckCircle2 aria-hidden className="size-3.5 text-success" />,
  accepted: <ShieldCheck aria-hidden className="size-3.5 text-medium" />,
  not_reproduced: <CircleSlash aria-hidden className="size-3.5 text-text-2" />,
};

/** A finding's status as an icon plus words (never colour alone). */
export function FindingStatusText({ status }: { status: FindingStatus }) {
  return (
    <span className="inline-flex items-center gap-1.5 text-body-sm text-text">
      {statusIcon[status] ?? <CircleDashed aria-hidden className="size-3.5" />}
      {findingStatusWords[status] ?? status}
    </span>
  );
}

/** StatusPill with the page's own words. */
export function Pill({ status, children, outlined }: { status: PillStatus; children: React.ReactNode; outlined?: boolean }) {
  return (
    <StatusPill status={status} outlined={outlined}>
      {children}
    </StatusPill>
  );
}

/** Breadcrumbs that navigate with the router instead of reloading the page. */
export function useCrumbs(items: { label: string; to?: string }[]): Crumb[] {
  const navigate = useNavigate();
  const key = JSON.stringify(items);
  return React.useMemo(() => {
    const list = JSON.parse(key) as { label: string; to?: string }[];
    return list.map((c) => (c.to ? { label: c.label, href: c.to, onClick: () => navigate(c.to!) } : { label: c.label }));
  }, [navigate, key]);
}

/** A titled card section of a detail page. */
export function Section({
  title,
  description,
  actions,
  children,
  className,
  id,
}: {
  title: React.ReactNode;
  description?: React.ReactNode;
  actions?: React.ReactNode;
  children: React.ReactNode;
  className?: string;
  id?: string;
}) {
  return (
    <Card as="section" padding="md" className={cn("flex min-w-0 flex-col gap-3", className)} aria-labelledby={id}>
      <CardHeader title={<span id={id}>{title}</span>} description={description} actions={actions} level={2} />
      {children}
    </Card>
  );
}

/** Two-column facts list (term / value). */
export function Facts({ items, className }: { items: ReadonlyArray<[string, React.ReactNode] | null | false | undefined>; className?: string }) {
  const rows = items.filter((x): x is [string, React.ReactNode] => !!x && x[1] !== undefined && x[1] !== null && x[1] !== "");
  return (
    <dl className={cn("grid grid-cols-[minmax(120px,max-content)_1fr] gap-x-4 gap-y-2 text-body-sm", className)}>
      {rows.map(([k, v]) => (
        <React.Fragment key={k}>
          <dt className="text-text-2">{k}</dt>
          <dd className="min-w-0 break-words text-text">{v}</dd>
        </React.Fragment>
      ))}
    </dl>
  );
}

/** An accessible progress bar in token colours (the design system has meters for usage only). */
export function ProgressBar({ value, label, className }: { value: number | undefined; label: string; className?: string }) {
  const v = value === undefined ? undefined : Math.max(0, Math.min(100, Math.round(value)));
  return (
    <div className={cn("flex items-center gap-3", className)}>
      <div
        role="progressbar"
        aria-label={label}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={v}
        aria-valuetext={v === undefined ? "Working" : `${v}%`}
        className="h-1.5 flex-1 overflow-hidden rounded-full bg-hover"
      >
        <div className={cn("h-full rounded-full bg-primary transition-[width]", v === undefined && "w-1/3 animate-k-pulse")} style={v === undefined ? undefined : { width: `${v}%` }} />
      </div>
      <span className="w-10 text-right text-label tabular-nums text-text-2">{v === undefined ? "" : `${v}%`}</span>
    </div>
  );
}

/** Today's date plus n days, as yyyy-mm-dd in local time (for date inputs). */
export function dateInputValue(daysAhead: number, from: Date = new Date()): string {
  const d = new Date(from.getFullYear(), from.getMonth(), from.getDate() + daysAhead);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

/** Whole days from today (local) to a yyyy-mm-dd date; NaN when the value is not a date. */
export function daysUntil(value: string, from: Date = new Date()): number {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(value);
  if (!m) return Number.NaN;
  const target = new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3]));
  const today = new Date(from.getFullYear(), from.getMonth(), from.getDate());
  return Math.round((target.getTime() - today.getTime()) / 86_400_000);
}
