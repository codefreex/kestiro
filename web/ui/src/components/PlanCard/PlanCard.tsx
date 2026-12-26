import * as React from "react";
import { Check, Minus } from "lucide-react";
import { cn } from "../../lib/cn";
import { Badge } from "../Badge/Badge";

export type BillingPeriod = "monthly" | "yearly";

export interface PlanFeature {
  label: string;
  /** False shows a dash and "Not included" for screen readers. Default true. */
  included?: boolean;
  /** Small note after the label: "up to 5". */
  note?: string;
}

export interface PlanCardProps {
  name: string;
  /** One line: who it is for. */
  tagline?: string;
  /** Prices per period, already formatted: { monthly: "$49", yearly: "$490" }. A leading "From " shows on its own line. */
  price: Partial<Record<BillingPeriod, string>>;
  /** Text after the price: { monthly: "per month", yearly: "per year" }. */
  priceSuffix?: Partial<Record<BillingPeriod, string>>;
  /** Shown under the price for yearly, e.g. "2 months free". */
  periodNote?: Partial<Record<BillingPeriod, string>>;
  period: BillingPeriod;
  features: ReadonlyArray<PlanFeature>;
  /** The call to action (a Button). Hidden when this is the current plan. */
  cta?: React.ReactNode;
  /** This workspace's plan now. Replaces the CTA with "Current plan". */
  current?: boolean;
  /** Highlight (one plan at most): "Most teams pick this". */
  highlight?: string;
  className?: string;
}

/** A pricing plan: name, price for the chosen period, features and one action. */
export function PlanCard({
  name,
  tagline,
  price,
  priceSuffix = { monthly: "per month", yearly: "per year" },
  periodNote,
  period,
  features,
  cta,
  current,
  highlight,
  className,
}: PlanCardProps) {
  const id = React.useId();
  const raw = price[period];
  // "From $40,000": "From" goes on its own small line above the figure.
  const from = raw ? /^from\s+(.+)$/i.exec(raw.trim()) : null;
  const amount = from ? from[1] : raw;
  return (
    <section
      aria-labelledby={`${id}-name`}
      className={cn(
        "flex flex-col gap-4 rounded-panel border bg-card p-5 text-text",
        highlight ? "border-primary shadow-[0_0_0_1px_var(--k-primary)]" : current ? "border-border-3" : "border-border-1",
        className,
      )}
    >
      <div className="flex flex-col gap-1">
        <div className="flex flex-wrap items-center gap-2">
          <h3 id={`${id}-name`} className="font-display text-heading text-text">
            {name}
          </h3>
          {current ? <Badge tone="verified">Current plan</Badge> : highlight ? <Badge tone="outline">{highlight}</Badge> : null}
        </div>
        {tagline ? <p className="text-body-sm text-text-2">{tagline}</p> : null}
      </div>
      <div>
        {amount ? (
          <>
            {/* Screen readers hear "From $40,000" as one phrase; the eye sees "From" on its own line. */}
            {from ? (
              <>
                <span className="sr-only">{raw!.trim()}</span>
                <p aria-hidden="true" data-slot="price-from" className="text-label text-text-2">
                  From
                </p>
              </>
            ) : null}
            {/* No tabular figures: in the display face they space a price unevenly. */}
            <p className="flex flex-wrap items-baseline gap-x-1.5">
              <span aria-hidden={from ? true : undefined} className="font-display text-[32px] leading-9 font-bold tracking-[-0.02em] text-text">
                {amount}
              </span>
              <span className="text-body-sm text-text-2">{priceSuffix[period]}</span>
            </p>
          </>
        ) : (
          <p className="text-body-sm text-text-2">Not offered {period === "yearly" ? "yearly" : "monthly"}</p>
        )}
        {periodNote?.[period] ? <p className="mt-0.5 text-label font-normal text-success">{periodNote[period]}</p> : null}
      </div>
      <ul className="flex flex-1 flex-col gap-2" aria-label={`${name} includes`}>
        {features.map((f) => {
          const inc = f.included !== false;
          return (
            <li key={f.label} className={cn("flex items-start gap-2 text-body-sm", inc ? "text-text" : "text-text-2")}>
              {inc ? <Check aria-hidden className="mt-0.5 size-4 shrink-0 text-success" /> : <Minus aria-hidden className="mt-0.5 size-4 shrink-0 text-text-2" />}
              <span>
                {inc ? null : <span className="sr-only">Not included: </span>}
                {f.label}
                {f.note ? <span className="text-text-2"> · {f.note}</span> : null}
              </span>
            </li>
          );
        })}
      </ul>
      <div className="flex flex-col">
        {current ? (
          <p className="flex h-control-lg items-center justify-center rounded-control border border-border-2 text-body-sm font-medium text-text-2">
            Current plan
          </p>
        ) : (
          cta
        )}
      </div>
    </section>
  );
}

export interface BillingPeriodToggleProps {
  value: BillingPeriod;
  onValueChange: (period: BillingPeriod) => void;
  /** Note next to Yearly: "Save 17%". */
  yearlyNote?: string;
  className?: string;
}

/** Monthly / Yearly switch above a row of PlanCards. */
export function BillingPeriodToggle({ value, onValueChange, yearlyNote, className }: BillingPeriodToggleProps) {
  return (
    <div role="radiogroup" aria-label="Billing period" className={cn("inline-flex gap-0.5 rounded-control bg-hover p-0.5", className)}>
      {(["monthly", "yearly"] as const).map((p) => (
        <button
          key={p}
          type="button"
          role="radio"
          aria-checked={value === p}
          tabIndex={value === p ? 0 : -1}
          onClick={() => onValueChange(p)}
          onKeyDown={(e) => {
            if (["ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown"].includes(e.key)) {
              e.preventDefault();
              const next = p === "monthly" ? "yearly" : "monthly";
              onValueChange(next);
              (e.currentTarget.parentElement?.querySelector(`[data-period=${next}]`) as HTMLElement | null)?.focus();
            }
          }}
          data-period={p}
          className={cn(
            "inline-flex h-7 cursor-pointer items-center gap-1.5 rounded-[4px] px-3 text-label font-medium text-text-2 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus",
            value === p && "bg-card text-text shadow-[0_0_0_1px_var(--k-border-2)]",
          )}
        >
          {p === "monthly" ? "Monthly" : "Yearly"}
          {p === "yearly" && yearlyNote ? <span className="text-[11px] font-semibold text-success">{yearlyNote}</span> : null}
        </button>
      ))}
    </div>
  );
}
