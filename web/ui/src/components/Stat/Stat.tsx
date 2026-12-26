import * as React from "react";
import { ArrowDownRight, ArrowUpRight, Minus } from "lucide-react";
import { cn } from "../../lib/cn";

export interface StatProps extends React.HTMLAttributes<HTMLDivElement> {
  /** What is counted: "Verified critical findings". */
  label: string;
  /** The number, already formatted: "3", "$1,240", "98.2%". */
  value: React.ReactNode;
  /** Change since the last period. */
  delta?: {
    /** "+2", "−12%". */
    value: string;
    direction: "up" | "down" | "flat";
    /** Whether this direction is good. Colors follow it, not the arrow. */
    good?: boolean;
    /** "since last week". */
    period?: string;
  };
  /** One line of context under the value. */
  hint?: React.ReactNode;
  /** Icon at the top right. */
  icon?: React.ReactNode;
  /** Tiny chart or meter under the value. */
  footer?: React.ReactNode;
  /** Sample data must say so. */
  sample?: boolean;
}

/** A KPI tile: label, number, change and context. */
export function Stat({ label, value, delta, hint, icon, footer, sample, className, ...rest }: StatProps) {
  const DeltaIcon = delta?.direction === "up" ? ArrowUpRight : delta?.direction === "down" ? ArrowDownRight : Minus;
  const deltaColor = !delta || delta.direction === "flat" || delta.good === undefined ? "text-text-2" : delta.good ? "text-success" : "text-critical";
  return (
    <div className={cn("flex flex-col gap-1 rounded-panel border border-border-1 bg-card p-4", className)} {...rest}>
      <div className="flex items-start gap-2">
        <p className="min-w-0 flex-1 text-label text-text-2">{label}</p>
        {sample ? <span className="text-[11px] font-semibold text-text-2">Sample data</span> : null}
        {icon ? <span aria-hidden className="inline-flex text-text-2 [&_svg]:size-4">{icon}</span> : null}
      </div>
      <p className="font-display text-[28px] leading-8 font-semibold tracking-[-0.02em] text-text tabular-nums">{value}</p>
      {delta ? (
        <p className={cn("inline-flex items-center gap-1 text-label", deltaColor)}>
          <DeltaIcon aria-hidden className="size-3.5" />
          <span>
            {delta.value}
            {delta.period ? <span className="font-normal text-text-2"> {delta.period}</span> : null}
          </span>
        </p>
      ) : null}
      {hint ? <p className="text-label font-normal text-text-2">{hint}</p> : null}
      {footer ? <div className="mt-1">{footer}</div> : null}
    </div>
  );
}
