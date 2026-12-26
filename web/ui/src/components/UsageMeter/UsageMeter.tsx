import * as React from "react";
import { cn } from "../../lib/cn";

export interface UsageMeterProps {
  /** What is measured: "Scans this month". */
  label: string;
  used: number;
  /** The plan limit. Leave undefined for unlimited. */
  limit?: number;
  /** Unit for the text: "scans", "GB", "seats". */
  unit?: string;
  /** Warn (amber) from this share of the limit. Default 0.8. */
  warnAt?: number;
  /** Format numbers (currency, bytes). Default: locale number. */
  format?: (n: number) => string;
  /** One line under the bar: "Resets on 1 January". */
  hint?: React.ReactNode;
  className?: string;
}

/**
 * Used against a plan limit, with the numbers in text ("1,240 of 2,000 scans, 62%"), so it never
 * relies on the bar alone. Amber near the limit, red at it.
 */
export function UsageMeter({ label, used, limit, unit, warnAt = 0.8, format = (n) => n.toLocaleString("en-US"), hint, className }: UsageMeterProps) {
  const id = React.useId();
  const unlimited = limit === undefined;
  const ratio = unlimited || limit === 0 ? 0 : used / limit;
  const pct = Math.min(100, Math.round(ratio * 100));
  const level = unlimited ? "ok" : ratio >= 1 ? "full" : ratio >= warnAt ? "warn" : "ok";
  const unitText = unit ? ` ${unit}` : "";
  const text = unlimited ? `${format(used)}${unitText} used, no limit` : `${format(used)} of ${format(limit)}${unitText} (${pct}%)`;
  return (
    <div className={cn("flex flex-col gap-1.5", className)}>
      <div className="flex items-baseline justify-between gap-3">
        <span id={`${id}-label`} className="text-label text-text">
          {label}
        </span>
        <span className="text-label font-normal text-text-2 tabular-nums">{text}</span>
      </div>
      <div
        role="meter"
        aria-labelledby={`${id}-label`}
        aria-valuemin={0}
        aria-valuemax={unlimited ? Math.max(used, 1) : limit}
        aria-valuenow={used}
        aria-valuetext={text + (level === "full" ? ". Limit reached." : level === "warn" ? ". Close to the limit." : "")}
        className="h-1.5 overflow-hidden rounded-[3px] bg-hover"
      >
        <span
          className={cn("block h-full rounded-[3px]", level === "full" ? "bg-critical" : level === "warn" ? "bg-medium" : "bg-primary")}
          style={{ width: `${unlimited ? 0 : pct}%` }}
        />
      </div>
      {level !== "ok" || hint ? (
        <p className="text-[11px] leading-[14px] text-text-2">
          {level === "full" ? "Limit reached. " : level === "warn" ? "Close to the limit. " : ""}
          {hint}
        </p>
      ) : null}
    </div>
  );
}
