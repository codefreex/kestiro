import * as React from "react";
import { cn } from "../../lib/cn";
import { useDelayedFlag } from "../../lib/hooks";
import { SkeletonTable, SkeletonText } from "../Skeleton/Skeleton";
import { Spinner } from "../Spinner/Spinner";

export interface LoadingStateProps {
  /** True while loading. */
  loading: boolean;
  /** "spinner" (default), "skeleton" (text lines) or "table" (table-shaped skeleton). */
  variant?: "spinner" | "skeleton" | "table";
  /** Says what is loading: "Loading findings". Read by screen readers; shown next to the spinner. */
  label?: string;
  /** Nothing shows before this many ms, so fast loads never flash. Default 250. */
  delay?: number;
  /** Rows for the skeleton variants. */
  rows?: number;
  /** The loaded content. Rendered when `loading` is false. */
  children?: React.ReactNode;
  className?: string;
}

/**
 * Loading indicator that appears only after 250 ms. Before that the area is empty (but marked
 * busy), so quick loads never flash a spinner.
 */
export function LoadingState({ loading, variant = "spinner", label = "Loading", delay = 250, rows = 4, children, className }: LoadingStateProps) {
  const show = useDelayedFlag(loading, delay);
  if (!loading) return <>{children}</>;
  return (
    <div aria-busy="true" aria-live="polite" className={cn("w-full", className)} data-loading-visible={show || undefined}>
      {show ? (
        variant === "spinner" ? (
          <div role="status" className="flex items-center justify-center gap-2 py-10 text-body-sm text-text-2">
            <Spinner size={16} />
            <span>{label}</span>
          </div>
        ) : (
          <div role="status">
            <span className="sr-only">{label}</span>
            {variant === "table" ? <SkeletonTable rows={rows} /> : <SkeletonText lines={rows} />}
          </div>
        )
      ) : null}
    </div>
  );
}
