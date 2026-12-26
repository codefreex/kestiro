import * as React from "react";
import { cn } from "../../lib/cn";

export interface SkeletonProps extends React.HTMLAttributes<HTMLDivElement> {
  width?: number | string;
  height?: number | string;
  /** Rounded like a pill (avatars, dots). */
  circle?: boolean;
}

/** A placeholder block that pulses while content loads. Hidden from screen readers. */
export function Skeleton({ width, height = 12, circle, className, style, ...rest }: SkeletonProps) {
  return (
    <div
      aria-hidden
      className={cn("animate-k-pulse bg-hover", circle ? "rounded-pill" : "rounded-[4px]", className)}
      style={{ width, height, ...style }}
      {...rest}
    />
  );
}

/** Several text lines; the last one is shorter. */
export function SkeletonText({ lines = 3, className }: { lines?: number; className?: string }) {
  return (
    <div aria-hidden className={cn("flex flex-col gap-2", className)}>
      {Array.from({ length: lines }, (_, i) => (
        <Skeleton key={i} width={i === lines - 1 && lines > 1 ? "60%" : "100%"} />
      ))}
    </div>
  );
}

/** Table-shaped placeholder: header plus rows. */
export function SkeletonTable({ rows = 6, columns = 4, className }: { rows?: number; columns?: number; className?: string }) {
  return (
    <div aria-hidden className={cn("flex flex-col", className)}>
      <div className="flex h-8 items-center gap-4 border-b border-border-1 px-2.5">
        {Array.from({ length: columns }, (_, c) => (
          <Skeleton key={c} width={c === 0 ? "30%" : "14%"} height={10} />
        ))}
      </div>
      {Array.from({ length: rows }, (_, r) => (
        <div key={r} className="flex h-10 items-center gap-4 border-b border-border-1 px-2.5">
          {Array.from({ length: columns }, (_, c) => (
            <Skeleton key={c} width={c === 0 ? `${40 - (r % 3) * 6}%` : "12%"} />
          ))}
        </div>
      ))}
    </div>
  );
}
