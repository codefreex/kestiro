import * as React from "react";
import { cn } from "../../lib/cn";
import { Spinner } from "../Spinner/Spinner";

export type Status = "live" | "running" | "waiting" | "failed" | "stopped" | "done" | "idle";

export const statusLabels: Record<Status, string> = {
  live: "Live",
  running: "Running",
  waiting: "Needs approval",
  failed: "Failed",
  stopped: "Stopped",
  done: "Done",
  idle: "Idle",
};

const dot: Record<Status, string> = {
  live: "bg-success shadow-glow-live",
  running: "bg-primary animate-k-pulse",
  waiting: "bg-medium",
  failed: "bg-critical",
  stopped: "bg-critical rounded-[2px]",
  done: "bg-success",
  idle: "bg-text-3",
};

export interface StatusPillProps extends Omit<React.HTMLAttributes<HTMLSpanElement>, "children"> {
  status: Status;
  /** Replace the text with an outcome: "2 verified · PR #41", "running 60%". */
  children?: React.ReactNode;
  /** Outlined pill (status bar) instead of bare dot + text (table cells). */
  outlined?: boolean;
  /**
   * Thinking loader: while running, a spinner and a softly pulsing label; when it turns "done",
   * the spinner settles into a check that draws once. Use it for work in progress that a person
   * is waiting on (a scan step, a proof run). The label is always real state, never invented.
   */
  thinking?: boolean;
}

function DrawnCheck() {
  return (
    <svg aria-hidden viewBox="0 0 16 16" className="size-3.5 shrink-0 text-success" data-check="">
      <path
        d="M3.5 8.5l3 3 6-7"
        fill="none"
        stroke="currentColor"
        strokeWidth="2"
        strokeLinecap="round"
        strokeLinejoin="round"
        strokeDasharray="16"
        strokeDashoffset="16"
        style={{ animation: "k-draw 300ms cubic-bezier(0.2,0,0,1) forwards" }}
      />
    </svg>
  );
}

/** A status dot plus text. The text carries the meaning; the dot is a second signal. */
export function StatusPill({ status, children, outlined, thinking, className, ...rest }: StatusPillProps) {
  const label = children ?? statusLabels[status];
  const marker =
    thinking && status === "running" ? (
      <Spinner size={12} className="text-brand-on-surface" />
    ) : thinking && status === "done" ? (
      <DrawnCheck />
    ) : (
      <span aria-hidden className={cn("size-2 shrink-0 rounded-pill", dot[status])} />
    );
  return (
    <span
      data-status={status}
      data-thinking={thinking ? "true" : undefined}
      className={cn(
        "inline-flex items-center gap-1.5 text-label whitespace-nowrap text-text",
        outlined && "h-5 rounded-pill border border-border-2 px-[7px] text-micro",
        className,
      )}
      {...rest}
    >
      {marker}
      <span className={cn(thinking && status === "running" && "animate-k-shimmer")}>{label}</span>
    </span>
  );
}
