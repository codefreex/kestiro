import * as React from "react";
import { Check } from "lucide-react";
import { cn } from "../../lib/cn";

export interface Step {
  id: string;
  label: string;
  /** One line under the label. */
  description?: string;
  /** Marked as skipped (optional step not done). */
  skipped?: boolean;
}

export interface StepperProps {
  steps: ReadonlyArray<Step>;
  /** Index of the current step. Steps before it are done. */
  current: number;
  /** Lets people go back to a finished step. */
  onStepClick?: (index: number) => void;
  orientation?: "horizontal" | "vertical";
  /** Name of the progress landmark. Default "Progress". */
  "aria-label"?: string;
  className?: string;
}

/** Progress through onboarding: done steps get a check, the current one is marked, later ones wait. */
export function Stepper({ steps, current, onStepClick, orientation = "horizontal", "aria-label": ariaLabel = "Progress", className }: StepperProps) {
  const vertical = orientation === "vertical";
  return (
    <nav aria-label={ariaLabel} className={className}>
      <ol className={cn("flex", vertical ? "flex-col gap-0" : "flex-wrap items-start gap-2")}>
        {steps.map((s, i) => {
          const state = i < current ? (s.skipped ? "skipped" : "done") : i === current ? "current" : "upcoming";
          const clickable = !!onStepClick && i < current;
          const marker = (
            <span
              aria-hidden
              className={cn(
                "flex size-6 shrink-0 items-center justify-center rounded-pill border text-[11px] font-semibold",
                state === "done" && "border-primary bg-primary text-on-primary",
                state === "current" && "border-primary bg-panel text-text shadow-[0_0_0_3px_var(--k-focus-ring)]",
                state === "upcoming" && "border-border-3 bg-panel text-text-2",
                state === "skipped" && "border-border-3 border-dashed bg-panel text-text-2",
              )}
            >
              {state === "done" ? <Check className="size-3.5" strokeWidth={3} /> : i + 1}
            </span>
          );
          const text = (
            <span className="flex min-w-0 flex-col text-left">
              <span className={cn("text-label", state === "upcoming" || state === "skipped" ? "text-text-2" : "text-text")}>{s.label}</span>
              {s.description ? <span className="text-[11px] leading-[14px] text-text-2">{s.description}</span> : null}
              <span className="sr-only">
                {state === "done" ? " (done)" : state === "current" ? " (current step)" : state === "skipped" ? " (skipped)" : " (not started)"}
              </span>
            </span>
          );
          const body = clickable ? (
            <button
              type="button"
              onClick={() => onStepClick!(i)}
              className="flex cursor-pointer items-start gap-2 rounded-menu p-1 hover:bg-hover focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus"
            >
              {marker}
              {text}
            </button>
          ) : (
            <div className="flex items-start gap-2 p-1">
              {marker}
              {text}
            </div>
          );
          return (
            <li
              key={s.id}
              aria-current={state === "current" ? "step" : undefined}
              className={cn("flex", vertical ? "flex-col" : "min-w-0 shrink-0 grow basis-[calc(50%-4px)] items-start gap-2 sm:flex-1")}
            >
              {body}
              {i < steps.length - 1 ? (
                <span
                  aria-hidden
                  className={cn(
                    vertical ? "ml-[15px] h-5 w-px" : "mt-[16px] hidden h-px min-w-4 flex-1 sm:block",
                    i < current ? "bg-primary" : "bg-border-2",
                  )}
                />
              ) : null}
            </li>
          );
        })}
      </ol>
    </nav>
  );
}
