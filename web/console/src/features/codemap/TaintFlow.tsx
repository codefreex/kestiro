import * as React from "react";
import { cn } from "@kestiro/ui";
import type { DataFlowStep } from "../../api";
import { useElementSize } from "./useComputedMap";

/** Customer words for each step's role (the same as the finding page's list). */
export const flowRoleWords: Record<NonNullable<DataFlowStep["role"]>, string> = { source: "Input enters", step: "Passes through", sink: "Reaches" };

export const NO_FLOW_TEXT = "This finding has no data flow: the problem is at one place in the code.";

export interface TaintFlowProps {
  steps: DataFlowStep[];
  /** Index (DataFlowStep.index) of the selected step. */
  selected?: number;
  onSelect?: (index: number) => void;
  /** "auto" picks a row when the steps fit side by side, else a column. */
  direction?: "auto" | "row" | "column";
  className?: string;
}

const NODE_MIN = 190;
const ARROW = 36;

function roleOf(s: DataFlowStep, i: number, n: number): NonNullable<DataFlowStep["role"]> {
  if (s.role) return s.role;
  return i === 0 ? "source" : i === n - 1 ? "sink" : "step";
}

/**
 * "How the input travels": the chain from where untrusted input enters, through each step, to
 * the line it reaches. Source in the high colour, sink in critical, steps neutral; arrows are SVG
 * paths. Each node is a button that selects the step (its lines show beside the diagram).
 */
export function TaintFlow({ steps, selected, onSelect, direction = "auto", className }: TaintFlowProps) {
  const [ref, size] = useElementSize<HTMLDivElement>();
  const sorted = React.useMemo(() => [...steps].sort((a, b) => a.index - b.index), [steps]);
  if (sorted.length < 2) return <p className={cn("text-body-sm text-text-2", className)}>{NO_FLOW_TEXT}</p>;
  const fitsRow = size.width >= sorted.length * NODE_MIN + (sorted.length - 1) * ARROW;
  const row = direction === "row" || (direction === "auto" && fitsRow);
  return (
    <div ref={ref} className={cn("w-full", className)}>
      <ol aria-label="How the input travels" className={cn("flex", row ? "flex-row items-stretch" : "flex-col items-stretch")} data-direction={row ? "row" : "column"}>
        {sorted.map((s, i) => {
          const role = roleOf(s, i, sorted.length);
          const isSel = selected === s.index;
          return (
            <li key={s.index} className={cn("flex", row ? "min-w-0 flex-1 flex-row items-center" : "flex-col items-stretch")}>
              <button
                type="button"
                onClick={() => onSelect?.(s.index)}
                aria-pressed={onSelect ? isSel : undefined}
                data-role={role}
                className={cn(
                  "group flex min-w-0 flex-1 flex-col gap-1 rounded-menu border bg-card px-3 py-2.5 text-left shadow-[var(--k-glass-highlight)] transition-colors duration-fast",
                  "focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus",
                  role === "source" ? "border-high/60" : role === "sink" ? "border-critical/60" : "border-border-2",
                  isSel ? "bg-selected ring-1 ring-focus" : "hover:bg-card-hover",
                )}
              >
                <span className="flex items-center gap-1.5 text-label font-medium">
                  <span aria-hidden className={cn("size-2 shrink-0 rounded-full", role === "source" ? "bg-high" : role === "sink" ? "bg-critical" : "border border-text-2")} />
                  <span className={role === "source" ? "text-high" : role === "sink" ? "text-critical" : "text-text-2"}>{flowRoleWords[role]}</span>
                </span>
                {s.location.file ? (
                  <span className="truncate font-mono text-[12px] text-text">
                    {s.location.file}:{s.location.start_line}
                  </span>
                ) : null}
                {s.symbol ? (
                  <span className="truncate text-label text-text-2">
                    <code className="font-mono">{s.symbol}</code>
                  </span>
                ) : null}
                {s.location.snippet ? <code className="truncate font-mono text-[11.5px] text-text-2">{s.location.snippet}</code> : null}
                {s.note ? <span className="text-label text-text-2">{s.note}</span> : null}
              </button>
              {i < sorted.length - 1 ? <Arrow row={row} /> : null}
            </li>
          );
        })}
      </ol>
    </div>
  );
}

function Arrow({ row }: { row: boolean }) {
  const id = React.useId().replace(/:/g, "");
  return row ? (
    <svg aria-hidden width={ARROW} height="14" viewBox={`0 0 ${ARROW} 14`} className="shrink-0 text-text-3">
      <defs>
        <marker id={id} viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7" orient="auto">
          <path d="M0 0 L8 4 L0 8 z" fill="currentColor" />
        </marker>
      </defs>
      <path d={`M4 7 H${ARROW - 6}`} stroke="currentColor" strokeWidth="1.5" fill="none" markerEnd={`url(#${id})`} />
    </svg>
  ) : (
    <svg aria-hidden width="14" height="26" viewBox="0 0 14 26" className="ml-5 shrink-0 text-text-3">
      <defs>
        <marker id={id} viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7" orient="auto">
          <path d="M0 0 L8 4 L0 8 z" fill="currentColor" />
        </marker>
      </defs>
      <path d="M7 3 V20" stroke="currentColor" strokeWidth="1.5" fill="none" markerEnd={`url(#${id})`} />
    </svg>
  );
}
