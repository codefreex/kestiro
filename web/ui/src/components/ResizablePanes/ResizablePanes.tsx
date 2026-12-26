import * as React from "react";
import { cn } from "../../lib/cn";
import { usePersistentState } from "../../lib/persist";

export interface ResizablePanesProps {
  /** The main pane (the page). */
  children: React.ReactNode;
  /** The right work area: code, data flow, call inspector. Nothing renders on the right without it. */
  aside?: React.ReactNode;
  /** Remembers the width per page: stored as `kestiro.panes.<storageKey>`. */
  storageKey?: string;
  /** Accessible name of the right pane and its separator: "Details". */
  asideLabel?: string;
  /** Default width of the right pane as a fraction of the whole. Default 0.4. */
  defaultFraction?: number;
  /** Smallest right pane in px. Default 380. */
  minPx?: number;
  /** Largest right pane as a fraction. Default 0.6. */
  maxFraction?: number;
  className?: string;
}

const STEP = 16;
const BIG_STEP = 64;

/**
 * Two panes side by side with a draggable, keyboard-operable separator (role="separator",
 * arrow keys move it 16px, Shift 64px, Home and End jump to the limits). With focus inside the
 * right pane, `[` narrows it and `]` widens it. The width is remembered per page.
 */
export function ResizablePanes({
  children,
  aside,
  storageKey,
  asideLabel = "Details",
  defaultFraction = 0.4,
  minPx = 380,
  maxFraction = 0.6,
  className,
}: ResizablePanesProps) {
  const rootRef = React.useRef<HTMLDivElement>(null);
  const asideId = React.useId();
  const [stored, setStored] = usePersistentState<number | null>(storageKey ? `kestiro.panes.${storageKey}` : null, null);
  const [local, setLocal] = React.useState<number | null>(null);
  const [total, setTotal] = React.useState(1200);
  const dragging = React.useRef<{ startX: number; startW: number } | null>(null);

  React.useLayoutEffect(() => {
    const el = rootRef.current;
    if (!el) return;
    const measure = () => {
      const w = el.offsetWidth || el.getBoundingClientRect().width;
      if (w > 0) setTotal(w);
    };
    measure();
    if (typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(() => measure());
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const max = Math.max(minPx, Math.round(total * maxFraction));
  const clamp = React.useCallback((px: number) => Math.round(Math.min(max, Math.max(minPx, px))), [max, minPx]);
  const width = clamp(local ?? stored ?? total * defaultFraction);

  const commit = (px: number) => {
    const next = clamp(px);
    setLocal(next);
    setStored(next);
  };

  if (!aside) return <div className={cn("min-w-0", className)}>{children}</div>;

  const onSeparatorKey = (e: React.KeyboardEvent) => {
    const step = e.shiftKey ? BIG_STEP : STEP;
    // The separator sits on the left edge of the right pane: moving it left widens the pane.
    if (e.key === "ArrowLeft") commit(width + step);
    else if (e.key === "ArrowRight") commit(width - step);
    else if (e.key === "Home") commit(max);
    else if (e.key === "End") commit(minPx);
    else return;
    e.preventDefault();
  };

  const onAsideKey = (e: React.KeyboardEvent) => {
    if (e.defaultPrevented || e.metaKey || e.ctrlKey || e.altKey) return;
    const t = e.target as HTMLElement;
    if (t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName)) return;
    if (e.key === "[") commit(width - STEP);
    else if (e.key === "]") commit(width + STEP);
    else return;
    e.preventDefault();
  };

  return (
    <div ref={rootRef} className={cn("flex min-h-0 min-w-0", className)}>
      <div className="min-w-0 flex-1">{children}</div>
      <div
        role="separator"
        tabIndex={0}
        aria-orientation="vertical"
        aria-label={`Resize ${asideLabel.toLowerCase()}`}
        aria-controls={asideId}
        aria-valuemin={minPx}
        aria-valuemax={max}
        aria-valuenow={width}
        aria-valuetext={`${width} pixels wide`}
        onKeyDown={onSeparatorKey}
        onPointerDown={(e) => {
          if (e.button !== 0) return;
          (e.currentTarget as HTMLElement).setPointerCapture?.(e.pointerId);
          dragging.current = { startX: e.clientX, startW: width };
        }}
        onPointerMove={(e) => {
          const d = dragging.current;
          if (!d) return;
          setLocal(clamp(d.startW + (d.startX - e.clientX)));
        }}
        onPointerUp={() => {
          if (dragging.current) setStored(width);
          dragging.current = null;
        }}
        onPointerCancel={() => {
          dragging.current = null;
        }}
        className="group relative z-10 -mx-1 w-2 shrink-0 cursor-col-resize touch-none outline-none select-none"
      >
        <span
          aria-hidden
          className="absolute inset-y-0 left-1/2 w-px -translate-x-1/2 bg-border-1 transition-colors duration-120 group-hover:bg-border-3 group-focus-visible:w-0.5 group-focus-visible:bg-focus group-focus-visible:shadow-[0_0_0_4px_var(--k-focus-ring)]"
        />
      </div>
      <aside id={asideId} aria-label={asideLabel} style={{ width }} onKeyDown={onAsideKey} className="min-h-0 shrink-0 overflow-y-auto">
        {aside}
      </aside>
    </div>
  );
}
