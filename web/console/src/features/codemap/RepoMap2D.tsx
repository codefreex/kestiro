import * as React from "react";
import { cn, useTheme } from "@kestiro/ui";
import { totalOf, type ComputedMap, type LayoutItem, type TreeNode } from "./buildTree";
import { MapTooltip } from "./MapTooltip";
import { nodeLabel } from "./describe";

/** At or below this many blocks the map is SVG (focusable blocks); above it, Canvas 2D. */
export const SVG_MAX_BLOCKS = 1500;

export interface RepoMap2DProps {
  map: ComputedMap;
  index: Map<string, TreeNode>;
  selectedId: string | null;
  onSelect?: (id: string) => void;
  /** Enter or double-click on a block. */
  onOpen?: (id: string) => void;
  /** The accessible summary ("Map of 46 files with open findings…"). */
  summary: string;
  /** A small, read-only map (the finding locator): no focus, no tooltip, others dimmed. */
  compact?: boolean;
  /** Compact only: write each block's file name and count inside it (for a few files). */
  labelAll?: boolean;
  className?: string;
}

const TONE_VAR = { critical: "--k-critical", high: "--k-high", medium: "--k-medium", lead: "--k-lead", none: "--k-text-3" } as const;

function cssVar(name: string, el?: Element | null): string {
  if (typeof window === "undefined") return "#888";
  return getComputedStyle(el ?? document.documentElement).getPropertyValue(name).trim() || "#888";
}

/** Approximate width of label text at 11px: enough to decide whether a name fits. */
function fits(text: string, w: number): boolean {
  return text.length * 6.4 + 8 <= w;
}

function shortName(n: TreeNode): string {
  return n.aggregated ? `${n.name}/ (${n.files})` : n.kind === "dir" ? `${n.name}/` : n.name;
}

/**
 * The squarified treemap in 2D. Folders are frames with their name in a band; files are blocks
 * coloured by the most serious proof, with the cap shape as a fill pattern (solid tint and a top
 * bar for confirmed, stripes for likely, dashed outline for unconfirmed).
 */
function RepoMap2DImpl(props: RepoMap2DProps) {
  return props.map.blocks <= SVG_MAX_BLOCKS ? <SvgMap {...props} /> : <CanvasMap {...props} />;
}

/* ------------------------------------------------------------------------------------- SVG */

function SvgMap({ map, index, selectedId, onSelect, onOpen, summary, compact, labelAll, className }: RepoMap2DProps) {
  const uid = React.useId().replace(/:/g, "");
  const leaves = React.useMemo(() => map.items.filter((i) => i.leaf), [map]);
  const [focusId, setFocusId] = React.useState<string | null>(null);
  const [hover, setHover] = React.useState<{ id: string; x: number; y: number } | null>(null);
  const refs = React.useRef(new Map<string, SVGGElement>());
  const host = React.useRef<HTMLDivElement>(null);
  const roving = focusId && leaves.some((l) => l.id === focusId) ? focusId : selectedId && leaves.some((l) => l.id === selectedId) ? selectedId : leaves[0]?.id;

  const move = (id: string) => {
    setFocusId(id);
    refs.current.get(id)?.focus();
  };
  const onKey = (e: React.KeyboardEvent, it: LayoutItem) => {
    const i = leaves.findIndex((l) => l.id === it.id);
    let handled = true;
    if (e.key === "ArrowRight" || e.key === "ArrowDown") {
      if (i < leaves.length - 1) move(leaves[i + 1]!.id);
    } else if (e.key === "ArrowLeft" || e.key === "ArrowUp") {
      if (i > 0) move(leaves[i - 1]!.id);
    } else if (e.key === "Home") move(leaves[0]!.id);
    else if (e.key === "End") move(leaves[leaves.length - 1]!.id);
    else if (e.key === "Enter") {
      onSelect?.(it.id);
      onOpen?.(it.id);
    } else if (e.key === " ") onSelect?.(it.id);
    else handled = false;
    if (handled) e.preventDefault();
  };

  const pointAt = (e: React.PointerEvent, id: string) => {
    const r = host.current?.getBoundingClientRect();
    if (r) setHover({ id, x: e.clientX - r.left, y: e.clientY - r.top });
  };
  // The selected block, or (when it is too small to draw) the nearest folder that is drawn.
  const sel = React.useMemo(() => {
    let id: string | null = selectedId;
    while (id !== null) {
      const hit = map.items.find((i) => i.id === id);
      if (hit) return hit;
      id = index.get(id)?.parent ?? null;
      if (id === "") return undefined;
    }
    return undefined;
  }, [map, index, selectedId]);
  const tones = ["critical", "high", "medium", "lead"] as const;
  // The label of the selected file wins: a label that it would be printed over is left out.
  const named = compact && sel && selectedId ? index.get(selectedId) : undefined;
  const spot = named && sel ? selectedSpot(named, sel, map.width, map.height) : null;
  const free = (x: number, baseline: number, width: number, height: number) => {
    const top = baseline - 11;
    return !spot || x + width <= spot.x || x >= spot.x + spot.width || top + height <= spot.y - 11 || top >= spot.y + 3;
  };

  return (
    <div ref={host} className={cn("relative h-full w-full", className)}>
      <svg
        role={compact ? "img" : "group"}
        aria-label={summary}
        viewBox={`0 0 ${map.width} ${map.height}`}
        width="100%"
        height="100%"
        preserveAspectRatio="none"
        className="block"
        onPointerLeave={() => setHover(null)}
      >
        <defs>
          {(compact ? [] : tones).map((t) => (
            <pattern key={t} id={`${uid}-hatch-${t}`} patternUnits="userSpaceOnUse" width="6" height="6" patternTransform="rotate(45)">
              <rect width="6" height="6" style={{ fill: `color-mix(in srgb, var(${TONE_VAR[t]}) 12%, transparent)` }} />
              <line x1="1.5" y1="0" x2="1.5" y2="6" strokeWidth="2.2" style={{ stroke: `var(${TONE_VAR[t]})` }} />
            </pattern>
          ))}
        </defs>
        {map.items.map((it) => {
          const n = index.get(it.id);
          if (!n) return null;
          if (!it.leaf) {
            return (
              <g key={`d:${it.id}`} aria-hidden>
                <rect x={it.x + 0.5} y={it.y + 0.5} width={Math.max(0, it.w - 1)} height={Math.max(0, it.h - 1)} rx={3} style={{ fill: "var(--k-hover)", stroke: "var(--k-border-1)" }} />
                {it.band && it.depth <= 3 && fits(shortName(n), it.w) && (!compact || labelAll) && free(it.x + 5, it.y + 11, shortName(n).length * 6.4, 14) ? (
                  <text x={it.x + 5} y={it.y + 11} className="fill-text-2 font-mono" style={{ fontSize: 10 }}>
                    {shortName(n)}
                  </text>
                ) : null}
              </g>
            );
          }
          const x = it.x + 1;
          const y = it.y + 1;
          const w = Math.max(0, it.w - 2);
          const h = Math.max(0, it.h - 2);
          const c = `var(${TONE_VAR[n.tone]})`;
          const dim = compact && selectedId && it.id !== selectedId;
          // The small locator only says where the file sits: quiet neutral blocks, the file in a soft
          // purple (its outline is drawn below). Severity and proof are in the words next to it.
          const quiet = compact ? (
            <rect x={x} y={y} width={w} height={h} rx={2} strokeWidth={1} style={it.id === selectedId ? { fill: "var(--k-selected)", stroke: "var(--k-border-2)" } : { fill: "var(--k-hover)", stroke: "var(--k-border-2)" }} />
          ) : null;
          // Compact labels: every block when there are few (name, then the count); the selected
          // block always gets its label below, outside this loop, so it shows at any size.
          const label = compact && labelAll && it.id !== selectedId && free(x + 6, y + 14, labelWidth(n), h >= 34 ? 29 : 14) ? compactLabel(n, w, h, x, y) : null;
          const block = quiet ?? (
            <>
              {n.cap === "solid" ? (
                <>
                  <rect x={x} y={y} width={w} height={h} rx={2} style={{ fill: `color-mix(in srgb, ${c} 30%, transparent)`, stroke: c }} strokeWidth={1} />
                  <rect x={x} y={y} width={w} height={Math.min(3, h)} rx={1} style={{ fill: c }} />
                </>
              ) : n.cap === "hatched" ? (
                <rect x={x} y={y} width={w} height={h} rx={2} style={{ fill: `url(#${uid}-hatch-${n.tone})`, stroke: c }} strokeWidth={1} />
              ) : n.cap === "outline" ? (
                <rect x={x + 0.75} y={y + 0.75} width={Math.max(0, w - 1.5)} height={Math.max(0, h - 1.5)} rx={2} style={{ fill: `color-mix(in srgb, ${c} 8%, transparent)`, stroke: c }} strokeWidth={1.5} strokeDasharray="4 3" />
              ) : (
                <rect x={x} y={y} width={w} height={h} rx={2} style={{ fill: "var(--k-card)", stroke: "var(--k-border-2)" }} strokeWidth={1} />
              )}
              {!compact && w > 44 && h > 22 && fits(shortName(n), w) ? (
                <>
                  {/* A solid chip under the name, so it stays readable on the hatch. */}
                  <rect x={x + 2} y={y + 3} width={Math.min(w - 4, shortName(n).length * 6.8 + 6)} height={16} rx={3} className="pointer-events-none" style={{ fill: "var(--k-bg)", opacity: 0.88 }} />
                  <text x={x + 5} y={y + 15} className="pointer-events-none fill-text font-mono" style={{ fontSize: 11 }}>
                    {shortName(n)}
                  </text>
                </>
              ) : null}
            </>
          );
          if (compact) {
            return (
              <g key={it.id} aria-hidden opacity={dim ? 0.85 : 1}>
                {/* Blocks too small for a label still name their file on hover. */}
                <title>{shortName(n)}</title>
                {block}
                {label}
              </g>
            );
          }
          return (
            <g
              key={it.id}
              ref={(el) => {
                if (el) refs.current.set(it.id, el);
                else refs.current.delete(it.id);
              }}
              role="button"
              tabIndex={it.id === roving ? 0 : -1}
              aria-label={nodeLabel(n)}
              aria-pressed={it.id === selectedId}
              data-node-id={it.id}
              className="cursor-pointer outline-none [&:focus-visible>.cm-focus]:opacity-100"
              onClick={() => {
                setFocusId(it.id);
                onSelect?.(it.id);
              }}
              onDoubleClick={() => onOpen?.(it.id)}
              onKeyDown={(e) => onKey(e, it)}
              onFocus={() => setFocusId(it.id)}
              onPointerMove={(e) => pointAt(e, it.id)}
            >
              {block}
              <rect className="cm-focus opacity-0" x={it.x + 0.5} y={it.y + 0.5} width={Math.max(0, it.w - 1)} height={Math.max(0, it.h - 1)} rx={3} fill="none" strokeWidth={2} style={{ stroke: "var(--k-focus)" }} />
            </g>
          );
        })}
        {sel ? (
          <rect
            aria-hidden
            {...markerBox(sel, compact ? 12 : 0, map.width, map.height)}
            rx={3}
            fill="none"
            strokeWidth={compact ? 2.5 : 2}
            className="pointer-events-none"
            style={{ stroke: "var(--k-brand-bright, var(--k-focus))" }}
          />
        ) : null}
        {spot ? (
          <text aria-hidden x={spot.x} y={spot.y} className="pointer-events-none fill-text font-mono" style={{ ...labelStyle, fontWeight: 500 }} data-testid="locator-label">
            {spot.text}
          </text>
        ) : null}
      </svg>
      {hover && !compact ? <MapTooltip node={index.get(hover.id)} x={hover.x} y={hover.y} bounds={host.current} /> : null}
    </div>
  );
}

/** The selection outline: the block inset by half a pixel, at least `min` px each way (so a tiny file still shows), kept in the box. */
function markerBox(r: LayoutItem, min: number, width: number, height: number) {
  const w = Math.max(min, r.w - 1);
  const h = Math.max(min, r.h - 1);
  const x = Math.min(Math.max(0.5, r.x + r.w / 2 - w / 2), width - w - 0.5);
  const y = Math.min(Math.max(0.5, r.y + r.h / 2 - h / 2), height - h - 0.5);
  return { x, y, width: Math.max(0, w), height: Math.max(0, h) };
}

const labelStyle: React.CSSProperties = { fontSize: 11, paintOrder: "stroke", stroke: "var(--k-panel)", strokeWidth: 3, strokeLinejoin: "round" };

function openWords(n: TreeNode): string {
  const t = totalOf(n.counts);
  return `${t} open`;
}

/** Room that compactLabel takes: the longer of its two lines. */
function labelWidth(n: TreeNode): number {
  return Math.max(shortName(n).length, openWords(n).length) * 6.4;
}

/** Name and count inside a block, when they fit (two lines, or one, or nothing). */
function compactLabel(n: TreeNode, w: number, h: number, x: number, y: number): React.ReactNode {
  const name = shortName(n);
  if (!fits(name, w) || h < 18) return null;
  return (
    <text x={x + 6} y={y + 14} className="pointer-events-none fill-text-2 font-mono" style={labelStyle}>
      {name}
      {h >= 34 ? (
        <tspan x={x + 6} dy={15} className="fill-text-3 font-sans">
          {openWords(n)}
        </tspan>
      ) : null}
    </text>
  );
}

/** Where the finding's file is named, at any size: inside its block when it fits, else just outside it. */
function selectedSpot(n: TreeNode, r: LayoutItem, width: number, height: number) {
  const text = `${shortName(n)} · ${openWords(n)}`;
  const tw = text.length * 6.4;
  const inside = r.w >= tw + 12 && r.h >= 20;
  // Outside the block, keep clear of its outline (which is at least 12px).
  const m = markerBox(r, 12, width, height);
  const x = inside ? r.x + 6 : Math.max(4, Math.min(m.x, width - tw - 4));
  const y = inside ? r.y + 15 : m.y + m.height + 15 <= height ? m.y + m.height + 13 : Math.max(12, m.y - 5);
  return { text, x, y, width: tw };
}

/* ---------------------------------------------------------------------------------- Canvas */

function CanvasMap({ map, index, selectedId, onSelect, onOpen, summary, className }: RepoMap2DProps) {
  const canvas = React.useRef<HTMLCanvasElement>(null);
  const host = React.useRef<HTMLDivElement>(null);
  const { theme: resolved } = useTheme();
  const [hover, setHover] = React.useState<{ id: string; x: number; y: number } | null>(null);
  const leaves = React.useMemo(() => map.items.filter((i) => i.leaf), [map]);

  React.useEffect(() => {
    const cv = canvas.current;
    if (!cv) return;
    const ctx = cv.getContext("2d");
    if (!ctx) return;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const box = cv.getBoundingClientRect();
    cv.width = Math.max(1, Math.round(box.width * dpr));
    cv.height = Math.max(1, Math.round(box.height * dpr));
    ctx.setTransform((cv.width / map.width) || 1, 0, 0, (cv.height / map.height) || 1, 0, 0);
    ctx.clearRect(0, 0, map.width, map.height);
    const col = {
      critical: cssVar("--k-critical", cv),
      high: cssVar("--k-high", cv),
      medium: cssVar("--k-medium", cv),
      lead: cssVar("--k-lead", cv),
      none: cssVar("--k-text-3", cv),
      frame: cssVar("--k-hover", cv),
      border: cssVar("--k-border-1", cv),
      border2: cssVar("--k-border-2", cv),
      card: cssVar("--k-card", cv),
      text2: cssVar("--k-text-2", cv),
      sel: cssVar("--k-brand-bright", cv) || cssVar("--k-focus", cv),
    };
    const hatch = new Map<string, CanvasPattern | null>();
    const hatchFor = (tone: keyof typeof TONE_VAR) => {
      if (!hatch.has(tone)) {
        const p = document.createElement("canvas");
        p.width = p.height = 6;
        const g = p.getContext("2d");
        if (g) {
          g.strokeStyle = col[tone];
          g.lineWidth = 2;
          g.beginPath();
          g.moveTo(0, 6);
          g.lineTo(6, 0);
          g.stroke();
        }
        hatch.set(tone, ctx.createPattern(p, "repeat"));
      }
      return hatch.get(tone) ?? col[tone];
    };
    ctx.font = "10px 'JetBrains Mono', monospace";
    for (const it of map.items) {
      const n = index.get(it.id);
      if (!n) continue;
      if (!it.leaf) {
        ctx.fillStyle = col.frame;
        ctx.strokeStyle = col.border;
        ctx.lineWidth = 1;
        ctx.fillRect(it.x, it.y, it.w, it.h);
        ctx.strokeRect(it.x + 0.5, it.y + 0.5, it.w - 1, it.h - 1);
        if (it.band && it.depth <= 2 && fits(shortName(n), it.w)) {
          ctx.fillStyle = col.text2;
          ctx.fillText(shortName(n), it.x + 5, it.y + 11);
        }
        continue;
      }
      const x = it.x + 0.5;
      const y = it.y + 0.5;
      const w = Math.max(0, it.w - 1);
      const h = Math.max(0, it.h - 1);
      if (w < 0.5 || h < 0.5) continue;
      const c = col[n.tone];
      if (n.cap === "solid") {
        ctx.globalAlpha = 0.3;
        ctx.fillStyle = c;
        ctx.fillRect(x, y, w, h);
        ctx.globalAlpha = 1;
        ctx.fillRect(x, y, w, Math.min(3, h));
      } else if (n.cap === "hatched") {
        ctx.fillStyle = hatchFor(n.tone as keyof typeof TONE_VAR);
        ctx.fillRect(x, y, w, h);
      } else if (n.cap === "outline") {
        ctx.setLineDash([4, 3]);
        ctx.strokeStyle = c;
        ctx.lineWidth = 1.2;
        ctx.strokeRect(x + 0.5, y + 0.5, w - 1, h - 1);
        ctx.setLineDash([]);
      } else {
        ctx.fillStyle = col.card;
        ctx.fillRect(x, y, w, h);
      }
      if (w > 3 && h > 3) {
        ctx.strokeStyle = n.cap === "none" ? col.border2 : c;
        ctx.lineWidth = 0.5;
        if (n.cap !== "outline") ctx.strokeRect(x, y, w, h);
      }
    }
    const sel = selectedId ? map.items.find((i) => i.id === selectedId) : undefined;
    if (sel) {
      ctx.strokeStyle = col.sel;
      ctx.lineWidth = 2;
      ctx.strokeRect(sel.x + 1, sel.y + 1, sel.w - 2, sel.h - 2);
    }
  }, [map, index, selectedId, resolved]);

  const hit = (e: React.PointerEvent | React.MouseEvent): LayoutItem | undefined => {
    const cv = canvas.current;
    if (!cv) return;
    const r = cv.getBoundingClientRect();
    const x = ((e.clientX - r.left) / r.width) * map.width;
    const y = ((e.clientY - r.top) / r.height) * map.height;
    for (let i = leaves.length - 1; i >= 0; i--) {
      const it = leaves[i]!;
      if (x >= it.x && x <= it.x + it.w && y >= it.y && y <= it.y + it.h) return it;
    }
  };

  return (
    <div ref={host} className={cn("relative h-full w-full", className)}>
      {/* The tree view next to the map takes keyboard input for the canvas (redesign spec 6.6). */}
      <canvas
        ref={canvas}
        role="img"
        aria-label={summary}
        className="block h-full w-full cursor-pointer"
        onPointerMove={(e) => {
          const it = hit(e);
          const r = host.current?.getBoundingClientRect();
          setHover(it && r ? { id: it.id, x: e.clientX - r.left, y: e.clientY - r.top } : null);
        }}
        onPointerLeave={() => setHover(null)}
        onClick={(e) => {
          const it = hit(e);
          if (it) onSelect?.(it.id);
        }}
        onDoubleClick={(e) => {
          const it = hit(e);
          if (it) onOpen?.(it.id);
        }}
      />
      {hover ? <MapTooltip node={index.get(hover.id)} x={hover.x} y={hover.y} bounds={host.current} /> : null}
    </div>
  );
}

/** Memoized: the page re-renders on every status poll; the map and tree only when their data changes. */
export const RepoMap2D = React.memo(RepoMap2DImpl);
