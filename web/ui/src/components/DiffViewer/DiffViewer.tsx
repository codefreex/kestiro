import * as React from "react";
import { ChevronsUpDown } from "lucide-react";
import { cn } from "../../lib/cn";
import { CopyButton } from "../CodeBlock/CodeBlock";

export type DiffLineKind = "context" | "add" | "del";

export interface DiffLine {
  kind: DiffLineKind;
  text: string;
  /** Line number in the old file (context and del). */
  oldNumber?: number;
  /** Line number in the new file (context and add). */
  newNumber?: number;
}

export interface DiffHunk {
  header: string;
  lines: DiffLine[];
}

export interface ParsedDiff {
  oldPath?: string;
  newPath?: string;
  hunks: DiffHunk[];
  additions: number;
  deletions: number;
}

/** Parse one file's unified diff (git diff output). */
export function parseUnifiedDiff(diff: string): ParsedDiff {
  const out: ParsedDiff = { hunks: [], additions: 0, deletions: 0 };
  let hunk: DiffHunk | null = null;
  let oldN = 0;
  let newN = 0;
  for (const raw of diff.replace(/\r\n/g, "\n").split("\n")) {
    if (raw.startsWith("diff --git") || raw.startsWith("index ")) continue;
    if (raw.startsWith("--- ")) {
      out.oldPath = raw.slice(4).replace(/^a\//, "");
      continue;
    }
    if (raw.startsWith("+++ ")) {
      out.newPath = raw.slice(4).replace(/^b\//, "");
      continue;
    }
    const m = raw.match(/^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@(.*)$/);
    if (m) {
      oldN = Number(m[1]);
      newN = Number(m[2]);
      hunk = { header: raw, lines: [] };
      out.hunks.push(hunk);
      continue;
    }
    if (!hunk || raw.startsWith("\\")) continue;
    const sign = raw[0];
    const text = raw.slice(1);
    if (sign === "+") {
      hunk.lines.push({ kind: "add", text, newNumber: newN++ });
      out.additions++;
    } else if (sign === "-") {
      hunk.lines.push({ kind: "del", text, oldNumber: oldN++ });
      out.deletions++;
    } else if (sign === " " || raw === "") {
      if (raw === "" && hunk.lines.length === 0) continue;
      hunk.lines.push({ kind: "context", text, oldNumber: oldN++, newNumber: newN++ });
    }
  }
  // A trailing empty line from the final newline is not part of the file.
  const last = out.hunks[out.hunks.length - 1];
  const tail = last?.lines[last.lines.length - 1];
  if (tail && tail.kind === "context" && tail.text === "") last!.lines.pop();
  return out;
}

/** Split a changed pair of lines into [unchanged prefix, changed middle, unchanged suffix]. */
export function wordDiff(a: string, b: string): { a: [string, string, string]; b: [string, string, string] } {
  let start = 0;
  while (start < a.length && start < b.length && a[start] === b[start]) start++;
  let endA = a.length;
  let endB = b.length;
  while (endA > start && endB > start && a[endA - 1] === b[endB - 1]) {
    endA--;
    endB--;
  }
  return {
    a: [a.slice(0, start), a.slice(start, endA), a.slice(endA)],
    b: [b.slice(0, start), b.slice(start, endB), b.slice(endB)],
  };
}

interface Row {
  line: DiffLine;
  /** Word-level change span, when paired with the opposite line. */
  parts?: [string, string, string];
}

function withWordHighlights(lines: DiffLine[]): Row[] {
  const rows: Row[] = lines.map((line) => ({ line }));
  let i = 0;
  while (i < rows.length) {
    if (rows[i]!.line.kind !== "del") {
      i++;
      continue;
    }
    let delEnd = i;
    while (delEnd < rows.length && rows[delEnd]!.line.kind === "del") delEnd++;
    let addEnd = delEnd;
    while (addEnd < rows.length && rows[addEnd]!.line.kind === "add") addEnd++;
    const pairs = Math.min(delEnd - i, addEnd - delEnd);
    for (let p = 0; p < pairs; p++) {
      const d = rows[i + p]!;
      const a = rows[delEnd + p]!;
      const w = wordDiff(d.line.text, a.line.text);
      d.parts = w.a;
      a.parts = w.b;
    }
    i = addEnd;
  }
  return rows;
}

const FOLD_MIN = 8;
const FOLD_KEEP = 3;

type Segment = { type: "rows"; rows: Row[] } | { type: "fold"; rows: Row[]; id: string };

function foldContext(rows: Row[], hunkIndex: number): Segment[] {
  const segs: Segment[] = [];
  let i = 0;
  while (i < rows.length) {
    if (rows[i]!.line.kind !== "context") {
      const start = i;
      while (i < rows.length && rows[i]!.line.kind !== "context") i++;
      segs.push({ type: "rows", rows: rows.slice(start, i) });
      continue;
    }
    const start = i;
    while (i < rows.length && rows[i]!.line.kind === "context") i++;
    const run = rows.slice(start, i);
    const atStart = start === 0;
    const atEnd = i === rows.length;
    const keepBefore = atStart ? 0 : FOLD_KEEP;
    const keepAfter = atEnd ? 0 : FOLD_KEEP;
    if (run.length >= FOLD_MIN && run.length > keepBefore + keepAfter + 1) {
      if (keepBefore) segs.push({ type: "rows", rows: run.slice(0, keepBefore) });
      segs.push({ type: "fold", rows: run.slice(keepBefore, run.length - keepAfter), id: `${hunkIndex}-${start}` });
      if (keepAfter) segs.push({ type: "rows", rows: run.slice(run.length - keepAfter) });
    } else segs.push({ type: "rows", rows: run });
  }
  return segs;
}

function LineText({ row }: { row: Row }) {
  const { line, parts } = row;
  if (!parts || line.kind === "context") return <>{line.text || " "}</>;
  return (
    <>
      {parts[0]}
      {parts[1] ? <span className={cn("rounded-[2px]", line.kind === "add" ? "bg-diff-add-word" : "bg-diff-del-word")}>{parts[1]}</span> : null}
      {parts[2]}
    </>
  );
}

const srKind = { add: "Added", del: "Removed", context: "" } as const;

function UnifiedLine({ row }: { row: Row }) {
  const { line } = row;
  return (
    <div
      data-kind={line.kind}
      className={cn(
        "grid grid-cols-[44px_44px_18px_minmax(0,1fr)] font-mono text-[12px] leading-5",
        line.kind === "add" && "bg-diff-add",
        line.kind === "del" && "bg-diff-del",
      )}
    >
      <span aria-hidden className="pr-2 text-right text-text-3 select-none">
        {line.oldNumber ?? ""}
      </span>
      <span aria-hidden className="pr-2 text-right text-text-3 select-none">
        {line.newNumber ?? ""}
      </span>
      <span aria-hidden className={cn("text-center select-none", line.kind === "add" ? "text-success" : line.kind === "del" ? "text-critical" : "text-text-3")}>
        {line.kind === "add" ? "+" : line.kind === "del" ? "−" : ""}
      </span>
      <code className="min-w-0 font-mono [overflow-wrap:anywhere] whitespace-pre-wrap text-text">
        {line.kind !== "context" ? <span className="sr-only">{`${srKind[line.kind]} line ${line.newNumber ?? line.oldNumber}: `}</span> : null}
        <LineText row={row} />
      </code>
    </div>
  );
}

function SplitCell({ row, side }: { row?: Row; side: "old" | "new" }) {
  if (!row) return <div className="grid grid-cols-[40px_18px_minmax(0,1fr)] bg-hover font-mono text-[12px] leading-5" aria-hidden>&nbsp;</div>;
  const { line } = row;
  const num = side === "old" ? line.oldNumber : line.newNumber;
  return (
    <div
      data-kind={line.kind}
      className={cn(
        "grid grid-cols-[40px_18px_minmax(0,1fr)] font-mono text-[12px] leading-5",
        line.kind === "add" && "bg-diff-add",
        line.kind === "del" && "bg-diff-del",
      )}
    >
      <span aria-hidden className="pr-2 text-right text-text-3 select-none">
        {num ?? ""}
      </span>
      <span aria-hidden className={cn("text-center select-none", line.kind === "add" ? "text-success" : line.kind === "del" ? "text-critical" : "text-text-3")}>
        {line.kind === "add" ? "+" : line.kind === "del" ? "−" : ""}
      </span>
      <code className="min-w-0 font-mono [overflow-wrap:anywhere] whitespace-pre-wrap text-text">
        {line.kind !== "context" ? <span className="sr-only">{`${srKind[line.kind]} line ${num}: `}</span> : null}
        <LineText row={row} />
      </code>
    </div>
  );
}

function splitPairs(rows: Row[]): { left?: Row; right?: Row }[] {
  const out: { left?: Row; right?: Row }[] = [];
  let i = 0;
  while (i < rows.length) {
    const r = rows[i]!;
    if (r.line.kind === "context") {
      out.push({ left: r, right: r });
      i++;
      continue;
    }
    const dels: Row[] = [];
    const adds: Row[] = [];
    while (i < rows.length && rows[i]!.line.kind === "del") dels.push(rows[i++]!);
    while (i < rows.length && rows[i]!.line.kind === "add") adds.push(rows[i++]!);
    const n = Math.max(dels.length, adds.length);
    for (let k = 0; k < n; k++) out.push({ left: dels[k], right: adds[k] });
  }
  return out;
}

export interface DiffViewerProps {
  /** One file's unified diff (git diff output). */
  diff: string;
  /** File path for the header. Defaults to the path in the diff. */
  path?: string;
  layout?: "unified" | "split";
  defaultLayout?: "unified" | "split";
  onLayoutChange?: (layout: "unified" | "split") => void;
  /** "1 of 2 files". */
  position?: { index: number; total: number };
  /** Viewed mark: collapses the file. */
  viewed?: boolean;
  onViewedChange?: (viewed: boolean) => void;
  /** Hide the layout toggle. */
  hideLayoutToggle?: boolean;
  className?: string;
}

/**
 * What a fix changes. Unified or split, line numbers in text-3 that never get selected, word
 * highlights on the exact change, and long unchanged runs folded behind "Show N unchanged lines".
 */
export function DiffViewer({
  diff,
  path,
  layout,
  defaultLayout = "unified",
  onLayoutChange,
  position,
  viewed,
  onViewedChange,
  hideLayoutToggle,
  className,
}: DiffViewerProps) {
  const parsed = React.useMemo(() => parseUnifiedDiff(diff), [diff]);
  const [innerLayout, setInnerLayout] = React.useState(defaultLayout);
  const mode = layout ?? innerLayout;
  const setMode = (m: "unified" | "split") => {
    if (layout === undefined) setInnerLayout(m);
    onLayoutChange?.(m);
  };
  const [innerViewed, setInnerViewed] = React.useState(false);
  const isViewed = viewed ?? innerViewed;
  const [opened, setOpened] = React.useState<Set<string>>(() => new Set());
  const filePath = path ?? parsed.newPath ?? parsed.oldPath ?? "file";
  const viewedId = React.useId();

  const hunks = React.useMemo(
    () => parsed.hunks.map((h, i) => ({ header: h.header, segments: foldContext(withWordHighlights(h.lines), i) })),
    [parsed],
  );

  const renderRows = (rows: Row[]) =>
    mode === "unified" ? (
      rows.map((r, i) => <UnifiedLine key={i} row={r} />)
    ) : (
      <div className="grid grid-cols-2">
        <div className="min-w-0 border-r border-border-1">
          {splitPairs(rows).map((p, i) => (
            <SplitCell key={i} row={p.left} side="old" />
          ))}
        </div>
        <div className="min-w-0">
          {splitPairs(rows).map((p, i) => (
            <SplitCell key={i} row={p.right} side="new" />
          ))}
        </div>
      </div>
    );

  return (
    <div role="group" aria-label={`Changes to ${filePath}`} className={cn("overflow-hidden rounded-menu border border-border-1 bg-panel", className)}>
      <div className="flex min-h-[38px] flex-wrap items-center gap-2 border-b border-border-1 bg-card px-2.5 py-1 text-label">
        <span className="min-w-[min(100%,16rem)] flex-1 font-mono text-[12px] break-all text-text">{filePath}</span>
        <span className="font-mono text-[11px] text-success" aria-label={`${parsed.additions} added`}>
          +{parsed.additions}
        </span>
        <span className="font-mono text-[11px] text-critical" aria-label={`${parsed.deletions} removed`}>
          −{parsed.deletions}
        </span>
        {position ? (
          <span className="text-[11px] text-text-2">
            {position.index} of {position.total} files
          </span>
        ) : null}
        {hideLayoutToggle ? null : (
          <div role="group" aria-label="Layout" className="inline-flex gap-0.5 rounded-control bg-hover p-0.5">
            {(["unified", "split"] as const).map((m) => (
              <button
                key={m}
                type="button"
                aria-pressed={mode === m}
                onClick={() => setMode(m)}
                className={cn(
                  "h-6 cursor-pointer rounded-[4px] px-2.5 text-label font-medium text-text-2 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus",
                  mode === m && "bg-card text-text shadow-[0_0_0_1px_var(--k-border-2)]",
                )}
              >
                {m === "unified" ? "Unified" : "Split"}
              </button>
            ))}
          </div>
        )}
        <label htmlFor={viewedId} className="inline-flex cursor-pointer items-center gap-1.5 text-[12px] text-text-2">
          <input
            id={viewedId}
            type="checkbox"
            checked={isViewed}
            onChange={(e) => {
              if (viewed === undefined) setInnerViewed(e.target.checked);
              onViewedChange?.(e.target.checked);
            }}
            className="size-3.5 accent-[var(--k-primary)]"
          />
          Viewed
        </label>
        <CopyButton text={diff} label="Copy patch" />
      </div>
      {isViewed ? null : (
        <div className="overflow-x-auto">
          {hunks.map((h, hi) => (
            <div key={hi}>
              <div className="bg-verified-bg px-2.5 py-1 font-mono text-[11.5px] leading-[18px] text-text-2">{h.header}</div>
              {h.segments.map((seg, si) =>
                seg.type === "rows" || opened.has(seg.id) ? (
                  <React.Fragment key={si}>{renderRows(seg.rows)}</React.Fragment>
                ) : (
                  <button
                    key={si}
                    type="button"
                    onClick={() => setOpened((s) => new Set(s).add(seg.id))}
                    className="flex h-7 w-full cursor-pointer items-center gap-2 border-y border-border-1 bg-card px-2.5 text-[11.5px] font-medium text-link hover:bg-hover focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-focus"
                  >
                    <ChevronsUpDown aria-hidden className="size-3.5" />
                    Show {seg.rows.length} unchanged lines
                  </button>
                ),
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
