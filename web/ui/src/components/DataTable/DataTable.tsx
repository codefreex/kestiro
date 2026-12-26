import * as React from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import { ArrowDown, ArrowUp, ChevronsUpDown } from "lucide-react";
import { cn } from "../../lib/cn";
import { useMediaQuery } from "../../lib/hooks";
import { useShortcutDocs } from "../../lib/shortcuts";
import { Checkbox } from "../Checkbox/Checkbox";
import { Button } from "../Button/Button";

export type SortDirection = "asc" | "desc";
export interface SortState {
  columnId: string;
  direction: SortDirection;
}

export interface DataTableColumn<T> {
  id: string;
  header: React.ReactNode;
  /** Cell content. */
  cell: (row: T) => React.ReactNode;
  /** Value used to sort. Columns with it are sortable. */
  sortValue?: (row: T) => string | number | Date | null | undefined;
  /** CSS width (px number or any CSS length). */
  width?: number | string;
  align?: "left" | "right";
  /** Mono font in text-2 (ids, hashes, paths). */
  mono?: boolean;
  /** Header text for screen readers when `header` is an icon. */
  label?: string;
  /**
   * Hide the column on narrower screens: "sm" under 640px (phones), "md" under 900px, "lg" under
   * 1100px. A hidden column's value moves to a small second line under the first visible column,
   * so nothing is lost; keep the column people scan by (name) and the one they act on.
   */
  hideBelow?: "sm" | "md" | "lg";
  /**
   * The narrowest this column may get, px. Default 88. When the visible columns cannot all get
   * their minimum, the table scrolls sideways instead of cutting every cell to a few letters.
   */
  minWidth?: number;
}

const HIDE_BELOW_PX = { sm: 640, md: 900, lg: 1100 } as const;
const DEFAULT_MIN_WIDTH = 88;

/** Plain-text name of a column, for screen readers and the second line. */
function columnName<T>(col: DataTableColumn<T>): string | undefined {
  return col.label ?? (typeof col.header === "string" ? col.header : undefined);
}

export interface DataTableProps<T> {
  rows: ReadonlyArray<T>;
  columns: ReadonlyArray<DataTableColumn<T>>;
  /** Stable id for each row. */
  getRowId: (row: T) => string;
  /** Required: what the table lists ("Findings"). */
  "aria-label": string;
  /** Row checkboxes, x to select, Shift to extend, floating bulk bar. */
  selectable?: boolean;
  selectedIds?: ReadonlySet<string>;
  defaultSelectedIds?: ReadonlySet<string>;
  onSelectionChange?: (ids: Set<string>) => void;
  /** Checkbox label for a row: "Select finding 12". Default "Select row". */
  rowLabel?: (row: T) => string;
  /** Enter or a click on a row opens it. */
  onRowOpen?: (row: T) => void;
  sort?: SortState | null;
  defaultSort?: SortState | null;
  onSortChange?: (sort: SortState | null) => void;
  /** Rows already arrive sorted from the server; the table only reports the sort change. */
  manualSort?: boolean;
  /** comfortable 40px rows (default), compact 32px. */
  density?: "comfortable" | "compact";
  /**
   * Height of the scroll area. Default "auto": the table is as tall as its rows and stops at the
   * bottom of the viewport, where it scrolls inside with the header fixed. Pass a number only
   * when the table sits in a fixed-size panel.
   */
  height?: number | string | "auto";
  /** Virtual scrolling past this many rows. Default 200. */
  virtualizeAfter?: number;
  /** Actions for the floating bulk bar; gets the selected rows. Put the page's main bulk action first. */
  bulkActions?: (selected: T[]) => React.ReactNode;
  /** Shown when there are no rows (an EmptyState). */
  empty?: React.ReactNode;
  className?: string;
}

/**
 * The most a table can grow before it scrolls inside: from its top to the bottom of the viewport
 * (24px margin), never less than 240px. Recomputed on resize. 480 where nothing can be measured.
 */
function useViewportCap(ref: React.RefObject<HTMLElement | null>, enabled: boolean): number {
  const [cap, setCap] = React.useState(480);
  React.useLayoutEffect(() => {
    if (!enabled || typeof window === "undefined") return;
    const measure = () => {
      const el = ref.current;
      if (!el) return;
      const top = el.getBoundingClientRect().top;
      const vh = window.innerHeight || 0;
      if (vh <= 0) return;
      setCap(Math.max(240, Math.round(vh - Math.max(0, top) - 24)));
    };
    measure();
    window.addEventListener("resize", measure);
    return () => window.removeEventListener("resize", measure);
  }, [ref, enabled]);
  return cap;
}

function compareValues(a: unknown, b: unknown): number {
  if (a === b) return 0;
  if (a === null || a === undefined) return 1;
  if (b === null || b === undefined) return -1;
  if (a instanceof Date && b instanceof Date) return a.getTime() - b.getTime();
  if (typeof a === "number" && typeof b === "number") return a - b;
  return String(a).localeCompare(String(b), undefined, { numeric: true, sensitivity: "base" });
}

const TABLE_DOCS = [
  { id: "table.down", keys: "j", description: "Next row", group: "Tables" },
  { id: "table.up", keys: "k", description: "Previous row", group: "Tables" },
  { id: "table.select", keys: "x", description: "Select or clear the row", group: "Tables" },
  { id: "table.extend", keys: "shift+j", description: "Extend the selection", group: "Tables" },
  { id: "table.open", keys: "enter", description: "Open the row", group: "Tables" },
  { id: "table.clear", keys: "escape", description: "Clear the selection", group: "Tables" },
];

/**
 * Dense, keyboard-driven table: sticky header, sortable columns with aria-sort, row selection
 * with a floating bulk bar, j/k/x/Enter/Esc, and virtual scrolling for large lists (10,000+ rows).
 */
export function DataTable<T>({
  rows,
  columns,
  getRowId,
  "aria-label": ariaLabel,
  selectable,
  selectedIds,
  defaultSelectedIds,
  onSelectionChange,
  rowLabel,
  onRowOpen,
  sort,
  defaultSort = null,
  onSortChange,
  manualSort,
  density = "comfortable",
  height = "auto",
  virtualizeAfter = 200,
  bulkActions,
  empty,
  className,
}: DataTableProps<T>) {
  const tableId = React.useId();
  const scrollRef = React.useRef<HTMLDivElement>(null);
  const tableRef = React.useRef<HTMLTableElement>(null);
  const [innerSort, setInnerSort] = React.useState<SortState | null>(defaultSort);
  const sortState = sort !== undefined ? sort : innerSort;
  const [innerSel, setInnerSel] = React.useState<Set<string>>(() => new Set(defaultSelectedIds ?? []));
  const selection = React.useMemo(() => (selectedIds ? new Set(selectedIds) : innerSel), [selectedIds, innerSel]);
  const [active, setActive] = React.useState(0);
  const [anchor, setAnchor] = React.useState<number | null>(null);
  const [focused, setFocused] = React.useState(false);

  useShortcutDocs(TABLE_DOCS, focused);

  const setSelection = (next: Set<string>) => {
    if (!selectedIds) setInnerSel(next);
    onSelectionChange?.(next);
  };

  const sorted = React.useMemo(() => {
    if (!sortState || manualSort) return rows;
    const col = columns.find((c) => c.id === sortState.columnId);
    if (!col?.sortValue) return rows;
    const dir = sortState.direction === "asc" ? 1 : -1;
    return [...rows].sort((a, b) => dir * compareValues(col.sortValue!(a), col.sortValue!(b)));
  }, [rows, columns, sortState, manualSort]);

  const rowHeight = density === "compact" ? 32 : 40;
  const auto = height === "auto";
  const viewportCap = useViewportCap(scrollRef, auto);
  const capPx = auto ? viewportCap : typeof height === "number" ? height : 480;
  const virtual = sorted.length > virtualizeAfter;
  // On phones an auto-height table does not scroll inside the scrolling page (redesign spec 1.5):
  // it grows with its rows and the page scrolls. Virtualized tables keep their own scroll area.
  const phone = useMediaQuery("(max-width: 639px)");
  const belowMd = useMediaQuery("(max-width: 899px)");
  const belowLg = useMediaQuery("(max-width: 1099px)");
  const pageScroll = auto && phone && !virtual;
  const isHidden = (col: DataTableColumn<T>) =>
    col.hideBelow === "sm" ? phone : col.hideBelow === "md" ? belowMd : col.hideBelow === "lg" ? belowLg : false;
  const shown = columns.filter((c) => !isHidden(c));
  const hidden = columns.filter((c) => isHidden(c));
  // The first visible column carries the hidden columns' values on a second line.
  const carrierId = shown[0]?.id;
  const tableMinWidth = shown.reduce(
    (sum, c) => sum + (c.minWidth ?? (typeof c.width === "number" ? c.width : DEFAULT_MIN_WIDTH)),
    selectable ? 40 : 0,
  );
  const virtualizer = useVirtualizer({
    count: sorted.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => rowHeight,
    overscan: 12,
    enabled: virtual,
    initialRect: { width: 1024, height: capPx },
  });

  React.useEffect(() => {
    if (active >= sorted.length) setActive(Math.max(0, sorted.length - 1));
  }, [sorted.length, active]);

  const toggleSort = (col: DataTableColumn<T>) => {
    if (!col.sortValue) return;
    const next: SortState | null =
      sortState?.columnId !== col.id
        ? { columnId: col.id, direction: "asc" }
        : sortState.direction === "asc"
          ? { columnId: col.id, direction: "desc" }
          : null;
    if (sort === undefined) setInnerSort(next);
    onSortChange?.(next);
  };

  const toggleRow = (index: number, extend = false) => {
    const row = sorted[index];
    if (!row) return;
    const next = new Set(selection);
    if (extend && anchor !== null) {
      const [a, b] = anchor < index ? [anchor, index] : [index, anchor];
      for (let i = a; i <= b; i++) next.add(getRowId(sorted[i]!));
    } else {
      const id = getRowId(row);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      setAnchor(index);
    }
    setSelection(next);
  };

  const moveTo = (index: number, extend: boolean) => {
    const clamped = Math.max(0, Math.min(sorted.length - 1, index));
    if (extend && selectable) {
      const a = anchor ?? active;
      if (anchor === null) setAnchor(active);
      const next = new Set(selection);
      const [lo, hi] = a < clamped ? [a, clamped] : [clamped, a];
      for (let i = lo; i <= hi; i++) next.add(getRowId(sorted[i]!));
      setSelection(next);
    }
    setActive(clamped);
    if (virtual) virtualizer.scrollToIndex(clamped, { align: "auto" });
    else tableRef.current?.querySelector<HTMLElement>(`[data-row-index="${clamped}"]`)?.scrollIntoView?.({ block: "nearest" });
  };

  const onKeyDown = (e: React.KeyboardEvent) => {
    if (e.target !== e.currentTarget) return;
    if (e.metaKey || e.ctrlKey || e.altKey) return;
    const key = e.key.toLowerCase();
    if (key === "j" || key === "arrowdown") {
      e.preventDefault();
      moveTo(active + 1, e.shiftKey);
    } else if (key === "k" || key === "arrowup") {
      e.preventDefault();
      moveTo(active - 1, e.shiftKey);
    } else if (key === "home") {
      e.preventDefault();
      moveTo(0, e.shiftKey);
    } else if (key === "end") {
      e.preventDefault();
      moveTo(sorted.length - 1, e.shiftKey);
    } else if ((key === "x" || key === " ") && selectable) {
      e.preventDefault();
      toggleRow(active, e.shiftKey);
    } else if (key === "enter" && onRowOpen) {
      e.preventDefault();
      const row = sorted[active];
      if (row) onRowOpen(row);
    } else if (key === "escape" && selection.size > 0) {
      e.preventDefault();
      setSelection(new Set());
      setAnchor(null);
    }
  };

  const allSelected = sorted.length > 0 && sorted.every((r) => selection.has(getRowId(r)));
  const someSelected = !allSelected && sorted.some((r) => selection.has(getRowId(r)));
  const selectedRows = React.useMemo(() => sorted.filter((r) => selection.has(getRowId(r))), [sorted, selection, getRowId]);

  const virtualItems = virtual ? virtualizer.getVirtualItems() : [];
  let items: { index: number; start: number }[];
  if (!virtual) items = sorted.map((_, index) => ({ index, start: index * rowHeight }));
  else if (virtualItems.length > 0) items = virtualItems.map((v) => ({ index: v.index, start: v.start }));
  else {
    // The scroll area has no measured size yet (hidden tab, first paint, no layout engine):
    // render a window around the active row so the table is never blank.
    const windowSize = Math.ceil(capPx / rowHeight) + 12;
    const first = Math.max(0, Math.min(active - 6, sorted.length - windowSize));
    const last = Math.min(sorted.length, first + windowSize);
    items = [];
    for (let i = first; i < last; i++) items.push({ index: i, start: i * rowHeight });
  }
  const totalSize = virtual ? Math.max(virtualizer.getTotalSize(), sorted.length * rowHeight) : sorted.length * rowHeight;
  const padTop = virtual && items.length ? items[0]!.start : 0;
  const padBottom = virtual && items.length ? totalSize - (items[items.length - 1]!.start + rowHeight) : 0;
  const colCount = shown.length + (selectable ? 1 : 0);
  const activeRowId = sorted[active] ? `${tableId}-row-${active}` : undefined;

  if (sorted.length === 0 && empty) return <div className={className}>{empty}</div>;

  return (
    <div className={cn("relative flex flex-col overflow-hidden rounded-panel border border-border-1 bg-card", className)}>
      <div
        ref={scrollRef}
        data-height={auto ? "auto" : "fixed"}
        data-scroll={pageScroll ? "page" : "inside"}
        className="relative overflow-auto"
        style={pageScroll ? undefined : auto ? { maxHeight: viewportCap } : { height: sorted.length === 0 ? undefined : height, maxHeight: height }}
      >
        <table
          ref={tableRef}
          role="grid"
          aria-label={ariaLabel}
          aria-rowcount={sorted.length + 1}
          aria-multiselectable={selectable || undefined}
          aria-activedescendant={focused ? activeRowId : undefined}
          tabIndex={0}
          onKeyDown={onKeyDown}
          onFocus={(e) => e.target === e.currentTarget && setFocused(true)}
          onBlur={(e) => e.target === e.currentTarget && setFocused(false)}
          data-hidden-columns={hidden.length ? hidden.map((c) => c.id).join(" ") : undefined}
          style={{ minWidth: tableMinWidth }}
          className="w-full table-fixed border-collapse text-body-sm outline-none focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-focus"
        >
          <thead className="sticky top-0 z-10 bg-glass-overlay k-glass-overlay">
            <tr role="row" aria-rowindex={1}>
              {selectable ? (
                <th role="columnheader" scope="col" className="h-8 w-10 border-b border-border-1 px-3 text-left">
                  <Checkbox
                    aria-label={allSelected ? "Clear all selections" : "Select all rows"}
                    checked={allSelected}
                    indeterminate={someSelected}
                    onCheckedChange={(c) => setSelection(c ? new Set(sorted.map(getRowId)) : new Set())}
                  />
                </th>
              ) : null}
              {shown.map((col) => {
                const isSorted = sortState?.columnId === col.id;
                const ariaSort = isSorted ? (sortState!.direction === "asc" ? "ascending" : "descending") : col.sortValue ? "none" : undefined;
                return (
                  <th
                    key={col.id}
                    role="columnheader"
                    scope="col"
                    aria-sort={ariaSort}
                    style={{ width: col.width }}
                    title={columnName(col)}
                    className={cn(
                      "h-8 overflow-hidden border-b border-border-1 px-2.5 text-label font-medium whitespace-nowrap text-ellipsis text-text-2",
                      col.align === "right" ? "text-right" : "text-left",
                    )}
                  >
                    {col.sortValue ? (
                      <button
                        type="button"
                        onClick={() => toggleSort(col)}
                        className={cn(
                          "-mx-1 inline-flex max-w-[calc(100%+0.5rem)] min-h-6 cursor-pointer items-center gap-1 rounded-[4px] px-1 py-0.5 hover:text-text focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-focus",
                          isSorted && "text-text",
                        )}
                      >
                        <span className="min-w-0 truncate">{col.header}</span>
                        {isSorted ? (
                          sortState!.direction === "asc" ? (
                            <ArrowUp aria-hidden className="size-3.5 shrink-0" />
                          ) : (
                            <ArrowDown aria-hidden className="size-3.5 shrink-0" />
                          )
                        ) : (
                          <ChevronsUpDown aria-hidden className="size-3.5 shrink-0 opacity-60" />
                        )}
                      </button>
                    ) : (
                      <span aria-label={col.label}>{col.header}</span>
                    )}
                  </th>
                );
              })}
            </tr>
          </thead>
          <tbody>
            {padTop > 0 ? (
              <tr aria-hidden style={{ height: padTop }}>
                <td colSpan={colCount} className="p-0" />
              </tr>
            ) : null}
            {items.map(({ index }) => {
              const row = sorted[index]!;
              const id = getRowId(row);
              const isSel = selection.has(id);
              const isActive = index === active;
              return (
                <tr
                  key={id}
                  id={`${tableId}-row-${index}`}
                  role="row"
                  aria-rowindex={index + 2}
                  aria-selected={selectable ? isSel : undefined}
                  data-row-index={index}
                  data-active={isActive && focused ? "true" : undefined}
                  onClick={(e) => {
                    setActive(index);
                    if ((e.target as HTMLElement).closest("button,a,input,[role=checkbox]")) return;
                    if (e.shiftKey && selectable) toggleRow(index, true);
                    else onRowOpen?.(row);
                  }}
                  style={{ height: rowHeight }}
                  className={cn(
                    "border-b border-border-1 hover:bg-hover",
                    onRowOpen && "cursor-pointer",
                    isSel && "bg-selected hover:bg-selected",
                    isActive && focused && "shadow-[inset_2px_0_0_var(--k-focus)]",
                  )}
                >
                  {selectable ? (
                    <td role="gridcell" className="w-10 px-3">
                      <Checkbox
                        aria-label={rowLabel ? rowLabel(row) : "Select row"}
                        checked={isSel}
                        onCheckedChange={() => toggleRow(index)}
                      />
                    </td>
                  ) : null}
                  {shown.map((col) => (
                    <td
                      key={col.id}
                      role="gridcell"
                      className={cn(
                        "truncate px-2.5 align-middle text-text",
                        col.align === "right" && "text-right tabular-nums",
                        col.mono && "font-mono text-[12px] text-text-2",
                        col.id === carrierId && hidden.length > 0 && "py-1.5",
                      )}
                    >
                      {col.id === carrierId && hidden.length > 0 ? (
                        <>
                          <span className="block truncate">{col.cell(row)}</span>
                          {/* Wraps like a sentence, so every hidden value is shown in full. */}
                          <span data-hidden-values className="block font-sans text-label whitespace-normal text-text-2 [overflow-wrap:break-word]">
                            {hidden.map((h, i) => (
                              <span key={h.id} className={cn(h.mono && "font-mono text-[12px]")}>
                                {/* Real spaces around the dot, so a line can break between values. */}
                                {i > 0 ? <span aria-hidden className="text-text-3">{" · "}</span> : null}
                                {columnName(h) ? <span className="sr-only">{columnName(h)}: </span> : null}
                                {h.cell(row)}
                              </span>
                            ))}
                          </span>
                        </>
                      ) : (
                        col.cell(row)
                      )}
                    </td>
                  ))}
                </tr>
              );
            })}
            {padBottom > 0 ? (
              <tr aria-hidden style={{ height: padBottom }}>
                <td colSpan={colCount} className="p-0" />
              </tr>
            ) : null}
          </tbody>
        </table>
      </div>
      {selectable && selection.size > 0 ? (
        <div
          role="region"
          aria-label="Bulk actions"
          className="absolute bottom-3 left-1/2 z-20 flex h-11 max-w-[calc(100%-24px)] -translate-x-1/2 animate-k-in items-center gap-2 rounded-menu border border-border-2 bg-glass-overlay pr-2 pl-3.5 text-body-sm whitespace-nowrap shadow-popover k-glass-overlay"
        >
          <span className="font-medium text-text" aria-live="polite">
            {selection.size} selected
          </span>
          {bulkActions ? <div className="flex items-center gap-1.5">{bulkActions(selectedRows)}</div> : null}
          <Button
            size="sm"
            variant="ghost"
            onClick={() => {
              setSelection(new Set());
              setAnchor(null);
            }}
          >
            Clear
          </Button>
        </div>
      ) : null}
    </div>
  );
}
