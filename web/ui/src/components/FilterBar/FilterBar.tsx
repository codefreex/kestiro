import * as React from "react";
import { Search, X } from "lucide-react";
import { cn } from "../../lib/cn";
import { Button } from "../Button/Button";
import { Select } from "../Select/Select";

export type FilterOperator = "is" | "is not" | "contains" | "before" | "after";

export interface Filter {
  id: string;
  field: string;
  operator: FilterOperator;
  value: string;
}

const opToken: Record<FilterOperator, string> = { is: ":", "is not": ":", contains: "~", before: "<", after: ">" };

function quote(v: string) {
  return /[\s"]/.test(v) ? `"${v.replace(/"/g, '\\"')}"` : v;
}

/** Filters → "severity:critical -label:lead repo~pay". */
export function serializeFilters(filters: ReadonlyArray<Filter>): string {
  return filters.map((f) => `${f.operator === "is not" ? "-" : ""}${f.field}${opToken[f.operator]}${quote(f.value)}`).join(" ");
}

let nextId = 0;

/** "severity:critical -label:lead repo~pay" → filters. Free words become "text contains". */
export function parseFilterQuery(query: string): Filter[] {
  const out: Filter[] = [];
  const re = /(-?)([a-zA-Z_][\w.-]*)([:~<>])("(?:[^"\\]|\\.)*"|\S+)|("(?:[^"\\]|\\.)*"|\S+)/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(query))) {
    if (m[2]) {
      const raw = m[4]!;
      const value = raw.startsWith('"') ? raw.slice(1, -1).replace(/\\"/g, '"') : raw;
      const sym = m[3]!;
      const operator: FilterOperator = sym === "~" ? "contains" : sym === "<" ? "before" : sym === ">" ? "after" : m[1] ? "is not" : "is";
      out.push({ id: `f${++nextId}`, field: m[2], operator, value });
    } else if (m[5]) {
      const raw = m[5];
      out.push({ id: `f${++nextId}`, field: "text", operator: "contains", value: raw.startsWith('"') ? raw.slice(1, -1) : raw });
    }
  }
  return out;
}

export interface SavedView {
  id: string;
  name: string;
  /** "Shared with the team", "Default". */
  note?: string;
}

export interface FilterBarProps {
  filters: ReadonlyArray<Filter>;
  onFiltersChange: (filters: Filter[]) => void;
  /** Friendly names for fields: { severity: "Severity" }. */
  fieldLabels?: Record<string, string>;
  /** Saved views; the current view name is the first control. */
  views?: ReadonlyArray<SavedView>;
  activeViewId?: string;
  onViewChange?: (id: string) => void;
  /** Shows "Save view". */
  onSaveView?: () => void;
  density?: "comfortable" | "compact";
  onDensityChange?: (density: "comfortable" | "compact") => void;
  /** Called after "Clear filters". Offer Undo in a toast with the previous filters. */
  onClear?: (previous: Filter[]) => void;
  placeholder?: string;
  /** Extra controls at the end (Export, column chooser). */
  actions?: React.ReactNode;
  className?: string;
}

/**
 * Filters as chips (field · operator · value) and as a typed query, kept in sync.
 * The query fills the URL in apps, so filtered views can be shared.
 */
export function FilterBar({
  filters,
  onFiltersChange,
  fieldLabels = {},
  views,
  activeViewId,
  onViewChange,
  onSaveView,
  density,
  onDensityChange,
  onClear,
  placeholder = "Filter: severity:critical proof:confirmed status:open",
  actions,
  className,
}: FilterBarProps) {
  const serialized = serializeFilters(filters);
  const [draft, setDraft] = React.useState(serialized);
  const [editing, setEditing] = React.useState(false);
  React.useEffect(() => {
    if (!editing) setDraft(serialized);
  }, [serialized, editing]);

  const commit = () => {
    setEditing(false);
    if (draft.trim() === serialized) return;
    onFiltersChange(parseFilterQuery(draft));
  };

  const label = (f: string) => fieldLabels[f] ?? f.charAt(0).toUpperCase() + f.slice(1);

  return (
    <div className={cn("flex flex-col gap-2", className)}>
      <div className="flex flex-wrap items-center gap-2">
        {views && views.length > 0 ? (
          <div className="w-44">
            <Select
              aria-label="Saved view"
              size="sm"
              value={activeViewId ?? null}
              onValueChange={(v) => v && onViewChange?.(v)}
              options={views.map((v) => ({ value: v.id, label: v.name, description: v.note }))}
              placeholder="All items"
              popupWidth={260}
            />
          </div>
        ) : null}
        <div className="relative min-w-[220px] flex-1">
          <Search aria-hidden className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-text-2" />
          <input
            type="search"
            aria-label="Filter query"
            value={draft}
            placeholder={placeholder}
            onFocus={() => setEditing(true)}
            onChange={(e) => setDraft(e.target.value)}
            onBlur={commit}
            onKeyDown={(e) => {
              if (e.key === "Enter") {
                e.preventDefault();
                commit();
              } else if (e.key === "Escape") {
                setDraft(serialized);
                setEditing(false);
                e.currentTarget.blur();
              }
            }}
            className="h-control-sm w-full rounded-control border border-border-2 bg-panel pr-2.5 pl-8 font-mono text-[12px] text-text placeholder:font-sans placeholder:text-text-3 hover:border-border-3 focus:border-focus focus:shadow-[0_0_0_3px_var(--k-focus-ring)] focus:outline-none"
          />
        </div>
        {onSaveView ? (
          <Button size="sm" variant="ghost" onClick={onSaveView}>
            Save view
          </Button>
        ) : null}
        {density && onDensityChange ? (
          <div role="group" aria-label="Row density" className="inline-flex gap-0.5 rounded-control bg-hover p-0.5">
            {(["comfortable", "compact"] as const).map((d) => (
              <button
                key={d}
                type="button"
                aria-pressed={density === d}
                onClick={() => onDensityChange(d)}
                className={cn(
                  "h-6 cursor-pointer rounded-[4px] px-2.5 text-label font-medium text-text-2 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus",
                  density === d && "bg-card text-text shadow-[0_0_0_1px_var(--k-border-2)]",
                )}
              >
                {d === "comfortable" ? "Comfortable" : "Compact"}
              </button>
            ))}
          </div>
        ) : null}
        {actions}
      </div>
      {filters.length > 0 ? (
        <ul aria-label="Active filters" className="flex flex-wrap items-center gap-1.5">
          {filters.map((f) => (
            <li key={f.id} className="inline-flex h-control-sm items-stretch overflow-hidden rounded-control border border-border-2 bg-panel text-label font-normal">
              <span className="flex items-center px-2 text-text">{label(f.field)}</span>
              <span className="flex items-center border-l border-border-1 px-2 text-text-2">{f.operator}</span>
              <span className="flex items-center border-l border-border-1 px-2 font-medium text-text">{f.value}</span>
              <button
                type="button"
                aria-label={`Remove filter ${label(f.field)} ${f.operator} ${f.value}`}
                onClick={() => onFiltersChange(filters.filter((x) => x.id !== f.id))}
                className="inline-flex w-[26px] cursor-pointer items-center justify-center border-l border-border-1 text-text-2 hover:bg-hover hover:text-text focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-focus"
              >
                <X aria-hidden className="size-3.5" />
              </button>
            </li>
          ))}
          <li>
            <Button
              size="sm"
              variant="ghost"
              onClick={() => {
                const prev = [...filters];
                onFiltersChange([]);
                onClear?.(prev);
              }}
            >
              Clear filters
            </Button>
          </li>
        </ul>
      ) : null}
    </div>
  );
}
