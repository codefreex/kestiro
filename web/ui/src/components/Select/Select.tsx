import * as React from "react";
import { Select as BaseSelect } from "@base-ui/react/select";
import { Check, ChevronsUpDown, Search } from "lucide-react";
import { cn } from "../../lib/cn";
import { useFieldControl, useFieldContext } from "../Field/Field";

export interface SelectOption<V extends string = string> {
  value: V;
  label: string;
  /** Second line, 11px (model cost, environment limit). Makes the row 44px tall. */
  description?: string;
  /** Short text at the end of the row: the number that decides (cost, last run). */
  meta?: React.ReactNode;
  /** Group label (provider, team, environment). Options with the same group sit together. */
  group?: string;
  icon?: React.ReactNode;
  disabled?: boolean;
}

export interface SelectProps<V extends string = string> {
  options: ReadonlyArray<SelectOption<V>>;
  value?: V | null;
  defaultValue?: V | null;
  onValueChange?: (value: V | null) => void;
  /** Shown when nothing is chosen. */
  placeholder?: string;
  /** Fixed search field at the top. Default: on when there are more than 7 options. */
  searchable?: boolean;
  searchPlaceholder?: string;
  /** Shown when the search finds nothing. Say what to do next. */
  emptyText?: React.ReactNode;
  /** sm 28px (toolbars, composer), md 32px (default). */
  size?: "sm" | "md";
  disabled?: boolean;
  /** Name for form submission. */
  name?: string;
  id?: string;
  /** Needed when there is no Field label. */
  "aria-label"?: string;
  className?: string;
  /** Popup width in px. Default 320 for catalogs, or the trigger width if wider. */
  popupWidth?: number;
}

function groupOptions<V extends string>(options: ReadonlyArray<SelectOption<V>>) {
  const groups: { label?: string; items: SelectOption<V>[] }[] = [];
  for (const o of options) {
    const last = groups[groups.length - 1];
    if (last && last.label === o.group) last.items.push(o);
    else {
      const existing = groups.find((g) => g.label === o.group);
      if (existing) existing.items.push(o);
      else groups.push({ label: o.group, items: [o] });
    }
  }
  return groups;
}

/**
 * Choose one value from a list (models, projects, environments, agents). Over 7 options it
 * adds a fixed search field. Keyboard: arrows move, Enter selects, Esc closes, typing jumps.
 */
export function Select<V extends string = string>({
  options,
  value,
  defaultValue,
  onValueChange,
  placeholder = "Choose…",
  searchable,
  searchPlaceholder = "Search",
  emptyText = "Nothing matches. Try a shorter search.",
  size = "md",
  disabled,
  name,
  id,
  "aria-label": ariaLabel,
  className,
  popupWidth = 320,
}: SelectProps<V>) {
  const field = useFieldControl({ id });
  const ctx = useFieldContext();
  const withSearch = searchable ?? options.length > 7;
  const items = React.useMemo(() => options.map((o) => ({ value: o.value, label: o.label })), [options]);
  const groups = React.useMemo(() => groupOptions(options), [options]);

  const popupItems = groups.map((g, gi) => {
    const rows = g.items.map((o) => (
      <BaseSelect.Item
        key={o.value}
        value={o.value}
        disabled={o.disabled}
        className={cn(
          "grid w-full cursor-pointer grid-cols-[16px_minmax(0,1fr)_auto] items-center gap-2 rounded-[6px] px-2 text-left text-body-sm text-text outline-none select-none",
          o.description ? "min-h-11 py-1.5" : "min-h-8",
          "data-[highlighted]:bg-hover data-[selected]:bg-selected data-[disabled]:cursor-not-allowed data-[disabled]:text-text-3",
        )}
      >
        <BaseSelect.ItemIndicator className="col-start-1 inline-flex text-text">
          <Check aria-hidden className="size-4" />
        </BaseSelect.ItemIndicator>
        <span className="col-start-2 flex min-w-0 items-center gap-2">
          {o.icon ? <span className="inline-flex shrink-0 text-text-2 [&_svg]:size-4">{o.icon}</span> : null}
          <span className="min-w-0">
            <BaseSelect.ItemText className="block truncate">{o.label}</BaseSelect.ItemText>
            {o.description ? <span className="block truncate text-[11px] leading-[14px] text-text-2">{o.description}</span> : null}
          </span>
        </span>
        {o.meta ? <span className="col-start-3 text-[11px] text-text-2">{o.meta}</span> : null}
      </BaseSelect.Item>
    ));
    if (!g.label) return <React.Fragment key={`g${gi}`}>{rows}</React.Fragment>;
    return (
      <BaseSelect.Group key={g.label}>
        <BaseSelect.GroupLabel className="px-2 pt-2 pb-1 text-[11px] leading-[14px] font-medium text-text-2">{g.label}</BaseSelect.GroupLabel>
        {rows}
      </BaseSelect.Group>
    );
  });

  const root = (
    <BaseSelect.Root<V>
      items={items}
      value={value}
      defaultValue={defaultValue}
      onValueChange={(v) => onValueChange?.(v as V | null)}
      disabled={disabled ?? ctx?.disabled}
      name={name}
      modal={false}
    >
      <BaseSelect.Trigger
        id={field.id}
        aria-label={ariaLabel}
        aria-describedby={field["aria-describedby"]}
        aria-invalid={field["aria-invalid"]}
        className={cn(
          "inline-flex w-full min-w-0 cursor-pointer items-center justify-between gap-2 rounded-control border border-border-2 bg-panel pr-2 pl-2.5 text-left text-text",
          "hover:border-border-3 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus aria-[invalid=true]:border-critical",
          "data-[disabled]:cursor-not-allowed data-[disabled]:opacity-55",
          size === "sm" ? "h-control-sm text-label font-medium" : "h-control-md text-body-sm",
          className,
        )}
      >
        <BaseSelect.Value className="truncate data-[placeholder]:text-text-2" placeholder={placeholder}>
          {(v: V | null) => {
            // Resolved here, not by Base UI: it treats "" as "nothing chosen" and would show the
            // placeholder for an option such as { value: "", label: "Any plan" }.
            const chosen = v === null || v === undefined ? undefined : options.find((o) => o.value === v);
            return chosen ? <span className="text-text">{chosen.label}</span> : placeholder;
          }}
        </BaseSelect.Value>
        <BaseSelect.Icon className="inline-flex text-text-2">
          <ChevronsUpDown aria-hidden className="size-3.5" />
        </BaseSelect.Icon>
      </BaseSelect.Trigger>
      <BaseSelect.Portal>
        <BaseSelect.Positioner sideOffset={4} alignItemWithTrigger={false} className="z-50 outline-none">
          <BaseSelect.Popup
            style={{ width: `max(${popupWidth}px, var(--anchor-width))` }}
            className={cn(
              "max-w-[calc(100vw-16px)] origin-[var(--transform-origin)] rounded-menu border border-border-2 bg-glass-overlay p-1 text-text shadow-popover outline-none k-glass-overlay",
              "transition-[opacity,transform] duration-120 data-[ending-style]:opacity-0 data-[starting-style]:opacity-0",
            )}
          >
            {withSearch ? (
              <div className="-mx-1 -mt-1 mb-1 flex h-9 items-center gap-2 border-b border-border-1 px-2">
                <Search aria-hidden className="size-4 text-text-2" />
                <BaseSelect.Input
                  aria-label={searchPlaceholder}
                  placeholder={searchPlaceholder}
                  className="k-focus-plain h-full min-w-0 flex-1 border-0 bg-transparent text-body-sm text-text outline-none placeholder:text-text-3"
                />
              </div>
            ) : null}
            {withSearch ? <BaseSelect.Empty className="px-2 py-4 text-center text-label text-text-2">{emptyText}</BaseSelect.Empty> : null}
            <BaseSelect.List className="max-h-[min(360px,calc(var(--available-height)-48px))] overflow-y-auto outline-none">
              {popupItems}
            </BaseSelect.List>
          </BaseSelect.Popup>
        </BaseSelect.Positioner>
      </BaseSelect.Portal>
    </BaseSelect.Root>
  );

  return withSearch ? <BaseSelect.FilterProvider>{root}</BaseSelect.FilterProvider> : root;
}
