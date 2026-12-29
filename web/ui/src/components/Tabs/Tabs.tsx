import * as React from "react";
import { Tabs as BaseTabs } from "@base-ui/react/tabs";
import { cn } from "../../lib/cn";

export interface TabItem<V extends string = string> {
  value: V;
  label: React.ReactNode;
  /** Small count after the label. */
  count?: number;
  /** Panel content. */
  content?: React.ReactNode;
  disabled?: boolean;
}

export interface TabsProps<V extends string = string> {
  items: ReadonlyArray<TabItem<V>>;
  value?: V;
  defaultValue?: V;
  onValueChange?: (value: V) => void;
  /** "underline" (default, page sections) or "segmented" (small toggles like Unified / Split). */
  variant?: "underline" | "segmented";
  /** Needed: what these tabs switch between. */
  "aria-label"?: string;
  className?: string;
  listClassName?: string;
  panelClassName?: string;
}

/** Switch between views of the same object. Arrow keys move between tabs. */
export function Tabs<V extends string = string>({
  items,
  value,
  defaultValue,
  onValueChange,
  variant = "underline",
  "aria-label": ariaLabel,
  className,
  listClassName,
  panelClassName,
}: TabsProps<V>) {
  const seg = variant === "segmented";
  return (
    <BaseTabs.Root
      value={value}
      defaultValue={defaultValue ?? items[0]?.value}
      onValueChange={(v) => onValueChange?.(v as V)}
      className={cn("flex flex-col", className)}
    >
      <BaseTabs.List
        aria-label={ariaLabel}
        className={cn(
          seg
            ? "inline-flex w-fit gap-0.5 rounded-control bg-hover p-0.5"
            : "flex gap-0.5 overflow-x-auto overflow-y-hidden border-b border-border-1",
          listClassName,
        )}
      >
        {items.map((t) => (
          <BaseTabs.Tab
            key={t.value}
            value={t.value}
            disabled={t.disabled}
            className={cn(
              "inline-flex cursor-pointer items-center gap-1.5 border-0 bg-transparent font-medium whitespace-nowrap text-text-2",
              "focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus data-[disabled]:cursor-not-allowed data-[disabled]:opacity-55",
              seg
                ? "h-6 rounded-[4px] px-2.5 text-label data-[active]:bg-card data-[active]:text-text data-[active]:shadow-[0_0_0_1px_var(--k-border-2)]"
                : "-mb-px h-9 border-b-2 border-transparent px-2.5 text-body-sm hover:text-text data-[active]:border-text data-[active]:text-text",
            )}
          >
            {t.label}
            {t.count !== undefined ? <span className="text-[11px] text-text-2">{t.count}</span> : null}
          </BaseTabs.Tab>
        ))}
      </BaseTabs.List>
      {items.map((t) =>
        t.content !== undefined ? (
          <BaseTabs.Panel key={t.value} value={t.value} className={cn("pt-4 outline-none focus-visible:outline-2 focus-visible:outline-focus", panelClassName)}>
            {t.content}
          </BaseTabs.Panel>
        ) : null,
      )}
    </BaseTabs.Root>
  );
}
