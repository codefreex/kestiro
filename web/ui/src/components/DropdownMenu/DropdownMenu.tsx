import * as React from "react";
import { Menu } from "@base-ui/react/menu";
import { Check, Lock } from "lucide-react";
import { cn } from "../../lib/cn";
import { ShortcutKeys } from "../Kbd/Kbd";

export type DropdownMenuEntry =
  | {
      type?: "item";
      /** Stable key; defaults to the label. */
      key?: string;
      label: string;
      icon?: React.ReactNode;
      /** Second line, 11px. Wraps to as many lines as it needs. */
      description?: string;
      /** Shortcut shown at the end, registry syntax ("mod+shift+d"). */
      shortcut?: string;
      /** Red text: stops, deletes, revokes. Open a ConfirmDialog from onSelect for irreversible ones. */
      danger?: boolean;
      /** Locked: stays visible, says why ("Owners can do this"). */
      disabled?: boolean;
      disabledReason?: string;
      onSelect?: () => void;
      /** Renders a link item. */
      href?: string;
    }
  | { type: "checkbox"; key?: string; label: string; checked: boolean; onCheckedChange: (checked: boolean) => void; disabled?: boolean }
  | { type: "separator"; key?: string }
  | { type: "label"; key?: string; label: string };

export interface DropdownMenuProps {
  /** The button that opens the menu (a Button or IconButton). */
  trigger: React.ReactElement;
  items: ReadonlyArray<DropdownMenuEntry>;
  side?: "top" | "bottom" | "left" | "right";
  align?: "start" | "center" | "end";
  /** Menu width in px. Default 220. */
  width?: number;
  open?: boolean;
  onOpenChange?: (open: boolean) => void;
  className?: string;
}

const itemClass =
  "flex w-full cursor-pointer items-center gap-2 rounded-[6px] px-2 text-left text-body-sm text-text outline-none select-none data-[highlighted]:bg-hover data-[disabled]:cursor-not-allowed";

/** A menu of actions behind a button. Arrow keys move, Enter chooses, Esc closes. */
export function DropdownMenu({ trigger, items, side = "bottom", align = "start", width = 220, open, onOpenChange, className }: DropdownMenuProps) {
  return (
    // Not modal: an open menu must never swallow the first press on the rest of the page, because
    // "Stop agents" has to work at any moment. A press outside still closes the menu.
    <Menu.Root modal={false} open={open} onOpenChange={onOpenChange ? (o) => onOpenChange(o) : undefined}>
      <Menu.Trigger render={trigger} />
      <Menu.Portal>
        <Menu.Positioner side={side} align={align} sideOffset={4} className="z-50 outline-none">
          <Menu.Popup
            style={{ width }}
            className={cn(
              "max-w-[calc(100vw-16px)] origin-[var(--transform-origin)] rounded-menu border border-border-2 bg-glass-overlay p-1 text-text shadow-popover outline-none k-glass-overlay",
              "transition-[opacity,transform] duration-120 data-[ending-style]:opacity-0 data-[starting-style]:opacity-0",
              className,
            )}
          >
            {items.map((entry, i) => {
              const key = entry.key ?? ("label" in entry ? `${entry.type ?? "item"}-${entry.label}` : `sep-${i}`);
              if (entry.type === "separator") return <Menu.Separator key={key} className="mx-1 my-1 h-px bg-border-1" />;
              if (entry.type === "label")
                return (
                  <div key={key} className="px-2 pt-2 pb-1 text-[11px] leading-[14px] font-medium text-text-2">
                    {entry.label}
                  </div>
                );
              if (entry.type === "checkbox")
                return (
                  <Menu.CheckboxItem
                    key={key}
                    checked={entry.checked}
                    onCheckedChange={(c) => entry.onCheckedChange(c)}
                    disabled={entry.disabled}
                    className={cn(itemClass, "min-h-8")}
                  >
                    <span className="inline-flex size-4 items-center justify-center">
                      <Menu.CheckboxItemIndicator>
                        <Check aria-hidden className="size-4" />
                      </Menu.CheckboxItemIndicator>
                    </span>
                    {entry.label}
                  </Menu.CheckboxItem>
                );
              const content = (
                <>
                  {entry.icon ? <span className="inline-flex shrink-0 text-text-2 [&_svg]:size-4">{entry.icon}</span> : null}
                  <span className="min-w-0 flex-1">
                    <span className={cn("block truncate", entry.danger && !entry.disabled && "text-critical", entry.disabled && "text-text-2")}>
                      {entry.label}
                    </span>
                    {entry.description || (entry.disabled && entry.disabledReason) ? (
                      // Descriptions wrap: a reason why an item is locked must be read in full.
                      <span data-slot="menu-item-description" className="block text-[11px] leading-[14px] break-words text-text-2">
                        {entry.disabled && entry.disabledReason ? entry.disabledReason : entry.description}
                      </span>
                    ) : null}
                  </span>
                  {entry.disabled ? <Lock aria-hidden className="size-3.5 shrink-0 text-text-2" /> : null}
                  {entry.shortcut && !entry.disabled ? <ShortcutKeys keys={entry.shortcut} className="ml-auto" /> : null}
                </>
              );
              const rowClass = cn(itemClass, entry.description || (entry.disabled && entry.disabledReason) ? "min-h-11 py-1.5" : "min-h-8");
              if (entry.href && !entry.disabled)
                return (
                  <Menu.LinkItem key={key} href={entry.href} className={rowClass}>
                    {content}
                  </Menu.LinkItem>
                );
              return (
                <Menu.Item key={key} disabled={entry.disabled} onClick={() => entry.onSelect?.()} className={rowClass}>
                  {content}
                </Menu.Item>
              );
            })}
          </Menu.Popup>
        </Menu.Positioner>
      </Menu.Portal>
    </Menu.Root>
  );
}
