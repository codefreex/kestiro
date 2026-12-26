import * as React from "react";
import { Dialog as BaseDialog } from "@base-ui/react/dialog";
import { X } from "lucide-react";
import { cn } from "../../lib/cn";
import { scrimClass } from "../Dialog/Dialog";
import { PHONE_BAR_HEIGHT, usePhoneBar } from "../../lib/phoneBar";

export interface SheetProps {
  open?: boolean;
  defaultOpen?: boolean;
  onOpenChange?: (open: boolean) => void;
  trigger?: React.ReactElement;
  title: React.ReactNode;
  description?: React.ReactNode;
  /** right (default, detail panels), left (navigation drawer), bottom (phone). */
  side?: "right" | "left" | "bottom";
  /** Width for left/right sheets in px. Default 480 (min 420 for artifact panels). */
  width?: number;
  children?: React.ReactNode;
  footer?: React.ReactNode;
  /** Header actions next to the close button (Pin, Download). */
  actions?: React.ReactNode;
  /** Hide the visible header (title stays for screen readers). */
  hideHeader?: boolean;
  className?: string;
}

const sideClass = {
  right:
    "inset-y-0 right-0 h-dvh border-l data-[starting-style]:translate-x-full data-[ending-style]:translate-x-full",
  left: "inset-y-0 left-0 h-dvh border-r data-[starting-style]:-translate-x-full data-[ending-style]:-translate-x-full",
  bottom:
    "inset-x-0 bottom-0 max-h-[85dvh] w-full rounded-t-panel border-t data-[starting-style]:translate-y-full data-[ending-style]:translate-y-full",
};

/**
 * A panel that slides in from an edge: row details, the rail on phones, filters. Also exported as Drawer.
 *
 * Inside a shell that shows the phone bottom bar (PhoneBarContext), every sheet stops above the
 * bar and its scrim leaves the bar uncovered, so Stop agents can always be held (ADR 0003 R5).
 * The sheet is then non-modal: the bar stays in the tab order and visible to screen readers, and
 * pressing anything outside the sheet (the scrim or the bar) closes it.
 */
export function Sheet({
  open,
  defaultOpen,
  onOpenChange,
  trigger,
  title,
  description,
  side = "right",
  width = 480,
  children,
  footer,
  actions,
  hideHeader,
  className,
}: SheetProps) {
  const docked = usePhoneBar();
  const popupStyle: React.CSSProperties = side === "bottom" ? {} : { width: `min(${width}px, 100vw)` };
  if (docked) {
    popupStyle.bottom = PHONE_BAR_HEIGHT;
    if (side === "bottom") popupStyle.maxHeight = `calc(85dvh - ${PHONE_BAR_HEIGHT})`;
    else Object.assign(popupStyle, { top: 0, height: "auto" });
  }
  return (
    <BaseDialog.Root
      open={open}
      defaultOpen={defaultOpen}
      onOpenChange={onOpenChange ? (o) => onOpenChange(o) : undefined}
      modal={docked ? false : undefined}
    >
      {trigger ? <BaseDialog.Trigger render={trigger} /> : null}
      <BaseDialog.Portal>
        <BaseDialog.Backdrop className={scrimClass} style={docked ? { bottom: PHONE_BAR_HEIGHT } : undefined} />
        <BaseDialog.Popup
          data-phone-bar={docked ? "above" : undefined}
          style={popupStyle}
          className={cn(
            "fixed z-50 flex flex-col border-border-2 bg-glass-overlay text-text shadow-sheet k-glass-overlay outline-none transition-transform duration-240 ease-standard",
            sideClass[side],
            className,
          )}
        >
          <div className={cn("flex h-12 shrink-0 items-center gap-2 border-b border-border-1 px-4", hideHeader && "sr-only")}>
            <div className="min-w-0 flex-1">
              <BaseDialog.Title className="truncate text-subheading text-text">{title}</BaseDialog.Title>
            </div>
            {actions}
            <BaseDialog.Close
              aria-label="Close"
              className="inline-flex size-control-md shrink-0 cursor-pointer items-center justify-center rounded-control text-text-2 hover:bg-hover hover:text-text focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus"
            >
              <X aria-hidden className="size-4" />
            </BaseDialog.Close>
          </div>
          {description ? (
            <BaseDialog.Description className="px-4 pt-3 text-body-sm text-text-2">{description}</BaseDialog.Description>
          ) : null}
          <div className="min-h-0 flex-1 overflow-y-auto p-4">{children}</div>
          {footer ? <div className="flex shrink-0 flex-wrap items-center justify-end gap-2 border-t border-border-1 px-4 py-3">{footer}</div> : null}
        </BaseDialog.Popup>
      </BaseDialog.Portal>
    </BaseDialog.Root>
  );
}

export const Drawer = Sheet;
export type DrawerProps = SheetProps;
