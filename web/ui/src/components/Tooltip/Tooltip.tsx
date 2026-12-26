import * as React from "react";
import { Tooltip as BaseTooltip } from "@base-ui/react/tooltip";
import { cn } from "../../lib/cn";
import { ShortcutKeys } from "../Kbd/Kbd";

export interface TooltipProps {
  /** The element that shows the tooltip on hover and keyboard focus. Must accept a ref and props. */
  children: React.ReactElement;
  /** Tooltip text. Keep it short. */
  content: React.ReactNode;
  /** Shortcut to show after the text, in registry syntax ("mod+k"). */
  shortcut?: string;
  side?: "top" | "bottom" | "left" | "right";
  /** Delay before showing, ms. Default 400. */
  delay?: number;
  /** Controlled open state. */
  open?: boolean;
  onOpenChange?: (open: boolean) => void;
  className?: string;
}

/** Wrap a group of tooltips so moving between them skips the delay. Optional. */
export function TooltipProvider({ children, delay = 400 }: { children?: React.ReactNode; delay?: number }) {
  return <BaseTooltip.Provider delay={delay}>{children}</BaseTooltip.Provider>;
}

/** A short label on hover and focus. Every icon-only button has one, with its shortcut. */
export function Tooltip({ children, content, shortcut, side = "top", delay = 400, open, onOpenChange, className }: TooltipProps) {
  return (
    <BaseTooltip.Root open={open} onOpenChange={onOpenChange ? (o) => onOpenChange(o) : undefined}>
      <BaseTooltip.Trigger delay={delay} render={children} />
      <BaseTooltip.Portal>
        <BaseTooltip.Positioner side={side} sideOffset={6} className="z-50">
          <BaseTooltip.Popup
            className={cn(
              "flex items-center gap-2 rounded-control border border-border-2 bg-glass-overlay px-2 py-1 text-label text-text shadow-popover k-glass-overlay",
              "origin-[var(--transform-origin)] transition-[opacity,transform] duration-120 data-[ending-style]:opacity-0 data-[starting-style]:opacity-0",
              className,
            )}
          >
            {content}
            {shortcut ? <ShortcutKeys keys={shortcut} /> : null}
          </BaseTooltip.Popup>
        </BaseTooltip.Positioner>
      </BaseTooltip.Portal>
    </BaseTooltip.Root>
  );
}
