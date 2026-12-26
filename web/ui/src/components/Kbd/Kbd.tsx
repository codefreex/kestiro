import * as React from "react";
import { cn } from "../../lib/cn";
import { formatShortcut, shortcutKeyCaps } from "../../lib/shortcuts";

export interface KbdProps extends React.HTMLAttributes<HTMLElement> {
  children?: React.ReactNode;
}

/** One key cap. */
export function Kbd({ className, children, ...rest }: KbdProps) {
  return (
    <kbd
      className={cn(
        "inline-flex h-[18px] min-w-[18px] items-center justify-center rounded-[5px] border border-border-2 bg-hover px-1 font-sans text-[11px] leading-none font-medium text-text-2 shadow-glass",
        className,
      )}
      {...rest}
    >
      {children}
    </kbd>
  );
}

export interface ShortcutKeysProps extends React.HTMLAttributes<HTMLSpanElement> {
  /** Shortcut in registry syntax, e.g. "mod+k" or "g f". */
  keys: string;
}

/** Renders a shortcut as key caps, with a readable label for screen readers ("Ctrl K"). */
export function ShortcutKeys({ keys, className, ...rest }: ShortcutKeysProps) {
  const strokes = shortcutKeyCaps(keys);
  return (
    <span className={cn("inline-flex items-center gap-1", className)} aria-label={formatShortcut(keys)} role="img" {...rest}>
      {strokes.map((caps, i) => (
        <React.Fragment key={i}>
          {i > 0 ? (
            <span aria-hidden className="text-[11px] text-text-2">
              then
            </span>
          ) : null}
          {caps.map((c, j) => (
            <Kbd key={j} aria-hidden>
              {c}
            </Kbd>
          ))}
        </React.Fragment>
      ))}
    </span>
  );
}
