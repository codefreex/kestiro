import * as React from "react";
import { cn } from "../../lib/cn";
import { CodeBlock } from "../CodeBlock/CodeBlock";

export interface EmptyStateProps extends Omit<React.HTMLAttributes<HTMLDivElement>, "title"> {
  /** Lucide icon, shown at 20px in a 40px tile. Never a picture. Use `icon` or `glyph`, not both. */
  icon?: React.ReactNode;
  /**
   * A state-driven animated glyph instead of the icon (GlyphAllClear, GlyphListening,
   * GlyphLinkLost), only for the moments the redesign spec names.
   */
  glyph?: React.ReactNode;
  /** States the situation: "No findings yet". */
  title: React.ReactNode;
  /** One or two sentences: what this page is for and what fills it. */
  description?: React.ReactNode;
  /** The one action that fills the page (a primary Button). */
  action?: React.ReactNode;
  /** An optional second action (secondary or ghost Button). */
  secondaryAction?: React.ReactNode;
  /** The CLI command that does the same, shown in mono with a copy button: "kestiro scan ." */
  command?: string;
  /** Heading level for the title. Default 2. */
  level?: 2 | 3;
  /** Dashed frame. Default none: an empty state is one compact block, not a box. */
  framed?: boolean;
}

/**
 * An empty screen is an invitation to act: what the page is for, the one action that fills it,
 * and the CLI equivalent. The same frame serves partial, no-permission, offline and rate-limited states.
 */
export function EmptyState({ icon, glyph, title, description, action, secondaryAction, command, level = 2, framed = false, className, ...rest }: EmptyStateProps) {
  const H = `h${level}` as "h2" | "h3";
  return (
    <div
      className={cn(
        "flex flex-col items-center gap-2 px-6 py-8 text-center",
        framed && "rounded-panel border border-dashed border-border-2",
        className,
      )}
      {...rest}
    >
      {glyph ? (
        <div aria-hidden className="mb-1 flex items-center justify-center">
          {glyph}
        </div>
      ) : icon ? (
        <div aria-hidden className="mb-1 flex size-10 items-center justify-center rounded-menu bg-hover text-text-2 [&_svg]:size-5">
          {icon}
        </div>
      ) : null}
      <H className="text-subheading text-text">{title}</H>
      {description ? <p className="max-w-[460px] text-body-sm text-text-2">{description}</p> : null}
      {action || secondaryAction ? (
        <div className="mt-2 flex flex-wrap items-center justify-center gap-2">
          {action}
          {secondaryAction}
        </div>
      ) : null}
      {command ? (
        <div className="mt-2 w-full max-w-[360px]">
          <CodeBlock code={command} language="shell" compact label="Or from the terminal" />
        </div>
      ) : null}
    </div>
  );
}
