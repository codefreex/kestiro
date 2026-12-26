import * as React from "react";
import { cn } from "../../lib/cn";
import type { ColorTokenName } from "../../tokens/tokens";

export type BadgeTone =
  | "neutral"
  | "outline"
  | "verified"
  | "likely"
  | "lead"
  | "critical"
  | "high"
  | "medium"
  | "low"
  | "success";

/**
 * Which token each tone uses for its label text, its icon and its background. The contrast test
 * reads this table, so a tone can only ship if its label passes 4.5:1 in both themes.
 *
 * Severity and success tones set the label in `text` and put the color on the shape: those colors
 * on their own tints fall under 4.5:1 in places (light High is 4.4:1, dark Critical in a popover
 * is 4.3:1, light Success on the page canvas), and the text carries the meaning anyway.
 */
export const badgeToneTokens: Record<BadgeTone, { fg: ColorTokenName; icon: ColorTokenName; bg: ColorTokenName | null }> = {
  neutral: { fg: "text-2", icon: "text-2", bg: "hover" },
  outline: { fg: "text-2", icon: "text-2", bg: null },
  verified: { fg: "verified", icon: "verified", bg: "verified-bg" },
  likely: { fg: "likely", icon: "likely", bg: "medium-bg" },
  lead: { fg: "lead", icon: "lead", bg: "hover" },
  critical: { fg: "text", icon: "critical", bg: "critical-bg" },
  high: { fg: "text", icon: "high", bg: "high-bg" },
  medium: { fg: "text", icon: "medium", bg: "medium-bg" },
  low: { fg: "text", icon: "low", bg: "low-bg" },
  success: { fg: "text", icon: "success", bg: "success-bg" },
};

const toneClass: Record<BadgeTone, string> = {
  neutral: "bg-hover text-text-2 [--badge-icon:var(--k-text-2)]",
  outline: "border border-border-2 bg-transparent text-text-2 [--badge-icon:var(--k-text-2)]",
  verified: "bg-verified-bg text-verified [--badge-icon:var(--k-verified)]",
  likely: "bg-medium-bg text-likely [--badge-icon:var(--k-likely)]",
  lead: "bg-hover text-lead [--badge-icon:var(--k-lead)]",
  critical: "bg-critical-bg text-text [--badge-icon:var(--k-critical)]",
  high: "bg-high-bg text-text [--badge-icon:var(--k-high)]",
  medium: "bg-medium-bg text-text [--badge-icon:var(--k-medium)]",
  low: "bg-low-bg text-text [--badge-icon:var(--k-low)]",
  success: "bg-success-bg text-text [--badge-icon:var(--k-success)]",
};

export interface BadgeProps extends React.HTMLAttributes<HTMLSpanElement> {
  tone?: BadgeTone;
  /** Icon or shape before the text (12px). Colored with the tone's icon color. */
  icon?: React.ReactNode;
  /** Use the mono font (ids, levels). */
  mono?: boolean;
  /** A count, shown with tabular numbers and capped ("99+"). Replaces children. */
  count?: number;
  /** Cap for `count`. Default 99. */
  max?: number;
  /** A pulsing live dot before the text (running agents, streaming feeds). Stops under Reduce Motion. */
  live?: boolean;
  /**
   * A small ring that drains toward a deadline (an approval that is denied when time runs out).
   * `left` and `total` in seconds.
   */
  countdown?: { left: number; total: number };
  /** Sentence for screen readers, read instead of the bare number: "3 confirmed critical findings". */
  srLabel?: string;
}

/** "99+" past the cap. */
export function capCount(n: number, max = 99): string {
  return n > max ? `${max}+` : String(n);
}

function CountdownRing({ left, total }: { left: number; total: number }) {
  const r = 5;
  const c = 2 * Math.PI * r;
  const frac = total > 0 ? Math.max(0, Math.min(1, left / total)) : 0;
  return (
    <svg aria-hidden viewBox="0 0 14 14" className="size-3 -rotate-90" data-countdown={Math.round(frac * 100)}>
      <circle cx="7" cy="7" r={r} fill="none" stroke="currentColor" strokeOpacity="0.25" strokeWidth="2" />
      <circle cx="7" cy="7" r={r} fill="none" stroke="var(--badge-icon)" strokeWidth="2" strokeDasharray={c} strokeDashoffset={c * (1 - frac)} strokeLinecap="round" />
    </svg>
  );
}

/**
 * Labels a thing's state. Never clickable, never a sentence, never inside another badge.
 * 11px / 600 is the floor. Counts use tabular numbers and cap at 99+; give them an `srLabel`.
 */
export function Badge({ tone = "neutral", icon, mono, count, max = 99, live, countdown, srLabel, className, children, ...rest }: BadgeProps) {
  const content = count !== undefined ? capCount(count, max) : children;
  return (
    <span
      className={cn(
        "inline-flex h-5 shrink-0 items-center gap-1 rounded-pill px-[7px] text-micro whitespace-nowrap",
        toneClass[tone],
        mono && "font-mono font-medium",
        count !== undefined && "min-w-5 justify-center tabular-nums",
        className,
      )}
      {...rest}
    >
      {live ? (
        <span aria-hidden className="relative inline-flex size-1.5">
          <span className="absolute inset-0 animate-k-pulse rounded-pill bg-success shadow-glow-live" />
          <span className="relative inline-flex size-1.5 rounded-pill bg-success" />
        </span>
      ) : null}
      {countdown ? <CountdownRing left={countdown.left} total={countdown.total} /> : null}
      {icon ? <span className="inline-flex text-[color:var(--badge-icon)] [&_svg]:size-3">{icon}</span> : null}
      {srLabel ? (
        <>
          <span aria-hidden>{content}</span>
          <span className="sr-only"> {srLabel}</span>
        </>
      ) : (
        content
      )}
    </span>
  );
}

/** Environment tag. Production is amber: a person decides there. */
export function EnvironmentBadge({ environment, production, className, ...rest }: React.HTMLAttributes<HTMLSpanElement> & { environment: string; production?: boolean }) {
  const prod = production ?? /^prod/i.test(environment);
  return (
    <span
      className={cn(
        "inline-flex h-[22px] items-center gap-1.5 rounded-[5px] px-2 text-micro",
        prod ? "bg-medium-bg text-text" : "bg-hover text-text-2",
        className,
      )}
      {...rest}
    >
      <span aria-hidden className={cn("size-1.5 rounded-pill", prod ? "bg-medium" : "bg-text-2")} />
      {environment}
    </span>
  );
}
