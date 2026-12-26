import * as React from "react";
import { Lock } from "lucide-react";
import { cn } from "../../lib/cn";
import { EnvironmentBadge } from "../Badge/Badge";

/** How far Kestiro may act on its own, in the words customers see (gap analysis section 7). */
export type AutonomyMode = "watch" | "suggest" | "ask" | "act" | "auto";

/**
 * One label and description per level, in order (level 0 to 4). Every app uses these, so a level
 * reads the same in the console, Cloud and the picker.
 */
export const autonomyModes: ReadonlyArray<{ value: AutonomyMode; label: string; description: string }> = [
  { value: "watch", label: "Watch only", description: "Kestiro records and reports. It changes nothing and proposes nothing." },
  { value: "suggest", label: "Suggest", description: "Kestiro proposes fixes and actions. A person carries them out." },
  { value: "ask", label: "Ask first", description: "Kestiro prepares the change and waits for your approval before acting." },
  { value: "act", label: "Act and tell me", description: "Kestiro acts on its own and tells you what it did. Most changes can be undone." },
  {
    value: "auto",
    label: "Fully automatic",
    description: "Kestiro acts without asking or telling you each time. Everything is logged; most changes can be undone (sent payments and messages cannot).",
  },
];

const order: AutonomyMode[] = ["watch", "suggest", "ask", "act", "auto"];

export interface AutonomyPickerProps {
  value?: AutonomyMode;
  defaultValue?: AutonomyMode;
  onValueChange?: (mode: AutonomyMode) => void;
  /** The most it can do here (set by the environment). Modes above it stay visible but locked. */
  maxMode?: AutonomyMode;
  /** Why the higher modes are locked: "Production allows up to Ask first." */
  lockedReason?: string;
  /** Environment name; production shows the amber tag. */
  environment?: string;
  /** Group label. Default "How much Kestiro can do". */
  label?: string;
  disabled?: boolean;
  className?: string;
}

/**
 * Sets how far Kestiro may act on its own. All modes are always visible; modes above what this
 * environment allows are locked with the reason (aria-disabled, still focusable).
 * Raising that limit is an Owner action elsewhere, never here.
 */
export function AutonomyPicker({
  value,
  defaultValue = "ask",
  onValueChange,
  maxMode = "auto",
  lockedReason,
  environment,
  label = "How much Kestiro can do",
  disabled,
  className,
}: AutonomyPickerProps) {
  const [inner, setInner] = React.useState<AutonomyMode>(defaultValue);
  const current = value ?? inner;
  const maxIndex = order.indexOf(maxMode);
  const id = React.useId();
  const refs = React.useRef<(HTMLButtonElement | null)[]>([]);
  const chosen = autonomyModes.find((m) => m.value === current)!;
  const maxLabel = autonomyModes.find((m) => m.value === maxMode)!.label;
  const reason = lockedReason ?? `Maximum allowed here: ${maxLabel}.`;

  const choose = (mode: AutonomyMode) => {
    if (disabled || order.indexOf(mode) > maxIndex) return;
    if (value === undefined) setInner(mode);
    onValueChange?.(mode);
  };

  const onKeyDown = (e: React.KeyboardEvent, index: number) => {
    let next = index;
    if (e.key === "ArrowRight" || e.key === "ArrowDown") next = (index + 1) % order.length;
    else if (e.key === "ArrowLeft" || e.key === "ArrowUp") next = (index - 1 + order.length) % order.length;
    else if (e.key === "Home") next = 0;
    else if (e.key === "End") next = order.length - 1;
    else return;
    e.preventDefault();
    refs.current[next]?.focus();
    choose(order[next]!);
  };

  return (
    <div className={cn("flex flex-col gap-1.5", className)}>
      <div className="flex flex-wrap items-center gap-2">
        <span id={`${id}-label`} className="text-label text-text-2">
          {label}
        </span>
        {environment ? <EnvironmentBadge environment={environment} /> : null}
      </div>
      <div
        role="radiogroup"
        aria-labelledby={`${id}-label`}
        aria-describedby={`${id}-desc ${maxIndex < order.length - 1 ? `${id}-limit` : ""}`.trim()}
        aria-disabled={disabled || undefined}
        className="inline-flex w-fit max-w-full flex-wrap gap-0.5 rounded-control bg-hover p-0.5"
      >
        {autonomyModes.map((m, i) => {
          const locked = i > maxIndex;
          const selected = m.value === current;
          return (
            <button
              key={m.value}
              ref={(el) => {
                refs.current[i] = el;
              }}
              type="button"
              role="radio"
              aria-checked={selected}
              aria-disabled={locked || disabled || undefined}
              aria-describedby={locked ? `${id}-limit` : undefined}
              tabIndex={selected ? 0 : -1}
              onClick={() => choose(m.value)}
              onKeyDown={(e) => onKeyDown(e, i)}
              className={cn(
                "inline-flex h-[26px] cursor-pointer items-center gap-1.5 rounded-[4px] px-2.5 text-label font-medium whitespace-nowrap",
                "focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus",
                selected ? "bg-primary text-on-primary" : "text-text-2 hover:text-text",
                locked && "cursor-not-allowed text-text-2 line-through decoration-[var(--k-border-3)] hover:text-text-2",
              )}
            >
              {locked ? <Lock aria-hidden className="size-3" /> : null}
              {m.label}
            </button>
          );
        })}
      </div>
      <p id={`${id}-desc`} className="text-label font-normal text-text-2">
        {chosen.description}
      </p>
      {maxIndex < order.length - 1 ? (
        <p id={`${id}-limit`} className="text-[11px] leading-[14px] text-text-2">
          {reason}
        </p>
      ) : null}
    </div>
  );
}
