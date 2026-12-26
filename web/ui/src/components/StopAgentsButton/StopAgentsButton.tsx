import * as React from "react";
import { Popover } from "@base-ui/react/popover";
import { Lock, OctagonX, Play, Square } from "lucide-react";
import { cn } from "../../lib/cn";
import { useReducedMotion } from "../../lib/hooks";
import { useHoldToConfirm } from "../../lib/hold";
import { formatShortcut, useShortcut } from "../../lib/shortcuts";
import { Button } from "../Button/Button";
import { CodeBlock } from "../CodeBlock/CodeBlock";
import { Dialog } from "../Dialog/Dialog";
import { ResumeAgentsDialog } from "../KillSwitch/ResumeAgentsDialog";
import type { KillSwitchResult, KillSwitchState } from "../KillSwitch/KillSwitch";
import { Spinner } from "../Spinner/Spinner";
import { Tooltip } from "../Tooltip/Tooltip";

/** Where the control sits: a labelled pill (desktop ≥ 1100px), an icon button (640–1099px), or the phone bottom-bar slot. */
export type StopAgentsPlacement = "pill" | "icon" | "slot";

/** AppShell tells the control where it is, so an app renders it once and it fits every layout. */
export const StopAgentsPlacementContext = React.createContext<StopAgentsPlacement | null>(null);

export const STOP_AGENTS_CHORD = "mod+shift+.";
export const STOP_AGENTS_COMMAND = "kestiro guard kill --all";

export interface StopAgentsButtonProps {
  /** Stops every agent. Resolve with what stopped and how fast (stopped 0 when the count is unknown). */
  onStop: () => Promise<KillSwitchResult> | KillSwitchResult;
  /** Resumes them with a typed reason (audit log). Without it, the stopped popover has no Resume. */
  onResume?: (reason: string) => Promise<void> | void;
  /** Controlled state from the server, so a stop made elsewhere shows here too. */
  state?: KillSwitchState;
  /** What the last stop did, when known. */
  result?: KillSwitchResult | null;
  /** Who stopped it and when, in a sentence: "Stopped by Dana via the console, 2 min ago." */
  stoppedBy?: React.ReactNode;
  /** The role cannot stop agents: the control stays visible, locked, and says who can grant it. */
  locked?: { reason: string; grantedBy: string };
  /** Overrides the placement AppShell provides. */
  variant?: StopAgentsPlacement;
  /** Global hold chord. Default Ctrl Shift full stop (⌘⇧. on macOS). null turns it off. */
  chord?: string | null;
  /** Hold time in ms. Default 1000. */
  holdMs?: number;
  /** Link to the full Stop agents page (scoped stops, history). */
  stopPageHref?: string;
  /** Render that link with the app's router. */
  renderLink?: (props: { href: string; className: string; children: React.ReactNode; onClick: () => void }) => React.ReactElement;
  /** The terminal fallback shown when stopped. */
  command?: string;
  /** Runs when a hold starts (the hold sound, if sound is on). */
  onHoldStart?: () => void;
  className?: string;
}

function formatSeconds(ms: number) {
  const s = ms / 1000;
  return s < 10 ? `${s.toFixed(1)} s` : `${Math.round(s)} s`;
}

export function stoppedText(result: KillSwitchResult | null | undefined): string {
  if (result && result.stopped > 0) return `${result.stopped} ${result.stopped === 1 ? "agent" : "agents"} stopped in ${formatSeconds(result.ms)}`;
  return "Agents stopped";
}

/** The ring that draws clockwise around the icon over the hold time, and runs back on release. */
function HoldRing({ holding, holdMs, size }: { holding: boolean; holdMs: number; size: number }) {
  const r = size / 2 - 1.5;
  const c = 2 * Math.PI * r;
  return (
    <svg aria-hidden viewBox={`0 0 ${size} ${size}`} width={size} height={size} className="pointer-events-none absolute inset-0 -rotate-90" data-ring={holding ? "drawing" : "idle"}>
      <circle
        cx={size / 2}
        cy={size / 2}
        r={r}
        fill="none"
        stroke="currentColor"
        strokeWidth="2"
        strokeLinecap="round"
        strokeDasharray={c}
        style={{
          strokeDashoffset: holding ? 0 : c,
          opacity: holding ? 1 : 0,
          transition: holding ? `stroke-dashoffset ${holdMs}ms linear, opacity 0ms` : "stroke-dashoffset 160ms cubic-bezier(0.4,0,1,1), opacity 160ms",
        }}
      />
    </svg>
  );
}

const focusRing = "focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus";

/**
 * The compact Stop agents control (redesign spec section 4). One per layout: in the top bar on
 * desktop and tablet, in the middle slot of the phone bottom bar. Hold for 1 second (pointer,
 * touch, Enter or Space), or hold Ctrl Shift full stop anywhere; a short press of the chord only
 * focuses it. Under Reduce Motion the hold stays and only the animation goes. When stopped, it
 * turns solid and opens a popover with who stopped it, Resume, the Stop agents page and the
 * terminal command. Its accessible name always starts with "Stop agents".
 */
export function StopAgentsButton({
  onStop,
  onResume,
  state: controlledState,
  result: controlledResult,
  stoppedBy,
  locked,
  variant,
  chord = STOP_AGENTS_CHORD,
  holdMs = 1000,
  stopPageHref,
  renderLink,
  command = STOP_AGENTS_COMMAND,
  onHoldStart,
  className,
}: StopAgentsButtonProps) {
  const fromShell = React.useContext(StopAgentsPlacementContext);
  const placement = variant ?? fromShell ?? "pill";
  const reduced = useReducedMotion();
  const [innerState, setInnerState] = React.useState<KillSwitchState>("armed");
  const [innerResult, setInnerResult] = React.useState<KillSwitchResult | null>(null);
  const [error, setError] = React.useState<string | null>(null);
  const [announce, setAnnounce] = React.useState("");
  const [tipOpen, setTipOpen] = React.useState(false);
  const [popoverOpen, setPopoverOpen] = React.useState(false);
  const [resumeOpen, setResumeOpen] = React.useState(false);
  const buttonRef = React.useRef<HTMLButtonElement>(null);
  const chordHolding = React.useRef(false);
  const hintId = React.useId();
  const state = controlledState ?? innerState;
  const result = controlledResult !== undefined ? controlledResult : innerResult;

  const fire = React.useCallback(async () => {
    chordHolding.current = false;
    setError(null);
    setInnerState("stopping");
    setAnnounce("Stopping agents");
    try {
      const r = await onStop();
      setInnerResult(r);
      setInnerState("stopped");
      setAnnounce(stoppedText(r));
    } catch {
      setInnerState("armed");
      setAnnounce("");
      setError("The stop did not go through. Agents may still be running. Hold again, or run the command in a terminal.");
    }
  }, [onStop]);

  const hold = useHoldToConfirm({
    holdMs,
    onComplete: () => void fire(),
    onStart: () => {
      setTipOpen(false);
      onHoldStart?.();
      if (placement === "slot" && typeof navigator !== "undefined") navigator.vibrate?.(10);
    },
    disabled: state !== "armed" || !!locked,
  });

  // Global chord: hold it for 1 second to stop; a short press only focuses the control.
  useShortcut({
    id: "stop.agents",
    keys: chord ?? STOP_AGENTS_CHORD,
    description: "Stop agents (hold for 1 second)",
    group: "General",
    enabled: chord !== null,
    allowInInputs: true,
    handler: (e) => {
      if (e.repeat) return;
      buttonRef.current?.focus();
      if (state !== "armed" || locked) {
        setTipOpen(true);
        return;
      }
      chordHolding.current = true;
      hold.start();
      const release = () => {
        window.removeEventListener("keyup", release, true);
        window.removeEventListener("blur", release);
        if (chordHolding.current) {
          chordHolding.current = false;
          hold.cancel();
          setTipOpen(true);
        }
      };
      window.addEventListener("keyup", release, true);
      window.addEventListener("blur", release);
    },
  });

  React.useEffect(() => {
    if (state !== "stopped") setPopoverOpen(false);
  }, [state]);

  const chordText = chord ? formatShortcut(chord) : null;
  const hint = locked
    ? `${locked.reason} ${locked.grantedBy}`
    : chordText
      ? `Hold for ${holdMs / 1000} second, or hold ${chordText} for ${holdMs / 1000} second.`
      : `Hold for ${holdMs / 1000} second.`;
  const tipText = locked ? `${locked.reason} ${locked.grantedBy}` : "Hold to stop every agent";
  const holding = hold.holding;
  const label = state === "stopping" ? "Stopping…" : holding ? "Keep holding…" : "Stop agents";

  const live = (
    <>
      <span id={hintId} className="sr-only">
        {hint}
      </span>
      <span className="sr-only" aria-live="polite">
        {announce}
      </span>
      {error ? (
        <span role="alert" className="sr-only">
          {error}
        </span>
      ) : null}
    </>
  );

  /* ------------------------------------------------------------ stopped */
  if (state === "stopped") {
    const text = stoppedText(result);
    const link = stopPageHref
      ? renderLink
        ? renderLink({ href: stopPageHref, className: "text-label font-semibold text-link underline-offset-2 hover:underline", children: "Open Stop agents page", onClick: () => setPopoverOpen(false) })
        : (
            <a href={stopPageHref} className="text-label font-semibold text-link underline-offset-2 hover:underline">
              Open Stop agents page
            </a>
          )
      : null;
    const trigger =
      placement === "slot" ? (
        <button
          type="button"
          aria-label={`Stop agents: ${text}`}
          className={cn("flex min-w-0 flex-1 cursor-pointer flex-col items-center justify-center gap-0.5 rounded-menu text-[11px] leading-[14px] font-semibold text-critical", focusRing, className)}
        >
          <span aria-hidden className="relative flex size-10 items-center justify-center rounded-pill bg-critical text-on-critical shadow-glow-critical">
            <Square className="size-4 fill-current" />
          </span>
          <span aria-hidden>Stopped</span>
        </button>
      ) : placement === "icon" ? (
        <button
          type="button"
          aria-label={`Stop agents: ${text}. Show details`}
          className={cn("inline-flex size-control-md shrink-0 cursor-pointer items-center justify-center rounded-control bg-critical text-on-critical shadow-glow-critical", focusRing, className)}
        >
          <Square aria-hidden className="size-3.5 fill-current" />
        </button>
      ) : (
        <button
          type="button"
          aria-label={`Stop agents: ${text}`}
          className={cn("inline-flex h-control-md shrink-0 cursor-pointer items-center gap-2 rounded-pill bg-critical px-3 text-label font-semibold whitespace-nowrap text-on-critical shadow-glow-critical", focusRing, className)}
        >
          <Square aria-hidden className="size-3.5 fill-current" />
          <span>{text}</span>
        </button>
      );
    return (
      <>
        <Popover.Root open={popoverOpen} onOpenChange={(o) => setPopoverOpen(o)}>
          <Popover.Trigger render={trigger} />
          <Popover.Portal>
            <Popover.Positioner side={placement === "slot" ? "top" : "bottom"} align={placement === "slot" ? "center" : "end"} sideOffset={8} className="z-50 outline-none">
              <Popover.Popup className="k-glass-overlay w-[320px] max-w-[calc(100vw-16px)] origin-[var(--transform-origin)] rounded-panel border border-border-2 bg-glass-overlay p-4 text-text shadow-popover outline-none transition-[opacity,transform] duration-160 data-[ending-style]:opacity-0 data-[starting-style]:opacity-0">
                <Popover.Title className="flex items-center gap-2 text-subheading text-text">
                  <Square aria-hidden className="size-3.5 fill-current text-critical" />
                  Agents stopped
                </Popover.Title>
                <Popover.Description className="mt-1 text-body-sm text-text-2">
                  {result && result.stopped > 0 ? `${text}. ` : ""}
                  {stoppedBy ?? "Every agent is stopped. Nothing new runs until someone resumes with a reason."}
                </Popover.Description>
                <div className="mt-3 flex flex-wrap items-center gap-3">
                  {onResume ? (
                    <Button
                      size="sm"
                      variant="secondary"
                      icon={<Play aria-hidden />}
                      onClick={() => {
                        setPopoverOpen(false);
                        setResumeOpen(true);
                      }}
                    >
                      Resume…
                    </Button>
                  ) : null}
                  {link}
                </div>
                <div className="mt-3">
                  <CodeBlock code={command} language="shell" compact label="From a terminal" />
                </div>
              </Popover.Popup>
            </Popover.Positioner>
          </Popover.Portal>
        </Popover.Root>
        {onResume ? (
          <ResumeAgentsDialog
            open={resumeOpen}
            onOpenChange={setResumeOpen}
            onResume={onResume}
            onResumed={() => {
              setInnerResult(null);
              setInnerState("armed");
              setAnnounce("Agents resumed");
            }}
          />
        ) : null}
        {live}
      </>
    );
  }

  /* ------------------------------------------------------------ armed, holding, stopping, locked */
  const common = {
    ref: buttonRef,
    type: "button" as const,
    "aria-describedby": hintId,
    "aria-busy": state === "stopping" || undefined,
    "aria-disabled": locked ? true : undefined,
    "data-holding": holding ? "true" : "false",
    "data-state": locked ? "locked" : state,
    ...(locked
      ? { onClick: (e: React.MouseEvent) => e.preventDefault(), onKeyDown: () => {}, onPointerDown: () => {} }
      : hold.bind),
    onBlur: () => setTipOpen(false),
  };
  const iconNode =
    state === "stopping" ? (
      <Spinner size={16} />
    ) : locked ? (
      <Lock aria-hidden className="size-3.5" />
    ) : (
      <OctagonX aria-hidden className="size-4" />
    );
  const fill = (
    <span
      aria-hidden
      className="pointer-events-none absolute inset-0 origin-left bg-critical opacity-[0.28]"
      style={{
        transform: holding && !reduced ? "scaleX(1)" : "scaleX(0)",
        transition: holding && !reduced ? `transform ${holdMs}ms linear` : "transform 160ms cubic-bezier(0.4,0,1,1)",
      }}
    />
  );

  let control: React.ReactElement;
  if (placement === "slot") {
    control = (
      <button
        {...common}
        className={cn(
          "flex min-w-0 flex-1 cursor-pointer touch-none flex-col items-center justify-center gap-0.5 rounded-menu text-[11px] leading-[14px] font-semibold text-critical select-none",
          locked && "cursor-not-allowed opacity-70",
          focusRing,
          className,
        )}
      >
        <span
          aria-hidden
          className={cn(
            "relative flex size-10 items-center justify-center overflow-hidden rounded-pill border border-danger-border bg-danger-bg [&_svg]:size-[22px]",
            holding && "shadow-glow-critical",
          )}
        >
          {iconNode}
          {!reduced ? <HoldRing holding={holding} holdMs={holdMs} size={40} /> : null}
        </span>
        <span className="max-w-full text-center leading-tight text-balance">
          {holding ? <span aria-hidden>Keep holding…</span> : state === "stopping" ? <span aria-hidden>Stopping…</span> : null}
          <span className={cn(holding || state === "stopping" ? "sr-only" : undefined)}>Stop agents</span>
        </span>
      </button>
    );
  } else if (placement === "icon") {
    control = (
      <button
        {...common}
        aria-label="Stop agents"
        className={cn(
          "relative inline-flex size-control-md shrink-0 cursor-pointer touch-none items-center justify-center rounded-control border border-danger-border bg-danger-bg text-critical select-none hover:border-critical",
          holding && "shadow-glow-critical",
          locked && "cursor-not-allowed opacity-70",
          focusRing,
          className,
        )}
      >
        {iconNode}
        {!reduced ? <HoldRing holding={holding} holdMs={holdMs} size={32} /> : null}
      </button>
    );
  } else {
    control = (
      <button
        {...common}
        className={cn(
          "relative inline-flex h-control-md shrink-0 cursor-pointer touch-none items-center gap-2 overflow-hidden rounded-pill border border-danger-border bg-danger-bg pr-3 pl-2 text-label font-semibold whitespace-nowrap text-critical select-none hover:border-critical",
          holding && "shadow-glow-critical",
          locked && "cursor-not-allowed opacity-70",
          focusRing,
          className,
        )}
      >
        {fill}
        <span className="relative inline-flex size-5 items-center justify-center">
          {iconNode}
          {!reduced ? <HoldRing holding={holding} holdMs={holdMs} size={20} /> : null}
        </span>
        <span className="relative">
          {label !== "Stop agents" ? <span aria-hidden>{label}</span> : null}
          <span className={cn(label !== "Stop agents" && "sr-only")}>Stop agents</span>
        </span>
      </button>
    );
  }

  return (
    <>
      {placement === "slot" ? (
        control
      ) : (
        <Tooltip content={tipText} shortcut={locked ? undefined : (chord ?? undefined)} side="bottom" delay={300} open={tipOpen} onOpenChange={(o) => setTipOpen(o)}>
          {control}
        </Tooltip>
      )}
      {live}
    </>
  );
}

export interface StopAgentsDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** The large hold control (a KillSwitch size="lg" wired to the app's API). */
  children: React.ReactNode;
  /** Link to the full Stop agents page. */
  stopPage?: React.ReactNode;
  command?: string;
}

/**
 * Opened from the command menu: "Stop every agent?" with a large hold button, the terminal
 * fallback and the full page. Saves a step when it matters (spec 4.3).
 */
export function StopAgentsDialog({ open, onOpenChange, children, stopPage, command = STOP_AGENTS_COMMAND }: StopAgentsDialogProps) {
  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      size="sm"
      title="Stop every agent?"
      description="Hold the button for 1 second. Every running action is canceled within a second, and nothing new starts until someone resumes with a reason."
      footer={stopPage}
    >
      <div className="flex flex-col gap-3">
        {children}
        <CodeBlock code={command} language="shell" compact label="Or from a terminal" />
      </div>
    </Dialog>
  );
}
