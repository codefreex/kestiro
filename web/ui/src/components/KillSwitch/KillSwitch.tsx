import * as React from "react";
import { Square, Play } from "lucide-react";
import { cn } from "../../lib/cn";
import { useReducedMotion } from "../../lib/hooks";
import { useHoldToConfirm } from "../../lib/hold";
import { Button } from "../Button/Button";
import { ConfirmDialog } from "../ConfirmDialog/ConfirmDialog";
import { Spinner } from "../Spinner/Spinner";
import { ResumeAgentsDialog } from "./ResumeAgentsDialog";

export interface KillSwitchResult {
  /** How many agents stopped. */
  stopped: number;
  /** How long it took, in milliseconds. */
  ms: number;
}

export type KillSwitchState = "armed" | "stopping" | "stopped";

export interface KillSwitchProps {
  /** Stops the agents. Resolve with what stopped and how fast. */
  onStop: () => Promise<KillSwitchResult> | KillSwitchResult;
  /** Resumes them. Gets the typed reason, which goes to the audit log. Without it, no Resume button. */
  onResume?: (reason: string) => Promise<void> | void;
  /** What it stops: "all agents" (default), "billing-bot", "the payments team". */
  scopeLabel?: string;
  /** "hold" (default): hold for 1 second. "typed": type STOP in a dialog. */
  confirm?: "hold" | "typed";
  /** Hold time in ms. Default 1000. */
  holdMs?: number;
  /** Controlled state, when the server knows it (agents already stopped elsewhere). */
  state?: KillSwitchState;
  /** Result to show when `state` is "stopped" and controlled. */
  result?: KillSwitchResult | null;
  /** md 38px (rail), lg 48px (phone, page). */
  size?: "md" | "lg";
  /** Compact text for the collapsed rail: "Stop agents". */
  compact?: boolean;
  className?: string;
}

function formatSeconds(ms: number) {
  const s = ms / 1000;
  return s < 10 ? `${s.toFixed(1)} s` : `${Math.round(s)} s`;
}

/**
 * Stops every agent (or one agent, or a team) within a second. The large control for the Stop
 * agents page and per-agent or per-team stops; the app shell uses the compact StopAgentsButton.
 * Hold to confirm, Enter or Space held does the same. Under Reduce Motion the hold stays (ADR 0003
 * R6): only the fill animation goes, and the label says "Keep holding…". Resuming needs a reason.
 */
export function KillSwitch({
  onStop,
  onResume,
  scopeLabel = "all agents",
  confirm = "hold",
  holdMs = 1000,
  state: controlledState,
  result: controlledResult,
  size = "md",
  compact,
  className,
}: KillSwitchProps) {
  const reduced = useReducedMotion();
  const [innerState, setInnerState] = React.useState<KillSwitchState>("armed");
  const [innerResult, setInnerResult] = React.useState<KillSwitchResult | null>(null);
  const [error, setError] = React.useState<string | null>(null);
  const state = controlledState ?? innerState;
  const result = controlledResult !== undefined ? controlledResult : innerResult;
  const [typedOpen, setTypedOpen] = React.useState(false);
  const [resumeOpen, setResumeOpen] = React.useState(false);
  const hintId = React.useId();

  const fire = React.useCallback(async () => {
    setError(null);
    setInnerState("stopping");
    try {
      const r = await onStop();
      setInnerResult(r);
      setInnerState("stopped");
    } catch {
      setInnerState("armed");
      setError("The stop did not go through. Agents may still be running. Hold again, or stop them one by one.");
    }
  }, [onStop]);

  const hold = useHoldToConfirm({ holdMs, onComplete: () => void fire(), disabled: state !== "armed" || confirm === "typed" });
  const holding = hold.holding;
  const start = () => {
    if (state !== "armed") return;
    if (confirm === "typed") {
      setTypedOpen(true);
      return;
    }
    hold.start();
  };
  const cancel = hold.cancel;

  const h = size === "lg" ? "h-12 text-body" : "h-[38px] text-label";
  const target = scopeLabel;
  const armedLabel = compact ? "Stop agents" : `Stop ${target}`;
  const hint = confirm === "typed" ? `Asks you to type STOP first.` : `Hold for ${holdMs / 1000} second. Enter or Space works the same way.`;

  return (
    <div className={cn("flex w-full flex-col gap-1.5", className)}>
      {state === "stopped" ? (
        <div
          role="status"
          className={cn("flex w-full items-center gap-2 rounded-control border border-danger-border bg-danger-bg px-3 font-semibold text-text", h)}
        >
          <Square aria-hidden className="size-3.5 shrink-0 fill-current text-critical" />
          <span className="min-w-0 flex-1 truncate">
            {result ? `${result.stopped} ${result.stopped === 1 ? "agent" : "agents"} stopped in ${formatSeconds(result.ms)}` : "Agents stopped"}
          </span>
          {onResume ? (
            <Button size="sm" variant="secondary" icon={<Play aria-hidden />} onClick={() => setResumeOpen(true)}>
              Resume
            </Button>
          ) : null}
        </div>
      ) : (
        <button
          type="button"
          aria-describedby={hintId}
          aria-busy={state === "stopping" || undefined}
          data-holding={holding ? "true" : "false"}
          onPointerDown={(e) => {
            if (e.button !== 0) return;
            start();
          }}
          onPointerUp={cancel}
          onPointerLeave={cancel}
          onPointerCancel={cancel}
          onKeyDown={(e) => {
            if ((e.key === " " || e.key === "Enter") && !e.repeat) {
              e.preventDefault();
              start();
            }
          }}
          onKeyUp={(e) => {
            if (e.key === " " || e.key === "Enter") cancel();
          }}
          onClick={(e) => e.preventDefault()}
          onContextMenu={(e) => e.preventDefault()}
          className={cn(
            "relative flex w-full cursor-pointer items-center justify-center gap-2 overflow-hidden rounded-control border border-danger-border bg-danger-bg font-semibold text-critical select-none",
            "hover:border-critical focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus touch-none",
            h,
          )}
        >
          {/* The fill grows with transform only (motion rule 2): scaleX from the left edge. */}
          <span
            aria-hidden
            data-fill=""
            className="absolute inset-0 origin-left bg-critical opacity-[0.28]"
            style={{
              transform: holding && !reduced ? "scaleX(1)" : "scaleX(0)",
              transition: holding && !reduced ? `transform ${holdMs}ms linear` : "transform 160ms cubic-bezier(0.4,0,1,1)",
            }}
          />
          <span className="relative inline-flex items-center gap-2">
            {state === "stopping" ? <Spinner size={14} /> : <Square aria-hidden className="size-3.5 fill-current" />}
            {state === "stopping" ? "Stopping…" : holding ? <span aria-hidden>Keep holding…</span> : armedLabel}
            {holding ? <span className="sr-only">{armedLabel}</span> : null}
          </span>
        </button>
      )}
      <p id={hintId} className={cn("text-[11px] leading-[14px] text-text-2", compact && "sr-only")}>
        {state === "stopped" ? (onResume ? "Resuming needs a reason, written to the audit log." : "Stopped.") : hint}
      </p>
      {error ? (
        <p role="alert" className="text-[11px] leading-[14px] text-critical">
          {error}
        </p>
      ) : null}
      {confirm === "typed" ? (
        <ConfirmDialog
          open={typedOpen}
          onOpenChange={setTypedOpen}
          title={`Stop ${target}?`}
          description="Every running action is canceled within a second. Nothing new starts until someone resumes."
          undoNote="You can resume later with a reason."
          confirmText="STOP"
          confirmLabel={`Stop ${target}`}
          confirmingLabel="Stopping…"
          onConfirm={() => fire()}
        />
      ) : null}
      {onResume ? (
        <ResumeAgentsDialog
          open={resumeOpen}
          onOpenChange={setResumeOpen}
          target={target}
          onResume={onResume}
          onResumed={() => {
            setInnerResult(null);
            setInnerState("armed");
          }}
        />
      ) : null}
    </div>
  );
}
