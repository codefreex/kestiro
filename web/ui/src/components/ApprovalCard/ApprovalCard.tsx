import * as React from "react";
import { Clock, Users } from "lucide-react";
import { cn } from "../../lib/cn";
import { describeDuration, formatDuration, useCountdown } from "../../lib/hooks";
import { Badge } from "../Badge/Badge";
import { Banner } from "../Banner/Banner";
import { Button } from "../Button/Button";
import { Field } from "../Field/Field";
import { Textarea } from "../Textarea/Textarea";

export type ApprovalState = "pending" | "approved" | "denied" | "expired";

export interface ApprovalCardProps {
  /** The action as a verb phrase with its real target and amount: "Refund $820.00 to order #88231". */
  action: string;
  /** Who asked: "billing-bot · session 4c1e". */
  requestedBy: React.ReactNode;
  /** How it was allowed to act, in customer words: "Ask first". */
  mode?: string;
  /** The exact call, shown in mono (redact secrets before passing it). */
  tool?: string;
  /** Why it stopped: the rule, by name. */
  reason: React.ReactNode;
  /** Honest reversibility: "Not reversible once sent. Card refunds cannot be recalled." */
  undo: React.ReactNode;
  /** When it is denied automatically if nobody decides. */
  expiresAt: Date | number;
  /** The approve button repeats the action: "Approve refund". Never just "Approve". */
  approveLabel: string;
  denyLabel?: string;
  onApprove: (reason?: string) => void | Promise<void>;
  onDeny: () => void | Promise<void>;
  /**
   * What happens when nobody answers here in time: it is denied (default), or the coding agent asks
   * at its own computer ("computer").
   */
  onTimeout?: "deny" | "computer";
  /** Called once when the timer runs out (the server denies; this only updates the view). */
  onExpire?: () => void;
  /** Link to the session that asked. */
  onViewSession?: () => void;
  /** Two-person rule: progress and who else can approve. */
  approvals?: { current: number; required: number; who?: string };
  /** Approving outside policy: the person types a reason, written to the audit log. */
  requireReason?: boolean;
  /** Controlled state from the server. */
  state?: ApprovalState;
  className?: string;
}

/**
 * Every action above its allowed level stops here. One card, one decision: what happens, to what,
 * who asked, how to undo it, and when it is denied by default.
 */
export function ApprovalCard({
  action,
  requestedBy,
  mode,
  tool,
  reason,
  undo,
  expiresAt,
  approveLabel,
  denyLabel = "Deny",
  onApprove,
  onDeny,
  onTimeout = "deny",
  onExpire,
  onViewSession,
  approvals,
  requireReason,
  state: controlled,
  className,
}: ApprovalCardProps) {
  const left = useCountdown(expiresAt) ?? 0;
  const [inner, setInner] = React.useState<ApprovalState>("pending");
  const [busy, setBusy] = React.useState<"approve" | "deny" | null>(null);
  const [typed, setTyped] = React.useState("");
  const [error, setError] = React.useState<string | null>(null);
  const titleId = React.useId();
  const expiredFired = React.useRef(false);
  const state = controlled ?? (inner === "pending" && left <= 0 ? "expired" : inner);

  React.useEffect(() => {
    if (state === "expired" && !expiredFired.current) {
      expiredFired.current = true;
      onExpire?.();
    }
  }, [state, onExpire]);

  const act = async (which: "approve" | "deny") => {
    setBusy(which);
    setError(null);
    try {
      if (which === "approve") await onApprove(requireReason ? typed.trim() : undefined);
      else await onDeny();
      setInner(which === "approve" ? "approved" : "denied");
    } catch {
      setError("That did not reach the server. Nothing was approved or denied. Try again.");
    } finally {
      setBusy(null);
    }
  };

  const pending = state === "pending";
  const asksThere = onTimeout === "computer";
  const urgent = pending && left <= 60;

  return (
    <article
      aria-labelledby={titleId}
      className={cn("rounded-panel border border-medium-border bg-card px-4 py-3.5 text-text", className)}
    >
      <div className="flex items-start gap-2.5">
        <Badge tone="medium" icon={<Clock aria-hidden />}>
          {pending ? "Needs approval" : state === "approved" ? "Approved" : state === "denied" ? "Denied" : asksThere ? "Asked at the computer" : "Denied on timeout"}
        </Badge>
        {pending ? (
          <span className="ml-auto inline-flex items-center gap-2">
            <CountdownRing left={left} />
            <span className="font-mono text-[12px] text-medium" aria-hidden>
              {formatDuration(left)}
            </span>
          </span>
        ) : null}
      </div>
      <h3 id={titleId} className="mt-2.5 text-subheading text-text">
        {action}
      </h3>
      <dl className="my-3 grid grid-cols-[110px_minmax(0,1fr)] gap-x-3 gap-y-1.5 text-label font-normal max-phone:grid-cols-1">
        <dt className="text-text-2">Requested by</dt>
        <dd className="text-text">
          {requestedBy}
          {mode ? <span className="text-text-2"> · {mode}</span> : null}
        </dd>
        {tool ? (
          <>
            <dt className="text-text-2">Tool</dt>
            <dd className="font-mono text-[12px] break-all text-text">{tool}</dd>
          </>
        ) : null}
        <dt className="text-text-2">Why it stopped</dt>
        <dd className="text-text">{reason}</dd>
        <dt className="text-text-2">Undo</dt>
        <dd className="text-text">{undo}</dd>
        <dt className="text-text-2">On timeout</dt>
        <dd className={cn("text-text", urgent && "font-semibold")}>
          {asksThere
            ? pending
              ? `The agent asks at its computer in ${describeDuration(left)}`
              : "The agent asks at its computer when the timer ends"
            : pending
              ? `Denied automatically in ${describeDuration(left)}`
              : "Denied automatically when the timer ends"}
        </dd>
      </dl>
      {pending && requireReason ? (
        <Field label="Reason for approving" description="Written to the audit log." className="mb-3">
          <Textarea rows={2} value={typed} onChange={(e) => setTyped(e.target.value)} />
        </Field>
      ) : null}
      {pending ? (
        <div className="flex flex-wrap items-center gap-2">
          <Button
            variant="primary"
            loading={busy === "approve"}
            disabled={busy !== null || (requireReason && typed.trim().length < 4)}
            onClick={() => void act("approve")}
          >
            {approveLabel}
          </Button>
          <Button loading={busy === "deny"} disabled={busy !== null} onClick={() => void act("deny")}>
            {denyLabel}
          </Button>
          {onViewSession ? (
            <Button variant="ghost" onClick={onViewSession}>
              View session
            </Button>
          ) : null}
          {approvals ? (
            <span className="ml-auto inline-flex items-center gap-1.5 text-[11px] text-text-2">
              <Users aria-hidden className="size-3.5" />
              {approvals.who ? `${approvals.who} · ` : ""}
              {approvals.current} of {approvals.required} approvals
            </span>
          ) : null}
        </div>
      ) : (
        <Banner tone={state === "approved" ? "success" : "warn"} role="status">
          {state === "approved"
            ? approvals && approvals.current + 1 < approvals.required
              ? "Approved by you. Waiting for another approver."
              : "Approved. The action runs now."
            : state === "denied"
              ? "Denied. The agent was told a person said no."
              : asksThere
                ? "Nobody answered here in time, so the agent asks at its computer."
                : "Nobody decided in time, so it was denied. The agent was told."}
        </Banner>
      )}
      {error ? (
        <p role="alert" className="mt-2 text-label font-normal text-critical">
          {error}
        </p>
      ) : null}
      {/* Screen readers hear the time left once a minute, not every second. */}
      <span className="sr-only" aria-live="polite">
        {pending && left % 60 === 0 && left > 0 ? `${describeDuration(left)} left to decide` : ""}
      </span>
    </article>
  );
}

function CountdownRing({ left }: { left: number }) {
  const total = Math.max(left, 1);
  const frac = Math.max(0, Math.min(1, left / Math.max(total, 15 * 60)));
  const r = 7;
  const c = 2 * Math.PI * r;
  return (
    <svg aria-hidden viewBox="0 0 18 18" className="size-4 -rotate-90 text-medium" data-countdown-ring="">
      <circle cx="9" cy="9" r={r} fill="none" stroke="currentColor" strokeOpacity="0.25" strokeWidth="2" />
      <circle cx="9" cy="9" r={r} fill="none" stroke="currentColor" strokeWidth="2" strokeDasharray={`${c * frac} ${c}`} />
    </svg>
  );
}
