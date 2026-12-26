import * as React from "react";
import { Link } from "react-router";
import { Button, CodeBlock, Dialog, Field, Textarea, cn } from "@kestiro/ui";
import { ArrowLeft } from "lucide-react";
import { describeError, isApiError } from "../../api";
import { sound, type SoundHandle } from "../../lib/sound";
import { absoluteTime, relativeTime } from "../../lib/format";

/** "Back to Agents" link at the top of detail pages. */
export function BackLink({ to, children }: { to: string; children: React.ReactNode }) {
  return (
    <Link
      to={to}
      className="inline-flex w-fit items-center gap-1.5 rounded-control text-label font-semibold text-link underline-offset-2 hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus"
    >
      <ArrowLeft aria-hidden className="size-3.5" />
      {children}
    </Link>
  );
}

/** A time with the absolute value on hover and for screen readers. */
export function When({ iso, className }: { iso: string; className?: string }) {
  return (
    <time dateTime={iso} title={absoluteTime(iso)} className={className}>
      {relativeTime(iso)}
    </time>
  );
}

/** Arguments or results Guard already redacted, as JSON. */
export function RedactedJson({ value, label, maxHeight = 220 }: { value: unknown; label: string; maxHeight?: number }) {
  return <CodeBlock code={JSON.stringify(value, null, 2)} language="json" label={label} wrap maxHeight={maxHeight} />;
}

/** One line of a definition list. */
export function Detail({ term, children }: { term: React.ReactNode; children: React.ReactNode }) {
  return (
    <>
      <dt className="text-label font-normal text-text-2">{term}</dt>
      <dd className="min-w-0 text-body-sm break-words text-text">{children}</dd>
    </>
  );
}

export function Details({ children, className }: { children: React.ReactNode; className?: string }) {
  return <dl className={cn("grid grid-cols-[minmax(110px,max-content)_minmax(0,1fr)] gap-x-4 gap-y-2 max-phone:grid-cols-1", className)}>{children}</dl>;
}

export const REASON_MIN = 4;

/**
 * A dialog that asks for a reason before an action that is written to the audit log (resume,
 * mode change, ending a block rule, undoing a recovery). Errors from the server stay in the
 * dialog with their own words.
 */
export function ReasonDialog({
  open,
  onOpenChange,
  title,
  description,
  label = "Reason",
  hint = "Written to the audit log.",
  confirmLabel,
  confirmingLabel,
  tone = "primary",
  minLength = REASON_MIN,
  optional,
  onConfirm,
  children,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: React.ReactNode;
  description?: React.ReactNode;
  label?: string;
  hint?: string;
  confirmLabel: string;
  confirmingLabel?: string;
  tone?: "primary" | "danger";
  minLength?: number;
  optional?: boolean;
  onConfirm: (reason: string) => Promise<unknown>;
  children?: React.ReactNode;
}) {
  const [reason, setReason] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  React.useEffect(() => {
    if (!open) {
      setReason("");
      setError(null);
    }
  }, [open]);
  const trimmed = reason.trim();
  const ok = optional ? true : trimmed.length >= minLength;
  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        if (!busy) onOpenChange(o);
      }}
      title={title}
      description={description}
      disablePointerDismissal
      footer={
        <>
          <Button variant="ghost" onClick={() => onOpenChange(false)} disabled={busy}>
            Cancel
          </Button>
          <Button
            variant={tone}
            disabled={!ok}
            loading={busy}
            loadingLabel={confirmingLabel}
            onClick={async () => {
              setBusy(true);
              setError(null);
              try {
                await onConfirm(trimmed);
                onOpenChange(false);
              } catch (e) {
                const d = describeError(e);
                setError(isApiError(e) ? (d.detail ? `${d.title}. ${d.detail}` : d.title) : d.title);
              } finally {
                setBusy(false);
              }
            }}
          >
            {confirmLabel}
          </Button>
        </>
      }
    >
      {children}
      <Field
        label={optional ? `${label} (optional)` : label}
        description={optional ? hint : `${hint} At least ${minLength} characters.`}
        error={error ?? undefined}
      >
        <Textarea rows={3} value={reason} onChange={(e) => setReason(e.target.value)} />
      </Field>
    </Dialog>
  );
}

/**
 * Plays the kill switch hold sound while the person holds a KillSwitch inside `children`, and
 * stops it on release (docs/prd/24 section 6). Off by default like every sound; the hold fill
 * and the text on the button are the visual equivalent.
 */
export function HoldSound({ children, className }: { children: React.ReactNode; className?: string }) {
  const handle = React.useRef<SoundHandle | null>(null);
  const stop = React.useCallback(() => {
    handle.current?.stop();
    handle.current = null;
  }, []);
  const start = React.useCallback((target: EventTarget | null) => {
    const el = target instanceof Element ? target.closest("button[data-holding]") : null;
    if (!el || handle.current) return;
    handle.current = sound.start("kill-switch-hold");
  }, []);
  React.useEffect(() => stop, [stop]);
  return (
    <div
      className={className}
      onPointerDownCapture={(e) => start(e.target)}
      onPointerUpCapture={stop}
      onPointerLeave={stop}
      onPointerCancelCapture={stop}
      onKeyDownCapture={(e) => {
        if ((e.key === " " || e.key === "Enter") && !e.repeat) start(e.target);
      }}
      onKeyUpCapture={(e) => {
        if (e.key === " " || e.key === "Enter") stop();
      }}
    >
      {children}
    </div>
  );
}
