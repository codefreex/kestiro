import * as React from "react";
import { Banner, Button, Dialog, Field, Input, Textarea } from "@kestiro/ui";
import { describeError, type UpdateFindingRequest } from "../../api";
import { plural } from "../../lib/words";
import { dateInputValue, daysUntil } from "./parts";

/** A status change from one of these dialogs: the status is always set. */
export type StatusBody = UpdateFindingRequest & { status: NonNullable<UpdateFindingRequest["status"]> };

/** Accepting a risk lasts at most this many days (findings.MaxAcceptance on the server). */
export const MAX_ACCEPT_DAYS = 90;
const DEFAULT_ACCEPT_DAYS = 30;
export const ACCEPT_REASON_MIN = 10;
export const NOT_REPRODUCED_REASON_MIN = 4;

function subject(count: number, label?: string) {
  return count === 1 ? (label ?? "this finding") : plural(count, "finding");
}

/** The expiry as an instant exactly `days` days from now, so it never passes the 90-day rule. */
export function expiryFromDays(days: number, now: number = Date.now()): string {
  return new Date(now + days * 86_400_000).toISOString();
}

interface BaseProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  count: number;
  /** "KST-12" when there is one finding. */
  label?: string;
  /** Starts the reason field with this text (the note written in the detail pane). */
  initialReason?: string;
  onSubmit: (body: StatusBody) => Promise<unknown>;
}

/**
 * Accept the risk: a reason, who approved it and an expiry within 90 days. When it expires the
 * finding opens again by itself.
 */
export function AcceptRiskDialog({ open, onOpenChange, count, label, initialReason, onSubmit }: BaseProps) {
  const [reason, setReason] = React.useState("");
  const [approver, setApprover] = React.useState("");
  const [date, setDate] = React.useState(() => dateInputValue(DEFAULT_ACCEPT_DAYS));
  const [tried, setTried] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState<{ title: string; detail?: string } | null>(null);

  React.useEffect(() => {
    if (open) {
      setReason(initialReason ?? "");
      setApprover("");
      setDate(dateInputValue(DEFAULT_ACCEPT_DAYS));
      setTried(false);
      setError(null);
    }
  }, [open, initialReason]);

  const days = daysUntil(date);
  const reasonError = reason.trim().length < ACCEPT_REASON_MIN ? `Say why in at least ${ACCEPT_REASON_MIN} characters.` : undefined;
  const approverError = approver.trim() === "" ? "Name the person who approved accepting this risk." : undefined;
  const dateError = Number.isNaN(days)
    ? "Choose a date."
    : days < 1
      ? "Choose a date after today."
      : days > MAX_ACCEPT_DAYS
        ? `Choose a date at most ${MAX_ACCEPT_DAYS} days from today. Accept it again later if the risk still applies.`
        : undefined;
  const valid = !reasonError && !approverError && !dateError;

  const submit = async () => {
    setTried(true);
    if (!valid || busy) return;
    setBusy(true);
    setError(null);
    try {
      await onSubmit({ status: "accepted", reason: reason.trim(), approver: approver.trim(), expires_at: expiryFromDays(days) });
      onOpenChange(false);
    } catch (e) {
      setError(describeError(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title={`Accept the risk of ${subject(count, label)}`}
      description="The finding stays on record with your reason. It opens again by itself on the expiry date."
      disablePointerDismissal
      footer={
        <>
          <Button variant="ghost" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button variant="primary" loading={busy} loadingLabel="Accepting…" disabled={tried && !valid} onClick={submit}>
            Accept the risk
          </Button>
        </>
      }
    >
      <form
        className="flex flex-col gap-4"
        onSubmit={(e) => {
          e.preventDefault();
          void submit();
        }}
      >
        <Field label="Reason" error={tried ? reasonError : undefined} description="Why the risk is acceptable for now. It goes into the history.">
          <Textarea value={reason} onChange={(e) => setReason(e.target.value)} rows={3} autoGrow maxRows={6} />
        </Field>
        <Field label="Approved by" error={tried ? approverError : undefined}>
          <Input value={approver} onChange={(e) => setApprover(e.target.value)} autoComplete="name" />
        </Field>
        <Field
          label="Expires on"
          error={tried ? dateError : undefined}
          description={`At most ${MAX_ACCEPT_DAYS} days from today.${!Number.isNaN(days) && days >= 1 && days <= MAX_ACCEPT_DAYS ? ` That is ${plural(days, "day")} from today.` : ""}`}
        >
          <Input type="date" value={date} min={dateInputValue(1)} max={dateInputValue(MAX_ACCEPT_DAYS)} onChange={(e) => setDate(e.target.value)} />
        </Field>
        {error ? (
          <Banner tone="danger" title={error.title}>
            {error.detail ?? "Nothing was changed. Try again."}
          </Banner>
        ) : null}
        <button type="submit" hidden aria-hidden tabIndex={-1} />
      </form>
    </Dialog>
  );
}

/** Mark not reproduced, with a reason for the history. */
export function NotReproducedDialog({ open, onOpenChange, count, label, initialReason, onSubmit }: BaseProps) {
  const [reason, setReason] = React.useState("");
  const [tried, setTried] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState<{ title: string; detail?: string } | null>(null);

  React.useEffect(() => {
    if (open) {
      setReason(initialReason ?? "");
      setTried(false);
      setError(null);
    }
  }, [open, initialReason]);

  const reasonError = reason.trim().length < NOT_REPRODUCED_REASON_MIN ? "Say what you checked, so others know why." : undefined;

  const submit = async () => {
    setTried(true);
    if (reasonError || busy) return;
    setBusy(true);
    setError(null);
    try {
      await onSubmit({ status: "not_reproduced", reason: reason.trim() });
      onOpenChange(false);
    } catch (e) {
      setError(describeError(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title={`Mark ${subject(count, label)} not reproduced`}
      description="Use this when you checked and the problem does not happen. The finding and its history stay; you can reopen it at any time."
      footer={
        <>
          <Button variant="ghost" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button variant="primary" loading={busy} loadingLabel="Saving…" disabled={tried && !!reasonError} onClick={submit}>
            Mark not reproduced
          </Button>
        </>
      }
    >
      <form
        className="flex flex-col gap-4"
        onSubmit={(e) => {
          e.preventDefault();
          void submit();
        }}
      >
        <Field label="What you checked" error={tried ? reasonError : undefined}>
          <Textarea value={reason} onChange={(e) => setReason(e.target.value)} rows={3} autoGrow maxRows={6} />
        </Field>
        {error ? (
          <Banner tone="danger" title={error.title}>
            {error.detail ?? "Nothing was changed. Try again."}
          </Banner>
        ) : null}
      </form>
    </Dialog>
  );
}
