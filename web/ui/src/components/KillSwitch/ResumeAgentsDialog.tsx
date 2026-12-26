import * as React from "react";
import { Button } from "../Button/Button";
import { Dialog } from "../Dialog/Dialog";
import { Field } from "../Field/Field";
import { Textarea } from "../Textarea/Textarea";

/** What to say when resuming fails or is cancelled: the error's own words when it has some. */
export function resumeErrorText(err: unknown) {
  const msg = err instanceof Error ? err.message.trim() : typeof err === "string" ? err.trim() : "";
  return msg ? `Agents were not resumed. ${msg}` : "Agents were not resumed. Try again.";
}

export interface ResumeAgentsDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** What resumes: "agents", "billing-bot". */
  target?: string;
  /** Gets the typed reason, which goes to the audit log. Reject to keep the dialog open with the error. */
  onResume: (reason: string) => Promise<void> | void;
  /** Runs after a successful resume. */
  onResumed?: () => void;
}

/** Asks for a reason (at least 4 characters) before agents may act again. Failures keep the reason and say why. */
export function ResumeAgentsDialog({ open, onOpenChange, target = "agents", onResume, onResumed }: ResumeAgentsDialogProps) {
  const [reason, setReason] = React.useState("");
  const [resuming, setResuming] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        onOpenChange(o);
        if (!o) {
          setReason("");
          setError(null);
        }
      }}
      title={`Resume ${target}?`}
      description="Agents can act again. Actions canceled by the stop are not repeated. Your reason goes to the audit log."
      footer={
        <>
          <Button variant="ghost" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button
            variant="primary"
            disabled={reason.trim().length < 4}
            loading={resuming}
            loadingLabel="Resuming…"
            onClick={async () => {
              setResuming(true);
              setError(null);
              try {
                await onResume(reason.trim());
                onResumed?.();
                onOpenChange(false);
                setReason("");
              } catch (err) {
                // Keep the dialog open with the reason, and say why.
                setError(resumeErrorText(err));
              } finally {
                setResuming(false);
              }
            }}
          >
            Resume agents
          </Button>
        </>
      }
    >
      <Field label="Reason" description="At least 4 characters. For example: incident closed, policy fixed.">
        <Textarea value={reason} onChange={(e) => setReason(e.target.value)} rows={3} />
      </Field>
      {error ? (
        <p role="alert" className="mt-3 text-label text-critical">
          {error}
        </p>
      ) : null}
    </Dialog>
  );
}
