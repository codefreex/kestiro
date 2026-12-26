import * as React from "react";
import { AlertDialog } from "@base-ui/react/alert-dialog";
import { cn } from "../../lib/cn";
import { Button } from "../Button/Button";
import { scrimClass } from "../Dialog/Dialog";
import { Input } from "../Input/Input";

export interface ConfirmDialogProps {
  open?: boolean;
  defaultOpen?: boolean;
  onOpenChange?: (open: boolean) => void;
  /** Element that opens the dialog. */
  trigger?: React.ReactElement;
  /** Names the action and its target: "Delete workspace acme-prod?" */
  title: React.ReactNode;
  /** What happens, and what does not. */
  description?: React.ReactNode;
  /** Plain statement about undo: "This cannot be undone." or "You can restore it for 30 days." */
  undoNote?: React.ReactNode;
  /** The confirm button repeats the action: "Delete workspace", never "OK". */
  confirmLabel: string;
  /** Label while running, present tense: "Deleting…". */
  confirmingLabel?: string;
  cancelLabel?: string;
  /** "danger" for destructive actions (default), "primary" otherwise. */
  tone?: "danger" | "primary";
  /**
   * Typed confirmation for destructive actions: the person types this exact text (for example
   * the workspace name) before the confirm button works.
   */
  confirmText?: string;
  /** Extra content between the description and the buttons. */
  children?: React.ReactNode;
  /** Runs on confirm. Return a promise to show the loading state; the dialog closes when it resolves. */
  onConfirm: () => void | Promise<void>;
  onCancel?: () => void;
}

/**
 * Confirms an action before it runs. Destructive, irreversible ones use the danger tone and can
 * ask the person to type the target's name.
 */
export function ConfirmDialog({
  open,
  defaultOpen,
  onOpenChange,
  trigger,
  title,
  description,
  undoNote,
  confirmLabel,
  confirmingLabel,
  cancelLabel = "Cancel",
  tone = "danger",
  confirmText,
  children,
  onConfirm,
  onCancel,
}: ConfirmDialogProps) {
  const [innerOpen, setInnerOpen] = React.useState(defaultOpen ?? false);
  const isOpen = open ?? innerOpen;
  const setOpen = (o: boolean) => {
    if (open === undefined) setInnerOpen(o);
    onOpenChange?.(o);
  };
  const [typed, setTyped] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const inputId = React.useId();

  React.useEffect(() => {
    if (!isOpen) {
      setTyped("");
      setBusy(false);
      setError(null);
    }
  }, [isOpen]);

  const typedOk = !confirmText || typed.trim() === confirmText;

  const run = async () => {
    if (!typedOk || busy) return;
    setError(null);
    try {
      const r = onConfirm();
      if (r && typeof (r as Promise<void>).then === "function") {
        setBusy(true);
        await r;
      }
      setOpen(false);
    } catch (e) {
      setBusy(false);
      setError(e instanceof Error && e.message ? e.message : "That did not work. Nothing was changed. Try again.");
    }
  };

  return (
    <AlertDialog.Root
      open={isOpen}
      onOpenChange={(o) => {
        if (!o && busy) return;
        if (!o) onCancel?.();
        setOpen(o);
      }}
    >
      {trigger ? <AlertDialog.Trigger render={trigger} /> : null}
      <AlertDialog.Portal>
        <AlertDialog.Backdrop className={scrimClass} />
        <AlertDialog.Viewport className="fixed inset-0 z-50 grid grid-cols-[minmax(0,1fr)] place-items-center p-4">
          <AlertDialog.Popup
            className={cn(
              "flex w-[440px] max-w-full flex-col rounded-panel border border-border-2 bg-glass-overlay px-5 pt-4 pb-4 text-text shadow-sheet outline-none k-glass-overlay",
              "transition-[opacity,transform] duration-160 data-[ending-style]:scale-[0.98] data-[ending-style]:opacity-0 data-[starting-style]:scale-[0.98] data-[starting-style]:opacity-0",
            )}
          >
            <AlertDialog.Title className="text-subheading text-text">{title}</AlertDialog.Title>
            {description || undoNote ? (
              <AlertDialog.Description render={<div />} className="mt-1 flex flex-col gap-1 text-body-sm text-text-2">
                {description ? <p>{description}</p> : null}
                {undoNote ? <p className="text-text">{undoNote}</p> : null}
              </AlertDialog.Description>
            ) : null}
            {children ? <div className="mt-3">{children}</div> : null}
            {confirmText ? (
              <div className="mt-4 flex flex-col gap-1.5">
                <label htmlFor={inputId} className="text-label text-text-2">
                  Type <span className="font-mono font-semibold text-text">{confirmText}</span> to confirm
                </label>
                <Input
                  id={inputId}
                  mono
                  autoComplete="off"
                  spellCheck={false}
                  value={typed}
                  onChange={(e) => setTyped(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") {
                      e.preventDefault();
                      void run();
                    }
                  }}
                />
              </div>
            ) : null}
            {error ? (
              <p role="alert" className="mt-3 text-label font-normal text-critical">
                {error}
              </p>
            ) : null}
            <div className="mt-5 flex flex-wrap items-center justify-end gap-2">
              <AlertDialog.Close render={<Button variant="ghost" disabled={busy} />}>{cancelLabel}</AlertDialog.Close>
              <Button
                variant={tone === "danger" ? "danger" : "primary"}
                disabled={!typedOk}
                loading={busy}
                loadingLabel={confirmingLabel}
                onClick={() => void run()}
              >
                {confirmLabel}
              </Button>
            </div>
          </AlertDialog.Popup>
        </AlertDialog.Viewport>
      </AlertDialog.Portal>
    </AlertDialog.Root>
  );
}
