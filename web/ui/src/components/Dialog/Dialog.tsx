import * as React from "react";
import { Dialog as BaseDialog } from "@base-ui/react/dialog";
import { X } from "lucide-react";
import { cn } from "../../lib/cn";

export const scrimClass =
  "fixed inset-0 z-40 bg-scrim transition-opacity duration-160 data-[ending-style]:opacity-0 data-[starting-style]:opacity-0";

export interface DialogProps {
  open?: boolean;
  defaultOpen?: boolean;
  onOpenChange?: (open: boolean) => void;
  /** Element that opens the dialog (a Button). Optional when you control `open`. */
  trigger?: React.ReactElement;
  /** Dialog title (15px subheading). Required for screen readers. */
  title: React.ReactNode;
  /** One or two sentences under the title. */
  description?: React.ReactNode;
  children?: React.ReactNode;
  /** Buttons at the bottom right. Put the primary action last. */
  footer?: React.ReactNode;
  /** sm 400px, md 520px (default), lg 720px. */
  size?: "sm" | "md" | "lg";
  /** Hide the close (X) button. Esc still closes. */
  hideClose?: boolean;
  /** Clicking the scrim does not close (forms with unsaved input). */
  disablePointerDismissal?: boolean;
  /** Focus this element when the dialog opens. */
  initialFocus?: React.RefObject<HTMLElement | null>;
  className?: string;
}

const widths = { sm: "w-[400px]", md: "w-[520px]", lg: "w-[720px]" };

/** A modal dialog on the scrim. Focus is trapped while open and returns to the trigger on close. */
export function Dialog({
  open,
  defaultOpen,
  onOpenChange,
  trigger,
  title,
  description,
  children,
  footer,
  size = "md",
  hideClose,
  disablePointerDismissal,
  initialFocus,
  className,
}: DialogProps) {
  return (
    <BaseDialog.Root
      open={open}
      defaultOpen={defaultOpen}
      onOpenChange={onOpenChange ? (o) => onOpenChange(o) : undefined}
      disablePointerDismissal={disablePointerDismissal}
    >
      {trigger ? <BaseDialog.Trigger render={trigger} /> : null}
      <BaseDialog.Portal>
        <BaseDialog.Backdrop className={scrimClass} />
        <BaseDialog.Viewport className="fixed inset-0 z-50 grid grid-cols-[minmax(0,1fr)] place-items-center overflow-y-auto p-4">
          <BaseDialog.Popup
            initialFocus={initialFocus}
            className={cn(
              "relative flex max-h-[calc(100dvh-32px)] max-w-full flex-col rounded-panel border border-border-2 bg-glass-overlay text-text shadow-sheet outline-none k-glass-overlay",
              "transition-[opacity,transform] duration-160 data-[ending-style]:scale-[0.98] data-[ending-style]:opacity-0 data-[starting-style]:scale-[0.98] data-[starting-style]:opacity-0",
              widths[size],
              className,
            )}
          >
            <div className="flex items-start gap-3 px-5 pt-4">
              <div className="min-w-0 flex-1">
                <BaseDialog.Title className="text-subheading text-text">{title}</BaseDialog.Title>
                {description ? <BaseDialog.Description className="mt-1 text-body-sm text-text-2">{description}</BaseDialog.Description> : null}
              </div>
              {hideClose ? null : (
                <BaseDialog.Close
                  aria-label="Close"
                  className="-mt-1 -mr-2 inline-flex size-control-md shrink-0 cursor-pointer items-center justify-center rounded-control text-text-2 hover:bg-hover hover:text-text focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus"
                >
                  <X aria-hidden className="size-4" />
                </BaseDialog.Close>
              )}
            </div>
            {children ? <div className="min-h-0 overflow-y-auto px-5 pt-3 pb-1 text-body">{children}</div> : null}
            {footer ? <div className="flex flex-wrap items-center justify-end gap-2 px-5 pt-3 pb-4">{footer}</div> : <div className="h-4" />}
          </BaseDialog.Popup>
        </BaseDialog.Viewport>
      </BaseDialog.Portal>
    </BaseDialog.Root>
  );
}

/** A button that closes the surrounding Dialog or Sheet. Pass a Button as `render`. */
export const DialogClose = BaseDialog.Close;
