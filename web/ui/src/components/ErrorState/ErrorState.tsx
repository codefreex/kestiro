import * as React from "react";
import { CircleAlert, RotateCw } from "lucide-react";
import { cn } from "../../lib/cn";
import { Button } from "../Button/Button";

export interface ErrorStateProps extends Omit<React.HTMLAttributes<HTMLDivElement>, "title"> {
  /** What failed: "Could not load findings". Never an apology. */
  title: React.ReactNode;
  /** What was kept and what to do next: "Your filters are saved. Check the connection, then try again." */
  description?: React.ReactNode;
  /** Shows a Try again button. Return a promise to show the loading state. */
  onRetry?: () => void | Promise<void>;
  retryLabel?: string;
  /** Another way forward (link to status page, contact support). */
  secondaryAction?: React.ReactNode;
  /** Reference for support, shown in mono: "Request 7f2c91". */
  reference?: string;
  /** Inline (inside a card or panel) instead of a full block. */
  inline?: boolean;
}

/** An error the person can act on: what failed, what was kept, the next step. */
export function ErrorState({ title, description, onRetry, retryLabel = "Try again", secondaryAction, reference, inline, className, ...rest }: ErrorStateProps) {
  const [retrying, setRetrying] = React.useState(false);
  const retry = async () => {
    if (!onRetry) return;
    const r = onRetry();
    if (r && typeof (r as Promise<void>).then === "function") {
      setRetrying(true);
      try {
        await r;
      } finally {
        setRetrying(false);
      }
    }
  };
  return (
    <div
      role="alert"
      className={cn(
        inline
          ? "flex items-start gap-3 rounded-menu bg-critical-bg px-3 py-2.5"
          : "flex flex-col items-center gap-2 rounded-panel border border-border-2 px-6 py-10 text-center",
        className,
      )}
      {...rest}
    >
      <div
        aria-hidden
        className={cn(
          "flex items-center justify-center text-critical",
          inline ? "mt-0.5 [&_svg]:size-4" : "mb-1 size-10 rounded-menu bg-critical-bg [&_svg]:size-5",
        )}
      >
        <CircleAlert />
      </div>
      <div className={cn(inline ? "min-w-0 flex-1" : "flex flex-col items-center gap-2")}>
        <p className={cn("text-text", inline ? "text-body-sm font-medium" : "text-subheading")}>{title}</p>
        {description ? <p className={cn("text-text-2", inline ? "text-label font-normal" : "max-w-[460px] text-body-sm")}>{description}</p> : null}
        {reference ? <p className="font-mono text-[11px] text-text-2">{reference}</p> : null}
        {onRetry || secondaryAction ? (
          <div className={cn("flex flex-wrap items-center gap-2", inline ? "mt-2" : "mt-2 justify-center")}>
            {onRetry ? (
              <Button size={inline ? "sm" : "md"} icon={<RotateCw aria-hidden />} loading={retrying} loadingLabel="Trying again…" onClick={() => void retry()}>
                {retryLabel}
              </Button>
            ) : null}
            {secondaryAction}
          </div>
        ) : null}
      </div>
    </div>
  );
}
