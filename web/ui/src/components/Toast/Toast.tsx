import * as React from "react";
import { CircleAlert, CircleCheck, Info, X } from "lucide-react";
import { cn } from "../../lib/cn";
import { Spinner } from "../Spinner/Spinner";

export const UNDO_WINDOW_MS = 10_000;
const DEFAULT_DURATION_MS = 5_000;
const MAX_VISIBLE = 3;

export interface ToastOptions {
  /**
   * Starts with the action's own past-tense verb, the same word as the button that caused it:
   * "Opened PR #41", "Archived 3 findings". Never "Success!".
   */
  title: string;
  /** Errors: what failed, what was kept, the next step. */
  description?: string;
  /**
   * "info" (default), "success" or "error". Errors use role="alert" and stay until dismissed.
   * "loading" is set by `promise()`: a spinner, no timeout, then it turns into the result.
   */
  tone?: "info" | "success" | "error" | "loading";
  /**
   * Undo for the action. Shows an Undo button for 10 seconds; the toast stays that long.
   * After Undo runs, a short "Undid …" toast confirms it.
   */
  undo?: () => void | Promise<void>;
  /** Text for the undo confirmation. Default: "Undone". */
  undoneTitle?: string;
  /** Another action (Retry, View). */
  action?: { label: string; onClick: () => void };
  /** Auto-dismiss after this many ms. Ignored for errors and while Undo is available. */
  duration?: number;
  id?: string;
}

interface ToastRecord extends ToastOptions {
  id: string;
  createdAt: number;
}

interface ToastApi {
  /** Show a toast. Returns its id. */
  show: (opts: ToastOptions) => string;
  success: (title: string, opts?: Omit<ToastOptions, "title" | "tone">) => string;
  error: (title: string, opts?: Omit<ToastOptions, "title" | "tone">) => string;
  dismiss: (id: string) => void;
  /**
   * One toast for a long action: a spinner with the present-tense label while it runs, then the
   * same toast turns into the result (a check, or an error that stays). Resolves like the promise.
   */
  promise: <T>(
    work: Promise<T>,
    labels: {
      loading: string;
      success: string | ((value: T) => string);
      error: string | ((err: unknown) => string);
      /** Description for the error toast: what failed, what was kept, the next step. */
      errorDescription?: string | ((err: unknown) => string);
      description?: string;
    },
  ) => Promise<T>;
}

const ToastContext = React.createContext<ToastApi | null>(null);

let counter = 0;

export interface ToastProviderProps {
  children?: React.ReactNode;
  /** Where toasts stack. Default: bottom-right on desktop, top on phones. */
  placement?: "bottom-right" | "top";
}

/** Holds the toast stack. Put it once near the root of the app. */
export function ToastProvider({ children, placement }: ToastProviderProps) {
  const [toasts, setToasts] = React.useState<ToastRecord[]>([]);

  const dismiss = React.useCallback((id: string) => setToasts((t) => t.filter((x) => x.id !== id)), []);

  const show = React.useCallback((opts: ToastOptions) => {
    const id = opts.id ?? `toast-${++counter}`;
    setToasts((t) => [{ ...opts, id, createdAt: Date.now() }, ...t.filter((x) => x.id !== id)]);
    return id;
  }, []);

  const api = React.useMemo<ToastApi>(
    () => ({
      show,
      dismiss,
      success: (title, o) => show({ ...o, title, tone: "success" }),
      error: (title, o) => show({ ...o, title, tone: "error" }),
      promise: async (work, labels) => {
        const id = show({ title: labels.loading, description: labels.description, tone: "loading" });
        try {
          const value = await work;
          show({ id, title: typeof labels.success === "function" ? labels.success(value) : labels.success, tone: "success" });
          return value;
        } catch (err) {
          const description = typeof labels.errorDescription === "function" ? labels.errorDescription(err) : labels.errorDescription;
          show({ id, title: typeof labels.error === "function" ? labels.error(err) : labels.error, description, tone: "error" });
          throw err;
        }
      },
    }),
    [show, dismiss],
  );

  const visible = toasts.slice(0, MAX_VISIBLE);

  return (
    <ToastContext.Provider value={api}>
      {children}
      <section
        aria-label="Notifications"
        className={cn(
          "pointer-events-none fixed z-[60] flex w-[min(400px,calc(100vw-24px))] flex-col gap-2",
          placement === "top"
            ? "top-3 left-1/2 -translate-x-1/2"
            : placement === "bottom-right"
              ? "right-4 bottom-4"
              : "top-3 left-1/2 -translate-x-1/2 sm:top-auto sm:right-4 sm:bottom-4 sm:left-auto sm:translate-x-0",
        )}
      >
        {visible.map((t) => (
          <ToastItem key={t.id} toast={t} onDismiss={dismiss} onShow={show} />
        ))}
      </section>
    </ToastContext.Provider>
  );
}

function ToastItem({ toast, onDismiss, onShow }: { toast: ToastRecord; onDismiss: (id: string) => void; onShow: (o: ToastOptions) => string }) {
  const { id, title, description, tone = "info", undo, action, duration, undoneTitle } = toast;
  const isError = tone === "error";
  const lifetime = isError || tone === "loading" ? null : undo ? UNDO_WINDOW_MS : (duration ?? DEFAULT_DURATION_MS);
  // A toast that turned from loading into its result restarts its timer from then.
  const [shownAt, setShownAt] = React.useState(toast.createdAt);
  const firstTone = React.useRef(tone);
  React.useEffect(() => {
    if (tone !== firstTone.current) setShownAt(Date.now());
  }, [tone]);
  const [paused, setPaused] = React.useState(false);
  const [undoing, setUndoing] = React.useState(false);

  React.useEffect(() => {
    if (lifetime === null || paused) return;
    const elapsed = Date.now() - Math.max(toast.createdAt, shownAt);
    const t = window.setTimeout(() => onDismiss(id), Math.max(0, lifetime - elapsed));
    return () => window.clearTimeout(t);
  }, [lifetime, paused, id, onDismiss, toast.createdAt, shownAt]);

  const Icon = isError ? CircleAlert : tone === "success" ? CircleCheck : Info;

  return (
    <div
      role={isError ? "alert" : "status"}
      aria-atomic="true"
      data-tone={tone}
      aria-busy={tone === "loading" || undefined}
      onMouseEnter={() => setPaused(true)}
      onMouseLeave={() => setPaused(false)}
      onFocus={() => setPaused(true)}
      onBlur={() => setPaused(false)}
      className="pointer-events-auto flex min-h-11 animate-k-in items-start gap-2.5 rounded-menu border border-border-2 bg-glass-overlay py-2.5 pr-2 pl-3.5 text-body-sm text-text shadow-popover k-glass-overlay"
    >
      {tone === "loading" ? (
        <Spinner size={16} className="mt-0.5 text-text-2" />
      ) : (
        <Icon aria-hidden className={cn("mt-0.5 size-4 shrink-0", isError ? "text-critical" : tone === "success" ? "text-success" : "text-text-2")} />
      )}
      <div className="min-w-0 flex-1 pt-px">
        <p className="font-medium text-text">{title}</p>
        {description ? <p className="mt-0.5 text-label font-normal text-text-2">{description}</p> : null}
      </div>
      <div className="flex shrink-0 items-center gap-1">
        {undo ? (
          <button
            type="button"
            disabled={undoing}
            onClick={async () => {
              setUndoing(true);
              try {
                await undo();
                onDismiss(id);
                onShow({ title: undoneTitle ?? "Undone", tone: "info" });
              } catch {
                onDismiss(id);
                onShow({ title: "Could not undo", description: "The change is still in place. Try again from its page.", tone: "error" });
              }
            }}
            className="h-control-sm cursor-pointer rounded-control px-2 text-label font-semibold text-link hover:bg-hover focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus"
          >
            Undo
          </button>
        ) : null}
        {action ? (
          <button
            type="button"
            onClick={() => {
              action.onClick();
              onDismiss(id);
            }}
            className="h-control-sm cursor-pointer rounded-control px-2 text-label font-semibold text-link hover:bg-hover focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus"
          >
            {action.label}
          </button>
        ) : null}
        <button
          type="button"
          aria-label="Dismiss"
          onClick={() => onDismiss(id)}
          className="inline-flex size-control-sm cursor-pointer items-center justify-center rounded-control text-text-2 hover:bg-hover hover:text-text focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus"
        >
          <X aria-hidden className="size-3.5" />
        </button>
      </div>
    </div>
  );
}

/** Show toasts. Needs a ToastProvider above it. */
export function useToast(): ToastApi {
  const ctx = React.useContext(ToastContext);
  if (!ctx) throw new Error("useToast needs a <ToastProvider> above it.");
  return ctx;
}
