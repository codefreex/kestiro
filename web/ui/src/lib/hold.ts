import * as React from "react";

export interface HoldToConfirmOptions {
  /** Hold time in ms. Default 1000 (`--hold-to-confirm`). */
  holdMs?: number;
  /** Runs once, the moment the hold completes. */
  onComplete: () => void;
  /** Runs when a hold starts (sound, vibration). */
  onStart?: () => void;
  /** No hold can start while true. */
  disabled?: boolean;
}

export interface HoldToConfirm {
  /** True while a hold is in progress. */
  holding: boolean;
  /** Start a hold. The timer starts now, not after the next animation frame, so the second is exact. */
  start: () => void;
  /** Cancel a hold in progress. Nothing is sent. */
  cancel: () => void;
  /** Pointer and keyboard handlers for the control (Enter and Space held work like a press). */
  bind: {
    onPointerDown: (e: React.PointerEvent) => void;
    onPointerUp: () => void;
    onPointerLeave: () => void;
    onPointerCancel: () => void;
    onKeyDown: (e: React.KeyboardEvent) => void;
    onKeyUp: (e: React.KeyboardEvent) => void;
    onClick: (e: React.MouseEvent) => void;
    onContextMenu: (e: React.MouseEvent) => void;
  };
}

/**
 * Hold-to-confirm, shared by the kill switch, the compact Stop agents control and its keyboard
 * chord. Under Reduce Motion the hold stays (founder decision Q2, ADR 0003 R6): only the
 * animation goes, and the label says "Keep holding…".
 */
export function useHoldToConfirm({ holdMs = 1000, onComplete, onStart, disabled }: HoldToConfirmOptions): HoldToConfirm {
  const [holding, setHolding] = React.useState(false);
  const timer = React.useRef<number | null>(null);
  const completeRef = React.useRef(onComplete);
  completeRef.current = onComplete;
  const startRef = React.useRef(onStart);
  startRef.current = onStart;

  const cancel = React.useCallback(() => {
    if (timer.current !== null) {
      window.clearTimeout(timer.current);
      timer.current = null;
    }
    setHolding(false);
  }, []);

  const start = React.useCallback(() => {
    if (disabled || timer.current !== null) return;
    setHolding(true);
    startRef.current?.();
    timer.current = window.setTimeout(() => {
      timer.current = null;
      setHolding(false);
      completeRef.current();
    }, holdMs);
  }, [disabled, holdMs]);

  React.useEffect(() => () => cancel(), [cancel]);
  React.useEffect(() => {
    if (disabled) cancel();
  }, [disabled, cancel]);

  const bind = React.useMemo<HoldToConfirm["bind"]>(
    () => ({
      onPointerDown: (e) => {
        if (e.button !== 0) return;
        start();
      },
      onPointerUp: cancel,
      onPointerLeave: cancel,
      onPointerCancel: cancel,
      onKeyDown: (e) => {
        if ((e.key === " " || e.key === "Enter") && !e.repeat) {
          e.preventDefault();
          start();
        }
      },
      onKeyUp: (e) => {
        if (e.key === " " || e.key === "Enter") cancel();
      },
      onClick: (e) => e.preventDefault(),
      onContextMenu: (e) => e.preventDefault(),
    }),
    [start, cancel],
  );

  return { holding, start, cancel, bind };
}
