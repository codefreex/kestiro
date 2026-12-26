import * as React from "react";

/** True once `active` has stayed true for `delayMs`. Loading states use it so fast loads never flash. */
export function useDelayedFlag(active: boolean, delayMs = 250): boolean {
  const [shown, setShown] = React.useState(false);
  React.useEffect(() => {
    if (!active) {
      setShown(false);
      return;
    }
    const id = window.setTimeout(() => setShown(true), delayMs);
    return () => window.clearTimeout(id);
  }, [active, delayMs]);
  return active && shown;
}

/** Subscribe to a media query. Returns `fallback` on the server and in environments without matchMedia. */
export function useMediaQuery(query: string, fallback = false): boolean {
  const subscribe = React.useCallback(
    (onChange: () => void) => {
      if (typeof window === "undefined" || typeof window.matchMedia !== "function") return () => {};
      const mql = window.matchMedia(query);
      mql.addEventListener("change", onChange);
      return () => mql.removeEventListener("change", onChange);
    },
    [query],
  );
  const get = React.useCallback(() => {
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") return fallback;
    return window.matchMedia(query).matches;
  }, [query, fallback]);
  return React.useSyncExternalStore(subscribe, get, () => fallback);
}

/** True when the person asked the operating system to reduce motion. */
export function useReducedMotion(): boolean {
  return useMediaQuery("(prefers-reduced-motion: reduce)");
}

/** Controlled or uncontrolled state, the usual React pattern. */
export function useControllableState<T>(
  value: T | undefined,
  defaultValue: T,
  onChange?: (next: T) => void,
): [T, (next: T) => void] {
  const [inner, setInner] = React.useState<T>(defaultValue);
  const controlled = value !== undefined;
  const current = controlled ? (value as T) : inner;
  const set = React.useCallback(
    (next: T) => {
      if (!controlled) setInner(next);
      onChange?.(next);
    },
    [controlled, onChange],
  );
  return [current, set];
}

/** Seconds left until `deadline` (a Date or epoch ms), ticking once a second. Never negative. */
export function useCountdown(deadline: Date | number | undefined): number | undefined {
  const target = deadline === undefined ? undefined : typeof deadline === "number" ? deadline : deadline.getTime();
  const compute = React.useCallback(
    () => (target === undefined ? undefined : Math.max(0, Math.round((target - Date.now()) / 1000))),
    [target],
  );
  const [left, setLeft] = React.useState(compute);
  React.useEffect(() => {
    setLeft(compute());
    if (target === undefined) return;
    const id = window.setInterval(() => setLeft(compute()), 1000);
    return () => window.clearInterval(id);
  }, [target, compute]);
  return left;
}

/** "14:52" for 892 seconds; "1:02:03" past an hour. */
export function formatDuration(totalSeconds: number): string {
  const s = Math.max(0, Math.floor(totalSeconds));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const sec = s % 60;
  const pad = (n: number) => String(n).padStart(2, "0");
  return h > 0 ? `${h}:${pad(m)}:${pad(sec)}` : `${m}:${pad(sec)}`;
}

/** "15 minutes", "1 minute", "45 seconds": for screen readers and plain sentences. */
export function describeDuration(totalSeconds: number): string {
  const s = Math.max(0, Math.round(totalSeconds));
  if (s >= 3600) {
    const h = Math.round(s / 3600);
    return `${h} ${h === 1 ? "hour" : "hours"}`;
  }
  if (s >= 60) {
    const m = Math.round(s / 60);
    return `${m} ${m === 1 ? "minute" : "minutes"}`;
  }
  return `${s} ${s === 1 ? "second" : "seconds"}`;
}
