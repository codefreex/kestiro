import * as React from "react";

/**
 * Small localStorage-backed values that several components read at once (the rail's collapsed
 * state, collapsed groups, pins). One store per key; every subscriber updates together, and a
 * change in another tab arrives through the storage event.
 */
type Listener = () => void;
const listeners = new Map<string, Set<Listener>>();
/** Values for this visit when storage is blocked (private modes, policies). */
const memory = new Map<string, string | null>();

function read(key: string): string | null {
  try {
    return window.localStorage.getItem(key);
  } catch {
    return memory.get(key) ?? null;
  }
}

function write(key: string, value: string | null) {
  memory.set(key, value);
  try {
    if (value === null) window.localStorage.removeItem(key);
    else window.localStorage.setItem(key, value);
  } catch {
    /* storage blocked: the in-memory value applies for this visit */
  }
  listeners.get(key)?.forEach((l) => l());
}

if (typeof window !== "undefined") {
  window.addEventListener("storage", (e) => {
    if (!e.key) listeners.forEach((set) => set.forEach((l) => l()));
    else listeners.get(e.key)?.forEach((l) => l());
  });
}

function subscribe(key: string, l: Listener) {
  if (!listeners.has(key)) listeners.set(key, new Set());
  listeners.get(key)!.add(l);
  return () => listeners.get(key)!.delete(l);
}

/** A JSON value in localStorage, shared by every component that uses the same key. */
export function usePersistentState<T>(key: string | null, fallback: T): [T, (next: T) => void] {
  const sub = React.useCallback((l: Listener) => (key ? subscribe(key, l) : () => {}), [key]);
  const raw = React.useSyncExternalStore(
    sub,
    () => (key ? read(key) : null),
    () => null,
  );
  const fallbackRef = React.useRef(fallback);
  const value = React.useMemo(() => {
    if (raw === null) return fallbackRef.current;
    try {
      return JSON.parse(raw) as T;
    } catch {
      return fallbackRef.current;
    }
  }, [raw]);
  const set = React.useCallback(
    (next: T) => {
      if (key) write(key, JSON.stringify(next));
    },
    [key],
  );
  return [value, set];
}

/** A pinned page or object in the rail. */
export interface Pin {
  /** Stable id: a nav item id, or an object id ("finding:KST-12"). */
  id: string;
  label: string;
  href: string;
}

export const MAX_PINS = 5;

/** The pins of one app ("console", "cloud", "admin"), stored as `kestiro.<app>.pins`. */
export function usePins(app: string | undefined) {
  const [pins, setPins] = usePersistentState<Pin[]>(app ? `kestiro.${app}.pins` : null, []);
  const list = Array.isArray(pins) ? pins : [];
  const isPinned = React.useCallback((id: string) => list.some((p) => p.id === id), [list]);
  const pin = React.useCallback(
    (p: Pin) => {
      if (list.some((x) => x.id === p.id)) return;
      setPins([...list, p].slice(-MAX_PINS));
    },
    [list, setPins],
  );
  const unpin = React.useCallback((id: string) => setPins(list.filter((p) => p.id !== id)), [list, setPins]);
  const toggle = React.useCallback((p: Pin) => (list.some((x) => x.id === p.id) ? unpin(p.id) : pin(p)), [list, pin, unpin]);
  return { pins: list, isPinned, pin, unpin, toggle, full: list.length >= MAX_PINS };
}
