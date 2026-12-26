import * as React from "react";
import { useQueryClient, type QueryClient } from "@tanstack/react-query";
import { endpoints } from "../endpoints";
import { qk } from "../keys";
import { openEventStream } from "../sse";
import type { EventFilters, RuntimeEvent } from "../types";
import { useCursorList } from "./paged";

export function useEvents(filters: EventFilters = {}) {
  return useCursorList(qk.events.list(filters), (p, o) => endpoints.events.list(p, o), filters);
}

/* ---- one stream for the whole app, fanned out to subscribers ---- */

type Handler = (e: RuntimeEvent) => void;
const handlers = new Set<Handler>();

/** Run `handler` for every live event while the component is mounted. */
export function useRuntimeEvents(handler: Handler) {
  const ref = React.useRef(handler);
  ref.current = handler;
  React.useEffect(() => {
    const h: Handler = (e) => ref.current(e);
    handlers.add(h);
    return () => {
      handlers.delete(h);
    };
  }, []);
}

/** Which cached queries an event makes stale. */
export function invalidateForEvent(qc: QueryClient, e: RuntimeEvent) {
  const inv = (queryKey: readonly unknown[]) => void qc.invalidateQueries({ queryKey });
  inv(qk.events.all());
  const k = e.kind;
  if (k === "stream.gap" || k === "status.changed") {
    void qc.invalidateQueries();
    return;
  }
  if (k.startsWith("guard.kill_switch") || k.startsWith("guard.resumed")) {
    inv(qk.guard.all());
    inv(qk.status());
  } else if (k.startsWith("guard.approval") || k.startsWith("approval.")) {
    inv(qk.approvals.all());
    inv(qk.status());
  } else if (k.startsWith("guard.")) {
    inv(qk.guard.all());
  }
  if (k.startsWith("finding.") || k.startsWith("scan.")) {
    inv(qk.findings.all());
    inv(qk.scans.all());
    inv(qk.status());
  }
  if (k.startsWith("fix.")) inv(qk.fixes.all());
  if (k.startsWith("recovery.")) inv(qk.recovery.all());
  if (k.startsWith("asset.")) inv(qk.assets.all());
  if (k.startsWith("incident.")) inv(qk.incidents.all());
  if (k.startsWith("coverage.") || k.startsWith("control.")) inv(qk.coverage.all());
  if (k.startsWith("runtime.") || k.startsWith("block_rule.")) inv(qk.runtime.all());
}

/** Whether the live event stream is open right now, shared with any page that shows a live feed. */
let streamConnected = false;
const streamListeners = new Set<() => void>();
function setStreamConnected(v: boolean) {
  if (streamConnected === v) return;
  streamConnected = v;
  for (const l of streamListeners) l();
}

/** True while the live event stream is connected (the "listening" glyphs follow it). */
export function useEventStreamConnected(): boolean {
  return React.useSyncExternalStore(
    (l) => {
      streamListeners.add(l);
      return () => streamListeners.delete(l);
    },
    () => streamConnected,
    () => false,
  );
}

/**
 * Mount once (the shell does). Opens the SSE stream, keeps caches fresh and hands each event to
 * useRuntimeEvents subscribers. Returns whether the stream is connected.
 */
export function useEventStreamBridge(enabled: boolean): boolean {
  const qc = useQueryClient();
  const [connected, setConnected] = React.useState(false);
  React.useEffect(() => {
    if (!enabled || typeof EventSource === "undefined") return;
    const handle = openEventStream({
      onOpen: () => {
        setConnected(true);
        setStreamConnected(true);
      },
      onDisconnect: () => {
        setConnected(false);
        setStreamConnected(false);
      },
      onEvent: (e) => {
        invalidateForEvent(qc, e);
        for (const h of handlers) h(e);
      },
    });
    return () => {
      handle.close();
      setStreamConnected(false);
    };
  }, [enabled, qc]);
  return connected;
}
