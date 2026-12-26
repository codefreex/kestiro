import * as React from "react";

/**
 * What the console knows about its link to Kestiro on this machine. Every API response updates it
 * (client.ts), so the shell can show "Kestiro is not running" or "Open the link from kestiro ui"
 * without each page checking.
 */
export type ApiState = "unknown" | "ok" | "unreachable" | "unauthorized";

export interface ConnectionSnapshot {
  api: ApiState;
  /** Epoch ms of the last successful response. */
  lastOkAt: number | null;
  /** Epoch ms when the current state started. */
  since: number;
}

type Listener = () => void;

let snapshot: ConnectionSnapshot = { api: "unknown", lastOkAt: null, since: Date.now() };
const listeners = new Set<Listener>();

function set(api: ApiState) {
  const now = Date.now();
  const lastOkAt = api === "ok" ? now : snapshot.lastOkAt;
  if (snapshot.api === api && api !== "ok") return;
  if (snapshot.api === api && api === "ok") {
    snapshot = { ...snapshot, lastOkAt };
    return; // no re-render needed for a repeated ok
  }
  snapshot = { api, lastOkAt, since: now };
  for (const l of listeners) l();
}

export const connection = {
  reportOk: () => set("ok"),
  reportUnreachable: () => set("unreachable"),
  reportUnauthorized: () => set("unauthorized"),
  get: (): ConnectionSnapshot => snapshot,
  subscribe(listener: Listener): () => void {
    listeners.add(listener);
    return () => listeners.delete(listener);
  },
  /** Tests only: back to the first-load state. */
  reset() {
    snapshot = { api: "unknown", lastOkAt: null, since: Date.now() };
    for (const l of listeners) l();
  },
};

export function useConnection(): ConnectionSnapshot {
  return React.useSyncExternalStore(connection.subscribe, connection.get, connection.get);
}
