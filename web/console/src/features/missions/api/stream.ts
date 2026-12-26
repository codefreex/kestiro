import { buildUrl, sessionSecret } from "../../../api/client";
import type { MissionEvent } from "./types";

/**
 * Follows GET /missions/{id}/stream with fetch and a streamed body (not EventSource), so it sends
 * both halves of the session like every other request. After a dropped connection it reconnects
 * with backoff and Last-Event-ID, so nothing is missed. The stream ends for good after
 * thread.finished.
 */
export interface MissionStreamOptions {
  missionId: string;
  /** The last event already applied (the snapshot's last_seq). */
  afterSeq: number;
  onEvent: (ev: MissionEvent) => void;
  onState?: (s: "open" | "reconnecting" | "ended") => void;
  fetchImpl?: typeof fetch;
}

/** Parses server-sent event text. Returns the complete messages and the unparsed rest. */
export function parseSSE(buf: string): { events: { id?: string; data: string }[]; rest: string } {
  const events: { id?: string; data: string }[] = [];
  const norm = buf.replace(/\r\n/g, "\n");
  const parts = norm.split("\n\n");
  const rest = parts.pop() ?? "";
  for (const block of parts) {
    let id: string | undefined;
    const data: string[] = [];
    for (const line of block.split("\n")) {
      if (line.startsWith(":")) continue;
      if (line.startsWith("id:")) id = line.slice(3).trim();
      else if (line.startsWith("data:")) data.push(line.slice(5).replace(/^ /, ""));
    }
    if (data.length) events.push({ id, data: data.join("\n") });
  }
  return { events, rest };
}

export function followMission(opts: MissionStreamOptions): () => void {
  const f = opts.fetchImpl ?? fetch;
  let last = opts.afterSeq;
  let closed = false;
  let attempt = 0;
  let ctrl: AbortController | null = null;
  let timer: ReturnType<typeof setTimeout> | null = null;

  const run = async () => {
    if (closed) return;
    ctrl = new AbortController();
    const headers: Record<string, string> = { Accept: "text/event-stream" };
    const secret = sessionSecret();
    if (secret) headers["X-Kestiro-Session"] = secret;
    if (last > 0) headers["Last-Event-ID"] = String(last);
    let finished = false;
    try {
      const res = await f(buildUrl(`threads/${encodeURIComponent(opts.missionId)}/stream`), {
        headers,
        credentials: "same-origin",
        signal: ctrl.signal,
      });
      if (!res.ok || !res.body) throw new Error(`stream ${res.status}`);
      attempt = 0;
      opts.onState?.("open");
      const reader = res.body.getReader();
      const dec = new TextDecoder();
      let buf = "";
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        buf += dec.decode(value, { stream: true });
        const { events, rest } = parseSSE(buf);
        buf = rest;
        for (const m of events) {
          let ev: MissionEvent;
          try {
            ev = JSON.parse(m.data) as MissionEvent;
          } catch {
            continue;
          }
          if (typeof ev.seq === "number") {
            if (ev.seq <= last) continue;
            last = ev.seq;
          }
          opts.onEvent(ev);
          if (ev.kind === "thread.finished") finished = true;
        }
      }
    } catch {
      /* dropped or refused: retried below */
    }
    if (closed) return;
    if (finished) {
      opts.onState?.("ended");
      return;
    }
    // The stream ended without thread.finished: the server stopped or the network dropped.
    opts.onState?.("reconnecting");
    const delay = Math.min(15_000, 500 * 2 ** attempt);
    attempt++;
    timer = setTimeout(() => void run(), delay);
  };
  void run();
  return () => {
    closed = true;
    if (timer) clearTimeout(timer);
    ctrl?.abort();
  };
}
