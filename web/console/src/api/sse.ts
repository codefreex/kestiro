import { buildUrl } from "./client";
import type { EventSourceKind, RuntimeEvent } from "./types";

/**
 * Opens GET /api/v1/events/stream and keeps it open.
 * The browser's EventSource reconnects by itself after a dropped connection (sending
 * Last-Event-ID). When the server ends the stream for good (an error status, Kestiro stopped),
 * EventSource gives up; this helper then reconnects with backoff (1 s doubling to 30 s, with
 * jitter) and passes the last id as `last_event_id` so nothing is missed.
 */
export interface EventStreamOptions {
  onEvent: (event: RuntimeEvent) => void;
  onOpen?: () => void;
  /** Called when the connection drops. `willRetryInMs` is null while EventSource retries by itself. */
  onDisconnect?: (willRetryInMs: number | null) => void;
  sources?: EventSourceKind[];
  /** Injected in tests. */
  EventSourceImpl?: typeof EventSource;
  minDelayMs?: number;
  maxDelayMs?: number;
}

export interface EventStreamHandle {
  close(): void;
  /** Reconnect now (for a "Reconnect" button or after the network returns). */
  reconnect(): void;
  readonly lastEventId: string | null;
}

export function nextDelay(attempt: number, min = 1000, max = 30_000, random = Math.random): number {
  const base = Math.min(max, min * 2 ** attempt);
  return Math.round(base / 2 + (random() * base) / 2);
}

export function openEventStream(opts: EventStreamOptions): EventStreamHandle {
  const Impl = opts.EventSourceImpl ?? (typeof EventSource !== "undefined" ? EventSource : undefined);
  let es: EventSource | null = null;
  let lastEventId: string | null = null;
  let attempt = 0;
  let timer: ReturnType<typeof setTimeout> | null = null;
  let closed = false;

  const connect = () => {
    if (closed || !Impl) return;
    const url = buildUrl("events/stream", { source: opts.sources, last_event_id: lastEventId ?? undefined });
    const source = new Impl(url, { withCredentials: false });
    es = source;
    source.onopen = () => {
      attempt = 0;
      opts.onOpen?.();
    };
    source.onmessage = (msg: MessageEvent<string>) => {
      if (msg.lastEventId) lastEventId = msg.lastEventId;
      try {
        const event = JSON.parse(msg.data) as RuntimeEvent;
        if (event && typeof event.kind === "string") opts.onEvent(event);
      } catch {
        /* ignore a malformed message rather than drop the stream */
      }
    };
    source.onerror = () => {
      if (closed) return;
      if (source.readyState === 2 /* CLOSED */) {
        source.close();
        const delay = nextDelay(attempt++, opts.minDelayMs, opts.maxDelayMs);
        opts.onDisconnect?.(delay);
        timer = setTimeout(connect, delay);
      } else {
        opts.onDisconnect?.(null);
      }
    };
  };

  connect();

  return {
    close() {
      closed = true;
      if (timer) clearTimeout(timer);
      es?.close();
    },
    reconnect() {
      if (closed) return;
      if (timer) clearTimeout(timer);
      es?.close();
      attempt = 0;
      connect();
    },
    get lastEventId() {
      return lastEventId;
    },
  };
}
