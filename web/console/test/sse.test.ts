import { describe, expect, it, vi } from "vitest";
import { nextDelay, openEventStream } from "../src/api/sse";
import type { RuntimeEvent } from "../src/api/types";

class FakeES {
  static instances: FakeES[] = [];
  readyState = 0;
  onopen: (() => void) | null = null;
  onmessage: ((m: MessageEvent<string>) => void) | null = null;
  onerror: (() => void) | null = null;
  closed = false;
  constructor(public url: string) {
    FakeES.instances.push(this);
  }
  close() {
    this.closed = true;
    this.readyState = 2;
  }
  emit(data: unknown, id: string) {
    this.onmessage?.({ data: JSON.stringify(data), lastEventId: id } as MessageEvent<string>);
  }
}

const ev = (id: string): RuntimeEvent => ({ id, ts: "2026-12-20T10:00:00Z", source: "guard", kind: "guard.blocked", actor_kind: "agent", title: "Blocked" });

describe("event stream", () => {
  it("delivers events and reconnects with the last id after the server closes", () => {
    vi.useFakeTimers();
    FakeES.instances = [];
    const got: string[] = [];
    const disconnects: (number | null)[] = [];
    const h = openEventStream({
      onEvent: (e) => got.push(e.id),
      onDisconnect: (d) => disconnects.push(d),
      EventSourceImpl: FakeES as unknown as typeof EventSource,
      minDelayMs: 100,
      maxDelayMs: 400,
    });
    const first = FakeES.instances[0]!;
    expect(first.url).toContain("/api/v1/events/stream");
    first.onopen?.();
    first.emit(ev("e1"), "e1");
    first.emit(ev("e2"), "e2");
    first.onmessage?.({ data: "not json", lastEventId: "" } as MessageEvent<string>); // ignored
    expect(got).toEqual(["e1", "e2"]);

    // A transient drop: EventSource retries by itself.
    first.readyState = 0;
    first.onerror?.();
    expect(disconnects).toEqual([null]);

    // The server ends the stream: we reconnect ourselves with last_event_id.
    first.readyState = 2;
    first.onerror?.();
    expect(typeof disconnects[1]).toBe("number");
    vi.advanceTimersByTime(500);
    const second = FakeES.instances[1]!;
    expect(new URL(second.url).searchParams.get("last_event_id")).toBe("e2");
    expect(h.lastEventId).toBe("e2");

    h.close();
    expect(second.closed).toBe(true);
    vi.useRealTimers();
  });

  it("backs off from 1 s to at most 30 s with jitter", () => {
    expect(nextDelay(0, 1000, 30000, () => 0)).toBe(500);
    expect(nextDelay(0, 1000, 30000, () => 1)).toBe(1000);
    expect(nextDelay(3, 1000, 30000, () => 1)).toBe(8000);
    expect(nextDelay(20, 1000, 30000, () => 1)).toBe(30000);
  });
});
