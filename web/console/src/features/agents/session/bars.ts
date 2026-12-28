/** Bar positions for a calls waterfall, from recorded times and latencies only. */

export interface TimedCall {
  seq: number;
  ts: string;
  latency_ms: number;
}

/** A call the waterfall can show: Guard calls here, and the calls of a session in Kestiro Cloud. */
export interface WaterfallCall extends TimedCall {
  tool: string;
}

export interface Bar {
  seq: number;
  left: number;
  width: number;
  slowest: boolean;
}

export function waterfallBars(calls: readonly TimedCall[]): Bar[] {
  if (calls.length === 0) return [];
  const starts = calls.map((c) => new Date(c.ts).getTime());
  const ends = calls.map((c, i) => starts[i]! + Math.max(c.latency_ms, 1));
  const min = Math.min(...starts);
  const max = Math.max(...ends);
  const span = Math.max(max - min, 1);
  let slowest = 0;
  let slowMs = -1;
  calls.forEach((c, i) => {
    if (c.latency_ms > slowMs) {
      slowMs = c.latency_ms;
      slowest = i;
    }
  });
  return calls.map((c, i) => ({
    seq: c.seq,
    left: ((starts[i]! - min) / span) * 100,
    width: Math.max(((ends[i]! - starts[i]!) / span) * 100, 0.8),
    slowest: i === slowest,
  }));
}
