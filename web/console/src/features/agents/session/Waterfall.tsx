import { waterfallBars, type WaterfallCall } from "./bars";

export function Waterfall({ calls, selected, onSelect }: { calls: readonly WaterfallCall[]; selected?: number; onSelect: (seq: number) => void }) {
  const bars = waterfallBars(calls);
  return (
    <ol aria-label="Call timing" className="flex flex-col gap-1">
      {calls.map((c, i) => {
        const b = bars[i]!;
        return (
          <li key={c.seq}>
            <button
              type="button"
              className={`flex w-full items-center gap-2 rounded-control px-1 py-0.5 text-left ${selected === c.seq ? "bg-hover" : ""}`}
              onClick={() => onSelect(c.seq)}
            >
              <span className="w-28 shrink-0 truncate font-mono text-[12px] text-text">{c.tool}</span>
              <span className="relative h-3 min-w-0 flex-1 overflow-hidden rounded-full bg-hover">
                <span
                  className={`absolute top-0 h-3 rounded-full ${b.slowest ? "bg-high" : "bg-primary"}`}
                  style={{ left: `${b.left}%`, width: `${b.width}%` }}
                />
              </span>
              <span className="w-16 shrink-0 text-right text-label text-text-2">
                {c.latency_ms} ms{b.slowest ? " · slowest" : ""}
              </span>
            </button>
          </li>
        );
      })}
    </ol>
  );
}
