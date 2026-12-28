import { Tooltip } from "@kestiro/ui";

/** How full the thread's context is, as a small ring (an estimate the engine reports). */
export function ContextRing({ pct }: { pct: number | undefined }) {
  const v = Math.max(0, Math.min(100, pct ?? 0));
  const r = 6;
  const c = 2 * Math.PI * r;
  const label = pct === undefined ? "Context used: nothing yet" : `Context used: about ${Math.round(v)} percent`;
  return (
    <Tooltip content={label}>
      <span role="img" aria-label={label} className="inline-flex h-7 items-center gap-1 px-1">
        <svg width="16" height="16" viewBox="0 0 16 16" aria-hidden>
          <circle cx="8" cy="8" r={r} fill="none" stroke="var(--k-border-3)" strokeWidth="2" />
          <circle
            cx="8"
            cy="8"
            r={r}
            fill="none"
            stroke={v > 85 ? "var(--k-medium)" : "var(--k-link)"}
            strokeWidth="2"
            strokeDasharray={`${(v / 100) * c} ${c}`}
            strokeLinecap="round"
            transform="rotate(-90 8 8)"
          />
        </svg>
        {pct !== undefined ? (
          <span aria-hidden className="font-mono text-[11px] tabular-nums text-text-3">
            {`${Math.max(1, Math.round(v))}%`}
          </span>
        ) : null}
      </span>
    </Tooltip>
  );
}
