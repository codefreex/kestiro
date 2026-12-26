import type { Cap, Tone } from "./buildTree";
import { toneVar } from "./describe";

/**
 * A 10px swatch with the block's colour and its cap shape: solid (confirmed), striped (likely),
 * outline (unconfirmed). Decorative: the text next to it says the same thing.
 */
export function ToneMark({ tone, cap, size = 10 }: { tone: Tone; cap: Cap; size?: number }) {
  const c = toneVar[tone];
  return (
    <svg aria-hidden width={size} height={size} viewBox="0 0 10 10" className="shrink-0" data-tone={tone} data-cap={cap}>
      {cap === "solid" ? <rect x="0.5" y="0.5" width="9" height="9" rx="2" style={{ fill: c }} /> : null}
      {cap === "hatched" ? (
        <>
          <rect x="0.75" y="0.75" width="8.5" height="8.5" rx="2" fill="none" strokeWidth="1.5" style={{ stroke: c }} />
          <path d="M1 7 L7 1 M3 9 L9 3" strokeWidth="1.5" style={{ stroke: c }} />
        </>
      ) : null}
      {cap === "outline" ? <rect x="1" y="1" width="8" height="8" rx="2" fill="none" strokeWidth="1.5" strokeDasharray="2.2 1.4" style={{ stroke: c }} /> : null}
      {cap === "none" ? <rect x="1" y="1" width="8" height="8" rx="2" style={{ fill: "var(--k-hover)", stroke: "var(--k-border-2)" }} /> : null}
    </svg>
  );
}
