import * as React from "react";
import { cn } from "../../lib/cn";
import { useReducedMotion } from "../../lib/hooks";

const WIDTHS = [72, 48, 88, 36, 64, 80, 42, 70, 54, 90, 38, 66, 50, 76];

/**
 * Quiet loop for Cloud sign-in: code lines, a scan, a find, a proof, a fix.
 * Hidden below 1024px. Reduced motion shows the last frame only.
 */
export function SignalField({ className }: { className?: string }) {
  const reduce = useReducedMotion();
  const [tick, setTick] = React.useState(reduce ? 3 : 0);
  React.useEffect(() => {
    if (reduce) return;
    if (typeof document !== "undefined" && document.hidden) return;
    const id = window.setInterval(() => setTick((n) => (n + 1) % 12), 750);
    return () => window.clearInterval(id);
  }, [reduce]);
  const phase = reduce ? 3 : tick % 4;
  return (
    <div
      aria-hidden
      className={cn("hidden h-[320px] w-[460px] overflow-hidden rounded-panel border border-border-1 bg-card/80 p-6 lg:block", className)}
    >
      <svg viewBox="0 0 420 280" className="h-full w-full">
        {WIDTHS.map((w, i) => {
          const y = 18 + i * 18;
          const found = phase === 1 && i === 6;
          const fixed = phase >= 3 && i === 6;
          return (
            <rect
              key={i}
              x="16"
              y={y}
              width={fixed ? w * 0.7 : w * 3.2}
              height="8"
              rx="3"
              className={found ? "fill-critical" : fixed ? "fill-success" : "fill-text-3"}
              opacity={found || fixed ? 0.9 : 0.3}
            />
          );
        })}
        {!reduce ? <rect x="0" y={20 + (tick % 12) * 18} width="420" height="1" className="fill-brand" opacity="0.8" /> : null}
      </svg>
    </div>
  );
}
