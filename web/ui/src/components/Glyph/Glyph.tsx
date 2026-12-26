import * as React from "react";
import { cn } from "../../lib/cn";
import { useReducedMotion } from "../../lib/hooks";

/**
 * Small state-driven animated glyphs for three moments (redesign spec 5.2). Inline SVG, CSS
 * keyframes on transform, opacity and stroke-dashoffset only, `currentColor` plus tokens,
 * aria-hidden (the text next to a glyph carries the meaning). Each one animates only while its
 * state says something is happening, only while on screen, and never while the tab is hidden.
 * Under Reduce Motion each shows its final frame.
 */
export interface GlyphProps {
  /** Pixel size. Default 48 (use 64 on wide empty states). */
  size?: number;
  className?: string;
}

/** True while the element is on screen and the tab is visible. */
export function useOnScreen(ref: React.RefObject<Element | null>): boolean {
  const [inView, setInView] = React.useState(typeof IntersectionObserver === "undefined");
  const [visible, setVisible] = React.useState(() => typeof document === "undefined" || !document.hidden);
  React.useEffect(() => {
    const onVis = () => setVisible(!document.hidden);
    document.addEventListener("visibilitychange", onVis);
    return () => document.removeEventListener("visibilitychange", onVis);
  }, []);
  React.useEffect(() => {
    const el = ref.current;
    if (!el || typeof IntersectionObserver === "undefined") return;
    const io = new IntersectionObserver((entries) => setInView(entries.some((e) => e.isIntersecting)));
    io.observe(el);
    return () => io.disconnect();
  }, [ref]);
  return inView && visible;
}

/**
 * "Nothing open": a thin purple arc sweeps once around a ring (900ms), then a check draws in the
 * success colour (300ms), then it stays still. Only where a check has really run and found
 * nothing (a finished scan with no open findings, no approvals waiting).
 */
export function GlyphAllClear({ size = 48, className }: GlyphProps) {
  const ref = React.useRef<SVGSVGElement>(null);
  const reduced = useReducedMotion();
  const onScreen = useOnScreen(ref);
  const [played, setPlayed] = React.useState(false);
  React.useEffect(() => {
    if (onScreen) setPlayed(true);
  }, [onScreen]);
  const final = reduced;
  const play = !final && played;
  const ring = 2 * Math.PI * 20;
  return (
    <svg
      ref={ref}
      aria-hidden
      viewBox="0 0 48 48"
      width={size}
      height={size}
      data-glyph="all-clear"
      data-frame={final ? "final" : play ? "playing" : "waiting"}
      className={cn("shrink-0", className)}
    >
      <circle cx="24" cy="24" r="20" fill="none" stroke="var(--k-border-2)" strokeWidth="2" />
      <circle
        cx="24"
        cy="24"
        r="20"
        fill="none"
        stroke="var(--k-brand-on-surface)"
        strokeWidth="2"
        strokeLinecap="round"
        strokeDasharray={ring}
        strokeDashoffset={final ? 0 : ring}
        transform="rotate(-90 24 24)"
        style={play ? { animation: "k-draw 900ms cubic-bezier(0.2,0,0,1) forwards" } : undefined}
      />
      <path
        d="M16 24.5l5.5 5.5L32.5 19"
        fill="none"
        stroke="var(--k-success)"
        strokeWidth="2.5"
        strokeLinecap="round"
        strokeLinejoin="round"
        strokeDasharray="24"
        strokeDashoffset={final ? 0 : 24}
        style={play ? { animation: "k-draw 300ms cubic-bezier(0.2,0,0,1) 900ms forwards" } : undefined}
      />
    </svg>
  );
}

export interface GlyphListeningProps extends GlyphProps {
  /** The event stream is connected. Disconnected: a grey static dot, no rings. */
  connected: boolean;
}

/**
 * "Listening for events": a centre dot with two rings expanding and fading, staggered 1.2s over a
 * 2.4s period. It moves only while the stream is connected, on screen and the tab is visible.
 */
export function GlyphListening({ connected, size = 48, className }: GlyphListeningProps) {
  const ref = React.useRef<SVGSVGElement>(null);
  const reduced = useReducedMotion();
  const onScreen = useOnScreen(ref);
  const playing = connected && onScreen && !reduced;
  const ringStyle = (delay: number): React.CSSProperties => ({
    transformOrigin: "24px 24px",
    transformBox: "view-box",
    animation: `k-ring 2.4s cubic-bezier(0.2,0,0,1) ${delay}ms infinite`,
    opacity: 0,
  });
  return (
    <svg
      ref={ref}
      aria-hidden
      viewBox="0 0 48 48"
      width={size}
      height={size}
      data-glyph="listening"
      data-playing={playing ? "true" : "false"}
      className={cn("shrink-0", className)}
    >
      {playing ? (
        <>
          <circle cx="24" cy="24" r="22" fill="none" stroke="var(--k-success)" strokeWidth="1.5" style={ringStyle(0)} />
          <circle cx="24" cy="24" r="22" fill="none" stroke="var(--k-success)" strokeWidth="1.5" style={ringStyle(1200)} />
        </>
      ) : connected ? (
        <circle cx="24" cy="24" r="14" fill="none" stroke="var(--k-success)" strokeOpacity="0.35" strokeWidth="1.5" />
      ) : null}
      <circle cx="24" cy="24" r="5" fill={connected ? "var(--k-success)" : "var(--k-text-3)"} />
    </svg>
  );
}

export interface GlyphLinkLostProps extends GlyphProps {
  /** Reconnecting right now. When false the glyph is still (connected, or given up). */
  reconnecting: boolean;
  /** Increments on every reconnect attempt: the dot travels to the gap once per attempt. */
  attempt?: number;
  /** Milliseconds until the next attempt, from the real backoff. */
  retryInMs?: number;
  /** The full wait of the current backoff step, so the arc drains in proportion. */
  retryTotalMs?: number;
  /** The link is back: the gap closes. */
  reconnected?: boolean;
}

/**
 * "Connection lost": two nodes joined by a dashed line with a gap. On each attempt a dot travels
 * from the left node to the gap and fades; between attempts a thin arc drains to the next retry
 * (the real backoff). When the link is back the gap closes. Reduced motion: a static broken line
 * (put the countdown in text next to it).
 */
export function GlyphLinkLost({ reconnecting, attempt = 0, retryInMs, retryTotalMs, reconnected, size = 48, className }: GlyphLinkLostProps) {
  const ref = React.useRef<SVGSVGElement>(null);
  const reduced = useReducedMotion();
  const onScreen = useOnScreen(ref);
  const playing = reconnecting && onScreen && !reduced;
  const arcLen = 2 * Math.PI * 5;
  const frac = retryInMs !== undefined && retryTotalMs ? Math.max(0, Math.min(1, retryInMs / retryTotalMs)) : 0;
  return (
    <svg
      ref={ref}
      aria-hidden
      viewBox="0 0 48 48"
      width={size}
      height={size}
      data-glyph="link-lost"
      data-playing={playing ? "true" : "false"}
      className={cn("shrink-0", className)}
    >
      <circle cx="8" cy="24" r="4" fill="var(--k-text-2)" />
      <circle cx="40" cy="24" r="4" fill="var(--k-text-2)" />
      {/* The line, with a gap in the middle unless the link is back. */}
      <path d="M13 24H20" stroke="var(--k-text-3)" strokeWidth="2" strokeDasharray="3 3" />
      <path d="M28 24H35" stroke="var(--k-text-3)" strokeWidth="2" strokeDasharray="3 3" />
      <path
        d="M20 24H28"
        stroke="var(--k-success)"
        strokeWidth="2"
        style={{ opacity: reconnected ? 1 : 0, transition: reduced ? undefined : "opacity 240ms cubic-bezier(0.2,0,0,1)" }}
      />
      {playing ? (
        <circle
          key={attempt}
          cx="13"
          cy="24"
          r="2.5"
          fill="var(--k-brand-on-surface)"
          style={{ animation: "k-linklost-dot 900ms cubic-bezier(0.2,0,0,1) forwards" }}
        />
      ) : null}
      {reconnecting && retryInMs !== undefined && !reduced ? (
        <circle
          cx="24"
          cy="12"
          r="5"
          fill="none"
          stroke="var(--k-medium)"
          strokeWidth="1.5"
          strokeLinecap="round"
          strokeDasharray={arcLen}
          strokeDashoffset={arcLen * (1 - frac)}
          transform="rotate(-90 24 12)"
          style={{ transition: "stroke-dashoffset 1000ms linear" }}
        />
      ) : null}
    </svg>
  );
}
