import * as React from "react";
import { cn } from "../lib/cn";
import {
  KBIRD_EYE_PATH,
  KBIRD_PATH,
  KBIRD_VIEWBOX,
  KBIRD_WING_PATH,
  WORDMARK_LETTER_PATHS,
  WORDMARK_VIEWBOX,
} from "./paths";

/** Kestiro brand colors (from the brand pack, v2.0). */
export const brandColors = {
  /** Kestiro Purple: the wing, on light and dark backgrounds alike. */
  purple: "#7146FF",
  /** Ink: K-bird and letters on light backgrounds. */
  ink: "#0E121B",
  /** K-bird and letters on dark backgrounds, and the K-bird on the icon plate. */
  white: "#FFFFFF",
  /** App icon and favicon plate. */
  plate: "#111419",
  /** Hairline ring on the plate. */
  plateRing: "#252B36",
  midnight: "#0B0E15",
  paper: "#F5F6F8",
} as const;

type SvgProps = Omit<React.SVGProps<SVGSVGElement>, "children">;

function labelProps(title: string | undefined) {
  return title ? { role: "img" as const, "aria-label": title } : { "aria-hidden": true as const, focusable: "false" as const };
}

function viewBoxSize(vb: string) {
  const [, , w, h] = vb.split(" ").map(Number) as [number, number, number, number];
  return { w, h };
}

/** The K-bird paths: body and eye in `fill`, the wing in `wing`. */
function KBird({ fill, wing }: { fill: string; wing: string }) {
  return (
    <>
      <path fill={fill} d={KBIRD_PATH} />
      <path fill={fill} d={KBIRD_EYE_PATH} />
      <path fill={wing} d={KBIRD_WING_PATH} />
    </>
  );
}

export interface KestiroGlyphProps extends SvgProps {
  /** Pixel size (square). The K-bird reads at 16 px. */
  size?: number;
  /** Accessible name. Leave empty when text next to it already says "Kestiro". */
  title?: string;
  /** One color: the wing takes the text color too (for stamps and single-ink uses). */
  mono?: boolean;
}

/** The K-bird alone, no plate. The body takes the current text color; the wing is brand purple. */
export function KestiroGlyph({ size = 20, title, mono = false, className, ...rest }: KestiroGlyphProps) {
  return (
    <svg
      viewBox={KBIRD_VIEWBOX}
      width={size}
      height={size}
      className={cn("shrink-0", className)}
      {...labelProps(title)}
      {...rest}
    >
      <KBird fill="currentColor" wing={mono ? "currentColor" : brandColors.purple} />
    </svg>
  );
}

export interface KestiroMarkProps extends SvgProps {
  /** Pixel size (square). Minimum 16. */
  size?: number;
  title?: string;
  /**
   * "auto" (default): the white K-bird with its purple wing on the dark plate, the same in both
   * themes. "mono": plate in the text color, K-bird in the background color.
   */
  tone?: "auto" | "mono";
}

/** The app icon: the K-bird on the dark plate (the favicon art). */
export function KestiroMark({ size = 24, title, tone = "auto", className, ...rest }: KestiroMarkProps) {
  const mono = tone === "mono";
  const plate = mono ? "var(--k-text, #0E121B)" : brandColors.plate;
  const bird = mono ? "var(--k-bg, #FFFFFF)" : brandColors.white;
  // Below 40 px the hairline ring disappears and the K-bird is drawn larger, as in the small favicons.
  const small = size < 40;
  const scale = small ? 3.6 : 3.1;
  const tx = 256 - 66.75 * scale;
  const ty = 256 - 66 * scale;
  return (
    <svg viewBox="0 0 512 512" width={size} height={size} className={cn("shrink-0", className)} {...labelProps(title)} {...rest}>
      <rect width="512" height="512" rx={small ? 104 : 112} fill={plate} />
      {!small && !mono ? (
        <rect x="10" y="10" width="492" height="492" rx="102" fill="none" stroke={brandColors.plateRing} strokeWidth="4" />
      ) : null}
      <g transform={`translate(${tx} ${ty}) scale(${scale})`}>
        <KBird fill={bird} wing={mono ? bird : brandColors.purple} />
      </g>
    </svg>
  );
}

export interface KestiroWordmarkProps extends SvgProps {
  /** Pixel height. Keep the full logo at least 96 px wide (height 25). */
  height?: number;
  title?: string;
  /** "auto" uses the theme text color (ink on light, white on dark). The wing is always purple. */
  tone?: "auto" | "ink" | "light";
}

/** The full logo: the K-bird as the first letter, then "estiro" (outlined, no font needed). */
export function KestiroWordmark({ height = 24, title = "Kestiro", tone = "auto", className, ...rest }: KestiroWordmarkProps) {
  const fill = tone === "ink" ? brandColors.ink : tone === "light" ? brandColors.white : "currentColor";
  const { w, h } = viewBoxSize(WORDMARK_VIEWBOX);
  return (
    <svg
      viewBox={WORDMARK_VIEWBOX}
      height={height}
      width={(height * w) / h}
      className={cn("shrink-0", className)}
      {...labelProps(title)}
      {...rest}
    >
      {title ? <title>{title}</title> : null}
      <KBird fill={fill} wing={brandColors.purple} />
      <g fill={fill} fillRule="evenodd">
        {WORDMARK_LETTER_PATHS.map((d, i) => (
          <path key={i} d={d} />
        ))}
      </g>
    </svg>
  );
}

export interface KestiroLogoProps extends React.HTMLAttributes<HTMLSpanElement> {
  /**
   * "lockup" (default) and "wordmark": the full logo, K-bird plus "estiro".
   * "mark": the app icon (K-bird on the plate). "glyph": the K-bird alone.
   */
  variant?: "lockup" | "wordmark" | "mark" | "glyph";
  /** Height in pixels. */
  size?: number;
  /** Accessible name. Defaults to "Kestiro". */
  label?: string;
  /** Letter color, see KestiroWordmark. */
  tone?: KestiroWordmarkProps["tone"];
}

/** Kestiro logo. Follows the theme text color by itself; the wing stays brand purple. */
export function KestiroLogo({ variant = "lockup", size = 24, label = "Kestiro", tone = "auto", className, ...rest }: KestiroLogoProps) {
  if (variant === "mark") {
    return (
      <span className={cn("inline-flex", className)} {...rest}>
        <KestiroMark size={size} title={label} />
      </span>
    );
  }
  if (variant === "glyph") {
    return (
      <span className={cn("inline-flex text-text", className)} {...rest}>
        <KestiroGlyph size={size} title={label} />
      </span>
    );
  }
  return (
    <span className={cn("inline-flex items-center text-text", className)} {...rest}>
      <KestiroWordmark height={size} title={label} tone={tone} />
    </span>
  );
}
