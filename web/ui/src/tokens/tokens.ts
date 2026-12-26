/**
 * Kestiro design tokens.
 *
 * Values are copied from docs/design-system/tokens.json (the source of truth for
 * visual values). `tokens.sync.test.ts` fails if the two drift apart.
 */

export type ThemeName = "dark" | "light";

export const themes = [
  { id: "dark", name: "Midnight slate" },
  { id: "light", name: "Ink and paper" },
] as const satisfies ReadonlyArray<{ id: ThemeName; name: string }>;

export const colorTokenNames = [
  "bg",
  "panel",
  "card",
  "card-hover",
  "popover",
  "glass-chrome",
  "glass-overlay",
  "border-1",
  "border-2",
  "border-3",
  "hover",
  "selected",
  "text",
  "text-2",
  "text-3",
  "brand",
  "brand-bright",
  "primary",
  "primary-hover",
  "on-primary",
  "link",
  "focus",
  "focus-ring",
  "verified",
  "verified-bg",
  "likely",
  "lead",
  "critical",
  "critical-bg",
  "on-critical",
  "danger-bg",
  "danger-border",
  "high",
  "high-bg",
  "medium",
  "medium-bg",
  "medium-border",
  "low",
  "low-bg",
  "success",
  "success-bg",
  "diff-add",
  "diff-del",
  "diff-add-word",
  "diff-del-word",
  "scrim",
  "rufous",
] as const;

export type ColorTokenName = (typeof colorTokenNames)[number];

type ColorTable = Record<ColorTokenName, string>;

const dark: ColorTable = {
  bg: "#0B0E15",
  panel: "rgba(14,17,26,0.72)",
  card: "rgba(22,26,38,0.72)",
  "card-hover": "rgba(30,35,50,0.78)",
  popover: "rgba(24,28,41,0.96)",
  "glass-chrome": "rgba(14,17,26,0.72)",
  "glass-overlay": "rgba(24,28,41,0.96)",
  "border-1": "rgba(255,255,255,0.08)",
  "border-2": "rgba(255,255,255,0.13)",
  "border-3": "rgba(255,255,255,0.20)",
  hover: "rgba(255,255,255,0.06)",
  selected: "rgba(169,150,255,0.14)",
  text: "#ECEEF5",
  "text-2": "#A1A9BC",
  "text-3": "#8C95A8",
  brand: "#7146FF",
  "brand-bright": "#A996FF",
  primary: "#7146FF",
  "primary-hover": "#6236F0",
  "on-primary": "#FFFFFF",
  link: "#A996FF",
  focus: "#A996FF",
  "focus-ring": "rgba(169,150,255,0.30)",
  verified: "#A996FF",
  "verified-bg": "rgba(169,150,255,0.14)",
  likely: "#F2C94C",
  lead: "#A1A9BC",
  critical: "#FF5C6C",
  "critical-bg": "rgba(255,92,108,0.14)",
  "on-critical": "#0B0E15",
  "danger-bg": "rgba(255,92,108,0.10)",
  "danger-border": "rgba(255,92,108,0.40)",
  high: "#FF9A4D",
  "high-bg": "rgba(255,154,77,0.14)",
  medium: "#F2C94C",
  "medium-bg": "rgba(242,201,76,0.14)",
  "medium-border": "rgba(242,201,76,0.45)",
  low: "#7FB0E0",
  "low-bg": "rgba(127,176,224,0.14)",
  success: "#3DD68C",
  "success-bg": "rgba(61,214,140,0.14)",
  "diff-add": "rgba(61,214,140,0.10)",
  "diff-del": "rgba(255,92,108,0.10)",
  "diff-add-word": "rgba(61,214,140,0.30)",
  "diff-del-word": "rgba(255,92,108,0.30)",
  scrim: "rgba(5,7,12,0.62)",
  rufous: "#D9783F",
};

const light: ColorTable = {
  bg: "#F4F5F8",
  panel: "rgba(255,255,255,0.72)",
  card: "rgba(255,255,255,0.82)",
  "card-hover": "rgba(255,255,255,0.92)",
  popover: "rgba(255,255,255,0.97)",
  "glass-chrome": "rgba(255,255,255,0.72)",
  "glass-overlay": "rgba(255,255,255,0.97)",
  "border-1": "rgba(16,20,30,0.10)",
  "border-2": "rgba(16,20,30,0.16)",
  "border-3": "rgba(16,20,30,0.26)",
  hover: "rgba(16,20,30,0.05)",
  selected: "rgba(113,70,255,0.08)",
  text: "#14161C",
  "text-2": "#565C6B",
  "text-3": "#646A7A",
  brand: "#7146FF",
  "brand-bright": "#A996FF",
  primary: "#6236F0",
  "primary-hover": "#5228D6",
  "on-primary": "#FFFFFF",
  link: "#5A2FD6",
  focus: "#5A2FD6",
  "focus-ring": "rgba(90,47,214,0.20)",
  verified: "#5A2FD6",
  "verified-bg": "rgba(113,70,255,0.08)",
  likely: "#825B00",
  lead: "#565C6B",
  critical: "#C8102E",
  "critical-bg": "rgba(200,16,46,0.08)",
  "on-critical": "#FFFFFF",
  "danger-bg": "rgba(200,16,46,0.06)",
  "danger-border": "rgba(200,16,46,0.35)",
  high: "#A8520E",
  "high-bg": "rgba(180,87,15,0.08)",
  medium: "#825B00",
  "medium-bg": "rgba(138,97,0,0.08)",
  "medium-border": "rgba(138,97,0,0.40)",
  low: "#2F6AA8",
  "low-bg": "rgba(47,106,168,0.08)",
  success: "#117A3B",
  "success-bg": "rgba(19,128,63,0.08)",
  "diff-add": "rgba(19,128,63,0.07)",
  "diff-del": "rgba(200,16,46,0.06)",
  "diff-add-word": "rgba(19,128,63,0.20)",
  "diff-del-word": "rgba(200,16,46,0.18)",
  scrim: "rgba(16,20,30,0.32)",
  rufous: "#B4570F",
};

export const colors: Record<ThemeName, ColorTable> = { dark, light };

/** Translucent surfaces: everything that is see-through on purpose (and gets an opaque fallback). */
export const glassTokens = ["panel", "card", "card-hover", "popover", "glass-chrome", "glass-overlay"] as const satisfies ReadonlyArray<ColorTokenName>;
export type GlassTokenName = (typeof glassTokens)[number];

/**
 * Opaque values for the glass surfaces. Used when backdrop-filter is not supported, when the
 * person asks for reduced transparency (system or Settings › Appearance), and in forced colors.
 */
export const glassFallback: Record<ThemeName, Record<GlassTokenName, string>> = {
  dark: {
    panel: "#11151F",
    card: "#171C28",
    "card-hover": "#1D2331",
    popover: "#1F2533",
    "glass-chrome": "#11151F",
    "glass-overlay": "#1F2533",
  },
  light: {
    panel: "#FFFFFF",
    card: "#FFFFFF",
    "card-hover": "#F1F3F6",
    popover: "#FFFFFF",
    "glass-chrome": "#FFFFFF",
    "glass-overlay": "#FFFFFF",
  },
};

/**
 * Effects: the static ambient background, the glass blur, the top-edge highlight and the three
 * glows. A glow appears only on keyboard focus, a live thing, the held or stopped Stop agents
 * control, and a confirmed critical (redesign spec section 2.1).
 */
export const effects: Record<
  ThemeName,
  {
    ambient: string;
    /** The brightest single pixel of the ambient background (its strongest stop), for contrast maths. */
    "ambient-peak": string;
    "blur-chrome": string;
    "blur-overlay": string;
    "glass-highlight": string;
    "glow-brand": string;
    "glow-critical": string;
    "glow-live": string;
  }
> = {
  dark: {
    ambient:
      "radial-gradient(1200px 700px at 12% -10%, rgba(113,70,255,0.18), transparent 60%), radial-gradient(900px 600px at 100% 110%, rgba(113,70,255,0.08), transparent 60%)",
    "ambient-peak": "rgba(113,70,255,0.18)",
    "blur-chrome": "blur(20px) saturate(140%)",
    "blur-overlay": "blur(24px) saturate(140%)",
    "glass-highlight": "inset 0 1px 0 rgba(255,255,255,0.06)",
    "glow-brand": "0 0 0 1px rgba(169,150,255,0.35), 0 0 24px -4px rgba(113,70,255,0.55)",
    "glow-critical": "0 0 0 1px rgba(255,92,108,0.45), 0 0 20px -6px rgba(255,92,108,0.55)",
    "glow-live": "0 0 0 3px rgba(61,214,140,0.18)",
  },
  light: {
    ambient: "radial-gradient(1200px 700px at 12% -10%, rgba(113,70,255,0.06), transparent 60%)",
    "ambient-peak": "rgba(113,70,255,0.06)",
    "blur-chrome": "blur(20px) saturate(160%)",
    "blur-overlay": "blur(24px)",
    "glass-highlight": "inset 0 1px 0 rgba(255,255,255,0.8)",
    "glow-brand": "0 0 0 1px rgba(98,54,240,0.30), 0 0 24px -4px rgba(98,54,240,0.30)",
    "glow-critical": "0 0 0 1px rgba(200,16,46,0.22), 0 0 20px -6px rgba(200,16,46,0.28)",
    "glow-live": "0 0 0 3px rgba(19,128,63,0.09)",
  },
};

export const fontFamilies = {
  sans: '"Instrument Sans Variable", "Instrument Sans", system-ui, -apple-system, "Segoe UI", sans-serif',
  display:
    '"Schibsted Grotesk Variable", "Schibsted Grotesk", "Instrument Sans Variable", "Instrument Sans", system-ui, sans-serif',
  mono: '"JetBrains Mono Variable", "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, monospace',
} as const;

export interface TypeStyle {
  family: keyof typeof fontFamilies;
  fontSize: string;
  lineHeight: string;
  fontWeight: number;
  letterSpacing?: string;
}

export const typeScale = {
  display: { family: "display", fontSize: "40px", lineHeight: "44px", fontWeight: 700, letterSpacing: "-0.03em" },
  title: { family: "display", fontSize: "24px", lineHeight: "30px", fontWeight: 650, letterSpacing: "-0.02em" },
  heading: { family: "sans", fontSize: "18px", lineHeight: "24px", fontWeight: 600, letterSpacing: "-0.01em" },
  subheading: { family: "sans", fontSize: "15px", lineHeight: "22px", fontWeight: 600 },
  body: { family: "sans", fontSize: "14px", lineHeight: "20px", fontWeight: 400 },
  "body-sm": { family: "sans", fontSize: "13px", lineHeight: "18px", fontWeight: 400 },
  label: { family: "sans", fontSize: "12px", lineHeight: "16px", fontWeight: 500 },
  micro: { family: "sans", fontSize: "11px", lineHeight: "14px", fontWeight: 600 },
  code: { family: "mono", fontSize: "12.5px", lineHeight: "18px", fontWeight: 400 },
} as const satisfies Record<string, TypeStyle>;

export type TypeStyleName = keyof typeof typeScale;

export const spacing = {
  "space-1": "4px",
  "space-2": "8px",
  "space-3": "12px",
  "space-4": "16px",
  "space-5": "24px",
  "space-6": "32px",
  "space-7": "48px",
} as const;

export const radius = {
  "radius-control": "8px",
  "radius-menu": "10px",
  "radius-panel": "14px",
  "radius-composer": "16px",
  /** The page inset next to the rail. */
  "radius-inset": "16px",
  "radius-pill": "999px",
} as const;

export const controlSize = {
  "control-sm": "28px",
  "control-md": "32px",
  "control-lg": "40px",
  /** Touch target on phones. */
  "control-touch": "44px",
} as const;

export const shadows: Record<ThemeName, { "shadow-popover": string; "shadow-sheet": string }> = {
  dark: {
    "shadow-popover": "0 12px 32px rgba(0,0,0,0.45), 0 2px 6px rgba(0,0,0,0.30)",
    "shadow-sheet": "0 24px 64px rgba(0,0,0,0.55)",
  },
  light: {
    "shadow-popover": "0 12px 32px rgba(16,20,30,0.12), 0 2px 6px rgba(16,20,30,0.08)",
    "shadow-sheet": "0 24px 64px rgba(16,20,30,0.18)",
  },
};

/** Motion. Every duration collapses to 0 under prefers-reduced-motion (see styles.css). */
export const motion = {
  "duration-fast": "120ms",
  "duration-base": "160ms",
  "duration-slow": "240ms",
  /** Fly-to in 3D, glyph draw. */
  "duration-emphasis": "400ms",
  "ease-standard": "cubic-bezier(0.2, 0, 0, 1)",
  "ease-exit": "cubic-bezier(0.4, 0, 1, 1)",
  /** Kill switch hold-to-confirm. */
  "hold-to-confirm": "1000ms",
  /** Loading indicators appear only after this delay. */
  "loading-delay": "250ms",
  /** Undo stays available this long on toasts. */
  "undo-window": "10000ms",
} as const;

export const breakpoints = {
  /** Phone layout: bottom nav, drawer rail. */
  phone: 390,
  /** Rail becomes a sheet below this width. */
  rail: 900,
  /** Artifact panel becomes a sheet below this width. */
  panel: 1100,
  desktop: 1440,
  /** Max page canvas. */
  canvas: 1600,
} as const;

/** Text colors that people read, and the surfaces they sit on. Used by the contrast test. */
export const textTokens = [
  "text",
  "text-2",
  "text-3",
  "link",
  "verified",
  "likely",
  "lead",
  "critical",
  "high",
  "medium",
  "low",
  "success",
] as const satisfies ReadonlyArray<ColorTokenName>;

export const surfaceTokens = ["bg", "panel", "card", "popover"] as const satisfies ReadonlyArray<ColorTokenName>;

/** Brightest content that can sit under an overlay (dark) or darkest (light): overlays must stay readable over it. */
export const overlayWorstContent: Record<ThemeName, string> = { dark: "#ECEEF5", light: "#14161C" };

export const tokens = {
  themes,
  colors,
  glassFallback,
  effects,
  fontFamilies,
  typeScale,
  spacing,
  radius,
  controlSize,
  shadows,
  motion,
  breakpoints,
} as const;

export type Tokens = typeof tokens;
