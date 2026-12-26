import { describe, expect, it } from "vitest";
import {
  colors,
  effects,
  glassFallback,
  overlayWorstContent,
  surfaceTokens,
  textTokens,
  type ColorTokenName,
  type GlassTokenName,
  type ThemeName,
} from "../src/tokens/tokens";
import { composite, contrastRatio, parseColor, relativeLuminance, type RGBA } from "../src/tokens/contrast";
import { badgeToneTokens } from "../src/components/Badge/Badge";

const THEMES: ThemeName[] = ["dark", "light"];
const AA_TEXT = 4.5;
const AA_NON_TEXT = 3;

/** Overlays sit over page content; chrome and cards sit only over the ambient background. */
const OVERLAYS = new Set<ColorTokenName>(["popover", "glass-overlay"]);

/**
 * Every opaque colour a surface can turn into on screen. Glass surfaces are translucent, so each
 * one is composited over the plain canvas and over the brightest ambient pixel; overlays also over
 * the worst content that can sit under them (redesign spec 2.4). The opaque fallback (no blur
 * support, reduced transparency, forced colours) is checked too.
 */
function surfaceBases(theme: ThemeName, surface: ColorTokenName, glass: "on" | "off"): { rgb: RGBA; where: string }[] {
  const c = colors[theme];
  const bg = parseColor(c.bg);
  const ambient = composite(parseColor(effects[theme]["ambient-peak"]), bg);
  const canvases = [
    { rgb: bg, where: "canvas" },
    { rgb: ambient, where: "ambient peak" },
  ];
  if (surface === "bg") return canvases;
  const value = glass === "off" && surface in glassFallback[theme] ? glassFallback[theme][surface as GlassTokenName] : c[surface];
  const fill = parseColor(value);
  if (fill[3] >= 1) return [{ rgb: fill, where: glass === "off" ? "opaque fallback" : "opaque" }];
  const under = OVERLAYS.has(surface) ? [...canvases, { rgb: parseColor(overlayWorstContent[theme]), where: "worst content" }] : canvases;
  return under.map((u) => ({ rgb: composite(fill, u.rgb), where: `over ${u.where}` }));
}

function ratioOver(fg: RGBA, base: RGBA, tint: RGBA | null): number {
  const bg = tint ? composite(tint, base) : base;
  const f = composite(fg, bg);
  const l1 = relativeLuminance(f);
  const l2 = relativeLuminance(bg);
  return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
}

/** Lowest contrast of `fg` over `tint` painted on `surface`, across every way the surface can look. */
function worst(theme: ThemeName, fg: ColorTokenName, surface: ColorTokenName, tint: ColorTokenName | null = null): { r: number; where: string } {
  const c = colors[theme];
  let low = { r: Infinity, where: "" };
  for (const glass of ["on", "off"] as const) {
    for (const b of surfaceBases(theme, surface, glass)) {
      const r = ratioOver(parseColor(c[fg]), b.rgb, tint ? parseColor(c[tint]) : null);
      if (r < low.r) low = { r, where: `${b.where}, glass ${glass}` };
    }
  }
  return low;
}

interface Pair {
  fg: ColorTokenName;
  surface: ColorTokenName;
  tint?: ColorTokenName | null;
  min: number;
  where: string;
}

function check(pairs: Pair[]) {
  const failures: string[] = [];
  for (const theme of THEMES) {
    for (const p of pairs) {
      const { r, where } = worst(theme, p.fg, p.surface, p.tint ?? null);
      if (r < p.min) failures.push(`${theme}: ${p.fg} on ${p.tint ? `${p.tint} over ` : ""}${p.surface} (${where}) = ${r.toFixed(2)} (needs ${p.min}) [${p.where}]`);
    }
  }
  expect(failures).toEqual([]);
}

describe("WCAG contrast of Kestiro tokens", () => {
  it("computes WCAG contrast correctly", () => {
    expect(contrastRatio("#000000", "#FFFFFF")).toBeCloseTo(21, 1);
    expect(contrastRatio("#FFFFFF", "#FFFFFF")).toBeCloseTo(1, 5);
    // Values quoted in the redesign spec (section 2.2).
    expect(contrastRatio("#FFFFFF", "#7146FF")).toBeCloseTo(5.22, 1);
    expect(contrastRatio("#FFFFFF", "#6236F0")).toBeCloseTo(6.35, 1);
    expect(contrastRatio("#FFFFFF", "#5228D6")).toBeCloseTo(7.97, 1);
    // The worst ambient pixel in dark is #1D183F.
    const peak = composite(parseColor(effects.dark["ambient-peak"]), parseColor(colors.dark.bg)).slice(0, 3).map(Math.round);
    expect(peak).toEqual([0x1d, 0x18, 0x3f]);
  });

  it("every text token is at least 4.5:1 on every surface, glass composites included, both themes", () => {
    const surfaces: ColorTokenName[] = [...surfaceTokens, "card-hover", "glass-chrome", "glass-overlay"];
    check(textTokens.flatMap((fg) => surfaces.map((surface) => ({ fg, surface, min: AA_TEXT, where: "text on surface" }))));
  });

  it("spec 2.4: measured worst cases on glass", () => {
    const r = (theme: ThemeName, fg: ColorTokenName, surface: ColorTokenName) => worst(theme, fg, surface).r;
    // Dark: chrome and cards over the ambient peak; overlay over bright content.
    expect(r("dark", "text-3", "glass-chrome")).toBeGreaterThanOrEqual(6.0);
    expect(r("dark", "critical", "glass-chrome")).toBeGreaterThanOrEqual(6.0);
    expect(r("dark", "text-3", "card")).toBeGreaterThanOrEqual(5.6);
    expect(r("dark", "text-3", "card-hover")).toBeGreaterThanOrEqual(5.2);
    expect(r("dark", "text-2", "glass-overlay")).toBeGreaterThanOrEqual(5.8);
    expect(r("dark", "text-3", "glass-overlay")).toBeGreaterThanOrEqual(AA_TEXT);
    // Light: High is the tightest colour on chrome and overlays.
    expect(r("light", "high", "glass-chrome")).toBeGreaterThanOrEqual(4.6);
    expect(r("light", "high", "glass-overlay")).toBeGreaterThanOrEqual(AA_TEXT);
  });

  it("overlay alphas are floors: any less and text over bright content fails", () => {
    expect(parseColor(colors.dark["glass-overlay"])[3]).toBeGreaterThanOrEqual(0.96);
    expect(parseColor(colors.light["glass-overlay"])[3]).toBeGreaterThanOrEqual(0.97);
    expect(colors.dark.popover).toBe(colors.dark["glass-overlay"]);
    expect(colors.light.popover).toBe(colors.light["glass-overlay"]);
    // At 0.90 in dark, text-3 over bright content drops under 4.5:1: the floor is real.
    const thin = parseColor(colors.dark["glass-overlay"]);
    thin[3] = 0.9;
    const base = composite(thin, parseColor(overlayWorstContent.dark));
    expect(ratioOver(parseColor(colors.dark["text-3"]), base, null)).toBeLessThan(AA_TEXT);
  });

  it("primary text and supporting text pass on hover surfaces, selected rows and hovered rows", () => {
    const pairs: Pair[] = [];
    for (const fg of ["text", "text-2", "link"] as ColorTokenName[]) {
      pairs.push({ fg, surface: "card-hover", min: AA_TEXT, where: "hovered card" });
      for (const surface of ["card", "panel", "popover"] as ColorTokenName[]) {
        pairs.push({ fg, surface, tint: "hover", min: AA_TEXT, where: "hovered row / menu item" });
      }
      for (const surface of ["card", "panel", "popover"] as ColorTokenName[]) {
        pairs.push({ fg, surface, tint: "selected", min: AA_TEXT, where: "selected row / rail item" });
      }
    }
    check(pairs);
  });

  it("text on the primary button passes at rest and on hover", () => {
    check([
      { fg: "on-primary", surface: "primary", min: AA_TEXT, where: "primary button" },
      { fg: "on-primary", surface: "primary-hover", min: AA_TEXT, where: "primary button hover" },
    ]);
  });

  it("every badge tone's label passes on its own tint, wherever badges sit", () => {
    const pairs: Pair[] = [];
    for (const [tone, t] of Object.entries(badgeToneTokens)) {
      for (const surface of ["bg", "panel", "card", "popover"] as ColorTokenName[]) {
        pairs.push({ fg: t.fg, surface, tint: t.bg, min: AA_TEXT, where: `badge ${tone}` });
        // The shape next to the label is a graphic: 3:1.
        pairs.push({ fg: t.icon, surface, tint: t.bg, min: AA_NON_TEXT, where: `badge ${tone} shape` });
      }
    }
    check(pairs);
  });

  it("component pairs: danger button, Stop agents, banners, diffs, approval timer, toasts", () => {
    const pairs: Pair[] = [];
    for (const surface of ["bg", "panel", "card", "popover"] as ColorTokenName[]) {
      pairs.push({ fg: "critical", surface, tint: "danger-bg", min: AA_TEXT, where: "danger button / Stop agents" });
      pairs.push({ fg: "text", surface, tint: "danger-bg", min: AA_TEXT, where: "Stop agents result" });
      for (const tint of ["verified-bg", "medium-bg", "critical-bg", "success-bg"] as ColorTokenName[]) {
        pairs.push({ fg: "text", surface, tint, min: AA_TEXT, where: "banner text" });
      }
    }
    for (const tint of ["diff-add", "diff-del"] as ColorTokenName[]) {
      pairs.push({ fg: "text", surface: "panel", tint, min: AA_TEXT, where: "diff code" });
      pairs.push({ fg: "text-2", surface: "panel", tint, min: AA_TEXT, where: "diff line numbers on changed lines" });
    }
    pairs.push({ fg: "success", surface: "panel", tint: "diff-add", min: AA_TEXT, where: "diff + sign" });
    pairs.push({ fg: "critical", surface: "panel", tint: "diff-del", min: AA_TEXT, where: "diff − sign" });
    pairs.push({ fg: "text-2", surface: "panel", tint: "verified-bg", min: AA_TEXT, where: "diff hunk header" });
    pairs.push({ fg: "text-3", surface: "panel", min: AA_TEXT, where: "diff line numbers on unchanged lines" });
    pairs.push({ fg: "medium", surface: "card", min: AA_TEXT, where: "approval countdown" });
    pairs.push({ fg: "link", surface: "popover", min: AA_TEXT, where: "toast Undo" });
    pairs.push({ fg: "link", surface: "popover", tint: "verified-bg", min: AA_TEXT, where: "palette scope chip" });
    check(pairs);
  });

  it("the stopped Stop agents pill: on-critical text on a solid critical fill", () => {
    // White on dark #FF5C6C is only 3:1, so dark uses ink text on the solid fill.
    check([{ fg: "on-critical", surface: "critical", min: AA_TEXT, where: "stopped pill" }]);
  });

  it("the focus ring is at least 3:1 against every surface", () => {
    check([...surfaceTokens, "glass-chrome", "glass-overlay"].map((surface) => ({ fg: "focus" as ColorTokenName, surface: surface as ColorTokenName, min: AA_NON_TEXT, where: "focus ring" })));
  });

  it("Kestiro Purple: #7146FF is the brand in both themes and the dark primary; light uses the deeper #6236F0", () => {
    expect(colors.dark.brand).toBe("#7146FF");
    expect(colors.light.brand).toBe("#7146FF");
    expect(colors.dark.primary).toBe("#7146FF");
    expect(colors.light.primary).toBe("#6236F0");
    // The v1.3 blues are gone from every token.
    for (const theme of THEMES) {
      const values = Object.values(colors[theme]).map((v) => v.toUpperCase());
      expect(values).not.toContain("#1A22E0");
      expect(values).not.toContain("#3B4BFF");
    }
  });
});
