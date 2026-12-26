import { describe, expect, it } from "vitest";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { colorTokenNames, colors, controlSize, effects, glassFallback, motion, radius, shadows, spacing, typeScale } from "../src/tokens/tokens";

// Tests run from the package folder (cli/web/ui).
const tokensJson = join(process.cwd(), "../../../docs/design-system/tokens.json");
const stylesCss = readFileSync(join(process.cwd(), "src/styles.css"), "utf8");

interface JsonTokens {
  color: { tokens: { name: string; value: { dark: string; light: string } }[] };
  type: { groups: { styles: { name: string; fontSize: string; lineHeight: string; fontWeight: number }[] }[] };
  spacing: { tokens: { name: string; value: string }[] };
  radius: { tokens: { name: string; value: string }[] };
  size: { tokens: { name: string; value: string }[] };
  shadow: { tokens: { name: string; value: { dark: string; light: string } }[] };
  glassFallback: { tokens: { name: string; value: { dark: string; light: string } }[] };
  effect: { tokens: { name: string; value: { dark: string; light: string } }[] };
  motion: { tokens: { name: string; value: string }[] };
}

function cssBlock(selectorStart: string): Record<string, string> {
  const i = stylesCss.indexOf(selectorStart);
  if (i < 0) throw new Error(`no block ${selectorStart}`);
  const body = stylesCss.slice(stylesCss.indexOf("{", i) + 1, stylesCss.indexOf("}", i));
  const out: Record<string, string> = {};
  for (const m of body.matchAll(/--k-([\w-]+):\s*([^;]+);/g)) out[m[1]!] = m[2]!.trim();
  return out;
}

describe("tokens", () => {
  it.skipIf(!existsSync(tokensJson))("match docs/design-system/tokens.json exactly", () => {
    const json = JSON.parse(readFileSync(tokensJson, "utf8")) as JsonTokens;
    const names = json.color.tokens.map((t) => t.name);
    expect([...colorTokenNames].sort()).toEqual([...names].sort());
    for (const t of json.color.tokens) {
      expect(colors.dark[t.name as keyof typeof colors.dark], `${t.name} dark`).toBe(t.value.dark);
      expect(colors.light[t.name as keyof typeof colors.light], `${t.name} light`).toBe(t.value.light);
    }
    for (const g of json.type.groups)
      for (const s of g.styles) {
        const ours = typeScale[s.name.replace(/^type-/, "") as keyof typeof typeScale];
        expect(ours, s.name).toBeDefined();
        expect(ours.fontSize).toBe(s.fontSize);
        expect(ours.lineHeight).toBe(s.lineHeight);
        expect(ours.fontWeight).toBe(s.fontWeight);
      }
    for (const t of json.spacing.tokens) expect(spacing[t.name as keyof typeof spacing]).toBe(t.value);
    for (const t of json.radius.tokens) expect(radius[t.name as keyof typeof radius]).toBe(t.value);
    for (const t of json.size.tokens) expect(controlSize[t.name as keyof typeof controlSize]).toBe(t.value);
    for (const t of json.shadow.tokens) {
      expect(shadows.dark[t.name as keyof typeof shadows.dark]).toBe(t.value.dark);
      expect(shadows.light[t.name as keyof typeof shadows.light]).toBe(t.value.light);
    }
    expect(json.glassFallback.tokens.map((t) => t.name).sort()).toEqual(Object.keys(glassFallback.dark).sort());
    for (const t of json.glassFallback.tokens) {
      expect(glassFallback.dark[t.name as keyof typeof glassFallback.dark], `${t.name} fallback dark`).toBe(t.value.dark);
      expect(glassFallback.light[t.name as keyof typeof glassFallback.light], `${t.name} fallback light`).toBe(t.value.light);
    }
    expect(json.effect.tokens.map((t) => t.name).sort()).toEqual(Object.keys(effects.dark).sort());
    for (const t of json.effect.tokens) {
      expect(effects.dark[t.name as keyof typeof effects.dark], `${t.name} dark`).toBe(t.value.dark);
      expect(effects.light[t.name as keyof typeof effects.light], `${t.name} light`).toBe(t.value.light);
    }
    for (const t of json.motion.tokens) expect(motion[t.name as keyof typeof motion], t.name).toBe(t.value);
  });

  it("styles.css carries the effects and the opaque glass fallbacks for every fallback path", () => {
    const dark = cssBlock(':root,\n[data-theme="dark"]');
    const light = cssBlock('[data-theme="light"] {');
    for (const name of ["ambient", "blur-chrome", "blur-overlay", "glass-highlight", "glow-brand", "glow-critical", "glow-live"] as const) {
      expect(dark[name], `dark ${name}`).toBe(effects.dark[name]);
      expect(light[name], `light ${name}`).toBe(effects.light[name]);
    }
    for (const marker of [
      "@supports not ((backdrop-filter: blur(1px)) or (-webkit-backdrop-filter: blur(1px)))",
      "@media (prefers-reduced-transparency: reduce)",
      '[data-glass="off"]',
      "@media (forced-colors: active)",
    ]) {
      const at = stylesCss.indexOf(marker);
      expect(at, marker).toBeGreaterThan(0);
      const section = stylesCss.slice(at, at + 1400);
      for (const [name, value] of Object.entries(glassFallback.dark)) {
        if (marker.startsWith("@media (forced")) continue;
        expect(section, `${marker} ${name}`).toContain(`--k-${name}: ${value};`);
      }
    }
  });

  it("styles.css declares every color for both themes, equal to tokens.ts", () => {
    const dark = cssBlock(':root,\n[data-theme="dark"]');
    const light = cssBlock('[data-theme="light"] {');
    for (const name of colorTokenNames) {
      expect(dark[name]?.toUpperCase(), `dark ${name}`).toBe(colors.dark[name].toUpperCase());
      expect(light[name]?.toUpperCase(), `light ${name}`).toBe(colors.light[name].toUpperCase());
    }
    expect(dark["shadow-popover"]).toBe(shadows.dark["shadow-popover"]);
    expect(light["shadow-sheet"]).toBe(shadows.light["shadow-sheet"]);
  });

  it("styles.css honors prefers-reduced-motion and never loads Inter or Geist", () => {
    expect(stylesCss).toContain("@media (prefers-reduced-motion: reduce)");
    expect(stylesCss).not.toMatch(/\bInter\b|\bGeist\b/);
    expect(stylesCss).toContain("@fontsource-variable/instrument-sans");
    expect(stylesCss).toContain("@fontsource-variable/schibsted-grotesk");
    expect(stylesCss).toContain("@fontsource-variable/jetbrains-mono");
  });
});
