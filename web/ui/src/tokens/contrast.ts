/** WCAG 2.x contrast helpers, used by the contrast test and handy for charts. */
export type RGBA = [number, number, number, number];

/** Parse #RRGGBB, #RGB or rgba()/rgb(). */
export function parseColor(input: string): RGBA {
  const s = input.trim();
  if (s.startsWith("#")) {
    let h = s.slice(1);
    if (h.length === 3) h = h.split("").map((c) => c + c).join("");
    return [parseInt(h.slice(0, 2), 16), parseInt(h.slice(2, 4), 16), parseInt(h.slice(4, 6), 16), 1];
  }
  const m = s.match(/rgba?\(([^)]+)\)/i);
  if (!m) throw new Error(`Not a color: ${input}`);
  const parts = m[1]!.split(",").map((p) => Number(p.trim()));
  return [parts[0]!, parts[1]!, parts[2]!, parts[3] ?? 1];
}

/** Paint `top` (may be translucent) over an opaque `bottom`. */
export function composite(top: RGBA, bottom: RGBA): RGBA {
  const a = top[3];
  return [top[0] * a + bottom[0] * (1 - a), top[1] * a + bottom[1] * (1 - a), top[2] * a + bottom[2] * (1 - a), 1];
}

export function relativeLuminance(c: RGBA): number {
  const ch = (v: number) => {
    const s = v / 255;
    return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * ch(c[0]) + 0.7152 * ch(c[1]) + 0.0722 * ch(c[2]);
}

/** Contrast ratio between two colors (1 to 21). Translucent colors are painted over `base` first. */
export function contrastRatio(fg: string, bg: string, base?: string): number {
  const baseColor = base ? parseColor(base) : ([255, 255, 255, 1] as RGBA);
  const b = composite(parseColor(bg), baseColor);
  const f = composite(parseColor(fg), b);
  const l1 = relativeLuminance(f);
  const l2 = relativeLuminance(b);
  return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
}
