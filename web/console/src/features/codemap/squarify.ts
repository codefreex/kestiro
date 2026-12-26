// Squarified treemap layout (Bruls, Huizing and van Wijk, 2000), written here so the map needs
// no new dependency. Rows of rectangles are laid along the shorter side of the remaining space,
// and a rectangle joins the current row only while that keeps the row's worst aspect ratio from
// getting worse.

export interface Rect {
  x: number;
  y: number;
  w: number;
  h: number;
}

export interface Placed<T> {
  item: T;
  rect: Rect;
}

/** The worst aspect ratio in a row of areas laid along a side of length `side`. */
function worst(sum: number, min: number, max: number, side: number): number {
  const s2 = sum * sum;
  const w2 = side * side;
  return Math.max((w2 * max) / s2, s2 / (w2 * min));
}

/**
 * Lays `items` into `rect` with areas proportional to `value(item)`. Items with a value of zero
 * or less are left out. The result is ordered from the largest value to the smallest.
 */
export function squarify<T>(items: readonly T[], value: (item: T) => number, rect: Rect): Placed<T>[] {
  const list = items.map((item) => ({ item, v: value(item) })).filter((e) => e.v > 0 && Number.isFinite(e.v));
  list.sort((a, b) => b.v - a.v);
  const out: Placed<T>[] = [];
  if (list.length === 0 || rect.w <= 0 || rect.h <= 0) return out;
  const total = list.reduce((s, e) => s + e.v, 0);
  const scale = (rect.w * rect.h) / total;
  const areas = list.map((e) => e.v * scale);

  let free: Rect = { ...rect };
  let start = 0;
  while (start < list.length) {
    const side = Math.min(free.w, free.h);
    let end = start;
    let sum = 0;
    let min = Infinity;
    let max = 0;
    let best = Infinity;
    // Grow the row while the worst aspect ratio improves.
    while (end < list.length) {
      const a = areas[end]!;
      const nSum = sum + a;
      const nMin = Math.min(min, a);
      const nMax = Math.max(max, a);
      const ratio = worst(nSum, nMin, nMax, side);
      if (end > start && ratio > best) break;
      sum = nSum;
      min = nMin;
      max = nMax;
      best = ratio;
      end++;
    }
    // Lay the row along the shorter side.
    if (free.w >= free.h) {
      const colW = sum / free.h;
      let y = free.y;
      for (let i = start; i < end; i++) {
        const h = i === end - 1 ? free.y + free.h - y : areas[i]! / colW;
        out.push({ item: list[i]!.item, rect: { x: free.x, y, w: colW, h } });
        y += h;
      }
      free = { x: free.x + colW, y: free.y, w: Math.max(0, free.w - colW), h: free.h };
    } else {
      const rowH = sum / free.w;
      let x = free.x;
      for (let i = start; i < end; i++) {
        const w = i === end - 1 ? free.x + free.w - x : areas[i]! / rowH;
        out.push({ item: list[i]!.item, rect: { x, y: free.y, w, h: rowH } });
        x += w;
      }
      free = { x: free.x, y: free.y + rowH, w: free.w, h: Math.max(0, free.h - rowH) };
    }
    start = end;
  }
  return out;
}

/** Aspect ratio of a rectangle, always ≥ 1. */
export function aspect(r: Rect): number {
  if (r.w <= 0 || r.h <= 0) return Infinity;
  return Math.max(r.w / r.h, r.h / r.w);
}
