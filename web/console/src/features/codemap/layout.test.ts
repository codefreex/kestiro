import { describe, expect, it } from "vitest";
import { aspect, squarify } from "./squarify";
import { SEVERITY_WEIGHT, buildTree, computeMap, detailDepth, indexTree, layoutTree, weightOf, blockFor } from "./buildTree";
import { mapSummary, worstFolder } from "./describe";
import { counts, largeFiles, smallMap } from "./testFixtures";

const fixtures: Record<string, { values: number[]; w: number; h: number }> = {
  // The worked example from the paper.
  paper: { values: [6, 6, 4, 3, 2, 2, 1], w: 6, h: 4 },
  equal: { values: Array(24).fill(5), w: 400, h: 300 },
  powerLaw: { values: Array.from({ length: 60 }, (_, i) => Math.round(1000 / (i + 1))), w: 1200, h: 700 },
  severityMix: { values: [8, 8, 4, 4, 4, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 0.5, 0.5], w: 900, h: 500 },
  tall: { values: [30, 20, 10, 10, 5, 5, 5, 3, 2, 1], w: 300, h: 900 },
};

describe("squarify", () => {
  it.each(Object.entries(fixtures))("%s: aspect ratios stay at or under 3", (_name, f) => {
    const out = squarify(f.values, (v) => v, { x: 0, y: 0, w: f.w, h: f.h });
    expect(out).toHaveLength(f.values.length);
    for (const p of out) expect(aspect(p.rect)).toBeLessThanOrEqual(3);
  });

  it.each(Object.entries(fixtures))("%s: areas are proportional to values within 0.5%%", (_name, f) => {
    const out = squarify(f.values, (v) => v, { x: 0, y: 0, w: f.w, h: f.h });
    const total = f.values.reduce((s, v) => s + v, 0);
    for (const p of out) {
      const want = (p.item / total) * f.w * f.h;
      expect(Math.abs(p.rect.w * p.rect.h - want) / want).toBeLessThan(0.005);
    }
    // Rectangles tile the box: no gaps, no overlap beyond rounding.
    const area = out.reduce((s, p) => s + p.rect.w * p.rect.h, 0);
    expect(Math.abs(area - f.w * f.h) / (f.w * f.h)).toBeLessThan(1e-9);
    for (const p of out) {
      expect(p.rect.x).toBeGreaterThanOrEqual(-1e-9);
      expect(p.rect.y).toBeGreaterThanOrEqual(-1e-9);
      expect(p.rect.x + p.rect.w).toBeLessThanOrEqual(f.w + 1e-9);
      expect(p.rect.y + p.rect.h).toBeLessThanOrEqual(f.h + 1e-9);
    }
  });

  it("leaves out zero and negative values and handles an empty box", () => {
    expect(squarify([3, 0, -1, 2], (v) => v, { x: 0, y: 0, w: 10, h: 10 }).map((p) => p.item)).toEqual([3, 2]);
    expect(squarify([1, 2], (v) => v, { x: 0, y: 0, w: 0, h: 10 })).toEqual([]);
    expect(squarify([], (v: number) => v, { x: 0, y: 0, w: 10, h: 10 })).toEqual([]);
  });
});

describe("buildTree", () => {
  it("weights findings by severity: critical 8, high 4, medium 2, low 1", () => {
    expect(SEVERITY_WEIGHT).toMatchObject({ critical: 8, high: 4, medium: 2, low: 1 });
    expect(weightOf(counts({ critical: 1, high: 2, medium: 3, low: 4 }))).toBe(8 + 8 + 6 + 4);
  });

  it("adds folders up from their files and keeps only files with findings when sized by findings", () => {
    const root = buildTree(smallMap().files, { sizeBy: "findings" });
    const idx = indexTree(root);
    expect(root.files).toBe(6);
    expect(idx.has("src/util/strings.py")).toBe(false);
    expect(idx.has("README.md")).toBe(false);
    const auth = idx.get("src/auth")!;
    expect(auth.kind).toBe("dir");
    expect(auth.counts.critical).toBe(2);
    expect(auth.counts.high).toBe(1);
    expect(auth.weight).toBe(2 * 8 + 4);
    expect(auth.value).toBe(auth.weight);
    expect(idx.get("src")!.filesWithFindings).toBe(4);
    expect(root.counts.critical + root.counts.high + root.counts.medium + root.counts.low).toBe(8);
  });

  it("colours by the most serious proof and backs it with a cap shape", () => {
    const idx = indexTree(buildTree(smallMap().files, { sizeBy: "findings" }));
    expect(idx.get("src/auth/login.py")).toMatchObject({ tone: "critical", cap: "solid" });
    expect(idx.get("src/auth/session.py")).toMatchObject({ tone: "high", cap: "solid" });
    expect(idx.get("src/api/users.py")).toMatchObject({ tone: "medium", cap: "hatched" });
    expect(idx.get("src/api/orders.py")).toMatchObject({ tone: "lead", cap: "outline" });
    // A high finding that is only unconfirmed is not drawn as confirmed high.
    expect(idx.get("config/settings.py")).toMatchObject({ tone: "lead", cap: "outline" });
    expect(idx.get("src")).toMatchObject({ tone: "critical", cap: "solid" });
  });

  it("lists every file when sized by file size, and merges single-folder chains", () => {
    const root = buildTree(
      [
        { path: "a/b/c/one.go", bytes: 100 },
        { path: "a/b/c/two.go", bytes: 300 },
        { path: "x.md", bytes: 0 },
      ],
      { sizeBy: "bytes" },
    );
    const idx = indexTree(root);
    expect(idx.get("a/b/c")!.name).toBe("a/b/c");
    expect(idx.get("a/b/c")!.parent).toBe("");
    expect(idx.get("a/b/c/one.go")!.parent).toBe("a/b/c");
    expect(idx.get("a/b/c/two.go")!.value).toBe(300);
    expect(idx.get("x.md")!.value).toBe(1);
    expect(root.files).toBe(3);
    expect(root.filesWithFindings).toBe(0);
  });

  it("finds the hot spot and says it in the map summary", () => {
    const root = buildTree(smallMap().files, { sizeBy: "findings" });
    expect(worstFolder(root)?.id).toBe("src/auth");
    expect(mapSummary(root)).toBe("Map of 6 files with open findings. Most serious: src/auth, 1 confirmed critical.");
  });
});

describe("layoutTree", () => {
  it("draws every file as a block inside its folder's frame, below the name band", () => {
    const map = computeMap(smallMap().files, { sizeBy: "findings" }, 800, 500);
    const leaves = map.items.filter((i) => i.leaf);
    expect(leaves).toHaveLength(6);
    expect(map.blocks).toBe(6);
    const frame = map.items.find((i) => i.id === "src/auth")!;
    for (const id of ["src/auth/login.py", "src/auth/session.py"]) {
      const b = map.items.find((i) => i.id === id)!;
      expect(b.x).toBeGreaterThanOrEqual(frame.x);
      expect(b.y).toBeGreaterThanOrEqual(frame.y + (frame.band ? 14 : 0));
      expect(b.x + b.w).toBeLessThanOrEqual(frame.x + frame.w + 1e-6);
      expect(b.y + b.h).toBeLessThanOrEqual(frame.y + frame.h + 1e-6);
    }
  });

  it("draws deep folders as one block when there are too many files (level of detail)", () => {
    const files = largeFiles(3000, 1);
    const root = buildTree(files, { sizeBy: "findings" });
    const depth = detailDepth(root, 500);
    expect(Number.isFinite(depth)).toBe(true);
    const map = layoutTree(root, 1200, 800, 500);
    expect(map.blocks).toBeLessThanOrEqual(500);
    expect(map.aggregated).toBe(true);
    const idx = indexTree(map.root);
    const drawn = new Set(map.items.filter((i) => i.leaf).map((i) => i.id));
    const someFile = files.find((f) => idx.has(f.path))!.path;
    const block = blockFor(idx, drawn, someFile)!;
    expect(idx.get(block)!.aggregated).toBe(true);
    expect(someFile.startsWith(`${block}/`)).toBe(true);
  });

  it("lays out 5,000 and 20,000 files quickly (numbers in progress/design/wp3.md)", () => {
    for (const n of [5000, 20000]) {
      const files = largeFiles(n, 1);
      const t0 = performance.now();
      const map = computeMap(files, { sizeBy: "findings" }, 1440, 760);
      const ms = performance.now() - t0;
      console.info(`[perf] layout of ${n} files: ${ms.toFixed(1)} ms, ${map.blocks} blocks`);
      expect(map.blocks).toBeLessThanOrEqual(20000);
      // Loose bound so a busy CI machine passes; the measured numbers are far lower.
      expect(ms).toBeLessThan(5000);
    }
  });
});
