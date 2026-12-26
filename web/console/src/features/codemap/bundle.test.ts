// Checks the built console (dist/, from `pnpm build`) against the 3D budget in the redesign spec
// 6.5: the 3D view is its own lazy chunk, three.js is not in the main bundle or the page chunk,
// and the 3D chunk with what it imports is at most 160 KB gzipped. Skipped when there is no build.
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { gzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";

const assets = resolve(__dirname, "../../../dist/assets");
const built = existsSync(assets) && readdirSync(assets).some((f) => f.startsWith("RepoMap3D-"));

function staticImports(file: string): string[] {
  const src = readFileSync(join(assets, file), "utf8");
  return [...src.matchAll(/(?:^|;)\s*import\s*(?:[^"';]*?from\s*)?"\.\/([^"]+\.js)"/g)].map((m) => m[1]!);
}

describe.skipIf(!built)("built bundle", () => {
  const files = built ? readdirSync(assets).filter((f) => f.endsWith(".js")) : [];
  const gz = (f: string) => gzipSync(readFileSync(join(assets, f))).length;
  const three = files.filter((f) => readFileSync(join(assets, f), "utf8").includes("WebGLRenderer"));

  it("keeps three.js out of the main bundle and the code map page", () => {
    const main = files.find((f) => /^index-.*\.js$/.test(f))!;
    expect(three).not.toContain(main);
    const page = files.find((f) => f.startsWith("CodeMapPage-"))!;
    for (const imp of staticImports(page)) expect(three).not.toContain(imp);
  });

  it("loads the 3D view and three.js in at most 160 KB gzipped", () => {
    const scene = files.find((f) => f.startsWith("RepoMap3D-"))!;
    // The scene chunk plus the chunks it imports that the page has not loaded already.
    const page = files.find((f) => f.startsWith("CodeMapPage-"))!;
    const already = new Set([page, ...staticImports(page), ...files.filter((f) => /^index-.*\.js$/.test(f))]);
    const extra = staticImports(scene).filter((f) => !already.has(f));
    const total = gz(scene) + extra.reduce((s, f) => s + gz(f), 0);
    console.info(`[bundle] 3D view: ${scene} ${(gz(scene) / 1024).toFixed(1)} KB gz + ${extra.map((f) => `${f} ${(gz(f) / 1024).toFixed(1)} KB gz`).join(", ")} = ${(total / 1024).toFixed(1)} KB gz`);
    expect(total).toBeLessThanOrEqual(160 * 1024);
  });
});
