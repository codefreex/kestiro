import { describe, expect, it } from "vitest";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { render } from "@testing-library/react";
import { ThemeProvider } from "../src/theme/ThemeProvider";
import { Showcase } from "../showcase/Showcase";

/**
 * Customer-facing words (docs/CONVENTIONS.md section 4). Internal names stay in code and docs, never
 * in a string a person can read.
 */
const BANNED: { word: string; re: RegExp }[] = [
  { word: "Iron Dome", re: /iron\s*dome/i },
  { word: "Sentinel", re: /sentinel/i },
  { word: "L0–L4", re: /\bL[0-4]\b/ },
  { word: "autonomy level", re: /autonomy level/i },
  { word: "DSSE", re: /\bdsse\b/i },
  { word: "tenant", re: /\btenants?\b/i },
  { word: "entitlement", re: /\bentitlements?\b/i },
  { word: "lorem", re: /\blorem\b/i },
  { word: "TODO", re: /\bTODO\b/ },
  { word: "mock", re: /\bmock(s|ed|ing)?\b/i },
];

function findBanned(text: string): string[] {
  return BANNED.filter((b) => b.re.test(text)).map((b) => b.word);
}

// Tests run from the package folder (cli/web/ui).
const root = process.cwd();

function walk(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) walk(p, out);
    else if (/\.(tsx?|css|html)$/.test(name) && !/\.test\.tsx?$/.test(name)) out.push(p);
  }
  return out;
}

/** String literals, template literals and JSX text, without comments. Path data is not copy. */
function extractStrings(source: string): string[] {
  const noComments = source.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:"'`])\/\/.*$/gm, "$1");
  const out: string[] = [];
  for (const m of noComments.matchAll(/"((?:[^"\\\n]|\\.)*)"|'((?:[^'\\\n]|\\.)*)'|`((?:[^`\\]|\\.)*)`/g)) out.push(m[1] ?? m[2] ?? m[3] ?? "");
  for (const m of noComments.matchAll(/>([^<>{}]+)</g)) out.push(m[1]!);
  return out.filter((s) => !/^M[\d\s.,CLZHVQSTAclzhvqsta-]+$/.test(s.trim()));
}

describe("customer-facing copy", () => {
  it("knows what it is looking for", () => {
    expect(findBanned("Sentinel tenant L2 TODO mock lorem DSSE entitlement Iron Dome")).toHaveLength(9);
    expect(findBanned("Watch only · Suggest · Ask first · Act and tell me · Fully automatic · Workspace · Plan limit")).toEqual([]);
  });

  it("no component, hook or style string contains a banned word", () => {
    const files = [...walk(join(root, "src")), ...walk(join(root, "showcase"))].filter((f) => !f.endsWith("paths.ts"));
    expect(files.length).toBeGreaterThan(40);
    const hits: string[] = [];
    for (const f of files) {
      for (const s of extractStrings(readFileSync(f, "utf8"))) {
        const bad = findBanned(s);
        if (bad.length) hits.push(`${relative(root, f)}: "${s.slice(0, 80)}" -> ${bad.join(", ")}`);
      }
    }
    expect(hits).toEqual([]);
  });

  it("the rendered showcase (every component with its defaults) shows no banned word, in text or labels", () => {
    const { container } = render(
      <ThemeProvider>
        <Showcase />
      </ThemeProvider>,
    );
    const texts = [document.body.textContent ?? ""];
    for (const el of Array.from(document.body.querySelectorAll("*"))) {
      for (const attr of ["aria-label", "title", "placeholder", "alt", "aria-valuetext"]) {
        const v = el.getAttribute(attr);
        if (v) texts.push(v);
      }
    }
    expect(container.textContent).toContain("Ask first");
    const hits = texts.flatMap((t) => findBanned(t).map((w) => `${w} in "${t.slice(0, 80)}"`));
    expect(hits).toEqual([]);
  });
});
