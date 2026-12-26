import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { faviconLinks } from "@kestiro/ui/brand";
import { themeInitScript } from "@kestiro/ui";
// @ts-expect-error plain ESM script without types
import { check, isProse, jsStrings, scan } from "../scripts/check-copy.mjs";

const root = resolve(__dirname, "..");
type Snip = { file: string; line: number; kind: string; text: string; before: string };
const hits = (text: string) => (check([{ file: "f", line: 1, kind: "line", text, before: "" }]) as { rule: string }[]).map((h) => h.rule);

describe("customer words (gap analysis section 7)", () => {
  it("knows the internal words, like the repository's Go guard", () => {
    expect(hits("Iron Dome")).toEqual(["iron-dome"]);
    expect(hits("Your tenant workspace")).toEqual(["tenant", "workspace"]);
    expect(hits("Autonomy level L2 and its ceiling")).toEqual(["level-code", "autonomy-level", "ceiling"]);
    expect(hits("Marked as a false positive")).toEqual(["false-positive"]);
    expect(hits("DSSE envelope")).toEqual(["dsse"]);
    expect(hits("Finding EP-12")).toEqual(["ep-id"]);
    expect(hits("Covers GRD-001")).toEqual(["requirement-id"]);
    expect(hits("Rewind center and Shield")).toEqual(["rewind", "shield"]);
    expect(hits("mock data, TODO, lorem")).toEqual(["placeholder", "placeholder", "placeholder"]);
    expect(hits("Blocks 100% of attacks")).toEqual(["claim-100"]);
  });

  it("keeps sandbox and tool call out of the console's own text, but not out of code names", () => {
    expect(hits("Run one in a sandbox to attach proof")).toEqual(["sandbox"]);
    expect(hits("Guard records every tool call and all tool-calls")).toEqual(["tool-call", "tool-call"]);
    expect(hits("Reproduce it safely, away from your system, and record every action")).toEqual([]);
    expect(hits("tool_calls sandbox_run_id")).toEqual([]);
  });

  it("allows the customer words and command names", () => {
    expect(hits("Recovery · Coverage · Automation level · Confirmed · Unconfirmed · Stop agents · KST-12 · Ask first · Act and tell me")).toEqual([]);
    expect(hits("Run kestiro rewind --help")).toEqual([]);
  });

  it("reads JSX text and strings, and skips class names and imports", () => {
    const src = `import x from "./mock";\nconst a = <p className="text-text-2 mt-2">Undo with Rewind</p>;\nconst b = "Sentinel ran";`;
    const prose = (jsStrings("a.tsx", src) as Snip[]).filter(isProse).map((s) => s.text);
    expect(prose).toEqual(["Undo with Rewind", "Sentinel ran"]);
  });

  it("finds no internal words in the console's source", () => {
    const { files, problems } = scan(root, ["src"]) as { files: number; problems: unknown[] };
    expect(files).toBeGreaterThan(40);
    expect(problems).toEqual([]);
  });
});

describe("index.html", () => {
  const html = readFileSync(resolve(root, "index.html"), "utf8");

  it("sets the theme before React loads, with the design system's script", () => {
    expect(html).toContain(themeInitScript());
  });

  it("links the favicon set from @kestiro/ui and the console's own manifest", () => {
    for (const l of faviconLinks("")) {
      if (l.rel === "manifest") continue;
      expect(html).toContain(`href="${l.href.replace(/^\//, "")}"`);
    }
    expect(html).toContain('rel="manifest" href="manifest.webmanifest"');
    expect(html).toContain('<base href="/" />');
  });
});
