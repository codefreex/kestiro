import { axe } from "vitest-axe";
import { expect } from "vitest";

// The same check as test/render.tsx: contrast cannot be measured in jsdom (no CSS); the
// @kestiro/ui token tests and the Playwright axe run cover it.
const AXE_OPTIONS = { rules: { "color-contrast": { enabled: false } } };

export async function expectNoAxeViolations(root: Element = document.body) {
  const results = await axe(root, AXE_OPTIONS);
  const summary = results.violations.map((v) => `${v.id}: ${v.help} -> ${v.nodes.map((n) => `${n.target.join(" ")} ${n.html.slice(0, 160)}`).join(", ")}`);
  expect(summary).toEqual([]);
}
