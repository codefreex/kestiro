import * as React from "react";
import { render, type RenderResult } from "@testing-library/react";
import { axe } from "vitest-axe";
import { expect } from "vitest";
import type { ThemeName } from "../src/tokens/tokens";

export const THEMES: ThemeName[] = ["dark", "light"];

// Color contrast cannot be measured in jsdom (no layout, no CSS); test/contrast.test.ts covers it
// from the tokens. "region" is about whole pages, not single components.
const AXE_OPTIONS = { rules: { "color-contrast": { enabled: false }, region: { enabled: false } } };

/** Render `ui` under data-theme=<theme> on <html> and on a wrapper. */
export function renderInTheme(ui: React.ReactElement, theme: ThemeName): RenderResult {
  document.documentElement.setAttribute("data-theme", theme);
  return render(<div data-theme={theme}>{ui}</div>);
}

/** Run axe on the whole document (portals included) and fail with readable violations. */
export async function expectNoAxeViolations(root: Element = document.body) {
  const results = await axe(root, AXE_OPTIONS);
  const summary = results.violations.map((v) => `${v.id}: ${v.help} -> ${v.nodes.map((n) => n.target.join(" ")).join(", ")}`);
  expect(summary).toEqual([]);
}

/** Render in both themes and assert no axe violations in each. */
export async function expectAccessibleInBothThemes(ui: () => React.ReactElement, afterRender?: (theme: ThemeName) => Promise<void> | void) {
  for (const theme of THEMES) {
    const r = renderInTheme(ui(), theme);
    if (afterRender) await afterRender(theme);
    await expectNoAxeViolations();
    r.unmount();
  }
}
