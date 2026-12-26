import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";

// Tests run from the package folder (cli/web/ui).
const css = readFileSync(join(process.cwd(), "src/styles.css"), "utf8").replace(/\r\n/g, "\n");

/** The declarations of the first rule whose selector list contains `selector`. */
function ruleFor(selector: string): string {
  const at = css.indexOf(selector);
  expect(at, selector).toBeGreaterThan(0);
  return css.slice(css.indexOf("{", at) + 1, css.indexOf("}", at));
}

describe("styles.css base rules", () => {
  it("keeps the focus halo, with an opt-out for composite rows and for fields inside dialogs", () => {
    expect(ruleFor(":focus-visible {")).toContain("box-shadow: 0 0 0 8px var(--k-focus-ring)");
    const optOut = ruleFor(".k-focus-plain:focus-visible");
    expect(optOut).toContain("box-shadow: none");
    // The same rule covers everything inside an opted-out row and bare fields in a dialog.
    const selectors = css.slice(css.indexOf(".k-focus-plain:focus-visible"), css.indexOf("{", css.indexOf(".k-focus-plain:focus-visible")));
    expect(selectors).toContain(".k-focus-plain :focus-visible");
    expect(selectors).toMatch(/\[role="dialog"\].*input, textarea/);
    // The outline (the visible focus) is not turned off by the opt-out.
    expect(optOut).not.toContain("outline");
  });

  it("turns ligatures off in code, pre, kbd, samp and the code font", () => {
    const code = ruleFor("  code,\n  kbd,\n  samp,\n  pre {");
    expect(code).toContain("font-variant-ligatures: none");
    expect(ruleFor(".font-mono {")).toContain("font-variant-ligatures: none");
  });
});
