import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { existsSync, readFileSync } from "node:fs";
import { KestiroGlyph, KestiroLogo, KestiroMark, KestiroWordmark, brandColors } from "./Logo";
import { brandAssetPaths, faviconLinks } from "./assets";
import { KBIRD_EYE_PATH, KBIRD_PATH, KBIRD_WING_PATH, WORDMARK_LETTER_PATHS } from "./paths";
import { expectAccessibleInBothThemes } from "../../test/a11y";

const root = `${process.cwd()}/`;
const master = (f: string) => readFileSync(`${root}assets/${f}`, "utf8");

describe("Kestiro brand", () => {
  it("renders every logo variant accessibly in both themes", async () => {
    await expectAccessibleInBothThemes(() => (
      <div>
        <KestiroLogo />
        <KestiroLogo variant="wordmark" />
        <KestiroLogo variant="mark" />
        <KestiroLogo variant="glyph" />
        <KestiroWordmark tone="ink" />
        <KestiroWordmark tone="light" />
        <KestiroGlyph />
        <KestiroGlyph mono />
        <KestiroMark title="Kestiro" />
        <KestiroMark size={16} tone="mono" title="Kestiro" />
      </div>
    ));
  });

  it("names the logo Kestiro", () => {
    render(<KestiroLogo variant="wordmark" />);
    expect(screen.getByRole("img", { name: "Kestiro" })).toBeInTheDocument();
  });

  it("draws the wing in brand purple #7146FF on light and dark letters alike", () => {
    expect(brandColors.purple).toBe("#7146FF");
    for (const tone of ["ink", "light", "auto"] as const) {
      const { container, unmount } = render(<KestiroWordmark tone={tone} />);
      const wing = [...container.querySelectorAll("path")].find((p) => p.getAttribute("d") === KBIRD_WING_PATH);
      expect(wing?.getAttribute("fill")).toBe("#7146FF");
      unmount();
    }
  });

  it("puts the white K-bird on the #111419 plate in the app icon", () => {
    const { container } = render(<KestiroMark size={64} />);
    expect(container.querySelector("rect")?.getAttribute("fill")).toBe(brandColors.plate);
    const body = [...container.querySelectorAll("path")].find((p) => p.getAttribute("d") === KBIRD_PATH);
    expect(body?.getAttribute("fill")).toBe("#FFFFFF");
  });

  it("uses the exact geometry of the master SVG files", () => {
    for (const file of ["logo/kestiro-logo-light.svg", "logo/kestiro-logo-dark.svg", "logo/kestiro-mark.svg", "favicon/favicon.svg"]) {
      const svg = master(file);
      expect(svg, file).toContain(KBIRD_PATH);
      expect(svg, file).toContain(KBIRD_EYE_PATH);
      expect(svg, file).toContain(KBIRD_WING_PATH);
    }
    const logo = master("logo/kestiro-logo-light.svg");
    expect(WORDMARK_LETTER_PATHS).toHaveLength(6);
    for (const d of WORDMARK_LETTER_PATHS) expect(logo).toContain(d);
  });

  it("ships every brand file it lists", () => {
    for (const spec of Object.values(brandAssetPaths)) {
      const rel = spec.replace("@kestiro/ui/", "");
      expect(existsSync(root + rel), rel).toBe(true);
    }
    for (const f of ["favicon-16x16.png", "favicon-32x32.png", "favicon.ico", "favicon.svg", "apple-touch-icon.png", "site.webmanifest"]) {
      expect(existsSync(`${root}assets/favicon/${f}`), f).toBe(true);
    }
    expect(faviconLinks("/static").map((l) => l.href)).toContain("/static/favicon.svg");
  });
});
