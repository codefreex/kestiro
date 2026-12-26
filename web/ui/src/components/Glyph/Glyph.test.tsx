import { afterEach, describe, expect, it } from "vitest";
import { act, render } from "@testing-library/react";
import { EmptyState } from "../EmptyState/EmptyState";
import { GlyphAllClear, GlyphLinkLost, GlyphListening } from "./Glyph";
import { expectAccessibleInBothThemes } from "../../../test/a11y";

function reduceMotion() {
  const original = window.matchMedia;
  window.matchMedia = ((query: string) => ({
    matches: query.includes("prefers-reduced-motion"),
    media: query,
    onchange: null,
    addListener: () => {},
    removeListener: () => {},
    addEventListener: () => {},
    removeEventListener: () => {},
    dispatchEvent: () => false,
  })) as typeof window.matchMedia;
  return () => {
    window.matchMedia = original;
  };
}

function setHidden(hidden: boolean) {
  Object.defineProperty(document, "hidden", { configurable: true, get: () => hidden });
  act(() => {
    document.dispatchEvent(new Event("visibilitychange"));
  });
}

describe("Glyphs", () => {
  afterEach(() => setHidden(false));

  it("are hidden from assistive tech and pass axe inside an empty state, both themes", async () => {
    await expectAccessibleInBothThemes(() => (
      <div>
        <EmptyState glyph={<GlyphAllClear />} title="Nothing waiting for you" description="New approvals show up here." />
        <EmptyState glyph={<GlyphListening connected />} title="Listening for events" />
        <EmptyState glyph={<GlyphLinkLost reconnecting retryInMs={3000} retryTotalMs={4000} />} title="Reconnecting in 3 s" />
      </div>
    ));
    for (const g of document.querySelectorAll("[data-glyph]")) expect(g).toHaveAttribute("aria-hidden");
  });

  it("render their final frame under Reduce Motion", () => {
    const restore = reduceMotion();
    try {
      const { container } = render(
        <div>
          <GlyphAllClear />
          <GlyphListening connected />
          <GlyphLinkLost reconnecting retryInMs={2000} retryTotalMs={4000} />
        </div>,
      );
      const allClear = container.querySelector("[data-glyph='all-clear']")!;
      expect(allClear).toHaveAttribute("data-frame", "final");
      // Final frame: the arc and the check are fully drawn, nothing animates.
      for (const el of allClear.querySelectorAll("circle[stroke-dashoffset], path")) {
        expect(el.getAttribute("stroke-dashoffset")).toBe("0");
        expect((el as SVGElement).style.animation).toBe("");
      }
      expect(container.querySelector("[data-glyph='listening']")).toHaveAttribute("data-playing", "false");
      expect(container.querySelector("[data-glyph='link-lost']")).toHaveAttribute("data-playing", "false");
    } finally {
      restore();
    }
  });

  it("pause while the tab is hidden and resume when it is visible again", () => {
    const { container } = render(<GlyphListening connected />);
    const g = container.querySelector("[data-glyph='listening']")!;
    expect(g).toHaveAttribute("data-playing", "true");
    setHidden(true);
    expect(g).toHaveAttribute("data-playing", "false");
    setHidden(false);
    expect(g).toHaveAttribute("data-playing", "true");
  });

  it("Listening is still when the stream is disconnected; Link lost moves only while reconnecting", () => {
    const { container, rerender } = render(
      <div>
        <GlyphListening connected={false} />
        <GlyphLinkLost reconnecting={false} />
      </div>,
    );
    expect(container.querySelector("[data-glyph='listening']")).toHaveAttribute("data-playing", "false");
    expect(container.querySelector("[data-glyph='link-lost']")).toHaveAttribute("data-playing", "false");
    rerender(
      <div>
        <GlyphListening connected />
        <GlyphLinkLost reconnecting attempt={2} retryInMs={1000} retryTotalMs={4000} />
      </div>,
    );
    expect(container.querySelector("[data-glyph='listening']")).toHaveAttribute("data-playing", "true");
    expect(container.querySelector("[data-glyph='link-lost']")).toHaveAttribute("data-playing", "true");
  });

  it("EmptyState takes a glyph, is unframed by default, and frames on request", () => {
    const { container, rerender } = render(<EmptyState glyph={<GlyphAllClear />} title="Nothing waiting for you" />);
    expect(container.firstElementChild!.className).not.toMatch(/border-dashed/);
    expect(container.querySelector("[data-glyph='all-clear']")).not.toBeNull();
    rerender(<EmptyState framed title="No findings yet" />);
    expect(container.firstElementChild!.className).toMatch(/border-dashed/);
  });
});
