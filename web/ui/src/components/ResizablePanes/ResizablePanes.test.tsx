import { describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import { ResizablePanes } from "./ResizablePanes";
import { expectAccessibleInBothThemes } from "../../../test/a11y";

function setWidth(width: number) {
  vi.spyOn(HTMLElement.prototype, "getBoundingClientRect").mockReturnValue({ width, height: 800, top: 0, left: 0, right: width, bottom: 800, x: 0, y: 0, toJSON: () => ({}) } as DOMRect);
}

const panes = (key = "finding") => (
  <ResizablePanes storageKey={key} asideLabel="Code" aside={<button type="button">Copy snippet</button>}>
    <p>Finding detail</p>
  </ResizablePanes>
);

describe("ResizablePanes", () => {
  it("is accessible in both themes", async () => {
    setWidth(1200);
    await expectAccessibleInBothThemes(() => panes());
  });

  it("starts at 40%, keeps between 380px and 60%, and moves with arrow keys (16px, Shift 64px)", () => {
    setWidth(1200);
    render(panes());
    const sep = screen.getByRole("separator", { name: "Resize code" });
    expect(sep).toHaveAttribute("aria-orientation", "vertical");
    expect(sep).toHaveAttribute("aria-valuenow", "480");
    expect(sep).toHaveAttribute("aria-valuemin", "380");
    expect(sep).toHaveAttribute("aria-valuemax", "720");
    fireEvent.keyDown(sep, { key: "ArrowLeft" });
    expect(sep).toHaveAttribute("aria-valuenow", "496");
    fireEvent.keyDown(sep, { key: "ArrowRight", shiftKey: true });
    expect(sep).toHaveAttribute("aria-valuenow", "432");
    fireEvent.keyDown(sep, { key: "End" });
    expect(sep).toHaveAttribute("aria-valuenow", "380");
    fireEvent.keyDown(sep, { key: "ArrowRight" });
    expect(sep).toHaveAttribute("aria-valuenow", "380");
    fireEvent.keyDown(sep, { key: "Home" });
    expect(sep).toHaveAttribute("aria-valuenow", "720");
    expect(screen.getByRole("complementary", { name: "Code" })).toHaveStyle({ width: "720px" });
  });

  it("[ and ] narrow and widen the right pane when it has focus", () => {
    setWidth(1200);
    render(panes());
    const copy = screen.getByRole("button", { name: "Copy snippet" });
    fireEvent.keyDown(copy, { key: "]" });
    expect(screen.getByRole("separator")).toHaveAttribute("aria-valuenow", "496");
    fireEvent.keyDown(copy, { key: "[" });
    fireEvent.keyDown(copy, { key: "[" });
    expect(screen.getByRole("separator")).toHaveAttribute("aria-valuenow", "464");
  });

  it("remembers the width per page", () => {
    setWidth(1200);
    const r = render(panes("a"));
    fireEvent.keyDown(screen.getByRole("separator"), { key: "ArrowLeft", shiftKey: true });
    expect(window.localStorage.getItem("kestiro.panes.a")).toBe("544");
    r.unmount();
    const r2 = render(panes("a"));
    expect(screen.getByRole("separator")).toHaveAttribute("aria-valuenow", "544");
    r2.unmount();
    render(panes("b"));
    expect(screen.getByRole("separator")).toHaveAttribute("aria-valuenow", "480");
  });

  it("renders only the main pane without an aside", () => {
    render(<ResizablePanes>Only</ResizablePanes>);
    expect(screen.queryByRole("separator")).not.toBeInTheDocument();
    expect(screen.getByText("Only")).toBeInTheDocument();
  });
});
