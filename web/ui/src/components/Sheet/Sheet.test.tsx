import { describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Sheet, Drawer } from "./Sheet";
import { Button } from "../Button/Button";
import { PhoneBarContext } from "../../lib/phoneBar";
import { THEMES, expectNoAxeViolations, renderInTheme } from "../../../test/a11y";

describe("Sheet / Drawer", () => {
  it("is accessible in both themes, each side", async () => {
    for (const theme of THEMES) {
      for (const side of ["right", "left", "bottom"] as const) {
        const r = renderInTheme(
          <Sheet defaultOpen side={side} title="Finding 12" description="SQL injection in /refunds" footer={<Button>Close</Button>}>
            <p>Details</p>
          </Sheet>,
          theme,
        );
        await screen.findByRole("dialog", { name: "Finding 12" });
        await expectNoAxeViolations();
        r.unmount();
      }
    }
  });

  it("Drawer is the same component and closes with its close button", async () => {
    expect(Drawer).toBe(Sheet);
    const user = userEvent.setup();
    render(<Drawer trigger={<Button>Open menu</Button>} side="left" title="Menu" />);
    await user.click(screen.getByRole("button", { name: "Open menu" }));
    await screen.findByRole("dialog", { name: "Menu" });
    await user.click(screen.getByRole("button", { name: "Close" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  });

  // ADR 0003 R5: Stop agents is reachable from every page, phone included, even with a sheet open.
  it.each(["right", "left", "bottom"] as const)("with a phone bar, a %s sheet stops above it and the bar stays usable", async (side) => {
    const user = userEvent.setup();
    const onHold = vi.fn();
    const onOpenChange = vi.fn();
    render(
      <PhoneBarContext.Provider value>
        <main>
          <Sheet defaultOpen side={side} title="Finding" onOpenChange={onOpenChange}>
            <p>Details</p>
          </Sheet>
        </main>
        <nav aria-label="Main (bottom bar)">
          <button type="button" onPointerDown={onHold}>
            Stop agents
          </button>
        </nav>
      </PhoneBarContext.Provider>,
    );
    const sheet = await screen.findByRole("dialog", { name: "Finding" });
    expect(sheet).toHaveAttribute("data-phone-bar", "above");
    // The panel and its scrim end where the bar begins.
    expect(sheet.getAttribute("style")).toMatch(/bottom:\s*calc\(64px/);
    const scrim = Array.from(document.querySelectorAll<HTMLElement>("[role=presentation], [data-base-ui-backdrop], div")).find((el) => el.className.includes("bg-scrim"));
    expect(scrim?.getAttribute("style")).toMatch(/bottom:\s*calc\(64px/);
    // Not hidden from screen readers (getByRole skips aria-hidden), and a press reaches it.
    const stop = screen.getByRole("button", { name: "Stop agents" });
    await user.pointer({ keys: "[MouseLeft>]", target: stop });
    expect(onHold).toHaveBeenCalled();
    await user.pointer({ keys: "[/MouseLeft]", target: stop });
    // Pressing outside the sheet closes it.
    await waitFor(() => expect(onOpenChange).toHaveBeenCalledWith(false));
  });

  it("without a phone bar, a sheet stays modal and covers the page", async () => {
    render(
      <>
        <Sheet defaultOpen side="right" title="Finding">
          <p>Details</p>
        </Sheet>
        <button type="button">Outside</button>
      </>,
    );
    const sheet = await screen.findByRole("dialog", { name: "Finding" });
    expect(sheet).not.toHaveAttribute("data-phone-bar");
    expect(sheet.getAttribute("style") ?? "").not.toMatch(/bottom/);
    await waitFor(() => expect(screen.queryByRole("button", { name: "Outside" })).not.toBeInTheDocument());
  });

  it("a sheet above the phone bar is accessible in both themes", async () => {
    for (const theme of THEMES) {
      const r = renderInTheme(
        <PhoneBarContext.Provider value>
          <Sheet defaultOpen side="bottom" title="More">
            <p>Pages</p>
          </Sheet>
          <nav aria-label="Main (bottom bar)">
            <button type="button">Stop agents</button>
          </nav>
        </PhoneBarContext.Provider>,
        theme,
      );
      await screen.findByRole("dialog", { name: "More" });
      await expectNoAxeViolations();
      r.unmount();
    }
  });
});
