import { describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, screen } from "@testing-library/react";
import { ShortcutHelp } from "./ShortcutHelp";
import { ShortcutProvider, ShortcutRegistry, useShortcut } from "../../lib/shortcuts";
import { expectNoAxeViolations, THEMES, renderInTheme } from "../../../test/a11y";

function Registers() {
  useShortcut({ id: "nav.findings", keys: "g f", description: "Go to findings", group: "Navigation", handler: vi.fn() });
  useShortcut({ id: "mission.new", keys: "n", description: "New mission", group: "General", handler: vi.fn() });
  return null;
}

describe("ShortcutHelp", () => {
  it("is accessible in both themes", async () => {
    for (const theme of THEMES) {
      const r = renderInTheme(
        <ShortcutProvider registry={new ShortcutRegistry()}>
          <Registers />
          <ShortcutHelp open />
        </ShortcutProvider>,
        theme,
      );
      await screen.findByRole("dialog", { name: "Keyboard shortcuts" });
      await expectNoAxeViolations();
      r.unmount();
    }
  });

  it("opens with ? and lists every registered shortcut", async () => {
    render(
      <ShortcutProvider registry={new ShortcutRegistry()}>
        <Registers />
        <ShortcutHelp />
      </ShortcutProvider>,
    );
    act(() => {
      fireEvent.keyDown(window, { key: "?", shiftKey: true });
    });
    await screen.findByRole("dialog", { name: "Keyboard shortcuts" });
    expect(screen.getByText("Go to findings")).toBeInTheDocument();
    expect(screen.getByText("New mission")).toBeInTheDocument();
    expect(screen.getByText("Show keyboard shortcuts")).toBeInTheDocument();
  });

  it("describes what the shortcuts are for, without claiming every action has one", async () => {
    render(
      <ShortcutProvider registry={new ShortcutRegistry()}>
        <ShortcutHelp open />
      </ShortcutProvider>,
    );
    const dialog = await screen.findByRole("dialog", { name: "Keyboard shortcuts" });
    expect(dialog).toHaveAccessibleDescription("Shortcuts for moving around and stopping agents.");
    expect(dialog).not.toHaveTextContent("Every action has a shortcut");
  });
});
