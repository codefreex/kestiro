import { describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { DropdownMenu } from "./DropdownMenu";
import { Button } from "../Button/Button";
import { expectNoAxeViolations, THEMES, renderInTheme } from "../../../test/a11y";

const items = (onRename = () => {}) => [
  { type: "label" as const, label: "Workspace" },
  { label: "Rename", onSelect: onRename, shortcut: "r" },
  { label: "Export findings", description: "CSV, SARIF or PDF" },
  { type: "separator" as const },
  { label: "Delete workspace", danger: true, disabled: true, disabledReason: "Owners can do this" },
  { type: "checkbox" as const, label: "Compact rows", checked: true, onCheckedChange: () => {} },
];

describe("DropdownMenu", () => {
  it("is accessible open, in both themes", async () => {
    for (const theme of THEMES) {
      const user = userEvent.setup();
      const r = renderInTheme(<DropdownMenu trigger={<Button>Workspace actions</Button>} items={items()} />, theme);
      await user.click(screen.getByRole("button", { name: "Workspace actions" }));
      await screen.findByRole("menu");
      await expectNoAxeViolations();
      r.unmount();
    }
  });

  it("runs the chosen item and keeps locked items visible with the reason", async () => {
    const user = userEvent.setup();
    const onRename = vi.fn();
    render(<DropdownMenu trigger={<Button>Workspace actions</Button>} items={items(onRename)} />);
    await user.click(screen.getByRole("button", { name: "Workspace actions" }));
    const locked = await screen.findByRole("menuitem", { name: /Delete workspace/ });
    expect(locked).toHaveAttribute("aria-disabled", "true");
    expect(screen.getByText("Owners can do this")).toBeInTheDocument();
    await user.click(screen.getByRole("menuitem", { name: /Rename/ }));
    expect(onRename).toHaveBeenCalled();
  });

  it("never covers the page while open, so Stop agents works on the first press", async () => {
    const user = userEvent.setup();
    const onStop = vi.fn();
    render(
      <>
        <DropdownMenu trigger={<Button>Account</Button>} items={items()} />
        <Button onClick={onStop}>Stop agents</Button>
      </>,
    );
    await user.click(screen.getByRole("button", { name: "Account" }));
    await screen.findByRole("menu");
    // A blocking menu puts a full-page layer over everything else and hides the page from screen readers.
    const layers = [...document.querySelectorAll<HTMLElement>('[role="presentation"]')].filter((el) => el.style.position === "fixed" && el.childElementCount === 0);
    expect(layers).toHaveLength(0);
    const stop = screen.getByRole("button", { name: "Stop agents" });
    await user.click(stop);
    expect(onStop).toHaveBeenCalledTimes(1);
  });

  it("descriptions and locked reasons wrap in full instead of being cut", async () => {
    const user = userEvent.setup();
    const long = "Production allows at most Suggest. Change it in Settings › Automation levels.";
    render(
      <DropdownMenu
        trigger={<Button>Level</Button>}
        width={240}
        items={[
          { label: "Suggest", description: "Kestiro proposes; you decide each step." },
          { label: "Act and tell me", disabled: true, disabledReason: long },
        ]}
      />,
    );
    await user.click(screen.getByRole("button", { name: "Level" }));
    const reason = await screen.findByText(long);
    expect(reason).toHaveAttribute("data-slot", "menu-item-description");
    expect(reason).not.toHaveClass("truncate");
    expect(reason).toHaveClass("break-words");
    expect(screen.getByText("Kestiro proposes; you decide each step.")).not.toHaveClass("truncate");
  });
});
