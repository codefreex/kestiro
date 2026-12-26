import { describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import * as React from "react";
import { CommandPalette, scoreCommand, type CommandItem } from "./CommandPalette";
import { ShortcutProvider, ShortcutRegistry } from "../../lib/shortcuts";
import { expectNoAxeViolations, THEMES, renderInTheme } from "../../../test/a11y";

const items = (run = vi.fn()): CommandItem[] => [
  { id: "new", label: "New mission", shortcut: "n", onSelect: run },
  { id: "scan", label: "Scan a repository", onSelect: run, keywords: ["audit"] },
  { id: "f12", label: "SQL injection in /refunds", scope: "finding", description: "payments-api", onSelect: run },
  { id: "billing-bot", label: "billing-bot", scope: "agent", onSelect: run },
  { id: "members", label: "Members and roles", scope: "setting", onSelect: run },
];

describe("CommandPalette", () => {
  it("is accessible open, in both themes", async () => {
    for (const theme of THEMES) {
      const r = renderInTheme(<CommandPalette open items={items()} onAsk={() => {}} />, theme);
      await screen.findByRole("dialog", { name: "Command palette" });
      await expectNoAxeViolations();
      r.unmount();
    }
  });

  it("opens with Ctrl+K through the shortcut registry", async () => {
    const registry = new ShortcutRegistry();
    render(
      <ShortcutProvider registry={registry}>
        <CommandPalette items={items()} />
      </ShortcutProvider>,
    );
    expect(registry.list().map((s) => s.keys)).toContain("mod+k");
    act(() => {
      fireEvent.keyDown(window, { key: "k", code: "KeyK", ctrlKey: true });
    });
    expect(await screen.findByRole("dialog", { name: "Command palette" })).toBeInTheDocument();
  });

  it("filters, narrows by scope prefix and runs the chosen command", async () => {
    const user = userEvent.setup();
    const run = vi.fn();
    render(<CommandPalette open items={items(run)} />);
    const input = await screen.findByRole("combobox");
    await user.type(input, "#");
    expect(screen.getByText("Findings", { selector: "span" })).toBeInTheDocument();
    expect(screen.getByText("SQL injection in /refunds")).toBeInTheDocument();
    expect(screen.queryByText("New mission")).not.toBeInTheDocument();
    await user.keyboard("{Backspace}");
    await user.type(input, "audit");
    await user.keyboard("{Enter}");
    await waitFor(() => expect(run).toHaveBeenCalled());
  });

  it("turns unmatched text into a request", async () => {
    const user = userEvent.setup();
    const onAsk = vi.fn();
    render(<CommandPalette open items={items()} onAsk={onAsk} />);
    const input = await screen.findByRole("combobox");
    await user.type(input, "check stripe keys");
    expect(screen.getByText(/Ask Kestiro/)).toBeInTheDocument();
    await user.keyboard("{Enter}");
    await waitFor(() => expect(onAsk).toHaveBeenCalledWith("check stripe keys"));
  });

  // C13 / ADM-04: "stop" listed Fixes, Model tests, Reports and Agents through scattered letters.
  const pages = (run = vi.fn()): CommandItem[] => [
    { id: "theme", label: "Switch to light theme", keywords: ["theme", "dark", "light", "appearance"], onSelect: run },
    { id: "go.fixes", label: "Go to Fixes", description: "Fix candidates for findings, their test results and pull requests.", onSelect: run },
    { id: "go.tests", label: "Go to Model tests", description: "Test your AI agents against attacks such as prompt injection, and see what they did.", onSelect: run },
    { id: "go.reports", label: "Go to Reports", description: "Reports of your findings to download and share.", onSelect: run },
    { id: "go.agents", label: "Go to Agents", description: "AI agents Guard watches, their policies, sessions and every tool call.", onSelect: run },
    { id: "go.stop", label: "Go to Stop agents page", description: "Scoped stops and history.", onSelect: run },
    { id: "action.stop", label: "Stop agents", description: "Hold the button for 1 second to stop every agent.", keywords: ["kill switch", "stop all", "emergency"], onSelect: run },
  ];

  it("ranks a title that starts with the text first and drops scattered-letter hits", async () => {
    const user = userEvent.setup();
    render(<CommandPalette open items={pages()} />);
    await user.type(await screen.findByRole("combobox"), "stop");
    const options = screen.getAllByRole("option").map((o) => o.textContent ?? "");
    expect(options[0]).toMatch(/^Stop agents/);
    expect(options).toHaveLength(2);
    expect(options[1]).toMatch(/^Go to Stop agents page/);
    for (const unrelated of ["Fixes", "Model tests", "Reports", "light theme"]) expect(options.join(" ")).not.toContain(unrelated);
    expect(screen.getAllByRole("option")[0]).toHaveAttribute("data-selected", "true");
  });

  it("scoreCommand: title start > word start > keyword > in title > description word; nothing for scattered letters", () => {
    const item = { label: "Stop agents", description: "Hold the button to stop every agent.", keywords: ["kill switch"] };
    expect(scoreCommand(item, "stop")).toBe(100);
    expect(scoreCommand(item, "agents")).toBe(80);
    expect(scoreCommand(item, "kill")).toBe(60);
    expect(scoreCommand(item, "op ag")).toBe(40);
    expect(scoreCommand(item, "button")).toBe(20);
    expect(scoreCommand({ label: "Go to Fixes", keywords: [] }, "stop")).toBe(0);
    expect(scoreCommand({ label: "Switch to light theme", keywords: ["appearance"] }, "stop")).toBe(0);
    expect(scoreCommand({ label: "Members", description: "people who can sign in" }, "ple")).toBe(0);
  });

  it("shows the scope hint and names the scopes only for an app that has them", async () => {
    const r = render(<CommandPalette open items={items()} />);
    expect(await screen.findByRole("combobox", { name: "Search commands, findings, agents and settings" })).toBeInTheDocument();
    expect(screen.getByText("> commands · # findings · @ agents · / settings")).toBeInTheDocument();
    r.unmount();
    // Commands only (Admin, Cloud): no hint, a plain name, and "#" is just a character.
    const user = userEvent.setup();
    render(<CommandPalette open items={pages()} />);
    const input = await screen.findByRole("combobox", { name: "Search commands" });
    expect(screen.queryByText(/# findings/)).not.toBeInTheDocument();
    await user.type(input, "#");
    expect(input).toHaveValue("#");
  });

  it("takes the field name and hint as props; null hides the hint", async () => {
    render(<CommandPalette open items={items()} searchLabel="Search pages and organizations" scopeHint={null} />);
    expect(await screen.findByRole("combobox", { name: "Search pages and organizations" })).toBeInTheDocument();
    expect(screen.queryByText(/# findings/)).not.toBeInTheDocument();
  });

  it("returns focus to the button that opened it", async () => {
    const user = userEvent.setup();
    function Harness() {
      const [open, setOpen] = React.useState(false);
      return (
        <>
          <button type="button" onClick={() => setOpen(true)}>
            Search
          </button>
          <CommandPalette items={pages()} open={open} onOpenChange={setOpen} hotkey={null} />
        </>
      );
    }
    render(<Harness />);
    const trigger = screen.getByRole("button", { name: "Search" });
    await user.click(trigger);
    await screen.findByRole("dialog", { name: "Command palette" });
    await user.keyboard("{Escape}");
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    await waitFor(() => expect(trigger).toHaveFocus());
  });

  it("when the opener is gone (a menu item), focus goes to returnFocus, else to the page", async () => {
    const user = userEvent.setup();
    function Harness() {
      const [open, setOpen] = React.useState(false);
      const [menu, setMenu] = React.useState(true);
      const back = React.useRef<HTMLButtonElement>(null);
      return (
        <>
          <button type="button" ref={back}>
            Settings and help
          </button>
          {menu ? (
            <button
              type="button"
              onClick={() => {
                setOpen(true);
                setMenu(false);
              }}
            >
              Search and commands
            </button>
          ) : null}
          <main id="k-main" tabIndex={-1} />
          <CommandPalette items={pages()} open={open} onOpenChange={setOpen} hotkey={null} returnFocus={back} />
        </>
      );
    }
    render(<Harness />);
    await user.click(screen.getByRole("button", { name: "Search and commands" }));
    await screen.findByRole("dialog", { name: "Command palette" });
    await user.keyboard("{Escape}");
    await waitFor(() => expect(screen.getByRole("button", { name: "Settings and help" })).toHaveFocus());
  });

  it("the search field has no clipped halo: it opts out of the shared focus halo", async () => {
    render(<CommandPalette open items={pages()} />);
    expect(await screen.findByRole("combobox")).toHaveClass("k-focus-plain");
  });
});
