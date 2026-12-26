import { describe, expect, it, vi } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expectNoAxeViolations, renderApp } from "./render";
import { fakeApi } from "./server";
import { eventsFixture, killOff, page, prefsFixture, statusFixture } from "./fixtures";

// The console shell's top bar and sidebar follow the AppShell (Cloud, Admin) conventions: the same
// fixed controls in the same order, the same group labels, a search row in the rail and a search
// entry on the phone top bar. Stop agents keeps its place and its one-second hold.

function routes(over: Record<string, unknown> = {}) {
  return {
    "GET status": statusFixture(),
    "GET guard/kill": killOff,
    "GET events": page(eventsFixture),
    "GET settings/preferences": prefsFixture,
    ...over,
  };
}

/** jsdom has no layout: give every element a width so the shell picks its layout. */
function setWidth(width: number) {
  vi.spyOn(HTMLElement.prototype, "getBoundingClientRect").mockReturnValue({ width, height: 800, top: 0, left: 0, right: width, bottom: 800, x: 0, y: 0, toJSON: () => ({}) } as DOMRect);
}

async function topBar() {
  const header = (await screen.findAllByRole("banner"))[0]!;
  await waitFor(() => expect(within(header).getByRole("button", { name: /^Stop agents/ })).toBeInTheDocument());
  return header;
}

/** The names of the top bar's own buttons, in order (page actions excluded: none on these pages). */
function buttonNames(header: HTMLElement) {
  return within(header)
    .getAllByRole("button")
    .map((b) => b.getAttribute("aria-label") ?? b.textContent?.trim() ?? "");
}

describe("console top bar matches the AppShell", () => {
  it("desktop 1440: New thread, Stop agents, theme, shortcuts, account, in that order; search lives in the rail", async () => {
    setWidth(1440);
    fakeApi(routes());
    renderApp("/coverage");
    const header = await topBar();
    const names = buttonNames(header);
    const order = ["New thread", "Stop agents", "Switch to light theme", "Keyboard shortcuts", "Account menu, this computer"].map((n) => names.findIndex((x) => x.startsWith(n)));
    expect(order.every((i) => i >= 0)).toBe(true);
    expect([...order].sort((a, b) => a - b)).toEqual(order);
    // The old unlabelled sliders menu is gone.
    expect(within(header).queryByRole("button", { name: "Settings and help" })).not.toBeInTheDocument();
    // With the sidebar shown, search is the rail's row, not a top-bar icon.
    expect(within(header).queryByRole("button", { name: "Search" })).not.toBeInTheDocument();
    const nav = screen.getByRole("navigation", { name: "Main" }).parentElement!;
    const row = within(nav).getByRole("button", { name: "Search" });
    expect(row).toHaveTextContent("Search");
    await userEvent.click(row);
    expect(await screen.findByRole("dialog", { name: "Command palette" })).toBeInTheDocument();
  });

  it("Stop agents is the pill from 1100px and an icon below it, in the same top-bar place", async () => {
    for (const [width, placement] of [
      [1440, "pill"],
      [1000, "icon"],
    ] as const) {
      setWidth(width);
      fakeApi(routes());
      const r = renderApp("/coverage");
      const header = await topBar();
      const stop = within(header).getByRole("button", { name: /^Stop agents/ });
      // The pill shows its words; the icon is named by aria-label. Both keep the hold (data-holding).
      if (placement === "pill") {
        expect(stop).not.toHaveAttribute("aria-label");
        expect(stop.className).toContain("rounded-pill");
      } else {
        expect(stop).toHaveAttribute("aria-label", "Stop agents");
        expect(stop.className).toContain("size-control-md");
      }
      expect(stop).toHaveAttribute("data-holding", "false");
      // Stop agents sits right before the theme toggle, as in the AppShell.
      const names = buttonNames(header);
      const i = names.findIndex((n) => n.startsWith("Stop agents"));
      expect(names[i + 1]).toMatch(/^Switch to (light|dark) theme$/);
      expect(screen.getAllByRole("button", { name: /^Stop agents/ })).toHaveLength(1);
      r.unmount();
      vi.restoreAllMocks();
    }
  });

  it("the theme button switches the theme and says what it will do next", async () => {
    setWidth(1440);
    fakeApi(routes());
    renderApp("/coverage");
    const header = await topBar();
    await userEvent.click(within(header).getByRole("button", { name: "Switch to light theme" }));
    expect(document.documentElement).toHaveAttribute("data-theme", "light");
    expect(within(header).getByRole("button", { name: "Switch to dark theme" })).toBeInTheDocument();
  });

  it("the keyboard shortcuts button opens the shortcuts list", async () => {
    setWidth(1440);
    fakeApi(routes());
    renderApp("/coverage");
    const header = await topBar();
    await userEvent.click(within(header).getByRole("button", { name: "Keyboard shortcuts" }));
    expect(await screen.findByRole("dialog", { name: "Keyboard shortcuts" })).toBeInTheDocument();
  });

  it("the account menu says where the console runs and whether Kestiro Cloud is linked, from the status", async () => {
    setWidth(1440);
    fakeApi(routes({ "GET status": statusFixture({ cloud: { linked: true, organization: "Acme" } }) }));
    renderApp("/coverage");
    const header = await topBar();
    await expectNoAxeViolations();
    await userEvent.click(within(header).getByRole("button", { name: "Account menu, this computer" }));
    const menu = await screen.findByRole("menu");
    expect(within(menu).getByText("Signed in on this computer")).toBeInTheDocument();
    expect(within(menu).getByText("Linked to Acme")).toBeInTheDocument();
    expect(within(menu).getByRole("menuitemcheckbox", { name: /Single-key shortcuts/ })).toBeInTheDocument();
    expect(within(menu).getByRole("menuitem", { name: "Settings" })).toHaveAttribute("href", "/settings");
    // On desktop the theme switch is the top-bar button, not a menu item.
    expect(within(menu).queryByRole("menuitem", { name: /theme/ })).not.toBeInTheDocument();
  });

  it("the account menu says plainly when this computer is not linked to Kestiro Cloud", async () => {
    setWidth(1440);
    fakeApi(routes());
    renderApp("/coverage");
    const header = await topBar();
    await userEvent.click(within(header).getByRole("button", { name: "Account menu, this computer" }));
    const menu = await screen.findByRole("menu");
    expect(within(menu).getByText("Not linked. Run kestiro cloud login to link.")).toBeInTheDocument();
  });

  it("hiding the sidebar puts a Search button in the top bar, before Stop agents", async () => {
    setWidth(1440);
    window.localStorage.setItem("kestiro.console.rail", "true");
    fakeApi(routes());
    renderApp("/coverage");
    const header = await topBar();
    expect(within(header).getByRole("button", { name: "Show the sidebar" })).toBeInTheDocument();
    const names = buttonNames(header);
    expect(names.indexOf("Search")).toBeGreaterThanOrEqual(0);
    expect(names.indexOf("Search")).toBeLessThan(names.findIndex((n) => n.startsWith("Stop agents")));
    await userEvent.click(within(header).getByRole("button", { name: "Search" }));
    expect(await screen.findByRole("dialog", { name: "Command palette" })).toBeInTheDocument();
  });
});

describe("console phone top bar (390px)", () => {
  it("has the menu, the mark, a named Search button and the account menu; Stop agents stays in the middle of the bottom bar", async () => {
    setWidth(390);
    fakeApi(routes());
    renderApp("/coverage");
    const header = (await screen.findAllByRole("banner"))[0]!;
    await waitFor(() => expect(document.querySelector("[data-layout]")).toHaveAttribute("data-layout", "phone"));
    expect(header).toHaveAttribute("data-phone-top-bar");
    expect(within(header).getByRole("button", { name: "Open the menu" })).toBeInTheDocument();
    expect(within(header).getByRole("link", { name: "Kestiro, go to Findings" })).toBeInTheDocument();
    const names = buttonNames(header);
    expect(names).toEqual(["Open the menu", "Search", "Keyboard shortcuts", "Account menu, this computer"]);
    // jsdom applies no CSS: the shortcuts button is in the markup but hidden under 768px and on touch screens.
    expect(within(header).getByRole("button", { name: "Keyboard shortcuts" }).parentElement!.className).toContain("hidden md:inline-flex pointer-coarse:hidden");
    // Every button in the phone top bar is a 44px touch target.
    expect(header.className).toContain("[&_button]:min-h-control-touch");
    // No theme button and no Stop agents in the phone top bar.
    expect(within(header).queryByRole("button", { name: /theme/ })).not.toBeInTheDocument();
    expect(within(header).queryByRole("button", { name: /^Stop agents/ })).not.toBeInTheDocument();
    // Stop agents: exactly one, in the middle slot of the bottom bar.
    const bar = screen.getByRole("navigation", { name: "Main (bottom bar)" });
    const slots = Array.from(bar.querySelectorAll<HTMLElement>("a, button"));
    expect(slots).toHaveLength(5);
    expect(slots[2]).toHaveTextContent("Stop agents");
    expect(slots[2]).toHaveAttribute("data-holding", "false");
    expect(screen.getAllByRole("button", { name: /^Stop agents/ })).toHaveLength(1);
    // Search opens the command menu.
    await userEvent.click(within(header).getByRole("button", { name: "Search" }));
    expect(await screen.findByRole("dialog", { name: "Command palette" })).toBeInTheDocument();
  });

  it("the phone account menu carries the theme switch, since the top bar has no theme button", async () => {
    setWidth(390);
    fakeApi(routes());
    renderApp("/coverage");
    const header = (await screen.findAllByRole("banner"))[0]!;
    await waitFor(() => expect(document.querySelector("[data-layout]")).toHaveAttribute("data-layout", "phone"));
    await userEvent.click(within(header).getByRole("button", { name: "Account menu, this computer" }));
    const menu = await screen.findByRole("menu");
    await userEvent.click(within(menu).getByRole("menuitem", { name: "Switch to light theme" }));
    expect(document.documentElement).toHaveAttribute("data-theme", "light");
  });

  it("the menu sheet starts with the same search row as the rail", async () => {
    setWidth(390);
    fakeApi(routes());
    renderApp("/coverage");
    const header = (await screen.findAllByRole("banner"))[0]!;
    await waitFor(() => expect(document.querySelector("[data-layout]")).toHaveAttribute("data-layout", "phone"));
    await userEvent.click(within(header).getByRole("button", { name: "Open the menu" }));
    const sheet = await screen.findByRole("dialog", { name: "Menu" });
    await userEvent.click(within(sheet).getByTestId("sidebar-search"));
    expect(await screen.findByRole("dialog", { name: "Command palette" })).toBeInTheDocument();
  });
});

describe("sidebar group labels match the AppShell rail", () => {
  it("are 11px semibold uppercase labels, as in Cloud and Admin", async () => {
    setWidth(1440);
    fakeApi(routes());
    renderApp("/coverage");
    const nav = await screen.findByRole("navigation", { name: "Main" });
    const group = within(nav).getByRole("group", { name: "Find and fix" });
    const label = group.querySelector("#sb-g-find")!.parentElement!;
    for (const cls of ["uppercase", "font-semibold", "text-[11px]", "tracking-[0.04em]", "text-text-2"]) expect(label.className).toContain(cls);
    // The text itself stays in sentence case; only the style changes.
    expect(label).toHaveTextContent("Find and fix");
  });
});
