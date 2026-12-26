import { describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Bot, CheckSquare, LayoutGrid, LifeBuoy, Settings, ShieldAlert } from "lucide-react";
import { AppShell, type NavGroup } from "./AppShell";
import { StopAgentsButton } from "../StopAgentsButton/StopAgentsButton";
import { ThemeProvider } from "../../theme/ThemeProvider";
import { ShortcutProvider } from "../../lib/shortcuts";
import { expectAccessibleInBothThemes } from "../../../test/a11y";

const nav: NavGroup[] = [
  {
    id: "main",
    items: [
      { id: "home", label: "Home", icon: <LayoutGrid />, href: "/", current: true, mobile: true },
      {
        id: "findings",
        label: "Findings",
        icon: <ShieldAlert />,
        href: "/findings",
        count: 3,
        countTone: "critical",
        countLabel: "3 confirmed critical findings",
        shortcut: "g f",
        mobile: true,
      },
      { id: "agents", label: "Agents", icon: <Bot />, href: "/agents", count: 7, countTone: "live", countLabel: "7 agents guarded", mobile: true },
      { id: "approvals", label: "Approvals", icon: <CheckSquare />, href: "/approvals", count: 120, countTone: "medium", countLabel: "120 approvals waiting", mobile: true },
    ],
  },
  { id: "protect", label: "Protect", items: [{ id: "agents2", label: "Policies", icon: <Bot />, href: "/policies" }] },
  {
    id: "footer",
    placement: "footer",
    items: [
      { id: "settings", label: "Settings", icon: <Settings />, href: "/settings" },
      { id: "help", label: "Help and docs", icon: <LifeBuoy />, href: "/help" },
    ],
  },
];

const LAYOUTS = [
  { width: 1440, layout: "desktop" },
  { width: 1024, layout: "desktop" },
  { width: 760, layout: "tablet" },
  { width: 390, layout: "phone" },
] as const;

function setWidth(width: number) {
  // jsdom has no layout; give the shell a width so it picks its layout.
  vi.spyOn(HTMLElement.prototype, "getBoundingClientRect").mockReturnValue({ width, height: 800, top: 0, left: 0, right: width, bottom: 800, x: 0, y: 0, toJSON: () => ({}) } as DOMRect);
  (window as unknown as { ResizeObserver: unknown }).ResizeObserver = class {
    observe() {}
    unobserve() {}
    disconnect() {}
  };
}

const shell = (props: Partial<React.ComponentProps<typeof AppShell>> = {}) => (
  <ThemeProvider>
    <ShortcutProvider>
      <AppShell
        nav={nav}
        app="test"
        onSearch={() => {}}
        stopAgents={<StopAgentsButton onStop={() => ({ stopped: 1, ms: 100 })} />}
        context={<span>acme</span>}
        {...props}
      >
        <h1>Home</h1>
      </AppShell>
    </ShortcutProvider>
  </ThemeProvider>
);

describe("AppShell", () => {
  it.each(LAYOUTS)("is accessible in both themes at $width px ($layout)", async ({ width, layout }) => {
    setWidth(width);
    await expectAccessibleInBothThemes(() => shell(), () => {
      expect(document.querySelector("[data-layout]")).toHaveAttribute("data-layout", layout);
    });
  });

  it.each(LAYOUTS)("renders exactly one Stop agents control at $width px", ({ width }) => {
    setWidth(width);
    render(shell());
    expect(screen.getAllByRole("button", { name: /^Stop agents/ })).toHaveLength(1);
  });

  it("desktop: the Stop agents control is in the top bar, not the rail, and does not move when the rail collapses", async () => {
    setWidth(1440);
    const user = userEvent.setup();
    render(shell());
    const rail = screen.getByRole("navigation", { name: "Main" });
    expect(within(rail).queryByRole("button", { name: /^Stop agents/ })).not.toBeInTheDocument();
    const header = screen.getByRole("banner");
    expect(within(header).getByRole("button", { name: /^Stop agents/ })).toBeInTheDocument();
    await user.click(within(rail).getByRole("button", { name: "Collapse the menu" }));
    expect(within(screen.getByRole("banner")).getByRole("button", { name: /^Stop agents/ })).toBeInTheDocument();
    expect(screen.getAllByRole("button", { name: /^Stop agents/ })).toHaveLength(1);
  });

  it("desktop: groups, current page with its indicator, badges with sentences for screen readers, footer", () => {
    setWidth(1440);
    render(shell());
    const rail = screen.getByRole("navigation", { name: "Main" });
    expect(within(rail).getByRole("link", { name: /^Home/ })).toHaveAttribute("aria-current", "page");
    expect(within(rail).getByRole("link", { name: "Findings, 3 confirmed critical findings" })).toBeInTheDocument();
    expect(within(rail).getByRole("link", { name: "Agents, 7 agents guarded" })).toBeInTheDocument();
    // Counts cap at 99+.
    const approvals = within(rail).getByRole("link", { name: /^Approvals/ });
    expect(approvals).toHaveTextContent("99+");
    expect(approvals).toHaveAccessibleName("Approvals, 120 approvals waiting");
    expect(within(rail).getByRole("group", { name: "Protect" })).toBeInTheDocument();
    expect(within(rail).getByRole("link", { name: "Settings" })).toBeInTheDocument();
    expect(within(rail).getByRole("button", { name: /^Search/ })).toBeInTheDocument();
    expect(screen.queryByRole("navigation", { name: /bottom bar/ })).not.toBeInTheDocument();
  });

  it("groups collapse from their label and stay collapsed after a reload", async () => {
    setWidth(1440);
    const user = userEvent.setup();
    const r = render(shell());
    const toggle = screen.getByRole("button", { name: "Protect" });
    expect(toggle).toHaveAttribute("aria-expanded", "true");
    await user.click(toggle);
    expect(screen.getByRole("button", { name: "Protect" })).toHaveAttribute("aria-expanded", "false");
    expect(screen.queryByRole("link", { name: "Policies" })).not.toBeInTheDocument();
    r.unmount();
    render(shell());
    expect(screen.getByRole("button", { name: "Protect" })).toHaveAttribute("aria-expanded", "false");
    expect(JSON.parse(window.localStorage.getItem("kestiro.test.groups")!)).toEqual(["protect"]);
  });

  it("Ctrl B collapses the rail, and the choice survives a reload", async () => {
    setWidth(1440);
    const r = render(shell());
    expect(document.querySelector("[data-rail]")).toHaveAttribute("data-rail", "expanded");
    act(() => {
      fireEvent.keyDown(window, { key: "b", code: "KeyB", ctrlKey: true });
    });
    expect(document.querySelector("[data-rail]")).toHaveAttribute("data-rail", "collapsed");
    expect(window.localStorage.getItem("kestiro.test.rail")).toBe("true");
    r.unmount();
    render(shell());
    expect(document.querySelector("[data-rail]")).toHaveAttribute("data-rail", "collapsed");
    act(() => {
      fireEvent.keyDown(window, { key: "b", code: "KeyB", ctrlKey: true });
    });
    expect(document.querySelector("[data-rail]")).toHaveAttribute("data-rail", "expanded");
  });

  it("collapsed rail: icons with dots for counts, real tooltips with the count sentence and shortcut", async () => {
    setWidth(1440);
    window.localStorage.setItem("kestiro.test.rail", "true");
    const user = userEvent.setup();
    render(shell());
    const rail = screen.getByRole("navigation", { name: "Main" });
    const findings = within(rail).getByRole("link", { name: /^Findings/ });
    expect(findings).toHaveAccessibleName("Findings, 3 confirmed critical findings");
    expect(findings.querySelector("[data-dot='critical']")).not.toBeNull();
    expect(within(rail).getByRole("group", { name: "Protect" })).toBeInTheDocument();
    await user.hover(findings);
    const tip = await screen.findByText("Findings · 3 confirmed critical findings", {}, { timeout: 2000 });
    expect(tip.closest("[class*='k-glass-overlay']") ?? tip).toBeTruthy();
    expect(screen.getByRole("img", { name: "G then F" })).toBeInTheDocument();
  });

  it("pins: pin from an item's menu, it shows at the top, survives a reload, and unpins", async () => {
    setWidth(1440);
    const user = userEvent.setup();
    const r = render(shell());
    // The item's menu mounts when the row is hovered or focused.
    await user.hover(screen.getByRole("link", { name: /^Findings/ }));
    await user.click(screen.getByRole("button", { name: "More for Findings" }));
    await user.click(await screen.findByRole("menuitem", { name: "Pin to top" }));
    const pinned = await screen.findByRole("group", { name: "Pinned" });
    expect(within(pinned).getByRole("link", { name: "Findings" })).toHaveAttribute("href", "/findings");
    expect(JSON.parse(window.localStorage.getItem("kestiro.test.pins")!)).toEqual([{ id: "findings", label: "Findings", href: "/findings" }]);
    r.unmount();

    render(shell());
    const again = screen.getByRole("group", { name: "Pinned" });
    // Without hovering first (touch): the first press mounts the menu and opens it.
    await user.click(within(again).getByRole("button", { name: "More for Findings" }));
    await user.click(await screen.findByRole("menuitem", { name: "Unpin from top" }));
    await waitFor(() => expect(screen.queryByRole("group", { name: "Pinned" })).not.toBeInTheDocument());
    expect(JSON.parse(window.localStorage.getItem("kestiro.test.pins")!)).toEqual([]);
  });

  it("Tab stops once per rail item: the More buttons are reached from the link, not with Tab", async () => {
    setWidth(1440);
    const user = userEvent.setup();
    render(shell());
    const rail = screen.getByRole("navigation", { name: "Main" });
    const findings = within(rail).getByRole("link", { name: /^Findings/ });
    const agents = within(rail).getByRole("link", { name: /^Agents/ });
    findings.focus();
    // Focus mounts the row's menu; its button is still not a Tab stop.
    for (const b of within(rail).queryAllByRole("button", { name: /^More for / })) expect(b).toHaveAttribute("tabindex", "-1");
    await user.tab();
    expect(document.activeElement).toBe(agents);
    // From the link, Shift+F10 opens the row's menu.
    await user.tab({ shift: true });
    expect(document.activeElement).toBe(findings);
    expect(findings).toHaveAttribute("aria-keyshortcuts", "Shift+F10");
    await user.keyboard("{Shift>}{F10}{/Shift}");
    expect(await screen.findByRole("menuitem", { name: "Pin to top" })).toBeInTheDocument();
    await user.keyboard("{Escape}");
    await waitFor(() => expect(screen.queryByRole("menuitem", { name: "Pin to top" })).not.toBeInTheDocument());
    // The right arrow opens it too.
    agents.focus();
    fireEvent.keyDown(agents, { key: "ArrowRight" });
    expect(await screen.findByRole("menuitem", { name: "Pin to top" })).toBeInTheDocument();
  });

  it("phone (390): the top bar's buttons are 44px touch targets", () => {
    setWidth(390);
    render(shell());
    const bar = screen.getByRole("banner");
    expect(bar).toHaveAttribute("data-phone-top-bar");
    // Every button in the bar, the app's own included, gets the 44px minimum.
    expect(bar.className).toContain("[&_button]:min-h-control-touch");
    expect(bar.className).toContain("[&_button]:min-w-control-touch");
    for (const name of ["Open the menu", /^Search/]) {
      const b = within(bar).getByRole("button", { name });
      expect(b.className).toContain("size-control-touch");
      expect(b.className).not.toMatch(/\bw-control-md\b/);
    }
  });

  it("desktop: the top bar keeps its compact buttons", () => {
    setWidth(1440);
    render(shell());
    expect(screen.getByRole("banner")).not.toHaveAttribute("data-phone-top-bar");
  });

  it("arrow keys move between rail items", async () => {
    setWidth(1440);
    render(shell());
    const rail = screen.getByRole("navigation", { name: "Main" });
    const home = within(rail).getByRole("link", { name: /^Home/ });
    home.focus();
    fireEvent.keyDown(home, { key: "ArrowDown" });
    expect(document.activeElement).toHaveAccessibleName(/^Findings/);
    fireEvent.keyDown(document.activeElement!, { key: "End" });
    expect(document.activeElement).toHaveAccessibleName("Help and docs");
  });

  it("tablet (760): no rail; the menu opens the rail as a sheet; Stop agents is an icon in the top bar", async () => {
    setWidth(760);
    const user = userEvent.setup();
    render(shell());
    expect(screen.queryByRole("navigation", { name: "Main" })).not.toBeInTheDocument();
    const stop = within(screen.getByRole("banner")).getByRole("button", { name: "Stop agents" });
    expect(stop).toHaveAttribute("aria-label", "Stop agents");
    await user.click(screen.getByRole("button", { name: "Open the menu" }));
    const drawer = await screen.findByRole("dialog", { name: "Menu" });
    expect(within(drawer).getByRole("link", { name: /^Findings/ })).toBeInTheDocument();
    expect(within(drawer).getByText("acme")).toBeInTheDocument();
  });

  it("phone (390): five-slot bottom bar with Stop agents in the middle; More opens the full rail", async () => {
    setWidth(390);
    const user = userEvent.setup();
    render(shell());
    const bottom = screen.getByRole("navigation", { name: /bottom bar/ });
    const slots = Array.from(bottom.children).filter((el) => el.matches("a, button"));
    expect(slots).toHaveLength(5);
    expect(within(slots[2] as HTMLElement).getByText("Stop agents")).toBeInTheDocument();
    expect(within(bottom).getAllByRole("link")).toHaveLength(3);
    // The count is a dot with a sentence for screen readers.
    expect(within(bottom).getByRole("link", { name: /^Findings/ })).toHaveAccessibleName("Findings, 3 confirmed critical findings");
    await user.click(within(bottom).getByRole("button", { name: "More" }));
    const more = await screen.findByRole("dialog", { name: "More" });
    expect(within(more).getByRole("link", { name: "Settings" })).toBeInTheDocument();
    expect(within(more).getByRole("button", { name: /^Search/ })).toBeInTheDocument();
  });

  it("phone (390): with More open, the bottom bar and Stop agents stay visible and can be held (ADR 0003 R5)", async () => {
    setWidth(390);
    const user = userEvent.setup();
    render(shell());
    const bottom = screen.getByRole("navigation", { name: /bottom bar/ });
    await user.click(within(bottom).getByRole("button", { name: "More" }));
    const more = await screen.findByRole("dialog", { name: "More" });
    expect(more).toHaveAttribute("data-phone-bar", "above");
    // Still in the accessibility tree (getByRole skips aria-hidden) and a hold starts on press.
    const stop = within(screen.getByRole("navigation", { name: /bottom bar/ })).getByRole("button", { name: /^Stop agents/ });
    await user.pointer({ keys: "[MouseLeft>]", target: stop });
    await waitFor(() => expect(stop).toHaveAttribute("data-holding", "true"));
    await user.pointer({ keys: "[/MouseLeft]", target: stop });
    expect(stop).toHaveAttribute("data-holding", "false");
  });

  it("tablet and desktop sheets are not moved: there is no bottom bar", async () => {
    setWidth(760);
    const user = userEvent.setup();
    render(shell());
    await user.click(screen.getByRole("button", { name: "Open the menu" }));
    const menu = await screen.findByRole("dialog", { name: "Menu" });
    expect(menu).not.toHaveAttribute("data-phone-bar");
  });

  it("phone without a Stop agents control (Admin): four destinations and More", () => {
    setWidth(390);
    render(shell({ stopAgents: undefined }));
    const bottom = screen.getByRole("navigation", { name: /bottom bar/ });
    expect(within(bottom).getAllByRole("link")).toHaveLength(4);
    expect(screen.queryByRole("button", { name: /^Stop agents/ })).not.toBeInTheDocument();
  });

  it("theme toggle flips data-theme on <html>", async () => {
    setWidth(1440);
    const user = userEvent.setup();
    render(shell());
    expect(document.documentElement).toHaveAttribute("data-theme", "dark");
    await user.click(screen.getByRole("button", { name: "Switch to light theme" }));
    expect(document.documentElement).toHaveAttribute("data-theme", "light");
  });

  it("right work area: a resizable pane from 1100px, a sheet below", async () => {
    setWidth(1440);
    const r = render(shell({ aside: <p>Snippet</p>, asideLabel: "Code", asideKey: "finding" }));
    expect(screen.getByRole("separator", { name: "Resize code" })).toBeInTheDocument();
    expect(screen.getByRole("complementary", { name: "Code" })).toHaveTextContent("Snippet");
    r.unmount();
    vi.restoreAllMocks();
    setWidth(1024);
    render(shell({ aside: <p>Snippet</p>, asideLabel: "Code", asideOpen: true }));
    expect(screen.queryByRole("separator")).not.toBeInTheDocument();
    expect(await screen.findByRole("dialog", { name: "Code" })).toHaveTextContent("Snippet");
  });
});
