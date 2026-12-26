import { describe, expect, it } from "vitest";
import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expectNoAxeViolations, renderApp, renderWithProviders } from "./render";
import { PlaceholderPage } from "../src/components/PlaceholderPage";
import { fakeApi } from "./server";
import { eventsFixture, killOff, page, prefsFixture, statusFixture } from "./fixtures";
import type { KillState } from "../src/api/types";

function baseRoutes(over: Record<string, unknown> = {}) {
  return {
    "GET status": statusFixture(),
    "GET guard/kill": killOff,
    "GET events": page(eventsFixture),
    "GET settings/preferences": prefsFixture,
    ...over,
  };
}

describe("app shell", () => {
  it("shows the workspace nav, More with its groups, and counts that say what they count", async () => {
    fakeApi(baseRoutes());
    renderApp("/overview");
    const nav = await screen.findByRole("navigation", { name: "Main" });
    // The top list follows the founder's brief: New thread, Findings, Skills, Memory, Computers, Extensions.
    const top = within(nav).getByRole("group", { name: "Go to" });
    expect(within(top).getAllByRole("link").map((a) => a.textContent?.replace(/\d+$/, ""))).toEqual(["New thread", "Findings", "Skills", "Memory", "Computers", "Extensions"]);
    // Overview is the current page, so More is open and shows the rest, grouped.
    expect(within(nav).getByRole("button", { name: "More" })).toHaveAttribute("aria-expanded", "true");
    for (const group of ["Find and fix", "Protect", "Respond", "Automate"]) expect(within(nav).getByRole("group", { name: group })).toBeInTheDocument();
    for (const label of ["Overview", "Fixes", "Reports", "Agents", "Approvals", "Recovery", "Runtime monitoring", "Assets", "Model tests", "Incidents", "Coverage", "Scheduled jobs"]) {
      expect(within(nav).getByRole("link", { name: new RegExp(`^${label}`) })).toBeInTheDocument();
    }
    expect(within(nav).queryByRole("link", { name: /^Tasks/ })).not.toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Settings" })).toHaveAttribute("href", "/settings");
    // Badges are numbers, with a sentence that says what they count.
    await waitFor(() => expect(within(nav).getByRole("link", { name: "Approvals, 1 approval waiting" })).toBeInTheDocument());
    expect(within(nav).getByRole("link", { name: "Findings, 2 confirmed critical findings" })).toBeInTheDocument();
    expect(within(nav).getByRole("link", { name: /^Agents, \d+ agents? guarded$/ })).toBeInTheDocument();
    expect(within(nav).getByRole("link", { name: /^Overview/ })).toHaveAttribute("aria-current", "page");
  });

  it("lands on Findings, the default view", async () => {
    fakeApi(baseRoutes({ "GET findings": page([]), "GET findings/views": { body: { items: [] } } }));
    renderApp("/");
    expect(await screen.findByRole("heading", { level: 1, name: "Findings" })).toBeInTheDocument();
    expect(within(screen.getByRole("navigation", { name: "Main" })).getByRole("link", { name: /^Findings/ })).toHaveAttribute("aria-current", "page");
  });

  it("is accessible in both themes", async () => {
    for (const theme of ["dark", "light"] as const) {
      fakeApi(baseRoutes());
      const r = renderApp("/overview", theme);
      await screen.findByRole("heading", { level: 1, name: "Overview" });
      await screen.findByText("Guard blocked billing-bot from deleting 1,204 rows");
      expect(document.documentElement).toHaveAttribute("data-theme", theme);
      await expectNoAxeViolations();
      r.unmount();
    }
  });

  it("stops every agent with the global kill switch (hold 1 second)", async () => {
    const stopped: KillState = {
      global_engaged: true,
      switches: [{ scope: "global", engaged_at: "2026-12-20T10:01:00Z", engaged_by: { kind: "human", name: "You" }, trigger: "console", stopped_agents: 4 }],
    };
    let state: KillState = killOff;
    const api = fakeApi(
      baseRoutes({
        "GET guard/kill": () => ({ body: state }),
        "GET status": () => ({ body: statusFixture({ kill: state }) }),
        "POST guard/kill": () => {
          state = stopped;
          return { body: { scope: "global", stopped: 4, ms: 380, state: stopped } };
        },
      }),
    );
    renderApp("/overview");
    const button = await screen.findByRole("button", { name: /Stop agents/ });
    fireEvent.keyDown(button, { key: " " });
    await waitFor(() => expect(api.calls.some((c) => c.method === "POST" && c.path === "guard/kill")).toBe(true), { timeout: 3000 });
    const post = api.calls.find((c) => c.method === "POST" && c.path === "guard/kill")!;
    expect(post.body).toEqual({ scope: "global" });
    expect(post.headers["x-kestiro-request"]).toBe("1");
    expect(await screen.findByRole("button", { name: "Stop agents: 4 agents stopped in 0.4 s" })).toBeInTheDocument();
    expect(await screen.findByText("All agents are stopped")).toBeInTheDocument();
  });

  it("has exactly one Stop agents control, in the top bar, not in the rail", async () => {
    fakeApi(baseRoutes());
    renderApp("/findings");
    const header = (await screen.findAllByRole("banner"))[0]!;
    await waitFor(() => expect(within(header).getByRole("button", { name: /^Stop agents/ })).toBeInTheDocument());
    expect(screen.getAllByRole("button", { name: /^Stop agents/ })).toHaveLength(1);
    expect(within(screen.getByRole("navigation", { name: "Main" })).queryByRole("button", { name: /^Stop agents/ })).not.toBeInTheDocument();
  });

  it("holding Ctrl Shift . on the Findings page stops every agent", async () => {
    let state: KillState = killOff;
    const api = fakeApi(
      baseRoutes({
        "GET guard/kill": () => ({ body: state }),
        "GET status": () => ({ body: statusFixture({ kill: state }) }),
        "POST guard/kill": () => {
          state = { global_engaged: true, switches: [{ scope: "global", engaged_at: "2026-12-20T10:01:00Z", engaged_by: { kind: "human", name: "You" }, trigger: "console", stopped_agents: 2 }] };
          return { body: { scope: "global", stopped: 2, ms: 120, state } };
        },
      }),
    );
    renderApp("/findings");
    await waitFor(() => expect(screen.getByRole("button", { name: /^Stop agents/ })).toBeInTheDocument());
    act(() => {
      fireEvent.keyDown(window, { key: ">", code: "Period", ctrlKey: true, shiftKey: true });
    });
    expect(screen.getByRole("button", { name: /^Stop agents/ })).toHaveFocus();
    await waitFor(() => expect(api.calls.some((c) => c.method === "POST" && c.path === "guard/kill")).toBe(true), { timeout: 3000 });
    act(() => {
      fireEvent.keyUp(window, { key: ">", code: "Period", ctrlKey: true, shiftKey: true });
    });
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "guard/kill")).toHaveLength(1);
    expect(await screen.findByRole("button", { name: "Stop agents: 2 agents stopped in 0.1 s" })).toBeInTheDocument();
  });

  it("the command menu's Stop agents opens a dialog with the hold button instead of leaving the page", async () => {
    fakeApi(baseRoutes());
    renderApp("/findings");
    await screen.findAllByRole("banner");
    act(() => {
      fireEvent.keyDown(window, { key: "k", code: "KeyK", ctrlKey: true });
    });
    const palette = await screen.findByRole("dialog", { name: "Command palette" });
    const user = userEvent.setup();
    await user.click(within(palette).getByRole("option", { name: /^Stop agents/ }));
    const dialog = await screen.findByRole("dialog", { name: "Stop every agent?" });
    expect(within(dialog).getByRole("button", { name: "Stop agents" })).toBeInTheDocument();
    expect(within(dialog).getByText("kestiro guard kill --all")).toBeInTheDocument();
    expect(within(dialog).getByRole("link", { name: "Open Stop agents page" })).toHaveAttribute("href", "/stop");
    await expectNoAxeViolations();
  });

  it("Pin this page from the command menu puts the page at the top of the rail", async () => {
    fakeApi(baseRoutes());
    renderApp("/coverage");
    await screen.findByRole("heading", { level: 1, name: "Coverage" });
    act(() => {
      fireEvent.keyDown(window, { key: "k", code: "KeyK", ctrlKey: true });
    });
    const palette = await screen.findByRole("dialog", { name: "Command palette" });
    const user = userEvent.setup();
    await user.click(within(palette).getByRole("option", { name: /^Pin this page/ }));
    const pinned = await screen.findByRole("group", { name: "Pinned" });
    expect(within(pinned).getByRole("link", { name: "Coverage" })).toHaveAttribute("href", "/coverage");
    expect(JSON.parse(window.localStorage.getItem("kestiro.console.pins")!)).toEqual([{ id: "coverage", label: "Coverage", href: "/coverage" }]);
  });

  it("shows the Kestiro is not running screen with the command to start it", async () => {
    fakeApi({ "GET status": "network-error", "GET guard/kill": "network-error", "GET events": "network-error", "GET settings/preferences": "network-error" });
    const { container } = renderApp("/");
    expect(await screen.findByRole("heading", { name: "Kestiro is not running" })).toBeInTheDocument();
    // The link-lost glyph replaces the old picture and follows the real retry countdown.
    expect(container.querySelector("[data-glyph='link-lost']")).not.toBeNull();
    expect(container.querySelector("img")).toBeNull();
    expect(screen.getByTestId("retry-countdown")).toHaveTextContent(/Trying again in \d s|Checking…/);
    expect(screen.getAllByText("kestiro ui").length).toBeGreaterThan(0);
    expect(screen.getByText("kestiro guard kill --all")).toBeInTheDocument();
    expect(screen.queryByRole("navigation", { name: "Main" })).not.toBeInTheDocument();
    await expectNoAxeViolations();
  });

  it("asks for the kestiro ui link when the session is missing", async () => {
    const problem = { status: 401, body: { title: "Sign in needed", status: 401, code: "unauthorized" } };
    fakeApi({ "GET status": problem, "GET guard/kill": problem, "GET events": problem, "GET settings/preferences": problem });
    renderApp("/findings");
    expect(await screen.findByRole("heading", { name: "Open the link from kestiro ui" })).toBeInTheDocument();
    await expectNoAxeViolations();
  });

  it("exchanges the one-time token from the link and removes it from the address bar", async () => {
    window.history.replaceState(null, "", "/auth#token=abcdefghijklmnopqrstuvwxyz012345");
    const api = fakeApi(baseRoutes({ "POST auth/session": { status: 204 } }));
    renderApp("/auth");
    await screen.findByRole("heading", { level: 1, name: "Findings" });
    const post = api.calls.find((c) => c.path === "auth/session")!;
    expect(post.body).toEqual({ token: "abcdefghijklmnopqrstuvwxyz012345" });
    expect(window.location.hash).toBe("");
  });

  it("says when a link was already used", async () => {
    window.history.replaceState(null, "", "/auth#token=used-token-0123456789");
    fakeApi(baseRoutes({ "POST auth/session": { status: 401, body: { title: "Link expired", status: 401, code: "unauthorized" } } }));
    renderApp("/auth");
    expect(await screen.findByText(/That link has expired or was already used/)).toBeInTheDocument();
  });

  it("shows a typographic not-found page with the path asked for and a way back", async () => {
    fakeApi(baseRoutes());
    const { container } = renderApp("/nowhere");
    expect(await screen.findByRole("heading", { name: "Page not found" })).toBeInTheDocument();
    expect(screen.getByTestId("missing-path")).toHaveTextContent("/nowhere");
    expect(screen.getByRole("link", { name: "Go to Findings" })).toHaveAttribute("href", "/findings");
    expect(container.querySelector("main img")).toBeNull();
    await expectNoAxeViolations();
  });

  it("renders a placeholder page honestly, titled after the page, with the terminal command", async () => {
    // Rendered directly: the Findings route now has its real page (features/findings).
    fakeApi(baseRoutes());
    renderWithProviders(<PlaceholderPage id="findings" />);
    expect(await screen.findByRole("heading", { level: 1, name: "Findings" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Findings is not in this build of the console yet" })).toBeInTheDocument();
    expect(screen.getByText("kestiro findings list")).toBeInTheDocument();
  });

  it("opens the command palette with Ctrl K and goes to a page", async () => {
    fakeApi(baseRoutes());
    renderApp("/overview");
    await screen.findByRole("heading", { level: 1, name: "Overview" });
    act(() => {
      fireEvent.keyDown(window, { key: "k", code: "KeyK", ctrlKey: true });
    });
    const dialog = await screen.findByRole("dialog", { name: "Command palette" });
    const input = within(dialog).getByRole("combobox");
    const user = userEvent.setup();
    await user.type(input, "coverage");
    await user.keyboard("{Enter}");
    expect(await screen.findByRole("heading", { level: 1, name: "Coverage" })).toBeInTheDocument();
  });

  it("goes to a page with a g-then-letter shortcut and lists shortcuts with ?", async () => {
    fakeApi(baseRoutes());
    renderApp("/overview");
    await screen.findByRole("heading", { level: 1, name: "Overview" });
    act(() => {
      fireEvent.keyDown(window, { key: "g", code: "KeyG" });
      fireEvent.keyDown(window, { key: "s", code: "KeyS" });
    });
    expect(await screen.findByRole("heading", { level: 1, name: "Settings" })).toBeInTheDocument();
    act(() => {
      fireEvent.keyDown(window, { key: "?", code: "Slash", shiftKey: true });
    });
    const dialog = await screen.findByRole("dialog", { name: "Keyboard shortcuts" });
    expect(within(dialog).getByText("Go to Findings")).toBeInTheDocument();
  });

  it("shows the offline banner when the computer goes offline", async () => {
    fakeApi(baseRoutes());
    renderApp("/overview");
    await screen.findByRole("heading", { level: 1, name: "Overview" });
    Object.defineProperty(navigator, "onLine", { configurable: true, get: () => false });
    act(() => {
      window.dispatchEvent(new Event("offline"));
    });
    expect(await screen.findByText("You are offline")).toBeInTheDocument();
    expect(screen.getByText(/Kestiro runs on this computer/)).toBeInTheDocument();
    Object.defineProperty(navigator, "onLine", { configurable: true, get: () => true });
    act(() => {
      window.dispatchEvent(new Event("online"));
    });
  });

  it("offers a phone-first Stop agents view", async () => {
    fakeApi(baseRoutes());
    renderApp("/stop");
    expect(await screen.findByRole("heading", { level: 1, name: "Stop agents" })).toBeInTheDocument();
    expect(screen.getAllByRole("button", { name: /Stop agents/ }).length).toBeGreaterThanOrEqual(1);
    await expectNoAxeViolations();
  });
});
