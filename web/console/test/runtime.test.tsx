import { describe, expect, it, vi } from "vitest";
import { configure, act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expectNoAxeViolations, renderApp } from "./render";
import { fakeApi } from "./server";
import { eventsFixture, page } from "./fixtures";
import { blockRulesFixture, blockedEvent, protectRoutes } from "./protect.fixtures";
import { sound } from "../src/lib/sound";
import { isBlockEvent, matchesFilters } from "../src/features/runtime/RuntimePage";
import type { RuntimeEvent } from "../src/api/types";

// Pages are lazy chunks; the first render of a file can take over a second when every file runs at once.
configure({ asyncUtilTimeout: 5000 });

/** Stands in for the browser's EventSource so tests can push live events through the shell's one stream. */
class FakeES {
  static instances: FakeES[] = [];
  readyState = 0;
  onopen: (() => void) | null = null;
  onmessage: ((m: MessageEvent<string>) => void) | null = null;
  onerror: (() => void) | null = null;
  constructor(public url: string) {
    FakeES.instances.push(this);
    queueMicrotask(() => {
      this.readyState = 1;
      this.onopen?.();
    });
  }
  close() {
    this.readyState = 2;
  }
  emit(e: RuntimeEvent) {
    this.onmessage?.({ data: JSON.stringify(e), lastEventId: e.id } as MessageEvent<string>);
  }
}

function withStream() {
  FakeES.instances = [];
  vi.stubGlobal("EventSource", FakeES);
  return async (e: RuntimeEvent) => {
    await waitFor(() => expect(FakeES.instances.length).toBeGreaterThan(0));
    act(() => FakeES.instances[FakeES.instances.length - 1]!.emit(e));
  };
}

describe("runtime monitoring", () => {
  it("lists events with source, who and when, and links to what they are about", async () => {
    fakeApi(protectRoutes());
    renderApp("/runtime");
    expect(await screen.findByRole("heading", { level: 1, name: "Runtime monitoring" })).toBeInTheDocument();
    const list = await screen.findByRole("list", { name: "Events" });
    expect(within(list).getByRole("link", { name: "Guard blocked billing-bot from deleting 1,204 rows" })).toHaveAttribute("href", "/agents/sessions/ses_91");
    expect(list).toHaveTextContent("Guard · billing-bot");
    expect(list).toHaveTextContent("High");
  });

  it("shows what Guard checked and let through as one row per batch, with the server's words", async () => {
    fakeApi(protectRoutes());
    renderApp("/runtime");
    const list = await screen.findByRole("list", { name: "Events" });
    const checked = within(list).getByRole("link", { name: "Guard checked and allowed 12 actions from claude-code" });
    expect(checked).toHaveAttribute("href", "/agents/sessions/ses_12");
    const row = checked.closest("li")!;
    expect(row).toHaveTextContent("11 allowed, 1 approved by a person. 2 actions would have been blocked in enforce mode");
    expect(row).toHaveTextContent("Guard · claude-code");
    // A batch Guard let through is never a block.
    expect(isBlockEvent(eventsFixture[2]!)).toBe(false);
    expect(within(list).getByRole("link", { name: "Finished scanning payments-api" })).toHaveAttribute("href", "/scans/scn_7");
  });

  it("sends the filters to GET /events", async () => {
    const api = fakeApi(protectRoutes());
    renderApp("/runtime");
    await screen.findByRole("list", { name: "Events" });
    await userEvent.click(screen.getByRole("combobox", { name: "Source" }));
    await userEvent.click(await screen.findByRole("option", { name: "Guard" }));
    await userEvent.click(screen.getByRole("combobox", { name: "Who" }));
    await userEvent.click(await screen.findByRole("option", { name: "Agents" }));
    await waitFor(() => expect(api.calls.some((c) => c.path === "events" && c.query.get("source") === "guard" && c.query.get("actor") === "agent" && !!c.query.get("since"))).toBe(true));
  });

  it("pauses: the list stays still and counts what arrives; resume shows it", async () => {
    let events = eventsFixture;
    fakeApi(protectRoutes({ "GET events": () => ({ body: page(events) }) }));
    const emit = withStream();
    renderApp("/runtime");
    await screen.findByRole("list", { name: "Events" });
    await userEvent.click(screen.getByRole("button", { name: "Pause live events" }));
    events = [blockedEvent, ...eventsFixture];
    await emit(blockedEvent);
    expect(await screen.findByText("1 new event while paused")).toBeInTheDocument();
    expect(screen.queryByText(blockedEvent.title)).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Resume live events" }));
    expect(await screen.findByText(blockedEvent.title)).toBeInTheDocument();
  });

  it("plays the blocked sound once when Guard blocks a call while you watch (sound on)", async () => {
    fakeApi(protectRoutes());
    sound.setEnabled(true);
    sound.unlock();
    const play = vi.spyOn(sound, "play");
    const emit = withStream();
    renderApp("/runtime");
    await screen.findByRole("list", { name: "Events" });
    await emit(blockedEvent);
    expect(play).toHaveBeenCalledWith("blocked", blockedEvent.id);
  });

  it("lists temporary block rules and ends one with a reason", async () => {
    const api = fakeApi(protectRoutes({ "POST runtime/block-rules/br_1/remove": { body: { ...blockRulesFixture[0], state: "removed" } } }));
    renderApp("/runtime");
    const rules = await screen.findByRole("list", { name: "Active block rules" });
    expect(rules).toHaveTextContent("Block refunds above $500 from billing-bot");
    expect(rules).toHaveTextContent("Agent action");
    expect(rules).toHaveTextContent("payments.refund amount > 500");
    expect(rules).toHaveTextContent("4 blocked in 24 h");
    expect(within(rules).getByRole("link", { name: "KST-12 · Refund amount not checked" })).toHaveAttribute("href", "/findings/f_12");
    await userEvent.click(within(rules).getByRole("button", { name: "End this rule" }));
    const dialog = await screen.findByRole("dialog", { name: /End “Block refunds above \$500 from billing-bot”\?/ });
    await userEvent.type(within(dialog).getByRole("textbox"), "Fix shipped in v1.4.3");
    await userEvent.click(within(dialog).getByRole("button", { name: "End the rule" }));
    await waitFor(() => expect(api.calls.find((c) => c.path === "runtime/block-rules/br_1/remove")?.body).toEqual({ reason: "Fix shipped in v1.4.3" }));
  });

  it("shows empty states for no events and no rules", async () => {
    fakeApi(protectRoutes({ "GET events": page([]), "GET runtime/block-rules": { items: [] } }));
    const { container } = renderApp("/runtime");
    expect(await screen.findByRole("heading", { name: "No events in the last 24 hours" })).toBeInTheDocument();
    expect(container.querySelector("main img")).toBeNull();
    // Listening glyph: still here, because the test stream never connects.
    expect(container.querySelector("main [data-glyph='listening']")).toHaveAttribute("data-playing", "false");
    expect(await screen.findByRole("heading", { name: "No temporary block rules are active" })).toBeInTheDocument();
  });

  it("matches live events against the filters like the server does", () => {
    const e = blockedEvent;
    expect(matchesFilters(e, {})).toBe(true);
    expect(matchesFilters(e, { source: ["scan"] })).toBe(false);
    expect(matchesFilters(e, { actor: "human" })).toBe(false);
    expect(matchesFilters(e, { since: new Date(Date.parse(e.ts) + 60_000).toISOString() })).toBe(false);
    expect(matchesFilters(e, { since: new Date(Date.parse(e.ts) - 60_000).toISOString() })).toBe(true);
    expect(isBlockEvent(e)).toBe(true);
    expect(isBlockEvent({ ...e, kind: "scan.finished" })).toBe(false);
  });

  it("is accessible in both themes, paused included", async () => {
    for (const theme of ["dark", "light"] as const) {
      fakeApi(protectRoutes());
      const r = renderApp("/runtime", theme);
      await screen.findByRole("list", { name: "Events" });
      await screen.findByRole("list", { name: "Active block rules" });
      await expectNoAxeViolations();
      await userEvent.click(screen.getByRole("button", { name: "Pause live events" }));
      await screen.findByText("Live events are paused");
      await expectNoAxeViolations();
      r.unmount();
    }
  });
});
