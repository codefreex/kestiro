import { describe, expect, it } from "vitest";
import { screen, within } from "@testing-library/react";
import { expectNoAxeViolations, renderApp } from "./render";
import { fakeApi } from "./server";
import { eventsFixture, killOff, page, prefsFixture, statusFixture } from "./fixtures";
import { activityItems, nextSteps } from "../src/features/overview/OverviewPage";

function routes(over: Record<string, unknown> = {}) {
  return { "GET status": statusFixture(), "GET guard/kill": killOff, "GET events": page(eventsFixture), "GET settings/preferences": prefsFixture, ...over };
}

describe("overview", () => {
  it("shows the status bar from the API, in words", async () => {
    fakeApi(routes());
    renderApp("/overview");
    const bar = await screen.findByRole("region", { name: "Status bar" });
    const tile = (label: string) => within(bar).getByText(label).closest("a")!;
    // The model by its name, without the provider id in front.
    expect(tile("Model")).toHaveTextContent("claude-opus-5-5");
    expect(tile("Model")).not.toHaveTextContent("anthropic:");
    // Where proofs run, in plain words: no "sandbox" or "microVM" on screen.
    expect(tile("Proof runs")).toHaveTextContent("Ready");
    expect(tile("Proof runs")).toHaveTextContent("In a separate virtual machine, away from your system");
    expect(bar).not.toHaveTextContent(/sandbox|micro ?vm/i);
    expect(tile("Automation level")).toHaveTextContent("Ask first");
    expect(tile("Automation level")).toHaveTextContent("Staging: Act and tell me · Lab: Fully automatic");
    expect(tile("Agents guarded")).toHaveTextContent("3 of 4");
    expect(tile("Open confirmed findings")).toHaveTextContent("5");
    expect(tile("Open confirmed findings")).toHaveTextContent("2 critical");
    expect(tile("Pending approvals")).toHaveTextContent("1");
    expect(tile("Pending approvals")).toHaveAttribute("href", "/approvals");
  });

  it("words the next approval timeout for the future and for one that already ran out", async () => {
    const soon = new Date(Date.now() + 14 * 60_000).toISOString();
    fakeApi(routes({ "GET status": statusFixture({ approvals: { pending: 1, next_expires_at: soon } }) }));
    renderApp("/overview");
    const bar = await screen.findByRole("region", { name: "Status bar" });
    expect(within(bar).getByText("Pending approvals").closest("a")!).toHaveTextContent(/If nobody decides, the next one is denied in 1[34] minutes\./);
  });

  it("never says an approval will be denied in the past", async () => {
    const past = new Date(Date.now() - 6 * 3600_000).toISOString();
    fakeApi(routes({ "GET status": statusFixture({ approvals: { pending: 1, next_expires_at: past } }) }));
    renderApp("/overview");
    const bar = await screen.findByRole("region", { name: "Status bar" });
    const tile = within(bar).getByText("Pending approvals").closest("a")!;
    expect(tile).toHaveTextContent("The next one ran out of time and is being denied.");
    expect(tile).not.toHaveTextContent(/ago/);
  });

  it("shows recent activity with links to what it is about", async () => {
    fakeApi(routes());
    renderApp("/overview");
    const link = await screen.findByRole("link", { name: "Guard blocked billing-bot from deleting 1,204 rows" });
    expect(link).toHaveAttribute("href", "/agents/sessions/ses_91");
    // Scans and Guard's checks are the server's own events: its title, the count from the payload, a link to the subject.
    const list = screen.getByRole("list", { name: "Recent activity" });
    const scan = within(list).getByRole("link", { name: "Finished scanning payments-api" });
    expect(scan).toHaveAttribute("href", "/scans/scn_7");
    expect(scan.closest("p")).toHaveTextContent("Finished scanning payments-api: 5 findings, 3 new");
    const checked = within(list).getByRole("link", { name: "Guard checked and allowed 12 actions from claude-code" });
    expect(checked).toHaveAttribute("href", "/agents/sessions/ses_12");
    expect(checked.closest("p")).toHaveTextContent("2 actions would have been blocked in enforce mode");
    expect(within(list).getAllByRole("listitem")).toHaveLength(3);
  });

  it("builds activity rows only from recorded events, newest first, with payload notes", () => {
    const items = activityItems([...eventsFixture].reverse());
    expect(items.map((e) => e.kind)).toEqual(["guard.blocked", "scan.finished", "guard.checked"]);
    expect(items[1]!.note).toBe("5 findings, 3 new");
    expect(items[2]!.note).toBe("2 actions would have been blocked in enforce mode");
    // A scan from the console reports findings without new_findings; a check with nothing to block adds nothing.
    const [scan, checked] = activityItems([
      { ...eventsFixture[1]!, payload: { findings: 1 } },
      { ...eventsFixture[2]!, ts: "2026-12-20T09:00:00Z", payload: { allowed: 3, approved: 0, would_block: 0, from_seq: 1, through_seq: 3 } },
    ]);
    expect(scan!.note).toBe("1 finding");
    expect(checked!.note).toBeUndefined();
    expect(activityItems(eventsFixture, 1)).toHaveLength(1);
  });

  it("shows first-run next steps with copyable commands only for what is not done", async () => {
    // A first run: no agent has gone through Guard yet.
    fakeApi(routes({ "GET status": statusFixture({ guard: { agents_guarded: 0, agents_total: 0, hooks_installed: false }, setup: { model_connected: true, agent_hooks_installed: false, first_scan_done: false } }) }));
    renderApp("/overview");
    const section = await screen.findByRole("region", { name: "Get started" });
    expect(within(section).getByText("1 of 3 done")).toBeInTheDocument();
    expect(section.querySelector("[data-progress='1/3']")).not.toBeNull();
    expect(section.querySelector("img")).toBeNull();
    expect(within(section).queryByText("kestiro models connect anthropic")).not.toBeInTheDocument();
    expect(within(section).getByText("kestiro guard hooks install")).toBeInTheDocument();
    expect(within(section).getByText("kestiro scan .")).toBeInTheDocument();
    expect(within(section).getAllByRole("button", { name: /Copy/ }).length).toBe(2);
  });

  it("counts agent hooks as done when agents already go through Guard", async () => {
    fakeApi(routes({ "GET status": statusFixture({ setup: { model_connected: true, agent_hooks_installed: false, first_scan_done: false } }) }));
    renderApp("/overview");
    const section = await screen.findByRole("region", { name: "Get started" });
    expect(within(section).getByText("2 of 3 done")).toBeInTheDocument();
    expect(within(section).queryByText("kestiro guard hooks install")).not.toBeInTheDocument();
  });

  it("hides next steps once everything is set up", async () => {
    fakeApi(routes());
    renderApp("/overview");
    await screen.findByRole("region", { name: "Status bar" });
    expect(screen.queryByRole("region", { name: "Get started" })).not.toBeInTheDocument();
  });

  it("says plainly when there is no activity, and never invents rows", async () => {
    fakeApi(routes({ "GET events": page([]) }));
    const { container } = renderApp("/overview");
    expect(await screen.findByRole("heading", { name: "No activity yet" })).toBeInTheDocument();
    expect(screen.queryByRole("list", { name: "Recent activity" })).not.toBeInTheDocument();
    expect(container.querySelector("[data-glyph='listening']")).not.toBeNull();
    expect(container.querySelector("main img")).toBeNull();
  });

  it("shows an error with a retry when activity fails, and a no-permission state on 403", async () => {
    fakeApi(routes({ "GET events": { status: 500, body: { title: "The event store is busy", status: 500, request_id: "req_1" } } }));
    const r = renderApp("/overview");
    expect(await screen.findByText("Could not load recent activity")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Try again" })).toBeInTheDocument();
    expect(screen.getByText("Request req_1")).toBeInTheDocument();
    r.unmount();
    fakeApi(routes({ "GET events": { status: 403, body: { title: "Forbidden", status: 403, code: "forbidden" } } }));
    renderApp("/overview");
    expect(await screen.findByRole("heading", { name: "You do not have access to activity" })).toBeInTheDocument();
  });

  it("is accessible in both themes, first run included", async () => {
    for (const theme of ["dark", "light"] as const) {
      fakeApi(routes({ "GET status": statusFixture({ setup: { model_connected: false, agent_hooks_installed: false, first_scan_done: false }, model: { connected: false, reason: "No model key is stored yet." } }) }));
      const r = renderApp("/overview", theme);
      await screen.findByRole("region", { name: "Get started" });
      await screen.findByText("Guard blocked billing-bot from deleting 1,204 rows");
      await expectNoAxeViolations();
      r.unmount();
    }
  });

  it("builds the three steps in order", () => {
    expect(nextSteps(statusFixture()).map((s) => s.title)).toEqual(["Connect a model", "Install agent hooks", "Run a scan"]);
  });
});
