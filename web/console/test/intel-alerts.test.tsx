import { beforeAll, describe, expect, it } from "vitest";
import { configure, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expectNoAxeViolations, renderApp, warmPages } from "./render";
import { fakeApi } from "./server";
import { baseRoutes } from "./find-fixtures";

// Pages load lazily and the suite runs in parallel: allow 5 s for the first render.
configure({ asyncUtilTimeout: 5000 });
beforeAll(() => warmPages("coverage"), 60_000);

const p0Alert = {
  id: "alr_1",
  priority: "P0",
  priority_text: "Act now (exploited in the wild)",
  project: "/repo/payments-api",
  advisory: "GHSA-29mw-wpgm-hmr9",
  ecosystem: "npm",
  package: "lodash",
  version: "4.17.20",
  title: "lodash 4.17.20: prototype pollution (GHSA-29mw-wpgm-hmr9)",
  reason: "On the CISA known exploited list, so raised to Act now.",
  signal_at: "2026-12-23T10:00:00Z",
  created_at: "2026-12-23T10:00:00Z",
  acknowledged: false,
};

describe("coverage early warning", () => {
  const routes = (over: Record<string, unknown> = {}) =>
    baseRoutes({
      "GET coverage/intel/alerts": { items: [p0Alert] },
      ...over,
    });

  it("lists an advisory with its customer priority words, package and that it is a lead", async () => {
    fakeApi(routes());
    renderApp("/coverage?tab=advisories");
    const list = await screen.findByRole("list", { name: "Advisories" });
    const row = within(list).getByRole("listitem");
    expect(within(row).getByText("Act now (exploited in the wild)")).toBeInTheDocument();
    expect(within(row).getByText("Lead")).toBeInTheDocument();
    expect(within(row).getByText("lodash 4.17.20 (npm)")).toBeInTheDocument();
    expect(within(row).getByText("GHSA-29mw-wpgm-hmr9")).toBeInTheDocument();
    // An auto-opened advisory is never shown as verified.
    expect(within(row).queryByText(/verified/i)).not.toBeInTheDocument();
  });

  it("marks an advisory as seen", async () => {
    const api = fakeApi(routes({ "POST coverage/intel/alerts/alr_1/ack": { status: 204 } }));
    renderApp("/coverage?tab=advisories");
    const row = within(await screen.findByRole("list", { name: "Advisories" })).getByRole("listitem");
    const user = userEvent.setup();
    await user.click(within(row).getByRole("button", { name: "Mark as seen" }));
    await waitFor(() => expect(api.calls.some((c) => c.method === "POST" && c.path === "coverage/intel/alerts/alr_1/ack")).toBe(true));
  });

  it("says what fills the page when there are no advisories", async () => {
    fakeApi(routes({ "GET coverage/intel/alerts": { items: [] } }));
    renderApp("/coverage?tab=advisories");
    expect(await screen.findByRole("heading", { name: "No advisories yet" })).toBeInTheDocument();
    expect(screen.getByText("kestiro coverage intel watch")).toBeInTheDocument();
  });

  for (const theme of ["dark", "light"] as const) {
    it(`the advisories list has no accessibility violations (${theme})`, async () => {
      fakeApi(routes());
      renderApp("/coverage?tab=advisories", theme);
      await screen.findByRole("list", { name: "Advisories" });
      await expectNoAxeViolations();
    });
  }
});
