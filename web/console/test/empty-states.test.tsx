// Redesign WP2: empty states say the right thing for their state, with no picture and no dashed
// box, and the empty Scans page is the scan launcher itself.
import { beforeAll, describe, expect, it } from "vitest";
import { configure, screen } from "@testing-library/react";
import { expectNoAxeViolations, renderApp, warmPages } from "./render";
import { fakeApi } from "./server";
import { page, statusFixture } from "./fixtures";
import { baseRoutes, planFixture, projectFixture } from "./find-fixtures";

configure({ asyncUtilTimeout: 5000 });
beforeAll(() => warmPages("incidents", "scans", "findings", "fixes", "assets", "reports"), 60_000);

describe("empty states", () => {
  it("Incidents: an icon and a sentence, no picture, no dashed box, and no all-clear claim", async () => {
    fakeApi(baseRoutes({ "GET incidents": page([]) }));
    const { container } = renderApp("/incidents");
    expect(await screen.findByRole("heading", { name: "No incidents" })).toBeInTheDocument();
    expect(container.querySelector("main img")).toBeNull();
    expect(container.querySelector("main .border-dashed")).toBeNull();
    expect(container.querySelector("main [data-glyph='all-clear']")).toBeNull();
  });

  it("Scans: with no scans, the page is the scan launcher itself", async () => {
    fakeApi(
      baseRoutes({
        "GET scans": page([]),
        "GET status": statusFixture({ project: { id: "prj_1", name: "payments-api" } }),
        "GET projects": page([projectFixture]),
        "POST projects/prj_1/scans/plan": { body: planFixture },
      }),
    );
    const { container } = renderApp("/scans");
    expect(await screen.findByRole("heading", { name: "No scans yet" })).toBeInTheDocument();
    expect(await screen.findByRole("button", { name: "Start the scan" })).toBeInTheDocument();
    expect(screen.getByRole("group", { name: "Checks" })).toBeInTheDocument();
    expect(container.querySelector("main img")).toBeNull();
    await expectNoAxeViolations();
  });

  it("Findings: all-clear glyph only after a finished scan with nothing open; filtered and first-run lists have none", async () => {
    fakeApi(baseRoutes({ "GET findings": page([]), "GET findings/views": { items: [] } }));
    const done = renderApp("/findings");
    expect(await screen.findByRole("heading", { name: "No findings" })).toBeInTheDocument();
    expect(done.container.querySelector("main [data-glyph='all-clear']")).not.toBeNull();
    done.unmount();

    fakeApi(baseRoutes({ "GET findings": page([]), "GET findings/views": { items: [] } }));
    const filtered = renderApp("/findings?q=severity%3Acritical");
    expect(await screen.findByRole("heading", { name: "Nothing matches these filters" })).toBeInTheDocument();
    expect(filtered.container.querySelector("main [data-glyph]")).toBeNull();
    filtered.unmount();

    fakeApi(
      baseRoutes({
        "GET findings": page([]),
        "GET findings/views": { items: [] },
        "GET status": statusFixture({ setup: { model_connected: true, agent_hooks_installed: true, first_scan_done: false } }),
      }),
    );
    const first = renderApp("/findings");
    expect(await screen.findByRole("heading", { name: "No scan has run yet" })).toBeInTheDocument();
    expect(first.container.querySelector("main [data-glyph]")).toBeNull();
    expect(first.container.querySelector("main img")).toBeNull();
  });

  it.each([
    ["Fixes", "/fixes", "GET fixes", "No fixes yet"],
    ["Assets", "/assets", "GET assets", "No assets yet"],
    ["Reports", "/reports", "GET reports", "No reports yet"],
  ])("%s: an icon empty state with no picture", async (_name, path, route, heading) => {
    fakeApi(baseRoutes({ [route]: page([]) }));
    const { container } = renderApp(path);
    expect(await screen.findByRole("heading", { name: heading })).toBeInTheDocument();
    expect(container.querySelector("main img")).toBeNull();
    expect(container.querySelector("main [data-glyph]")).toBeNull();
  });
});
