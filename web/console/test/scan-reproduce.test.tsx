import { beforeAll, describe, expect, it } from "vitest";
import { configure, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expectNoAxeViolations, renderApp, warmPages } from "./render";
import { fakeApi } from "./server";
import { page, statusFixture } from "./fixtures";
import { baseRoutes, planFixture, projectFixture, scanFixture } from "./find-fixtures";
import type { ScanVerification } from "../src/api";

configure({ asyncUtilTimeout: 5000 });
beforeAll(() => warmPages("scans"), 60_000);

const kst = (n: number) => ({ id: `KST-${n}`, uid: `fnd_${n}` });
const routes = (over: Record<string, unknown> = {}) =>
  baseRoutes({
    "GET status": statusFixture({ project: { id: "prj_1", name: "payments-api" } }),
    "GET projects": page([projectFixture]),
    "POST projects/prj_1/scans/plan": { body: planFixture },
    ...over,
  });
const finished = (verification?: ScanVerification) => ({ body: scanFixture({ status: "done", progress_pct: 100, finished_at: "2026-12-20T10:10:00Z", verification }) });
const section = () => screen.findByRole("region", { name: "Serious findings, reproduced" });

describe("reproducing a scan's serious findings", () => {
  it("is on for a new scan and can be switched off", async () => {
    const api = fakeApi(routes({ "POST projects/prj_1/scans": { status: 202, body: scanFixture({ status: "queued" }) }, "GET scans/scn_1": { body: scanFixture() } }));
    renderApp("/scans/new");
    const box = await screen.findByRole("checkbox", { name: /^Reproduce the serious findings/ });
    expect(box).toBeChecked();
    const user = userEvent.setup();
    await user.click(box);
    await user.click(screen.getByRole("button", { name: "Start the scan" }));
    await waitFor(() => expect(api.calls.find((c) => c.path === "projects/prj_1/scans")?.body).toMatchObject({ verify: false }));
  });

  it("shows how far it is and which finding it is on", async () => {
    fakeApi(routes({ "GET scans/scn_1": { body: scanFixture({ verification: { status: "running", total: 4, done: 1, confirmed: 1, current: kst(12) } }) } }));
    renderApp("/scans/scn_1");
    const s = await section();
    expect(within(s).getByText("1 of 4 tried, 1 confirmed")).toBeInTheDocument();
    expect(within(s).getByRole("progressbar", { name: "Reproducing findings" })).toHaveAttribute("aria-valuenow", "25");
    expect(within(s).getByRole("link", { name: "KST-12" })).toHaveAttribute("href", "/findings/fnd_12");
    expect(within(s).queryByRole("button", { name: "Continue" })).not.toBeInTheDocument();
  });

  it("shows the checks as done while it reproduces, and says what canceling does then", async () => {
    let state = scanFixture({ progress_pct: undefined, verification: { status: "running", total: 4, done: 1, confirmed: 1, current: kst(12) } });
    fakeApi(
      routes({
        "GET scans/scn_1": () => ({ body: state }),
        "POST scans/scn_1/cancel": () => {
          state = scanFixture({ status: "cancelled", stop_reason: "cancelled", progress_pct: 100, verification: { status: "stopped", total: 4, done: 1, confirmed: 1, left: [kst(13)], stop_reason: "interrupted" } });
          return { body: state };
        },
      }),
    );
    renderApp("/scans/scn_1");
    await section();
    expect(screen.getByRole("progressbar", { name: "Scan progress" })).toHaveAttribute("aria-valuenow", "100");
    expect(screen.queryByText("Getting ready")).not.toBeInTheDocument();
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "Cancel the scan" }));
    const dialog = await screen.findByRole("alertdialog");
    expect(dialog).toHaveTextContent("what is already confirmed stays confirmed");
    expect(dialog).not.toHaveTextContent("the file it is reading");
    await user.click(within(dialog).getByRole("button", { name: "Cancel the scan" }));
    expect(await screen.findByText("Canceled the scan")).toBeInTheDocument();
    expect(await screen.findByRole("button", { name: "New scan" })).toBeInTheDocument();
    expect(screen.queryByText(/^Scan finished/)).not.toBeInTheDocument();
  });

  it("says what is missing and continues", async () => {
    const stopped: ScanVerification = { status: "stopped", total: 2, done: 0, confirmed: 0, left: [kst(1), kst(2)], live_check: [kst(3)], stop_reason: "no_isolation", detail: "engine words that people should not see" };
    const api = fakeApi(routes({ "GET scans/scn_1": finished(stopped), "POST scans/scn_1/verify": { status: 202, body: scanFixture({ status: "running", verification: { status: "waiting", total: 0, done: 0, confirmed: 0 } }) } }));
    renderApp("/scans/scn_1");
    const s = await section();
    expect(within(s).getByText("Docker is not running")).toBeInTheDocument();
    expect(within(s).getByText(/2 findings left/)).toBeInTheDocument();
    expect(within(s).getByText("kestiro verify KST-3 --live")).toBeInTheDocument();
    expect(within(s).queryByText(/engine words/)).not.toBeInTheDocument();
    await userEvent.setup().click(within(s).getByRole("button", { name: "Continue" }));
    await waitFor(() => expect(api.calls.some((c) => c.path === "scans/scn_1/verify")).toBe(true));
  });

  it("has a next step for every reason it can stop", async () => {
    for (const [reason, title] of [
      ["no_model", "No AI model is connected"],
      ["budget", "The budget is used up"],
      ["time", "It took longer than half an hour"],
      ["limit", "Kestiro tries the most serious ones first"],
      ["interrupted", "It was interrupted"],
      ["errors", "Some findings could not be tried"],
      ["stop_agents", "Stop agents ended it"],
    ] as const) {
      fakeApi(routes({ "GET scans/scn_1": finished({ status: "stopped", total: 1, done: 0, confirmed: 0, left: [kst(1)], stop_reason: reason }) }));
      const r = renderApp("/scans/scn_1");
      const s = await section();
      expect(within(s).getByText(title)).toBeInTheDocument();
      expect(within(s).getByRole("button", { name: "Continue" })).toBeEnabled();
      r.unmount();
    }
  });

  it("never says that an unproven finding is safe", async () => {
    fakeApi(routes({ "GET scans/scn_1": finished({ status: "done", total: 3, done: 3, confirmed: 1 }) }));
    renderApp("/scans/scn_1");
    const s = await section();
    expect(within(s).getByText("3 of 3 tried, 1 confirmed")).toBeInTheDocument();
    expect(within(s).getByText(/keep their label and stay open/)).toBeInTheDocument();
  });

  it("offers it for a scan that skipped it, and stays quiet when there is nothing serious", async () => {
    fakeApi(routes({ "GET scans/scn_1": finished(undefined) }));
    const r = renderApp("/scans/scn_1");
    expect(within(await section()).getByRole("button", { name: "Reproduce them now" })).toBeInTheDocument();
    r.unmount();
    fakeApi(routes({ "GET scans/scn_1": { body: scanFixture({ status: "done", counts: { critical: 0, high: 0, medium: 3, low: 0, info: 0 } }) } }));
    renderApp("/scans/scn_1");
    await screen.findByRole("progressbar", { name: "Scan progress" });
    expect(screen.queryByRole("region", { name: "Serious findings, reproduced" })).not.toBeInTheDocument();
  });

  for (const theme of ["dark", "light"] as const) {
    it(`has no accessibility violations (${theme})`, async () => {
      for (const v of [
        { status: "running", total: 4, done: 1, confirmed: 1, current: kst(12) },
        { status: "stopped", total: 2, done: 0, confirmed: 0, left: [kst(1)], live_check: [kst(3)], stop_reason: "no_model" },
      ] as ScanVerification[]) {
        fakeApi(routes({ "GET scans/scn_1": { body: scanFixture({ status: v.status === "running" ? "running" : "done", verification: v }) } }));
        const r = renderApp("/scans/scn_1", theme);
        await section();
        await expectNoAxeViolations();
        r.unmount();
      }
    });
  }
});
