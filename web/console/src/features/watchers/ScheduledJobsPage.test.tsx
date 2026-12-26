import { describe, expect, it } from "vitest";
import { configure, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expectNoAxeViolations, renderApp } from "../../../test/render";
import { fakeApi } from "../../../test/server";
import { baseRoutes } from "../../../test/find-fixtures";
import { page } from "../../../test/fixtures";
import type { Job } from "./api";

configure({ asyncUtilTimeout: 5000 });

// Test values for the fake API only; the page never invents data.
const job: Job = {
  id: "sj_1",
  name: "Nightly look",
  prompt: "Look for new problems.",
  project_id: "prj_1",
  skills: [],
  extensions: [],
  schedule: { cron: "0 7 * * *", timezone: "UTC" },
  triggers: [{ kind: "guard_hold" }],
  max_level: 2,
  budget: { per_run_usd: 0.5, per_day_usd: 1, per_month_usd: 5 },
  guard_policy_id: "local",
  paths: [],
  asset_ids: ["ast_1"],
  memory: false,
  caps: { pull_requests: 3, rules: 5, rows: 1000, failures: 3 },
  send_result: false,
  uses_model: "openai:gpt-test",
  state: "active",
  running: false,
  fingerprint: "sha256:a",
  reviewed: true,
  reviewed_by: "ana",
  reviewed_at: "2026-12-24T10:00:00Z",
  spent_today_usd: 0,
  spent_month_usd: 0,
  created_at: "2026-12-24T09:00:00Z",
};
const system = { id: "ast_1", kind: "domain", value: "shop.example.com", env: "lab", status: "verified", created_at: "2026-12-24T09:00:00Z" };

function routes(j: Job, over: Record<string, unknown> = {}) {
  return baseRoutes({
    "GET scheduled-jobs/sj_1": { body: j },
    "GET scheduled-jobs/sj_1/runs": page([]),
    "GET scheduled-jobs/policies": { items: [] },
    "GET scheduled-jobs/presets": { items: [] },
    "GET projects": page([{ id: "prj_1", name: "shop", path: "/work/shop" }]),
    "GET skills": page([]),
    "GET extensions": page([]),
    "GET assets": page([system]),
    "POST scheduled-jobs/sj_1/pause": { body: { ...j, state: "paused", running: false } },
    ...over,
  });
}

describe("UIP-060: a scheduled job has its own stop", () => {
  it.each(["dark", "light"] as const)("stops the run in progress and pauses the job (%s)", async (theme) => {
    const api = fakeApi(routes({ ...job, running: true }));
    renderApp("/scheduled-jobs/sj_1", theme);
    await userEvent.click(await screen.findByRole("button", { name: "Stop and pause" }));
    await waitFor(() => expect(api.calls.some((c) => c.method === "POST" && c.path === "scheduled-jobs/sj_1/pause")).toBe(true));
    expect(await screen.findByText("Its run in progress was stopped.")).toBeInTheDocument();
    await expectNoAxeViolations();
  });

  it("offers the stop for a run that was started by hand on a paused job", async () => {
    fakeApi(routes({ ...job, state: "paused", running: true }));
    renderApp("/scheduled-jobs/sj_1");
    expect(await screen.findByRole("button", { name: "Stop and pause" })).toBeInTheDocument();
  });
});

describe("AUT-008: a job reaches only the systems a person chose", () => {
  it("shows the systems by name and keeps an edit from asking for a review it does not need", async () => {
    const api = fakeApi(routes(job, { "PATCH scheduled-jobs/sj_1": { body: job } }));
    renderApp("/scheduled-jobs/sj_1");
    expect(await screen.findByText("shop.example.com")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Edit" }));
    const sheet = await screen.findByRole("dialog");
    expect(await within(sheet).findByRole("checkbox", { name: /shop\.example\.com/ })).toBeChecked();
    await userEvent.click(within(sheet).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(api.calls.some((c) => c.method === "PATCH")).toBe(true));
    const body = api.calls.find((c) => c.method === "PATCH")!.body as Record<string, unknown>;
    expect(body.asset_ids).toEqual(["ast_1"]);
    expect(body).not.toHaveProperty("environment");
  });
});
