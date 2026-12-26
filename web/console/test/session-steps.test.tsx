import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import type { SessionSteps } from "../src/api";
import { changedSoFar } from "../src/features/agents/SessionSteps";
import { protectRoutes } from "./protect.fixtures";
import { expectNoAxeViolations, renderApp } from "./render";
import { fakeApi } from "./server";

const stepsFixture: SessionSteps = {
  session_id: "ses_91",
  replayable: true,
  notes: ["Changes in crm are not shown. The database could not be opened."],
  steps: [
    { seq: 1, ts: "2026-12-20T09:40:30Z", kind: "answer", model: "test:model", answer: "I will read the file first.", latency_ms: 0, cost_usd: 0.01, changes: [] },
    {
      seq: 2,
      ts: "2026-12-20T09:41:00Z",
      kind: "action",
      tool: "file.write",
      decision: "allowed",
      args_redacted: { path: "app.py" },
      result_redacted: { ok: true },
      latency_ms: 3,
      changes: [{ kind: "file", name: "app.py", action: "changed", before: "limit = 10\nretries = 1\n", after: "limit = 100\nretries = 1\n", line: 7 }],
    },
    {
      seq: 3,
      ts: "2026-12-20T09:50:00Z",
      kind: "action",
      tool: "sql.query",
      decision: "approved",
      approval_id: "apr_1",
      latency_ms: 40,
      changes: [
        { kind: "row", name: "orders", key: "id 3", action: "deleted", before: "status: pending\ntotal_cents: 900\n", source: "shop" },
        { kind: "file", name: "app.py", action: "changed", before: "retries = 1\n", after: "retries = 3\n", line: 8 },
      ],
    },
  ],
};

const routes = (over = {}) => protectRoutes({ "GET guard/sessions/ses_91/steps": stepsFixture, ...over });

async function openSteps() {
  renderApp("/agents/sessions/ses_91");
  await userEvent.click(await screen.findByRole("tab", { name: "Step by step" }));
  return screen.findByRole("slider", { name: "Step" });
}

describe("REQ GRD-009 step through a recorded session", () => {
  it("moves through the steps and shows what each one changed, and everything changed so far", async () => {
    const api = fakeApi(routes());
    const slider = await openSteps();
    expect(slider).toHaveAttribute("aria-valuetext", "Step 1 of 3, AI answer");
    expect(screen.getByLabelText("What the AI answered")).toHaveTextContent("I will read the file first.");
    expect(screen.getByText("Nothing yet.")).toBeInTheDocument();
    expect(screen.getByText("Changes in crm are not shown. The database could not be opened.")).toBeInTheDocument();

    await userEvent.click(screen.getByRole("button", { name: "Next" }));
    let changes = screen.getByRole("list", { name: "What this step changed" });
    expect(changes).toHaveTextContent("app.py");
    expect(changes).toHaveTextContent("limit = 100");

    await userEvent.keyboard("{ArrowRight}");
    changes = screen.getByRole("list", { name: "What this step changed" });
    expect(changes).toHaveTextContent("orders id 3");
    expect(changes).toHaveTextContent("in shop");
    expect(changes).toHaveTextContent("total_cents: 900");
    expect(screen.getByRole("link", { name: "See the approval" })).toHaveAttribute("href", "/approvals/apr_1");
    expect(screen.getByRole("button", { name: "Next" })).toHaveAttribute("aria-disabled", "true");

    const soFar = screen.getByRole("list", { name: "Changed up to this step" });
    expect(within(soFar).getAllByRole("listitem")).toHaveLength(2);
    await userEvent.click(within(soFar).getByRole("button", { name: "step 2" }));
    expect(slider).toHaveAttribute("aria-valuetext", "Step 2 of 3, file.write");
    // Reading a recording never acts.
    expect(api.calls.filter((c) => c.method !== "GET" && c.path.startsWith("guard/"))).toEqual([]);
  });

  it("keeps a thing that was created and changed later as created", () => {
    const step = (action: "created" | "changed" | "deleted") => ({ ...stepsFixture.steps[1]!, changes: [{ kind: "file" as const, name: "a.txt", action }] });
    expect(changedSoFar([step("created"), step("changed")], 1)).toMatchObject([{ change: { action: "created" }, steps: [0, 1] }]);
    expect(changedSoFar([step("created"), step("deleted")], 1)[0]!.change.action).toBe("deleted");
    expect(changedSoFar([step("created"), step("deleted")], 0)[0]!.change.action).toBe("created");
  });

  it("has no replay from the recording when there are no AI answers, and says when there is nothing", async () => {
    fakeApi(routes({ "GET guard/sessions/ses_91/steps": { ...stepsFixture, replayable: false, steps: [] } }));
    renderApp("/agents/sessions/ses_91");
    await userEvent.click(await screen.findByRole("tab", { name: "Step by step" }));
    expect(await screen.findByText("No steps recorded")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Run again from the recording" })).toBeNull();
  });

  it("is accessible in both themes", async () => {
    for (const theme of ["dark", "light"] as const) {
      fakeApi(routes());
      const r = renderApp("/agents/sessions/ses_91", theme);
      await userEvent.click(await screen.findByRole("tab", { name: "Step by step" }));
      await screen.findByRole("slider", { name: "Step" });
      await userEvent.click(screen.getByRole("button", { name: "Next" }));
      await expectNoAxeViolations();
      r.unmount();
    }
  });
});

describe("REQ INT-010 run again from the recorded AI answers", () => {
  it("says the same actions came out", async () => {
    const api = fakeApi(routes({ "POST guard/sessions/ses_91/repeat": { thread_id: "ses_91", same: true, ai_answers: 2, calls: [], recorded_calls: 5, differences: [] } }));
    await openSteps();
    await userEvent.click(screen.getByRole("button", { name: "Run again from the recording" }));
    expect(await screen.findByText("The run came out the same: 5 actions from 2 recorded AI answers. No AI model was asked and nothing ran.")).toBeInTheDocument();
    await waitFor(() => expect(api.calls.some((c) => c.method === "POST" && c.path === "guard/sessions/ses_91/repeat")).toBe(true));
  });

  it("lists what came out differently", async () => {
    fakeApi(
      routes({
        "POST guard/sessions/ses_91/repeat": {
          thread_id: "ses_91",
          same: false,
          ai_answers: 2,
          calls: [],
          recorded_calls: 1,
          differences: [{ no: 1, recorded: { tool: "scan", args: { kinds: ["code"] }, decision: "allowed", state: "done" } }],
        },
      }),
    );
    await openSteps();
    await userEvent.click(screen.getByRole("button", { name: "Run again from the recording" }));
    expect(await screen.findByRole("list", { name: "What came out differently" })).toHaveTextContent('Action 1: recorded scan {"kinds":["code"]}, now nothing');
  });
});
