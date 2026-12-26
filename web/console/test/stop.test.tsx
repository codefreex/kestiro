import { describe, expect, it } from "vitest";
import { configure, fireEvent, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expectNoAxeViolations, renderApp } from "./render";
import { fakeApi } from "./server";
import { page, statusFixture } from "./fixtures";
import { agentsFixture, protectRoutes } from "./protect.fixtures";
import type { KillState } from "../src/api/types";

// Pages are lazy chunks; the first render of a file can take over a second when every file runs at once.
configure({ asyncUtilTimeout: 5000 });

const teamStopped: KillState = {
  global_engaged: false,
  switches: [{ scope: "team", target: "payments", target_label: "payments", engaged_at: "2026-12-20T10:01:00Z", engaged_by: { kind: "human", name: "Priya" }, trigger: "slack", reason: "Refund storm", stopped_agents: 3 }],
};

describe("stop agents", () => {
  it("offers the big stop for every agent, a scoped stop, past stops and the terminal command", async () => {
    fakeApi(protectRoutes());
    renderApp("/stop");
    expect(await screen.findByRole("heading", { level: 1, name: "Stop agents" })).toBeInTheDocument();
    const every = screen.getByRole("region", { name: "Every agent" });
    expect(within(every).getByRole("button", { name: /Stop agents/ })).toBeInTheDocument();
    expect(screen.getByRole("region", { name: "One team or one agent" })).toBeInTheDocument();
    const past = await screen.findByRole("list", { name: "Past stops" });
    expect(past).toHaveTextContent("Agent billing-bot");
    expect(past).toHaveTextContent("Stopped by Priya from a phone");
    expect(past).toHaveTextContent("1 agent in 0.2 s");
    expect(past).toHaveTextContent("Why: “Refund loop”");
    expect(past).toHaveTextContent("Resumed by Sam");
    expect(past).toHaveTextContent("“Loop fixed in v1.4.2”");
    expect(screen.getByText("kestiro guard kill --all")).toBeInTheDocument();
  });

  it("stops one chosen agent with scope agent", async () => {
    let state: KillState = { global_engaged: false, switches: [] };
    const api = fakeApi(
      protectRoutes({
        "GET guard/kill": () => ({ body: state }),
        "POST guard/kill": (c: { body: unknown }) => {
          state = { global_engaged: false, switches: [{ scope: "agent", target: "agt_coder", engaged_at: "2026-12-20T10:02:00Z", engaged_by: { kind: "human", name: "You" }, stopped_agents: 1 }] };
          return { body: { ...(c.body as object), stopped: 1, ms: 90, state } };
        },
      }),
    );
    renderApp("/stop");
    const scoped = await screen.findByRole("region", { name: "One team or one agent" });
    await userEvent.click(await within(scoped).findByRole("combobox", { name: "Agent to stop" }));
    await userEvent.click(await screen.findByRole("option", { name: /claude-code on laptop/ }));
    const hold = await within(scoped).findByRole("button", { name: /Stop claude-code on laptop/ });
    fireEvent.keyDown(hold, { key: "Enter" });
    await waitFor(() => expect(api.calls.find((c) => c.method === "POST" && c.path === "guard/kill")?.body).toEqual({ scope: "agent", target: "agt_coder" }), { timeout: 3000 });
  });

  it("lists what is stopped now and resumes it only with a reason", async () => {
    let state = teamStopped;
    const api = fakeApi(
      protectRoutes({
        "GET guard/kill": () => ({ body: state }),
        "GET status": () => ({ body: statusFixture({ kill: state }) }),
        "POST guard/resume": () => {
          state = { global_engaged: false, switches: [] };
          return { body: state };
        },
      }),
    );
    renderApp("/stop");
    const now = await screen.findByRole("region", { name: "Stopped now" });
    expect(now).toHaveTextContent("Team payments");
    expect(now).toHaveTextContent("3 agents stopped by Priya from Slack");
    expect(now).toHaveTextContent("“Refund storm”");
    await userEvent.click(within(now).getByRole("button", { name: "Resume" }));
    const dialog = await screen.findByRole("dialog", { name: "Resume team payments?" });
    const confirm = within(dialog).getByRole("button", { name: "Resume" });
    expect(confirm).toHaveAttribute("aria-disabled", "true");
    await userEvent.type(within(dialog).getByRole("textbox"), "ok");
    expect(confirm).toHaveAttribute("aria-disabled", "true");
    await userEvent.type(within(dialog).getByRole("textbox"), " now");
    await userEvent.click(confirm);
    await waitFor(() => expect(api.calls.find((c) => c.path === "guard/resume")?.body).toEqual({ scope: "team", target: "payments", reason: "ok now" }));
    await waitFor(() => expect(screen.queryByRole("region", { name: "Stopped now" })).not.toBeInTheDocument());
  });

  it("says when nobody has stopped anything yet, and when no agent has a team", async () => {
    fakeApi(protectRoutes({ "GET guard/kill/history": page([]), "GET guard/agents": page(agentsFixture.map((a) => ({ ...a, team: undefined }))) }));
    renderApp("/stop");
    expect(await screen.findByRole("heading", { name: "No stops yet" })).toBeInTheDocument();
    expect(await screen.findByText("No agent has a team yet, so stopping by team is not available.")).not.toBeNull();
  });

  it("is accessible in both themes, with something stopped", async () => {
    for (const theme of ["dark", "light"] as const) {
      fakeApi(protectRoutes({ "GET guard/kill": teamStopped }));
      const r = renderApp("/stop", theme);
      await screen.findByRole("region", { name: "Stopped now" });
      await screen.findByRole("list", { name: "Past stops" });
      await expectNoAxeViolations();
      r.unmount();
    }
  });
});
