import { describe, expect, it } from "vitest";
import { configure, fireEvent, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expectNoAxeViolations, renderApp } from "./render";
import { fakeApi } from "./server";
import { page } from "./fixtures";
import { agentsFixture, callsFixture, lintBad, policyFixture, protectRoutes, recoveryFixture, sessionDetailFixture } from "./protect.fixtures";
import type { KillState } from "../src/api/types";

// Pages are lazy chunks; the first render of a file can take over a second when every file runs at once.
configure({ asyncUtilTimeout: 5000 });

describe("agents", () => {
  it("lists agents with status, mode and today's calls, and opens one", async () => {
    fakeApi(protectRoutes());
    renderApp("/agents");
    const table = await screen.findByRole("grid", { name: "Agents" });
    const row = within(table).getByRole("link", { name: "billing-bot" }).closest("tr")!;
    expect(row).toHaveTextContent("Live");
    expect(row).toHaveTextContent("Enforce");
    expect(row).toHaveTextContent("1,204");
    expect(row).toHaveTextContent("$3.21");
    expect(within(table).getByRole("link", { name: "claude-code on laptop" }).closest("tr")).toHaveTextContent("Monitor");
    expect(within(table).getByRole("link", { name: "billing-bot" })).toHaveAttribute("href", "/agents/agt_billing");
    expect(screen.getByRole("navigation", { name: "Agents sections" })).toBeInTheDocument();
  });

  it("filters by name with the q parameter", async () => {
    const api = fakeApi(protectRoutes());
    renderApp("/agents");
    await screen.findByRole("grid", { name: "Agents" });
    await userEvent.type(screen.getByLabelText("Search agents"), "billing");
    await waitFor(() => expect(api.calls.some((c) => c.path === "guard/agents" && c.query.get("q") === "billing")).toBe(true), { timeout: 3000 });
  });

  it("shows the empty state with the agent icon, no picture, and the hooks command", async () => {
    fakeApi(protectRoutes({ "GET guard/agents": page([]) }));
    const { container } = renderApp("/agents");
    expect(await screen.findByRole("heading", { name: "No agents yet" })).toBeInTheDocument();
    expect(container.querySelector("main img")).toBeNull();
    expect(container.querySelector("main [data-glyph]")).toBeNull();
    expect(screen.getByText(/Connect an agent by installing the agent hooks/)).toBeInTheDocument();
    expect(screen.getByText("kestiro guard hooks install")).toBeInTheDocument();
  });

  it("switches an agent's mode only with a reason (PATCH /guard/agents/{id})", async () => {
    const api = fakeApi(protectRoutes({ "PATCH guard/agents/agt_billing": { body: { ...agentsFixture[0], mode: "monitor" } } }));
    renderApp("/agents/agt_billing");
    expect(await screen.findByRole("heading", { level: 1, name: "billing-bot" })).toBeInTheDocument();
    await userEvent.click(screen.getByRole("radio", { name: /Monitor/ }));
    const dialog = await screen.findByRole("dialog", { name: "Switch billing-bot to monitor?" });
    expect(within(dialog).getByText(/Guard blocks nothing for this agent/)).toBeInTheDocument();
    const confirm = within(dialog).getByRole("button", { name: "Switch to monitor" });
    expect(confirm).toHaveAttribute("aria-disabled", "true");
    await userEvent.type(within(dialog).getByLabelText(/Reason/), "Debugging a false alarm");
    await userEvent.click(confirm);
    await waitFor(() => expect(api.calls.find((c) => c.method === "PATCH")?.body).toEqual({ mode: "monitor", reason: "Debugging a false alarm" }));
  });

  it("says a coding agent runs on built-in rules, and never links to or warns about a policy", async () => {
    // Even if a policy exists and is not signed, a coding agent has no policy_id and is not held to it.
    const api = fakeApi(protectRoutes({ "GET guard/agents/agt_coder": { body: agentsFixture[1] } }));
    renderApp("/agents/agt_coder");
    expect(await screen.findByRole("heading", { level: 1, name: "claude-code on laptop" })).toBeInTheDocument();
    const details = screen.getByRole("region", { name: "Details" });
    expect(details).toHaveTextContent("Built-in rules for coding agents");
    expect(details).not.toHaveTextContent("The global policy");
    expect(screen.queryByRole("link", { name: /policy/i })).not.toBeInTheDocument();
    expect(screen.queryByText(/not signed/)).not.toBeInTheDocument();
    // The mode shown is the server's.
    expect(screen.getByRole("radio", { name: /Monitor/ })).toBeChecked();
    expect(api.calls.some((c) => c.path.startsWith("guard/policies/"))).toBe(false);
  });

  it("still links an agent with a policy to it and warns while it is not signed", async () => {
    fakeApi(protectRoutes());
    renderApp("/agents/agt_billing");
    const details = await screen.findByRole("region", { name: "Details" });
    expect(within(details).getByRole("link", { name: "Version 4" })).toHaveAttribute("href", "/agents/policies/pol_billing");
    expect(await screen.findByRole("link", { name: "Review and sign the policy" })).toBeInTheDocument();
  });

  it("stops one agent (hold) and resumes it with a reason", async () => {
    const on: KillState = { global_engaged: false, switches: [{ scope: "agent", target: "agt_billing", target_label: "billing-bot", engaged_at: "2026-12-20T10:01:00Z", engaged_by: { kind: "human", name: "You" }, stopped_agents: 1 }] };
    let state: KillState = { global_engaged: false, switches: [] };
    const api = fakeApi(
      protectRoutes({
        "GET guard/kill": () => ({ body: state }),
        "POST guard/kill": () => {
          state = on;
          return { body: { scope: "agent", target: "agt_billing", stopped: 1, ms: 120, state: on } };
        },
        "POST guard/resume": () => {
          state = { global_engaged: false, switches: [] };
          return { body: state };
        },
      }),
    );
    renderApp("/agents/agt_billing");
    const hold = await screen.findByRole("button", { name: /Stop billing-bot/ });
    fireEvent.keyDown(hold, { key: " " });
    await waitFor(() => expect(api.calls.find((c) => c.method === "POST" && c.path === "guard/kill")?.body).toEqual({ scope: "agent", target: "agt_billing" }), { timeout: 3000 });
    expect(await screen.findByText("1 agent stopped in 0.1 s")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Resume" }));
    const dialog = await screen.findByRole("dialog", { name: "Resume billing-bot?" });
    await userEvent.type(within(dialog).getByRole("textbox"), "Loop fixed");
    await userEvent.click(within(dialog).getByRole("button", { name: /Resume/ }));
    await waitFor(() => expect(api.calls.find((c) => c.path === "guard/resume")?.body).toEqual({ scope: "agent", target: "agt_billing", reason: "Loop fixed" }));
  });

  it("is accessible in both themes (list and one agent)", async () => {
    for (const theme of ["dark", "light"] as const) {
      fakeApi(protectRoutes());
      let r = renderApp("/agents", theme);
      await screen.findByRole("grid", { name: "Agents" });
      await expectNoAxeViolations();
      r.unmount();
      fakeApi(protectRoutes());
      r = renderApp("/agents/agt_billing", theme);
      await screen.findByRole("heading", { level: 1, name: "billing-bot" });
      await screen.findByRole("list", { name: "Sessions of billing-bot" });
      await expectNoAxeViolations();
      r.unmount();
    }
  });
});

describe("agent sessions", () => {
  it("lists sessions and opens the recorded calls with decision, rule, latency and redacted arguments", async () => {
    fakeApi(protectRoutes());
    renderApp("/agents/sessions/ses_91");
    expect(await screen.findByRole("heading", { level: 1, name: "Session of billing-bot" })).toBeInTheDocument();
    expect(screen.getByText("Record intact · 3 entries")).toBeInTheDocument();
    const calls = await screen.findByRole("list", { name: "Recorded calls" });
    const items = within(calls).getAllByRole("listitem");
    expect(items).toHaveLength(3);
    expect(items[1]).toHaveTextContent("db.delete_rows");
    expect(items[1]).toHaveTextContent("Blocked by policy");
    expect(items[1]).toHaveTextContent("no-bulk-delete");
    expect(items[1]).toHaveTextContent("4 ms");
    expect(items[1]).toHaveTextContent("Deleting more than 100 rows needs a person.");
    expect(items[1]).toHaveTextContent("[redacted]");
    expect(items[2]).toHaveTextContent("Approved by a person");
    expect(within(items[2]!).getByRole("link", { name: "the approval" })).toHaveAttribute("href", "/approvals/apr_1");
  });

  it("filters calls by decision", async () => {
    const api = fakeApi(protectRoutes());
    renderApp("/agents/sessions/ses_91");
    await screen.findByRole("list", { name: "Recorded calls" });
    await userEvent.click(screen.getByRole("combobox", { name: "Decision" }));
    await userEvent.click(await screen.findByRole("option", { name: "Blocked by policy" }));
    await waitFor(() => expect(api.calls.some((c) => c.path === "guard/sessions/ses_91/calls" && c.query.get("decision") === "denied")).toBe(true));
  });

  it("warns plainly when the record was changed", async () => {
    fakeApi(protectRoutes({ "GET guard/sessions/ses_91": { ...sessionDetailFixture, chain: { result: "broken", checked_calls: 3, head_hash: "x", broken_at_seq: 2, reasons: ["Call 2 does not match call 1."] } } }));
    renderApp("/agents/sessions/ses_91");
    expect(await screen.findByText("Record changed at call 2")).toBeInTheDocument();
    expect(screen.getByText("Call 2 does not match call 1.")).toBeInTheDocument();
  });

  it("runs a safety replay and shows what would change", async () => {
    const api = fakeApi(
      protectRoutes({
        "POST guard/sessions/ses_91/replay": { session_id: "ses_91", policy_version: 5, calls: 3, summary: { would_allow: 1, would_deny: 2, would_hold: 0 }, changed: [{ seq: 1, tool: "orders.list", recorded: "allowed", replayed: "denied", rule_id: "read-limit" }] },
      }),
    );
    renderApp("/agents/sessions/ses_91");
    await userEvent.click(await screen.findByRole("button", { name: "Replay under the current policy" }));
    const panel = await screen.findByRole("region", { name: "Safety replay" });
    expect(within(panel).getByRole("status")).toHaveTextContent("Re-decided 3 recorded calls under policy version 5. No tool was called.");
    expect(within(panel).getByRole("list", { name: "Calls that would be decided differently" })).toHaveTextContent("orders.list");
    expect(api.calls.find((c) => c.path === "guard/sessions/ses_91/replay")?.body).toEqual({});
  });

  it("starts a recovery from a session that changed data", async () => {
    const api = fakeApi(protectRoutes({ "POST recoveries": { body: recoveryFixture } }));
    renderApp("/agents/sessions/ses_91");
    await userEvent.click(await screen.findByRole("button", { name: "Undo this session" }));
    await waitFor(() => expect(api.calls.find((c) => c.method === "POST" && c.path === "recoveries")?.body).toEqual({ session_ids: ["ses_91"] }));
    expect(await screen.findByRole("heading", { level: 1, name: "Recovery of 1 agent session" })).toBeInTheDocument();
  });

  it("is accessible in both themes (list and detail)", async () => {
    for (const theme of ["dark", "light"] as const) {
      fakeApi(protectRoutes());
      let r = renderApp("/agents/sessions", theme);
      await screen.findByRole("grid", { name: "Sessions" });
      await expectNoAxeViolations();
      r.unmount();
      fakeApi(protectRoutes());
      r = renderApp("/agents/sessions/ses_91", theme);
      await screen.findByRole("list", { name: "Recorded calls" });
      await expectNoAxeViolations();
      r.unmount();
    }
  });

  it("has the calls fixture in sequence order", () => {
    expect(callsFixture.map((c) => c.seq)).toEqual([1, 2, 3]);
  });
});

describe("policies", () => {
  it("lists policies with their signature and the mode they really run in", async () => {
    fakeApi(protectRoutes());
    renderApp("/agents/policies");
    const table = await screen.findByRole("grid", { name: "Policies" });
    const row = within(table).getByRole("link", { name: "Agent billing-bot" }).closest("tr")!;
    expect(row).toHaveTextContent("Not signed");
    expect(row).toHaveTextContent("Monitor");
    expect(row).toHaveTextContent("asks for enforce");
  });

  it("checks the YAML with the server's linter and jumps to the line of a problem", async () => {
    const api = fakeApi(protectRoutes({ "POST guard/policies/lint": lintBad }));
    renderApp("/agents/policies/pol_billing");
    const problems = await screen.findByRole("list", { name: "Problems in the policy" });
    expect(problems).toHaveTextContent("Unknown decision “maybe”. Use allow, deny or ask.");
    expect(screen.getByText("1 error · 1 rule")).toBeInTheDocument();
    expect(api.calls.find((c) => c.path === "guard/policies/lint")?.body).toEqual({ yaml: policyFixture.yaml });
    const editor = screen.getByLabelText("Policy YAML") as HTMLTextAreaElement;
    await userEvent.click(within(problems).getByRole("button", { name: "Line 6" }));
    expect(document.activeElement).toBe(editor);
    expect(editor.selectionStart).toBe(policyFixture.yaml.split("\n").slice(0, 5).join("\n").length + 1 + 12);
    // Errors block saving and signing.
    expect(screen.getByRole("button", { name: "Sign version 4" })).toHaveAttribute("aria-disabled", "true");
  });

  it("saves a new version against the version it was based on", async () => {
    const api = fakeApi(protectRoutes({ "PUT guard/policies/pol_billing": { ...policyFixture, version: 5 } }));
    renderApp("/agents/policies/pol_billing");
    const editor = (await screen.findByLabelText("Policy YAML")) as HTMLTextAreaElement;
    await screen.findByText("No errors · 1 rule");
    fireEvent.change(editor, { target: { value: `${policyFixture.yaml}  - id: extra\n` } });
    await waitFor(() => expect(screen.getByRole("button", { name: "Save as version 5" })).not.toHaveAttribute("aria-disabled"), { timeout: 3000 });
    await userEvent.click(screen.getByRole("button", { name: "Save as version 5" }));
    const dialog = await screen.findByRole("dialog", { name: "Save as version 5?" });
    await userEvent.type(within(dialog).getByLabelText(/What changed/), "Extra rule");
    await userEvent.click(within(dialog).getByRole("button", { name: "Save version 5" }));
    await waitFor(() => expect(api.calls.find((c) => c.method === "PUT")?.body).toEqual({ yaml: `${policyFixture.yaml}  - id: extra\n`, base_version: 4, reason: "Extra rule" }));
  });

  it("signs the reviewed version (POST /guard/policies/{id}/sign)", async () => {
    const api = fakeApi(protectRoutes({ "POST guard/policies/pol_billing/sign": { ...policyFixture, signed: true, signed_by: "You", effective_mode: "enforce" } }));
    renderApp("/agents/policies/pol_billing");
    expect(await screen.findByText("Not signed, so it runs in monitor mode only")).toBeInTheDocument();
    await screen.findByText("No errors · 1 rule");
    await userEvent.click(screen.getByRole("button", { name: "Sign version 4" }));
    const dialog = await screen.findByRole("alertdialog", { name: /Sign version 4/ });
    await userEvent.click(within(dialog).getByRole("button", { name: "Sign version 4" }));
    await waitFor(() => expect(api.calls.find((c) => c.path === "guard/policies/pol_billing/sign")?.body).toEqual({ version: 4 }));
  });

  it("is accessible in both themes (list and editor)", async () => {
    for (const theme of ["dark", "light"] as const) {
      fakeApi(protectRoutes({ "POST guard/policies/lint": lintBad }));
      let r = renderApp("/agents/policies", theme);
      await screen.findByRole("grid", { name: "Policies" });
      await expectNoAxeViolations();
      r.unmount();
      fakeApi(protectRoutes({ "POST guard/policies/lint": lintBad }));
      r = renderApp("/agents/policies/pol_billing", theme);
      await screen.findByRole("list", { name: "Problems in the policy" });
      await expectNoAxeViolations();
      r.unmount();
    }
  });
});
