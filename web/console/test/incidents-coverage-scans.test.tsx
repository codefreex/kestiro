import { beforeAll, describe, expect, it } from "vitest";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { configure } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expectNoAxeViolations, renderApp, warmPages } from "./render";
import { fakeApi, type Call } from "./server";
import { page, statusFixture } from "./fixtures";
import {
  baseRoutes,
  coverageFixture,
  deadlinesFixture,
  incidentFixture,
  planFixture,
  playbooksFixture,
  projectFixture,
  scanFixture,
  timelineFixture,
} from "./find-fixtures";
import { remainingWords } from "../src/features/incidents/IncidentsPage";

// Pages load lazily and the suite runs in parallel: allow 5 s for the first render.
configure({ asyncUtilTimeout: 5000 });
// Load the lazy page modules once, so the first test does not time out on the import.
beforeAll(() => warmPages("incidents", "coverage", "scans"), 60_000);

describe("incidents", () => {
  const routes = (over: Record<string, unknown> = {}) =>
    baseRoutes({
      "GET incidents": page([incidentFixture]),
      "GET incidents/inc_1": { body: incidentFixture },
      "GET incidents/inc_1/deadlines": { items: deadlinesFixture },
      "GET incidents/inc_1/timeline": page(timelineFixture),
      ...over,
    });

  it("words a countdown plainly", () => {
    expect(remainingWords(2 * 86_400 + 4 * 3600 + 30)).toBe("2 days 4 hours");
    expect(remainingWords(3600 + 12 * 60)).toBe("1 hour 12 minutes");
    expect(remainingWords(45)).toBe("45 seconds");
    expect(remainingWords(1500 * 86_400)).toBe("1,500 days");
  });

  it("lists incidents with severity and status in words", async () => {
    fakeApi(routes());
    renderApp("/incidents");
    const table = await screen.findByRole("grid", { name: "Incidents" });
    expect(within(table).getByText("Agent deleted customer orders")).toBeInTheDocument();
    expect(within(table).getByText("Contained")).toBeInTheDocument();
    expect(within(table).getByText(/left$/)).toBeInTheDocument();
  });

  it("shows deadlines with countdowns, the timeline and the draft notice a person files", async () => {
    const api = fakeApi(
      routes({
        "GET incidents/inc_1/deadlines/dl_1/draft": { text: "# Draft: GDPR: notify the supervisory authority\n\n> Draft for review. Kestiro does not send this." },
        "POST incidents/inc_1/deadlines/dl_1/filed": { body: { ...deadlinesFixture[0], status: "filed", reference: "DPA-2026-881" } },
      }),
    );
    renderApp("/incidents/inc_1");
    const list = await screen.findByRole("list", { name: "Deadlines" });
    expect(within(list).getByText("GDPR: notify the supervisory authority")).toBeInTheDocument();
    expect(within(list).getByText(/GDPR Art\. 33 · To: The supervisory authority/)).toBeInTheDocument();
    expect(within(list).getByText(/left$/)).toBeInTheDocument();
    expect(within(list).getByText(/^Overdue by/)).toBeInTheDocument();
    expect(within(list).getByText("Missed")).toBeInTheDocument();
    expect(screen.getByRole("list", { name: "Timeline" })).toHaveTextContent("All agents stopped");
    expect(screen.getByText("$12,500.00")).toBeInTheDocument();

    const user = userEvent.setup();
    await user.click(within(list).getAllByRole("button", { name: "Read the draft notice" })[0]!);
    const dialog = await screen.findByRole("dialog", { name: "Draft: GDPR: notify the supervisory authority" });
    expect(await within(dialog).findByText(/Kestiro does not send this\./, { selector: "span" })).toBeInTheDocument();
    await user.click(within(dialog).getAllByRole("button", { name: "Close" }).at(-1)!);

    await user.click(within(list).getAllByRole("button", { name: "Record that it was filed" })[0]!);
    const filed = await screen.findByRole("dialog", { name: "Record that the notice was filed" });
    await user.click(within(filed).getByRole("button", { name: "Record the filing" }));
    expect(within(filed).getByText(/Enter the receipt or case number/)).toBeInTheDocument();
    await user.type(within(filed).getByRole("textbox", { name: "Receipt or case number" }), "DPA-2026-881");
    await user.type(within(filed).getByRole("textbox", { name: /Filed by/ }), "Priya Shah");
    await user.click(within(filed).getByRole("button", { name: "Record the filing" }));
    await waitFor(() => expect(api.calls.some((c) => c.path === "incidents/inc_1/deadlines/dl_1/filed")).toBe(true));
    expect(api.calls.find((c) => c.path === "incidents/inc_1/deadlines/dl_1/filed")!.body).toEqual({ reference: "DPA-2026-881", by: "Priya Shah" });
  });

  it("says what fills the page when there are no incidents", async () => {
    fakeApi(routes({ "GET incidents": page([]) }));
    renderApp("/incidents");
    expect(await screen.findByRole("heading", { name: "No incidents" })).toBeInTheDocument();
  });

  for (const theme of ["dark", "light"] as const) {
    it(`list and detail have no accessibility violations (${theme})`, async () => {
      fakeApi(routes());
      const r = renderApp("/incidents", theme);
      await screen.findByRole("grid", { name: "Incidents" });
      await expectNoAxeViolations();
      r.unmount();
      renderApp("/incidents/inc_1", theme);
      await screen.findByRole("list", { name: "Deadlines" });
      await screen.findByRole("list", { name: "Timeline" });
      await expectNoAxeViolations();
    });
  }
});

describe("coverage", () => {
  const routes = (over: Record<string, unknown> = {}) =>
    baseRoutes({
      "GET coverage": coverageFixture,
      "GET coverage/playbooks": { items: playbooksFixture },
      "GET coverage/controls": page([{ id: "ctl_1", domain: "code_supply_chain", name: "Branch protection", vendor: "GitHub", state: "protected", health: "healthy" }]),
      ...over,
    });

  it("lists the twelve areas with the four status words and how to cover gaps", async () => {
    fakeApi(routes());
    renderApp("/coverage");
    const list = await screen.findByRole("list", { name: "Protection areas" });
    expect(within(list).getAllByRole("listitem")).toHaveLength(12);
    for (const w of ["Protected", "Kestiro can act", "Monitored only", "Not covered"]) expect(within(list).getAllByText(w).length).toBe(3);
    expect(within(list).getByText("kestiro coverage connect ai_agents")).toBeInTheDocument();
  });

  // Guard as the server reports it: the area's state already counts it, and its control row says what it does.
  const guardLayer = { id: "ai_agents-guard", domain: "ai_agents", name: "Guard", vendor: "kestiro", kind: "kestiro", state: "can_act", health: "healthy", detail: "Guard checks every action of 3 agents and can block one or hold it for you." };
  const withGuard = {
    "GET coverage": {
      ...coverageFixture,
      domains: coverageFixture.domains.map((d) => (d.key === "ai_agents" ? { ...d, state: "can_act", controls: 1, how_to_cover: undefined } : d)),
      summary: { protected: 3, can_act: 4, monitored: 3, not_covered: 2 },
    },
    "GET coverage/controls": page([guardLayer, { id: "ctl_1", domain: "code_supply_chain", name: "Branch protection", vendor: "GitHub", state: "protected", health: "healthy" }]),
  };

  it("shows the area state and summary exactly as the server reports them, with Kestiro's own layer in its words", async () => {
    fakeApi(routes(withGuard));
    renderApp("/coverage");
    const list = await screen.findByRole("list", { name: "Protection areas" });
    const row = within(list).getByRole("link", { name: "AI agents" }).closest("li")!;
    expect(within(row).getByText("Kestiro can act")).toBeInTheDocument();
    expect(await within(row).findByTestId("own-layer")).toHaveTextContent("Guard checks every action of 3 agents");
    expect(within(row).queryByText("Not covered")).not.toBeInTheDocument();
    // The summary is the server's, not recounted here.
    const summary = screen.getByRole("list", { name: "Summary" });
    expect(within(summary).getByText("Kestiro can act").closest("li")).toHaveTextContent("4");
    // Only Kestiro's layers add a sentence; another vendor's control does not.
    expect(within(list).getAllByTestId("own-layer")).toHaveLength(1);
  });

  it("does not raise an area because something Kestiro runs looks like it covers it", async () => {
    // The status says agents go through Guard, but the server says AI agents are not covered: the page says so.
    fakeApi(routes());
    renderApp("/coverage");
    const list = await screen.findByRole("list", { name: "Protection areas" });
    const row = within(list).getByRole("link", { name: "AI agents" }).closest("li")!;
    expect(within(row).getByText("Not covered")).toBeInTheDocument();
    expect(within(row).queryByTestId("own-layer")).not.toBeInTheDocument();
  });

  it("marks Kestiro's own layers in an area's controls and shows what they do", async () => {
    fakeApi(routes(withGuard));
    renderApp("/coverage/ai_agents");
    const layer = await screen.findByTestId("kestiro-layer");
    expect(layer).toHaveTextContent("Guard");
    expect(layer).toHaveTextContent("Kestiro");
    expect(layer).toHaveTextContent("Guard checks every action of 3 agents and can block one or hold it for you.");
    expect(layer).toHaveTextContent("Running now, not named in controls.yaml");
  });

  it("opens an area with its controls", async () => {
    const api = fakeApi(routes());
    renderApp("/coverage/code_supply_chain");
    expect(await screen.findByRole("heading", { level: 1, name: "Code and supply chain" })).toBeInTheDocument();
    expect(await screen.findByText("Branch protection (GitHub)")).toBeInTheDocument();
    expect(api.calls.find((c) => c.path === "coverage/controls")!.query.get("domain")).toBe("code_supply_chain");
  });

  it("runs a Safety replay of a playbook and follows the job", async () => {
    const api = fakeApi(
      routes({
        "POST coverage/playbooks/pb_1/simulate": { status: 202, body: { id: "job_9", kind: "simulate_playbook", status: "queued", created_at: "2026-12-20T10:00:00Z" } },
        "GET jobs/job_9": { body: { id: "job_9", kind: "simulate_playbook", status: "done", created_at: "2026-12-20T10:00:00Z" } },
      }),
    );
    renderApp("/coverage?tab=playbooks");
    const card = await screen.findByRole("article", { name: "Stop an agent that deletes in bulk" });
    expect(within(card).getAllByText("Ask first")).toHaveLength(2);
    expect(within(card).getByText(/5,400 events replayed/)).toBeInTheDocument();
    fireEvent.click(within(card).getByRole("button", { name: "Safety replay" }));
    await waitFor(() => expect(api.calls.some((c) => c.path === "coverage/playbooks/pb_1/simulate")).toBe(true));
    expect(await screen.findByText("Finished the Safety replay of Stop an agent that deletes in bulk", undefined, { timeout: 5000 })).toBeInTheDocument();
  });

  for (const theme of ["dark", "light"] as const) {
    it(`areas, playbooks and an area have no accessibility violations (${theme})`, async () => {
      fakeApi(routes());
      const r = renderApp("/coverage", theme);
      await screen.findByRole("list", { name: "Protection areas" });
      await expectNoAxeViolations();
      r.unmount();
      const r2 = renderApp("/coverage?tab=playbooks", theme);
      await screen.findByRole("article", { name: "Stop an agent that deletes in bulk" });
      await expectNoAxeViolations();
      r2.unmount();
      renderApp("/coverage/code_supply_chain", theme);
      await screen.findByText("Branch protection (GitHub)");
      await expectNoAxeViolations();
    });
  }
});

describe("scans", () => {
  const routes = (over: Record<string, unknown> = {}) =>
    baseRoutes({
      "GET status": statusFixture({ project: { id: "prj_1", name: "payments-api" } }),
      "GET projects": page([projectFixture]),
      "POST projects/prj_1/scans/plan": { body: planFixture },
      "GET scans": page([scanFixture({ status: "done", progress_pct: 100 })]),
      "GET scans/scn_1": { body: scanFixture() },
      ...over,
    });

  it("is in the Find and fix navigation", async () => {
    fakeApi(routes());
    renderApp("/scans");
    const nav = await screen.findByRole("navigation", { name: "Main" });
    expect(within(nav).getAllByRole("link", { name: /Scans/ }).length).toBeGreaterThan(0);
  });

  // Regression: a scan from `kestiro scan` listed kinds this console did not know (frontend, cms) and
  // the whole page crashed with "Cannot read properties of undefined (reading 'label')".
  it("lists a scan whose checks include a kind it does not know, without breaking", async () => {
    const kinds = ["code", "secrets", "deps", "config", "ci", "ai", "mcp", "frontend"] as unknown as ReturnType<typeof scanFixture>["kinds"];
    const odd = ["code", "wasm"] as unknown as ReturnType<typeof scanFixture>["kinds"];
    fakeApi(
      routes({
        "GET scans": page([
          scanFixture({ status: "done", progress_pct: 100, kinds }),
          scanFixture({ id: "scn_2", status: "done", progress_pct: 100, kinds: odd }),
        ]),
      }),
    );
    renderApp("/scans");
    expect(await screen.findByText("Every check")).toBeInTheDocument();
    expect(screen.getByText("Code, wasm")).toBeInTheDocument();
    expect(screen.queryByText("This page could not load")).not.toBeInTheDocument();
  });

  it("plans the cost before starting, then starts with the chosen checks and budget", async () => {
    const api = fakeApi(routes({ "POST projects/prj_1/scans": { status: 202, body: scanFixture({ status: "queued", progress_pct: 0 }) } }));
    renderApp("/scans/new");
    const plan = await screen.findByRole("list", { name: "Cost per check" }, { timeout: 3000 });
    expect(within(plan).getByText("About $0.90")).toBeInTheDocument();
    expect(within(plan).getByText("Free, no AI use")).toBeInTheDocument();
    expect(screen.getByText("$0.60 to $1.20")).toBeInTheDocument();
    expect(screen.getByText("Fits the budget")).toBeInTheDocument();

    const user = userEvent.setup();
    for (const k of ["Configuration", "CI pipelines", "AI and prompts", "MCP servers", "Dependencies"]) await user.click(screen.getByRole("checkbox", { name: new RegExp(`^${k}`) }));
    await user.type(screen.getByRole("textbox", { name: /Most this scan may spend/ }), "1.5");
    await waitFor(() => {
      const last = api.calls.filter((c: Call) => c.path === "projects/prj_1/scans/plan").at(-1)!;
      expect(last.body).toEqual({ kinds: ["code", "secrets"], budget_usd: 1.5 });
    });
    await user.click(screen.getByRole("button", { name: "Start the scan" }));
    await waitFor(() => expect(api.calls.some((c) => c.path === "projects/prj_1/scans")).toBe(true));
    expect(api.calls.find((c) => c.path === "projects/prj_1/scans")!.body).toEqual({ kinds: ["code", "secrets"], budget_usd: 1.5 });
    expect(await screen.findByRole("progressbar", { name: "Scan progress" })).toBeInTheDocument();
  });

  it("says when the model price is unknown instead of guessing a cost", async () => {
    fakeApi(routes({ "POST projects/prj_1/scans/plan": { body: { ...planFixture, price_known: false, estimated_usd_low: undefined, estimated_usd_high: undefined, kinds: [{ kind: "code", files: 800, uses_model: true }] } } }));
    renderApp("/scans/new");
    expect(await screen.findByText("Kestiro cannot estimate the model cost", undefined, { timeout: 3000 })).toBeInTheDocument();
    expect(screen.getByText("Not estimated")).toBeInTheDocument();
  });

  it("shows live progress per check, findings so far and spend, and cancels after confirming", async () => {
    const api = fakeApi(routes({ "POST scans/scn_1/cancel": { status: 202, body: scanFixture({ status: "cancelled" }) } }));
    renderApp("/scans/scn_1");
    const bar = await screen.findByRole("progressbar", { name: "Scan progress" });
    expect(bar).toHaveAttribute("aria-valuenow", "40");
    const checks = screen.getByRole("list", { name: "Checks" });
    expect(within(checks).getByText("Running 30%")).toBeInTheDocument();
    expect(within(checks).getByText("Done")).toBeInTheDocument();
    expect(screen.getByText("480 of 1,200 read")).toBeInTheDocument();
    expect(screen.getByText("1 critical")).toBeInTheDocument();
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "Cancel the scan" }));
    const dialog = await screen.findByRole("alertdialog", { name: "Cancel this scan?" }).catch(() => screen.findByRole("dialog", { name: "Cancel this scan?" }));
    await user.click(within(dialog).getByRole("button", { name: "Cancel the scan" }));
    await waitFor(() => expect(api.calls.some((c) => c.path === "scans/scn_1/cancel")).toBe(true));
  });

  it("asks for a project when there is none", async () => {
    fakeApi(routes({ "GET projects": page([]) }));
    renderApp("/scans/new");
    expect(await screen.findByRole("heading", { name: "No project yet" })).toBeInTheDocument();
    expect(screen.getByText("kestiro init")).toBeInTheDocument();
  });

  for (const theme of ["dark", "light"] as const) {
    it(`list, launcher and live view have no accessibility violations (${theme})`, async () => {
      fakeApi(routes());
      const r = renderApp("/scans", theme);
      await screen.findByRole("grid", { name: "Scans" });
      await expectNoAxeViolations();
      r.unmount();
      const r2 = renderApp("/scans/new", theme);
      await screen.findByRole("list", { name: "Cost per check" }, { timeout: 3000 });
      await expectNoAxeViolations();
      r2.unmount();
      renderApp("/scans/scn_1", theme);
      await screen.findByRole("progressbar", { name: "Scan progress" });
      await expectNoAxeViolations();
    });
  }
});
