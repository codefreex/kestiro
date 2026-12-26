import { afterEach, describe, expect, it, vi } from "vitest";
import { configure, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expectNoAxeViolations, renderApp, renderWithProviders, warmPages } from "../../../test/render";
import { fakeApi } from "../../../test/server";
import { protectRoutes } from "../../../test/protect.fixtures";
import type { RuntimeEvent } from "../../api/types";
import { EventDetail } from "../runtime/EventDetail";
import { isTighter, type ProtectionTestOverview, type ProtectionTestPlan, type ProtectionTestResult, type ProtectionTestRun, type WrongAlarmLayer, type WrongAlarmOverview } from "./api";
import { outcomeTone } from "./parts";

configure({ asyncUtilTimeout: 8000 });
afterEach(() => vi.unstubAllGlobals());
await warmPages("protection-tests", "runtime");

const at = "2026-12-25T08:00:00Z";
const web = {
  id: "web-sql",
  title: "Database attack text in a web request",
  does: "Sends one request with attack text in the address.",
  touches: "Your website.",
  clean_up: "Nothing is stored.",
  area: "edge",
  area_name: "In front of your apps",
  techniques: [{ list: "MITRE ATT&CK" as const, id: "T1190", name: "Exploit Public-Facing Application" }],
  normal: false,
};
const normal = { ...web, id: "web-normal", title: "Ordinary request with an apostrophe", normal: true, techniques: [] };

const overview: ProtectionTestOverview = {
  tests: [web, normal],
  places: [
    { asset_id: "ast_1", address: "https://staging.example.com", production: false },
    { asset_id: "ast_2", address: "https://www.example.com", production: true },
  ],
  schedules: [{ id: "sch_1", name: "Every night", options: {}, every_seconds: 86400, next_at: at, last_run: "run_1", last_note: "This cycle could not run: the website did not answer", created_at: at }],
  tools: [{ id: "ctl_1", name: "Falco", log_path: "/var/log/falco.json", stopped_words: null, tests: null, created_at: at }],
};

const plan: ProtectionTestPlan = {
  id: "plan_1",
  made_at: at,
  expires_at: "2026-12-25T08:30:00Z",
  options: {},
  notes: null,
  steps: [
    { ...web, will_run: true, target: "https://staging.example.com", expect: "stopped", expect_text: "The layer should stop this." },
    { ...normal, id: "server-normal", title: "Ordinary short program", will_run: false, why_not: "Needs Linux.", target: "this computer", expect: "let_through", expect_text: "" },
  ],
};

const result = (over: Partial<ProtectionTestResult>): ProtectionTestResult => ({
  id: "res_1",
  test: "web-sql",
  title: web.title,
  techniques: web.techniques,
  target: "https://staging.example.com",
  normal: false,
  expected: "stopped",
  expected_layer: "edge",
  expected_layer_name: "In front of your apps",
  observed_layer: "edge",
  observed_layer_name: "In front of your apps",
  result: "stopped",
  result_label: "Stopped",
  good: true,
  counts: true,
  why: "The layer stopped the request.",
  started_at: at,
  took_ms: 40,
  noticed_ms: 12,
  cleaned_up: true,
  ...over,
});

const run = (over: Partial<ProtectionTestRun> = {}): ProtectionTestRun => ({
  id: "run_1",
  plan_id: "plan_1",
  started_at: at,
  finished_at: at,
  state: "finished",
  started_by: "pat",
  computer: "shop-1",
  good: 1,
  bad: 1,
  not_run: 1,
  signed_ref: "/home/pat/.kestiro/protection-tests/run_1",
  results: [
    result({}),
    result({ id: "res_2", title: "Program started like a crypto-miner", expected_layer: "host", expected_layer_name: "On the server", observed_layer: "", observed_layer_name: "", result: "not_running", result_label: "Protection not running", good: false, why: "The sensor is not running.", fix: "Start it with: kestiro runtime sensor run", finding: "KST-9" }),
    result({ id: "res_3", title: "Ordinary short program", result: "skipped", result_label: "Not run", good: false, counts: false, why: "Needs Linux." }),
  ],
  ...over,
});

const layer = (over: Partial<WrongAlarmLayer>): WrongAlarmLayer => ({
  layer: "edge",
  name: "In front of your apps",
  mode: "block",
  mode_label: "Block",
  on: true,
  count: 5,
  percent: 20,
  at_least: 20,
  hours: 24,
  wrong: 4,
  stopped: 60,
  share: 6.7,
  over: false,
  ...over,
});

const alarms: WrongAlarmOverview = {
  layers: [layer({}), layer({ layer: "app", name: "Inside your apps", mode: "monitor", mode_label: "Monitor (record only)", wrong: 0, last_revert: { id: 1, layer: "app", name: "Inside your apps", at, from: "block", to: "monitor", reason: "5 wrong alarms in 24 hours (the limit is 5)", wrong: 5, stopped: 9 } })],
  alarms: [
    { id: 2, layer: "edge", ref: "evt_1", source: "person", note: "Our own search page", at, by: "pat" },
    { id: 1, layer: "app", ref: "web-normal@2026-12-25T07", source: "test", note: "Ordinary request with an apostrophe", at },
  ],
  reverts: [],
};

const routes = (over: Record<string, unknown> = {}) =>
  protectRoutes({
    "GET protection-tests": overview,
    "GET protection-tests/runs": { items: [run({ results: [] })] },
    "GET protection-tests/runs/run_1": { body: run() },
    "GET wrong-alarms": alarms,
    ...over,
  }) as Record<string, object>;

const pick = async (user: ReturnType<typeof userEvent.setup>, box: HTMLElement, option: string) => {
  await user.click(box);
  await user.click(await screen.findByRole("option", { name: option }));
};

describe("Protection tests", () => {
  it("REQ_EID007 says what each test does, and sends nothing before a plan was seen", async () => {
    const user = userEvent.setup();
    const { calls } = fakeApi(routes({ "POST protection-tests/plans": { status: 201, body: plan }, "POST protection-tests/runs": { status: 202, body: run({ state: "running", results: [] }) } }));
    renderApp("/protection-tests");
    const all = await screen.findByRole("list", { name: "All protection tests" });
    expect(all).toHaveTextContent(web.does);
    await expectNoAxeViolations();

    await pick(user, screen.getByRole("combobox", { name: /Website/ }), "https://staging.example.com");
    await user.click(screen.getByRole("button", { name: "Make a plan" }));
    expect(await screen.findByRole("heading", { name: "1 test will run" })).toHaveFocus();
    expect(calls.find((c) => c.path === "protection-tests/plans")?.body).toEqual({ web: "https://staging.example.com", web_layer: "edge", production: false });
    expect(screen.getByRole("list", { name: "Tests that will run" })).toHaveTextContent("T1190");
    expect(screen.getByText("Needs Linux.")).toBeInTheDocument();
    expect(calls.some((c) => c.method === "POST" && c.path === "protection-tests/runs")).toBe(false);
    await expectNoAxeViolations();

    await user.click(screen.getByRole("button", { name: "Run 1 test" }));
    await waitFor(() => expect(calls.find((c) => c.method === "POST" && c.path === "protection-tests/runs")?.body).toEqual({ plan_id: "plan_1" }));
    expect(await screen.findByRole("list", { name: "Results" })).toBeInTheDocument();
  });

  it("REQ_EID007 asks before a production website is tested", async () => {
    const user = userEvent.setup();
    fakeApi(routes());
    renderApp("/protection-tests");
    await pick(user, await screen.findByRole("combobox", { name: /Website/ }), "https://www.example.com (production)");
    const make = screen.getByRole("button", { name: "Make a plan" });
    expect(make).toHaveAttribute("aria-disabled", "true");
    await user.click(screen.getByRole("checkbox", { name: /Test this production website/ }));
    expect(make).not.toHaveAttribute("aria-disabled", "true");
  });

  it("REQ_EID007 shows a run with what needs a look first, and links to the finding", async () => {
    fakeApi(routes());
    renderApp("/protection-tests/run_1");
    const list = await screen.findByRole("list", { name: "Results" });
    const rows = within(list).getAllByRole("listitem").filter((x) => x.parentElement === list);
    expect(rows[0]).toHaveTextContent("Protection not running");
    expect(rows[0]).toHaveTextContent("kestiro runtime sensor run");
    expect(within(rows[0]!).getByRole("link", { name: "Open the finding" })).toHaveAttribute("href", "/findings/KST-9");
    expect(rows[2]).toHaveTextContent("Not run");
    expect(screen.getByRole("list", { name: "Layers tested" })).toHaveTextContent("On the server1 of 1 to look at");
    expect(screen.getByText("/home/pat/.kestiro/protection-tests/run_1")).toBeInTheDocument();
    await expectNoAxeViolations();
  });

  it("repeats a plan, and shows why a cycle could not run", async () => {
    const user = userEvent.setup();
    const { calls } = fakeApi(routes({ "POST protection-tests/plans": { status: 201, body: plan }, "POST protection-tests/schedules": { status: 201, body: overview.schedules[0] } }));
    renderApp("/protection-tests");
    expect(await screen.findByRole("list", { name: "Repeated tests" })).toHaveTextContent("the website did not answer");
    await user.click(screen.getByRole("button", { name: "Make a plan" }));
    await user.click(await screen.findByRole("button", { name: "Repeat these tests" }));
    const dialog = await screen.findByRole("dialog", { name: "Repeat these tests" });
    await user.type(within(dialog).getByRole("textbox", { name: /Name/ }), "Every night");
    await user.click(within(dialog).getByRole("button", { name: "Repeat the tests" }));
    await waitFor(() => expect(calls.find((c) => c.path === "protection-tests/schedules")?.body).toEqual({ plan_id: "plan_1", name: "Every night", every_seconds: 86400 }));
  });

  it("explains a refusal in the words of the answer", async () => {
    const user = userEvent.setup();
    fakeApi(routes({ "POST protection-tests/plans": { status: 409, body: { title: "This changed", status: 409, code: "conflict", detail: "Agents are stopped. Let them work again first." } } }));
    renderApp("/protection-tests");
    await user.click(await screen.findByRole("button", { name: "Make a plan" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Agents are stopped");
  });

  it("offers the first step when nothing has run, and an error with a retry", async () => {
    fakeApi(routes({ "GET protection-tests/runs": { items: [] } }));
    const first = renderApp("/protection-tests");
    expect(await screen.findByText("No tests have run yet")).toBeInTheDocument();
    first.unmount();
    fakeApi(routes({ "GET protection-tests": { status: 500, body: { title: "Something went wrong", status: 500, code: "internal" } } }));
    renderApp("/protection-tests");
    expect(await screen.findByText("Could not load the protection tests")).toBeInTheDocument();
  });
});

describe("Wrong alarms", () => {
  it("REQ_IRD006 shows how close each layer is, and why one returned", async () => {
    fakeApi(routes());
    renderApp("/protection-tests?tab=limits");
    const list = await screen.findByRole("list", { name: "Limits of the protection layers" });
    expect(within(list).getByRole("meter", { name: "Wrong alarms of In front of your apps" })).toHaveAttribute("aria-valuenow", "4");
    expect(list).toHaveTextContent("5 wrong alarms in 24 hours (the limit is 5)");
    const marked = screen.getByRole("list", { name: "Wrong alarms" });
    expect(within(marked).getAllByRole("button")).toHaveLength(1);
    await expectNoAxeViolations();
  });

  it("REQ_IRD006 asks for a reason before a limit protects less", async () => {
    const user = userEvent.setup();
    const { calls } = fakeApi(routes({ "PUT wrong-alarms/limits/edge": { body: alarms.layers[0] } }));
    renderApp("/protection-tests?tab=limits");
    await user.click(await screen.findByRole("button", { name: "Change the limit for \"In front of your apps\"" }));
    const dialog = await screen.findByRole("dialog", { name: "Limit for \"In front of your apps\"" });
    const n = within(dialog).getByRole("spinbutton", { name: "Wrong alarms" });
    await user.clear(n);
    await user.type(n, "2");
    const save = within(dialog).getByRole("button", { name: "Save limit" });
    expect(save).toHaveAttribute("aria-disabled", "true");
    await user.type(within(dialog).getByRole("textbox", { name: /Reason/ }), "small shop");
    await user.click(save);
    await waitFor(() => expect(calls.find((c) => c.method === "PUT")?.body).toEqual({ on: true, count: 2, percent: 20, at_least: 20, hours: 24, reason: "small shop" }));
  });

  it("REQ_IRD006 marks an event where it is seen, and says when the layer went back", async () => {
    const user = userEvent.setup();
    const { calls } = fakeApi(routes({ "POST wrong-alarms": { body: { layer: "edge", revert: { ...alarms.layers[1]!.last_revert!, name: "In front of your apps" } } } }));
    const event = { id: 7, ts: at, source: "proxy", kind: "runtime.blocked", title: "Database attack", summary: "Blocked", severity: "high", actor_kind: "unknown", payload: { event_id: "evt_1", method: "GET", path: "/search" } } as unknown as RuntimeEvent;
    renderWithProviders(<EventDetail event={event} onClose={() => {}} />);
    await user.click(await screen.findByRole("button", { name: "This was a wrong alarm" }));
    const dialog = await screen.findByRole("dialog", { name: "Mark as a wrong alarm" });
    await user.type(within(dialog).getByRole("textbox", { name: /What was it really/ }), "Our own search page");
    await user.click(within(dialog).getByRole("button", { name: "Mark as wrong alarm" }));
    await waitFor(() => expect(calls.find((c) => c.method === "POST")?.body).toEqual({ ref: "evt_1", note: "Our own search page" }));
    expect(await screen.findByText("In front of your apps only records now")).toBeInTheDocument();
  });

  it("knows which change protects less", () => {
    const now = { on: true, count: 5, percent: 20, at_least: 20, hours: 24 };
    expect(isTighter(now, { ...now, count: 4 })).toBe(true);
    expect(isTighter(now, { ...now, hours: 48 })).toBe(true);
    expect(isTighter(now, { ...now, count: 9 })).toBe(false);
    expect(isTighter(now, { ...now, on: false, count: 1 })).toBe(false);
    expect(isTighter({ ...now, on: false }, now)).toBe(true);
    expect(outcomeTone("noticed", false, true)).toBe("high");
    expect(outcomeTone("noticed", true, true)).toBe("success");
    expect(outcomeTone("skipped", false, false)).toBe("neutral");
  });
});
