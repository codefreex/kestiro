import { afterEach, describe, expect, it, vi } from "vitest";
import { configure, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expectNoAxeViolations, renderApp, renderWithProviders, warmPages } from "../../../test/render";
import { fakeApi } from "../../../test/server";
import { protectRoutes } from "../../../test/protect.fixtures";
import type { RuntimeEvent } from "../../api/types";
import { EventDetail } from "./EventDetail";
import { isWeaker, isWeakerAway, type ProtectedAppList, type ProtectionLayer, type ProtectionModes } from "./api";

configure({ asyncUtilTimeout: 8000 });
afterEach(() => vi.unstubAllGlobals());
await warmPages("runtime");

const three = [
  { id: "monitor", label: "Monitor (record only)" },
  { id: "block", label: "Block" },
  { id: "off", label: "Off" },
];

const layer = (over: Partial<ProtectionLayer>): ProtectionLayer => ({
  id: "app",
  name: "Inside your apps",
  about: "The library in your app checks each request and the calls it leads to.",
  mode: "monitor",
  mode_label: "Monitor (record only)",
  modes: three,
  when_away: "keep",
  when_away_label: "Keep the last settings",
  when_away_choices: [
    { id: "keep", label: "Keep the last settings" },
    { id: "monitor", label: "Record only" },
  ],
  start: "kestiro runtime receiver",
  running: [],
  ...over,
});

const layers: ProtectionLayer[] = [
  layer({ id: "edge", name: "In front of your apps", mode: "block", mode_label: "Block", running: [{ layer: "edge", instance: "p1", about: "127.0.0.1:8000", started_at: "2026-12-24T00:00:00Z", seen_at: "2026-12-24T00:00:05Z" }] }),
  layer({}),
];

const calls = (over: Record<string, string> = {}) =>
  [
    ["sql", "Database statements"],
    ["shell", "Commands"],
  ].map(([call, label]) => ({ call, label, mode: over[call!] ?? "" }));

const modes = { mode: "monitor", calls: calls({ shell: "block" }), routes: [{ path: "/admin", method: "POST", mode: "block", calls: calls() }] } as unknown as ProtectionModes;

const apps: ProtectedAppList = {
  items: [
    { id: "app_1", name: "shop", kind: "app", created_at: "2026-12-24T00:00:00Z", running: true, seen_at: "2026-12-24T00:00:05Z", library: "node/0.1.0", program: "server.js", requests: 1200, calls: 340, blocked: 2, micros_per_request: 81.5 },
    { id: "log_1", name: "web logs", kind: "logs", created_at: "2026-12-24T00:00:00Z", running: false, requests: 0, calls: 0, blocked: 0, micros_per_request: 0 },
  ],
  setups: [{ id: "node", name: "Node.js", works_with: ["Express", "Next.js"], install: "Copy the library.", code: "node --import @kestiro/protect/register server.js", watches: ["Database statements"] }],
};

const routes = (over: Record<string, object> = {}) => ({
  ...protectRoutes(),
  "GET protection/layers": { items: layers },
  "GET protection/modes": modes,
  "GET protection/apps": apps,
  ...over,
});

const pick = async (user: ReturnType<typeof userEvent.setup>, box: HTMLElement, option: string) => {
  await user.click(box);
  await user.click(await screen.findByRole("option", { name: option }));
};

describe("protection (REQ_IRD005, REQ_MON003, REQ_IRD003)", () => {
  it("shows each layer, what runs, and how to start what does not", async () => {
    fakeApi(routes());
    renderApp("/runtime/protection");
    const list = await screen.findByRole("list", { name: "Protection layers" });
    expect(list).toHaveTextContent("Running: 127.0.0.1:8000");
    expect(list).toHaveTextContent("Not running");
    expect(list).toHaveTextContent("kestiro runtime receiver");
    expect(screen.getByRole("tab", { name: "Protection" })).toHaveAttribute("aria-selected", "true");
    const connected = await screen.findByRole("list", { name: "Connected apps and logs" });
    expect(connected).toHaveTextContent("2 blocked · 0.08 ms per request");
    expect(connected).toHaveTextContent("Not heard from yet");
    await expectNoAxeViolations();
  });

  it("says when a layer is set somewhere else, and gives no start command then", async () => {
    const note = "The host sensor on this computer runs as a service with its own settings.";
    fakeApi(routes({ "GET protection/layers": { items: [layer({ id: "host", name: "On this computer", start: "sudo kestiro runtime sensor run", note })] } }));
    renderApp("/runtime/protection");
    expect(await screen.findByText(note)).toBeVisible();
    expect(screen.queryByText("sudo kestiro runtime sensor run")).toBeNull();
  });

  it("raises a layer at once and asks for a reason before lowering one", async () => {
    const user = userEvent.setup();
    const { calls: sent } = fakeApi(routes({ "PUT protection/layers/app": layers[1]!, "PUT protection/layers/edge": layers[0]! }));
    renderApp("/runtime/protection");
    await screen.findByRole("list", { name: "Protection layers" });
    const boxes = () => screen.getAllByRole("combobox", { name: "When it sees an attack" });
    await pick(user, boxes()[1]!, "Block");
    await waitFor(() => expect(sent.find((c) => c.method === "PUT" && c.path === "protection/layers/app")?.body).toEqual({ mode: "block" }));

    await pick(user, boxes()[0]!, "Monitor (record only)");
    const dialog = await screen.findByRole("dialog", { name: /In front of your apps/ });
    expect(sent.some((c) => c.path === "protection/layers/edge" && c.method === "PUT")).toBe(false);
    await user.type(within(dialog).getByRole("textbox"), "wrong alarms on checkout");
    await user.click(within(dialog).getByRole("button", { name: "Protect less" }));
    await waitFor(() => expect(sent.find((c) => c.method === "PUT" && c.path === "protection/layers/edge")?.body).toEqual({ mode: "monitor", reason: "wrong alarms on checkout" }));
  });

  it("sets one kind of call and one route, and takes a block away only with a reason", async () => {
    const user = userEvent.setup();
    const { calls: sent } = fakeApi(routes({ "PUT protection/modes": modes }));
    renderApp("/runtime/protection");
    await pick(user, await screen.findByRole("combobox", { name: "Mode of Database statements" }), "Block");
    const bodies = () => sent.filter((c) => c.method === "PUT" && c.path === "protection/modes").map((c) => c.body);
    await waitFor(() => expect(bodies()).toEqual([{ call: "sql", mode: "block" }]));

    await user.click(screen.getByRole("button", { name: "Add a route" }));
    const add = await screen.findByRole("dialog", { name: "Add a route" });
    await user.click(within(add).getByRole("button", { name: "Set the mode" }));
    expect(add).toHaveTextContent("Start with /");
    await user.type(within(add).getByRole("textbox", { name: "Route" }), "/checkout");
    await user.click(within(add).getByRole("button", { name: "Set the mode" }));
    await waitFor(() => expect(bodies()[1]).toEqual({ path: "/checkout", mode: "block" }));

    await user.click(screen.getByRole("button", { name: "Take away all requests on POST /admin" }));
    const why = await screen.findByRole("dialog", { name: /Take away the setting/ });
    await user.type(within(why).getByRole("textbox"), "route is gone");
    await user.click(within(why).getByRole("button", { name: "Protect less" }));
    await waitFor(() => expect(bodies()[2]).toEqual({ path: "/admin", method: "POST", mode: "", reason: "route is gone" }));
  });

  it("connects an app, shows the key once and forgets it", async () => {
    const user = userEvent.setup();
    const { calls: sent } = fakeApi(routes({ "POST protection/apps": { status: 201, body: { app: { ...apps.items[0], name: "blog" }, url: "http://127.0.0.1:7415", key: "kapp1.one-time", setup: apps.setups[0] } } }));
    renderApp("/runtime/protection");
    await user.click(await screen.findByRole("button", { name: "Connect an app" }));
    const form = await screen.findByRole("dialog", { name: "Connect an app" });
    await user.type(within(form).getByRole("textbox", { name: "Name" }), "blog");
    await user.click(within(form).getByRole("button", { name: "Connect" }));
    const done = await screen.findByRole("dialog", { name: "blog is connected" });
    expect(done).toHaveTextContent("KESTIRO_APP_TOKEN=kapp1.one-time");
    expect(sent.find((c) => c.method === "POST" && c.path === "protection/apps")?.body).toEqual({ name: "blog", kind: "app", language: "node" });
    await expectNoAxeViolations();
    await user.click(within(done).getByRole("button", { name: "I kept the key" }));
    await waitFor(() => expect(document.body).not.toHaveTextContent("kapp1.one-time"));
  });

  it("says what is wrong for no apps, errors and no permission", async () => {
    fakeApi(routes({ "GET protection/apps": { items: [], setups: [] }, "GET protection/layers": { status: 403, body: { title: "Not allowed", status: 403, code: "forbidden" } }, "GET protection/modes": { status: 500, body: { title: "It broke", status: 500, code: "internal" } } }));
    renderApp("/runtime/protection");
    expect(await screen.findByText("No app is connected")).toBeInTheDocument();
    expect(await screen.findByText("You do not have access to the protection layers")).toBeInTheDocument();
    expect(await screen.findByText("Could not load the modes")).toBeInTheDocument();
  });

  it("knows which change protects less", () => {
    expect([isWeaker("block", "monitor"), isWeaker("monitor", "off"), isWeaker("monitor", "block"), isWeakerAway("block", "keep"), isWeakerAway("monitor", "keep")]).toEqual([true, true, false, true, false]);
  });
});

describe("event detail (REQ_MON007)", () => {
  it("says which program and which credential did it, never the credential itself", async () => {
    const event = {
      id: "evt_1",
      ts: "2026-12-24T00:00:00Z",
      source: "sdk",
      kind: "runtime.blocked",
      severity: "high",
      title: "A request changed a database statement",
      summary: "Blocked",
      actor_kind: "agent",
      agent_id: "support-bot",
      subject: { type: "none" },
      payload: { method: "GET", path: "/items", program: "server.js", process_id: 42, process_user: "shop", credential_kind: "api_key", credential_fingerprint: "ab12cd", call: "Database statements", sample: "' OR 1=1", session_id: "ses_9" },
    } as unknown as RuntimeEvent;
    renderWithProviders(<EventDetail event={event} onClose={() => undefined} />);
    const d = await screen.findByRole("dialog", { name: "A request changed a database statement" });
    expect(d).toHaveTextContent("An AI agent (support-bot)");
    expect(d).toHaveTextContent("server.js (process 42), run by shop");
    expect(d).toHaveTextContent("API key");
    expect(d).toHaveTextContent("Fingerprint ab12cd. Kestiro never keeps the credential itself.");
    expect(within(d).getByRole("link", { name: "ses_9" })).toHaveAttribute("href", "/agents/sessions/ses_9");
    await expectNoAxeViolations();
  });

  it("does not take the attacked app for the one who did it", async () => {
    const event = {
      id: "evt_2",
      ts: "2026-12-24T00:00:00Z",
      source: "sdk",
      kind: "runtime.blocked",
      severity: "high",
      title: "A request changed a database statement",
      actor_kind: "unknown",
      subject: { type: "none" },
      payload: { app: "shop", library: "node/0.1.0", program: "server.js", process_id: 42, client: "203.0.113.9" },
    } as unknown as RuntimeEvent;
    renderWithProviders(<EventDetail event={event} onClose={() => undefined} />);
    const d = await screen.findByRole("dialog", { name: "A request changed a database statement" });
    expect(within(d).getByRole("region", { name: "Who did it" })).not.toHaveTextContent("server.js");
    expect(within(d).getByRole("region", { name: "Who did it" })).toHaveTextContent("203.0.113.9");
    expect(within(d).getByRole("region", { name: "What was tried" })).toHaveTextContent("shopserver.js (process 42)");
  });
});
