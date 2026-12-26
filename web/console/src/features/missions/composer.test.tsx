import { beforeAll, describe, expect, it } from "vitest";
import { configure, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expectNoAxeViolations, renderApp, warmPages } from "../../../test/render";
import { fakeApi, type Call } from "../../../test/server";
import { modelsFixture, page, statusFixture } from "../../../test/fixtures";
import { protectRoutes } from "../../../test/protect.fixtures";
import { findingSummary } from "../../../test/find-fixtures";
import type { ModelSettings } from "../../api/types";
import type { Mission, MissionDetail, RunLocation } from "./api/types";
import { catalogue, modelReady, serviceName, testProblem } from "./thread/ConnectModel";
import { splitAttached } from "./thread/attachedContext";

configure({ asyncUtilTimeout: 5000 });
beforeAll(() => warmPages("threads"), 60_000);

const T0 = "2026-12-23T10:00:00Z";

const mission = (over: Partial<Mission> = {}): Mission => ({
  id: "thr_1",
  title: "Look at the login code",
  status: "finished",
  project_id: "prj_1",
  max_level: 1,
  runs_on: "this_computer",
  spending: { usd: 0, turns: 1, tool_calls: 0 },
  budget: {},
  finding_counts: { verified: 0, likely: 0, lead: 0 },
  created_at: T0,
  ...over,
});

const detail = (over: Partial<MissionDetail> = {}): MissionDetail => ({
  ...mission(),
  prompt: "look",
  scope: { project_id: "prj_1" },
  guard_policy: { id: "local" },
  plan: [],
  turns: [
    {
      no: 1,
      role: "person",
      text: "Check the login\n\nAttached context:\n- File: src/auth/login.py\n- Finding: KST-12, SQL injection in /orders\n- Skill: Auth review (auth-review)\n\nSkill Auth review, as the person installed and turned it on:\nRead the session code first.",
      usd: 0,
      context_used_pct: 0,
      state: "done",
      created_at: T0,
    },
    { no: 2, role: "kestiro", text: "Done.", usd: 0, context_used_pct: 1, state: "done", created_at: T0, finished_at: T0 },
  ],
  findings: [],
  spans: [],
  context_window: 200000,
  last_seq: 4,
  ...over,
});

const locations: RunLocation[] = [{ id: "this_computer", label: "This computer", available: true, code_goes: "Your code stays on this computer.", result: "Changes stay on a local branch." }];

const skill = (id: string, name: string, enabled: boolean) => ({
  id,
  name,
  description: `${name} for the code`,
  version: "1",
  enabled,
  builtin: true,
  tools: [],
  min_level: 1,
  scripts: [],
  installed_from: { kind: "builtin" },
});

function routes(over: Record<string, unknown> = {}) {
  return protectRoutes({
    "GET status": statusFixture({ project: { id: "prj_1", name: "demo" } }),
    "GET settings/models": modelsFixture,
    "GET projects": page([{ id: "prj_1", name: "demo", path: "/src/demo", created_at: T0 }]),
    "GET projects/prj_1": { body: { id: "prj_1", name: "demo", path: "/src/demo", created_at: T0 } },
    "GET threads": page([mission()]),
    "GET threads/locations": { body: { items: locations } },
    "GET threads/thr_1": { body: detail() },
    "GET threads/thr_1/tool-calls": page([]),
    "GET fixes": page([]),
    "GET connectors": { body: { items: [] } },
    "GET projects/prj_1/files": (c: Call) => {
      const q = (c.query.get("q") ?? "").toLowerCase();
      const all = [{ path: "src/auth/login.py", lang: "python" }, { path: "docs/login-flow.md" }, { path: "src/auth/login_test.py", test: true }, { path: "src/billing.py" }];
      const items = all.filter((f) => f.path.includes(q));
      return { body: { items, total: items.length, inventory: "complete" } };
    },
    "GET findings": (c: Call) => {
      const q = (c.query.get("q") ?? "").toLowerCase();
      const f = findingSummary(12, { title: "SQL injection in /orders" });
      return { body: page(!q || f.id.toLowerCase().includes(q) || f.title.toLowerCase().includes(q) ? [f] : []) };
    },
    "GET skills": page([skill("auth-review", "Auth review", true), skill("secret-sweep", "Secret sweep", false)]),
    ...over,
  });
}

describe("composer: @ menu and chips", () => {
  it("offers files, findings and skills in groups, picks with the keyboard into removable chips, and sends them as context", async () => {
    const api = fakeApi(routes({ "POST threads": { status: 202, body: mission({ status: "queued" }) } }));
    const { container } = renderApp("/threads/new");
    const box = await screen.findByLabelText("What should Kestiro do?");
    await userEvent.type(box, "look at this @log");
    const menu = await screen.findByRole("listbox", { name: "Add context" });
    await waitFor(() => expect(within(menu).getByRole("group", { name: "Files" })).toBeInTheDocument());
    const files = within(menu).getByRole("group", { name: "Files" });
    expect(within(files).getAllByRole("option").map((o) => o.textContent)).toEqual(["login.pysrc/auth", "login-flow.mddocs", "login_test.pysrc/auth"]);
    expect(api.calls.filter((c) => c.path === "projects/prj_1/files").at(-1)!.query.get("q")).toBe("log");
    // A skill that is turned off is never offered.
    expect(within(menu).queryByText("Secret sweep")).toBeNull();
    await expectNoAxeViolations(container);

    // Down once, Enter: the second file becomes a chip and "@log" leaves the text.
    await userEvent.keyboard("{ArrowDown}{Enter}");
    const chips = screen.getByRole("list", { name: "Attached to this message" });
    expect(within(chips).getByText("login-flow.md")).toBeInTheDocument();
    expect(box).toHaveValue("look at this");

    // A finding and a skill, searched by name.
    await userEvent.type(box, " @KST");
    await userEvent.click(await screen.findByRole("option", { name: /KST-12/ }));
    await userEvent.type(box, " @auth");
    const authMenu = await screen.findByRole("listbox", { name: "Add context" });
    await userEvent.click(await within(authMenu).findByRole("option", { name: /Auth review/ }));
    expect(screen.getAllByTestId("context-chip").map((c) => c.textContent)).toEqual(["login-flow.md, file", "KST-12, finding", "Auth review, skill"]);

    // Remove one with its button; Backspace in an empty box takes off the last.
    await userEvent.click(screen.getByRole("button", { name: "Remove KST-12" }));
    expect(screen.queryByText("KST-12")).toBeNull();

    await userEvent.type(box, "{Enter}");
    await waitFor(() => expect(api.calls.some((c) => c.method === "POST" && c.path === "threads")).toBe(true));
    expect(api.calls.find((c) => c.method === "POST" && c.path === "threads")!.body).toMatchObject({
      prompt: "look at this",
      context: [
        { kind: "file", ref: "docs/login-flow.md" },
        { kind: "skill", ref: "auth-review" },
      ],
    });
  });

  it("takes the last chip off with Backspace in an empty box, and says when nothing matches", async () => {
    fakeApi(routes());
    renderApp("/threads/new");
    const box = await screen.findByLabelText("What should Kestiro do?");
    await userEvent.type(box, "@billing");
    await userEvent.click(await screen.findByRole("option", { name: /billing\.py/ }));
    expect(screen.getByTestId("context-chip")).toHaveTextContent("billing.py");
    await userEvent.type(box, "{Backspace}");
    expect(screen.queryByTestId("context-chip")).toBeNull();
    await userEvent.type(box, "@zzz");
    expect(await screen.findByTestId("mention-none")).toHaveTextContent("No files, findings or skills match “zzz”.");
  });

  it("follows up with a file from the @ menu and shows what a message carried as chips, not the skill's text", async () => {
    const api = fakeApi(routes({ "POST threads/thr_1/messages": { status: 202, body: { no: 3, role: "person", text: "and this", usd: 0, context_used_pct: 0, created_at: T0 } } }));
    renderApp("/threads/thr_1");
    const turn = (await screen.findAllByTestId("person-turn"))[0]!;
    expect(within(turn).getByText("Check the login")).toBeInTheDocument();
    expect(within(turn).getByRole("list", { name: "Attached" })).toHaveTextContent("src/auth/login.pyKST-12, SQL injection in /ordersAuth review");
    expect(within(turn).queryByText(/Read the session code first/)).toBeNull();

    const box = await screen.findByLabelText("Your next message");
    await userEvent.type(box, "and this @billing");
    await userEvent.click(await screen.findByRole("option", { name: /billing\.py/ }));
    await userEvent.type(box, "{Enter}");
    await waitFor(() => expect(api.calls.some((c) => c.method === "POST" && c.path === "threads/thr_1/messages")).toBe(true));
    expect(api.calls.find((c) => c.path === "threads/thr_1/messages")!.body).toEqual({ text: "and this", context: [{ kind: "file", ref: "src/billing.py" }] });
  });
});

const noModel: ModelSettings = {
  providers: [
    { id: "anthropic", kind: "anthropic", name: "anthropic", key_configured: false, key_source: "none", local: false },
    { id: "openai", kind: "openai", name: "openai", key_configured: true, key_source: "keychain", local: false },
    { id: "ollama", kind: "openai-compatible", name: "ollama", key_configured: false, key_source: "not_needed", local: true },
  ],
  models: [],
};

describe("composer: Connect a model", () => {
  it("connects a model with a key without leaving the page, then the composer is ready", async () => {
    let models: ModelSettings = noModel;
    const api = fakeApi(
      routes({
        "GET status": statusFixture({ project: { id: "prj_1", name: "demo" }, model: { connected: false, reason: "No AI model is connected yet." } }),
        "GET settings/models": () => ({ body: models }),
        "PUT settings/models/providers/anthropic/key": () => {
          models = { ...models, providers: models.providers.map((p) => (p.id === "anthropic" ? { ...p, key_configured: true, key_source: "keychain" } : p)) };
          return { body: models };
        },
        "POST settings/models/test": { body: { ok: true, model: "anthropic:claude-opus-5-5", latency_ms: 300 } },
        "PUT settings/models": (c: Call) => {
          models = { ...models, default: (c.body as { default: string }).default };
          return { body: models };
        },
        "POST threads": { status: 202, body: mission({ status: "queued" }) },
      }),
    );
    const { container } = renderApp("/threads/new");
    const panel = await screen.findByTestId("connect-model");
    // Services that need no key come first.
    const radios = within(panel).getAllByRole("radio");
    expect(radios.map((r) => r.closest("label")!.textContent)).toEqual(["Ollama", "OpenAIKey stored", "Anthropic"]);
    expect(within(panel).getByRole("link", { name: "More options in Settings › Models" })).toHaveAttribute("href", "/settings?section=models");
    // Nothing can be sent yet.
    await userEvent.type(screen.getByLabelText("What should Kestiro do?"), "find auth bugs{Enter}");
    expect(api.calls.some((c) => c.method === "POST" && c.path === "threads")).toBe(false);
    await expectNoAxeViolations(container);

    await userEvent.click(within(panel).getByRole("radio", { name: /Anthropic/ }));
    await userEvent.type(within(panel).getByLabelText("Anthropic model name"), "claude-opus-5-5");
    const key = within(panel).getByLabelText("Your Anthropic key");
    expect(key).toHaveAttribute("type", "password");
    await userEvent.type(key, "test-key-value");
    await userEvent.click(within(panel).getByRole("button", { name: "Connect" }));

    expect(await screen.findByTestId("model-connected")).toHaveTextContent("Connected claude-opus-5-5 (Anthropic). Threads use it from now on.");
    expect(screen.queryByTestId("connect-model")).toBeNull();
    const order = api.calls.filter((c) => c.method !== "GET").map((c) => `${c.method} ${c.path}`);
    expect(order).toEqual(["PUT settings/models/providers/anthropic/key", "POST settings/models/test", "PUT settings/models"]);
    expect(api.calls.find((c) => c.path === "settings/models/providers/anthropic/key")!.body).toEqual({ key: "test-key-value" });
    expect(api.calls.find((c) => c.method === "PUT" && c.path === "settings/models")!.body).toEqual({ default: "anthropic:claude-opus-5-5" });

    await userEvent.click(screen.getByRole("button", { name: "Start the thread" }));
    await waitFor(() => expect(api.calls.some((c) => c.method === "POST" && c.path === "threads")).toBe(true));
  });

  it("says in plain words why a model did not connect, and does not make it the default", async () => {
    const api = fakeApi(
      routes({
        "GET status": statusFixture({ project: { id: "prj_1", name: "demo" }, model: { connected: false } }),
        "GET settings/models": noModel,
        "POST settings/models/test": { body: { ok: false, model: "ollama:llama3.1", error_kind: "network", message: "dial tcp 127.0.0.1:11434: connect: connection refused" } },
      }),
    );
    renderApp("/threads/new");
    const panel = await screen.findByTestId("connect-model");
    // Ollama is chosen first and needs no key: there is no key field.
    expect(within(panel).queryByLabelText(/^Your .* key$/)).toBeNull();
    await userEvent.click(within(panel).getByRole("button", { name: "Connect" }));
    expect(await within(panel).findByRole("alert")).toHaveTextContent("Type the model's name, as the service lists it.");
    await userEvent.type(within(panel).getByLabelText("Ollama model name"), "llama3.1");
    await userEvent.click(within(panel).getByRole("button", { name: "Connect" }));
    expect(await within(panel).findByText("Kestiro could not reach Ollama on this computer. Start it, then try again.")).toBeInTheDocument();
    expect(api.calls.some((c) => c.method === "PUT" && c.path === "settings/models")).toBe(false);
    expect(screen.getByTestId("connect-model")).toBeInTheDocument();
  });

  it("shows the server's reason when a key cannot be stored", async () => {
    fakeApi(
      routes({
        "GET status": statusFixture({ project: { id: "prj_1", name: "demo" }, model: { connected: false } }),
        "GET settings/models": noModel,
        "PUT settings/models/providers/anthropic/key": {
          status: 503,
          body: { title: "This is not available on this machine", status: 503, code: "engine_unavailable", detail: "Kestiro could not store the key on this computer. Connect from a terminal instead: kestiro models connect anthropic." },
        },
      }),
    );
    renderApp("/threads/new");
    const panel = await screen.findByTestId("connect-model");
    await userEvent.click(within(panel).getByRole("radio", { name: /Anthropic/ }));
    await userEvent.type(within(panel).getByLabelText("Anthropic model name"), "claude-opus-5-5");
    await userEvent.click(within(panel).getByRole("button", { name: "Connect" }));
    expect(await within(panel).findByRole("alert")).toHaveTextContent("Paste your Anthropic key.");
    await userEvent.type(within(panel).getByLabelText("Your Anthropic key"), "test-key-value");
    await userEvent.click(within(panel).getByRole("button", { name: "Connect" }));
    expect(await within(panel).findByText(/Connect from a terminal instead: kestiro models connect anthropic/)).toBeInTheDocument();
  });

  it("does not show the panel when a model is ready", async () => {
    fakeApi(routes());
    renderApp("/threads/new");
    await screen.findByLabelText("What should Kestiro do?");
    expect(screen.queryByTestId("connect-model")).toBeNull();
  });
});

describe("composer helpers", () => {
  it("reads readiness from the model settings: a default whose service has its key or needs none, or Kestiro AI credits", () => {
    expect(modelReady(undefined)).toBeUndefined();
    expect(modelReady(noModel)).toBe(false);
    expect(modelReady({ ...noModel, default: "anthropic:claude-opus-5-5" })).toBe(false);
    expect(modelReady({ ...noModel, default: "openai:gpt-x" })).toBe(true);
    expect(modelReady({ ...noModel, local: "ollama:llama3.1" })).toBe(true);
    expect(modelReady({ ...noModel, providers: [...noModel.providers, { id: "kestiro", kind: "kestiro", key_configured: true, key_source: "keychain", local: false }] })).toBe(true);
    expect(modelReady({ ...noModel, default: "gemini:x", providers: [{ id: "google", kind: "gemini", key_configured: true, key_source: "env", local: false }] })).toBe(true);
  });

  it("lists services with no key first, then ones with a key stored, and names them plainly", () => {
    const list = catalogue({
      ...noModel,
      providers: [...noModel.providers, { id: "google", kind: "gemini", key_configured: false, key_source: "none", local: false }, { id: "gemini", kind: "gemini", key_configured: false, key_source: "none", local: false }, { id: "kestiro", kind: "kestiro", key_configured: false, key_source: "none", local: false }],
    });
    expect(list.map((p) => p.id)).toEqual(["ollama", "openai", "anthropic", "google"]);
    expect(serviceName({ id: "llamacpp" })).toBe("llama.cpp");
    expect(serviceName({ id: "gpubox", name: "gpubox" })).toBe("Gpubox");
  });

  it("puts each failed check in plain words", () => {
    const anthropic = noModel.providers[0]!;
    expect(testProblem({ ok: false, model: "x", error_kind: "auth" }, anthropic)).toBe("Anthropic did not accept the key. Check it and paste it again.");
    expect(testProblem({ ok: false, model: "x", error_kind: "not_found" }, anthropic)).toBe("Anthropic does not have a model with that name. Check the spelling.");
    expect(testProblem({ ok: false, model: "x", error_kind: "network" }, anthropic)).toBe("Kestiro could not reach Anthropic. Check your connection, then try again.");
  });

  it("splits the attached block off a message, and leaves a message without one whole", () => {
    expect(splitAttached("hi\n\nAttached context:\n- File: a.go\n- Skill: Auth review (auth-review)\n\nSkill Auth review, as the person installed and turned it on:\nDo x.")).toEqual({
      text: "hi",
      items: [
        { kind: "file", label: "a.go" },
        { kind: "skill", label: "Auth review" },
      ],
    });
    expect(splitAttached("Attached context: is a phrase")).toEqual({ text: "Attached context: is a phrase", items: [] });
    expect(splitAttached("x\n\nAttached context:\nnot a list")).toEqual({ text: "x\n\nAttached context:\nnot a list", items: [] });
  });
});
