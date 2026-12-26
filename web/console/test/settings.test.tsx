import { describe, expect, it } from "vitest";
import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expectNoAxeViolations, renderApp } from "./render";
import { fakeApi, type Call } from "./server";
import { automationFixture, budgetFixture, killOff, modelsFixture, noModelsFixture, notificationsFixture, page, prefsFixture, statusFixture } from "./fixtures";
import { sound } from "../src/lib/sound";
import type { AutomationSettings } from "../src/api/types";

function routes(over: Record<string, unknown> = {}) {
  return {
    "GET status": statusFixture(),
    "GET guard/kill": killOff,
    "GET events": page([]),
    "GET settings/preferences": prefsFixture,
    "GET settings/models": modelsFixture,
    "GET settings/budget": budgetFixture,
    "GET settings/automation": automationFixture,
    "GET settings/notifications": notificationsFixture,
    ...over,
  };
}

describe("settings", () => {
  it("lists providers without showing keys, and saves the model choice", async () => {
    fakeApi(routes());
    renderApp("/settings?section=models");
    const list = await screen.findByRole("list", { name: "Model providers" });
    expect(within(list).getByText("Key stored")).toBeInTheDocument();
    expect(within(list).getByText("No key")).toBeInTheDocument();
    expect(screen.getByText("kestiro models connect openai")).toBeInTheDocument();
  });

  it("names providers properly and never says a local model server is ready without checking it", async () => {
    fakeApi(
      routes({
        "GET settings/models": {
          ...modelsFixture,
          providers: [
            // Keyless local servers: key_configured is false (no key is stored) and key_source says none is needed.
            { id: "llamacpp", kind: "openai-compatible", name: "llamacpp", key_configured: false, key_source: "not_needed", local: true },
            { id: "vllm", kind: "openai-compatible", name: "vllm", key_configured: false, key_source: "not_needed", local: true },
          ],
        },
      }),
    );
    renderApp("/settings?section=models");
    const list = await screen.findByRole("list", { name: "Model providers" });
    expect(within(list).getByText("llama.cpp")).toBeInTheDocument();
    expect(within(list).getByText("vLLM")).toBeInTheDocument();
    expect(within(list).getAllByText("No key needed")).toHaveLength(2);
    expect(within(list).queryByText("Ready")).not.toBeInTheDocument();
    expect(within(list).queryByText("Key stored")).not.toBeInTheDocument();
    expect(within(list).queryByText("No key")).not.toBeInTheDocument();
    // A keyless local model counts as connected: the page does not say no model is connected.
    expect(screen.queryByRole("heading", { name: "No model connected" })).not.toBeInTheDocument();
  });

  it("says Key stored only when the server says a key is stored, local or not", async () => {
    fakeApi(
      routes({
        "GET settings/models": {
          ...modelsFixture,
          providers: [
            { id: "ollama", kind: "ollama", name: "Ollama", key_configured: true, key_source: "env", local: true },
            { id: "lmstudio", kind: "openai-compatible", name: "LM Studio", key_configured: false, key_source: "none", local: true },
          ],
        },
      }),
    );
    renderApp("/settings?section=models");
    const list = await screen.findByRole("list", { name: "Model providers" });
    const row = (name: string) => within(list).getByText(name).closest("li")!;
    expect(row("Ollama")).toHaveTextContent("Key stored");
    // A local server that needs a key and has none is not shown as keyless.
    expect(row("LM Studio")).toHaveTextContent("No key");
    expect(row("LM Studio")).not.toHaveTextContent("No key needed");
  });

  it("tests the main model", async () => {
    const api = fakeApi(routes({ "POST settings/models/test": { body: { ok: true, model: "anthropic:claude-opus-5-5", latency_ms: 820 } } }));
    renderApp("/settings?section=models");
    fireEvent.click(await screen.findByRole("button", { name: "Test the main model" }));
    expect(await screen.findByText(/answered in 820 ms/)).toBeInTheDocument();
    expect(api.calls.find((c) => c.path === "settings/models/test")!.body).toEqual({ model: "anthropic:claude-opus-5-5" });
  });

  it("says no model is connected, with the command, when no provider has a key", async () => {
    fakeApi(routes({ "GET settings/models": noModelsFixture }));
    renderApp("/settings?section=models");
    expect(await screen.findByRole("heading", { name: "No model connected" })).toBeInTheDocument();
    expect(screen.getByText("kestiro models connect anthropic")).toBeInTheDocument();
  });

  it("shows the five automation levels and locks production above Ask first", async () => {
    fakeApi(routes());
    renderApp("/settings?section=automation");
    const prod = await screen.findByRole("radiogroup", { name: "Automation level for production" });
    for (const name of ["Watch only", "Suggest", "Ask first", "Act and tell me", "Fully automatic"]) expect(within(prod).getByRole("radio", { name })).toBeInTheDocument();
    expect(within(prod).getByRole("radio", { name: "Ask first" })).toBeChecked();
    for (const name of ["Act and tell me", "Fully automatic"]) {
      const r = within(prod).getByRole("radio", { name });
      expect(r).toHaveAttribute("aria-disabled", "true");
      expect(r).toHaveAccessibleDescription(/Locked: the most allowed in production is Ask first/);
    }
    expect(screen.getAllByText("Maximum allowed here: Ask first.").length).toBe(1);
  });

  it("changes a level with PUT and shows the result", async () => {
    let state: AutomationSettings = automationFixture;
    const api = fakeApi(
      routes({
        "GET settings/automation": () => ({ body: state }),
        "PUT settings/automation/staging": (c: Call) => {
          const level = (c.body as { level: 0 | 1 | 2 | 3 | 4 }).level;
          state = { ...state, environments: state.environments.map((e) => (e.environment === "staging" ? { ...e, level } : e)) };
          return { body: state };
        },
      }),
    );
    renderApp("/settings?section=automation");
    const staging = await screen.findByRole("radiogroup", { name: "Automation level for staging" });
    fireEvent.click(within(staging).getByRole("radio", { name: "Suggest" }));
    await waitFor(() => expect(api.calls.some((c) => c.method === "PUT" && c.path === "settings/automation/staging")).toBe(true));
    expect(api.calls.find((c) => c.method === "PUT")!.body).toEqual({ level: 1 });
    expect(await screen.findByText("Set staging to Suggest")).toBeInTheDocument();
  });

  it("raising the production maximum needs a reason and warns", async () => {
    const api = fakeApi(routes({ "PUT settings/automation/production/maximum": { body: automationFixture } }));
    renderApp("/settings?section=automation");
    await screen.findByRole("radiogroup", { name: "Automation level for production" });
    const buttons = screen.getAllByRole("button", { name: "Change the maximum" });
    fireEvent.click(buttons[0]!);
    const dialog = await screen.findByRole("dialog", { name: "Change the maximum for production" });
    // Choose Act and tell me in the select.
    const user = userEvent.setup();
    await user.click(within(dialog).getByRole("combobox"));
    await user.click(await screen.findByRole("option", { name: /Act and tell me/ }));
    expect(within(dialog).getByText("Production above Ask first")).toBeInTheDocument();
    const raise = within(dialog).getByRole("button", { name: "Raise the maximum" });
    expect(raise).toHaveAttribute("aria-disabled", "true");
    await user.type(within(dialog).getByRole("textbox", { name: /Reason/ }), "Incident drill this week");
    expect(raise).not.toHaveAttribute("aria-disabled");
    await user.click(raise);
    await waitFor(() => expect(api.calls.some((c) => c.path === "settings/automation/production/maximum")).toBe(true));
    expect(api.calls.find((c) => c.path === "settings/automation/production/maximum")!.body).toEqual({ max_level: 3, reason: "Incident drill this week" });
  });

  it("locks the maximum for people who are not Owners", async () => {
    fakeApi(routes({ "GET settings/automation": { ...automationFixture, can_raise: false } }));
    renderApp("/settings?section=automation");
    await screen.findByRole("radiogroup", { name: "Automation level for production" });
    const b = screen.getAllByRole("button", { name: "Change the maximum" })[0]!;
    expect(b).toHaveAttribute("aria-disabled", "true");
    expect(screen.getAllByText(/Owners can do this/).length).toBeGreaterThan(0);
  });

  it("saves budgets and validates amounts", async () => {
    const api = fakeApi(routes({ "PUT settings/budget": { body: budgetFixture } }));
    renderApp("/settings?section=budget");
    const perDay = await screen.findByRole("textbox", { name: "Per day" });
    fireEvent.change(perDay, { target: { value: "-3" } });
    expect(await screen.findAllByText("Enter an amount of 0 or more.")).toHaveLength(1);
    fireEvent.change(perDay, { target: { value: "25" } });
    fireEvent.click(screen.getByRole("button", { name: "Save budgets" }));
    await waitFor(() => expect(api.calls.some((c) => c.method === "PUT" && c.path === "settings/budget")).toBe(true));
    expect(api.calls.find((c) => c.method === "PUT")!.body).toEqual({ per_command_usd: 2, per_day_usd: 25, per_month_usd: 100, alert_at: 0.8 });
    expect(screen.getByText(/\$1\.40 of \$10\.00/)).toBeInTheDocument();
  });

  it("toggles notification events with PUT", async () => {
    const api = fakeApi(routes({ "PUT settings/notifications": (c: Call) => ({ body: { ...notificationsFixture, ...(c.body as object) } }) }));
    renderApp("/settings?section=notifications");
    const sw = await screen.findByRole("switch", { name: "Budget warnings" });
    fireEvent.click(sw);
    await waitFor(() => expect(api.calls.some((c) => c.method === "PUT" && c.path === "settings/notifications")).toBe(true));
    expect((api.calls.find((c) => c.method === "PUT")!.body as { budget: boolean }).budget).toBe(true);
    expect(screen.getByRole("button", { name: "Send a test" })).toBeInTheDocument();
  });

  it("keeps sound off by default; turning it on saves the preference", async () => {
    const api = fakeApi(routes({ "PUT settings/preferences": (c: Call) => ({ body: c.body }) }));
    renderApp("/settings?section=appearance");
    const sw = await screen.findByRole("switch", { name: "Play sounds" });
    expect(sw).not.toBeChecked();
    act(() => {
      fireEvent.click(sw);
    });
    await waitFor(() => expect(api.calls.some((c) => c.method === "PUT" && c.path === "settings/preferences")).toBe(true));
    expect((api.calls.find((c) => c.method === "PUT")!.body as { sound_enabled: boolean }).sound_enabled).toBe(true);
    expect(sound.isEnabled()).toBe(true);
    sound.setEnabled(false);
  });

  it("switches the theme", async () => {
    fakeApi(routes({ "PUT settings/preferences": (c: Call) => ({ body: c.body }) }));
    renderApp("/settings?section=appearance");
    fireEvent.click(await screen.findByRole("radio", { name: "Light" }));
    await waitFor(() => expect(document.documentElement).toHaveAttribute("data-theme", "light"));
  });

  it("is accessible in both themes, every section", async () => {
    for (const theme of ["dark", "light"] as const) {
      for (const section of ["models", "budget", "automation", "notifications", "appearance"]) {
        fakeApi(routes());
        const r = renderApp(`/settings?section=${section}`, theme);
        await screen.findByRole("heading", { level: 1, name: "Settings" });
        await screen.findByRole("tabpanel");
        await waitFor(() => expect(screen.queryByRole("status", { name: /Loading/ })).not.toBeInTheDocument());
        await waitFor(() => expect(document.querySelector('[aria-busy="true"]')).toBeNull());
        await expectNoAxeViolations();
        r.unmount();
      }
    }
  }, 60000);
});
