import { describe, expect, it } from "vitest";
import { configure, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expectNoAxeViolations, renderWithProviders } from "../../../test/render";
import { fakeApi } from "../../../test/server";
import { AICheckTab } from "./AICheckTab";
import type { AICheckSettings, GuardSettings } from "../../api";

configure({ asyncUtilTimeout: 5000 });

const models = [
  { ref: "anthropic:claude-haiku-5-5", provider: "anthropic", model: "claude-haiku-5-5", local: false, price_known: true },
  { ref: "ollama:qwen4", provider: "ollama", model: "qwen4", local: true, price_known: false },
];

function guard(ai: Partial<AICheckSettings> = {}): GuardSettings {
  return { ai_check: { enabled: false, model: "", timeout_seconds: 0, ...ai }, models, default_timeout_seconds: 10, max_timeout_seconds: 20 };
}

// A PUT echoes the saved settings back, as the real server does.
function api(initial: GuardSettings) {
  return fakeApi({
    "GET settings/guard": initial,
    "PUT settings/guard": (c) => ({ body: { ...initial, ai_check: c.body as AICheckSettings } }),
  });
}

describe("Settings: AI result check", () => {
  it("is off by default and says what turning it on does", async () => {
    api(guard());
    renderWithProviders(<AICheckTab />);
    expect(await screen.findByRole("heading", { name: "AI result check" })).toBeInTheDocument();
    expect(screen.getByText("Off by default")).toBeInTheDocument();
    expect(screen.getByRole("switch", { name: /Check tool results/ })).not.toBeChecked();
    await expectNoAxeViolations();
  });

  it("will not let the check be turned on without a model", async () => {
    api(guard());
    renderWithProviders(<AICheckTab />);
    await screen.findByRole("heading", { name: "AI result check" });
    await userEvent.click(screen.getByRole("switch", { name: /Check tool results/ }));
    expect(screen.getByRole("button", { name: "Save" })).toHaveAttribute("aria-disabled", "true");
    expect(screen.getByText("Choose a model before turning the check on.")).toBeInTheDocument();
  });

  it("turns the check on with the chosen model", async () => {
    const a = api(guard({ model: "anthropic:claude-haiku-5-5" }));
    renderWithProviders(<AICheckTab />, { theme: "light" });
    await screen.findByRole("heading", { name: "AI result check" });
    await userEvent.click(screen.getByRole("switch", { name: /Check tool results/ }));
    await userEvent.click(screen.getByRole("button", { name: "Save" }));
    const put = await screen.findByText("AI result check turned on");
    expect(put).toBeInTheDocument();
    const call = a.calls.find((c) => c.method === "PUT" && c.path === "settings/guard");
    expect(call?.body).toEqual({ enabled: true, model: "anthropic:claude-haiku-5-5", timeout_seconds: 0 });
  });

  it("says when the settings cannot be loaded", async () => {
    fakeApi({ "GET settings/guard": { status: 500, body: { title: "Nope", status: 500, code: "internal" } } });
    renderWithProviders(<AICheckTab />);
    expect(await screen.findByText("Could not load the AI result check")).toBeInTheDocument();
  });
});
