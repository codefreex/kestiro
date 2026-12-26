import * as React from "react";
import { render, type RenderResult } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { axe } from "vitest-axe";
import { expect } from "vitest";
import { createQueryClient } from "../src/api/queryClient";
import { AppProviders, AppRoutes } from "../src/app/App";
import type { RouteId } from "../src/app/routeMeta";
import { routeModules } from "../src/app/routes";

export function testQueryClient() {
  const qc = createQueryClient();
  qc.setDefaultOptions({ queries: { ...qc.getDefaultOptions().queries, retry: false, refetchInterval: false, refetchOnWindowFocus: false, staleTime: 0 } });
  return qc;
}

/** Render the whole app at `path`, in a theme. */
export function renderApp(path = "/", theme: "dark" | "light" = "dark"): RenderResult {
  window.localStorage.setItem("kestiro.theme", theme);
  return render(
    <AppProviders queryClient={testQueryClient()}>
      <MemoryRouter initialEntries={[path]}>
        <AppRoutes />
      </MemoryRouter>
    </AppProviders>,
  );
}

/** Render a single component with the app's providers and a router. */
export function renderWithProviders(ui: React.ReactElement, { path = "/", theme = "dark" }: { path?: string; theme?: "dark" | "light" } = {}) {
  window.localStorage.setItem("kestiro.theme", theme);
  return render(
    <AppProviders queryClient={testQueryClient()}>
      <MemoryRouter initialEntries={[path]}>{ui}</MemoryRouter>
    </AppProviders>,
  );
}

// Contrast cannot be measured in jsdom (no CSS); @kestiro/ui's token tests cover it.
const AXE_OPTIONS = { rules: { "color-contrast": { enabled: false } } };

export async function expectNoAxeViolations(root: Element = document.body) {
  const results = await axe(root, AXE_OPTIONS);
  const summary = results.violations.map((v) => `${v.id}: ${v.help} -> ${v.nodes.map((n) => `${n.target.join(" ")} ${n.html.slice(0, 160)}`).join(", ")}`);
  expect(summary).toEqual([]);
}

/** Loads lazy page modules ahead of the tests (the first import can take over a second under load). */
export async function warmPages(...ids: RouteId[]) {
  await Promise.all(["overview" as RouteId, ...ids].map((id) => routeModules[id]()));
}
