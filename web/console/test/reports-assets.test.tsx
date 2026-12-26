import { beforeAll, describe, expect, it, vi } from "vitest";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { configure } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expectNoAxeViolations, renderApp, warmPages } from "./render";
import { fakeApi } from "./server";
import { page } from "./fixtures";
import { assetFixture, baseRoutes, reportsFixture } from "./find-fixtures";

// Pages load lazily and the suite runs in parallel: allow 5 s for the first render.
configure({ asyncUtilTimeout: 5000 });
// Load the lazy page modules once, so the first test does not time out on the import.
beforeAll(() => warmPages("reports", "assets"), 60_000);

describe("reports", () => {
  const routes = (over: Record<string, unknown> = {}) => baseRoutes({ "GET reports": page(reportsFixture), "GET reports/rep_1": { body: reportsFixture[0] }, ...over });

  it("lists reports with status in words and downloads a ready one", async () => {
    const created = vi.fn(() => "blob:report");
    vi.stubGlobal("URL", Object.assign(URL, { createObjectURL: created, revokeObjectURL: vi.fn() }));
    const api = fakeApi(routes({ "GET reports/rep_1/download": { text: "{}" } }));
    renderApp("/reports");
    const table = await screen.findByRole("grid", { name: "Reports" });
    expect(within(table).getByText("Ready")).toBeInTheDocument();
    expect(within(table).getByText("Generating")).toBeInTheDocument();
    expect(within(table).getByText("SARIF")).toBeInTheDocument();
    const notReady = within(table).getByRole("button", { name: /Download Summary for leaders/ });
    expect(notReady).toHaveAttribute("aria-disabled", "true");
    fireEvent.click(within(table).getByRole("button", { name: "Download Findings (SARIF)" }));
    await waitFor(() => expect(api.calls.some((c) => c.path === "reports/rep_1/download")).toBe(true));
    await waitFor(() => expect(created).toHaveBeenCalled());
  });

  it("makes a SARIF report of open findings", async () => {
    const api = fakeApi(routes({ "POST reports": { status: 202, body: { id: "rep_3", kind: "findings", format: "sarif", status: "queued", created_at: "2026-12-20T10:00:00Z" } } }));
    renderApp("/reports");
    await screen.findByRole("grid", { name: "Reports" });
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "Make a report" }));
    const dialog = await screen.findByRole("dialog", { name: "Make a report" });
    for (const f of ["Markdown", "HTML", "JSON", "SARIF", "CSV"]) expect(within(dialog).getByRole("radio", { name: new RegExp(`^${f}`) })).toBeInTheDocument();
    await user.click(within(dialog).getByRole("radio", { name: /^SARIF/ }));
    await user.click(within(dialog).getByRole("button", { name: "Make the report" }));
    await waitFor(() => expect(api.calls.some((c) => c.method === "POST" && c.path === "reports")).toBe(true));
    expect(api.calls.find((c) => c.method === "POST" && c.path === "reports")!.body).toEqual({ kind: "findings", format: "sarif", filters: { status: ["open"] } });
    expect(await screen.findByText("Started the SARIF report")).toBeInTheDocument();
  });

  it("says what fills the page when there are no reports", async () => {
    fakeApi(routes({ "GET reports": page([]) }));
    renderApp("/reports");
    expect(await screen.findByRole("heading", { name: "No reports yet" })).toBeInTheDocument();
  });

  for (const theme of ["dark", "light"] as const) {
    it(`list, generator and detail have no accessibility violations (${theme})`, async () => {
      fakeApi(routes());
      const r = renderApp("/reports", theme);
      await screen.findByRole("grid", { name: "Reports" });
      await expectNoAxeViolations();
      r.unmount();
      const r2 = renderApp("/reports?new=1", theme);
      await screen.findByRole("dialog", { name: "Make a report" });
      await expectNoAxeViolations();
      r2.unmount();
      renderApp("/reports/rep_1", theme);
      await screen.findByText("Comes with a signed evidence file");
      await expectNoAxeViolations();
    });
  }
});

describe("assets", () => {
  const routes = (over: Record<string, unknown> = {}) =>
    baseRoutes({
      "GET assets": page([assetFixture(), assetFixture({ id: "ast_2", value: "api.example.com", kind: "host", status: "verified", env: "staging", expires_at: "2027-01-19T09:00:00Z" })]),
      "GET assets/ast_1": { body: assetFixture() },
      ...over,
    });

  it("lists assets with status in words", async () => {
    fakeApi(routes());
    renderApp("/assets");
    const table = await screen.findByRole("grid", { name: "Assets" });
    expect(within(table).getByText("Not verified")).toBeInTheDocument();
    expect(within(table).getByText("Verified")).toBeInTheDocument();
  });

  it("adds an asset and shows how to prove it by DNS TXT and by file", async () => {
    const api = fakeApi(routes({ "POST assets": { status: 201, body: assetFixture() } }));
    renderApp("/assets");
    await screen.findByRole("grid", { name: "Assets" });
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "Add an asset" }));
    const dialog = await screen.findByRole("dialog", { name: "Add an asset" });
    await user.type(within(dialog).getByRole("textbox", { name: "Domain" }), "example.com");
    await user.click(within(dialog).getByRole("button", { name: "Add the asset" }));
    await waitFor(() => expect(api.calls.some((c) => c.method === "POST" && c.path === "assets")).toBe(true));
    expect(api.calls.find((c) => c.method === "POST" && c.path === "assets")!.body).toEqual({ kind: "domain", value: "example.com", env: "production" });

    expect(await screen.findByRole("heading", { level: 1, name: "example.com" })).toBeInTheDocument();
    expect(screen.getByText("kestiro-verify=3f9a2c")).toBeInTheDocument();
    expect(screen.getByText("_kestiro-verify.example.com")).toBeInTheDocument();
    await user.click(screen.getByRole("tab", { name: "File on your site" }));
    expect(await screen.findByText("https://example.com/.well-known/kestiro-verify.txt")).toBeInTheDocument();
  });

  it("verifies with the chosen method and explains what was not found", async () => {
    const api = fakeApi(
      routes({ "POST assets/ast_1/verify": { body: { asset: assetFixture(), verified: false, tried: ["DNS TXT on example.com"], problems: ["No TXT record with the proof value was found."] } } }),
    );
    renderApp("/assets/ast_1");
    fireEvent.click(await screen.findByRole("button", { name: "Verify" }));
    await waitFor(() => expect(api.calls.some((c) => c.path === "assets/ast_1/verify")).toBe(true));
    expect(api.calls.find((c) => c.path === "assets/ast_1/verify")!.body).toEqual({ method: "dns" });
    expect(await screen.findByText("No TXT record with the proof value was found.")).toBeInTheDocument();
  });

  it("removes an asset only after confirming", async () => {
    const api = fakeApi(routes({ "DELETE assets/ast_1": { status: 204 } }));
    renderApp("/assets/ast_1");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Remove" }));
    const dialog = await screen.findByRole("alertdialog", { name: "Remove example.com?" }).catch(() => screen.findByRole("dialog", { name: "Remove example.com?" }));
    expect(api.calls.some((c) => c.method === "DELETE")).toBe(false);
    await user.click(within(dialog).getByRole("button", { name: "Remove the asset" }));
    await waitFor(() => expect(api.calls.some((c) => c.method === "DELETE" && c.path === "assets/ast_1")).toBe(true));
    expect(await screen.findByRole("grid", { name: "Assets" })).toBeInTheDocument();
  });

  it("says what fills the page when there are no assets", async () => {
    fakeApi(routes({ "GET assets": page([]) }));
    renderApp("/assets");
    expect(await screen.findByRole("heading", { name: "No assets yet" })).toBeInTheDocument();
    expect(screen.getByText("kestiro assets add example.com")).toBeInTheDocument();
  });

  for (const theme of ["dark", "light"] as const) {
    it(`list, add dialog and detail have no accessibility violations (${theme})`, async () => {
      fakeApi(routes());
      const r = renderApp("/assets", theme);
      await screen.findByRole("grid", { name: "Assets" });
      await expectNoAxeViolations();
      fireEvent.click(screen.getByRole("button", { name: "Add an asset" }));
      await screen.findByRole("dialog", { name: "Add an asset" });
      await expectNoAxeViolations();
      r.unmount();
      renderApp("/assets/ast_1", theme);
      await screen.findByText("kestiro-verify=3f9a2c");
      await expectNoAxeViolations();
    });
  }
});
