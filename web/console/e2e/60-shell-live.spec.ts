import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { expect, test } from "@playwright/test";
import { stack } from "./env";
import { kestiro, watch } from "./helpers";

// The shell (overview, command palette, shortcuts), Coverage, Fixes, and a scan started in the
// terminal reaching the open console over the live event stream.

test.describe.configure({ mode: "serial" });

test("the overview shows this computer's real state", async ({ page }) => {
  const w = watch(page);
  await page.goto("/overview");
  const main = page.getByRole("main");
  await expect(main.getByText("shop-api").first()).toBeVisible();
  await expect(main).toContainText("Agents guarded");
  await expect(main).toContainText(/open findings in all/);
  // Activity from this run (stops, approvals, recoveries) is listed.
  await expect(main.getByRole("heading", { name: "Recent activity" })).toBeVisible();
  await expect(main.getByText("No activity yet")).toHaveCount(0);
  expect(w.problems()).toEqual([]);
});

test("command palette opens with Ctrl+K, finds a page, and Escape closes it", async ({ page }) => {
  await page.goto("/overview");
  await expect(page.getByRole("heading", { level: 1, name: "Overview" })).toBeVisible();
  await page.keyboard.press("Control+k");
  const palette = page.getByRole("dialog", { name: "Command palette" });
  await expect(palette).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(palette).toHaveCount(0);

  await page.keyboard.press("Control+k");
  // Type only once the search box has focus; keys pressed while the dialog is still opening go elsewhere.
  await expect(page.getByRole("dialog", { name: "Command palette" }).getByRole("combobox")).toBeFocused();
  await page.keyboard.type("Recovery");
  // Wait for the filtered list to settle on Recovery before choosing it.
  await expect(page.getByRole("dialog", { name: "Command palette" }).getByRole("option", { name: /^Go to Recovery/ }).first()).toHaveAttribute("aria-selected", "true");
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/\/recovery$/);

  // g then f goes to Findings.
  await page.locator("h1").first().click();
  await page.keyboard.press("g");
  await page.keyboard.press("f");
  await expect(page).toHaveURL(/\/findings/);

  // ? opens the shortcut help; Escape closes it.
  await page.keyboard.press("Shift+?");
  await expect(page.getByRole("dialog")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);
});

test("coverage: areas, playbooks and an area's detail load from the real engine", async ({ page }) => {
  const w = watch(page);
  await page.goto("/coverage");
  await expect(page.getByText("Code and supply chain").first()).toBeVisible();
  await expect(page.getByRole("main")).toContainText(/open findings/);
  await page.getByRole("tab", { name: "Playbooks" }).click();
  await expect(page.getByRole("main")).not.toContainText("This page could not load");
  await page.getByRole("tab", { name: "Areas" }).click();
  await page.getByText("Code and supply chain").first().click();
  await expect(page.getByRole("heading", { level: 1 })).toContainText("Code and supply chain");
  expect(w.problems()).toEqual([]);
});

test("fixes: with no model connected, Fix says what to do instead of failing silently", async ({ page }) => {
  // Starting a fix needs a model; the page explains what to connect.
  // The contract answers 503 engine_unavailable with what is missing (docs/api/local-api.md).
  const w = watch(page, ["503 POST /api/v1/findings/"]);
  await page.goto("/findings/KST-1");
  await page.getByRole("button", { name: "Fix", exact: true }).first().click();
  const dialog = page.getByRole("dialog");
  if (await dialog.isVisible().catch(() => false)) {
    await dialog.getByRole("button", { name: /Start|Fix|Write/ }).last().click();
  }
  await expect(page.getByText(/model/i).filter({ hasText: /connect|model/ }).first()).toBeVisible({ timeout: 15_000 });
  await page.goto("/fixes");
  await expect(page.getByRole("main")).not.toContainText("This page could not load");
  expect(w.problems()).toEqual([]);
});

test("a scan run in the terminal updates the open Findings page without a reload", async ({ page }) => {
  const w = watch(page);
  const s = stack();
  await page.goto("/findings");
  const count = page.getByText(/^Showing \d+ of \d+ findings?/);
  await expect(count).toBeVisible();
  const before = Number((await count.textContent())!.match(/of (\d+)/)![1]);

  writeFileSync(join(s.project, "admin.py"), ["import subprocess", "from flask import request", "", "def run():", '    cmd = request.args.get("cmd")', "    return subprocess.run(cmd, shell=True)", ""].join("\n"));
  kestiro(["scan", "--no-review"]);
  await expect(count).not.toHaveText(new RegExp(`of ${before} findings`), { timeout: 15_000 });
  const after = Number((await count.textContent())!.match(/of (\d+)/)![1]);
  expect(after).toBeGreaterThan(before);
  await expect(page.getByText(/admin\.py/).first()).toBeVisible();

  // The scan is listed on the Runtime monitoring page's live events.
  await page.goto("/runtime");
  await expect(page.getByRole("main").getByText(/Finished scanning shop-api/).first()).toBeVisible();
  expect(w.problems()).toEqual([]);
});
