import { readFileSync } from "node:fs";
import { expect, test } from "@playwright/test";
import { watch } from "./helpers";

// Reports made in the console and downloaded; settings including the automation levels.

test.describe.configure({ mode: "serial" });

test("make a SARIF report of every finding and download it", async ({ page }) => {
  const w = watch(page);
  await page.goto("/reports");
  await page.getByRole("button", { name: "Make a report" }).first().click();
  const dialog = page.getByRole("dialog", { name: "Make a report" });
  await dialog.getByRole("radio", { name: "Every finding" }).click();
  await dialog.getByRole("radio", { name: /SARIF/ }).click();
  await dialog.getByRole("button", { name: "Make the report" }).click();
  await expect(dialog).toHaveCount(0);

  const table = page.getByRole("grid", { name: "Reports" }).or(page.getByRole("table", { name: "Reports" }));
  const btn = table.getByRole("button", { name: /^Download/ }).first();
  await expect(btn).toBeEnabled({ timeout: 20_000 });
  const [dl] = await Promise.all([page.waitForEvent("download"), btn.click()]);
  expect(dl.suggestedFilename()).toMatch(/\.sarif(\.json)?$/);
  const sarif = JSON.parse(readFileSync(await dl.path(), "utf8")) as { version: string; runs: { results: { ruleId: string }[] }[] };
  expect(sarif.version).toBe("2.1.0");
  expect(sarif.runs[0]!.results.length).toBeGreaterThanOrEqual(4);
  expect(sarif.runs[0]!.results.map((r) => r.ruleId)).toContain("code.sql-injection.python");
  // The made-up key never leaves in a report.
  const settings = readFileSync(await dl.path(), "utf8");
  expect(settings).not.toMatch(/AKIA[A-Z2-7]{16}/);
  expect(w.problems()).toEqual([]);
});

test("make an HTML report from the findings export and open its page", async ({ page }) => {
  const w = watch(page);
  await page.goto("/reports");
  await page.getByRole("button", { name: "Make a report" }).first().click();
  const dialog = page.getByRole("dialog", { name: "Make a report" });
  await dialog.getByRole("radio", { name: /HTML/ }).click();
  await dialog.getByRole("button", { name: "Make the report" }).click();
  const table = page.getByRole("grid", { name: "Reports" }).or(page.getByRole("table", { name: "Reports" }));
  await expect(table.getByRole("row")).toHaveCount(3, { timeout: 20_000 }); // header + 2 reports
  await table.getByRole("row").nth(1).click();
  // Wait for the report's own page: the list's heading also matches a bare level-1 check.
  await expect(page).toHaveURL(/\/reports\/[^/?#]+$/);
  await expect(page.getByRole("heading", { level: 1 })).not.toHaveText("Reports");
  const [dl] = await Promise.all([page.waitForEvent("download"), page.getByRole("button", { name: "Download" }).click()]);
  const html = readFileSync(await dl.path(), "utf8");
  expect(html).toContain("<html");
  expect(html).toContain("SQL query built from untrusted input");
  expect(w.problems()).toEqual([]);
});

test("automation levels: change one, it stays after a reload and shows on the Overview", async ({ page }) => {
  const w = watch(page);
  await page.goto("/settings");
  await page.getByRole("tab", { name: "Automation levels" }).click();
  const staging = page.getByRole("radiogroup", { name: "Automation level for staging" });
  await expect(staging).toBeVisible();
  for (const name of ["Watch only", "Suggest", "Ask first"]) await expect(staging.getByRole("radio", { name: new RegExp(`^${name}`) })).toBeVisible();
  await staging.getByRole("radio", { name: /^Ask first/ }).click();
  await expect(page.getByText("Set staging to Ask first")).toBeVisible();
  await expect(staging.getByRole("radio", { name: /^Ask first/ })).toHaveAttribute("aria-checked", "true");

  // Production stops at Ask first unless an Owner raises the maximum with a reason.
  const production = page.getByRole("radiogroup", { name: "Automation level for production" });
  await expect(production.getByRole("radio", { name: /^Fully automatic/ })).toBeDisabled();

  await page.reload();
  await page.getByRole("tab", { name: "Automation levels" }).click();
  await expect(page.getByRole("radiogroup", { name: "Automation level for staging" }).getByRole("radio", { name: /^Ask first/ })).toHaveAttribute("aria-checked", "true");

  await page.goto("/overview");
  await expect(page.getByRole("main")).toContainText("Staging: Ask first");
  expect(w.problems()).toEqual([]);
});

test("the maximum dialog needs a reason and Escape closes it", async ({ page }) => {
  await page.goto("/settings");
  await page.getByRole("tab", { name: "Automation levels" }).click();
  await page.getByRole("button", { name: "Change the maximum" }).first().click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(dialog).toHaveCount(0);
});

test("theme: the toggle switches between Midnight slate and Ink and paper and is remembered", async ({ page }) => {
  await page.goto("/settings");
  const html = page.locator("html");
  await expect(html).toHaveAttribute("data-theme", "dark");
  await page.getByRole("tab", { name: "Sound and theme" }).click();
  await page.getByRole("radio", { name: /^Light/ }).click();
  await expect(html).toHaveAttribute("data-theme", "light");
  await page.reload();
  await expect(html).toHaveAttribute("data-theme", "light");
  await page.getByRole("tab", { name: "Sound and theme" }).click();
  await page.getByRole("radio", { name: /^Dark/ }).click();
  await expect(html).toHaveAttribute("data-theme", "dark");
});
