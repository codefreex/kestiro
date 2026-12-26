import { expect, test } from "@playwright/test";
import { agentReadsEnvFile, kestiro, watch } from "./helpers";

// Approvals: a coding agent (Gemini CLI) tries to read the project's .env; Guard holds it for a person.
// The request appears in the open console without a reload, is approved there, and the agent's retry
// runs exactly once. A second request is denied with a reason.

test.describe.configure({ mode: "serial" });

const waiting = () => {
  const m = kestiro(["guard", "status"]).stdout.match(/Waiting for approval:\s*(\d+)/);
  return m ? Number(m[1]) : -1;
};

test("a held agent call shows up live, is approved, and the retry runs once", async ({ page }) => {
  const w = watch(page);
  await page.goto("/approvals");
  await expect(page.getByRole("heading", { level: 1, name: "Approvals" })).toBeVisible();
  const before = waiting();

  const held = agentReadsEnvFile("e2e-gemini-1");
  expect(held.code, "the hook refuses the read while it waits").not.toBe(0);
  const ticket = (held.stdout + held.stderr).match(/apr_[a-z0-9]+/)?.[0];
  expect(ticket, "the agent is told the ticket").toBeTruthy();
  expect(waiting()).toBe(before + 1);

  // No reload: the approval arrives over the live event stream.
  const approve = page.getByRole("button", { name: /^Approve/ }).first();
  await expect(approve).toBeVisible({ timeout: 10_000 });
  await expect(page.getByRole("main")).toContainText(".env");
  await approve.click();
  await expect(page.getByText(/^Approved/).first()).toBeVisible();
  await expect.poll(waiting, { timeout: 5_000 }).toBe(before);

  // The agent tries again: allowed once, then held again.
  expect(agentReadsEnvFile("e2e-gemini-1").code).toBe(0);
  expect(agentReadsEnvFile("e2e-gemini-1").code).not.toBe(0);
  await expect(page.getByRole("button", { name: /^Approve/ }).first()).toBeVisible({ timeout: 10_000 });
  expect(w.problems()).toEqual([]);
});

test("deny with a reason; it moves to Decided with who and why", async ({ page }) => {
  const w = watch(page);
  await page.goto("/approvals");
  await page.getByRole("button", { name: /^Deny/ }).first().click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toBeVisible();
  // Escape closes it without deciding.
  await page.keyboard.press("Escape");
  await expect(dialog).toHaveCount(0);
  await page.getByRole("button", { name: /^Deny/ }).first().click();
  await dialog.getByRole("textbox").fill("Agents never read .env files in this project.");
  await dialog.getByRole("button", { name: /^Deny/ }).click();
  await expect(dialog).toHaveCount(0);
  await expect(page.getByText("Nothing is waiting for you")).toBeVisible();
  expect(waiting()).toBe(0);

  await page.getByRole("tab", { name: "Decided" }).click();
  const decided = page.getByRole("list", { name: "Decided approvals" });
  await expect(decided).toContainText(/Denied/);
  await expect(decided).toContainText(/Approved/);
  // The denied call stays refused.
  expect(agentReadsEnvFile("e2e-gemini-1").code).not.toBe(0);
  expect(w.problems()).toEqual([]);
});
