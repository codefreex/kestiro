import { expect, test } from "@playwright/test";
import { deviceCalls, kestiro, modal, readRows, simulateAgentDamage, watch, withFingerprint } from "./helpers";

// Recovery: the stack recorded a SQLite shop database with `kestiro recover capture`. An agent session
// changes and deletes rows, then a person edits another row. The console previews the undo, applies it
// after approval (the agent's changes go back, the person's edit stays), checks it, and undoes it.

test.describe.configure({ mode: "serial" });

const SESSION = "sess-e2e-agent-1";
const state = () => ({
  customers: readRows("SELECT id, tier, email FROM customers ORDER BY id"),
  orders: readRows("SELECT id, status FROM orders ORDER BY id"),
});

test("preview, apply, check and undo an agent's changes", async ({ page }) => {
  const w = watch(page, deviceCalls);
  const finger = await withFingerprint(page);
  const original = state();
  simulateAgentDamage(SESSION);
  const damaged = state();
  expect(damaged.orders.find((o) => o.id === 104)).toBeUndefined();
  expect(kestiro(["recover", "sessions"]).stdout).toContain(SESSION);

  await page.goto("/recovery");
  const sessions = page.locator("section", { has: page.getByRole("heading", { name: "Agent sessions that changed data" }) });
  await expect(sessions).toContainText("4 changes", { timeout: 10_000 });
  await expect(sessions).toContainText("customers, orders");
  await sessions.getByRole("button", { name: "Preview undo" }).first().click();

  // The preview writes nothing and shows what goes back and what is kept.
  await expect(page.getByRole("heading", { level: 1 })).toContainText("Recovery of 1 agent session");
  await expect(page.getByRole("button", { name: "Approve and apply" })).toBeVisible({ timeout: 20_000 });
  const impact = page.getByRole("list", { name: "Impact" });
  await expect(impact).toContainText("Rows");
  expect(state()).toEqual(damaged);

  // Escape closes the confirmation without applying.
  await page.getByRole("button", { name: "Approve and apply" }).click();
  await expect(modal(page)).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(modal(page)).toHaveCount(0);
  expect(state()).toEqual(damaged);

  await page.getByRole("button", { name: "Approve and apply" }).click();
  await modal(page).getByRole("button", { name: "Approve and apply" }).click();

  // In this environment the automation level is Suggest, so a person approves the change of data
  // first; nothing changes until then.
  await expect(page.getByRole("status").filter({ hasText: "Waiting for approval" })).toBeVisible();
  expect(state()).toEqual(damaged);
  const recoveryUrl = page.url();
  await page.getByRole("link", { name: "Open the approval" }).click();
  await page.getByRole("button", { name: /^Approve/ }).first().click();
  // A click is not enough to write a database: nothing changes until the person's device confirms.
  await expect(page.getByRole("dialog", { name: "Confirm it is you" })).toBeVisible();
  expect(state()).toEqual(damaged);
  await finger.confirm();
  await expect(page.getByText(/^Approved/).first()).toBeVisible();
  await page.goto(recoveryUrl);
  await expect(page.getByRole("button", { name: "Undo this recovery" })).toBeVisible({ timeout: 20_000 });

  // The agent's changes are back; the person's later edit is kept.
  const after = state();
  expect(after.orders).toEqual(original.orders);
  expect(after.customers.find((c) => c.id === 1)?.tier).toBe("gold");
  expect(after.customers.find((c) => c.id === 2)?.tier).toBe("silver");
  expect(after.customers.find((c) => c.id === 3)?.email).toBe("chen.li@example.test");

  await page.getByRole("button", { name: "Check the result" }).click();
  await expect(page.getByRole("main").getByText("Every row matches the preview").first()).toBeVisible({ timeout: 15_000 });

  // Undo the recovery: back to how it was just before it was applied.
  await page.getByRole("button", { name: "Undo this recovery" }).click();
  const dialog = modal(page);
  await dialog.getByRole("textbox").fill("Restoring the state to compare with the support ticket.");
  await dialog.getByRole("button", { name: "Undo this recovery" }).click();
  await finger.confirm();
  await expect(page.getByText(/Recovery undone/)).toBeVisible({ timeout: 20_000 });
  expect(state()).toEqual(damaged);

  await page.goto("/recovery");
  await expect(page.getByRole("list", { name: "Recoveries" })).toContainText(/Undone/i);
  expect(w.problems()).toEqual([]);
});
