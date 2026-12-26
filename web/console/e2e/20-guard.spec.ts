import { expect, test } from "@playwright/test";
import { agentRunsCommand, deviceCalls, holdToConfirm, kestiro, watch, withFingerprint } from "./helpers";

// Guard: agents seen through the coding-agent hooks, the policy from `kestiro guard init`, Stop agents
// for one agent and for every agent, resume with a reason, and the same state in `kestiro guard status`.

test.describe.configure({ mode: "serial" });

const guardStatus = () => kestiro(["guard", "status"]).stdout;

test("agents and sessions come from real Guard decisions", async ({ page }) => {
  const w = watch(page);
  agentRunsCommand("e2e-claude-2", "npm test");
  await page.goto("/agents");
  const list = page.getByRole("main");
  await expect(list.getByText("claude-code").first()).toBeVisible();
  await expect(list.getByText("Coding agent").first()).toBeVisible();
  await list.getByText("claude-code").first().click();
  await expect(page.getByRole("heading", { level: 1 })).toContainText("claude-code");

  await page.goto("/agents/sessions");
  await expect(page.getByRole("main").getByText("claude-code").first()).toBeVisible();
  await page.getByRole("main").getByText("claude-code").first().click();
  // A session shows each recorded call and Guard's decision. Regression: every call a policy rule
  // allowed was shown (and counted) as "Approved by a person", because hook records always carry
  // an empty approval id.
  const calls = page.getByRole("list", { name: "Recorded calls" });
  await expect(calls).toContainText("shell");
  await expect(calls).toContainText("Allowed");
  await expect(calls).not.toContainText("Approved by a person");
  const totals = page.getByRole("list", { name: "Session totals" }).getByRole("listitem").filter({ hasText: "Approved by a person" });
  await expect(totals).toContainText("0");
  expect(w.problems()).toEqual([]);
});

test("the policy from kestiro guard init is listed and readable", async ({ page }) => {
  const w = watch(page);
  await page.goto("/agents/policies");
  const row = page.getByRole("row").filter({ hasText: "billing-bot" });
  await expect(row).toContainText("Not signed");
  await expect(row).toContainText("Monitor");
  await row.getByRole("link").first().click();
  await expect(page.getByRole("main").getByText(/rules?/i).first()).toBeVisible();
  expect(w.problems()).toEqual([]);
});

// Regression: at 390 px the policy table squashed the policy's name to one letter, because its
// minimum width was smaller than the fixed columns (axe also flagged the overlapping sort buttons).
test("on a phone the policy name stays readable", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/agents/policies");
  const link = page.getByRole("row").filter({ hasText: "billing-bot" }).getByRole("link").first();
  await expect(link).toBeVisible();
  const cell = link.locator("xpath=ancestor::*[@role='gridcell' or self::td][1]");
  const { visible, needed } = await cell.evaluate((el) => ({ visible: el.clientWidth, needed: (el.querySelector("a") as HTMLElement).scrollWidth }));
  expect(visible, "the policy column shows the whole name").toBeGreaterThanOrEqual(needed);
});

test("stop one agent from the console, see it in guard status, then resume with a reason", async ({ page }) => {
  const w = watch(page, deviceCalls);
  const finger = await withFingerprint(page);
  await page.goto("/stop");
  const some = page.locator("section", { has: page.getByRole("heading", { name: "One team or one agent" }) });
  await some.getByRole("combobox", { name: "Agent to stop" }).click();
  await page.getByRole("option", { name: /claude-code/ }).click();
  await holdToConfirm(page, /^Stop claude-code/);

  const stopped = page.locator("section", { has: page.getByRole("heading", { name: "Stopped now" }) });
  await expect(stopped).toContainText("claude-code");
  await expect.poll(guardStatus, { timeout: 5_000 }).toMatch(/Stopped:.*claude-code/s);

  // The stopped agent's next action is refused by the hook.
  const refused = agentRunsCommand("e2e-claude-3", "ls");
  expect(refused.stdout + refused.stderr).toMatch(/deny|stopped/i);

  // Resume needs a reason.
  await stopped.getByRole("button", { name: "Resume" }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toBeVisible();
  const confirm = dialog.getByRole("button", { name: "Resume" });
  await dialog.getByRole("textbox").fill("ok");
  await expect(confirm).toBeDisabled();
  await dialog.getByRole("textbox").fill("Checked the session; the commands were expected.");
  await confirm.click();
  // The reason alone does not lift the stop: the person confirms on their device.
  await expect(page.getByRole("dialog", { name: "Confirm it is you" })).toContainText("claude-code");
  expect(guardStatus()).toMatch(/Stopped:.*claude-code/s);
  await finger.confirm();
  await expect(dialog).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "Stopped now" })).toHaveCount(0);
  await expect.poll(guardStatus, { timeout: 5_000 }).toContain("No agents are stopped.");

  // Past stops keep who stopped, why and who resumed.
  const past = page.locator("section", { has: page.getByRole("heading", { name: "Past stops" }) });
  await expect(past).toContainText("claude-code");
  await expect(past).toContainText("Resumed");
  expect(w.problems()).toEqual([]);
});

test("a stop from the terminal shows in the open console at once; resume from the console", async ({ page }) => {
  const w = watch(page, deviceCalls);
  const finger = await withFingerprint(page);
  await page.goto("/overview");
  await expect(page.getByRole("heading", { level: 1, name: "Overview" })).toBeVisible();
  kestiro(["guard", "kill", "--all", "--reason", "Suspicious outbound traffic during the e2e run"]);
  // No reload: the kill switch event arrives over the live stream.
  await expect(page.getByText(/Every agent is stopped|agents are stopped|All agents stopped/i).first()).toBeVisible({ timeout: 5_000 });
  expect(guardStatus()).toMatch(/Stopped:.*all agents/is);

  await page.goto("/stop");
  const stopped = page.locator("section", { has: page.getByRole("heading", { name: "Stopped now" }) });
  await expect(stopped).toContainText("Suspicious outbound traffic during the e2e run");
  await stopped.getByRole("button", { name: "Resume" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("textbox").fill("Traffic was the e2e test itself.");
  await dialog.getByRole("button", { name: "Resume" }).click();
  await finger.confirm();
  await expect(dialog).toHaveCount(0);
  await expect.poll(guardStatus, { timeout: 5_000 }).toContain("No agents are stopped.");
  expect(w.problems()).toEqual([]);
});

/** Resumes every agent from the Stop agents page, with a reason, and waits until Guard agrees. */
async function resumeFromStopPage(page: import("@playwright/test").Page, reason: string) {
  const finger = await withFingerprint(page);
  await page.goto("/stop");
  const stopped = page.locator("section", { has: page.getByRole("heading", { name: "Stopped now" }) });
  await stopped.getByRole("button", { name: "Resume" }).click();
  await page.getByRole("dialog").getByRole("textbox").fill(reason);
  await page.getByRole("dialog").getByRole("button", { name: "Resume" }).click();
  await finger.confirm();
  await expect.poll(guardStatus, { timeout: 5_000 }).toContain("No agents are stopped.");
}

test("holding Ctrl+Shift+. on the Findings page stops every agent; a short press does not", async ({ page }) => {
  const w = watch(page, deviceCalls);
  await page.goto("/findings");
  await expect(page.getByRole("heading", { level: 1, name: "Findings" })).toBeVisible();
  const control = page.getByRole("button", { name: /^Stop agents/ });
  await expect(control).toHaveCount(1);
  // A short press only focuses the control.
  await page.keyboard.down("Control");
  await page.keyboard.down("Shift");
  await page.keyboard.down("Period");
  await page.waitForTimeout(200);
  await page.keyboard.up("Period");
  await page.keyboard.up("Shift");
  await page.keyboard.up("Control");
  await expect(control).toBeFocused();
  await page.waitForTimeout(1200);
  expect(guardStatus()).toContain("No agents are stopped.");
  // Held for over a second, it stops every agent.
  await page.locator("h1").first().click();
  await page.keyboard.down("Control");
  await page.keyboard.down("Shift");
  await page.keyboard.down("Period");
  await page.waitForTimeout(1400);
  await page.keyboard.up("Period");
  await page.keyboard.up("Shift");
  await page.keyboard.up("Control");
  await expect.poll(guardStatus, { timeout: 5_000 }).toMatch(/Stopped:.*all agents/is);
  await expect(page.getByRole("button", { name: /^Stop agents: .*stopped/ })).toBeVisible();
  await resumeFromStopPage(page, "End of the e2e keyboard stop check.");
  expect(w.problems()).toEqual([]);
});

test("Stop agents works on the first press while the account menu is open", async ({ page }) => {
  const w = watch(page, deviceCalls);
  await page.goto("/findings");
  await page.getByRole("button", { name: /^Account menu/ }).click();
  await expect(page.getByRole("menu")).toBeVisible();
  const box = (await page.getByRole("button", { name: /^Stop agents/ }).boundingBox())!;
  await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
  await page.mouse.down();
  await page.waitForTimeout(1400);
  await page.mouse.up();
  await expect.poll(guardStatus, { timeout: 5_000 }).toMatch(/Stopped:.*all agents/is);
  await resumeFromStopPage(page, "End of the e2e open-menu stop check.");
  expect(w.problems()).toEqual([]);
});

test("on a phone, the Stop agents slot in the bottom bar stops every agent", async ({ page }) => {
  const w = watch(page, deviceCalls);
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/findings");
  const bar = page.getByRole("navigation", { name: "Main (bottom bar)" });
  const slot = bar.getByRole("button", { name: /^Stop agents/ });
  await expect(slot).toBeVisible();
  await expect(page.getByRole("button", { name: /^Stop agents/ })).toHaveCount(1);
  const box = (await slot.boundingBox())!;
  expect(box.height).toBeGreaterThanOrEqual(44);
  await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
  await page.mouse.down();
  await page.waitForTimeout(1400);
  await page.mouse.up();
  await expect.poll(guardStatus, { timeout: 5_000 }).toMatch(/Stopped:.*all agents/is);
  await expect(bar.getByRole("button", { name: /^Stop agents: / })).toBeVisible();
  await resumeFromStopPage(page, "End of the e2e phone stop check.");
  expect(w.problems()).toEqual([]);
});

test("Stop agents in the shell stops every agent; Escape closes the resume dialog", async ({ page }) => {
  const w = watch(page, deviceCalls);
  const finger = await withFingerprint(page);
  await page.goto("/findings");
  await holdToConfirm(page, /^Stop agents/);
  await expect.poll(guardStatus, { timeout: 5_000 }).toMatch(/Stopped:.*all agents/is);

  await page.goto("/stop");
  const stopped = page.locator("section", { has: page.getByRole("heading", { name: "Stopped now" }) });
  await stopped.getByRole("button", { name: "Resume" }).click();
  await expect(page.getByRole("dialog")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  expect(guardStatus()).toMatch(/Stopped:/);

  await stopped.getByRole("button", { name: "Resume" }).click();
  await page.getByRole("dialog").getByRole("textbox").fill("End of the e2e kill switch check.");
  await page.getByRole("dialog").getByRole("button", { name: "Resume" }).click();
  await finger.confirm();
  await expect.poll(guardStatus, { timeout: 5_000 }).toContain("No agents are stopped.");
  expect(w.problems()).toEqual([]);
});
