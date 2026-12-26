import { expect, test } from "@playwright/test";
import { agentRunsCommand, watch } from "./helpers";

// Session Activity and Calls (redesign WP4): the same recorded Guard calls, read as a log and as a table.

test("a session shows Activity and Calls from recorded Guard decisions", async ({ page }) => {
  const w = watch(page);
  agentRunsCommand("e2e-claude-wp4", "npm test");
  await page.goto("/agents/sessions");
  await expect(page.getByRole("main").getByText("claude-code").first()).toBeVisible();
  await page.getByRole("main").getByText("claude-code").first().click();

  await page.getByRole("tab", { name: "Activity" }).click();
  await expect(page.getByRole("main")).toContainText("shell");

  await page.getByRole("tab", { name: "Calls", exact: true }).click();
  await expect(page.getByRole("table").or(page.getByRole("main"))).toContainText("shell");

  expect(w.problems()).toEqual([]);
});
