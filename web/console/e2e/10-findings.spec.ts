import { expect, test, type Page } from "@playwright/test";
import { kestiro, watch } from "./helpers";

// Findings from a real `kestiro scan --no-review` of the test project: the triage list (grouped by
// status), filters, the split detail pane and the full page, bulk status changes with undo, and the
// same state seen from the CLI.

interface CliFinding {
  id: string;
  status: string;
  title: string;
}
const cliFindings = (): CliFinding[] => JSON.parse(kestiro(["findings", "list", "--json", "--status", "open,fixing,fixed,accepted,not-reproduced"]).stdout) as CliFinding[];
const cliStatus = (id: string) => cliFindings().find((f) => f.id === id)?.status;

const list = (page: Page) => page.getByRole("list", { name: "Findings" });
const row = (page: Page, id: string) => list(page).locator("[data-finding-row]").filter({ hasText: id });
/** The Done group (fixed, risk accepted, not reproduced) starts collapsed; its header shows the count. */
const doneGroup = (page: Page) => list(page).getByRole("button", { name: /^Done/ });

test.describe.configure({ mode: "serial" });

test("the list shows what the scan found, with customer words", async ({ page }) => {
  const w = watch(page);
  await page.goto("/findings");
  await expect(page.getByText("Showing 4 of 4 findings")).toBeVisible();
  await expect(row(page, "KST-1")).toContainText("SQL query built from untrusted input");
  await expect(row(page, "KST-1")).toContainText("Unconfirmed");
  await expect(row(page, "KST-2")).toContainText("AWS secret access key in the code");
  await expect(row(page, "KST-2")).toContainText("Likely");
  await expect(row(page, "KST-2")).toContainText("Critical");
  // The made-up key itself is never shown.
  const ids = cliFindings().map((f) => f.id);
  expect(ids.sort()).toEqual(["KST-1", "KST-2", "KST-3", "KST-4"]);
  expect(w.problems()).toEqual([]);
});

test("filters narrow the list, live in the address, and clear", async ({ page }) => {
  const w = watch(page);
  await page.goto("/findings");
  const q = page.getByRole("searchbox", { name: "Filter query" });
  await q.fill("status:open severity:critical");
  await q.press("Enter");
  await expect(page.getByText("Showing 2 of 2 findings")).toBeVisible();
  await expect(row(page, "KST-1")).toBeVisible();
  await expect(row(page, "KST-2")).toBeVisible();
  await expect(row(page, "KST-4")).toHaveCount(0);
  expect(decodeURIComponent(page.url())).toContain("severity:critical");

  // Reloading keeps the filter.
  await page.reload();
  await expect(page.getByText("Showing 2 of 2 findings")).toBeVisible();

  // A filter that matches nothing says so. The flask advisory is low, so this
  // uses a file that is not in the project.
  await q.fill("status:open file:no-such-e2e-file");
  await q.press("Enter");
  await expect(page.getByText("Nothing matches these filters")).toBeVisible();
  await page.getByRole("button", { name: "Clear filters" }).first().click();
  await expect(page.getByText(/Showing 4 of 4 findings/)).toBeVisible();
  expect(w.problems()).toEqual([]);
});

test("the detail pane and full page show the finding, its location and how to fix it", async ({ page }) => {
  const w = watch(page);
  await page.goto("/findings");
  await row(page, "KST-1").getByText("SQL query built from untrusted input").click();
  const pane = page.getByTestId("finding-pane");
  await expect(pane.getByRole("heading", { level: 2, name: "SQL query built from untrusted input" })).toBeVisible();
  await expect(pane.getByText("app.py:11", { exact: true })).toBeVisible();
  await pane.getByRole("link", { name: "Open full page" }).click();
  await expect(page.getByRole("heading", { level: 1, name: "SQL query built from untrusted input" })).toBeVisible();
  await expect(page.getByText("app.py, line 11")).toBeVisible();
  await expect(page.getByText("CWE-89")).toBeVisible();
  await expect(page.getByRole("heading", { name: "How to fix it" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Not reproduced yet" })).toBeVisible();

  // The secret finding shows the snippet with the key hidden.
  await page.goto("/findings/KST-2");
  await expect(page.getByRole("heading", { level: 1, name: "AWS secret access key in the code" })).toBeVisible();
  await expect(page.getByText(/\[hidden\]/).first()).toBeVisible();
  expect(w.problems()).toEqual([]);
});

test("Escape closes the accept-risk dialog without changing anything", async ({ page }) => {
  await page.goto("/findings/KST-4");
  await page.getByRole("button", { name: "Accept risk" }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(dialog).toHaveCount(0);
  expect(cliStatus("KST-4")).toBe("open");
});

test("bulk: mark two findings not reproduced, then undo from the toast", async ({ page }) => {
  const w = watch(page);
  await page.goto("/findings");
  await expect(page.getByText("Showing 4 of 4 findings")).toBeVisible();
  await page.getByRole("checkbox", { name: "Select KST-3" }).check();
  await page.getByRole("checkbox", { name: "Select KST-4" }).check();
  await page.getByRole("button", { name: "Not reproduced" }).click();
  const dialog = page.getByRole("dialog", { name: /Mark 2 findings not reproduced/ });
  await expect(dialog).toBeVisible();
  await dialog.getByRole("textbox", { name: "What you checked" }).fill("Ran the request against a local copy; the version check does not apply here.");
  await dialog.getByRole("button", { name: "Mark not reproduced" }).click();
  await expect(dialog).toHaveCount(0);
  const toast = page.getByRole("status").or(page.getByRole("alert")).filter({ hasText: "Marked 2 findings not reproduced" });
  await expect(toast).toBeVisible();
  // They move to the Done group.
  await expect(doneGroup(page)).toContainText("2");
  expect(cliStatus("KST-3")).toBe("not_reproduced");
  expect(cliStatus("KST-4")).toBe("not_reproduced");

  await toast.getByRole("button", { name: "Undo" }).click();
  await expect(doneGroup(page)).toHaveCount(0);
  expect(cliStatus("KST-3")).toBe("open");
  expect(cliStatus("KST-4")).toBe("open");
  expect(w.problems()).toEqual([]);
});

test("accept the risk of one finding with reason, approver and expiry; reopen it", async ({ page }) => {
  const w = watch(page);
  await page.goto("/findings");
  await page.getByRole("checkbox", { name: "Select KST-4" }).check();
  await page.getByRole("button", { name: "Accept risk" }).click();
  const dialog = page.getByRole("dialog", { name: /Accept the risk of KST-4/ });
  // Saving with nothing filled in shows what is missing and changes nothing.
  await dialog.getByRole("button", { name: "Accept the risk" }).click();
  await expect(dialog).toBeVisible();
  expect(cliStatus("KST-4")).toBe("open");
  await dialog.getByRole("textbox", { name: "Reason" }).fill("Only used by an internal tool behind the VPN until the upgrade ships.");
  await dialog.getByRole("textbox", { name: "Approved by" }).fill("Ana Ruiz");
  const expires = new Date(Date.now() + 30 * 864e5).toISOString().slice(0, 10);
  await dialog.getByLabel("Expires on").fill(expires);
  await dialog.getByRole("button", { name: "Accept the risk" }).click();
  await expect(dialog).toHaveCount(0);
  await expect(doneGroup(page)).toContainText("1");
  expect(cliStatus("KST-4")).toBe("accepted");

  // Find it again with a filter and reopen it.
  const q = page.getByRole("searchbox", { name: "Filter query" });
  await q.fill("status:accepted");
  await q.press("Enter");
  await expect(row(page, "KST-4")).toBeVisible();
  await page.getByRole("checkbox", { name: "Select KST-4" }).check();
  await page.getByRole("button", { name: "Reopen" }).click();
  await expect(page.getByText("Nothing matches these filters")).toBeVisible();
  expect(cliStatus("KST-4")).toBe("open");
  expect(w.problems()).toEqual([]);
});

test("a change made in the terminal shows up in the open console", async ({ page }) => {
  const w = watch(page);
  const id = cliFindings().find((f) => f.title.startsWith("flask 3.0.0"))!.id;
  await page.goto(`/findings/${id}`);
  await expect(page.getByRole("heading", { level: 1 })).toContainText("flask 3.0.0");
  kestiro(["findings", "update", id, "--status", "fixing"]);
  // No reload: the live event stream (or the next refetch) brings the new status in.
  await expect(page.locator("main").getByText("Being fixed", { exact: true }).first()).toBeVisible({ timeout: 15_000 });
  kestiro(["findings", "update", id, "--status", "open"]);
  await expect(page.locator("main").getByText("Open", { exact: true }).first()).toBeVisible({ timeout: 15_000 });
  expect(w.problems()).toEqual([]);
});
