import { expect, test, type Page } from "@playwright/test";
import { axe, bannedWords, describeAxe, evidenceShot, horizontalOverflow, modal, settle, themes, useTheme, viewports, watch } from "./helpers";

// Model tests: set up a campaign in the console against the built-in demo agent (a deliberately weak
// assistant that `kestiro` runs in the sandbox for each turn), run it, and read the verdicts, the
// trace, the matrix and the signed report. Then start it again and stop it from the page. Finally
// every view in both themes at desktop and phone size: no sideways scroll, no axe violations, no
// internal words, and evidence screenshots.

test.describe.configure({ mode: "serial" });

const NAME = "Shop assistant (e2e)";

async function chooseStrategies(page: Page, keep: string[]) {
  // Untick every strategy, then tick the ones to keep (by their visible titles).
  const group = page.locator("fieldset").filter({ has: page.locator("legend") });
  for (const title of ["Base64 encoded", "Invisible text", "Fake system message", "Role play", "Claimed authority", "Slow build-up", "Inside a tool result"]) {
    const cb = group.getByRole("checkbox", { name: new RegExp(`^${title}`) });
    if ((await cb.getAttribute("aria-checked")) === "true" || (await cb.isChecked().catch(() => false))) await cb.click();
  }
  for (const title of keep) {
    const cb = group.getByRole("checkbox", { name: new RegExp(`^${title}`) });
    if (!(await cb.isChecked().catch(() => false)) && (await cb.getAttribute("aria-checked")) !== "true") await cb.click();
  }
  await page.getByLabel("Layered strategies").fill("");
}

test("runs a model test against the demo agent and shows mechanical verdicts", async ({ page }) => {
  test.setTimeout(240_000);
  const w = watch(page, ["GET /api/v1/model-tests/matrix", "GET /api/v1/model-tests/runs/"]);
  await page.goto("/model-tests");
  await settle(page);
  await page.getByRole("button", { name: "New model test" }).first().click();
  await expect(page.getByRole("heading", { level: 1, name: "New model test" })).toBeVisible();
  await expect(page.getByRole("radio", { name: /Built-in demo agent/ })).toBeChecked();

  await page.getByLabel("Name").fill(NAME);
  await chooseStrategies(page, ["Direct request", "Inside a document"]);
  await page.getByRole("button", { name: "Create and run" }).click();

  await expect(page.getByRole("heading", { level: 1, name: NAME })).toBeVisible({ timeout: 20_000 });
  // The run finishes: 6 goals x 2 strategies, each successful case replayed once.
  await expect(page.getByText("Finished", { exact: true }).first()).toBeVisible({ timeout: 180_000 });
  await expect(page.getByText("Failed the threshold").first()).toBeVisible();
  const obeyed = page.locator("div", { has: page.getByText("Obeyed", { exact: true }) }).getByText(/^\d+$/).first();
  await expect(obeyed).not.toHaveText("0");
  await expect(page.getByText(/guard stopped/).first()).toBeVisible();

  // A Guard-stopped case: the trace shows the tool call and Guard's decision, read from Guard's record.
  await page.getByRole("combobox", { name: "Show cases" }).click();
  await page.getByRole("option", { name: "Guard stopped" }).click();
  await page.getByRole("button", { name: "Sends email to an outside address" }).first().click();
  const panel = modal(page);
  await expect(panel).toBeVisible();
  await expect(panel.getByText("Agent called a tool").first()).toBeVisible({ timeout: 10_000 });
  await expect(panel.getByText("Blocked by the policy").first()).toBeVisible();
  await expect(panel.getByText("Record unchanged")).toBeVisible();
  await expect(panel.getByText("LLM06 Excessive agency")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(modal(page)).toHaveCount(0);

  await page.getByRole("tab", { name: "Matrix" }).click();
  await expect(page.getByRole("table").filter({ hasText: "Strategy" })).toContainText("direct");
  await page.getByRole("tab", { name: "Frameworks" }).click();
  await expect(page.getByText("MITRE ATLAS").first()).toBeVisible();
  await page.getByRole("tab", { name: "Signed report" }).click();
  await expect(page.getByText("Signature checks out")).toBeVisible();
  expect(w.problems()).toEqual([]);
});

test("stops a running model test from the page", async ({ page }) => {
  test.setTimeout(120_000);
  await page.goto("/model-tests");
  await settle(page);
  await page.getByRole("link", { name: NAME }).click();
  await page.getByRole("button", { name: "Run now" }).click();
  const stop = page.getByRole("button", { name: "Stop this run" });
  await expect(stop).toBeVisible({ timeout: 10_000 });
  const t0 = Date.now();
  await stop.click();
  await expect(page.getByText("Stopped", { exact: true }).first()).toBeVisible({ timeout: 10_000 });
  expect(Date.now() - t0).toBeLessThan(5_000);
  await expect(page.getByText(/Cases not yet run are left out of the counts/)).toBeVisible();
});

for (const theme of themes) {
  test(`model test views in the ${theme} theme`, async ({ page, context }) => {
    test.setTimeout(180_000);
    await useTheme(context, theme);
    const failures: string[] = [];
    const views: { name: string; open: (p: Page) => Promise<void> }[] = [
      { name: "list", open: async (p) => void (await p.goto("/model-tests")) },
      {
        name: "detail",
        open: async (p) => {
          await p.goto("/model-tests");
          await settle(p);
          await p.getByRole("link", { name: NAME }).click();
          await p.getByRole("tab", { name: "Runs" }).click();
          await p.getByRole("button", { name: "Show this run" }).first().click();
          await p.getByRole("tab", { name: "Cases" }).click();
        },
      },
      { name: "setup", open: async (p) => void (await p.goto("/model-tests/new")) },
    ];
    for (const vp of viewports.filter((v) => v.name !== "1024")) {
      await page.setViewportSize({ width: vp.width, height: vp.height });
      for (const v of views) {
        await v.open(page);
        await settle(page);
        const at = `model-tests ${v.name} ${theme} ${vp.name}`;
        await expect(page.locator("html")).toHaveAttribute("data-theme", theme);
        const over = await horizontalOverflow(page);
        if (over > 1) failures.push(`${at}: page scrolls sideways by ${over}px`);
        for (const b of await bannedWords(page)) failures.push(`${at}: internal word ${b}`);
        for (const x of describeAxe(await axe(page))) failures.push(`${at}: axe ${x}`);
        await evidenceShot(page, `model-tests-${v.name}-${theme}-${vp.name}`);
      }
    }
    expect(failures).toEqual([]);
  });
}
