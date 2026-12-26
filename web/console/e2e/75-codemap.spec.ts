import { expect, test, type Page } from "@playwright/test";
import { axe, describeAxe, evidenceShot, themes, useTheme, watch } from "./helpers";

// The code map on the real test project (a real `kestiro scan --no-review`): the map, the tree,
// selection both ways, "Open in list", how the input travels, the phone layout, both themes.
// Spec: docs/design/redesign-spec.md section 6 and WP3.

const MAP = process.env.KESTIRO_CODEMAP_PATH ?? "/findings/map";

const mapCanvas = (page: Page) => page.getByTestId("codemap-canvas");
const tree = (page: Page) => page.getByRole("tree");

/** Whether this browser offers the 3D view (hardware WebGL 2). */
async function has3D(page: Page): Promise<boolean> {
  return (await page.getByRole("tab", { name: "3D" }).getAttribute("aria-disabled")) !== "true";
}

async function openMap(page: Page, query = "") {
  await page.goto(`${MAP}${query}`);
  await expect(page.getByTestId("codemap-title")).toContainText("with open findings", { timeout: 20_000 });
}

test.describe.configure({ mode: "serial" });

test("the map shows the files with open findings, in 3D on a desktop with WebGL", async ({ page }) => {
  const w = watch(page);
  await openMap(page);
  await expect(page.getByTestId("codemap-title")).toContainText(/files? with open findings, out of \d+ files in the project/);
  await expect(page.getByRole("treeitem", { name: /^app\.py\s?,/ })).toBeVisible();
  // With WebGL 2 on a graphics card, 3D is the default and draws one block per file. Without one
  // (software GL on a CI machine) the page says why and shows the flat map instead.
  if (!(await has3D(page))) {
    await expect(mapCanvas(page)).toHaveAttribute("data-view", "2d");
    await expect(page.getByText(/WebGL 2|without the graphics card/)).toBeVisible();
    test.skip(true, "No hardware 3D in this browser; the flat map is covered by the other tests.");
  }
  await expect(mapCanvas(page)).toHaveAttribute("data-view", "3d");
  const scene = page.getByTestId("repo-map-3d");
  await expect(scene).toHaveAttribute("data-instances", /^\d+$/, { timeout: 20_000 });
  const filesWithFindings = await tree(page).getByRole("treeitem").count();
  expect(Number(await scene.getAttribute("data-instances"))).toBe(filesWithFindings);
  expect(Number(await scene.getAttribute("data-first-frame-ms"))).toBeGreaterThan(0);
  expect(w.problems()).toEqual([]);
});

test("clicking a block opens that file's findings and how the input travels; Open in list filters by file", async ({ page }) => {
  const w = watch(page);
  await openMap(page);
  await page.getByRole("tab", { name: "Flat" }).click();
  const block = mapCanvas(page).getByRole("button", { name: /^app\.py\./ });
  await block.click();
  await expect(block).toHaveAttribute("aria-pressed", "true");
  await expect(page.getByRole("treeitem", { name: /^app\.py\s?,/ })).toHaveAttribute("aria-selected", "true");
  const panel = page.getByTestId("codemap-selection");
  await expect(panel.getByRole("heading", { name: "app.py" })).toBeVisible();
  await panel.getByRole("button", { name: /SQL query built from untrusted input/ }).click();
  const flow = panel.getByRole("list", { name: "How the input travels" });
  await expect(flow).toBeVisible({ timeout: 20_000 });
  await expect(flow.getByRole("button").first()).toContainText("Input enters");
  await expect(flow.getByRole("button").last()).toContainText("Reaches");
  await expect(panel.locator("[data-highlight]")).toContainText("cur.execute");

  await panel.getByRole("link", { name: "Open in list" }).click();
  await expect(page).toHaveURL(/\/findings\?q=/);
  expect(decodeURIComponent(page.url())).toContain("file~app.py");
  await expect(page.getByText(/Showing 1 of 1 finding/)).toBeVisible();
  expect(w.problems()).toEqual([]);
});

test("the tree selects on the map, by keyboard", async ({ page }) => {
  await openMap(page);
  await page.getByRole("tab", { name: "Flat" }).click();
  const first = tree(page).getByRole("treeitem").first();
  await first.focus();
  await page.keyboard.press("End");
  await page.keyboard.press("Enter");
  const id = await tree(page).getByRole("treeitem").last().getAttribute("data-node-id");
  await expect(mapCanvas(page).locator(`[data-node-id="${id}"]`)).toHaveAttribute("aria-pressed", "true");
  await expect(page.getByTestId("codemap-selection")).toBeVisible();
});

for (const theme of themes) {
  test(`desktop, ${theme}: axe is clean in 3D and flat, with a file and its data flow open`, async ({ page, context }) => {
    await useTheme(context, theme);
    await page.setViewportSize({ width: 1440, height: 900 });
    await openMap(page);
    if (await has3D(page)) {
      await expect(page.getByTestId("repo-map-3d")).toHaveAttribute("data-instances", /^\d+$/, { timeout: 20_000 });
      await page.waitForTimeout(400);
      expect(describeAxe(await axe(page))).toEqual([]);
      await evidenceShot(page, `codemap-3d-1440-${theme}`);
    }

    await page.getByRole("tab", { name: "Flat" }).click();
    await mapCanvas(page).getByRole("button", { name: /^app\.py\./ }).click();
    await page.getByTestId("codemap-selection").getByRole("button", { name: /SQL query built from untrusted input/ }).click();
    await expect(page.getByRole("list", { name: "How the input travels" })).toBeVisible({ timeout: 20_000 });
    expect(describeAxe(await axe(page))).toEqual([]);
    await evidenceShot(page, `codemap-flat-flow-1440-${theme}`);
    // Put the 3D view back as the remembered choice for the next test.
    if (await has3D(page)) await page.getByRole("tab", { name: "3D" }).click();
  });

  test(`phone, ${theme}: the flat map and the tree, axe clean`, async ({ page, context }) => {
    await useTheme(context, theme);
    await page.setViewportSize({ width: 390, height: 844 });
    await openMap(page);
    await expect(mapCanvas(page)).toHaveAttribute("data-view", "2d");
    await expect(page.getByTestId("repo-map-3d")).toHaveCount(0);
    await expect(tree(page)).toBeVisible();
    expect(describeAxe(await axe(page))).toEqual([]);
    await evidenceShot(page, `codemap-flat-390-${theme}`);
    await mapCanvas(page).getByRole("button", { name: /^app\.py\./ }).click();
    await page.getByTestId("codemap-selection").getByRole("button", { name: /SQL query built from untrusted input/ }).click();
    await expect(page.getByRole("list", { name: "How the input travels" })).toBeVisible({ timeout: 20_000 });
    expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
    expect(describeAxe(await axe(page))).toEqual([]);
    await evidenceShot(page, `codemap-flow-390-${theme}`);
  });
}

for (const theme of themes) {
  test(`the finding page shows where the file sits and how the input travels (${theme})`, async ({ page, context }) => {
    await useTheme(context, theme);
    await page.setViewportSize({ width: 1440, height: 900 });
    // The SQL injection in app.py, from the real scan.
    await openMap(page, "?file=app.py");
    const panel = page.getByTestId("codemap-selection");
    await panel.getByRole("button", { name: /SQL query built from untrusted input/ }).click();
    await panel.getByRole("link", { name: /Open finding/ }).click();
    await expect(page.getByText(/^app\.py has \d+ open findings?; it is one of \d+ files? with open findings/)).toBeVisible({ timeout: 20_000 });
    await expect(page.getByRole("list", { name: "How the input travels" })).toBeVisible({ timeout: 20_000 });
    await page.getByRole("link", { name: "Open the map" }).scrollIntoViewIfNeeded();
    await evidenceShot(page, `codemap-finding-locator-1440-${theme}`);
  });
}

test("Reduce motion: the 3D view still draws, and nothing keeps rendering at rest", async ({ browser }) => {
  const context = await browser.newContext({ reducedMotion: "reduce", storageState: test.info().project.use.storageState as string, baseURL: test.info().project.use.baseURL });
  const page = await context.newPage();
  await openMap(page);
  test.skip(!(await has3D(page)), "No hardware 3D in this browser.");
  await expect(page.getByTestId("repo-map-3d")).toHaveAttribute("data-instances", /^\d+$/, { timeout: 20_000 });
  await page.waitForTimeout(500);
  const renders = () => page.evaluate(() => (window as unknown as { __kestiroCodemap?: { renders: number } }).__kestiroCodemap?.renders ?? -1);
  const a = await renders();
  await page.waitForTimeout(1500);
  expect(await renders()).toBe(a);
  await context.close();
});
