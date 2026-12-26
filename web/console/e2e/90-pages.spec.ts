import { expect, test } from "@playwright/test";
import { axe, bannedWords, describeAxe, evidenceShot, focusIsVisible, horizontalOverflow, settle, themes, useTheme, viewports, watch } from "./helpers";

// Every main page, at 1440x900, 1024x768 and 390x844, in both themes, against the real console and
// the data the flows before this file left behind. Checks per page and size: no horizontal page
// overflow, no console errors or uncaught errors, no failed requests, no axe (WCAG 2.2 AA) violations,
// no internal words in visible text, and a visible keyboard focus. One full-page screenshot per page
// and theme at 1440 and 390 goes to <KESTIRO_E2E_DIR>/shots.
const pages: { name: string; path: string; heading: RegExp | string }[] = [
  { name: "overview", path: "/overview", heading: "Overview" },
  { name: "findings", path: "/findings", heading: "Findings" },
  { name: "finding-detail", path: "/findings/KST-1", heading: "SQL query built from untrusted input" },
  { name: "scans", path: "/scans", heading: "Scans" },
  { name: "fixes", path: "/fixes", heading: "Fixes" },
  { name: "fix-memory", path: "/fix-memory", heading: "Fix memory" },
  { name: "live-tests", path: "/live-tests", heading: "Live tests" },
  { name: "disclosure", path: "/disclosure", heading: "Disclosure" },
  { name: "reports", path: "/reports", heading: "Reports" },
  { name: "agents", path: "/agents", heading: "Agents" },
  { name: "agent-sessions", path: "/agents/sessions", heading: "Agents" },
  { name: "agent-policies", path: "/agents/policies", heading: "Agents" },
  { name: "approvals", path: "/approvals", heading: "Approvals" },
  { name: "recovery", path: "/recovery", heading: "Recovery" },
  { name: "runtime", path: "/runtime", heading: "Runtime monitoring" },
  { name: "assets", path: "/assets", heading: "Assets" },
  { name: "accounts", path: "/accounts", heading: "Accounts" },
  { name: "incidents", path: "/incidents", heading: "Incidents" },
  { name: "coverage", path: "/coverage", heading: "Coverage" },
  { name: "protection-tests", path: "/protection-tests", heading: "Protection tests" },
  { name: "model-tests", path: "/model-tests", heading: "Model tests" },
  { name: "threads", path: "/threads", heading: "Threads" },
  { name: "new-thread", path: "/threads/new", heading: "New thread" },
  { name: "memory", path: "/memory", heading: "Memory" },
  { name: "computers", path: "/computers", heading: "Computers" },
  { name: "scheduled-jobs", path: "/scheduled-jobs", heading: "Scheduled jobs" },
  { name: "skills", path: "/skills", heading: "Skills" },
  { name: "extensions", path: "/extensions", heading: "Extensions" },
  { name: "settings", path: "/settings", heading: "Settings" },
  { name: "stop-agents", path: "/stop", heading: "Stop agents" },
];

for (const theme of themes) {
  test.describe(`${theme} theme`, () => {
    test.beforeEach(async ({ context }) => {
      await useTheme(context, theme);
    });

    for (const pg of pages) {
      test(`${pg.name} at three sizes`, async ({ page }) => {
        const w = watch(page);
        const failures: string[] = [];
        for (const vp of viewports) {
          await page.setViewportSize({ width: vp.width, height: vp.height });
          w.reset();
          await page.goto(pg.path);
          await settle(page);
          await expect(page.locator("h1").first()).toHaveText(pg.heading);
          await expect(page.locator("html")).toHaveAttribute("data-theme", theme);
          await expect(page.getByText("This page could not load")).toHaveCount(0);

          const at = `${pg.name} ${theme} ${vp.name}`;
          const over = await horizontalOverflow(page);
          if (over > 1) failures.push(`${at}: page scrolls sideways by ${over}px`);
          for (const b of await bannedWords(page)) failures.push(`${at}: internal word ${b}`);
          for (const v of describeAxe(await axe(page))) failures.push(`${at}: axe ${v}`);
          if (vp.name !== "1024") await evidenceShot(page, `${pg.name}-${theme}-${vp.name}`);
          const focus = await focusIsVisible(page);
          if (!focus.ok) failures.push(`${at}: no visible focus after Tab (${focus.what})`);
          for (const p of w.problems()) failures.push(`${at}: ${p}`);
        }
        expect(failures, failures.join("\n")).toEqual([]);
      });
    }
  });
}
