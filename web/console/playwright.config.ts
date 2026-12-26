import { defineConfig } from "@playwright/test";
import { join } from "node:path";
import { e2eDir, readStackState } from "./e2e/env";

// Browser tests of the local console against a real `kestiro ui` (README.md, "Browser tests").
// Start the console first (`node e2e/stack.mjs start`), or run everything with `pnpm e2e`.
// Uses the Chrome installed on this machine (channel "chrome"); Playwright's own browsers are not needed.
const state = readStackState();

export default defineConfig({
  testDir: "e2e",
  fullyParallel: false,
  workers: 1,
  retries: 0,
  timeout: 90_000,
  expect: { timeout: 10_000 },
  reporter: [["list"]],
  // Failure screenshots and traces land next to the evidence screenshots, outside the repository.
  outputDir: join(e2eDir, "shots", "failures"),
  use: {
    baseURL: state?.address,
    channel: "chrome",
    headless: true,
    screenshot: "only-on-failure",
    trace: "off",
    viewport: { width: 1440, height: 900 },
    actionTimeout: 15_000,
    navigationTimeout: 20_000,
  },
  projects: [
    { name: "sign-in", testMatch: /auth\.setup\.ts/ },
    {
      name: "console",
      testMatch: /.*\.spec\.ts/,
      dependencies: ["sign-in"],
      use: { storageState: join(e2eDir, "run", "auth.json") },
    },
  ],
});
