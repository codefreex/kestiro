import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { expect, type BrowserContext, type Page } from "@playwright/test";
import { shotsDir, stack } from "./env";

const appDir = resolve(dirname(fileURLToPath(import.meta.url)), "..");

export type Theme = "dark" | "light";
export const themes: Theme[] = ["dark", "light"];
export const viewports = [
  { name: "1440", width: 1440, height: 900 },
  { name: "1024", width: 1024, height: 768 },
  { name: "390", width: 390, height: 844 },
] as const;

/* ------------------------------------------------------------------ the CLI, on the same data */

export interface CliResult {
  code: number;
  stdout: string;
  stderr: string;
}

/** Runs `kestiro <args>` in the test project with the test home, like a person in a terminal. */
export function kestiro(args: string[], opts: { input?: string; allowFail?: boolean } = {}): CliResult {
  const s = stack();
  try {
    const stdout = execFileSync(s.bin, args, {
      cwd: s.project,
      env: { ...process.env, KESTIRO_HOME: s.home, NO_COLOR: "1" },
      input: opts.input,
      encoding: "utf8",
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
    });
    return { code: 0, stdout, stderr: "" };
  } catch (e) {
    const err = e as { status?: number; stdout?: string; stderr?: string };
    const r = { code: err.status ?? 1, stdout: String(err.stdout ?? ""), stderr: String(err.stderr ?? "") };
    if (!opts.allowFail) throw new Error(`kestiro ${args.join(" ")} exited ${r.code}\n${r.stdout}\n${r.stderr}`);
    return r;
  }
}

/** A coding agent (Gemini CLI, which cannot ask in its own prompt) tries to read the project's .env. */
export function agentReadsEnvFile(sessionId: string): CliResult {
  const s = stack();
  const input = JSON.stringify({ session_id: sessionId, cwd: s.project, tool_name: "read_file", tool_input: { absolute_path: join(s.project, ".env") } });
  return kestiro(["guard", "hook", "--agent", "gemini-cli"], { input, allowFail: true });
}

/** A coding agent (Claude Code) runs a harmless shell command. */
export function agentRunsCommand(sessionId: string, command: string): CliResult {
  const s = stack();
  const input = JSON.stringify({ session_id: sessionId, cwd: s.project, hook_event_name: "PreToolUse", tool_name: "Bash", tool_input: { command } });
  return kestiro(["guard", "hook", "--agent", "claude-code"], { input, allowFail: true });
}

/* ------------------------------------------------------------------ the recorded SQLite database */

interface SqliteDb {
  exec(sql: string): void;
  prepare(sql: string): { run(...a: unknown[]): unknown; get(...a: unknown[]): Record<string, unknown> | undefined; all(...a: unknown[]): Record<string, unknown>[] };
  close(): void;
}

function openDb(): SqliteDb {
  const req = createRequire(import.meta.url);
  const { DatabaseSync } = req("node:sqlite") as { DatabaseSync: new (f: string) => SqliteDb };
  return new DatabaseSync(stack().dbFile);
}

/**
 * Simulates an agent session against the recorded database, the way the Guard database proxy marks
 * it: the session is set on kestiro_session while the agent writes, then cleared. A person then
 * edits one row the agent did not touch.
 */
export function simulateAgentDamage(sessionId: string) {
  const db = openDb();
  try {
    db.prepare("UPDATE kestiro_session SET session_id = ?, actor = 'agent', txid = txid + 1 WHERE id = 1").run(sessionId);
    db.exec("UPDATE customers SET tier = 'none' WHERE id IN (1, 2)");
    db.exec("UPDATE orders SET status = 'refunded' WHERE id = 101");
    db.exec("DELETE FROM orders WHERE id = 104");
    db.exec("UPDATE kestiro_session SET session_id = NULL, actor = NULL WHERE id = 1");
    db.exec("UPDATE customers SET email = 'chen.li@example.test' WHERE id = 3");
  } finally {
    db.close();
  }
}

export function readRows(sql: string): Record<string, unknown>[] {
  const db = openDb();
  try {
    return db.prepare(sql).all();
  } finally {
    db.close();
  }
}

/* ------------------------------------------------------------------ the person's device */

/** Every call that waits for the person's device is answered 403 the first time. */
export const deviceCalls = ["POST /api/v1/guard/resume", "POST /api/v1/approvals/", "POST /api/v1/recoveries/"];

/**
 * Gives the page a fingerprint reader (Chrome's virtual authenticator). The passkey is kept next to
 * the throwaway test data, so later tests confirm with the device that an earlier one set up.
 */
export async function withFingerprint(page: Page) {
  const file = join(stack().e2eDir, "run", "passkey.json");
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
  });
  if (existsSync(file)) await cdp.send("WebAuthn.addCredential", { authenticatorId, credential: JSON.parse(readFileSync(file, "utf8")) });
  return {
    /** Answers "Confirm it is you", setting the device up the first time. */
    async confirm() {
      const dialog = page.getByRole("dialog", { name: "Confirm it is you" });
      const setUp = dialog.getByRole("button", { name: "Set up this device" });
      const ok = dialog.getByRole("button", { name: "Confirm" });
      await expect(setUp.or(ok)).toBeVisible();
      if (await setUp.isVisible()) await setUp.click();
      await ok.click();
      await expect(dialog).toHaveCount(0);
      const { credentials } = await cdp.send("WebAuthn.getCredentials", { authenticatorId });
      if (credentials[0]) writeFileSync(file, JSON.stringify(credentials[0]), { mode: 0o600 });
    },
  };
}

/* ------------------------------------------------------------------ page health */

export interface Watcher {
  problems(): string[];
  reset(): void;
}

/**
 * Collects console errors, uncaught errors and failed requests. `allow` lists expected 4xx answers as
 * "METHOD /api/v1/path" prefixes; an expected 5xx (the contract's 503 engine_unavailable) needs its
 * status in front: "503 POST /api/v1/path". Requests the browser cancels are not reported.
 */
export function watch(page: Page, allow: string[] = []): Watcher {
  let out: string[] = [];
  page.on("console", (m) => {
    // Chrome also logs every 4xx/5xx answer as "Failed to load resource"; the response check below
    // reports those (and lets the expected ones through).
    if (m.type() === "error" && !m.text().startsWith("Failed to load resource")) out.push(`console error: ${m.text()}`);
  });
  page.on("pageerror", (e) => out.push(`uncaught: ${e.message}`));
  page.on("response", (r) => {
    if (r.status() < 400) return;
    const u = new URL(r.url());
    const key = `${r.request().method()} ${u.pathname}`;
    if (r.status() < 500 && allow.some((a) => key.startsWith(a))) return;
    if (allow.some((a) => `${r.status()} ${key}`.startsWith(a))) return;
    out.push(`HTTP ${r.status()} ${key}`);
  });
  page.on("requestfailed", (r) => {
    const err = r.failure()?.errorText ?? "";
    // ERR_ABORTED is the browser cancelling a request (the page navigated away, or the app aborted
    // a fetch it no longer needs, like the live event stream on reload); the server did not fail.
    if (err.includes("ERR_ABORTED")) return;
    out.push(`request failed: ${r.method()} ${r.url()} ${err}`);
  });
  return {
    problems: () => [...out],
    reset: () => {
      out = [];
    },
  };
}

/** An open modal: a dialog, or an alert dialog (confirmations). */
export const modal = (page: Page) => page.getByRole("dialog").or(page.getByRole("alertdialog"));

/** Sets the theme the way the console remembers it, before any page script runs. */
export async function useTheme(context: BrowserContext, theme: Theme) {
  await context.addInitScript((t) => window.localStorage.setItem("kestiro.theme", t), theme);
}

/** Waits until the page has its heading and no loading state is showing. */
export async function settle(page: Page) {
  await page.waitForLoadState("domcontentloaded");
  // Workspace views put their title in the top bar; other pages keep it in the page.
  await expect(page.locator("h1").first()).toBeVisible();
  await expect(page.getByRole("status").filter({ hasText: /^Loading/ })).toHaveCount(0);
  await page.waitForTimeout(300);
}

export async function horizontalOverflow(page: Page): Promise<number> {
  return page.evaluate(() => Math.max(document.documentElement.scrollWidth, document.body.scrollWidth) - document.documentElement.clientWidth);
}

let copyRules: [string, RegExp, string][] | null = null;
async function rules() {
  if (!copyRules) {
    const file = pathToFileURL(join(appDir, "scripts", "check-copy.mjs")).href;
    copyRules = ((await import(file)) as { COPY_RULES: [string, RegExp, string][] }).COPY_RULES;
  }
  return copyRules;
}

/** Internal words (docs/analysis/prd-gap-analysis.md section 7) in the text a person can see. */
export async function bannedWords(page: Page): Promise<string[]> {
  const text = await page.evaluate(() => document.body.innerText);
  const found: string[] = [];
  for (const [rule, re] of await rules()) {
    const r = new RegExp(re.source, re.flags.includes("g") ? re.flags : re.flags + "g");
    for (const m of text.matchAll(r)) {
      const at = m.index ?? 0;
      found.push(`${rule}: "${m[0]}" in "…${text.slice(Math.max(0, at - 40), at + 40).replace(/\s+/g, " ")}…"`);
    }
  }
  return found;
}

const axePath = createRequire(join(appDir, "package.json")).resolve("axe-core/axe.min.js");

export interface AxeViolation {
  id: string;
  impact: string | null;
  help: string;
  nodes: { target: string[]; failureSummary?: string }[];
}

/** Runs axe-core (WCAG 2.0/2.1/2.2 A and AA) on the page. */
export async function axe(page: Page): Promise<AxeViolation[]> {
  if (!(await page.evaluate(() => "axe" in window))) await page.addScriptTag({ path: axePath });
  return page.evaluate(async () => {
    const w = window as unknown as { axe: { run: (ctx: unknown, opts: unknown) => Promise<{ violations: AxeViolation[] }> } };
    const r = await w.axe.run(document, { runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"] }, resultTypes: ["violations"] });
    return r.violations.map((v) => ({ id: v.id, impact: v.impact, help: v.help, nodes: v.nodes.slice(0, 5).map((n) => ({ target: n.target, failureSummary: n.failureSummary })) }));
  });
}

export function describeAxe(vs: AxeViolation[]): string[] {
  return vs.map((v) => `${v.id} (${v.impact}): ${v.help} at ${v.nodes.map((n) => n.target.join(" ")).join(" | ")}`);
}

/** Tabs into the page and checks the focused element shows a focus indicator. */
export async function focusIsVisible(page: Page, presses = 3): Promise<{ ok: boolean; what: string }> {
  await page.locator("body").click({ position: { x: 1, y: 1 } }).catch(() => {});
  for (let i = 0; i < presses; i++) await page.keyboard.press("Tab");
  return page.evaluate(() => {
    const el = document.activeElement as HTMLElement | null;
    if (!el || el === document.body) return { ok: false, what: "nothing focused" };
    const cs = getComputedStyle(el);
    const outline = cs.outlineStyle !== "none" && parseFloat(cs.outlineWidth) > 0;
    const ring = cs.boxShadow !== "none" && cs.boxShadow !== "";
    const what = `${el.tagName.toLowerCase()}${el.getAttribute("aria-label") ? `[aria-label="${el.getAttribute("aria-label")}"]` : ""} "${(el.innerText || "").slice(0, 30)}"`;
    return { ok: el.matches(":focus-visible") && (outline || ring), what };
  });
}

export async function evidenceShot(page: Page, name: string) {
  mkdirSync(shotsDir, { recursive: true });
  await page.screenshot({ path: join(shotsDir, `${name}.png`), fullPage: true });
}

/** Holds a hold-to-confirm control (the Stop agents button) for longer than its 1 second. */
export async function holdToConfirm(page: Page, name: RegExp | string) {
  const btn = page.getByRole("button", { name }).first();
  await btn.focus();
  await page.keyboard.down("Enter");
  await page.waitForTimeout(1400);
  await page.keyboard.up("Enter");
}
