import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { existsSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { expect, test, type Page } from "@playwright/test";
import { stack } from "./env";
import { axe, bannedWords, describeAxe, deviceCalls, evidenceShot, holdToConfirm, horizontalOverflow, kestiro, useTheme, watch, withFingerprint } from "./helpers";

const INVESTIGATE = "Investigate KST-";

// Threads: a full run in real Chrome against the real `kestiro ui`. The model is a small local server
// that speaks the OpenAI-compatible Chat Completions API, so the run goes through Kestiro's real
// router (redaction, budget), tool gates, approvals, findings store and Stop agents. Only the
// model's words are scripted; everything else is the product.
//
// Flow: start a thread in the composer (it says where code goes first), watch the work line and the
// live step summary, approve the fix in the inline card, read the streamed answer with its sources,
// check the side panel (review queue, checkpoints, change list, run), then stop a second thread with
// Stop agents and check it ended within a second. Places that cannot take threads are refused.

test.describe.configure({ mode: "serial" });

let model: Server;
let modelURL = "";
let configFile = "";
let hadConfig: string | null = null;
const requests: string[] = [];

const FULL = "find auth bugs in this project and verify them";
const SLOW = "slow review of every file";

function reply(o: Record<string, unknown>) {
  return JSON.stringify(o);
}

/** The scripted model: answers by thread and by how many replies it already gave. */
function script(messages: { role: string; content: string }[]): { text: string; delayMs: number } {
  const system = messages.filter((m) => m.role === "system").map((m) => m.content).join("\n");
  if (!system.includes("security task agent")) return { text: "[]", delayMs: 0 }; // any other model job
  const firstUser = messages.find((m) => m.role === "user")?.content ?? "";
  const turns = messages.filter((m) => m.role === "assistant").length;
  const last = messages[messages.length - 1]?.content ?? "";
  if (firstUser.includes(SLOW)) return { text: reply({ say: "Still reading.", done: true }), delayMs: 60_000 };
  // Cite a source the thread really read: a ref from a tool result, never from the instructions.
  const all = messages.filter((m) => m.role === "user").map((m) => m.content).join("\n");
  const cite = (all.match(/\[(cit_[a-z0-9]{6,32})\]/) ?? [])[1];
  switch (turns) {
    case 0:
      return {
        text: reply({
          plan: ["Search the code for user input reaching SQL", "Check the recorded findings", "Make a tested fix for the SQL query", "Report with sources"],
          step: 1,
          say: "I will look for places where user input reaches a SQL query.",
          tool_calls: [{ tool: "code_search", args: { query: "users name execute SELECT request args" } }],
        }),
        delayMs: 0,
      };
    case 1:
      return { text: reply({ step: 2, say: "Now the findings Kestiro has already recorded.", tool_calls: [{ tool: "findings_query", args: {} }] }), delayMs: 0 };
    case 2:
      return { text: reply({ step: 3, say: "The SQL query is built by joining strings. I will prepare a fix.", tool_calls: [{ tool: "propose_fix", args: { id: "KST-1" } }] }), delayMs: 0 };
    default:
      return {
        text: reply({
          step: 4,
          done: true,
          say:
            `The users endpoint builds its SQL query from the name parameter ${cite ? `[${cite}]` : ""}. That is the SQL injection recorded as [KST-1]; ` +
            "it stays **likely** until a reproduced proof confirms it.\n\n- Use a parameterised query.\n- Rotate the AWS key in `settings.py`.\n\n" +
            (last.includes("Not run") ? "The fix was not made." : "A fix attempt ran on a local branch."),
        }),
        delayMs: 0,
      };
  }
}

async function api(page: Page, method: string, path: string, body?: unknown) {
  return page.evaluate(
    async ({ method, path, body }) => {
      const headers: Record<string, string> = { "Content-Type": "application/json", "X-Kestiro-Request": "1" };
      const secret = window.localStorage.getItem("kestiro.session");
      if (secret) headers["X-Kestiro-Session"] = secret;
      const res = await fetch(`/api/v1/${path}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), credentials: "same-origin" });
      const text = await res.text();
      return { status: res.status, body: text ? JSON.parse(text) : null };
    },
    { method, path, body },
  );
}

test.beforeAll(async () => {
  model = createServer((req, res) => {
    if (req.method === "GET" && req.url?.endsWith("/models")) {
      res.writeHead(200, { "Content-Type": "application/json" }).end('{"object":"list","data":[{"id":"scripted"}]}');
      return;
    }
    let raw = "";
    req.on("data", (c) => (raw += c));
    req.on("end", () => {
      const body = JSON.parse(raw || "{}") as { messages?: { role: string; content: string }[] };
      const msgs = body.messages ?? [];
      requests.push(msgs.map((m) => m.content).join("\n"));
      const { text, delayMs } = script(msgs);
      const send = () => {
        if (res.writableEnded || res.destroyed) return;
        res.writeHead(200, { "Content-Type": "application/json" }).end(
          JSON.stringify({
            id: "chatcmpl-e2e",
            object: "chat.completion",
            choices: [{ index: 0, finish_reason: "stop", message: { role: "assistant", content: text } }],
            usage: { prompt_tokens: Math.round(raw.length / 4), completion_tokens: Math.round(text.length / 4) },
          }),
        );
      };
      if (delayMs > 0) setTimeout(send, delayMs).unref();
      else send();
    });
  });
  await new Promise<void>((r) => model.listen(0, "127.0.0.1", r));
  modelURL = `http://127.0.0.1:${(model.address() as AddressInfo).port}/v1`;
  configFile = join(stack().home, "config.yaml");
  hadConfig = existsSync(configFile) ? readFileSync(configFile, "utf8") : null;
  if (hadConfig && /^(providers|model):/m.test(hadConfig)) throw new Error("the test home already has a model set up; this spec would overwrite it");
  writeFileSync(
    configFile,
    `${hadConfig ?? "keys:\n  backend: file\n"}\nproviders:\n  localtest:\n    kind: openai-compatible\n    base_url: ${modelURL}\n    no_key: true\n    local: true\nmodel:\n  default: localtest:scripted\n`,
  );
});

test.afterAll(async () => {
  if (hadConfig === null) rmSync(configFile, { force: true });
  else writeFileSync(configFile, hadConfig);
  model.closeAllConnections?.();
  await new Promise<void>((r) => model.close(() => r()));
});

test("a full thread run: where code goes, work line, inline approval, streamed answer, side panel", async ({ page }) => {
  const w = watch(page);
  await page.goto("/threads/new");
  await expect(page.getByRole("heading", { name: "What should Kestiro look at?" })).toBeVisible();
  // Before anything starts, the page says where code goes.
  await expect(page.getByTestId("where-code-goes")).toContainText("Your code stays on this computer");
  // Ask first in production, so the fix waits for a person.
  const auto = await api(page, "PUT", "settings/automation/production", { level: 2 });
  expect(auto.status).toBe(200);

  await page.getByLabel("What should Kestiro do?").fill(FULL);
  await page.getByRole("button", { name: /^Most it can do here: / }).click();
  await page.getByRole("menuitem", { name: /^Ask first/ }).click();
  await page.getByLabel("What should Kestiro do?").press("Enter");
  await expect(page).toHaveURL(/\/threads\/thr_/);
  await expect(page.getByRole("heading", { level: 1, name: /Find auth bugs in this project/ })).toBeVisible();

  // The work line ticks and the step summary follows the real tool calls.
  await expect(page.getByTestId("work-line").first()).toContainText(/Work(ing|ed) \d/);
  await expect(page.getByTestId("step-summary").first()).toContainText("Searched", { timeout: 20_000 });

  // The fix needs a person: the inline card counts down to the default deny.
  const card = page.getByTestId("inline-approval");
  await expect(card).toBeVisible({ timeout: 20_000 });
  await expect(card).toContainText(/Denied automatically in/);
  await expect(page.getByTestId("thread-status")).toContainText("Needs approval");
  // The composer steers while it works, and the review queue lists the approval.
  await expect(page.getByLabel("Guidance for the running thread")).toHaveAttribute("placeholder", "Add a message…");
  await page.getByRole("tab", { name: /Review/ }).click();
  await expect(page.getByRole("list", { name: "Waiting for you" })).toContainText("Approval");
  await evidenceShot(page, "thread-approval-dark-1440");
  // The thread runs under production rules, so approving needs a reason, as on the Approvals page.
  await card.getByRole("textbox", { name: "Reason for approving" }).fill("Reviewed the change: a local branch only.");
  await card.getByRole("button", { name: /^Approve/ }).click();

  // The answer arrives as markdown with sources; nothing is confirmed without a proof.
  await expect(page.getByTestId("work-line").last()).toContainText(/Worked \d/, { timeout: 60_000 });
  await expect(page.getByLabel("Your next message")).toHaveAttribute("placeholder", "Ask anything, / for commands, @ for context");
  const answer = page.getByTestId("answer").last();
  await expect(answer).toContainText("parameterised query");
  await expect(answer.getByRole("button", { name: /^Source app\.py/ }).first()).toBeVisible();
  await expect(answer.getByText("[source not found]")).toHaveCount(0);
  await expect(page.getByTestId("turn-cost").last()).toContainText("for this answer");
  await expect(page.getByTestId("thread-cost")).toContainText("$");
  // The work line opens into the tool calls.
  await page.getByTestId("work-line").first().getByRole("button").first().click();
  await expect(page.locator('[data-testid="tool-call"][data-tool="code_search"]')).toContainText("Allowed");
  await expect(page.locator('[data-testid="tool-call"][data-tool="propose_fix"]')).toContainText("Approved");
  await page.getByRole("tab", { name: "Changes" }).click();
  await expect(page.getByRole("tabpanel", { name: "Changes" })).toContainText(/No changes yet|files? changed/);

  // Side panel: checkpoints, the change list and the run.
  await page.getByRole("tab", { name: "Checkpoints" }).click();
  await expect(page.getByRole("button", { name: "Start a new thread from here" }).first()).toBeVisible();
  // The change list names each change and its undo; a fix attempt that failed changed nothing.
  await page.getByRole("tab", { name: "History" }).click();
  const fixFailed = (await page.locator('[data-testid="tool-call"][data-tool="propose_fix"]').innerText()).includes("Failed");
  if (fixFailed) await expect(page.getByText("Nothing changed yet")).toBeVisible();
  else await expect(page.getByRole("list", { name: "Changes in order" })).toContainText("Undo:");
  await page.getByRole("tab", { name: "Run" }).click();
  // At least five rows; waits for the Run panel instead of counting once.
  await expect(page.getByTestId("trace-row").nth(4)).toBeVisible();
  await expect(page.getByRole("meter", { name: "Context used" })).toBeVisible();
  await evidenceShot(page, "thread-finished-dark-1440");

  // No secret from the project reached the model.
  const settings = readFileSync(join(stack().project, "settings.py"), "utf8");
  const secret = /AWS_SECRET_ACCESS_KEY = "([^"]+)"/.exec(settings)![1]!;
  const keyId = /AWS_ACCESS_KEY_ID = "([^"]+)"/.exec(settings)![1]!;
  for (const r of requests) {
    expect(r.includes(secret) || r.includes(keyId), "a project secret reached the model").toBe(false);
  }

  // The thread shows in the sidebar, with where it ran, and in the terminal.
  await expect(page.getByTestId("thread-row").filter({ hasText: "Find auth bugs" }).first()).toContainText("This computer");
  const list = kestiro(["threads", "list"]);
  expect(list.stdout).toContain("Find auth bugs in this project");

  await api(page, "PUT", "settings/automation/production", { level: 1 });
  expect(w.problems()).toEqual([]);
});

test("a fork from a checkpoint starts a new thread with the person's messages only", async ({ page }) => {
  const w = watch(page);
  const runs = await (async () => {
    await page.goto("/threads");
    return api(page, "GET", "threads?limit=20");
  })();
  const full = (runs.body.items as { id: string; title: string }[]).find((m) => m.title.startsWith("Find auth bugs"))!;
  await page.goto(`/threads/${full.id}`);
  await page.getByRole("tab", { name: "Checkpoints" }).click();
  await page.getByRole("button", { name: "Start a new thread from here" }).first().click();
  await page.getByRole("alertdialog").getByRole("button", { name: "Start a new thread from here" }).click();
  await expect(page).not.toHaveURL(new RegExp(full.id));
  await expect(page).toHaveURL(/\/threads\/thr_/);
  const id = page.url().split("/threads/")[1]!;
  const d = await api(page, "GET", `threads/${id}`);
  expect(d.body.trigger.source_id).toBe(full.id);
  expect(d.body.prompt).toContain(FULL);
  expect(d.body.prompt).not.toContain("parameterised query");
  expect(w.problems()).toEqual([]);
});

test("Stop agents ends a running thread within a second", async ({ page }) => {
  const w = watch(page, deviceCalls);
  const finger = await withFingerprint(page);
  await page.goto("/threads/new");
  await page.getByLabel("What should Kestiro do?").fill(SLOW);
  await page.getByRole("button", { name: "Start the thread" }).click();
  await expect(page.getByRole("heading", { level: 1, name: /Slow review/ })).toBeVisible();
  await expect(page.getByTestId("thread-status")).toContainText("Working");
  await expect(page.getByRole("button", { name: "Stop this thread" })).toBeVisible();
  const id = page.url().split("/threads/")[1]!;

  await holdToConfirm(page, /^Stop agents/);
  await expect(page.getByTestId("thread-status")).toContainText("Stopped", { timeout: 5_000 });
  await expect(page.getByText("Stopped by Stop agents")).toBeVisible();

  const detail = await api(page, "GET", `threads/${id}`);
  const history = await api(page, "GET", "guard/kill/history?limit=5");
  const stopAt = Math.max(...(history.body.items as { engaged_at: string }[]).map((h) => Date.parse(h.engaged_at)));
  const endAt = Date.parse(detail.body.finished_at as string);
  expect(endAt - stopAt, "the thread ended this long after Stop agents").toBeLessThan(1000);
  await evidenceShot(page, "thread-stopped-dark-1440");

  // Resume needs a reason and the person's device, as on the Stop agents page.
  await page.goto("/stop");
  const stopped = page.locator("section", { has: page.getByRole("heading", { name: "Stopped now" }) });
  await stopped.getByRole("button", { name: "Resume" }).click();
  await page.getByRole("dialog").getByRole("textbox").fill("End of the e2e thread stop check.");
  await page.getByRole("dialog").getByRole("button", { name: "Resume" }).click();
  await finger.confirm();
  await expect(page.getByRole("heading", { name: "Stopped now" })).toHaveCount(0);
  expect(w.problems()).toEqual([]);
});

test("places that cannot take threads say why, and a thread sent there is refused with nothing sent", async ({ page }) => {
  const w = watch(page, ["POST /api/v1/threads"]);
  await page.goto("/computers");
  await expect(page.getByRole("heading", { level: 1, name: "Computers" })).toBeVisible();
  const local = page.getByTestId("place-this_computer");
  await expect(local).toContainText("Available");
  await expect(local).toContainText("Your code stays on this computer");
  const cloud = page.getByTestId("place-kestiro_cloud");
  await expect(cloud).toContainText("Not available");
  await expect(cloud).toContainText("kestiro cloud link");
  await expect(cloud.getByRole("button", { name: "Run new threads here" })).toHaveAttribute("aria-disabled", "true");
  const repo = page.getByTestId("place-repository");
  await expect(repo).toContainText("A pull request opens only when you click");
  await evidenceShot(page, "computers-dark-1440");

  // The composer lists them, disabled with the reason.
  await page.goto("/threads/new");
  await page.getByRole("button", { name: /^Runs on This computer/ }).click();
  const cloudItem = page.getByRole("menuitem", { name: /Kestiro Cloud/ });
  await expect(cloudItem).toHaveAttribute("aria-disabled", "true");
  await page.keyboard.press("Escape");

  // The API refuses, and no thread is created and no model call is made.
  const before = (await api(page, "GET", "threads?limit=100")).body.items.length as number;
  const calls = requests.length;
  for (const place of ["kestiro_cloud", "repository"]) {
    const r = await api(page, "POST", "threads", { prompt: "check the login code", runs_on: place, scope: { project_id: (await api(page, "GET", "status")).body.project.id } });
    expect(r.status).toBe(409);
    expect(r.body.detail).toContain("Nothing was sent");
  }
  expect((await api(page, "GET", "threads?limit=100")).body.items.length).toBe(before);
  expect(requests.length).toBe(calls);
  expect(w.problems()).toEqual([]);
});

test("findings triage: groups, split pane with j and k, evidence, review, then investigate in a thread", async ({ page }) => {
  const w = watch(page);
  await page.goto("/");
  await expect(page).toHaveURL(/\/findings$/);
  await expect(page.getByRole("heading", { level: 1, name: "Findings" })).toBeVisible();
  const list = page.getByRole("list", { name: "Findings" });
  await expect(list.getByRole("button", { name: /^(Needs your review|In progress|To do|Backlog)/ }).first()).toBeVisible();
  const rows = page.locator("[data-finding-row]");
  expect(await rows.count()).toBeGreaterThan(1);

  // A row opens the split pane; the list stays.
  await rows.first().locator("button").first().click();
  const pane = page.getByTestId("finding-pane");
  await expect(pane).toBeVisible();
  const firstId = (await pane.locator("header .font-mono").first().innerText()).trim();
  expect(firstId).toMatch(/^KST-\d+$/);
  await expect(pane.getByRole("heading", { name: "Evidence" })).toBeVisible();
  await expect(pane.getByText(`kestiro findings show ${firstId}`)).toBeVisible();
  await evidenceShot(page, "findings-split-dark-1440");
  // j and k move through the list.
  await page.locator("body").click({ position: { x: 600, y: 10 } });
  await page.keyboard.press("j");
  await expect(pane.locator("header .font-mono").first()).not.toHaveText(firstId);
  await page.keyboard.press("k");
  await expect(pane.locator("header .font-mono").first()).toHaveText(firstId);
  // Evidence accordions open, with a line count and copy.
  const analysis = pane.getByRole("button", { name: /^Analysis/ });
  if (await analysis.count()) {
    await expect(analysis).toContainText(/\d+ lines?/);
    await expect(pane.getByRole("button", { name: "Copy analysis" })).toBeVisible();
  }
  // Escape closes it.
  await page.keyboard.press("Escape");
  await expect(pane).toHaveCount(0);

  // Hover shows the checkbox; two selected show the bulk bar.
  await rows.nth(0).hover();
  await rows.nth(0).getByRole("checkbox").click();
  await rows.nth(1).getByRole("checkbox").click();
  await expect(page.getByRole("region", { name: "Bulk actions" })).toContainText("2 selected");
  await page.getByRole("button", { name: "Clear selection" }).click();

  // Investigate in a thread: the composer opens with the finding filled in and says where code goes.
  await rows.first().locator("button").first().click();
  await page.getByRole("button", { name: "Investigate in a thread" }).click();
  await expect(page).toHaveURL(/\/threads\/new\?/);
  await expect(page.getByLabel("What should Kestiro do?")).toHaveValue(new RegExp(INVESTIGATE));
  await expect(page.getByTestId("where-code-goes")).toContainText("Your code stays on this computer");
  await page.getByLabel("What should Kestiro do?").press("Enter");
  await expect(page).toHaveURL(/\/threads\/thr_/, { timeout: 20_000 });
  await expect(page.getByRole("heading", { level: 1, name: new RegExp(INVESTIGATE) })).toBeVisible();
  expect(w.problems()).toEqual([]);
});

test("sidebar: nav, Agents and Threads, place switcher", async ({ page }) => {
  const w = watch(page);
  await page.goto("/findings");
  const nav = page.getByRole("navigation", { name: "Main" });
  for (const name of ["New thread", "Findings", "Skills", "Memory", "Computers", "Extensions"]) await expect(nav.getByRole("link", { name: new RegExp(`^${name}`) })).toBeVisible();
  await nav.getByRole("button", { name: "More" }).click();
  await expect(nav.getByRole("link", { name: /^Approvals/ })).toBeVisible();
  await expect(nav.getByRole("link", { name: /^Recovery/ })).toBeVisible();
  await nav.getByRole("button", { name: "Agents", exact: true }).click();
  await expect(nav.getByRole("heading", { name: "Agents" })).toBeVisible();
  await nav.getByRole("button", { name: "Threads", exact: true }).click();
  await expect(nav.getByTestId("thread-row").first()).toBeVisible();
  await page.getByRole("button", { name: /where new threads run/ }).click();
  await expect(page.getByRole("menuitem", { name: /Kestiro Cloud/ })).toHaveAttribute("aria-disabled", "true");
  await page.keyboard.press("Escape");
  // Stop agents stays in the top bar.
  await expect(page.getByRole("banner").getByRole("button", { name: /^Stop agents/ })).toBeVisible();
  expect(w.problems()).toEqual([]);
});

test("a thread that does not exist says so once, without asking the server again and again", async ({ page }) => {
  const missing = "/api/v1/threads/thr_doesnotexist";
  const w = watch(page, [`GET ${missing}`]);
  // Answers the server gave (a request the page cancelled while it loaded gets none), and requests made later.
  const answered: string[] = [];
  const later: string[] = [];
  let shown = false;
  page.on("response", (r) => {
    const path = new URL(r.url()).pathname;
    if (path.startsWith(missing)) answered.push(`${r.status()} ${path}`);
  });
  page.on("request", (r) => {
    const path = new URL(r.url()).pathname;
    if (shown && path.startsWith(missing)) later.push(path);
  });
  await page.goto("/threads/thr_doesnotexist");
  await expect(page.getByRole("heading", { name: "This thread doesn't exist" })).toBeVisible();
  shown = true;
  const before = answered.length;
  // While the page loads it may cancel its first request and ask once more; after the state shows,
  // nothing asks again. Give a retry loop time to show itself (the first retry waits 1 s, the next 2 s),
  // and bring the window back into focus once.
  await page.waitForTimeout(3500);
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await page.waitForTimeout(1000);
  expect(later, later.join("\n")).toEqual([]);
  expect(answered.length).toBe(before);
  expect(answered.every((a) => a === `404 ${missing}`), answered.join("\n")).toBe(true);
  // No list of actions is asked for a thread that does not exist.
  expect(answered.some((a) => a.includes("/tool-calls"))).toBe(false);
  expect(w.problems()).toEqual([]);
});

for (const theme of ["dark", "light"] as const) {
  test(`the workspace in ${theme}, desktop and phone, reduced motion: no overflow, axe clean, plain words`, async ({ page, context }) => {
    await useTheme(context, theme);
    await page.emulateMedia({ reducedMotion: "reduce" });
    await page.goto("/threads");
    const runs = await api(page, "GET", "threads?limit=20");
    const full = (runs.body.items as { id: string; title: string }[]).find((m) => m.title.startsWith("Find auth bugs"))!;
    const findings = await api(page, "GET", "findings?limit=1");
    const first = (findings.body.items as { uid: string }[])[0]!;
    const failures: string[] = [];
    for (const vp of [
      { name: "1440", width: 1440, height: 900 },
      { name: "390", width: 390, height: 844 },
    ]) {
      await page.setViewportSize({ width: vp.width, height: vp.height });
      for (const [name, path] of [
        ["findings", "/findings"],
        ["findings-pane", `/findings?open=${encodeURIComponent(first.uid)}`],
        ["new-thread", "/threads/new"],
        ["thread", `/threads/${full.id}`],
        ["threads", "/threads"],
        ["computers", "/computers"],
        ["memory", "/memory"],
      ] as const) {
        await page.goto(path);
        await expect(page.locator("h1").first()).toBeVisible();
        await expect(page.getByRole("status").filter({ hasText: /^Loading/ })).toHaveCount(0);
        await page.waitForTimeout(400);
        const at = `${name} ${theme} ${vp.name}`;
        const over = await horizontalOverflow(page);
        if (over > 1) failures.push(`${at}: page scrolls sideways by ${over}px`);
        for (const b of await bannedWords(page)) failures.push(`${at}: internal word ${b}`);
        for (const v of describeAxe(await axe(page))) failures.push(`${at}: axe ${v}`);
        await evidenceShot(page, `ws-${name}-${theme}-${vp.name}`);
      }
    }
    expect(failures, failures.join("\n")).toEqual([]);
  });
}
