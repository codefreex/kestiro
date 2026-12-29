// Starts and stops what the browser tests run against: a throwaway Kestiro home, a small project
// with two realistic problems (a made-up AWS-shaped key and a SQL query built by joining strings),
// a real `kestiro scan --no-review`, a Guard policy and agent session, a SQLite database whose
// change history is recorded, and `kestiro ui --no-open` in the background.
//
//   node e2e/stack.mjs start [--build]   set up the data and start the console (prints the address)
//   node e2e/stack.mjs stop              stop the console and delete the test data
//   node e2e/stack.mjs test [--build] [-- <playwright args>]
//                                        start, run the Playwright suite, stop (exit code = Playwright's)
//
// Environment:
//   KESTIRO_E2E_DIR   where test data, logs and screenshots go (default: <os tmp>/kestiro-e2e-console)
//   KESTIRO_BIN       a kestiro binary to use instead of building the test binary. It must be built with
//                     -tags kestiro_e2e, or the console refuses approvals (it has no terminal here).
//   KESTIRO_E2E_PORT  port for `kestiro ui` (default 7420)
//
// Every value made here is a test value: the "AWS key" is random letters in the right shape.
import { spawn, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, openSync, readFileSync, rmSync, writeFileSync, closeSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { DatabaseSync } from "node:sqlite";

const here = dirname(fileURLToPath(import.meta.url));
const appDir = resolve(here, "..");
const repo = resolve(appDir, "../../..");

export const e2eDir = resolve(process.env.KESTIRO_E2E_DIR || join(tmpdir(), "kestiro-e2e-console"));
export const runDir = join(e2eDir, "run");
export const stateFile = join(runDir, "state.json");
const port = Number(process.env.KESTIRO_E2E_PORT || 7420);
const exe = process.platform === "win32" ? ".exe" : "";
// bin/kestiro is the release binary (rebuilt by --build). The tests run a copy built with
// -tags kestiro_e2e: `kestiro ui` started from this script has no terminal, so a release binary
// would (rightly) refuse approvals, resuming and policy changes. Only the tagged build lets
// KESTIRO_E2E_INTERACTIVE=1 stand in for a terminal.
const releaseBin = join(repo, "bin", `kestiro${exe}`);
const bin = resolve(process.env.KESTIRO_BIN || join(e2eDir, "bin", `kestiro-e2e${exe}`));

const log = (...a) => console.log("[e2e]", ...a);

function run(cmd, args, opts = {}) {
  const r = spawnSync(cmd, args, { encoding: "utf8", shell: false, ...opts });
  if (r.error) throw r.error;
  if (opts.allowFail !== true && r.status !== 0) {
    throw new Error(`${cmd} ${args.join(" ")} exited ${r.status}\n${r.stdout}\n${r.stderr}`);
  }
  return r;
}

function kestiro(args, { cwd, home, input, allowFail } = {}) {
  return run(bin, args, { cwd, input, allowFail, env: { ...process.env, KESTIRO_HOME: home, NO_COLOR: "1" } });
}

/** Random characters from an alphabet (test values only). */
function randomFrom(alphabet, n) {
  const bytes = randomBytes(n * 2);
  let s = "";
  for (let i = 0; s.length < n; i++) s += alphabet[bytes[i % bytes.length] % alphabet.length];
  return s;
}

function writeProject(dir) {
  writeFileSync(
    join(dir, "app.py"),
    [
      "import sqlite3",
      "from flask import Flask, request",
      "",
      "app = Flask(__name__)",
      "",
      '@app.route("/users")',
      "def users():",
      '    name = request.args.get("name", "")',
      '    conn = sqlite3.connect("app.db")',
      "    cur = conn.cursor()",
      `    cur.execute("SELECT id, email FROM users WHERE name = '" + name + "'")`,
      '    return {"rows": cur.fetchall()}',
      "",
    ].join("\n"),
  );
  const keyId = "AKIA" + randomFrom("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16);
  const secret = randomFrom("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", 40);
  writeFileSync(
    join(dir, "settings.py"),
    `AWS_ACCESS_KEY_ID = "${keyId}"\nAWS_SECRET_ACCESS_KEY = "${secret}"\nREGION = "eu-west-1"\n`,
  );
  writeFileSync(join(dir, "requirements.txt"), "flask==3.0.0\n");
  writeFileSync(
    join(dir, ".mcp.json"),
    JSON.stringify({ mcpServers: { files: { command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem", "."] } } }, null, 2),
  );
}

function commitProject(dir, { name, email }) {
  const git = (...a) => run("git", ["-c", `user.email=${email}`, "-c", `user.name=${name}`, "-c", "core.autocrlf=false", ...a], { cwd: dir });
  git("init", "-q", "-b", "main");
  git("add", "-A");
  git("commit", "-qm", "Initial commit");
}

/** A small shop database: customers and orders. */
function writeDatabase(file) {
  const db = new DatabaseSync(file);
  db.exec(`
    CREATE TABLE customers (id INTEGER PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL, tier TEXT NOT NULL);
    CREATE TABLE orders (id INTEGER PRIMARY KEY, customer_id INTEGER NOT NULL, total_cents INTEGER NOT NULL, currency TEXT NOT NULL, status TEXT NOT NULL);
  `);
  const c = db.prepare("INSERT INTO customers (id, name, email, tier) VALUES (?, ?, ?, ?)");
  [
    [1, "Ada Byrne", "ada@example.test", "gold"],
    [2, "Ben Okafor", "ben@example.test", "silver"],
    [3, "Chen Li", "chen@example.test", "silver"],
    [4, "Dara Novak", "dara@example.test", "bronze"],
  ].forEach((r) => c.run(...r));
  const o = db.prepare("INSERT INTO orders (id, customer_id, total_cents, currency, status) VALUES (?, ?, ?, ?, ?)");
  [
    [101, 1, 4200, "EUR", "paid"],
    [102, 2, 1999, "EUR", "paid"],
    [103, 3, 8650, "EUR", "shipped"],
    [104, 4, 1250, "EUR", "paid"],
  ].forEach((r) => o.run(...r));
  db.close();
}

function readState() {
  if (!existsSync(stateFile)) return null;
  try {
    return JSON.parse(readFileSync(stateFile, "utf8"));
  } catch {
    return null;
  }
}

function alive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

function killPid(pid) {
  if (!pid || !alive(pid)) return;
  if (process.platform === "win32") run("taskkill", ["/PID", String(pid), "/T", "/F"], { allowFail: true });
  else process.kill(pid, "SIGTERM");
}

async function sleep(ms) {
  await new Promise((r) => setTimeout(r, ms));
}

function build() {
  log("building the console and the kestiro binary");
  // The three dots build the packages that the console uses first.
  const args = ["--filter", "@kestiro/console...", "build"];
  const direct = spawnSync("pnpm", args, { cwd: repo, stdio: "inherit" });
  if (direct.error && process.platform === "win32") {
    // pnpm installed through npm or corepack is a .cmd shim, which needs a shell on Windows.
    run("pnpm.cmd " + args.join(" "), [], { cwd: repo, stdio: "inherit", shell: true });
  } else if (direct.error || direct.status !== 0) {
    throw new Error(`pnpm ${args.join(" ")} failed${direct.error ? `: ${direct.error.message}` : ` (exit ${direct.status})`}`);
  }
  // Go must be on PATH (on Windows: C:\Program Files\Go\bin).
  run("go", ["build", "-o", releaseBin, "./cmd/kestiro"], { cwd: join(repo, "cli"), stdio: "inherit" });
}

/** Builds the test binary (the same code plus the kestiro_e2e terminal stand-in). Needs go on PATH. */
function buildTestBinary() {
  log(`building the test binary ${bin}`);
  mkdirSync(dirname(bin), { recursive: true });
  run("go", ["build", "-tags", "kestiro_e2e", "-o", bin, "./cmd/kestiro"], { cwd: join(repo, "cli"), stdio: "inherit" });
}

/** Sets the data up and starts the console. pictures.mjs passes a larger project (write) and its author. */
export async function start({ doBuild = false, write = writeProject, author = { name: "Kestiro e2e", email: "e2e@kestiro.test" } } = {}) {
  const old = readState();
  if (old?.pid && alive(old.pid)) {
    log(`console already running (pid ${old.pid}); stopping it first`);
    stop({ keepData: false });
  }
  if (doBuild) build();
  if (!process.env.KESTIRO_BIN) buildTestBinary();
  if (!existsSync(bin)) throw new Error(`kestiro binary not found at ${bin}; set KESTIRO_BIN to a binary built with -tags kestiro_e2e`);

  rmSync(runDir, { recursive: true, force: true });
  const home = join(runDir, "home");
  const project = join(runDir, "shop-api");
  mkdirSync(home, { recursive: true });
  mkdirSync(project, { recursive: true });
  write(project);
  commitProject(project, author);

  log("kestiro init + scan --no-review");
  kestiro(["init", "--yes"], { cwd: project, home });
  kestiro(["scan", "--no-review"], { cwd: project, home });

  log("Guard: starter policy, hooks in enforce mode, one recorded agent session");
  kestiro(["guard", "init", "--from", ".mcp.json", "--agent", "billing-bot", "--team", "finance"], { cwd: project, home });
  kestiro(["guard", "hooks", "mode", "enforce"], { cwd: project, home });
  const hookInput = JSON.stringify({
    session_id: "e2e-claude-1",
    cwd: project,
    hook_event_name: "PreToolUse",
    tool_name: "Bash",
    tool_input: { command: "git status" },
  });
  kestiro(["guard", "hook", "--agent", "claude-code"], { cwd: project, home, input: hookInput });

  log("Recovery: record a SQLite database");
  const dbFile = join(project, "shop.db");
  writeDatabase(dbFile);
  kestiro(["recover", "capture", "--sqlite", dbFile, "--env", "lab", "--name", "shop"], { cwd: project, home });

  log(`starting kestiro ui on localhost:${port}`);
  const out = join(runDir, "ui.out.log");
  const err = join(runDir, "ui.err.log");
  // Both logs can hold the one-time sign-in link: only this user may read them.
  const fo = openSync(out, "w", 0o600);
  const fe = openSync(err, "w", 0o600);
  const child = spawn(bin, ["ui", "--no-open", "--port", String(port), "--json"], {
    cwd: project,
    env: { ...process.env, KESTIRO_HOME: home, NO_COLOR: "1", KESTIRO_E2E_INTERACTIVE: "1" },
    detached: true,
    stdio: ["ignore", fo, fe],
    windowsHide: true,
  });
  child.unref();
  closeSync(fo);
  closeSync(fe);

  let info = null;
  for (let i = 0; i < 100 && !info; i++) {
    await sleep(100);
    const text = existsSync(out) ? readFileSync(out, "utf8") : "";
    const line = text.split(/\r?\n/).find((l) => l.trim().startsWith("{"));
    if (line) info = JSON.parse(line);
    if (child.exitCode !== null) break;
  }
  if (!info) {
    killPid(child.pid);
    throw new Error(`kestiro ui did not start:\n${existsSync(err) ? readFileSync(err, "utf8") : ""}`);
  }
  // The one-time sign-in link belongs in the private state file only, not in a log.
  if (info.url) {
    try {
      writeFileSync(out, readFileSync(out, "utf8").split(info.url).join("[sign-in link removed]"), { mode: 0o600 });
    } catch {
      // The log is best effort; the state file below is what the tests read.
    }
  }
  if (!info.console_built) log("warning: this kestiro binary has no console pages; rebuild with --build");
  const state = { pid: child.pid, address: info.address, signInUrl: info.url, home, project, bin, dbFile, e2eDir, startedAt: new Date().toISOString() };
  writeFileSync(stateFile, JSON.stringify(state, null, 2), { mode: 0o600 });
  log(`console at ${info.address} (pid ${child.pid}); state in ${stateFile}`);
  return state;
}

export function stop({ keepData = false } = {}) {
  const st = readState();
  if (st?.pid) {
    killPid(st.pid);
    log(`stopped kestiro ui (pid ${st.pid})`);
  } else {
    log("no console recorded as running");
  }
  if (!keepData) {
    for (let i = 0; i < 20; i++) {
      try {
        rmSync(runDir, { recursive: true, force: true });
        break;
      } catch {
        // Windows keeps the database locked for a moment after the process ends.
        spawnSync(process.execPath, ["-e", "setTimeout(()=>{},250)"]);
      }
    }
    log(existsSync(runDir) ? `could not delete ${runDir}` : `deleted ${runDir}`);
  }
}

async function main() {
  const [cmd = "test", ...rest] = process.argv.slice(2);
  const sep = rest.indexOf("--");
  const flags = sep === -1 ? rest : rest.slice(0, sep);
  const pwArgs = sep === -1 ? [] : rest.slice(sep + 1);
  const doBuild = flags.includes("--build");
  const keepData = flags.includes("--keep");
  if (cmd === "start") {
    await start({ doBuild });
    return 0;
  }
  if (cmd === "stop") {
    stop({ keepData });
    return 0;
  }
  if (cmd === "test") {
    await start({ doBuild });
    let code = 1;
    try {
      const cli = join(repo, "node_modules", "@playwright", "test", "cli.js");
      const r = spawnSync(process.execPath, [cli, "test", ...pwArgs], {
        cwd: appDir,
        stdio: "inherit",
        env: { ...process.env, KESTIRO_E2E_DIR: e2eDir },
      });
      code = r.status ?? 1;
    } finally {
      stop({ keepData });
    }
    return code;
  }
  console.error("usage: node e2e/stack.mjs start|stop|test [--build] [--keep] [-- <playwright args>]");
  return 2;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().then(
    (code) => process.exit(code),
    (err) => {
      console.error(err instanceof Error ? err.message : err);
      try {
        stop({ keepData: true });
      } catch {
        /* nothing running */
      }
      process.exit(1);
    },
  );
}
