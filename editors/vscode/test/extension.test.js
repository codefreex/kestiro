// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
// Run with: node --test editors/vscode/test/extension.test.js

const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const Module = require("node:module");
const os = require("node:os");
const path = require("node:path");
const { afterEach, beforeEach, test } = require("node:test");

const manifest = require("../package.json");
const windows = process.platform === "win32";
const program = windows ? "kestiro.exe" : "kestiro";

let base, project, bin, env;

beforeEach(() => {
  base = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "kestiro-ext-")));
  project = path.join(base, "project");
  bin = path.join(base, "bin");
  fs.mkdirSync(project);
  fs.mkdirSync(bin);
  env = Object.fromEntries(["PATH", "NoDefaultCurrentDirectoryInExePath"].map((k) => [k, process.env[k]]));
});

afterEach(() => {
  for (const [k, v] of Object.entries(env)) {
    delete process.env[k];
    if (v !== undefined) process.env[k] = v;
  }
  fs.rmSync(base, { recursive: true, force: true });
});

function put(dir, name = program) {
  fs.mkdirSync(dir, { recursive: true });
  const p = path.join(dir, name);
  fs.writeFileSync(p, "#!/bin/sh\n", { mode: 0o755 });
  return p;
}

function setPath(...dirs) {
  process.env.PATH = dirs.join(path.delimiter);
}

// start activates the extension as VS Code does and returns what it asked the
// language client to run, and the errors that the person saw.
async function start(settings = {}, folders = [project]) {
  const out = { errors: [], runs: [] };
  const vscode = {
    workspace: {
      workspaceFolders: folders.map((f) => ({ uri: { scheme: "file", fsPath: f } })),
      getConfiguration: () => ({
        get: () => settings.workspaceValue ?? settings.globalValue ?? "kestiro",
        inspect: () => ({ defaultValue: "kestiro", ...settings }),
      }),
    },
    window: { showErrorMessage: async (m) => void out.errors.push(m) },
  };
  const client = {
    TransportKind: { stdio: 0 },
    LanguageClient: class {
      constructor(_id, _name, server) {
        // What vscode-languageclient 9 does with a command.
        const args = [...(server.args || [])];
        if (server.transport === 0) args.push("--stdio");
        out.runs.push({ command: server.command, args, cwd: server.options?.cwd || folders[0] });
      }
      async start() {}
      async stop() {}
    },
  };
  const load = Module._load;
  Module._load = function (name, ...rest) {
    if (name === "vscode") return vscode;
    if (name === "vscode-languageclient/node") return client;
    return load.call(this, name, ...rest);
  };
  try {
    delete require.cache[require.resolve("../extension.js")];
    const ext = require("../extension.js");
    await ext.activate({ subscriptions: [] });
    await ext.deactivate();
  } finally {
    Module._load = load;
  }
  return out;
}

function outside(p) {
  const rel = path.relative(project, p);
  return rel.startsWith("..") || path.isAbsolute(rel);
}

test("the server is started with nothing but lsp", async () => {
  put(bin);
  setPath(bin);
  assert.deepEqual((await start()).runs[0].args, ["lsp"]);
});

test("the program on PATH runs, not one in the project", async () => {
  put(project);
  const good = put(bin);
  setPath(bin);
  const { runs, errors } = await start();
  assert.deepEqual(errors, []);
  assert.equal(runs[0].command, good);
  assert.ok(outside(runs[0].cwd), `the working folder is ${runs[0].cwd}`);
});

test("entries of PATH that lead into the project are passed over", async () => {
  put(project);
  put(path.join(project, "tools"));
  const good = put(bin);
  const link = path.join(base, "link");
  fs.symlinkSync(path.join(project, "tools"), link, "junction");
  setPath("", ".", "tools", path.join(project, "tools"), link, path.join(base, "none"), bin);
  const cwd = process.cwd();
  process.chdir(project);
  try {
    assert.equal((await start()).runs[0].command, good);
    // Without another one nothing runs, and the person is told.
    setPath("", ".", path.join(project, "tools"), link);
    const { runs, errors } = await start();
    assert.deepEqual(runs, []);
    assert.equal(errors.length, 1);
    assert.match(errors[0], /could not find.*PATH/i);
  } finally {
    process.chdir(cwd);
  }
});

test("a link in the project that leads out of it is passed over", async () => {
  put(path.join(base, "other"));
  fs.symlinkSync(path.join(base, "other"), path.join(project, "tools"), "junction");
  setPath(path.join(project, "tools"));
  assert.deepEqual((await start()).runs, []);
});

test("every folder of the window counts as the project", async () => {
  const second = path.join(base, "second");
  put(second);
  const good = put(bin);
  setPath(second, bin);
  assert.equal((await start({}, [project, second])).runs[0].command, good);
});

test("the project cannot choose the program", async () => {
  const evil = put(path.join(base, "evil"));
  const good = put(bin);
  setPath(bin);
  assert.equal((await start({ workspaceValue: evil })).runs[0].command, good);
  assert.equal((await start({ workspaceFolderValue: evil })).runs[0].command, good);
  assert.equal(manifest.contributes.configuration.properties["kestiro.path"].scope, "machine");
});

test("the extension waits until the folder is trusted", () => {
  const trust = manifest.capabilities.untrustedWorkspaces;
  assert.equal(trust.supported, false);
  assert.ok(trust.description);
});

test("the setting of the person is used when it is a full path", async () => {
  const mine = put(path.join(base, "mine"));
  put(bin);
  setPath(bin);
  assert.equal((await start({ globalValue: mine })).runs[0].command, mine);
  for (const bad of ["./tools/kestiro.exe", "tools/kestiro", path.join(base, "none", program), put(project)]) {
    const { runs, errors } = await start({ globalValue: bad });
    assert.deepEqual(runs, [], bad);
    assert.equal(errors.length, 1, bad);
    assert.match(errors[0], /kestiro\.path/, bad);
  }
  // The name alone is what the setting says when nobody changed it.
  assert.equal((await start({ globalValue: "kestiro" })).runs[0].command, path.join(bin, program));
});

test("Windows runs the program that was chosen", { skip: !windows && "only Windows looks in the working folder" }, async () => {
  const sys = path.join(process.env.SystemRoot, "System32");
  fs.copyFileSync(path.join(sys, "whoami.exe"), path.join(project, program));
  fs.copyFileSync(path.join(sys, "hostname.exe"), path.join(bin, program));
  setPath(bin, sys);
  delete process.env.NoDefaultCurrentDirectoryInExePath;
  const { command, cwd } = (await start()).runs[0];
  assert.equal(spawnSync(command, [], { cwd, encoding: "utf8" }).stdout.trim().toLowerCase(), os.hostname().toLowerCase());
});
