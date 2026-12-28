// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
// This extension starts the local `kestiro lsp` process. It never contacts
// Kestiro Cloud and never reads Cloud or Admin credentials.

const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { window, workspace } = require("vscode");
const { LanguageClient } = require("vscode-languageclient/node");

const windows = process.platform === "win32";

/** @type {LanguageClient | undefined} */
let client;

// isFull is false for a path that depends on the working folder, also for one
// that only lacks the drive.
function isFull(p) {
  return path.isAbsolute(p) && (!windows || path.parse(p).root.length > 1);
}

function real(p) {
  try {
    return fs.realpathSync.native(p);
  } catch {
    return p;
  }
}

// inside reports whether a file is in one of the folders, by its name or
// after following links.
function inside(file, folders) {
  return folders.some((folder) =>
    [[folder, file], [real(folder), real(file)]].some(([from, to]) => {
      const rel = path.relative(from, to);
      return rel !== ".." && !rel.startsWith(".." + path.sep) && !path.isAbsolute(rel);
    }),
  );
}

function canRun(file) {
  try {
    fs.accessSync(file, fs.constants.X_OK);
    return fs.statSync(file).isFile();
  } catch {
    return false;
  }
}

// findProgram returns the full path of the kestiro program. The system must
// not look for it by name: Windows looks in the opened project first, and
// the files of a project must never decide what runs.
function findProgram(setting, folders) {
  if (setting && setting !== "kestiro") {
    const file = windows && !path.extname(setting) ? setting + ".exe" : setting;
    if (!isFull(file)) {
      throw new Error("Kestiro did not start: the setting kestiro.path must be a full path.");
    }
    if (inside(file, folders)) {
      throw new Error("Kestiro did not start: the program in the setting kestiro.path is in the folder you opened. Use one outside of it.");
    }
    if (!canRun(file)) {
      throw new Error(`Kestiro did not start: there is no program at ${file}. Check the setting kestiro.path.`);
    }
    return file;
  }
  for (const entry of (process.env.PATH || "").split(path.delimiter)) {
    const dir = windows ? entry.replaceAll('"', "") : entry;
    const file = path.join(dir, windows ? "kestiro.exe" : "kestiro");
    if (isFull(dir) && canRun(file) && !inside(file, folders)) {
      return file;
    }
  }
  throw new Error("Kestiro could not find its program on PATH. Install it from github.com/codefreex/kestiro, or set kestiro.path to its full path, then reload the window. A program in the folder you opened is never used.");
}

function activate() {
  const folders = (workspace.workspaceFolders || []).filter((f) => f.uri.scheme === "file").map((f) => f.uri.fsPath);
  let command;
  try {
    // Only what the person set, never a value from the project.
    command = findProgram(workspace.getConfiguration("kestiro").inspect("path")?.globalValue, folders);
  } catch (err) {
    void window.showErrorMessage(err.message);
    return undefined;
  }
  client = new LanguageClient(
    "kestiro",
    "Kestiro",
    // Without a folder of its own the program would start in the project.
    { command, args: ["lsp"], options: { cwd: os.homedir() } },
    // Every kind of file, also package files and files that were never saved.
    // Kestiro decides by the name of a file what there is to check in it.
    { documentSelector: [{ scheme: "file" }, { scheme: "untitled" }] },
  );
  return client.start();
}

function deactivate() {
  return client ? client.stop() : undefined;
}

module.exports = { activate, deactivate };
