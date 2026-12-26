#!/usr/bin/env node
// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
//
// Starts the kestiro program that npm installed for this computer. Before it
// runs, the program's SHA-256 is checked against binaries.txt, and the
// signature of binaries.txt against Kestiro's release key below. Nothing is
// downloaded here or while installing.
"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { spawn } = require("node:child_process");

const RELEASE_PUBLIC_KEY = "__KESTIRO_RELEASE_PUBLIC_KEY__";
const VERSION = "__KESTIRO_VERSION__";

function fail(msg) {
  process.stderr.write("kestiro: " + msg + "\n");
  process.exit(1);
}

const os = { win32: "windows", darwin: "darwin", linux: "linux" }[process.platform];
const arch = { x64: "amd64", arm64: "arm64" }[process.arch];
if (!os || !arch) {
  fail(`there is no build for ${process.platform}/${process.arch}. See https://github.com/codefreex/kestiro/releases`);
}

const pkg = `@kestiro/cli-${process.platform}-${process.arch}`;
const exe = os === "windows" ? "kestiro.exe" : "kestiro";
let program;
try {
  program = path.join(path.dirname(require.resolve(pkg + "/package.json")), "bin", exe);
  fs.accessSync(program);
} catch {
  fail(`the package ${pkg} is missing. Install again without --no-optional or --omit=optional: npm install -g kestiro`);
}

function check() {
  const list = fs.readFileSync(path.join(__dirname, "..", "binaries.txt"));
  const sig = Buffer.from(fs.readFileSync(path.join(__dirname, "..", "binaries.txt.sig"), "utf8").trim(), "base64");
  // An Ed25519 public key in SubjectPublicKeyInfo form is a fixed header and the 32 key bytes.
  const spki = Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(RELEASE_PUBLIC_KEY, "base64")]);
  const key = crypto.createPublicKey({ key: spki, format: "der", type: "spki" });
  if (!crypto.verify(null, list, key, sig)) {
    fail("the signature of this package does not match Kestiro's release key. Nothing was started. Remove it with: npm uninstall -g kestiro");
  }
  const name = `kestiro_${VERSION}_${os}_${arch}${os === "windows" ? ".exe" : ""}`;
  const line = list.toString("utf8").split("\n").find((l) => l.slice(66) === name);
  const got = crypto.createHash("sha256").update(fs.readFileSync(program)).digest("hex");
  if (!line || line.slice(0, 64) !== got) {
    fail("the kestiro program does not match its signed checksum. Nothing was started. Remove it with: npm uninstall -g kestiro");
  }
}

try {
  check();
} catch (e) {
  fail(`could not check the kestiro program (${e.message}). Nothing was started.`);
}

const child = spawn(program, process.argv.slice(2), { stdio: "inherit", windowsHide: false });
child.on("error", (e) => fail(`could not start ${program}: ${e.message}`));
for (const s of ["SIGINT", "SIGTERM", "SIGHUP"]) {
  // The terminal sends Ctrl+C to the program too; wait for it to finish.
  process.on(s, () => {
    if (s !== "SIGINT") child.kill(s);
  });
}
child.on("exit", (code, signal) => {
  if (signal) {
    process.removeAllListeners(signal);
    process.kill(process.pid, signal);
    return;
  }
  process.exit(code === null ? 1 : code);
});
