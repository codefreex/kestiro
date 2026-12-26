// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Runs a JavaScript or TypeScript fuzz target with Node.js alone. A target
// exports fuzz(data), as for Jazzer.js. The engine's own coverage says which
// inputs reach new code.
import fs from "node:fs";
import path from "node:path";
import { Session } from "node:inspector";
import { pathToFileURL, fileURLToPath } from "node:url";

const ROOT = process.cwd() + path.sep;
const HERE = fileURLToPath(import.meta.url);
const BYTES = Buffer.from("\0\x01\x7f\x80\xff \n\"'\\[{(<-09,:=", "latin1");
const NUMBERS = ["0", "-1", "255", "256", "65536", "2147483648", "4294967296", "18446744073709551616", "1e999"].map((s) => Buffer.from(s));
const MAX = 4096;
Error.stackTraceLimit = 60;

const rnd = (n) => Math.floor(Math.random() * n);
const pick = (a) => a[rnd(a.length)];
const put = (d, at, del, ins) => Buffer.concat([d.subarray(0, at), ins, d.subarray(at + del)]);

function crash(e) {
  const type = e instanceof Error ? e.name || e.constructor.name : "Thrown value";
  const text = String(e instanceof Error ? e.message : e).replace(/\s+/g, " ").slice(0, 300);
  console.log(`KESTIRO-CRASH ${type.replace(/\s+/g, "")}: ${text}`);
  const all = [];
  for (const l of String((e && e.stack) || "").split("\n")) {
    const m = /^\s*at (?:async )?(?:(.+?) \()?(?:file:\/\/)?(\/[^()]*?):(\d+):\d+\)?$/.exec(l);
    if (m && m[2] !== HERE) all.push([(m[1] || "(top)").replace(/\s+/g, ""), m[2], m[3]]);
  }
  const own = all.filter((f) => f[1].startsWith(ROOT) && !f[1].includes("/node_modules/"));
  for (const f of (own.length ? own : all).slice(0, 30)) console.log(`  at ${f[0]} ${f[1].startsWith(ROOT) ? f[1].slice(ROOT.length) : f[1]}:${f[2]}`);
  console.log("KESTIRO-CRASH-END");
}

async function load(target) {
  const m = await import(pathToFileURL(path.resolve(target)).href);
  const fn = m.fuzz || (m.default && (m.default.fuzz || m.default));
  if (typeof fn !== "function") {
    console.error("the target exports no fuzz(data) function");
    process.exit(2);
  }
  return fn;
}

function mutate(base, corpus, words) {
  let d = Buffer.from(base);
  for (let k = 1 + rnd(4); k > 0; k--) {
    const at = rnd(d.length + 1);
    const op = rnd(11);
    if (op === 0 && d.length) d[rnd(d.length)] ^= 1 << rnd(8);
    else if (op === 1 && d.length) d[rnd(d.length)] = pick(BYTES);
    else if (op === 2) d = put(d, at, 0, Buffer.from(Array.from({ length: 1 + rnd(8) }, () => rnd(256))));
    else if (op === 3 && d.length) d = put(d, rnd(d.length), 1 + rnd(16), Buffer.alloc(0));
    else if (op === 4 && d.length) {
      const a = rnd(d.length);
      d = put(d, at, 0, d.subarray(a, a + 1 + rnd(32)));
    } else if ((op === 5 || op === 6) && words.length) d = put(d, at, 0, pick(words));
    else if (op === 7 && words.length) {
      const w = pick(words);
      d = put(d, at, w.length, w);
    } else if (op === 8 && corpus.length) {
      const o = pick(corpus);
      d = Buffer.concat([d.subarray(0, at), o.subarray(rnd(o.length + 1))]);
    } else if (op === 9) {
      let end = at;
      while (end < d.length && d[end] >= 48 && d[end] <= 57) end++;
      d = put(d, at, end - at, pick(NUMBERS));
    } else if (op === 10 && rnd(40) === 0) {
      const w = words.length && rnd(2) ? pick(words) : Buffer.from([pick(BYTES)]);
      return put(d, at, 0, Buffer.concat(Array(1 + rnd(Math.floor(60000 / w.length))).fill(w)));
    }
  }
  return Buffer.from(d.subarray(0, Math.max(MAX, base.length)));
}

const [mode, target, state, limit] = process.argv.slice(2);
process.exitCode = 0;
const fail = (e) => {
  crash(e);
  process.exit(77);
};
if (mode === "replay") {
  const fn = await load(target);
  process.on("uncaughtException", fail).on("unhandledRejection", fail);
  try {
    await fn(fs.readFileSync(state));
  } catch (e) {
    fail(e);
  }
  process.exit(0);
}

const session = new Session();
session.connect();
const ask = (method, params) => {
  let out;
  session.post(method, params, (err, r) => {
    if (err) throw new Error(err.message);
    out = r;
  });
  return out;
};
ask("Profiler.enable");
ask("Profiler.startPreciseCoverage", { callCount: true, detailed: true });
const fn = await load(target);
const seen = new Set();
const url = pathToFileURL(ROOT).href;
const fresh = () => {
  const before = seen.size;
  for (const s of ask("Profiler.takePreciseCoverage").result) {
    const file = s.url.startsWith("file:") ? s.url : "file://" + s.url;
    if (!file.startsWith(url) || file.includes("/.kestiro-fuzz/")) continue;
    for (const f of s.functions) for (const r of f.ranges) if (r.count > 0) seen.add(`${s.scriptId}:${r.startOffset}:${r.endOffset}:${r.count > 1 ? 2 : 1}`);
  }
  return seen.size > before;
};
fresh();
const words = fs.readFileSync(`${state}/dict`, "utf8").split("\n").filter(Boolean).map((l) => Buffer.from(l, "hex"));
const first = fs.readFileSync(`${state}/first`, "utf8").split("\n").filter(Boolean).map((l) => Buffer.from(l, "hex"));
const todo = [...words].reverse().concat(first, [Buffer.alloc(0)]);
for (const n of fs.readdirSync(`${state}/corpus`).sort().reverse()) {
  const p = `${state}/corpus/${n}`;
  if (fs.statSync(p).isFile()) todo.push(fs.readFileSync(p));
}
const corpus = [];
const last = fs.openSync(`${state}/last`, "w");
let n = 0;
const one = async (data) => {
  if (data.length) fs.writeSync(last, data, 0, data.length, 0);
  fs.ftruncateSync(last, data.length);
  n++;
  try {
    const r = fn(Buffer.from(data));
    if (r && typeof r.then === "function") await r;
  } catch (e) {
    fs.writeFileSync(`${state}/art/crash-${n}`, data);
    crash(e);
    console.log(`#${n} cov: ${seen.size}\nstat::number_of_executed_units: ${n}`);
    process.exit(77);
  }
};
const keep = (d) => {
  corpus.push(d);
  fs.writeFileSync(`${state}/corpus/in-${process.pid}-${n}`, d);
};
const begin = Date.now();
let said = begin;
// Reading the coverage costs more than a run, so a group of inputs is run
// first and looked at one by one only when it reached something new.
for (let group = 1; Date.now() - begin < limit * 1000; ) {
  const batch = [];
  for (let i = 0; i < group; i++) {
    const d = todo.pop() || mutate(corpus.length ? pick(rnd(3) ? corpus.slice(-8) : corpus) : Buffer.alloc(0), corpus, words);
    batch.push(d);
    await one(d);
    if (i % 16 === 0) fs.futimesSync(last, new Date(), new Date());
  }
  if (batch.length === 1) {
    if (fresh() || !corpus.length) keep(batch[0]);
  } else {
    const known = new Set(seen);
    if (fresh()) {
      const all = [...seen];
      seen.clear();
      known.forEach((k) => seen.add(k));
      for (const d of batch) {
        await one(d);
        if (fresh()) keep(d);
      }
      all.forEach((k) => seen.add(k));
    }
  }
  if (!todo.length && group < 100) group = group < 10 ? 10 : 100;
  if (Date.now() - said > 2000) {
    said = Date.now();
    console.log(`#${n} cov: ${seen.size}`);
    await new Promise((r) => setImmediate(r));
  }
}
console.log(`#${n} cov: ${seen.size}\nstat::number_of_executed_units: ${n}`);
process.exit(0);
