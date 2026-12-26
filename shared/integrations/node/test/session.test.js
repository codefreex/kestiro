// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
"use strict";
// Without a database server: SQLite from Node itself (22.13 or newer), and
// stand-ins that only write down what they are sent. The proof folder runs
// every library against real servers.
const test = require("node:test");
const assert = require("node:assert/strict");
const { agentTransaction, recording, markStatements, clearStatements } = require("../index.js");
const statements = require("../../statements.json");

let sqlite;
try {
  sqlite = require("node:sqlite");
} catch {
  // an older Node
}

// What Kestiro sets up on SQLite, reduced to what the mark touches.
function database(withKestiro = true) {
  const db = new sqlite.DatabaseSync(":memory:");
  db.exec("CREATE TABLE work(id INTEGER PRIMARY KEY, kind TEXT); CREATE TABLE history(id INTEGER, session TEXT, actor TEXT, txid INTEGER)");
  if (withKestiro) {
    db.exec(`CREATE TABLE kestiro_session(id INTEGER PRIMARY KEY CHECK (id = 1), session_id TEXT, actor TEXT, txid INTEGER NOT NULL DEFAULT 0);
      INSERT INTO kestiro_session(id) VALUES (1);
      CREATE TRIGGER work_ai AFTER INSERT ON work BEGIN INSERT INTO history SELECT NEW.id, session_id, actor, txid FROM kestiro_session; END`);
  }
  return db;
}
const history = (db) => db.prepare("SELECT session, actor, txid FROM history ORDER BY id").all().map((r) => `${r.session} ${r.actor} ${r.txid}`);
const add = (db, kind) => db.prepare("INSERT INTO work(kind) VALUES (?)").run(kind);

test("the statements are the shared ones", () => {
  for (const engine of ["postgresql", "mysql", "sqlite"]) {
    assert.deepEqual(markStatements(engine, "ses_1"), statements[engine].mark.map((q) => q.replace("SESSION", "ses_1")));
    assert.deepEqual(clearStatements(engine), statements[engine].clear);
  }
  assert.throws(() => markStatements("oracle", "ses_1"), /not available for oracle/);
});

test("a session id is checked, and comes from Guard when none is given", (t) => {
  for (const id of ["a'b", "a b", "", "a\n", "x".repeat(129), 5, "'; DROP TABLE work; --"]) assert.throws(() => markStatements("mysql", id), /Kestiro: a session id/);
  process.env.KESTIRO_GUARD_SESSION = "ses_env";
  t.after(() => delete process.env.KESTIRO_GUARD_SESSION);
  assert.match(markStatements("mysql")[0], /'ses_env'$/);
});

test("SQLite: the agent's work is marked, and nothing else", { skip: !sqlite }, async () => {
  const db = database();
  assert.equal(await recording(db), true);
  const got = agentTransaction(db, "ses_a", (tx) => {
    add(tx, "agent");
    agentTransaction(tx, "ses_b", () => add(tx, "inner"));
    assert.throws(() => agentTransaction(tx, "ses_c", () => { add(tx, "lost"); throw new Error("no"); }), /no/);
    add(tx, "agent");
    return 7;
  });
  assert.equal(got, 7);
  add(db, "person");
  assert.throws(() => agentTransaction(db, "ses_a", () => { add(db, "lost"); throw new Error("stop"); }), /stop/);
  add(db, "person");
  db.exec("BEGIN");
  add(db, "person");
  agentTransaction(db, "ses_d", () => add(db, "agent"));
  add(db, "person");
  db.exec("COMMIT");
  assert.deepEqual(history(db), ["ses_a agent 1", "ses_b agent 1", "ses_a agent 1", "null null 1", "null null 1", "null null 1", "ses_d agent 2", "null null 2"]);
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM work WHERE kind = 'lost'").get().n, 0);
});

test("SQLite: work that is async is refused and undone", { skip: !sqlite }, () => {
  const db = database();
  assert.throws(() => agentTransaction(db, "ses_a", async () => add(db, "agent")), /cannot be an async function/);
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM work").get().n, 0);
});

test("SQLite: without Kestiro the work just runs", { skip: !sqlite }, async () => {
  const db = database(false);
  assert.equal(await recording(db), false);
  agentTransaction(db, "ses_a", () => add(db, "agent"));
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM work").get().n, 1);
});

// A connection that writes down its statements.
function pgClient({ status = "I", fail } = {}) {
  const seen = [];
  return {
    seen,
    connect() {},
    getTransactionStatus: () => status,
    async query(q) {
      seen.push(q.startsWith("SELECT set_config('kestiro.outer', CAST") ? "mark" : q.startsWith("SELECT set_config") ? "clear" : q);
      if (fail && q === fail) throw new Error("failed");
      if (q === "BEGIN") status = "T";
      if (q === "COMMIT" || q === "ROLLBACK") status = "I";
      return { rows: [{ count: "1" }] };
    },
  };
}

test("PostgreSQL: order of statements", async () => {
  const c = pgClient();
  assert.equal(await recording(c), true);
  c.seen.length = 0;
  await agentTransaction(c, "ses_a", async (tx) => {
    await tx.query("one");
    await agentTransaction(tx, "ses_b", () => tx.query("two"));
  });
  assert.deepEqual(c.seen, ["BEGIN", "mark", "one", "SAVEPOINT kestiro_2", "mark", "two", "clear", "RELEASE SAVEPOINT kestiro_2", "COMMIT"]);
  const open = pgClient({ status: "T" });
  await agentTransaction(open, "ses_a", () => open.query("one"));
  assert.deepEqual(open.seen, ["SAVEPOINT kestiro_1", "mark", "one", "clear", "RELEASE SAVEPOINT kestiro_1"]);
  const bad = pgClient({ fail: "one" });
  await assert.rejects(agentTransaction(bad, "ses_a", () => bad.query("one")), /failed/);
  assert.equal(bad.seen.at(-1), "ROLLBACK");
});

test("an unknown object is refused with a clear message", () => {
  assert.throws(() => agentTransaction({}, "ses_a", () => {}), /is not known/);
  assert.throws(() => agentTransaction(null, "ses_a", () => {}), /is not known/);
  assert.throws(() => agentTransaction(pgClient(), "ses_a"), /needs a function/);
});
