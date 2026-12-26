// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
"use strict";

// Marks the work of an AI agent in a database, so that Kestiro Recovery can
// tell it from the work of people and undo only the agent's changes.
//
// The mark lives in the transaction: PostgreSQL settings that end with it,
// MySQL and MariaDB variables that are cleared before it ends, and a row in
// Kestiro's own table on SQLite. The texts below are the same in every
// language; see ../statements.json.

const MARK = {
  postgresql: [
    "SELECT set_config('kestiro.outer', CAST(jsonb_build_array(current_setting('kestiro.session_id', true), current_setting('kestiro.actor', true), current_setting('kestiro.outer', true)) AS text), true), set_config('kestiro.actor', 'agent', true), set_config('kestiro.session_id', 'SESSION', true)",
  ],
  mysql: [
    "SET @kestiro_outer = CONCAT(COALESCE(@kestiro_session_id, ''), ' ', COALESCE(@kestiro_outer, '')), @kestiro_txn = IF(COALESCE(@kestiro_session_id, '') = '', CONV(LEFT(SHA2(UUID(), 256), 13), 16, 10), @kestiro_txn), @kestiro_actor = 'agent', @kestiro_session_id = 'SESSION'",
  ],
  sqlite: [
    "CREATE TEMP TABLE IF NOT EXISTS kestiro_outer(n INTEGER PRIMARY KEY, session_id TEXT, actor TEXT)",
    "INSERT INTO temp.kestiro_outer(session_id, actor) SELECT session_id, actor FROM main.kestiro_session WHERE id = 1",
    "UPDATE main.kestiro_session SET txid = txid + (session_id IS NULL), actor = 'agent', session_id = 'SESSION' WHERE id = 1",
  ],
};
const CLEAR = {
  postgresql: [
    "SELECT set_config('kestiro.session_id', COALESCE(o->>0, ''), true), set_config('kestiro.actor', COALESCE(o->>1, ''), true), set_config('kestiro.outer', COALESCE(o->>2, ''), true) FROM (SELECT CAST(NULLIF(current_setting('kestiro.outer', true), '') AS jsonb) AS o) AS x",
  ],
  mysql: [
    "SET @kestiro_session_id = NULLIF(SUBSTRING_INDEX(COALESCE(@kestiro_outer, ''), ' ', 1), ''), @kestiro_actor = IF(SUBSTRING_INDEX(COALESCE(@kestiro_outer, ''), ' ', 1) = '', NULL, 'agent'), @kestiro_txn = IF(SUBSTRING_INDEX(COALESCE(@kestiro_outer, ''), ' ', 1) = '', NULL, @kestiro_txn), @kestiro_outer = SUBSTRING(COALESCE(@kestiro_outer, ''), LOCATE(' ', COALESCE(@kestiro_outer, '')) + 1)",
  ],
  sqlite: [
    "UPDATE main.kestiro_session SET (session_id, actor) = (SELECT session_id, actor FROM temp.kestiro_outer ORDER BY n DESC LIMIT 1) WHERE id = 1",
    "DELETE FROM temp.kestiro_outer WHERE n = (SELECT MAX(n) FROM temp.kestiro_outer)",
  ],
};
const NO_MARK = "SET @kestiro_session_id = NULL, @kestiro_actor = NULL, @kestiro_txn = NULL, @kestiro_outer = NULL";
const RECORDING = {
  postgresql: "SELECT COUNT(*) FROM pg_catalog.pg_class WHERE relname = 'kestiro_changes' AND relkind IN ('r', 'p')",
  mysql: "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = 'kestiro_changes'",
  sqlite: "SELECT COUNT(*) FROM main.sqlite_master WHERE type = 'table' AND name = 'kestiro_session'",
};

const ENGINES = {
  postgres: "postgresql", postgresql: "postgresql", pg: "postgresql", "aurora-postgres": "postgresql",
  mysql: "mysql", mysql2: "mysql", mariadb: "mysql", "aurora-mysql": "mysql",
  sqlite: "sqlite", sqlite3: "sqlite", "better-sqlite3": "sqlite",
};

/** The session id: the one given, or the one Kestiro Guard gave this program. */
function sessionId(id) {
  const s = id === undefined || id === null || id === "" ? (process.env.KESTIRO_GUARD_SESSION ?? "") : id;
  if (s === "") throw new Error("Kestiro: a session id is required. Pass one, or set KESTIRO_GUARD_SESSION.");
  if (typeof s !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._:@/+=-]{0,127}$/.test(s)) {
    throw new Error("Kestiro: a session id has letters, digits and . _ : @ / + = - only, and at most 128 of them.");
  }
  return s;
}

function engineOf(name) {
  const e = ENGINES[String(name).toLowerCase()];
  if (!e) throw new Error(`Kestiro: change history is not available for ${name}. It works with PostgreSQL, MySQL, MariaDB and SQLite.`);
  return e;
}

/** The statements that mark the open transaction, for libraries this package does not know. */
const markStatements = (engine, id) => MARK[engineOf(engine)].map((q) => q.replace("SESSION", sessionId(id)));
/** The statements that end the mark. Run them before the transaction ends. */
const clearStatements = (engine) => [...CLEAR[engineOf(engine)]];

const notRecorded = (engine, err) => engine === "sqlite" && /no such table: (main\.)?kestiro_session/i.test(String(err && err.message));

// marked runs work between the mark and its end. exec runs one statement in
// the open transaction. ends says that the transaction ends right after, so
// that PostgreSQL ends the mark itself: triggers that wait for the commit
// are then still the agent's.
async function marked(exec, engine, id, ends, work) {
  let on = true;
  try {
    for (const q of markStatements(engine, id)) await exec(q);
  } catch (err) {
    if (!notRecorded(engine, err)) throw err;
    on = false;
  }
  const clear = async () => {
    if (on) for (const q of CLEAR[engine]) await exec(q);
  };
  let result;
  try {
    result = await work();
  } catch (err) {
    await clear().catch(() => {}); // rolled back: only a mark that outlives the transaction matters
    throw err;
  }
  if (!(ends && engine === "postgresql")) await clear();
  return result;
}

function markedSync(exec, engine, id, work) {
  let on = true;
  try {
    for (const q of markStatements(engine, id)) exec(q);
  } catch (err) {
    if (!notRecorded(engine, err)) throw err;
    on = false;
  }
  const clear = () => {
    if (on) for (const q of CLEAR[engine]) exec(q);
  };
  let result;
  try {
    result = work();
    if (result && typeof result.then === "function") {
      Promise.resolve(result).catch(() => {});
      throw new TypeError("Kestiro: this SQLite library runs a transaction in one go, so the work cannot be an async function.");
    }
  } catch (err) {
    try {
      clear();
    } catch {
      // rolled back
    }
    throw err;
  }
  clear();
  return result;
}

const fn = (o, name) => !!o && typeof o[name] === "function";
const depth = new WeakMap(); // connections inside agentTransaction

/** Runs work in a transaction on one connection, or in a savepoint when one is open already. */
async function onConnection(conn, engine, id, open, run, work) {
  const level = depth.get(conn) ?? 0;
  const inner = level > 0 || (await open());
  const point = `kestiro_${level + 1}`;
  await run(inner ? `SAVEPOINT ${point}` : engine === "mysql" ? "START TRANSACTION" : "BEGIN");
  depth.set(conn, level + 1);
  try {
    const result = await marked(run, engine, id, !inner, work);
    await run(inner ? `RELEASE SAVEPOINT ${point}` : "COMMIT");
    return result;
  } catch (err) {
    await run(inner ? `ROLLBACK TO SAVEPOINT ${point}` : "ROLLBACK").catch(() => {});
    throw err;
  } finally {
    if (level) depth.set(conn, level);
    else depth.delete(conn);
  }
}

async function pgOpen(client) {
  if (fn(client, "getTransactionStatus")) return (client.getTransactionStatus() ?? "I") !== "I";
  if (!fn(client.connection, "once")) return false;
  let status = "I";
  client.connection.once("readyForQuery", (m) => (status = (m && m.status) || "I"));
  await client.query("SELECT 1");
  return status !== "I";
}

async function mysqlOpen(conn) {
  const r = await conn.query("DO 0");
  const status = (Array.isArray(r) ? r[0] : r)?.serverStatus ?? conn.info?.status ?? 0;
  return (status & 1) === 1;
}

const adapters = [
  {
    name: "Knex",
    is: (db) => typeof db === "function" && db.client && fn(db, "raw") && fn(db, "transaction"),
    engine: (db) => db.client.dialect ?? db.client.config.client,
    run: (db, engine, id, work, options) => db.transaction((trx) => marked((q) => trx.raw(q), engine, id, !db.isTransaction, () => work(trx)), options),
    one: (db, q) => db.raw(q),
  },
  {
    name: "Prisma",
    is: (db) => fn(db, "$executeRawUnsafe"),
    engine: (db) => db._activeProvider ?? db._engineConfig?.activeProvider,
    run: async (db, engine, id, work, options) => {
      const inside = (tx, ends) => marked((q) => tx.$executeRawUnsafe(q), engine, id, ends, () => work(tx));
      if (!fn(db, "$transaction")) return inside(db, false); // already in a transaction
      let done = false;
      try {
        return await db.$transaction(async (tx) => {
          const exec = (q) => tx.$executeRawUnsafe(q);
          try {
            return await marked(exec, engine, id, false, () => work(tx));
          } finally {
            // Prisma ends a transaction that takes too long by itself, and
            // the mark would stay on a connection that others use next.
            done = engine !== "mysql" || (await exec("DO 0").then(() => true, () => false));
          }
        }, options);
      } finally {
        if (engine === "mysql" && !done) await db.$disconnect(); // it connects again when needed
      }
    },
    one: (db, q) => db.$queryRawUnsafe(q),
  },
  {
    name: "TypeORM",
    is: (db) => fn(db, "transaction") && fn(db, "query") && !!(db.options?.type ?? db.connection?.options?.type),
    engine: (db) => db.options?.type ?? db.connection.options.type,
    run: (db, engine, id, work, options) => {
      const open = db.queryRunner?.isTransactionActive === true;
      const inside = (m) => marked((q) => m.query(q), engine, id, !open, () => work(m));
      return options?.isolationLevel ? db.transaction(options.isolationLevel, inside) : db.transaction(inside);
    },
    one: (db, q) => db.query(q),
  },
  {
    name: "Sequelize",
    is: (db) => fn(db, "getDialect") && fn(db, "transaction"),
    engine: (db) => db.getDialect(),
    run: (db, engine, id, work, options) =>
      db.transaction(options ?? {}, (t) => marked((q) => db.query(q, { transaction: t, raw: true }), engine, id, !options?.transaction, () => work(t))),
    one: (db, q) => db.query(q),
  },
  {
    name: "Drizzle",
    is: (db) => fn(db, "transaction") && !!db.dialect && (fn(db, "execute") || fn(db, "run")),
    engine: (db) => {
      const kind = String(db.dialect.constructor[Symbol.for("drizzle:entityKind")] ?? db.dialect.constructor.name);
      return kind.startsWith("Pg") ? "postgresql" : kind.startsWith("MySql") ? "mysql" : kind.startsWith("SQLite") ? "sqlite" : kind;
    },
    run: (db, engine, id, work, options) => {
      const exec = (tx) => (q) => (engine === "sqlite" ? tx.run(q) : tx.execute(q));
      if (db.resultKind === "sync") return db.transaction((tx) => markedSync(exec(tx), engine, id, () => work(tx)), options);
      return db.transaction((tx) => marked(exec(tx), engine, id, db.nestedIndex === undefined, () => work(tx)), options);
    },
    one: (db, q) => (fn(db, "execute") ? db.execute(q) : db.all(q)),
  },
  {
    name: "SQLite",
    is: (db) => fn(db, "exec") && fn(db, "prepare"),
    engine: () => "sqlite",
    run: (db, engine, id, work) => {
      const level = depth.get(db) ?? 0;
      const inner = level > 0 || db.inTransaction === true || db.isTransaction === true;
      const point = `kestiro_${level + 1}`;
      db.exec(inner ? `SAVEPOINT ${point}` : "BEGIN IMMEDIATE");
      depth.set(db, level + 1);
      try {
        const result = markedSync((q) => db.exec(q), engine, id, () => work(db));
        db.exec(inner ? `RELEASE SAVEPOINT ${point}` : "COMMIT");
        return result;
      } catch (err) {
        try {
          db.exec(inner ? `ROLLBACK TO SAVEPOINT ${point}; RELEASE SAVEPOINT ${point}` : "ROLLBACK");
        } catch {
          // the database ended the transaction itself
        }
        throw err;
      } finally {
        if (level) depth.set(db, level);
        else depth.delete(db);
      }
    },
    one: (db, q) => db.prepare(q).get(),
  },
  {
    name: "MySQL",
    is: (db) => fn(db, "query") && (fn(db, "getConnection") || fn(db, "beginTransaction")),
    engine: () => "mysql",
    run: async (db, engine, id, work) => {
      // mysql2 has the same objects with callbacks and with promises.
      const promises = fn(db, "promise") ? db.promise() : db;
      const pool = fn(promises, "getConnection");
      const conn = pool ? await promises.getConnection() : promises;
      const key = conn.connection ?? conn;
      let clean = true;
      try {
        return await onConnection(key, engine, id, () => mysqlOpen(conn), (q) => conn.query(q), () => work(conn));
      } catch (err) {
        // A mark that could not be ended must not stay on a shared connection.
        if (pool) clean = await conn.query(NO_MARK).then(() => true, (e) => e?.sqlState === "42000"); // refused by the Guard proxy, which marks the work itself
        throw err;
      } finally {
        if (pool && clean) conn.release();
        else if (pool) conn.destroy();
      }
    },
    one: (db, q) => (fn(db, "promise") ? db.promise() : db).query(q),
  },
  {
    name: "PostgreSQL",
    is: (db) => fn(db, "query") && fn(db, "connect"),
    engine: () => "postgresql",
    run: async (db, engine, id, work) => {
      const pool = typeof db.totalCount === "number";
      const client = pool ? await db.connect() : db;
      let broken;
      try {
        return await onConnection(client, engine, id, () => pgOpen(client), (q) => client.query(q), () => work(client));
      } catch (err) {
        broken = client._ending || client._connectionError ? err : undefined;
        throw err;
      } finally {
        if (pool) client.release(broken);
      }
    },
    one: (db, q) => db.query(q),
  },
];

function adapterOf(db) {
  const a = adapters.find((x) => x.is(db));
  if (!a) {
    throw new TypeError(
      "Kestiro: this database object is not known. Use pg, mysql2, mariadb, better-sqlite3, node:sqlite, Prisma, Drizzle, Knex, TypeORM or Sequelize, or run markStatements and clearStatements yourself.",
    );
  }
  return a;
}

/**
 * Runs work in one database transaction that is marked as the agent's.
 * work gets what the library gives inside a transaction and must use it for
 * its statements. In a transaction that is open already, the work is a part
 * of it, and only that part is the agent's.
 */
function agentTransaction(db, id, work, options) {
  const a = adapterOf(db);
  if (typeof work !== "function") throw new TypeError("Kestiro: agentTransaction(db, sessionId, work) needs a function to run.");
  return a.run(db, engineOf(a.engine(db)), sessionId(id), work, options);
}

function firstValue(v) {
  while (v !== null && typeof v === "object") v = Array.isArray(v) ? v[0] : Array.isArray(v.rows) ? v.rows[0] : Object.values(v)[0];
  return v;
}

/** Whether Kestiro records changes in this database (kestiro recover capture). */
async function recording(db) {
  const a = adapterOf(db);
  return Number(firstValue(await a.one(db, RECORDING[engineOf(a.engine(db))]))) > 0;
}

exports.agentTransaction = agentTransaction;
exports.recording = recording;
exports.markStatements = markStatements;
exports.clearStatements = clearStatements;
