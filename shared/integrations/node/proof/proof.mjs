// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
//
// Runs the same steps with every library this package knows, against real
// databases that Kestiro records. The caller
// (cli/pkg/rewind/helpers_test.go) then checks the recorded changes and
// undoes the agents' work.
import { createRequire } from "node:module";
import { sql, eq, and } from "drizzle-orm";
import * as pgCore from "drizzle-orm/pg-core";
import * as myCore from "drizzle-orm/mysql-core";
import * as liteCore from "drizzle-orm/sqlite-core";

const require = createRequire(import.meta.url);
const { agentTransaction, recording } = require("../index.js");
const urls = { postgresql: process.env.PROOF_PG, mysql: process.env.PROOF_MYSQL, mariadb: process.env.PROOF_MARIADB, sqlite: process.env.PROOF_SQLITE };
const parts = (u) => {
  const x = new URL(u);
  return { host: x.hostname, port: Number(x.port), user: decodeURIComponent(x.username), password: decodeURIComponent(x.password), database: x.pathname.slice(1) };
};
const tls = { rejectUnauthorized: false }; // the test servers sign their own certificates

// add and update get what agentTransaction hands to the work; plain is the
// database object itself, used without a mark.
async function steps(who, { db, plain = db, add, update, nested = (tx) => tx, options = () => undefined }) {
  const ses = "proof." + who.replaceAll("/", ".");
  if ((await recording(db)) !== true) throw new Error("recording is not on");
  await agentTransaction(db, ses, async (tx) => {
    await add(tx, "agent", 1);
    await agentTransaction(nested(tx), ses + ".inner", (inner) => add(inner ?? tx, "inner", 1), options(tx));
    await add(tx, "agent", 2);
  });
  let failed = false;
  try {
    await agentTransaction(db, ses, async (tx) => {
      await add(tx, "lost", 1);
      throw new Error("the agent's work failed");
    });
  } catch (err) {
    failed = err.message === "the agent's work failed";
    if (!failed) throw err;
  }
  if (!failed) throw new Error("the failure was hidden");
  await add(plain, "person", 1);
  await agentTransaction(db, ses, (tx) => update(tx, 99));
  await add(plain, "person", 1);
  console.log("proof " + who);
}

const insert = (who, kind, n) => `INSERT INTO work(who, kind, n) VALUES ('${who}', '${kind}', ${n})`;
const change = (who, n) => `UPDATE work SET n = ${n} WHERE who = '${who}' AND kind = 'person'`;

let failures = 0;
for (const [engine, url] of Object.entries(urls)) {
  if (!url) continue;
  const only = process.env.PROOF_ONLY;
  const run = async (lib, fn) => {
    const who = `node/${lib}/${engine}`;
    if (only && !who.includes(only)) return;
    try {
      await fn(who);
    } catch (err) {
      console.log(`failed ${who}: ${String(err?.stack ?? err).split("\n").slice(0, 6).join(" | ")}`);
      failures++;
    }
  };
  const c = engine === "sqlite" ? null : parts(url);
  const raw = (who) => ({ add: (tx, k, n) => tx.query(insert(who, k, n)), update: (tx, n) => tx.query(change(who, n)) });

  if (engine === "postgresql") {
    const { default: pg } = await import("pg");
    await run("pg-pool", async (who) => {
      const db = new pg.Pool({ ...c, ssl: tls, max: 1 });
      await steps(who, { db, ...raw(who) });
      await db.end();
    });
    await run("pg-client", async (who) => {
      const db = new pg.Client({ ...c, ssl: tls });
      await db.connect();
      await steps(who, { db, ...raw(who) });
      await db.end();
    });
    await run("drizzle", async (who) => {
      const { drizzle } = await import("drizzle-orm/node-postgres");
      const pool = new pg.Pool({ ...c, ssl: tls, max: 1 });
      const work = pgCore.pgTable("work", { id: pgCore.serial("id").primaryKey(), who: pgCore.varchar("who"), kind: pgCore.varchar("kind"), n: pgCore.integer("n") });
      await steps(who, { db: drizzle(pool), add: (tx, kind, n) => tx.insert(work).values({ who, kind, n }), update: (tx, n) => tx.update(work).set({ n }).where(and(eq(work.who, who), eq(work.kind, "person"))) });
      await pool.end();
    });
  } else if (engine !== "sqlite") {
    const mysql = await import("mysql2/promise");
    const callbacks = await import("mysql2");
    const cfg = { ...c, ssl: tls };
    await run("mysql2-pool", async (who) => {
      const db = mysql.createPool({ ...cfg, connectionLimit: 1 });
      await steps(who, { db, ...raw(who) });
      await db.end();
    });
    await run("mysql2-connection", async (who) => {
      const db = await mysql.createConnection(cfg);
      await steps(who, { db, ...raw(who) });
      await db.end();
    });
    await run("mysql2-callbacks", async (who) => {
      const db = callbacks.default.createPool({ ...cfg, connectionLimit: 1 });
      await steps(who, { db, plain: db.promise(), ...raw(who) });
      await db.promise().end();
    });
    await run("mariadb", async (who) => {
      const mariadb = await import("mariadb").catch(() => null);
      if (!mariadb) return console.log(`not installed: ${who}`); // see ../../README.md
      const db = mariadb.default.createPool({ ...cfg, connectionLimit: 1 });
      await steps(who, { db, ...raw(who) });
      await db.end();
    });
    await run("drizzle", async (who) => {
      const { drizzle } = await import("drizzle-orm/mysql2");
      const pool = mysql.createPool({ ...cfg, connectionLimit: 1 });
      const work = myCore.mysqlTable("work", { id: myCore.serial("id").primaryKey(), who: myCore.varchar("who", { length: 80 }), kind: myCore.varchar("kind", { length: 20 }), n: myCore.int("n") });
      await steps(who, { db: drizzle(pool), add: (tx, kind, n) => tx.insert(work).values({ who, kind, n }), update: (tx, n) => tx.update(work).set({ n }).where(and(eq(work.who, who), eq(work.kind, "person"))) });
      await pool.end();
    });
  } else {
    const { default: Database } = await import("better-sqlite3");
    const lite = (who) => ({ add: (tx, k, n) => tx.prepare(insert(who, k, n)).run(), update: (tx, n) => tx.prepare(change(who, n)).run() });
    // These run a transaction in one go, so the steps are written out.
    const sync = async (who, db, plain, { add, update }) => {
      const ses = "proof." + who.replaceAll("/", ".");
      if ((await recording(db)) !== true) throw new Error("recording is not on");
      agentTransaction(db, ses, (tx) => {
        add(tx, "agent", 1);
        agentTransaction(tx, ses + ".inner", (inner) => add(inner, "inner", 1));
        add(tx, "agent", 2);
      });
      let failed = false;
      try {
        agentTransaction(db, ses, (tx) => {
          add(tx, "lost", 1);
          throw new Error("the agent's work failed");
        });
      } catch {
        failed = true;
      }
      if (!failed) throw new Error("the failure was hidden");
      add(plain, "person", 1);
      agentTransaction(db, ses, (tx) => update(tx, 99));
      add(plain, "person", 1);
      console.log("proof " + who);
    };
    await run("better-sqlite3", async (who) => {
      const db = new Database(url);
      await sync(who, db, db, lite(who));
      db.close();
    });
    await run("node-sqlite", async (who) => {
      const { DatabaseSync } = await import("node:sqlite");
      const db = new DatabaseSync(url);
      await sync(who, db, db, lite(who));
      db.close();
    });
    await run("drizzle", async (who) => {
      const { drizzle } = await import("drizzle-orm/better-sqlite3");
      const file = new Database(url);
      const db = drizzle(file);
      const work = liteCore.sqliteTable("work", { id: liteCore.integer("id").primaryKey(), who: liteCore.text("who"), kind: liteCore.text("kind"), n: liteCore.integer("n") });
      await sync(who, db, db, { add: (tx, kind, n) => tx.insert(work).values({ who, kind, n }).run(), update: (tx, n) => tx.update(work).set({ n }).where(sql`who = ${who} AND kind = 'person'`).run() });
      file.close();
    });
  }

  await run("knex", async (who) => {
    const { default: knex } = await import("knex");
    const db = knex(
      engine === "sqlite"
        ? { client: "better-sqlite3", connection: { filename: url }, useNullAsDefault: true }
        : { client: engine === "postgresql" ? "pg" : "mysql2", connection: { ...c, ssl: tls }, pool: { min: 0, max: 1 } },
    );
    await steps(who, { db, add: (tx, kind, n) => tx("work").insert({ who, kind, n }), update: (tx, n) => tx("work").where({ who, kind: "person" }).update({ n }) });
    await db.destroy();
  });
  await run("typeorm", async (who) => {
    await import("reflect-metadata");
    const { DataSource, EntitySchema } = await import("typeorm");
    const Work = new EntitySchema({ name: "Work", tableName: "work", columns: { id: { type: Number, primary: true, generated: true }, who: { type: String }, kind: { type: String }, n: { type: Number } } });
    const db = new DataSource(
      engine === "sqlite"
        ? { type: "better-sqlite3", database: url, entities: [Work] }
        : { type: engine === "postgresql" ? "postgres" : engine, host: c.host, port: c.port, username: c.user, password: c.password, database: c.database, ssl: tls, entities: [Work], poolSize: 1 },
    );
    await db.initialize();
    await steps(who, { db, plain: db.manager, add: (m, kind, n) => m.save(Work, { who, kind, n }), update: (m, n) => m.update(Work, { who, kind: "person" }, { n }) });
    await db.destroy();
  });
  await run("sequelize", async (who) => {
    if (engine === "sqlite") return; // its SQLite driver has to be compiled
    const { Sequelize, DataTypes } = await import("sequelize");
    const db = new Sequelize(c.database, c.user, c.password, { host: c.host, port: c.port, dialect: engine === "postgresql" ? "postgres" : engine, logging: false, pool: { max: 1 }, dialectOptions: { ssl: tls } });
    const Work = db.define("work", { who: DataTypes.STRING, kind: DataTypes.STRING, n: DataTypes.INTEGER }, { tableName: "work", timestamps: false });
    const t = (tx) => (tx === db ? {} : { transaction: tx });
    await steps(who, {
      db, nested: () => db, options: (tx) => ({ transaction: tx }),
      add: (tx, kind, n) => Work.create({ who, kind, n }, t(tx)), update: (tx, n) => Work.update({ n }, { where: { who, kind: "person" }, ...t(tx) }),
    });
    await db.close();
  });
  await run("prisma", async (who) => {
    if (engine === "sqlite") return; // its schema belongs to one kind of database; two are shown here
    const { PrismaClient } = require(`./generated/${engine === "postgresql" ? "pg" : "mysql"}`);
    const u = new URL(url);
    u.search = engine === "postgresql" ? "?sslmode=require&sslaccept=accept_invalid_certs&connection_limit=1" : "?sslaccept=accept_invalid_certs&connection_limit=1";
    if (engine === "mariadb") u.protocol = "mysql:";
    const db = new PrismaClient({ datasources: { db: { url: u.toString() } } });
    await steps(who, { db, add: (tx, kind, n) => tx.work.create({ data: { who, kind, n } }), update: (tx, n) => tx.work.updateMany({ where: { who, kind: "person" }, data: { n } }) });
    // A transaction that Prisma ends itself must not leave its mark behind.
    await agentTransaction(db, "proof." + who.replaceAll("/", ".") + ".slow", async (tx) => {
      await tx.work.create({ data: { who, kind: "lost", n: 1 } });
      await new Promise((r) => setTimeout(r, 900));
      await tx.work.create({ data: { who, kind: "lost", n: 2 } });
    }, { timeout: 300 }).then(() => { throw new Error("the transaction did not end"); }, () => {});
    await db.work.create({ data: { who, kind: "person", n: 1 } });
    await db.$disconnect();
  });
}
// Connections that a failed check left open would keep the program running.
process.exit(failures ? 1 : 0);
