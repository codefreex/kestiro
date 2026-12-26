// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
//
// Compiled only (npm run types): the work gets the right type with each
// library.
import { agentTransaction, recording } from "../index.js";
import pg from "pg";
import mysql from "mysql2/promise";
import knex from "knex";
import Database from "better-sqlite3";
import { DataSource, EntityManager } from "typeorm";
import { Sequelize, Transaction } from "sequelize";
import { drizzle } from "drizzle-orm/node-postgres";
import { PrismaClient } from "./generated/pg/index.js";

const same = <T>(_: T) => {};

export async function types(pool: pg.Pool, client: pg.Client, my: mysql.Pool, conn: mysql.Connection, prisma: PrismaClient, source: DataSource, sequelize: Sequelize) {
  same<number | null>(await agentTransaction(pool, "ses_1", async (c) => (await c.query("SELECT 1")).rowCount));
  same<number | null>(await agentTransaction(client, undefined, async (c) => (await c.query("SELECT 1")).rowCount));
  same<string>(await agentTransaction(my, "ses_1", async (c) => { await c.execute("SELECT 1"); return "x"; }));
  same<void>(await agentTransaction(conn, "ses_1", async (c) => { await c.execute("SELECT 1"); }));
  same<{ id: number }>(await agentTransaction(prisma, "ses_1", (tx) => tx.work.create({ data: { who: "a", kind: "b", n: 1 } }), { timeout: 10000 }));
  same<number>(await agentTransaction(source, "ses_1", async (m) => { same<EntityManager>(m); return 1; }));
  same<number>(await agentTransaction(source.manager, "ses_1", async (m) => { same<EntityManager>(m); return 1; }));
  same<number>(await agentTransaction(sequelize, "ses_1", async (t) => { same<Transaction>(t); return 1; }));
  same<number>(await agentTransaction(knex({ client: "pg" }), "ses_1", async (trx) => trx("work").insert({ n: 1 }).then(() => 1)));
  same<unknown>(await agentTransaction(drizzle(pool), "ses_1", async (tx) => (await tx.execute("SELECT 1")).rowCount));
  same<number>(agentTransaction(new Database(":memory:"), "ses_1", (db) => db.prepare("SELECT 1").all().length));
  same<boolean>(await recording(pool));
}
