// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

import { test } from "node:test";
import assert from "node:assert/strict";
import { GuardClient, GuardDeniedError, guardAgentTools, guardMail, guardModelClient, guardPostgres, guardStripe, type DecideRequest } from "../src/index.ts";

// A gateway in memory: refuses what deny names and lets the rest run.
function gateway(deny: string[] = []) {
  const asked: DecideRequest[] = [];
  const answer = (v: unknown) => new Response(JSON.stringify(v), { status: 200 });
  const guard = new GuardClient({
    url: "http://guard.test",
    token: "kgt_test",
    sessionId: "sess_1",
    fetch: (async (url: string, init: { body: string }) => {
      const body = JSON.parse(init.body);
      if (!url.endsWith("/v1/decide")) return answer(body.error === undefined ? { status: "ok", output: body.result } : { status: "error" });
      asked.push(body);
      return answer(deny.includes(body.tool) ? { status: "denied", user_message: "Refunds need a person." } : { status: "forward", call_id: "c1" });
    }) as unknown as typeof fetch,
  });
  return { guard, asked };
}

test("REQ_GAP052 the tools of each helper library are checked and keep their form", async () => {
  const ran: string[] = [];
  const refund = async (a: any) => (ran.push("refund"), `refunded ${a.amount}`);
  class LangChainTool {
    name = "refund";
    #own = "kept";
    async _call(a: any) {
      return `${await refund(a)} ${this.#own}`;
    }
    async invoke(a: any) {
      return this._call(a);
    }
  }
  const forms: Array<[string, any, (t: any) => Promise<unknown>]> = [
    ["a plain function", refund, (t) => t({ amount: 5 })],
    ["LangChain", new LangChainTool(), (t) => t.invoke({ amount: 5 })],
    ["Vercel AI SDK", { description: "d", inputSchema: {}, execute: refund }, (t) => t.execute({ amount: 5 }, { toolCallId: "1" })],
    ["OpenAI runTools", { type: "function", function: { name: "refund", parse: JSON.parse, function: refund } }, (t) => t.function.function({ amount: 5 })],
    ["OpenAI Agents SDK", { type: "function", name: "refund", invoke: (_c: unknown, s: string) => refund(JSON.parse(s)) }, (t) => t.invoke({}, '{"amount":5}')],
    ["Anthropic tool runner", { name: "refund", input_schema: {}, run: refund }, (t) => t.run({ amount: 5 })],
    ["Claude Agent SDK", { name: "refund", inputSchema: {}, handler: async (a: any) => ({ content: [{ type: "text", text: await refund(a) }] }) }, (t) => t.handler({ amount: 5 }, {})],
  ];
  for (const [name, tool, use] of forms) {
    const open = gateway();
    ran.length = 0;
    const wrap = (g: GuardClient, o = {}) => guardAgentTools(g, { refund: tool }, o).refund;
    const ok = wrap(open.guard);
    assert.match(JSON.stringify(await use(ok)), /refunded 5/, name);
    assert.deepEqual([open.asked[0].tool, open.asked[0].args, open.asked[0].session_id], ["refund", { amount: 5 }, "sess_1"], name);
    if (typeof tool === "object") assert.deepEqual(Object.keys(tool).filter((k) => !(k in (ok as object))), [], name);

    const shut = gateway(["refund"]);
    ran.length = 0;
    const no = wrap(shut.guard);
    const said = await use(no);
    assert.deepEqual(ran, [], `${name}: the tool ran`);
    assert.match(JSON.stringify(said), /refund did not run. Refunds need a person/, name);
    const strict = wrap(shut.guard, { onRefused: "throw" });
    await assert.rejects(use(strict), GuardDeniedError, name);
  }
  const listed = guardAgentTools(gateway().guard, [{ name: "refund", run: refund }]);
  assert.equal(await listed[0].run({ amount: 5 }), "refunded 5");
  // A tool that runs at the model provider has nothing to wrap.
  const search = { type: "web_search" };
  assert.equal(guardAgentTools(gateway().guard, [search])[0], search);
});

test("REQ_GAP052 the tool loops of the OpenAI and Anthropic clients", async () => {
  const { guard, asked } = gateway(["refund"]);
  let ran = false;
  class Client {
    #key = "private";
    chat = { completions: { runTools: async (b: any) => b.tools[0].function.function({ amount: 9 }), create: async () => this.#key } };
  }
  const openai = guardModelClient(guard, new Client());
  const tools = [{ type: "function", function: { name: "refund", function: () => (ran = true) } }];
  assert.match(String(await openai.chat.completions.runTools({ model: "m", tools })), /did not run/);
  assert.equal(await openai.chat.completions.create(), "private");
  assert.deepEqual([ran, asked.length], [false, 1]);
});

test("REQ_GAP052 Stripe calls carry the amount and the session", async () => {
  const calls: unknown[] = [];
  const stripe = {
    refunds: { create: async (p: unknown, o?: unknown) => (calls.push([p, o]), { id: "re_1" }), retrieve: async (id: string) => ({ id }) },
    customers: {
      list: () => Object.assign(Promise.resolve({ data: [1, 2] }), { async *[Symbol.asyncIterator]() { yield* [1, 2, 3]; } }),
    },
    webhooks: { constructEvent: () => "local" },
  };
  const { guard, asked } = gateway(["stripe.refunds.retrieve"]);
  const s = guardStripe(guard, stripe);
  assert.deepEqual(await s.refunds.create({ charge: "ch_1", amount: 4900, currency: "eur", metadata: { a: "b" } }, { idempotencyKey: "k" }), { id: "re_1" });
  assert.deepEqual(asked[0].money, { amount_minor: 4900, currency: "eur" });
  assert.deepEqual([asked[0].tool, asked[0].kind], ["stripe.refunds.create", "write"]);
  assert.deepEqual(calls, [[{ charge: "ch_1", amount: 4900, currency: "eur", metadata: { a: "b", kestiro_session_id: "sess_1" } }, { idempotencyKey: "k" }]]);
  await assert.rejects(s.refunds.retrieve("re_1"), GuardDeniedError);
  const all: unknown[] = [];
  for await (const c of s.customers.list()) all.push(c);
  assert.deepEqual([all, asked.at(-1)?.kind, s.webhooks.constructEvent()], [[1, 2, 3], "read", "local"]);
});

test("REQ_GAP052 Postgres statements are checked and marked with the session", async () => {
  const ran: unknown[] = [];
  const conn = { query: async (...a: unknown[]) => (ran.push(a), { rows: [a[0]] }), release: () => ran.push("released") };
  const { guard, asked } = gateway();
  const one = guardPostgres(guard, { query: conn.query }, { actor: "support" });
  await one.query("SELECT 1");
  await one.query({ text: "/* x */ delete from orders where id = $1", values: [7] });
  assert.deepEqual(asked.map((a) => [a.kind, a.sql?.op]), [["read", "select"], ["write", "delete"]]);
  assert.deepEqual(asked[1].args, { sql: "/* x */ delete from orders where id = $1", values: [7] });
  assert.deepEqual((ran[0] as unknown[])[1], ["sess_1", "support"]);
  assert.equal(ran.length, 3); // marked once
  ran.length = 0;
  const pool = guardPostgres(guard, { totalCount: 0, connect: async () => conn, query: conn.query });
  await pool.query("WITH a AS (DELETE FROM orders RETURNING *) SELECT * FROM a");
  assert.equal(asked.at(-1)?.kind, "write");
  assert.deepEqual([(ran[0] as unknown[])[1], (ran[2] as unknown[])[1], ran[3]], [["sess_1", "agent"], ["", ""], "released"]);
  assert.throws(() => one.query({ submit() {} }), /cannot be checked/);
  await new Promise<void>((r) => one.query("SELECT 2", (e: unknown, v: any) => (assert.equal(e, null), assert.deepEqual(v.rows, ["SELECT 2"]), r())));
  for (const sql of ["select 1; drop table x", "SELECT * INTO y FROM x", "explain analyze select 1", "call f()", "", "do $$ begin end $$"]) {
    await one.query(sql);
    assert.equal(asked.at(-1)?.kind, "write", sql);
  }
});

test("REQ_GAP052 e-mail is checked with everyone who would get it", async () => {
  const sent: unknown[] = [];
  const { guard, asked } = gateway();
  const mail = guardMail(guard, { sendMail: async (m: unknown) => (sent.push(m), "ok") });
  const m = { to: ["Ana <ana@a.test>", { name: "Bo", address: "bo@b.test" }], cc: "c@c.test, d@d.test", bcc: "e@e.test", subject: "Hi", text: "x" };
  assert.equal(await mail.sendMail(m), "ok");
  assert.deepEqual(asked[0].recipients, ["ana@a.test", "bo@b.test", "c@c.test", "d@d.test", "e@e.test"]);
  assert.deepEqual(sent, [m]);
});
