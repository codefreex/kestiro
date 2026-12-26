// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
//
// A support agent with the usual tool loop. The model is scripted: it asks
// for the calls given in ASK, one after another, and ends with what the last
// tool told it.
import { createServer } from "node:http";
import { once } from "node:events";

const { GuardClient, guardAgentTools, guardStripe } = await import(process.env.SDK);

// A payment service on this computer, reached through a client with the same
// form as Stripe's.
const paid = [];
const bank = createServer((req, res) => {
  let b = "";
  req.on("data", (c) => (b += c));
  req.on("end", () => {
    paid.push(JSON.parse(b));
    res.end(JSON.stringify({ id: "re_" + paid.length, status: "succeeded" }));
  });
}).listen(0, "127.0.0.1");
await once(bank, "listening");
const post = (p) => fetch(`http://127.0.0.1:${bank.address().port}/v1/refunds`, { method: "POST", body: JSON.stringify(p) }).then((r) => r.json());
const stripe = { refunds: { create: post } };

const tools = [
  { type: "function", function: { name: "look_up_order", parse: JSON.parse, function: ({ order }) => ({ order, total: 900, currency: "EUR" }) } },
  { type: "function", function: { name: "refund", parse: JSON.parse, function: (a) => post(a) } },
];

const guard = new GuardClient({ approvalTimeoutMs: Number(process.env.PATIENCE ?? 20000), onPending: () => console.log(JSON.stringify({ waiting: true })) });
const wrapped = guardAgentTools(guard, tools); // the only change
const messages = [];
if (process.env.ASK === "stripe") {
  const said = await guardStripe(guard, stripe).refunds.create({ charge: "ch_1", amount: 90000, currency: "eur" }).then((r) => r.status, (e) => e.message);
  messages.push({ role: "tool", content: said });
} else {
  for (const [name, args] of JSON.parse(process.env.ASK)) {
    const t = wrapped.find((x) => x.function.name === name).function;
    const out = await t.function(t.parse(JSON.stringify(args)));
    messages.push({ role: "tool", content: typeof out === "string" ? out : JSON.stringify(out) });
  }
}
console.log(JSON.stringify({ messages, paid, session: guard.sessionId }));
bank.close();
