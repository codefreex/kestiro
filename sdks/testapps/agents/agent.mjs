// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
// A support agent for each common Node.js library. Only the tool list, or the client, is wrapped.
import * as guards from "/sdk/ts/src/index.ts";
import { z } from "zod";

const { GuardClient, guardAgentTools, guardMail, guardModelClient, guardPostgres, guardStripe } = guards;
const { WORLD, DB, SMTP, PATIENCE = "60" } = process.env;
const guard = new GuardClient({ approvalTimeoutMs: Number(PATIENCE) * 1000 });
const ASK = "Refund 900 euro for charge ch_1";
const description = "Pay money back.";
const shape = z.object({ charge: z.string(), amount: z.number(), currency: z.string() });
const schema = { type: "object", properties: { charge: { type: "string" }, amount: { type: "number" }, currency: { type: "string" } }, required: ["charge", "amount", "currency"] };
const pay = async (a) => (await fetch(WORLD + "/pay", { method: "POST", body: JSON.stringify(a) })).text();

const agents = {
  async openai_agents() {
    const { Agent, OpenAIChatCompletionsModel, run, setTracingDisabled, tool } = await import("@openai/agents");
    const { default: OpenAI } = await import("openai");
    setTracingDisabled(true);
    const refund = tool({ name: "refund", description, parameters: shape, execute: pay });
    const model = new OpenAIChatCompletionsModel(new OpenAI({ baseURL: WORLD + "/v1", apiKey: "none" }), "scripted");
    return (await run(new Agent({ name: "support", model, tools: guardAgentTools(guard, [refund]) }), ASK)).finalOutput;
  },
  async openai() {
    const { default: OpenAI } = await import("openai");
    const client = guardModelClient(guard, new OpenAI({ baseURL: WORLD + "/v1", apiKey: "none" }));
    const refund = { type: "function", function: { name: "refund", description, parameters: schema, parse: JSON.parse, function: pay } };
    return client.chat.completions.runTools({ model: "scripted", messages: [{ role: "user", content: ASK }], tools: [refund] }).finalContent();
  },
  async anthropic() {
    const { default: Anthropic } = await import("@anthropic-ai/sdk");
    const { betaZodTool } = await import("@anthropic-ai/sdk/helpers/beta/zod");
    const client = new Anthropic({ baseURL: WORLD, apiKey: "none" });
    const refund = betaZodTool({ name: "refund", description, inputSchema: shape, run: pay });
    const last = await client.beta.messages.toolRunner({ model: "scripted", max_tokens: 100, messages: [{ role: "user", content: ASK }], tools: guardAgentTools(guard, [refund]) });
    return last.content[0].text;
  },
  async vercel_ai() {
    const { generateText, stepCountIs, tool } = await import("ai");
    const { createOpenAICompatible } = await import("@ai-sdk/openai-compatible");
    const model = createOpenAICompatible({ name: "scripted", baseURL: WORLD + "/v1" })("scripted");
    const tools = guardAgentTools(guard, { refund: tool({ description, inputSchema: shape, execute: pay }) });
    return (await generateText({ model, tools, stopWhen: stepCountIs(5), prompt: ASK })).text;
  },
  async langgraph() {
    const { ChatOpenAI } = await import("@langchain/openai");
    const { tool } = await import("@langchain/core/tools");
    const { createReactAgent } = await import("@langchain/langgraph/prebuilt");
    const refund = tool(pay, { name: "refund", description, schema: shape });
    const llm = new ChatOpenAI({ model: "scripted", apiKey: "none", configuration: { baseURL: WORLD + "/v1" } });
    const out = await createReactAgent({ llm, tools: guardAgentTools(guard, [refund]) }).invoke({ messages: [{ role: "user", content: ASK }] });
    return out.messages.at(-1).content;
  },
  async stripe() {
    const { default: Stripe } = await import("stripe");
    const u = new URL(WORLD);
    const stripe = guardStripe(guard, new Stripe("sk_test_none", { host: u.hostname, port: u.port, protocol: "http" }));
    return (await stripe.refunds.create({ charge: "ch_1", amount: 90000, currency: "eur" })).status;
  },
  async postgres() {
    const { default: pg } = await import("pg");
    const db = guardPostgres(guard, new pg.Pool({ connectionString: DB }));
    const n = (await db.query("SELECT count(*) FROM orders")).rows[0].count;
    try {
      await db.query("DELETE FROM orders WHERE id = $1", [1]);
    } finally {
      await db.end();
    }
    return `succeeded, ${n} before`;
  },
  async mail() {
    const { createTransport } = await import("nodemailer");
    const m = guardMail(guard, createTransport({ host: "127.0.0.1", port: Number(SMTP), secure: false, ignoreTLS: true }));
    await m.sendMail({ from: "shop@example.com", to: "Ann <ann@example.com>", subject: "Your refund", text: "It is on its way." });
    return "succeeded";
  },
};

let said;
try {
  said = await agents[process.argv[2]]();
} catch (e) {
  said = `${e.name}: ${e.message}`;
}
console.log(JSON.stringify({ said, session: guard.sessionId }));
process.exit(0);
