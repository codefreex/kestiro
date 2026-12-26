// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

/**
 * Wrappers for common AI helper libraries and for the clients their tools
 * use. Wrapping the tool list, or the client, is the only change an agent
 * needs: each call is then checked by Guard and recorded in the session.
 *
 * Nothing here imports those libraries. The wrappers look at the shape of
 * what they are given, so they add no packages and work across versions.
 */

import { GuardClient, GuardDeniedError, GuardError, GuardPendingError, GuardUnavailableError } from "./index.ts";
import type { DecideRequest, ToolKind, ToolOptions } from "./index.ts";

/** Options for a wrapped tool list. */
export interface AgentToolOptions {
  /** Options for single tools, by name. */
  tools?: Record<string, ToolOptions>;
  /**
   * What the model gets when a call may not run: "message" gives it a short
   * text, so it can go on without that call (default); "throw" ends the run
   * with the error.
   */
  onRefused?: "message" | "throw";
}

type Fn = (...a: any[]) => any;
type Obj = Record<string, any>;

const isObj = (v: unknown): v is Obj => v !== null && typeof v === "object";

/** The arguments of a call, which some libraries pass as JSON text. */
function argsOf(input: unknown): Record<string, unknown> {
  if (typeof input === "string") {
    try {
      const v: unknown = JSON.parse(input);
      if (isObj(v) && !Array.isArray(v)) return v;
    } catch {
      // plain text
    }
    return { input };
  }
  if (isObj(input)) return Array.isArray(input) ? { input } : input;
  return input === undefined ? {} : { input };
}

/** A copy that keeps the class, getters and private parts of the original. */
function derive<T extends object>(tool: T, change: Partial<Record<keyof T, unknown>>): T {
  const out = Object.create(tool) as T;
  for (const [k, value] of Object.entries(change)) {
    Object.defineProperty(out, k, { value, writable: true, enumerable: true, configurable: true });
  }
  return out;
}

function guardOne(guard: GuardClient, name: string, tool: any, o: AgentToolOptions): any {
  const own = o.tools?.[name] ?? {};
  // run checks one call. at says which argument of fn holds the input.
  const run = (fn: Fn, at: number, refused: (text: string) => unknown = (t) => t): Fn =>
    async function (this: unknown, ...a: unknown[]) {
      const args = own.args ? own.args(...a) : argsOf(a[at]);
      const req: DecideRequest = { ...own.facts?.(...a), tool: name, args };
      if (own.kind) req.kind = own.kind;
      if (own.server) req.server = own.server;
      try {
        const out = await guard.call(req, () => fn.apply(this, a));
        // A result that Guard held back or masked keeps the form the library wants.
        return out;
      } catch (e) {
        if (o.onRefused !== "throw" && (e instanceof GuardDeniedError || e instanceof GuardPendingError || e instanceof GuardUnavailableError)) {
          return refused(`${name} did not run. ${e.message}`);
        }
        throw e;
      }
    };
  if (typeof tool === "function") return run(tool, 0);
  if (!isObj(tool)) return tool;
  // LangChain and LangGraph: every way to start a tool ends in _call.
  if (typeof tool._call === "function") return derive(tool, { _call: run(tool._call.bind(tool), 0) });
  // Vercel AI SDK (and libraries with the same form).
  if (typeof tool.execute === "function") return { ...tool, execute: run(tool.execute.bind(tool), 0) };
  // OpenAI: runTools() of the client library.
  if (isObj(tool.function) && typeof tool.function.function === "function") {
    return { ...tool, function: { ...tool.function, function: run(tool.function.function, 0) } };
  }
  // OpenAI Agents SDK: invoke(context, input).
  if (tool.type === "function" && typeof tool.invoke === "function") return { ...tool, invoke: run(tool.invoke.bind(tool), 1) };
  // Anthropic: the tool runner of the client library.
  if (typeof tool.run === "function") return { ...tool, run: run(tool.run.bind(tool), 0) };
  // Claude Agent SDK: tool(name, description, schema, handler).
  if (typeof tool.handler === "function") {
    return { ...tool, handler: run(tool.handler.bind(tool), 0, (text) => ({ content: [{ type: "text", text }], isError: true })) };
  }
  return tool; // a tool the model provider runs, such as web search
}

function nameOf(tool: any): string {
  return String(tool?.name ?? tool?.function?.name ?? "tool");
}

/**
 * Wraps the tools of an agent, as an array or as an object of tools by name.
 * It knows the tools of the OpenAI and Anthropic libraries, the OpenAI Agents
 * SDK, the Claude Agent SDK, the Vercel AI SDK, LangChain and LangGraph, and
 * plain functions.
 *
 *   const tools = guardAgentTools(guard, [refund, lookUpOrder]);
 */
export function guardAgentTools<T extends readonly unknown[] | Record<string, unknown>>(guard: GuardClient, tools: T, options: AgentToolOptions = {}): T {
  if (Array.isArray(tools)) return tools.map((t) => guardOne(guard, nameOf(t), t, options)) as unknown as T;
  return Object.fromEntries(Object.entries(tools).map(([k, t]) => [k, guardOne(guard, k, t, options)])) as T;
}

/** A view of an object in which some calls are changed. path is where the call is, for example ["refunds", "create"]. */
function view<T extends object>(target: T, change: (path: string[], fn: Fn, self: object) => Fn | undefined, path: string[] = []): T {
  const kept = new Map<PropertyKey, unknown>();
  return new Proxy(target, {
    get(t, key) {
      // Read from the object itself: private fields do not go through a view.
      const v = Reflect.get(t, key, t) as unknown;
      if (typeof key === "symbol" || (typeof v !== "function" && !isObj(v)) || key === "constructor") return v;
      const d = Reflect.getOwnPropertyDescriptor(t, key);
      if (d && !d.configurable && !d.writable && !d.get) return v;
      if (!kept.has(key)) {
        const here = [...path, key];
        kept.set(key, typeof v === "function" ? (change(here, v as Fn, t) ?? (v as Fn).bind(t)) : view(v as object, change, here));
      }
      return kept.get(key);
    },
  });
}

/**
 * Wraps an OpenAI or Anthropic client, so that the tools given to its own
 * tool loop (runTools or toolRunner) are checked. Loops you write yourself use
 * guardAgentTools.
 */
export function guardModelClient<T extends object>(guard: GuardClient, client: T, options: AgentToolOptions = {}): T {
  return view(client, (path, fn, self) =>
    ["runTools", "toolRunner"].includes(path[path.length - 1])
      ? (body: Obj, ...rest: unknown[]) => fn.call(self, body?.tools ? { ...body, tools: guardAgentTools(guard, body.tools, options) } : body, ...rest)
      : undefined,
  );
}

// ------------------------------------------------------------------- Stripe

// What Stripe lets us mark, so that a payment can be traced to the session.
const MARKED = new Set(
  "refunds paymentIntents charges customers subscriptions subscriptionSchedules invoices invoiceItems transfers payouts topups products prices setupIntents checkout.sessions paymentLinks quotes".split(" "),
);

export interface StripeOptions {
  /** Add kestiro_session_id to the metadata of what the agent creates or changes (default true). */
  mark?: boolean;
}

/**
 * Wraps a Stripe client. stripe.refunds.create(...) is checked as the call
 * "stripe.refunds.create", with the amount it moves.
 */
export function guardStripe<T extends object>(guard: GuardClient, stripe: T, options: StripeOptions = {}): T {
  return view(stripe, (path, fn, self) => {
    const method = path[path.length - 1];
    if (path[0] === "webhooks" || (path.length === 1 && method !== "rawRequest")) return undefined; // works on this computer only
    const read = /^(?:retrieve|list|search)/.test(method);
    return (...a: unknown[]) => {
      const params = (a.find((x) => isObj(x)) ?? {}) as Obj;
      const ids = a.filter((x) => typeof x === "string");
      const args: Obj = method === "rawRequest" ? { method: a[0], path: a[1], params: a[2] } : { ...(ids.length ? { id: ids.join("/") } : {}), ...params };
      const req: DecideRequest = { tool: "stripe." + path.join("."), args, kind: read ? "read" : "write", server: "stripe" };
      if (method === "rawRequest") req.kind = String(a[0]).toUpperCase() === "GET" ? "read" : "write";
      if (!read && typeof params.amount === "number" && typeof params.currency === "string") {
        req.money = { amount_minor: params.amount, currency: params.currency };
      }
      let inner: any;
      const start = () => {
        const sid = guard.sessionId;
        if (options.mark !== false && sid && /^(?:create|update)$/.test(method) && MARKED.has(path.slice(0, -1).join("."))) {
          const i = a.findIndex((x) => isObj(x));
          const marked = { ...params, metadata: { ...params.metadata, kestiro_session_id: sid } };
          if (i >= 0) a[i] = marked;
          else a.push(marked);
        }
        return (inner = fn.apply(self, a));
      };
      const out: any = guard.call(req, start);
      if (read && method !== "retrieve") {
        // Lists can be walked page by page, as in Stripe's own client.
        out[Symbol.asyncIterator] = async function* () {
          await out;
          yield* inner;
        };
        out.autoPagingEach = async (each: (x: unknown) => unknown) => {
          for await (const x of out) if ((await each(x)) === false) break;
        };
        out.autoPagingToArray = async ({ limit }: { limit: number }) => {
          const all: unknown[] = [];
          for await (const x of out) if (all.push(x) >= limit) break;
          return all;
        };
      }
      return out;
    };
  });
}

// ----------------------------------------------------------------- Postgres

/** The kind of a statement by its first word. What is not clearly a read is a write. */
function sqlKind(sql: string): [string, ToolKind] {
  const plain = sql.replace(/\/\*[\s\S]*?\*\/|--[^\n]*/g, " ").trim();
  const op = (/^[a-z]+/i.exec(plain)?.[0] ?? "").toLowerCase();
  const read = ["select", "show", "explain", "table", "values"].includes(op) && !/\b(?:into|insert|update|delete|analy[sz]e)\b|;\s*\S/i.test(plain);
  return [op, read ? "read" : "write"];
}

const MARK = "SELECT set_config('kestiro.session_id', $1, false), set_config('kestiro.actor', $2, false)";

export interface PostgresOptions {
  /** Who the database should record as the one who made a change (default "agent"). */
  actor?: string;
}

/**
 * Wraps a pg Client or Pool. Each statement is checked as "postgres.query",
 * and the database learns the session, so Recovery can tell which changes the
 * agent made.
 */
export function guardPostgres<T extends { query: Fn }>(guard: GuardClient, db: T, options: PostgresOptions = {}): T {
  const actor = options.actor ?? "agent";
  const raw = db.query.bind(db) as Fn;
  const pool = typeof (db as Obj).totalCount === "number" && typeof (db as Obj).connect === "function";
  let marked: string | undefined;
  const query: Fn = (...a) => {
    const done = typeof a[a.length - 1] === "function" ? (a.pop() as Fn) : undefined;
    const first = a[0];
    const text = typeof first === "string" ? first : (first?.text as unknown);
    if (typeof text !== "string" || typeof first?.submit === "function") {
      throw new GuardError("This kind of query cannot be checked by Kestiro Guard. Pass the statement as text.");
    }
    const [op, kind] = sqlKind(text);
    const values = (a[1] ?? first.values) as unknown;
    const req: DecideRequest = { tool: "postgres.query", server: "postgres", kind, args: { sql: text, ...(values ? { values } : {}) }, sql: { op, statement: text } };
    const run = async () => {
      const sid = guard.sessionId ?? "";
      if (!pool) {
        if (marked !== sid) {
          await raw(MARK, [sid, actor]);
          marked = sid;
        }
        return raw(...a);
      }
      const c = await (db as Obj).connect();
      let broken: unknown;
      try {
        await c.query(MARK, [sid, actor]);
        return await c.query(...a);
      } finally {
        // The next user of this connection may be a person.
        await c.query(MARK, ["", ""]).catch((e: unknown) => (broken = e));
        c.release(broken);
      }
    };
    const out = guard.call(req, run);
    if (!done) return out;
    out.then((r) => done(null, r), (e: unknown) => done(e));
    return undefined;
  };
  return new Proxy(db, {
    get(t, key) {
      if (key === "query") return query;
      const v = Reflect.get(t, key, t) as unknown;
      if (key === "connect" && pool) {
        return async (cb?: Fn) => {
          if (cb) throw new GuardError("Use await pool.connect() with Kestiro Guard.");
          return guardPostgres(guard, await (v as Fn).call(t), options);
        };
      }
      return typeof v === "function" ? v.bind(t) : v;
    },
  });
}

// ------------------------------------------------------------------- E-mail

function addresses(v: unknown): string[] {
  if (Array.isArray(v)) return v.flatMap(addresses);
  if (isObj(v)) return addresses(v.address);
  return typeof v === "string" ? (v.match(/[^\s<>,;"']+@[^\s<>,;"']+/g) ?? []) : [];
}

/** Wraps a Nodemailer transport. Each message is checked as "email.send", with everyone who would get it. */
export function guardMail<T extends { sendMail: Fn }>(guard: GuardClient, mail: T): T {
  return view(mail, (path, fn, self) => {
    if (path.length !== 1 || path[0] !== "sendMail") return undefined;
    return (m: Obj, done?: Fn) => {
      const recipients = [...new Set([m.to, m.cc, m.bcc, m.envelope?.to].flatMap(addresses))];
      const args = {
        to: m.to, cc: m.cc, bcc: m.bcc, subject: m.subject, text: m.text ?? m.html,
        attachments: Array.isArray(m.attachments) ? m.attachments.map((x: Obj) => x.filename ?? x.path) : undefined,
      };
      const out = guard.call({ tool: "email.send", server: "email", kind: "write", args, recipients }, () => fn.call(self, m));
      if (!done) return out;
      out.then((r) => done(null, r), (e: unknown) => done(e));
      return undefined;
    };
  });
}
