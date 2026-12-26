// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

/**
 * @kestiro/guard: check an agent's tool calls with Kestiro Guard before they
 * run.
 *
 * Wrap each tool function. Before the function runs, Guard checks the call
 * against your policy; it may let it run, refuse it, or hold it for a
 * person's approval. The function's result goes back to Guard, which records
 * it and may mask sensitive values or hold back injected instructions.
 *
 * Inside `kestiro guard run` the gateway address and token come from the
 * environment (KESTIRO_GUARD_URL, KESTIRO_GUARD_TOKEN). Elsewhere, run
 * `kestiro guard gateway` and create a token with
 * `kestiro guard tokens create --agent <name>`.
 *
 * If Guard cannot be reached the tool does not run (fail closed).
 */

/** What a tool does: "read" only looks, "write" can change something. */
export type ToolKind = "read" | "write";

/** Statuses the gateway answers with. */
export type Status = "forward" | "ok" | "denied" | "pending_approval" | "withheld" | "error";

export interface Decision {
  action: string;
  would_be: string;
  enforced: boolean;
  step?: string;
  rule_id?: string;
  layer?: string;
  reason?: string;
}

/** The gateway's answer to a decide or result request. */
export interface DecideResponse {
  status: Status;
  call_id?: string;
  ticket_id?: string;
  retry_after?: number;
  user_message?: string;
  output?: unknown;
  decision?: Decision;
  session_id?: string;
  seq?: number;
}

/** An amount in whole units ("49.00"), or in cents with amount_minor. */
export type Money = { currency: string; customer?: string } & ({ amount: number | string } | { amount_minor: number });

/** What a database statement does, for the policy. */
export interface SQLFacts {
  op: string;
  rows_estimate?: number;
  statement?: string;
}

/** One tool call to check. */
export interface DecideRequest {
  tool: string;
  args?: Record<string, unknown>;
  kind?: ToolKind;
  server?: string;
  session_id?: string;
  command?: string;
  path?: string;
  recipients?: string[];
  money?: Money;
  cost_usd?: number;
  sql?: SQLFacts;
  approval_id?: string;
  wait_seconds?: number;
}

/** Details of a call waiting for a person's approval. */
export interface PendingApproval {
  tool: string;
  ticketId: string;
  retryAfterSeconds: number;
  message: string;
}

export interface GuardOptions {
  /** Gateway address. Default: KESTIRO_GUARD_URL, else http://127.0.0.1:7410. */
  url?: string;
  /** The agent's access token. Default: KESTIRO_GUARD_TOKEN. */
  token?: string;
  /** Session to record calls in. Default: KESTIRO_GUARD_SESSION, else the agent's current session. */
  sessionId?: string;
  /** Server name the tools belong to, for policies (default "sdk"). */
  server?: string;
  /**
   * How long one request may wait at the gateway for a person to approve a
   * held call, in seconds (default: the gateway's own setting).
   */
  waitSeconds?: number;
  /**
   * Keep asking until a held call is approved or refused, up to this many
   * milliseconds (default 15 minutes). 0 gives up at once with
   * GuardPendingError.
   */
  approvalTimeoutMs?: number;
  /** Called once when a call starts waiting for approval. */
  onPending?: (p: PendingApproval) => void;
  /** HTTP request timeout in milliseconds (default 30 s, plus any approval wait). */
  timeoutMs?: number;
  /** fetch implementation (default: the global fetch). */
  fetch?: typeof fetch;
}

/** Base class of every error the SDK throws. */
export class GuardError extends Error {
  readonly response: DecideResponse | undefined;
  constructor(message: string, response?: DecideResponse) {
    super(message);
    this.name = "GuardError";
    this.response = response;
  }
}

/** Guard refused the call; the tool did not run. */
export class GuardDeniedError extends GuardError {
  readonly decision: Decision | undefined;
  constructor(message: string, response?: DecideResponse) {
    super(message, response);
    this.name = "GuardDeniedError";
    this.decision = response?.decision;
  }
}

/** The call waits for a person's approval; the tool did not run yet. */
export class GuardPendingError extends GuardError {
  readonly ticketId: string;
  readonly retryAfterSeconds: number;
  constructor(message: string, response: DecideResponse) {
    super(message, response);
    this.name = "GuardPendingError";
    this.ticketId = response.ticket_id ?? "";
    this.retryAfterSeconds = response.retry_after ?? 5;
  }
}

/** Guard could not be reached or answered with a problem; the tool did not run. */
export class GuardUnavailableError extends GuardError {
  constructor(message: string) {
    super(message);
    this.name = "GuardUnavailableError";
  }
}

/** Options for one wrapped tool. */
export interface ToolOptions {
  kind?: ToolKind;
  server?: string;
  /** Turns the function's arguments into the call's arguments object. */
  args?: (...params: unknown[]) => Record<string, unknown>;
  /** Extra facts for the policy (money moved, recipients, ...). */
  facts?: (...params: unknown[]) => Partial<DecideRequest>;
}

export const HEADER_AGENT_TOKEN = "Kestiro-Agent-Token";

function env(name: string): string | undefined {
  const p = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process;
  const v = p?.env?.[name];
  return v === undefined || v === "" ? undefined : v;
}

/** JSON text of a request body; BigInt values are sent as decimal text. */
function toJSON(body: unknown): string {
  return JSON.stringify(body, (_k, v: unknown) => (typeof v === "bigint" ? v.toString() : v));
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/** A client of the local Guard gateway. */
export class GuardClient {
  readonly url: string;
  readonly server: string;
  sessionId: string | undefined;
  private readonly token: string;
  private readonly opts: GuardOptions;
  private readonly doFetch: typeof fetch;

  constructor(opts: GuardOptions = {}) {
    this.opts = opts;
    this.url = (opts.url ?? env("KESTIRO_GUARD_URL") ?? "http://127.0.0.1:7410").replace(/\/+$/, "");
    this.token = opts.token ?? env("KESTIRO_GUARD_TOKEN") ?? "";
    this.sessionId = opts.sessionId ?? env("KESTIRO_GUARD_SESSION");
    this.server = opts.server ?? "sdk";
    const f = opts.fetch ?? (globalThis as { fetch?: typeof fetch }).fetch;
    if (!f) {
      throw new GuardError("No fetch is available. Pass one with the fetch option.");
    }
    this.doFetch = f;
    if (!this.token) {
      throw new GuardError(
        "No Kestiro access token. Run the agent with `kestiro guard run`, or create a token with `kestiro guard tokens create --agent <name>` and pass it as token.",
      );
    }
  }

  private async post<T>(path: string, body: unknown, extraWaitSeconds = 0): Promise<T> {
    let payload: string;
    try {
      payload = toJSON(body);
    } catch (e) {
      // Not a network problem: say what it is (for example a circular value).
      throw new GuardError(`The call could not be sent to Kestiro Guard as JSON (${e instanceof Error ? e.message : String(e)}).`);
    }
    const timeout = (this.opts.timeoutMs ?? 30_000) + extraWaitSeconds * 1000;
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), timeout);
    let resp: Response;
    try {
      resp = await this.doFetch(this.url + path, {
        method: "POST",
        headers: { "Content-Type": "application/json", [HEADER_AGENT_TOKEN]: this.token },
        body: payload,
        signal: ctl.signal,
      });
    } catch (e) {
      throw new GuardUnavailableError(
        `Kestiro Guard could not be reached at ${this.url}, so the tool did not run (${e instanceof Error ? e.message : String(e)}).`,
      );
    } finally {
      clearTimeout(timer);
    }
    const text = await resp.text();
    if (!resp.ok) {
      let detail = `${resp.status} ${resp.statusText}`;
      try {
        const p = JSON.parse(text) as { detail?: string; title?: string };
        detail = p.detail || p.title || detail;
      } catch {
        // not a problem document
      }
      throw new GuardUnavailableError(`Kestiro Guard refused the request: ${detail}`);
    }
    try {
      return JSON.parse(text) as T;
    } catch {
      throw new GuardUnavailableError("Kestiro Guard sent an answer that is not JSON.");
    }
  }

  /** Starts a new recorded session and uses it for the following calls. */
  async startSession(label?: string): Promise<string> {
    const r = await this.post<{ session_id: string }>("/v1/sessions", { label });
    this.sessionId = r.session_id;
    return r.session_id;
  }

  /** Asks Guard about one call (low level). */
  async decide(req: DecideRequest): Promise<DecideResponse> {
    const body: DecideRequest = { server: this.server, ...req };
    if (body.session_id === undefined && this.sessionId) body.session_id = this.sessionId;
    if (body.wait_seconds === undefined && this.opts.waitSeconds !== undefined) body.wait_seconds = this.opts.waitSeconds;
    const resp = await this.post<DecideResponse>("/v1/decide", body, body.wait_seconds ?? 60);
    if (resp.session_id && !this.sessionId) this.sessionId = resp.session_id;
    return resp;
  }

  /** Hands a tool's result (or failure) back after status "forward" (low level). */
  async result(callId: string, outcome: { result?: unknown; error?: string }): Promise<DecideResponse> {
    const body = outcome.error !== undefined ? { error: outcome.error } : { result: outcome.result === undefined ? null : outcome.result };
    return this.post<DecideResponse>(`/v1/calls/${encodeURIComponent(callId)}/result`, body);
  }

  /**
   * Runs fn as the tool call `req` under Guard and returns what the agent
   * should see: the tool's result, with sensitive values masked when the
   * policy says so, or a short note when Guard held the result back.
   */
  async call<T>(req: DecideRequest, fn: () => T | Promise<T>): Promise<T | unknown> {
    const deadline = Date.now() + (this.opts.approvalTimeoutMs ?? 15 * 60_000);
    let approvalId = req.approval_id;
    let told = false;
    for (;;) {
      const d = await this.decide({ ...req, approval_id: approvalId });
      switch (d.status) {
        case "forward": {
          if (!d.call_id) throw new GuardUnavailableError("Kestiro Guard let the call run but sent no call id.");
          let value: T;
          try {
            value = await fn();
          } catch (e) {
            await this.result(d.call_id, { error: e instanceof Error ? e.message : String(e) }).catch(() => undefined);
            throw e;
          }
          let fin: DecideResponse;
          try {
            fin = await this.result(d.call_id, { result: value });
          } catch (e) {
            if (e instanceof GuardError && !(e instanceof GuardUnavailableError)) {
              // The tool ran but its result cannot be sent: record that as
              // the outcome so the call does not stay open at the gateway.
              await this.result(d.call_id, { error: e.message }).catch(() => undefined);
            }
            throw e;
          }
          return this.final(fin, value);
        }
        case "ok":
        case "withheld":
          return d.output;
        case "denied":
          throw new GuardDeniedError(d.user_message || `Kestiro Guard did not let ${req.tool} run.`, d);
        case "pending_approval": {
          const p: PendingApproval = {
            tool: req.tool,
            ticketId: d.ticket_id ?? "",
            retryAfterSeconds: d.retry_after ?? 5,
            message: d.user_message || `${req.tool} is waiting for a person's approval.`,
          };
          if (!told) {
            told = true;
            this.opts.onPending?.(p);
          }
          approvalId = d.ticket_id || approvalId;
          const wait = Math.max(1, p.retryAfterSeconds) * 1000;
          if (Date.now() + wait > deadline) throw new GuardPendingError(p.message, d);
          await sleep(wait);
          continue;
        }
        default:
          throw new GuardError(d.user_message || `Kestiro Guard could not check ${req.tool}.`, d);
      }
    }
  }

  private final<T>(fin: DecideResponse, value: T): T | unknown {
    switch (fin.status) {
      case "ok":
        return fin.output === undefined ? value : fin.output;
      case "withheld":
        return fin.output;
      case "denied":
        throw new GuardDeniedError(fin.user_message || "Kestiro Guard held back the result.", fin);
      default:
        throw new GuardError(fin.user_message || "Kestiro Guard could not record the result.", fin);
    }
  }

  /**
   * Wraps a tool function. The wrapped function takes the same arguments
   * and resolves to what the agent should see.
   *
   *   const refund = guard.wrap("stripe.refund", createRefund, { kind: "write" });
   */
  wrap<A extends unknown[], R>(tool: string, fn: (...a: A) => R | Promise<R>, o: ToolOptions = {}): (...a: A) => Promise<Awaited<R> | unknown> {
    return async (...a: A) => {
      const args = o.args ? o.args(...a) : defaultArgs(a);
      const extra = o.facts ? o.facts(...a) : {};
      return this.call({ ...extra, tool, args, kind: o.kind ?? extra.kind, server: o.server ?? extra.server ?? this.server }, () => fn(...a));
    };
  }
}

/** One plain-object argument is the arguments; anything else is numbered. */
function defaultArgs(a: unknown[]): Record<string, unknown> {
  if (a.length === 1 && a[0] !== null && typeof a[0] === "object" && !Array.isArray(a[0])) {
    return a[0] as Record<string, unknown>;
  }
  const out: Record<string, unknown> = {};
  a.forEach((v, i) => {
    out[`arg${i}`] = v;
  });
  return out;
}

/** Wraps every function of an object of tools. */
export function guardTools<T extends Record<string, (...a: never[]) => unknown>>(
  client: GuardClient,
  tools: T,
  options: Partial<Record<keyof T, ToolOptions>> = {},
): { [K in keyof T]: (...a: Parameters<T[K]>) => Promise<Awaited<ReturnType<T[K]>> | unknown> } {
  const out: Record<string, unknown> = {};
  for (const [name, fn] of Object.entries(tools)) {
    out[name] = client.wrap(name, fn as (...a: unknown[]) => unknown, options[name as keyof T] ?? {});
  }
  return out as { [K in keyof T]: (...a: Parameters<T[K]>) => Promise<Awaited<ReturnType<T[K]>> | unknown> };
}

export * from "./wrappers.ts";
