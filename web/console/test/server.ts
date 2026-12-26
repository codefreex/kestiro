// A tiny fake of the local API for tests: stubs global fetch with route handlers.
import { vi } from "vitest";

export interface Call {
  method: string;
  path: string;
  query: URLSearchParams;
  body: unknown;
  headers: Record<string, string>;
}

/** `text` sends a raw text body (diffs, markdown) instead of JSON. */
export type Reply = { status?: number; body?: unknown; headers?: Record<string, string>; text?: string } | "network-error";
export type Handler = (call: Call) => Reply | Promise<Reply>;

const json = (body: unknown, status = 200, headers: Record<string, string> = {}) =>
  new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { "content-type": status >= 400 ? "application/problem+json" : "application/json", ...headers },
  });

/**
 * routes: { "GET status": handler, "POST guard/kill": handler }. Paths are relative to /api/v1/.
 * Unknown routes answer 404 problem JSON. Returns the list of calls for assertions.
 */
export function fakeApi(routes: Record<string, Handler | Reply | object>) {
  const calls: Call[] = [];
  const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url);
    const path = url.pathname.replace(/^.*\/api\/v1\//, "");
    const method = (init?.method ?? "GET").toUpperCase();
    const headers: Record<string, string> = {};
    new Headers(init?.headers).forEach((v, k) => (headers[k] = v));
    const call: Call = { method, path, query: url.searchParams, body: init?.body ? JSON.parse(String(init.body)) : undefined, headers };
    calls.push(call);
    const route = routes[`${method} ${path}`];
    if (route === undefined) return json({ title: "Not found", status: 404, code: "not_found" }, 404);
    const reply: Reply =
      typeof route === "function" ? await (route as Handler)(call) : route === "network-error" ? "network-error" : isReply(route) ? route : { body: route };
    if (reply === "network-error") throw new TypeError("Failed to fetch");
    const status = reply.status ?? 200;
    if (status === 204) return new Response(null, { status: 204, headers: reply.headers });
    if (reply.text !== undefined) return new Response(reply.text, { status, headers: { "content-type": "text/plain; charset=utf-8", ...reply.headers } });
    return json(reply.body, status, reply.headers);
  });
  vi.stubGlobal("fetch", fetchMock);
  return { calls, fetch: fetchMock };
}

function isReply(r: unknown): r is Exclude<Reply, "network-error"> {
  return !!r && typeof r === "object" && ("status" in r || "headers" in r || "body" in r || "text" in r) && !Array.isArray(r);
}
