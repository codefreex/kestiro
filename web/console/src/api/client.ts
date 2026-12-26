import { connection } from "./connection";
import type { Problem } from "./types";

/**
 * Fetch wrapper for the Kestiro local API (docs/api/local-api.md).
 * - Same origin, session cookie plus the X-Kestiro-Session secret from sign-in, `X-Kestiro-Request: 1`
 *   on writes.
 * - Errors are thrown as ApiError carrying the RFC 9457 problem document.
 * - No answer at all (connection refused, proxy 502/503/504 without a problem body) is
 *   kind "unreachable" and flips the connection store, which shows "Kestiro is not running".
 * - 401 is kind "unauthorized" and shows "Open the link from kestiro ui".
 */

export type ApiErrorKind =
  | "unreachable"
  | "unauthorized"
  | "forbidden"
  | "not_found"
  | "conflict"
  | "invalid"
  | "budget"
  | "unavailable"
  | "timeout"
  | "aborted"
  | "server"
  | "problem";

export class ApiError extends Error {
  readonly kind: ApiErrorKind;
  readonly status: number;
  readonly problem: Problem;

  constructor(kind: ApiErrorKind, problem: Problem) {
    super(problem.detail ? `${problem.title}: ${problem.detail}` : problem.title);
    this.name = "ApiError";
    this.kind = kind;
    this.status = problem.status;
    this.problem = problem;
  }

  /** The field errors from a 422, keyed by field. */
  fieldErrors(): Record<string, string> {
    const out: Record<string, string> = {};
    for (const e of this.problem.errors ?? []) out[e.field] = e.message;
    return out;
  }
}

export function isApiError(e: unknown): e is ApiError {
  return e instanceof ApiError;
}

export type Query = Record<string, string | number | boolean | ReadonlyArray<string | number> | null | undefined>;

export interface RequestOptions {
  method?: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  query?: Query;
  body?: unknown;
  signal?: AbortSignal;
  /** How to read a 2xx body. Default "json". */
  accept?: "json" | "text" | "blob";
  /** Milliseconds before giving up. Default 30 s. */
  timeoutMs?: number;
}

const DEFAULT_TIMEOUT_MS = 30_000;

/**
 * The second half of the session. Sign-in answers with an X-Kestiro-Session secret; the page keeps it
 * in its own storage (kept per port, unlike cookies) and sends it on every request, so another program
 * on 127.0.0.1 that receives the session cookie still cannot use it.
 */
const SESSION_HEADER = "X-Kestiro-Session";
const SESSION_KEY = "kestiro.session";
let sessionInMemory: string | null = null;

export function sessionSecret(): string | null {
  try {
    return window.localStorage.getItem(SESSION_KEY) ?? sessionInMemory;
  } catch {
    return sessionInMemory;
  }
}

function setSessionSecret(v: string | null): void {
  sessionInMemory = v;
  try {
    if (v) window.localStorage.setItem(SESSION_KEY, v);
    else window.localStorage.removeItem(SESSION_KEY);
  } catch {
    /* storage blocked: the in-memory copy lasts until the page reloads */
  }
}

/** Base URL of the API, resolved against <base href> so the console works under any prefix. */
export function apiBase(): string {
  const base = typeof document !== "undefined" ? document.baseURI : "http://127.0.0.1/";
  return new URL("api/v1/", base).toString();
}

export function buildUrl(path: string, query?: Query): string {
  const url = new URL(path.replace(/^\//, ""), apiBase());
  if (query) {
    for (const [k, v] of Object.entries(query)) {
      if (v === undefined || v === null || v === "") continue;
      if (Array.isArray(v)) for (const item of v) url.searchParams.append(k, String(item));
      else url.searchParams.set(k, String(v));
    }
  }
  return url.toString();
}

function kindFor(status: number, code?: string): ApiErrorKind {
  if (status === 401) return "unauthorized";
  if (status === 403) return "forbidden";
  if (status === 404) return "not_found";
  if (status === 409) return "conflict";
  if (status === 422 || status === 400) return "invalid";
  if (status === 402 || code === "budget_exceeded") return "budget";
  if (status === 503 && code === "engine_unavailable") return "unavailable";
  if (status >= 500) return "server";
  return "problem";
}

function isProblemType(contentType: string | null): boolean {
  return !!contentType && /application\/(problem\+)?json/i.test(contentType);
}

async function readProblem(res: Response): Promise<Problem | null> {
  if (!isProblemType(res.headers.get("content-type"))) return null;
  try {
    const body = (await res.json()) as Partial<Problem>;
    if (body && typeof body === "object" && typeof body.title === "string") {
      return { ...body, title: body.title, status: typeof body.status === "number" ? body.status : res.status };
    }
  } catch {
    /* not JSON after all */
  }
  return null;
}

function unreachable(detail?: string): ApiError {
  connection.reportUnreachable();
  return new ApiError("unreachable", {
    title: "Kestiro is not running",
    status: 0,
    detail: detail ?? "The console could not reach Kestiro on this computer.",
    code: "unreachable",
  });
}

/** Combine the caller's signal with a timeout, without AbortSignal.any (not everywhere yet). */
function withTimeout(signal: AbortSignal | undefined, ms: number): { signal: AbortSignal; timedOut: () => boolean; done: () => void } {
  const ctl = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    ctl.abort();
  }, ms);
  const onAbort = () => ctl.abort();
  if (signal) {
    if (signal.aborted) ctl.abort();
    else signal.addEventListener("abort", onAbort, { once: true });
  }
  return {
    signal: ctl.signal,
    timedOut: () => timedOut,
    done: () => {
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
    },
  };
}

export async function apiFetch<T>(path: string, opts: RequestOptions = {}): Promise<T> {
  const method = opts.method ?? "GET";
  const headers: Record<string, string> = { Accept: "application/json, application/problem+json" };
  if (method !== "GET") headers["X-Kestiro-Request"] = "1";
  const secret = sessionSecret();
  if (secret) headers[SESSION_HEADER] = secret;
  let body: BodyInit | undefined;
  if (opts.body !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(opts.body);
  }
  const t = withTimeout(opts.signal, opts.timeoutMs ?? DEFAULT_TIMEOUT_MS);
  let res: Response;
  try {
    res = await fetch(buildUrl(path, opts.query), { method, headers, body, credentials: "same-origin", signal: t.signal });
  } catch (e) {
    t.done();
    if (t.timedOut()) {
      throw new ApiError("timeout", { title: "Kestiro took too long to answer", status: 0, detail: "Try again in a moment.", code: "timeout" });
    }
    if (opts.signal?.aborted || (e instanceof DOMException && e.name === "AbortError")) {
      throw new ApiError("aborted", { title: "Canceled", status: 0, code: "aborted" });
    }
    throw unreachable();
  }
  t.done();

  if (res.ok) {
    connection.reportOk();
    if (path === "auth/session") setSessionSecret(method === "POST" ? res.headers.get(SESSION_HEADER) : null);
    if (res.status === 204 || res.status === 205) return undefined as T;
    if (opts.accept === "text") return (await res.text()) as T;
    if (opts.accept === "blob") return (await res.blob()) as T;
    const text = await res.text();
    return (text ? JSON.parse(text) : undefined) as T;
  }

  const problem = await readProblem(res);
  if (!problem && (res.headers.get("x-kestiro-unreachable") || [502, 503, 504].includes(res.status))) {
    throw unreachable();
  }
  const p: Problem = problem ?? { title: "Kestiro could not do that", status: res.status, detail: `The local API answered ${res.status}.` };
  if (res.status === 401) connection.reportUnauthorized();
  else connection.reportOk(); // it answered, so it is running
  throw new ApiError(kindFor(res.status, p.code), p);
}

export const api = {
  get: <T>(path: string, query?: Query, opts?: Omit<RequestOptions, "method" | "query">) => apiFetch<T>(path, { ...opts, method: "GET", query }),
  post: <T>(path: string, body?: unknown, opts?: Omit<RequestOptions, "method" | "body">) => apiFetch<T>(path, { ...opts, method: "POST", body }),
  put: <T>(path: string, body?: unknown, opts?: Omit<RequestOptions, "method" | "body">) => apiFetch<T>(path, { ...opts, method: "PUT", body }),
  patch: <T>(path: string, body?: unknown, opts?: Omit<RequestOptions, "method" | "body">) => apiFetch<T>(path, { ...opts, method: "PATCH", body }),
  del: <T = void>(path: string, opts?: Omit<RequestOptions, "method">) => apiFetch<T>(path, { ...opts, method: "DELETE" }),
};

/** Words for an error, for ErrorState titles and toasts. Uses the server's problem text first. */
export function describeError(e: unknown): { title: string; detail?: string; reference?: string } {
  if (isApiError(e)) {
    return { title: e.problem.title, detail: e.problem.detail, reference: e.problem.request_id ? `Request ${e.problem.request_id}` : undefined };
  }
  return { title: "Something went wrong in the console", detail: "Reload the page. If it keeps happening, restart kestiro ui." };
}
