import { describe, expect, it, vi } from "vitest";
import { ApiError, api, buildUrl, describeError } from "../src/api/client";
import { connection } from "../src/api/connection";
import { endpoints } from "../src/api/endpoints";
import { fakeApi } from "./server";
import { killOff } from "./fixtures";

describe("buildUrl", () => {
  it("resolves against <base href>, repeats arrays and drops empty values", () => {
    const u = new URL(buildUrl("findings", { severity: ["critical", "high"], q: "", cursor: undefined, limit: 50 }));
    expect(u.pathname).toBe("/api/v1/findings");
    expect(u.searchParams.getAll("severity")).toEqual(["critical", "high"]);
    expect(u.searchParams.has("q")).toBe(false);
    expect(u.searchParams.get("limit")).toBe("50");
  });
});

describe("apiFetch", () => {
  it("returns JSON and marks the connection ok", async () => {
    fakeApi({ "GET guard/kill": killOff });
    await expect(endpoints.guard.killState()).resolves.toEqual(killOff);
    expect(connection.get().api).toBe("ok");
  });

  it("sends X-Kestiro-Request and JSON on writes, never on reads", async () => {
    const { calls } = fakeApi({ "POST guard/kill": { body: { scope: "global", stopped: 2, ms: 310, state: killOff } }, "GET status": { body: {} } });
    await endpoints.guard.kill({ scope: "global" });
    await endpoints.status.get();
    expect(calls[0]!.headers["x-kestiro-request"]).toBe("1");
    expect(calls[0]!.headers["content-type"]).toBe("application/json");
    expect(calls[0]!.body).toEqual({ scope: "global" });
    expect(calls[1]!.headers["x-kestiro-request"]).toBeUndefined();
  });

  // Regression: browsers send 127.0.0.1 cookies to every port, so the cookie alone must not be
  // enough. The page keeps the secret sign-in returns and sends it on every request.
  it("keeps the session secret from sign-in and sends it on every request until sign-out", async () => {
    const { calls } = fakeApi({
      "POST auth/session": { status: 204, headers: { "X-Kestiro-Session": "s3cret-from-sign-in" } },
      "GET status": { body: {} },
      "POST guard/kill": { body: { scope: "global", stopped: 0, ms: 1, state: killOff } },
      "DELETE auth/session": { status: 204 },
    });
    await endpoints.auth.createSession("one-time-token-0123456789");
    await endpoints.status.get();
    await endpoints.guard.kill({ scope: "global" });
    expect(calls[1]!.headers["x-kestiro-session"]).toBe("s3cret-from-sign-in");
    expect(calls[2]!.headers["x-kestiro-session"]).toBe("s3cret-from-sign-in");
    await endpoints.auth.deleteSession();
    await endpoints.status.get();
    expect(calls[4]!.headers["x-kestiro-session"]).toBeUndefined();
  });

  it("throws the problem document as an ApiError with a kind", async () => {
    fakeApi({
      "PUT settings/automation/production": {
        status: 422,
        body: { title: "That level is above the maximum", status: 422, code: "above_maximum", detail: "Production allows up to Ask first.", errors: [{ field: "level", message: "Too high." }] },
      },
    });
    const err = await endpoints.settings.putAutomationLevel("production", 3).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    const e = err as ApiError;
    expect(e.kind).toBe("invalid");
    expect(e.problem.code).toBe("above_maximum");
    expect(e.fieldErrors()).toEqual({ level: "Too high." });
    expect(describeError(e).title).toBe("That level is above the maximum");
    expect(connection.get().api).toBe("ok"); // it answered, so it is running
  });

  it("maps 401 to unauthorized and tells the connection store", async () => {
    fakeApi({ "GET status": { status: 401, body: { title: "Sign in needed", status: 401, code: "unauthorized" } } });
    await expect(endpoints.status.get()).rejects.toMatchObject({ kind: "unauthorized" });
    expect(connection.get().api).toBe("unauthorized");
  });

  it("treats a refused connection as Kestiro not running", async () => {
    fakeApi({ "GET status": "network-error" });
    await expect(endpoints.status.get()).rejects.toMatchObject({ kind: "unreachable" });
    expect(connection.get().api).toBe("unreachable");
  });

  it("treats the dev proxy's 503 marker and bare 502 as not running", async () => {
    fakeApi({ "GET status": { status: 503, body: "Kestiro is not running", headers: { "content-type": "text/plain", "x-kestiro-unreachable": "1" } } });
    await expect(endpoints.status.get()).rejects.toMatchObject({ kind: "unreachable" });
    connection.reset();
    fakeApi({ "GET status": { status: 502, body: "bad gateway", headers: { "content-type": "text/html" } } });
    await expect(endpoints.status.get()).rejects.toMatchObject({ kind: "unreachable" });
  });

  it("keeps a 503 problem from Kestiro as an engine error, not as not running", async () => {
    fakeApi({ "POST findings/KST-1/verify": { status: 503, body: { title: "No sandbox on this computer", status: 503, code: "engine_unavailable" } } });
    await expect(endpoints.findings.verify("KST-1")).rejects.toMatchObject({ kind: "unavailable" });
    expect(connection.get().api).toBe("ok");
  });

  it("maps 402 to budget and 409 to conflict", async () => {
    fakeApi({
      "POST projects/p1/scans": { status: 402, body: { title: "Over budget", status: 402, code: "budget_exceeded" } },
      "POST approvals/a1/decide": { status: 409, body: { title: "Already decided", status: 409, code: "already_decided" } },
    });
    await expect(endpoints.scans.start("p1", {})).rejects.toMatchObject({ kind: "budget" });
    await expect(endpoints.approvals.decide("a1", { decision: "approve" })).rejects.toMatchObject({ kind: "conflict" });
  });

  it("returns undefined for 204 and text for diffs", async () => {
    fakeApi({
      "DELETE assets/as1": { status: 204 },
      "GET fixes/f1/candidates/2/diff": { body: "diff --git a/x b/x" },
    });
    await expect(endpoints.assets.remove("as1")).resolves.toBeUndefined();
    const diff = await endpoints.fixes.diff("f1", 2);
    expect(diff).toContain("diff --git");
  });

  it("times out with its own kind", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn((_u: string, init: RequestInit) => new Promise((_r, reject) => init.signal?.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError"))))),
    );
    await expect(api.get("status", undefined, { timeoutMs: 20 })).rejects.toMatchObject({ kind: "timeout" });
  });

  it("encodes ids in paths", async () => {
    const { calls } = fakeApi({ "GET findings/a%2Fb": { body: {} } });
    await endpoints.findings.get("a/b");
    expect(calls[0]!.path).toBe("findings/a%2Fb");
  });
});
