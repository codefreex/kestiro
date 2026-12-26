import { EventEmitter } from "node:events";
import { describe, expect, it } from "vitest";
import config from "../vite.config";

type ProxyOptions = { target: string; changeOrigin?: boolean; configure?: (proxy: EventEmitter, opts: unknown) => void };

function apiProxy(): ProxyOptions {
  const p = (config as { server?: { proxy?: Record<string, unknown> } }).server?.proxy?.["/api"];
  if (!p || typeof p !== "object") throw new Error("no /api proxy");
  return p as ProxyOptions;
}

function fakeProxyReq(headers: Record<string, string>) {
  const h = new Map(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v]));
  return {
    getHeader: (k: string) => h.get(k.toLowerCase()),
    setHeader: (k: string, v: string) => void h.set(k.toLowerCase(), v),
    headers: h,
  };
}

describe("pnpm dev proxy to the local API", () => {
  it("sends the API's own Host", () => {
    expect(apiProxy().changeOrigin).toBe(true);
  });

  it("rewrites the browser Origin to the API's, for writes and the event stream alike", () => {
    const opts = apiProxy();
    const proxy = new EventEmitter();
    opts.configure?.(proxy, opts);
    const origin = new URL(opts.target).origin;

    const write = fakeProxyReq({ origin: "http://localhost:5320", "x-kestiro-request": "1" });
    proxy.emit("proxyReq", write, {}, {}, {});
    expect(write.headers.get("origin")).toBe(origin);

    const stream = fakeProxyReq({ origin: "http://localhost:5320", accept: "text/event-stream" });
    proxy.emit("proxyReq", stream, {}, {}, {});
    expect(stream.headers.get("origin")).toBe(origin);
  });

  it("does not add an Origin the browser did not send", () => {
    const opts = apiProxy();
    const proxy = new EventEmitter();
    opts.configure?.(proxy, opts);
    const get = fakeProxyReq({ accept: "application/json" });
    proxy.emit("proxyReq", get, {}, {}, {});
    expect(get.headers.has("origin")).toBe(false);
  });
});
