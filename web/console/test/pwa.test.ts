import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { isPwaPath } from "../src/pwa/register";

const root = resolve(__dirname, "..");

describe("phone app (UI-016)", () => {
  it("registers the service worker only for Approvals and Stop agents", () => {
    expect(isPwaPath("/approvals")).toBe(true);
    expect(isPwaPath("/approvals/ap_1")).toBe(true);
    expect(isPwaPath("/stop")).toBe(true);
    expect(isPwaPath("/")).toBe(false);
    expect(isPwaPath("/findings")).toBe(false);
    expect(isPwaPath("/approvalsx")).toBe(false);
  });

  it("the manifest opens on Approvals and offers Stop agents", () => {
    const m = JSON.parse(readFileSync(resolve(root, "public/manifest.webmanifest"), "utf8")) as { start_url: string; shortcuts: { name: string; url: string }[] };
    expect(m.start_url).toBe("./approvals");
    expect(m.shortcuts.map((s) => s.name)).toEqual(["Approvals", "Stop agents"]);
  });

  it("the worker never answers API requests and only serves the two views", () => {
    const sw = readFileSync(resolve(root, "public/sw.js"), "utf8");
    expect(sw).toContain('p.startsWith("api/")');
    expect(sw).toContain('const VIEWS = ["approvals", "stop"]');
  });
});
