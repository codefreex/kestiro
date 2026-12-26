import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

// Keeps src/api/endpoints.ts and docs/api/local-api.openapi.yaml in step: every path in the
// contract has a function, and every function's path is in the contract.
const root = resolve(__dirname, "..");
const yaml = readFileSync(resolve(root, "../../../docs/api/local-api.openapi.yaml"), "utf8");
const endpoints = readFileSync(resolve(root, "src/api/endpoints.ts"), "utf8");

const contractPaths = [...yaml.matchAll(/^ {2}(\/[^\s:]+):\s*$/gm)].map((m) => m[1]!.replace(/^\//, "").replace(/\{[^}]+\}/g, "{}"));
const clientPaths = [...endpoints.matchAll(/api\.(?:get|post|put|patch|del)<.*?>\(\s*[`"]([^`"]+)[`"]/g), ...endpoints.matchAll(/api\.del\(\s*[`"]([^`"]+)[`"]/g)].map((m) =>
  m[1]!.replace(/\$\{[^}]+\}/g, "{}"),
);

describe("contract", () => {
  it("finds the paths", () => {
    expect(contractPaths.length).toBeGreaterThan(60);
    expect(clientPaths.length).toBeGreaterThan(60);
  });

  it("has a client function for every contract path", () => {
    // /events/stream is opened by sse.ts, not through api.get.
    const missing = contractPaths.filter((p) => p !== "events/stream" && !clientPaths.includes(p));
    expect(missing).toEqual([]);
  });

  it("calls no path the contract does not define", () => {
    const extra = [...new Set(clientPaths)].filter((p) => !contractPaths.includes(p));
    expect(extra).toEqual([]);
  });

  it("covers the resources the console needs", () => {
    for (const p of ["status", "findings", "findings/{}", "fixes/{}/candidates/{}/diff", "guard/kill", "guard/resume", "guard/policies/lint", "guard/sessions/{}/replay", "approvals/{}/decide", "recoveries/{}/preview", "recoveries/{}/undo", "events/stream", "assets/{}/verify", "reports/{}/download", "evidence/verify", "settings/automation/{}/maximum", "coverage/playbooks", "incidents/{}/deadlines"]) {
      expect(contractPaths).toContain(p);
    }
  });

  it("uses the same HTTP method as the contract for every call", () => {
    const verbs: Record<string, string> = { get: "GET", post: "POST", put: "PUT", patch: "PATCH", del: "DELETE", delete: "DELETE" };
    const contractOps = new Set<string>();
    let current = "";
    for (const line of yaml.split(/\r?\n/)) {
      const path = /^ {2}(\/[^\s:]+):\s*$/.exec(line);
      if (path) current = path[1]!.replace(/^\//, "").replace(/\{[^}]+\}/g, "{}");
      const op = /^ {4}(get|post|put|patch|delete):\s*$/.exec(line);
      if (op && current) contractOps.add(`${verbs[op[1]!]} ${current}`);
    }
    const clientOps = [...endpoints.matchAll(/api\.(get|post|put|patch|del)(?:<[^(]*?>)?\(\s*[`"]([^`"]+)[`"]/gs)].map(
      (m) => `${verbs[m[1]!]} ${m[2]!.replace(/\$\{[^}]+\}/g, "{}")}`,
    );
    expect(clientOps.length).toBeGreaterThan(60);
    expect([...new Set(clientOps)].filter((o) => !contractOps.has(o))).toEqual([]);
  });

  it("has no bare YAML 1.1 boolean words that some parsers read as true/false", () => {
    // Go's yaml.v2 (used by OpenAPI loaders) reads a bare no/off/on/yes as a boolean, so a key
    // `no:` or an enum `[off, low]` silently changes meaning. Quote them: "no", "off".
    const bare = /(^\s*(no|yes|on|off|y|n):)|([[,]\s*(no|yes|on|off|y|n)\s*(?=[\],]))/i;
    const hits = yaml.split(/\r?\n/).flatMap((line, i) => (bare.test(line.replace(/#.*$/, "")) && !/description:|summary:/.test(line) ? [`${i + 1}: ${line.trim()}`] : []));
    expect(hits).toEqual([]);
  });
});
