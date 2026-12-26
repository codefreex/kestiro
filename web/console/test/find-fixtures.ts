// Test fixtures for the find-and-fix pages, shaped exactly like docs/api/local-api.openapi.yaml.
// Test-only data: nothing here ships in the console.
import type {
  Asset,
  Coverage,
  Deadline,
  FindingDetail,
  FindingSummary,
  Fix,
  Incident,
  Playbook,
  Project,
  Report,
  SavedView,
  Scan,
  ScanPlan,
  TestRun,
  TimelineEntry,
} from "../src/api/types";
import { killOff, page, prefsFixture, statusFixture } from "./fixtures";

/** Routes every page needs (shell). */
export function baseRoutes(over: Record<string, unknown> = {}) {
  return {
    "GET status": statusFixture(),
    "GET guard/kill": killOff,
    "GET events": page([]),
    "GET settings/preferences": prefsFixture,
    ...over,
  };
}

export function findingSummary(n: number, over: Partial<FindingSummary> = {}): FindingSummary {
  return {
    uid: `f_${n}`,
    id: `KST-${n}`,
    seq: n,
    project_id: "prj_1",
    kind: "code",
    rule_id: "sql-injection",
    cwe: "CWE-89",
    title: `SQL injection in orders query ${n}`,
    severity: n % 4 === 0 ? "critical" : n % 4 === 1 ? "high" : n % 4 === 2 ? "medium" : "low",
    label: n % 3 === 0 ? "verified" : n % 3 === 1 ? "likely" : "lead",
    status: "open",
    confidence: 0.9,
    context_score: 0.8,
    location: { file: "src/api/orders.ts", start_line: 40 + (n % 50) },
    first_seen: "2026-12-18T10:00:00Z",
    last_seen: "2026-12-20T09:00:00Z",
    updated_at: "2026-12-20T09:00:00Z",
    ...over,
  };
}

export const viewsFixture: SavedView[] = [
  { id: "v_open", name: "All open", query: "status:open", sort: "priority", builtin: true },
  { id: "v_crit", name: "Confirmed critical", query: "severity:critical proof:confirmed status:open", sort: "priority", builtin: true },
  { id: "v_mine", name: "API folder", query: "file:src/api", sort: "file", builtin: false },
];

export function findingDetail(over: Partial<FindingDetail> = {}): FindingDetail {
  return {
    ...findingSummary(12, { severity: "critical", label: "verified" }),
    title: "SQL injection in /orders",
    description: "The order id from the request is put straight into a SQL query.",
    remediation: "Use a parameterised query.",
    references: ["https://cwe.mitre.org/data/definitions/89.html"],
    context: { reachable: true, internet_exposed: true, handles_money_or_personal_data: true },
    location: { file: "src/api/orders.ts", start_line: 41, end_line: 43, snippet: 'const rows = await db.query("SELECT * FROM orders WHERE id = " + req.params.id);' },
    data_flow: [
      { index: 0, role: "source", location: { file: "src/api/orders.ts", start_line: 38 }, symbol: "req.params.id", note: "Comes from the URL." },
      { index: 1, role: "sink", location: { file: "src/api/orders.ts", start_line: 41, snippet: "db.query(sql)" }, symbol: "db.query" },
    ],
    proof: {
      id: "prf_1",
      kind: "request",
      result: "reproduced",
      summary: "A crafted id returned every order.",
      steps: [{ title: "Send the request", request: "GET /orders/1%20OR%201=1", response: "200 OK, 1,204 rows" }],
      ran_at: "2026-12-20T09:10:00Z",
    },
    evidence_ref: "ev_1",
    evidence: { result: "valid", reasons: [], key_id: "kestiro-key-01", tool: "kestiro", tool_version: "0.1.0", signed_at: "2026-12-20T09:11:00Z", checked_at: "2026-12-20T09:12:00Z", subjects: [{ name: "proof.json", sha256: "ab", ok: true }] },
    acceptance: null,
    history: [
      { id: 1, at: "2026-12-18T10:00:00Z", actor: "kestiro", kind: "created" },
      { id: 2, at: "2026-12-20T09:11:00Z", actor: "kestiro", kind: "label", from: "likely", to: "verified" },
    ],
    fixes: [],
    occurrences: [],
    occurrences_total: 0,
    ...over,
  };
}

export const fixFixture: Fix = {
  id: "fix_1",
  finding_uid: "f_12",
  finding_id: "KST-12",
  finding_title: "SQL injection in /orders",
  status: "ready",
  pr: null,
  created_at: "2026-12-20T09:20:00Z",
  spent_usd: 0.42,
  chosen_candidate: 1,
  actions: ["open_pull_request", "undo"],
  candidates: [
    { no: 1, rank: 1, summary: "Use a parameterised query", verifier_score: 0.92, files_changed: 2, lines_added: 4, lines_removed: 2, tests: { status: "passed", passed: 42, failed: 0, skipped: 1 }, proof_after: "blocked" },
    { no: 2, rank: 2, summary: "Validate the id as a number", files_changed: 1, lines_added: 3, lines_removed: 0, tests: { status: "failed", passed: 41, failed: 1, skipped: 1 }, proof_after: "still_reproduces" },
  ],
};

export const diffFixture = `diff --git a/src/api/orders.ts b/src/api/orders.ts
--- a/src/api/orders.ts
+++ b/src/api/orders.ts
@@ -40,3 +40,3 @@
 export async function getOrder(req) {
-  const rows = await db.query("SELECT * FROM orders WHERE id = " + req.params.id);
+  const rows = await db.query("SELECT * FROM orders WHERE id = $1", [req.params.id]);
   return rows;
diff --git a/src/api/orders.test.ts b/src/api/orders.test.ts
--- a/src/api/orders.test.ts
+++ b/src/api/orders.test.ts
@@ -1,2 +1,3 @@
 import { getOrder } from "./orders";
+test("rejects injection", () => {});
 test("gets an order", () => {});
`;

export const testRunFixture: TestRun = {
  status: "passed",
  command: "npm test",
  passed: 42,
  failed: 0,
  skipped: 1,
  baseline: { status: "failed", passed: 41, failed: 1, skipped: 1 },
  cases: [
    { name: "rejects injection", status: "passed", baseline_status: "failed" },
    { name: "gets an order", status: "passed", baseline_status: "passed" },
  ],
};

export const reportsFixture: Report[] = [
  { id: "rep_1", kind: "findings", format: "sarif", title: "Findings", status: "ready", size_bytes: 20480, filename: "kestiro-findings.sarif", signed: true, created_at: "2026-12-20T08:00:00Z", ready_at: "2026-12-20T08:00:05Z" },
  { id: "rep_2", kind: "executive", format: "html", status: "generating", created_at: "2026-12-20T09:59:00Z" },
];

export function assetFixture(over: Partial<Asset> = {}): Asset {
  return {
    id: "ast_1",
    kind: "domain",
    value: "example.com",
    env: "production",
    status: "unverified",
    proof_method: "dns_txt",
    proof_record: "kestiro-verify=3f9a2c",
    verify_file_path: "/.well-known/kestiro-verify.txt",
    dns_names: ["example.com", "_kestiro-verify.example.com"],
    verify_file_url: "https://example.com/.well-known/kestiro-verify.txt",
    created_at: "2026-12-20T09:00:00Z",
    ...over,
  };
}

export const incidentFixture: Incident = {
  id: "inc_1",
  title: "Agent deleted customer orders",
  kind: "Data loss",
  severity: "critical",
  status: "contained",
  started_at: "2026-12-20T06:00:00Z",
  detected_at: "2026-12-20T06:05:00Z",
  impact_customers: 312,
  impact_revenue: { amount_minor: 1250000, currency: "USD" },
  recovery_ids: ["rec_1"],
  next_deadline_at: "2099-01-01T00:00:00Z",
};

export const deadlinesFixture: Deadline[] = [
  {
    id: "dl_1",
    regime: "gdpr",
    label: "GDPR: notify the supervisory authority",
    started_at: "2026-12-20T06:05:00Z",
    due_at: "2099-01-01T00:00:00Z",
    status: "running",
    recipient: "The supervisory authority",
    legal_reference: "GDPR Art. 33",
  },
  {
    id: "dl_2",
    regime: "nis2",
    label: "NIS2: early warning",
    started_at: "2026-12-19T06:05:00Z",
    due_at: "2026-12-20T06:05:00Z",
    status: "missed",
  },
];

export const timelineFixture: TimelineEntry[] = [
  { id: "t1", ts: "2026-12-20T06:00:00Z", kind: "detected", title: "Guard blocked billing-bot", actor: { kind: "kestiro", name: "Kestiro" } },
  { id: "t2", ts: "2026-12-20T06:30:00Z", kind: "contained", title: "All agents stopped", actor: { kind: "human", name: "Priya" } },
];

const domainNames: [Coverage["domains"][number]["key"], string][] = [
  ["code_supply_chain", "Code and supply chain"],
  ["ci_cd", "CI/CD"],
  ["apps_apis", "Apps and APIs"],
  ["ai_agents", "AI agents"],
  ["identity", "Identity"],
  ["cloud_kubernetes", "Cloud and Kubernetes"],
  ["endpoints_servers", "Endpoints and servers"],
  ["network_edge", "Network edge"],
  ["data_saas", "Data and SaaS"],
  ["email_domains", "Email and domains"],
  ["backups_recovery", "Backups and recovery"],
  ["third_parties", "Third parties"],
];

export const coverageFixture: Coverage = {
  domains: domainNames.map(([key, name], i) => ({
    key,
    name,
    state: (["protected", "can_act", "monitored", "not_covered"] as const)[i % 4]!,
    controls: i % 4 === 3 ? 0 : 2,
    open_findings: i,
    ...(i % 4 === 3 ? { how_to_cover: { title: "Connect a control", command: `kestiro coverage connect ${key}` } } : {}),
  })),
  summary: { protected: 3, can_act: 3, monitored: 3, not_covered: 3 },
};

export const playbooksFixture: Playbook[] = [
  {
    id: "pb_1",
    name: "Stop an agent that deletes in bulk",
    trigger: "An agent deletes more than 100 rows in a minute",
    actions: ["Stop the agent", "Open an incident"],
    level: 2,
    max_level: 2,
    enabled: false,
    simulation: { status: "done", ran_at: "2026-12-19T10:00:00Z", events_replayed: 5400, would_act: 3, would_hold: 1 },
  },
];

export const projectFixture: Project = { id: "prj_1", name: "payments-api", path: "C:/code/payments-api", created_at: "2026-12-01T10:00:00Z" };

export const planFixture: ScanPlan = {
  project_id: "prj_1",
  model: "anthropic:claude-opus-5-5",
  price_known: true,
  files_total: 1200,
  kinds: [
    { kind: "code", files: 800, uses_model: true, estimated_usd: 0.9 },
    { kind: "secrets", files: 1200, uses_model: false },
  ],
  estimated_usd_low: 0.6,
  estimated_usd_high: 1.2,
  budget_usd: 2,
  within_budget: true,
  day_remaining_usd: 8.6,
  month_remaining_usd: 98.6,
};

export function scanFixture(over: Partial<Scan> = {}): Scan {
  return {
    id: "scn_1",
    project_id: "prj_1",
    kinds: ["code", "secrets"],
    status: "running",
    progress_pct: 40,
    budget_usd: 2,
    spent_usd: 0.3,
    files_total: 1200,
    files_done: 480,
    counts: { critical: 1, high: 2, medium: 0, low: 3, info: 0 },
    steps: [
      { kind: "secrets", status: "done", findings: 2 },
      { kind: "code", status: "running", progress_pct: 30, findings: 4 },
    ],
    created_at: "2026-12-20T09:58:00Z",
    started_at: "2026-12-20T09:58:00Z",
    ...over,
  };
}
