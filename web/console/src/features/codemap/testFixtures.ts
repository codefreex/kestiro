// Test fixtures only (never imported by the app): code maps with made-up file names and
// counts, for unit tests and the performance checks.
import { emptyCounts } from "./buildTree";
import type { CodeMap, CodeMapCounts, CodeMapFile, FindingFlow } from "./types";

export function counts(over: Partial<CodeMapCounts> = {}): CodeMapCounts {
  return { ...emptyCounts(), ...over };
}

/** A small project: two hot folders, a clean folder and a deleted file. */
export function smallMap(over: Partial<CodeMap> = {}): CodeMap {
  const files: CodeMapFile[] = [
    { path: "src/auth/login.py", bytes: 4200, lang: "python", findings: counts({ critical: 2, verified: 1, likely: 1, verified_critical: 1 }) },
    { path: "src/auth/session.py", bytes: 1800, lang: "python", findings: counts({ high: 1, verified: 1, verified_high: 1 }) },
    { path: "src/api/users.py", bytes: 3100, lang: "python", findings: counts({ medium: 2, likely: 2 }) },
    { path: "src/api/orders.py", bytes: 2600, lang: "python", findings: counts({ low: 1, lead: 1 }) },
    { path: "src/util/strings.py", bytes: 900, lang: "python" },
    { path: "README.md", bytes: 300 },
    { path: "config/settings.py", bytes: 500, lang: "python", findings: counts({ high: 1, lead: 1 }) },
    { path: "old/removed.py", missing: true, findings: counts({ medium: 1, lead: 1 }) },
  ];
  return {
    project_id: "prj_1",
    project_name: "shop-api",
    inventory: "complete",
    files_total: 7,
    files_with_findings: 6,
    open_findings: 8,
    findings_without_file: 0,
    files,
    last_scan_at: "2026-12-20T09:00:00Z",
    generated_at: "2026-12-20T10:00:00Z",
    ...over,
  };
}

/** A deterministic pseudo-random project of `n` files in nested folders (performance checks). */
export function largeFiles(n: number, withFindings = 0.25): CodeMapFile[] {
  let seed = 42;
  const rnd = () => {
    seed = (seed * 1664525 + 1013904223) % 4294967296;
    return seed / 4294967296;
  };
  const out: CodeMapFile[] = [];
  for (let i = 0; i < n; i++) {
    const a = Math.floor(rnd() * 12);
    const b = Math.floor(rnd() * 15);
    const c = Math.floor(rnd() * 10);
    const path = `pkg${a}/mod${b}/part${c}/file${i}.go`;
    const f: CodeMapFile = { path, bytes: Math.floor(200 + rnd() * 40000), lang: "go" };
    if (rnd() < withFindings) {
      const crit = rnd() < 0.05 ? 1 : 0;
      const high = rnd() < 0.15 ? 1 : 0;
      const med = Math.floor(rnd() * 3);
      const low = Math.floor(rnd() * 2);
      const total = crit + high + med + low || 1;
      const verified = rnd() < 0.2 ? 1 : 0;
      f.findings = counts({ critical: crit, high, medium: med, low: total === 1 && !crit && !high && !med ? 1 : low, verified, likely: Math.min(total - verified, 1), lead: Math.max(0, total - verified - 1), verified_critical: verified && crit ? 1 : 0 });
    }
    out.push(f);
  }
  return out;
}

export function flowFixture(over: Partial<FindingFlow> = {}): FindingFlow {
  return {
    finding_uid: "fnd_1",
    finding_id: "KST-3",
    status: "traced",
    checked_at: "2026-12-20T09:59:00Z",
    steps: [
      {
        index: 0,
        role: "source",
        symbol: "name",
        location: { file: "api/app.py", start_line: 8, snippet: 'name = request.args.get("name", "")' },
        excerpt: { start_line: 5, text: '\n@app.route("/users")\ndef users():\n    name = request.args.get("name", "")\n    conn = sqlite3.connect("app.db")\n    cur = conn.cursor()\n    cur.execute(q)' },
      },
      {
        index: 1,
        role: "sink",
        location: { file: "api/app.py", start_line: 11, snippet: "cur.execute(\"SELECT id FROM users WHERE name = '\" + name + \"'\")" },
        excerpt: { start_line: 8, text: '    name = request.args.get("name", "")\n    conn = sqlite3.connect("app.db")\n    cur = conn.cursor()\n    cur.execute("SELECT id FROM users WHERE name = \'" + name + "\'")\n    return {"rows": cur.fetchall()}' },
      },
    ],
    ...over,
  };
}
