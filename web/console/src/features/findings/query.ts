// The findings filter language, in customer words, and its mapping to GET /findings parameters.
//
//   severity:critical  proof:confirmed  -status:fixed  kind:secrets  file~src/api  "sql injection"
//   assignee:me  assignee:none  assignee:"Ana Ruiz"
//
// Fields and values are the words people see (proof:confirmed, status:accepted), never internal
// values. `-field:value` excludes; the API only takes inclusion lists, so exclusions become the
// remaining values. Free words search title, rule, CWE, file and id.
import type { Filter } from "@kestiro/ui";
import type { FindingFilters, FindingKind, FindingSort, FindingStatus, ProofLabel, Severity } from "../../api";

const severities: Record<string, Severity> = { critical: "critical", high: "high", medium: "medium", low: "low", info: "info" };
const proofs: Record<string, ProofLabel> = { confirmed: "verified", likely: "likely", unconfirmed: "lead" };
const statuses: Record<string, FindingStatus> = {
  open: "open",
  fixing: "fixing",
  fixed: "fixed",
  accepted: "accepted",
  "accepted-risk": "accepted",
  "not-reproduced": "not_reproduced",
  not_reproduced: "not_reproduced",
};
const kinds: Record<string, FindingKind> = {
  code: "code",
  secrets: "secrets",
  deps: "deps",
  dependencies: "deps",
  config: "config",
  configuration: "config",
  ci: "ci",
  ai: "ai",
  mcp: "mcp",
};

export const filterFieldLabels: Record<string, string> = {
  severity: "Severity",
  proof: "Proof",
  status: "Status",
  kind: "Kind",
  file: "File",
  assignee: "Assigned to",
  text: "Text",
};

/** Plain example text, not query syntax: plain words search the findings (the chips show any field filter). */
export const filterPlaceholder = "Filter findings, for example SQL injection";

export const sortOptions: { value: FindingSort; label: string; description: string }[] = [
  { value: "priority", label: "Priority", description: "Reachable and exposed first, then severity and proof" },
  { value: "severity", label: "Severity", description: "Critical first" },
  { value: "newest", label: "Newest", description: "Most recently found first" },
  { value: "oldest", label: "Oldest", description: "Open the longest first" },
  { value: "file", label: "File", description: "Grouped by file path" },
];

export function isSort(v: string | null | undefined): v is FindingSort {
  return !!v && sortOptions.some((o) => o.value === v);
}

function pick<V extends string>(map: Record<string, V>, f: Filter, all: V[], problems: string[]): V[] | undefined {
  const values = f.value
    .split(",")
    .map((v) => v.trim().toLowerCase())
    .filter(Boolean);
  const mapped: V[] = [];
  for (const v of values) {
    const m = map[v];
    if (m) mapped.push(m);
    else problems.push(`“${v}” is not a ${filterFieldLabels[f.field]?.toLowerCase() ?? f.field} Kestiro knows. Try ${Object.keys(map).slice(0, 4).join(", ")}.`);
  }
  if (mapped.length === 0) return undefined;
  return f.operator === "is not" ? all.filter((a) => !mapped.includes(a)) : mapped;
}

function intersect<V>(a: V[] | undefined, b: V[] | undefined): V[] | undefined {
  if (!a) return b;
  if (!b) return a;
  return a.filter((x) => b.includes(x));
}

export interface QueryResult {
  params: FindingFilters;
  /** Plain-words problems with the query; the filters that make sense still apply. */
  problems: string[];
  /** The filters exclude every value of a field, so nothing can match (no request is sent). */
  impossible: boolean;
}

/** Filter chips to GET /findings parameters. */
export function filtersToParams(filters: ReadonlyArray<Filter>): QueryResult {
  const params: FindingFilters = {};
  const problems: string[] = [];
  const text: string[] = [];
  for (const f of filters) {
    switch (f.field) {
      case "severity":
        params.severity = intersect(params.severity, pick(severities, f, ["critical", "high", "medium", "low", "info"], problems));
        break;
      case "proof":
        params.label = intersect(params.label, pick(proofs, f, ["verified", "likely", "lead"], problems));
        break;
      case "status":
        params.status = intersect(params.status, pick(statuses, f, ["open", "fixing", "fixed", "accepted", "not_reproduced"], problems));
        break;
      case "kind":
        params.kind = intersect(params.kind, pick(kinds, f, ["code", "secrets", "deps", "config", "ci", "ai", "mcp"], problems));
        break;
      case "file":
        if (f.operator === "is not") problems.push("Excluding a file is not supported yet. Filter by the folder you want instead.");
        else params.file = f.value;
        break;
      case "assignee": {
        const who = f.value.trim();
        if (f.operator === "is not") problems.push("Excluding a person is not supported. Filter by the person you want, or by assignee:none.");
        else if (!who) problems.push("Say who: assignee:me, assignee:none or a name or email.");
        else if (params.assignee !== undefined && params.assignee.toLowerCase() !== who.toLowerCase()) problems.push("Filter by one person at a time. The first one is used.");
        else params.assignee = who;
        break;
      }
      case "text":
        if (f.operator === "is not") problems.push("Excluding words is not supported. Search for the words you want instead.");
        else text.push(f.value);
        break;
      default:
        problems.push(`Kestiro does not know the field “${f.field}”. Use severity, proof, status, kind, file, assignee or plain words.`);
    }
  }
  if (text.length) params.q = text.join(" ");
  // An empty inclusion list would match nothing; say so instead of sending it.
  let impossible = false;
  for (const k of ["severity", "label", "status", "kind"] as const) {
    if (params[k] && params[k]!.length === 0) {
      impossible = true;
      problems.push("These filters exclude every value, so nothing can match. Remove one of them.");
    }
  }
  return { params, problems: [...new Set(problems)], impossible };
}
