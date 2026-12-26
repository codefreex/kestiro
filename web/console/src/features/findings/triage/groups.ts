import type { FindingStatus, FindingSummary, ProofLabel, Severity } from "../../../api";

/**
 * Status groups of the triage list, worked out from each finding's real status and proof label
 * (nothing is invented):
 *  - Needs your review: open with a reproduced proof (Confirmed). A person decides: fix, accept, or not.
 *  - In progress: a fix is being made.
 *  - To do: open and Likely, and open Critical findings even when Unconfirmed (too dangerous to park).
 *  - Backlog: open and Unconfirmed, below Critical.
 *  - Done: fixed, risk accepted, or not reproduced.
 */
export type GroupId = "review" | "progress" | "todo" | "backlog" | "done";

export const groupOrder: GroupId[] = ["review", "progress", "todo", "backlog", "done"];

export const groupWords: Record<GroupId, { label: string; hint: string }> = {
  review: { label: "Needs your review", hint: "Confirmed with proof attached. Decide what happens next." },
  progress: { label: "In progress", hint: "A fix is being made." },
  todo: { label: "To do", hint: "Likely problems, and critical leads, to check or fix." },
  backlog: { label: "Backlog", hint: "Unconfirmed leads. Kestiro could not reproduce them yet." },
  done: { label: "Done", hint: "Fixed, risk accepted, or not reproduced." },
};

const doneStatuses: ReadonlySet<FindingStatus> = new Set(["fixed", "accepted", "not_reproduced"]);

export function groupOf(f: Pick<FindingSummary, "status" | "label"> & { severity?: Severity }): GroupId {
  if (doneStatuses.has(f.status)) return "done";
  if (f.status === "fixing") return "progress";
  if (f.label === "lead" && f.severity === "critical") return "todo";
  const byLabel: Record<ProofLabel, GroupId> = { verified: "review", likely: "todo", lead: "backlog" };
  return byLabel[f.label];
}

export type GroupBy = "status" | "severity";

export const severityOrder: Severity[] = ["critical", "high", "medium", "low", "info"];

export interface Group<K extends string = string> {
  id: K;
  items: FindingSummary[];
}

/** Rows grouped in display order; groups keep the list's own order (priority, newest…). */
export function groupFindings(rows: ReadonlyArray<FindingSummary>, by: GroupBy): Group[] {
  const keys: string[] = by === "status" ? groupOrder : severityOrder;
  const map = new Map<string, FindingSummary[]>(keys.map((k) => [k, []]));
  for (const r of rows) map.get(by === "status" ? groupOf(r) : r.severity)!.push(r);
  return keys.map((k) => ({ id: k, items: map.get(k)! }));
}

/** The rows in the order they are shown (collapsed groups skipped), for j/k and prev/next. */
export function visibleOrder(groups: ReadonlyArray<Group>, closed: ReadonlyArray<string>): FindingSummary[] {
  return groups.filter((g) => !closed.includes(g.id)).flatMap((g) => g.items);
}
