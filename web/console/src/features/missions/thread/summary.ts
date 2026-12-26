import type { ToolCall } from "../api/types";

/**
 * One line that says what the work did, from the real tool calls: "Searched twice, read 1 file and
 * made 2 changes". `verb` is the first verb, which the page emphasises.
 */
export function stepSummary(calls: ReadonlyArray<ToolCall>): { verb: string; rest: string } | null {
  // Only steps that succeeded count as done; failed and refused steps are said as such.
  const done = calls.filter((c) => c.state === "done");
  const n = (tool: string | string[]) => done.filter((c) => (Array.isArray(tool) ? tool.includes(c.tool) : c.tool === tool)).length;
  const times = (k: number) => (k === 1 ? "once" : k === 2 ? "twice" : `${k} times`);
  const parts: [string, string][] = [];
  const search = n("code_search");
  if (search) parts.push(["Searched", times(search)]);
  const read = n("read_file");
  if (read) parts.push(["Read", `${read} ${read === 1 ? "file" : "files"}`]);
  const looked = n(["findings_query", "finding_show"]);
  if (looked) parts.push(["Looked up", `findings ${times(looked)}`]);
  const scans = n("scan");
  if (scans) parts.push(["Ran", `${scans === 1 ? "a scan" : `${scans} scans`}`]);
  const proofs = n("verify");
  if (proofs) parts.push(["Tried", `to reproduce ${proofs} ${proofs === 1 ? "finding" : "findings"} safely`]);
  const fixes = n("propose_fix");
  if (fixes) parts.push(["Proposed", `${fixes} ${fixes === 1 ? "fix" : "fixes"}`]);
  const other = done.length - search - read - looked - scans - proofs - fixes;
  if (other > 0) parts.push(["Took", `${other} other ${other === 1 ? "action" : "actions"}`]);
  const failed = calls.filter((c) => c.state === "failed").length;
  const denied = calls.filter((c) => c.state === "denied").length;
  const tail: string[] = [];
  if (failed) tail.push(`${failed} ${failed === 1 ? "step" : "steps"} failed`);
  if (denied) tail.push(`${denied} ${denied === 1 ? "action was" : "actions were"} not allowed`);
  if (!parts.length && !tail.length) return null;
  if (!parts.length) {
    const [first, ...more] = tail;
    const [num, ...words] = first!.split(" ");
    return { verb: num!, rest: [words.join(" "), ...more].join(" and ") };
  }
  const [first, ...rest] = parts;
  const words = [first![1], ...rest.map(([v, o]) => `${v.toLowerCase()} ${o}`)];
  const joined = words.length > 1 ? `${words.slice(0, -1).join(", ")} and ${words[words.length - 1]}` : words[0]!;
  return { verb: first![0], rest: tail.length ? `${joined}; ${tail.join(" and ")}` : joined };
}

/** "14:05" for today, "Mon 14:05" this week, "12 Dec, 14:05" before. */
export function dividerTime(iso: string, now: Date = new Date()): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  const hm = d.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" });
  const sameDay = d.toDateString() === now.toDateString();
  if (sameDay) return hm;
  const days = (now.getTime() - d.getTime()) / 86_400_000;
  if (days < 6) return `${d.toLocaleDateString("en-GB", { weekday: "short" })} ${hm}`;
  return `${d.toLocaleDateString("en-GB", { day: "numeric", month: "short" })}, ${hm}`;
}

/** A divider goes before a person's message when it is the first, or 20 minutes after the last one. */
export function needsDivider(prevIso: string | undefined, iso: string): boolean {
  if (!prevIso) return true;
  return new Date(iso).getTime() - new Date(prevIso).getTime() > 20 * 60_000;
}

/** Turns a fix's unified diff into one diff per file. */
export function splitDiff(text: string): { path: string; diff: string }[] {
  if (!text.trim()) return [];
  const out: { path: string; diff: string }[] = [];
  const blocks = text.replace(/\r\n/g, "\n").split(/^(?=diff --git )/m);
  for (const b of blocks) {
    if (!b.trim()) continue;
    const m = /^diff --git a\/(.+?) b\/(.+)$/m.exec(b) ?? /^\+\+\+ b\/(.+)$/m.exec(b);
    const path = m ? (m[2] ?? m[1])! : (/^\+\+\+ (.+)$/m.exec(b)?.[1] ?? "change");
    out.push({ path: path.trim(), diff: b });
  }
  return out;
}
