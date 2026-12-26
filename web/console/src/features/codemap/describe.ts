// Words and colours for the code visuals. Colour is never alone: every tone has a word and a cap
// shape (solid, hatched, outline).
import { count } from "../../lib/format";
import { totalOf, type Cap, type Tone, type TreeNode } from "./buildTree";
import type { CodeMapCounts } from "./types";

/** CSS colour of a tone, from the theme tokens. */
export const toneVar: Record<Tone, string> = {
  critical: "var(--k-critical)",
  high: "var(--k-high)",
  medium: "var(--k-medium)",
  lead: "var(--k-lead)",
  none: "var(--k-text-3)",
};

export const toneWords: Record<Tone, string> = {
  critical: "Confirmed critical",
  high: "Confirmed high",
  medium: "Confirmed or likely",
  lead: "Unconfirmed only",
  none: "No open findings",
};

export const capWords: Record<Cap, string> = {
  solid: "Confirmed (solid)",
  hatched: "Likely (striped)",
  outline: "Unconfirmed (outline)",
  none: "None",
};

function plural(n: number, one: string, many: string): string {
  return `${count(n)} ${n === 1 ? one : many}`;
}

/** "3 critical, 1 high · 1 confirmed, 3 unconfirmed" or "No open findings". */
export function countsSentence(c: CodeMapCounts): string {
  const total = totalOf(c);
  if (total === 0) return "No open findings";
  const sev = (
    [
      ["critical", c.critical],
      ["high", c.high],
      ["medium", c.medium],
      ["low", c.low],
      ["info", c.info],
    ] as const
  )
    .filter(([, n]) => n > 0)
    .map(([w, n]) => `${count(n)} ${w}`)
    .join(", ");
  const lab = (
    [
      ["confirmed", c.verified],
      ["likely", c.likely],
      ["unconfirmed", c.lead],
    ] as const
  )
    .filter(([, n]) => n > 0)
    .map(([w, n]) => `${count(n)} ${w}`)
    .join(", ");
  return `${plural(total, "open finding", "open findings")}: ${sev} · ${lab}`;
}

/** Accessible name of a block or tree item. */
export function nodeLabel(n: TreeNode): string {
  const what = n.kind === "file" ? n.id : n.aggregated ? `${n.id}/, ${plural(n.files, "file", "files")} drawn as one block` : `${n.id || "Project"}/`;
  const extra = n.file?.missing ? ", no longer in the project folder" : "";
  return `${what}${extra}. ${countsSentence(n.counts)}`;
}

/** The summary the canvas carries as its accessible name (redesign spec 6.6). */
export function mapSummary(root: TreeNode): string {
  if (root.filesWithFindings === 0) return `Map of ${plural(root.files, "file", "files")}. None has open findings.`;
  const worst = worstFolder(root);
  const head = `Map of ${plural(root.filesWithFindings, "file", "files")} with open findings.`;
  if (!worst) return head;
  const c = worst.counts;
  const detail =
    c.verified_critical > 0
      ? `${count(c.verified_critical)} confirmed critical`
      : c.verified_high > 0
        ? `${count(c.verified_high)} confirmed high`
        : countsSentence(c).split(":")[0];
  return `${head} Most serious: ${worst.id || "the project root"}, ${detail}.`;
}

/**
 * The hot spot: walk down from the root while one child holds more than half of the finding
 * weight. Null when the weight is spread across the top level.
 */
export function worstFolder(root: TreeNode): TreeNode | null {
  let cur: TreeNode = root;
  for (;;) {
    const heavy = cur.children.find((c) => c.kind === "dir" && c.weight > cur.weight / 2);
    if (!heavy) break;
    cur = heavy;
  }
  return cur.depth === 0 ? null : cur;
}

/** Size words: 1.2 KB, 34 MB. */
export function bytesWords(n: number): string {
  if (n < 1024) return `${count(n)} bytes`;
  const units = ["KB", "MB", "GB"];
  let v = n / 1024;
  let u = 0;
  while (v >= 1024 && u < units.length - 1) {
    v /= 1024;
    u++;
  }
  return `${v >= 10 ? Math.round(v) : v.toFixed(1)} ${units[u]}`;
}
