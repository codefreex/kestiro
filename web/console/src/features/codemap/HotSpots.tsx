import * as React from "react";
import { cn } from "@kestiro/ui";
import { count } from "../../lib/format";
import { totalOf, type TreeNode } from "./buildTree";
import { toneWords } from "./describe";
import { ToneMark } from "./ToneMark";

const toneRank = { critical: 4, high: 3, medium: 2, lead: 1, none: 0 } as const;

/** The most serious folders and files: most serious proof first, then finding weight. */
export function hotSpots(root: TreeNode, kind: "dir" | "file", limit = 5): TreeNode[] {
  const out: TreeNode[] = [];
  const walk = (n: TreeNode) => {
    for (const c of n.children) {
      if (c.weight > 0 && c.kind === kind) out.push(c);
      if (c.kind === "dir") walk(c);
    }
  };
  walk(root);
  out.sort((a, b) => toneRank[b.tone] - toneRank[a.tone] || b.weight - a.weight || a.id.localeCompare(b.id));
  if (kind === "file") return out.slice(0, limit);
  // A folder whose problems are mostly in one subfolder adds nothing: show the subfolder. Only
  // the folder's own children need checking (a deeper match is also inside one of them).
  const kept: TreeNode[] = [];
  for (const n of out) {
    if (n.children.some((d) => d.kind === "dir" && d.tone === n.tone && d.weight >= 0.7 * n.weight)) continue;
    kept.push(n);
    if (kept.length >= limit) break;
  }
  return kept;
}

/**
 * The right work area before anything is selected: where to look first. Every row is a real
 * folder or file from the map; choosing one selects it on the map and in the tree.
 */
export const HotSpots = React.memo(function HotSpots({ root, onSelect }: { root: TreeNode; onSelect: (id: string) => void }) {
  const dirs = React.useMemo(() => hotSpots(root, "dir"), [root]);
  const files = React.useMemo(() => hotSpots(root, "file"), [root]);
  return (
    <div className="flex h-full min-h-0 flex-col gap-5 overflow-y-auto p-4" data-testid="codemap-hotspots">
      <div>
        <h2 className="text-subheading font-medium text-text">Where to look first</h2>
        <p className="mt-1 text-body-sm text-text-2">Most serious proof first, then the most findings. Choose one, or a block on the map, to see its findings.</p>
      </div>
      {root.filesWithFindings === 0 ? <p className="text-body-sm text-text-2">No file has open findings.</p> : null}
      {[
        ["Folders", dirs] as const,
        ["Files", files] as const,
      ].map(([title, list]) =>
        list.length === 0 ? null : (
          <section key={title} aria-label={title} className="flex flex-col gap-1.5">
            <h3 className="text-label font-medium tracking-wide text-text-2 uppercase">{title}</h3>
            <ul className="flex flex-col divide-y divide-border-1 rounded-menu border border-border-1">
              {list.map((n) => (
                <li key={n.id}>
                  <button
                    type="button"
                    onClick={() => onSelect(n.id)}
                    className={cn("flex w-full items-start gap-2 px-3 py-2 text-left hover:bg-hover", "focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-focus")}
                  >
                    <span className="mt-1">
                      <ToneMark tone={n.tone} cap={n.cap} />
                    </span>
                    <span className="min-w-0 flex-1">
                      <span className="block truncate font-mono text-[12px] text-text">{n.kind === "dir" ? `${n.id}/` : n.id}</span>
                      <span className="block text-label text-text-2">
                        {toneWords[n.tone]} · {count(totalOf(n.counts))} open
                        {n.kind === "dir" ? ` in ${count(n.filesWithFindings)} ${n.filesWithFindings === 1 ? "file" : "files"}` : ""}
                      </span>
                    </span>
                  </button>
                </li>
              ))}
            </ul>
          </section>
        ),
      )}
    </div>
  );
});
