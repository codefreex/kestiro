import { count } from "../../lib/format";
import { totalOf, type TreeNode } from "./buildTree";
import { bytesWords, toneWords } from "./describe";
import { ToneMark } from "./ToneMark";

/**
 * The hover card over a block: path, counts by severity and by proof, size. Glass, as overlays
 * are. Decorative for assistive technology: the block's accessible name carries the same text.
 */
export function MapTooltip({ node, x, y, bounds }: { node: TreeNode | undefined; x: number; y: number; bounds: HTMLElement | null }) {
  if (!node) return null;
  const c = node.counts;
  const total = totalOf(c);
  const w = bounds?.clientWidth ?? 800;
  const h = bounds?.clientHeight ?? 600;
  const left = x + 280 > w ? Math.max(4, x - 268) : x + 14;
  const top = y + 150 > h ? Math.max(4, y - 140) : y + 14;
  const sev = (["critical", "high", "medium", "low", "info"] as const).filter((k) => c[k] > 0);
  return (
    <div
      aria-hidden
      className="pointer-events-none absolute z-10 w-64 rounded-menu border border-border-2 bg-glass-overlay p-3 text-body-sm shadow-glass"
      style={{ left, top }}
    >
      <p className="truncate font-mono text-[12px] text-text">{node.kind === "dir" ? `${node.id}/` : node.id}</p>
      {node.file?.missing ? <p className="mt-0.5 text-label text-text-2">No longer in the project folder</p> : null}
      {node.aggregated ? <p className="mt-0.5 text-label text-text-2">{count(node.files)} files drawn as one block</p> : null}
      {total > 0 ? (
        <>
          <p className="mt-2 flex items-center gap-1.5 text-text">
            <ToneMark tone={node.tone} cap={node.cap} />
            {toneWords[node.tone]}
          </p>
          <dl className="mt-1.5 grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5 text-label tabular-nums">
            {sev.map((k) => (
              <div key={k} className="contents">
                <dt className="text-text-2 capitalize">{k}</dt>
                <dd className="text-text">{count(c[k])}</dd>
              </div>
            ))}
            <dt className="text-text-2">Proof</dt>
            <dd className="text-text">
              {[c.verified ? `${count(c.verified)} confirmed` : "", c.likely ? `${count(c.likely)} likely` : "", c.lead ? `${count(c.lead)} unconfirmed` : ""].filter(Boolean).join(", ")}
            </dd>
          </dl>
        </>
      ) : (
        <p className="mt-1.5 text-label text-text-2">No open findings</p>
      )}
      {node.bytes > 0 ? <p className="mt-1.5 text-label text-text-3">{node.kind === "dir" ? `${count(node.files)} files · ` : ""}{bytesWords(node.bytes)}</p> : null}
    </div>
  );
}
