import * as React from "react";
import { Link } from "react-router";
import { IconButton, LoadingState, ProofLabel, SeverityShape, cn } from "@kestiro/ui";
import { ArrowUpRight, ListFilter, X } from "lucide-react";
import { pageItems, useFindings, type FindingSummary } from "../../api";
import { count } from "../../lib/format";
import { severityWords } from "../../lib/words";
import type { TreeNode } from "./buildTree";
import { bytesWords, countsSentence, toneWords } from "./describe";
import { FindingFlowPanel } from "./FindingFlowPanel";
import { ToneMark } from "./ToneMark";

/** The Findings list filtered to a file or folder, open ones first (Findings reads `q`). */
export function findingsListHref(node: Pick<TreeNode, "id" | "kind">): string {
  const prefix = node.kind === "dir" ? `${node.id}/` : node.id;
  const value = /\s/.test(prefix) ? `"${prefix}"` : prefix;
  return `/findings?q=${encodeURIComponent(`status:open file~${value}`)}`;
}

export interface SelectionPanelProps {
  projectId: string;
  node: TreeNode;
  findingId: string | null;
  onFinding: (id: string | null) => void;
  onClose: () => void;
}

/**
 * The right work area for the selected block: what it is, its open findings, and for the chosen
 * finding how the input travels through the code.
 */
export function SelectionPanel({ projectId, node, findingId, onFinding, onClose }: SelectionPanelProps) {
  const prefix = node.kind === "dir" ? `${node.id}/` : node.id;
  const q = useFindings({ project: projectId, file: prefix, status: ["open", "fixing"], sort: "severity", limit: 50 });
  const items = pageItems(q.data);
  // A file-level filter is a prefix match: keep only this exact file.
  const list = node.kind === "file" ? items.filter((f) => f.location.file.replace(/\\/g, "/").replace(/^\.\//, "") === node.id) : items;
  const chosen = findingId ? list.find((f) => f.uid === findingId || f.id === findingId) : undefined;
  const headingRef = React.useRef<HTMLHeadingElement>(null);
  React.useEffect(() => {
    headingRef.current?.focus({ preventScroll: true });
  }, [node.id]);

  return (
    <div className="flex h-full min-h-0 flex-col gap-4 overflow-y-auto p-4" data-testid="codemap-selection">
      <header className="flex items-start gap-2">
        <div className="min-w-0 flex-1">
          <h2 ref={headingRef} tabIndex={-1} className="truncate font-mono text-[13px] font-medium text-text outline-none" title={node.id}>
            {node.kind === "dir" ? `${node.id}/` : node.id}
          </h2>
          <p className="mt-1 flex items-center gap-1.5 text-body-sm text-text-2">
            <ToneMark tone={node.tone} cap={node.cap} />
            {toneWords[node.tone]}
          </p>
          <p className="mt-1 text-body-sm text-text-2">{countsSentence(node.counts)}</p>
          <p className="mt-0.5 text-label text-text-3">
            {node.kind === "dir" ? `${count(node.files)} ${node.files === 1 ? "file" : "files"} on the map` : null}
            {node.kind === "dir" && node.bytes > 0 ? " · " : null}
            {node.bytes > 0 ? bytesWords(node.bytes) : null}
            {node.file?.missing ? "No longer in the project folder" : null}
          </p>
        </div>
        <IconButton label="Close the details" variant="ghost" size="sm" icon={<X />} onClick={onClose} />
      </header>

      <Link to={findingsListHref(node)} className="inline-flex items-center gap-1.5 self-start text-body-sm font-medium text-link">
        <ListFilter aria-hidden className="size-4" />
        Open in list
      </Link>

      <section aria-labelledby="codemap-findings" className="flex flex-col gap-2">
        <h3 id="codemap-findings" className="text-label font-medium tracking-wide text-text-2 uppercase">
          Open findings
        </h3>
        {q.isPending ? <LoadingState loading variant="skeleton" rows={3} label="Loading findings" /> : null}
        {q.isError ? <p className="text-body-sm text-text-2">The findings could not be loaded.</p> : null}
        {q.data && list.length === 0 ? <p className="text-body-sm text-text-2">No open findings here now.</p> : null}
        {list.length > 0 ? (
          <ul className="flex flex-col divide-y divide-border-1 rounded-menu border border-border-1">
            {list.map((f) => (
              <FindingRow key={f.uid} f={f} selected={chosen?.uid === f.uid} onPick={() => onFinding(chosen?.uid === f.uid ? null : f.uid)} showFile={node.kind === "dir"} />
            ))}
          </ul>
        ) : null}
        {q.hasNextPage ? <p className="text-label text-text-3">Showing the first {count(list.length)}. Open in list to see all.</p> : null}
      </section>

      {chosen ? (
        <div className="flex flex-col gap-2 border-t border-border-1 pt-4">
          <div className="flex items-baseline justify-between gap-2">
            <p className="min-w-0 truncate text-body-sm text-text">
              <span className="font-mono text-[12px] text-text-2">{chosen.id}</span> {chosen.title}
            </p>
            <Link to={`/findings/${encodeURIComponent(chosen.id)}`} className="inline-flex shrink-0 items-center gap-1 text-body-sm text-link">
              Open finding
              <ArrowUpRight aria-hidden className="size-3.5" />
            </Link>
          </div>
          <FindingFlowPanel findingId={chosen.uid} />
        </div>
      ) : list.length > 0 ? (
        <p className="text-body-sm text-text-3">Choose a finding to see how the input travels through the code.</p>
      ) : null}
    </div>
  );
}

function FindingRow({ f, selected, onPick, showFile }: { f: FindingSummary; selected: boolean; onPick: () => void; showFile: boolean }) {
  return (
    <li>
      <button
        type="button"
        onClick={onPick}
        aria-pressed={selected}
        className={cn(
          "flex w-full items-center gap-2 px-3 py-2 text-left text-body-sm focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-focus",
          selected ? "bg-selected" : "hover:bg-hover",
        )}
      >
        <SeverityShape severity={f.severity} />
        <span className="sr-only">{severityWords[f.severity]}</span>
        <span className="shrink-0 font-mono text-[12px] text-text-2">{f.id}</span>
        <span className="min-w-0 flex-1">
          <span className="block truncate text-text">{f.title}</span>
          <span className="block truncate font-mono text-[11.5px] text-text-3">
            {showFile ? `${f.location.file}:` : "line "}
            {f.location.start_line}
          </span>
        </span>
        <ProofLabel proof={f.label} />
      </button>
    </li>
  );
}
