import * as React from "react";
import { Link } from "react-router";
import { LoadingState, cn } from "@kestiro/ui";
import { count } from "../../lib/format";
import { useCodeMap } from "./api";
import { computeMap, indexTree, totalOf } from "./buildTree";
import { RepoMap2D } from "./RepoMap2D";
import { useElementSize } from "./useComputedMap";

export interface FileLocatorProps {
  projectId: string;
  /** The file to show, as the finding names it (forward-slash path from the project root). */
  file: string;
  /** Where "Open the map" goes, with the file selected. Leave out to hide the link. */
  mapHref?: string;
  /** Largest box height; fewer files get a smaller box. */
  height?: number;
  className?: string;
}

/** Fewer files than this: every block is labelled. */
export const LABEL_ALL_BELOW = 12;

/** Box height for the number of files: small for a few, `max` from about a dozen on. */
export function locatorHeight(files: number, max: number): number {
  if (files <= 1) return Math.min(max, 48);
  if (files <= 3) return Math.min(max, 64);
  if (files <= 6) return Math.min(max, 88);
  if (files < LABEL_ALL_BELOW) return Math.min(max, 112);
  return max;
}

/**
 * "Where this sits in the code": a small, quiet read-only map of the project's files with open
 * findings. The finding's file is outlined and always named; with a few files every block is
 * named, and the box is only as tall as they need. One sentence below says the same in words.
 * For the Findings detail pane.
 */
export function FileLocator({ projectId, file, mapHref, height: maxHeight = 132, className }: FileLocatorProps) {
  const q = useCodeMap(projectId, "findings");
  const [ref, size] = useElementSize<HTMLDivElement>();
  const fileCount = q.data ? q.data.files_with_findings : LABEL_ALL_BELOW;
  const height = locatorHeight(fileCount, maxHeight);
  const path = file.replace(/\\/g, "/").replace(/^\.\//, "");
  const computed = React.useMemo(() => {
    if (!q.data || size.width <= 0) return null;
    const map = computeMap(q.data.files, { sizeBy: "findings" }, size.width, height);
    return { map, index: indexTree(map.root) };
  }, [q.data, size.width, height]);

  const node = computed?.index.get(path);
  const folderId = node?.parent ?? null;
  const folder = folderId !== null && folderId !== "" ? computed?.index.get(folderId) : undefined;
  const filesWith = computed?.map.root.filesWithFindings ?? 0;
  let sentence = "";
  if (computed) {
    if (!node) sentence = `${path} has no open findings now.`;
    else {
      const here = totalOf(node.counts);
      sentence = `${path} has ${count(here)} open ${here === 1 ? "finding" : "findings"}; it is one of ${count(filesWith)} ${filesWith === 1 ? "file" : "files"} with open findings`;
      sentence += folder && folder.filesWithFindings > 1 ? `, ${count(folder.filesWithFindings)} of them in ${folder.id}/.` : ".";
    }
  }

  return (
    <figure className={cn("flex flex-col gap-2", className)}>
      <div ref={ref} style={{ height }} className="overflow-hidden rounded-menu border border-border-1 bg-panel">
        {q.isPending ? <LoadingState loading variant="spinner" label="Loading the map" /> : null}
        {q.isError ? <p className="p-3 text-body-sm text-text-2">The map could not be loaded.</p> : null}
        {computed && computed.map.items.length > 0 ? (
          <RepoMap2D map={computed.map} index={computed.index} selectedId={node ? path : null} summary={sentence} compact labelAll={fileCount < LABEL_ALL_BELOW} />
        ) : null}
      </div>
      <figcaption className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1 text-body-sm text-text-2">
        <span>{sentence}</span>
        {mapHref ? (
          <Link to={mapHref} className="text-link">
            Open the map
          </Link>
        ) : null}
      </figcaption>
    </figure>
  );
}
