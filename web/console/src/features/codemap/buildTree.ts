// Turns the code-map API answer into a tree of folders and files, and lays the tree out as a
// nested squarified treemap. The same layout feeds the 2D and the 3D view, so switching keeps the
// person's mental map. Pure functions: they also run in layout.worker.ts.
import { squarify, type Rect } from "./squarify";
import type { CodeMapCounts, CodeMapFile } from "./types";

/** Weight of one open finding by severity (redesign spec 6.2). Info counts a little so it shows. */
export const SEVERITY_WEIGHT = { critical: 8, high: 4, medium: 2, low: 1, info: 0.5 } as const;

/**
 * The colour of a block: the most serious proof present. Confirmed critical → critical,
 * confirmed high → high, any other confirmed or likely → medium, unconfirmed only → lead,
 * no open findings → none.
 */
export type Tone = "critical" | "high" | "medium" | "lead" | "none";
/** The shape cue that backs the colour: confirmed solid, likely hatched, unconfirmed outline. */
export type Cap = "solid" | "hatched" | "outline" | "none";

export type SizeBy = "findings" | "bytes";

export interface TreeNode {
  /** The path, "" for the project root. Folder chains with one child are merged ("src/main/java"). */
  id: string;
  name: string;
  kind: "dir" | "file";
  parent: string | null;
  depth: number;
  children: TreeNode[];
  /** Set for files. */
  file?: CodeMapFile;
  counts: CodeMapCounts;
  weight: number;
  bytes: number;
  /** Files under this node (1 for a file). */
  files: number;
  filesWithFindings: number;
  tone: Tone;
  cap: Cap;
  /** Area in the layout. */
  value: number;
  /** A folder drawn as one block because the map had too many files (level of detail). */
  aggregated?: boolean;
}

export interface LayoutItem {
  id: string;
  x: number;
  y: number;
  w: number;
  h: number;
  depth: number;
  /** A drawn block (file or aggregated folder); folders are frames around their children. */
  leaf: boolean;
  /** Whether a folder frame has room for its name band. */
  band: boolean;
}

export interface ComputedMap {
  root: TreeNode;
  items: LayoutItem[];
  /** Leaf blocks drawn. */
  blocks: number;
  /** True when folders were drawn as single blocks to stay within MAX_BLOCKS. */
  aggregated: boolean;
  width: number;
  height: number;
}

/** Most blocks drawn at once (redesign spec 6.5); above that deep folders become one block. */
export const MAX_BLOCKS = 20000;
export const GUTTER = 2;
export const BAND = 14;

export function emptyCounts(): CodeMapCounts {
  return { critical: 0, high: 0, medium: 0, low: 0, info: 0, verified: 0, likely: 0, lead: 0, verified_critical: 0, verified_high: 0 };
}

export function addCounts(into: CodeMapCounts, c: CodeMapCounts): void {
  into.critical += c.critical;
  into.high += c.high;
  into.medium += c.medium;
  into.low += c.low;
  into.info += c.info;
  into.verified += c.verified;
  into.likely += c.likely;
  into.lead += c.lead;
  into.verified_critical += c.verified_critical;
  into.verified_high += c.verified_high;
}

export function weightOf(c: CodeMapCounts): number {
  return c.critical * SEVERITY_WEIGHT.critical + c.high * SEVERITY_WEIGHT.high + c.medium * SEVERITY_WEIGHT.medium + c.low * SEVERITY_WEIGHT.low + c.info * SEVERITY_WEIGHT.info;
}

export function totalOf(c: CodeMapCounts): number {
  return c.critical + c.high + c.medium + c.low + c.info;
}

export function toneOf(c: CodeMapCounts): Tone {
  if (c.verified_critical > 0) return "critical";
  if (c.verified_high > 0) return "high";
  if (c.verified > 0 || c.likely > 0) return "medium";
  if (c.lead > 0) return "lead";
  return "none";
}

export function capOf(c: CodeMapCounts): Cap {
  if (c.verified > 0) return "solid";
  if (c.likely > 0) return "hatched";
  if (c.lead > 0) return "outline";
  return "none";
}

const toneRank: Record<Tone, number> = { critical: 4, high: 3, medium: 2, lead: 1, none: 0 };
export function moreSerious(a: Tone, b: Tone): boolean {
  return toneRank[a] > toneRank[b];
}

export interface BuildOptions {
  /** Area by finding weight (only files with findings) or by file size (every file). */
  sizeBy: SizeBy;
}

function node(id: string, name: string, kind: TreeNode["kind"], parent: string | null, depth: number): TreeNode {
  return { id, name, kind, parent, depth, children: [], counts: emptyCounts(), weight: 0, bytes: 0, files: 0, filesWithFindings: 0, tone: "none", cap: "none", value: 0 };
}

/** Builds the folder tree. Files that cannot be drawn under `sizeBy` are left out. */
export function buildTree(files: readonly CodeMapFile[], opts: BuildOptions): TreeNode {
  const root = node("", "", "dir", null, 0);
  const dirs = new Map<string, TreeNode>([["", root]]);
  for (const f of files) {
    const counts = f.findings ?? emptyCounts();
    const weight = weightOf(counts);
    if (opts.sizeBy === "findings" && weight <= 0) continue;
    const parts = f.path.split("/").filter(Boolean);
    if (parts.length === 0) continue;
    let parent = root;
    let prefix = "";
    for (let i = 0; i < parts.length - 1; i++) {
      const part = parts[i]!;
      prefix = prefix ? `${prefix}/${part}` : part;
      let d = dirs.get(prefix);
      if (!d) {
        d = node(prefix, part, "dir", parent.id, parent.depth + 1);
        dirs.set(prefix, d);
        parent.children.push(d);
      }
      parent = d;
    }
    const leaf = node(f.path, parts[parts.length - 1]!, "file", parent.id, parent.depth + 1);
    leaf.file = f;
    leaf.counts = { ...counts };
    leaf.weight = weight;
    leaf.bytes = f.bytes ?? 0;
    leaf.files = 1;
    leaf.filesWithFindings = weight > 0 ? 1 : 0;
    // A file with no size still needs some area under "file size": the smallest a block can be.
    leaf.value = opts.sizeBy === "findings" ? weight : Math.max(1, leaf.bytes);
    parent.children.push(leaf);
  }
  mergeChains(root);
  finish(root, 0);
  return root;
}

/** "src" → "main" → "java" with nothing else becomes one folder "src/main/java". */
function mergeChains(n: TreeNode) {
  for (let i = 0; i < n.children.length; i++) {
    let c = n.children[i]!;
    while (c.kind === "dir" && c.children.length === 1 && c.children[0]!.kind === "dir") {
      const only: TreeNode = c.children[0]!;
      only.name = `${c.name}/${only.name}`;
      only.parent = n.id;
      c = only;
    }
    n.children[i] = c;
    mergeChains(c);
  }
}

/** Fills totals bottom-up, fixes depths and sorts children (largest first, then by name). */
function finish(n: TreeNode, depth: number) {
  n.depth = depth;
  if (n.kind === "file") {
    n.tone = toneOf(n.counts);
    n.cap = capOf(n.counts);
    return;
  }
  n.counts = emptyCounts();
  n.weight = 0;
  n.bytes = 0;
  n.files = 0;
  n.filesWithFindings = 0;
  n.value = 0;
  for (const c of n.children) {
    c.parent = n.id;
    finish(c, depth + 1);
    addCounts(n.counts, c.counts);
    n.weight += c.weight;
    n.bytes += c.bytes;
    n.files += c.files;
    n.filesWithFindings += c.filesWithFindings;
    n.value += c.value;
  }
  n.tone = toneOf(n.counts);
  n.cap = capOf(n.counts);
  n.children.sort((a, b) => b.value - a.value || a.name.localeCompare(b.name));
}

/** Indexes every node by id. */
export function indexTree(root: TreeNode): Map<string, TreeNode> {
  const m = new Map<string, TreeNode>();
  const walk = (n: TreeNode) => {
    m.set(n.id, n);
    for (const c of n.children) walk(c);
  };
  walk(root);
  return m;
}

/** Number of leaf blocks if every folder deeper than `depth` is drawn as one block. */
function blocksAt(n: TreeNode, depth: number): number {
  if (n.kind === "file" || (n.depth >= depth && n.depth > 0)) return 1;
  let s = 0;
  for (const c of n.children) s += blocksAt(c, depth);
  return s;
}

/** The deepest folder level that keeps the drawn blocks within `max`, or Infinity if all fit. */
export function detailDepth(root: TreeNode, max = MAX_BLOCKS): number {
  if (root.files <= max) return Infinity;
  let depth = 1;
  // Folders can be at most as deep as the deepest file; stop when the next level is too many.
  while (blocksAt(root, depth + 1) <= max && depth < 64) depth++;
  return depth;
}

/**
 * Lays the tree out in a `width` × `height` box: folders are frames with a 2px gutter and, when
 * there is room, a 14px band for their name; files are blocks. Folders below the detail depth
 * are drawn as one block.
 */
export function layoutTree(root: TreeNode, width: number, height: number, maxBlocks = MAX_BLOCKS): ComputedMap {
  const items: LayoutItem[] = [];
  const cutoff = detailDepth(root, maxBlocks);
  let blocks = 0;
  const place = (n: TreeNode, r: Rect) => {
    const isLeaf = n.kind === "file" || (n.depth >= cutoff && n.depth > 0);
    if (isLeaf) {
      if (n.kind === "dir") n.aggregated = true;
      items.push({ id: n.id, x: r.x, y: r.y, w: r.w, h: r.h, depth: n.depth, leaf: true, band: false });
      blocks++;
      return;
    }
    let inner = r;
    let band = false;
    if (n.depth > 0) {
      band = r.h > BAND + 3 * GUTTER + 6 && r.w > 28;
      inner = { x: r.x + GUTTER, y: r.y + GUTTER + (band ? BAND : 0), w: Math.max(0, r.w - 2 * GUTTER), h: Math.max(0, r.h - 2 * GUTTER - (band ? BAND : 0)) };
      items.push({ id: n.id, x: r.x, y: r.y, w: r.w, h: r.h, depth: n.depth, leaf: false, band });
    }
    if (inner.w <= 0 || inner.h <= 0) return;
    for (const p of squarify(n.children, (c) => c.value, inner)) place(p.item, p.rect);
  };
  if (root.value > 0) place(root, { x: 0, y: 0, w: width, h: height });
  return { root, items, blocks, aggregated: Number.isFinite(cutoff), width, height };
}

/** Builds and lays out in one step (what the worker runs). */
export function computeMap(files: readonly CodeMapFile[], opts: BuildOptions, width: number, height: number, maxBlocks = MAX_BLOCKS): ComputedMap {
  return layoutTree(buildTree(files, opts), width, height, maxBlocks);
}

/** Ids of a node and every folder above it, root first. */
export function ancestors(index: Map<string, TreeNode>, id: string): string[] {
  const out: string[] = [];
  let cur = index.get(id);
  while (cur) {
    out.unshift(cur.id);
    cur = cur.parent === null ? undefined : index.get(cur.parent);
  }
  return out;
}

/** The drawn block that holds a file: the file itself, or its aggregated folder. */
export function blockFor(index: Map<string, TreeNode>, drawn: Set<string>, id: string): string | undefined {
  let cur = index.get(id);
  while (cur) {
    if (drawn.has(cur.id)) return cur.id;
    cur = cur.parent === null ? undefined : index.get(cur.parent);
  }
  return undefined;
}
