import * as React from "react";
import { cn } from "@kestiro/ui";
import { ChevronRight, FileCode2, Folder, FolderOpen } from "lucide-react";
import { count } from "../../lib/format";
import { totalOf, type SizeBy, type TreeNode } from "./buildTree";
import { bytesWords, countsSentence } from "./describe";
import { ToneMark } from "./ToneMark";

export interface TreeViewProps {
  root: TreeNode;
  index: Map<string, TreeNode>;
  selectedId: string | null;
  onSelect: (id: string) => void;
  /** Enter on an item: show its findings. */
  onOpen?: (id: string) => void;
  sizeBy: SizeBy;
  label?: string;
  className?: string;
}

/** What a screen reader hears after the visible name and count: " open findings: 2 critical · 1 confirmed". */
function rowTail(n: TreeNode): string {
  const total = totalOf(n.counts);
  const words = total > 0 ? ` ${countsSentence(n.counts).replace(/^[\d,]+ /, "")}` : ", no open findings";
  return `${words}${n.file?.missing ? ", no longer in the project folder" : ""}`;
}

/** Visible items in order, given which folders are open. */
function visible(root: TreeNode, open: Set<string>): TreeNode[] {
  const out: TreeNode[] = [];
  const walk = (n: TreeNode) => {
    for (const c of n.children) {
      out.push(c);
      if (c.kind === "dir" && open.has(c.id)) walk(c);
    }
  };
  walk(root);
  return out;
}

function ancestorsOf(index: Map<string, TreeNode>, id: string): string[] {
  const out: string[] = [];
  let cur = index.get(id);
  while (cur && cur.parent !== null) {
    out.push(cur.parent);
    cur = index.get(cur.parent);
  }
  return out;
}

/**
 * The folders and files of the map as a tree (role="tree"): arrow keys move and open or close,
 * Home and End jump, typing a name moves to it, Enter shows the item's findings. Selection is
 * shared with the map both ways.
 */
function TreeViewImpl({ root, index, selectedId, onSelect, onOpen, sizeBy, label = "Files with open findings", className }: TreeViewProps) {
  const [open, setOpen] = React.useState<Set<string>>(() => {
    // Start with the top level open when it is small, so the hot spots are one step away.
    const s = new Set<string>();
    if (root.children.length <= 12) for (const c of root.children) if (c.kind === "dir") s.add(c.id);
    return s;
  });
  const [focusId, setFocusId] = React.useState<string | null>(null);
  const items = React.useRef(new Map<string, HTMLLIElement>());
  const typed = React.useRef({ text: "", at: 0 });

  // Selecting on the map opens the folders above the selection and moves focus there.
  React.useEffect(() => {
    if (!selectedId || !index.has(selectedId)) return;
    const up = ancestorsOf(index, selectedId);
    setOpen((s) => {
      if (up.every((a) => a === "" || s.has(a))) return s;
      const n = new Set(s);
      for (const a of up) if (a) n.add(a);
      return n;
    });
    setFocusId(selectedId);
    requestAnimationFrame(() => items.current.get(selectedId)?.scrollIntoView?.({ block: "nearest" }));
  }, [selectedId, index]);

  const list = React.useMemo(() => visible(root, open), [root, open]);
  const current = focusId && list.some((n) => n.id === focusId) ? focusId : (selectedId && list.some((n) => n.id === selectedId) ? selectedId : list[0]?.id ?? null);

  const focus = (id: string) => {
    setFocusId(id);
    items.current.get(id)?.focus();
  };
  const toggle = (id: string, to?: boolean) =>
    setOpen((s) => {
      const n = new Set(s);
      const want = to ?? !n.has(id);
      if (want) n.add(id);
      else n.delete(id);
      return n;
    });

  const onKeyDown = (e: React.KeyboardEvent, n: TreeNode) => {
    const i = list.findIndex((x) => x.id === n.id);
    switch (e.key) {
      case "ArrowDown":
        if (i < list.length - 1) focus(list[i + 1]!.id);
        break;
      case "ArrowUp":
        if (i > 0) focus(list[i - 1]!.id);
        break;
      case "ArrowRight":
        if (n.kind === "dir") {
          if (!open.has(n.id)) toggle(n.id, true);
          else if (n.children[0]) focus(n.children[0].id);
        }
        break;
      case "ArrowLeft":
        if (n.kind === "dir" && open.has(n.id)) toggle(n.id, false);
        else if (n.parent) focus(n.parent);
        break;
      case "Home":
        if (list[0]) focus(list[0].id);
        break;
      case "End":
        if (list.length) focus(list[list.length - 1]!.id);
        break;
      case "Enter":
        onSelect(n.id);
        onOpen?.(n.id);
        break;
      case " ":
        onSelect(n.id);
        break;
      case "*": {
        // Open every sibling folder (WAI-ARIA tree pattern).
        const parent = n.parent !== null ? index.get(n.parent) : null;
        if (parent) setOpen((s) => new Set([...s, ...parent.children.filter((c) => c.kind === "dir").map((c) => c.id)]));
        break;
      }
      default: {
        if (e.key.length !== 1 || e.ctrlKey || e.metaKey || e.altKey) return;
        const now = Date.now();
        typed.current = { text: (now - typed.current.at < 600 ? typed.current.text : "") + e.key.toLowerCase(), at: now };
        const q = typed.current.text;
        const order = [...list.slice(i + (q.length === 1 ? 1 : 0)), ...list.slice(0, i + (q.length === 1 ? 1 : 0))];
        const hit = order.find((x) => x.name.toLowerCase().startsWith(q));
        if (hit) focus(hit.id);
        break;
      }
    }
    if (["ArrowDown", "ArrowUp", "ArrowRight", "ArrowLeft", "Home", "End", "Enter", " ", "*"].includes(e.key)) e.preventDefault();
  };

  // Flat tree pattern: each item holds only its own row (level, position and size say where it
  // sits), so its name is exactly what the row shows plus the counts in words.
  const renderItem = (n: TreeNode): React.ReactNode => {
    const isDir = n.kind === "dir";
    const isOpen = isDir && open.has(n.id);
    const total = totalOf(n.counts);
    const selected = n.id === selectedId;
    const level = n.depth;
    const siblings = n.parent !== null ? (index.get(n.parent)?.children ?? [n]) : [n];
    return (
      <li
        key={n.id}
        ref={(el) => {
          if (el) items.current.set(n.id, el);
          else items.current.delete(n.id);
        }}
        role="treeitem"
        aria-level={level}
        aria-setsize={siblings.length}
        aria-posinset={siblings.indexOf(n) + 1}
        aria-expanded={isDir ? isOpen : undefined}
        aria-selected={selected}
        tabIndex={n.id === current ? 0 : -1}
        data-node-id={n.id}
        onKeyDown={(e) => {
          if (e.target !== e.currentTarget) return;
          onKeyDown(e, n);
        }}
        onFocus={(e) => {
          if (e.target === e.currentTarget) setFocusId(n.id);
        }}
        onClick={() => {
          focus(n.id);
          onSelect(n.id);
          if (isDir) toggle(n.id);
        }}
        onDoubleClick={() => onOpen?.(n.id)}
        className={cn(
          "flex h-7 cursor-pointer items-center gap-1.5 rounded-control pr-2 text-body-sm outline-none",
          "focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-focus",
          selected ? "bg-selected text-text" : "text-text-2 hover:bg-hover hover:text-text",
        )}
        style={{ paddingLeft: 4 + (level - 1) * 14 }}
      >
        <span aria-hidden className="flex size-4 shrink-0 items-center justify-center text-text-3">
          {isDir ? <ChevronRight className={cn("size-3.5 transition-transform duration-fast", isOpen && "rotate-90")} /> : null}
        </span>
        <span aria-hidden className="shrink-0 text-text-3">
          {isDir ? isOpen ? <FolderOpen className="size-3.5" /> : <Folder className="size-3.5" /> : <FileCode2 className="size-3.5" />}
        </span>
        <span className={cn("min-w-0 flex-1 truncate", !isDir && "font-mono text-[12px]", n.file?.missing && "line-through decoration-text-3")}>
          {isDir ? `${n.name}/` : n.name}
        </span>
        {total > 0 ? (
          <span className="flex shrink-0 items-center gap-1 tabular-nums">
            <ToneMark tone={n.tone} cap={n.cap} />
            <span className="text-label text-text-2">
              <span className="sr-only">, </span>
              {count(total)}
            </span>
          </span>
        ) : sizeBy === "bytes" && !isDir ? (
          <span className="shrink-0 text-label text-text-3 tabular-nums">
            <span className="sr-only">, </span>
            {bytesWords(n.bytes)}
          </span>
        ) : null}
        <span className="sr-only">{rowTail(n)}</span>
      </li>
    );
  };

  return (
    <ul role="tree" aria-label={label} className={cn("flex flex-col py-1", className)}>
      {list.map(renderItem)}
    </ul>
  );
}

/** Memoized: the page re-renders on every status poll; the map and tree only when their data changes. */
export const TreeView = React.memo(TreeViewImpl);
