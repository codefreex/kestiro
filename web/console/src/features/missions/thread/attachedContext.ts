import type { ThreadContextItem } from "../api/types";

/** Starts the block the server adds to a message for what the person attached (h_thread_context.go). */
export const ATTACHED_MARKER = "Attached context:";

export interface AttachedItem {
  kind: ThreadContextItem["kind"];
  label: string;
}

const prefixes: [string, AttachedItem["kind"]][] = [
  ["- File: ", "file"],
  ["- Finding: ", "finding"],
  ["- Skill: ", "skill"],
];

/**
 * Splits a person's message into what they wrote and the items the server listed after
 * "Attached context:". The skill instructions that follow the list are for the thread, not shown.
 * A message without a well-formed block comes back whole.
 */
export function splitAttached(text: string): { text: string; items: AttachedItem[] } {
  const at = text.lastIndexOf(`\n\n${ATTACHED_MARKER}\n`);
  if (at < 0) return { text, items: [] };
  const items: AttachedItem[] = [];
  for (const line of text.slice(at + ATTACHED_MARKER.length + 3).split("\n")) {
    if (!line.trim()) break;
    const hit = prefixes.find(([p]) => line.startsWith(p));
    if (!hit) return { text, items: [] };
    let label = line.slice(hit[0].length).trim();
    // "Name (id)" for skills: the name is enough on a chip.
    if (hit[1] === "skill") label = label.replace(/\s\([^()]+\)$/, "");
    items.push({ kind: hit[1], label });
  }
  return items.length ? { text: text.slice(0, at), items } : { text, items: [] };
}
