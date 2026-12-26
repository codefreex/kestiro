import type { Status as PillStatus } from "@kestiro/ui";
import type { FixOrigin, FixStatus, FixSummary, MergeKind } from "../../api";
import { fixStatusWords } from "../../lib/words";

/** Which status dot a fix status uses (the words come from lib/words.ts). */
export const fixPill: Record<FixStatus, PillStatus> = {
  queued: "idle",
  generating: "running",
  testing: "running",
  ready: "live",
  waiting_for_approval: "waiting",
  pr_opened: "live",
  merged: "done",
  closed: "stopped",
  undone: "stopped",
  failed: "failed",
  cancelled: "stopped",
};

/** The status in words. A host's own word is used for a request that is open: GitLab has merge requests. */
export function fixStatusText(f: Pick<FixSummary, "status" | "pr">): string {
  return f.status === "pr_opened" && f.pr?.request_name ? `${capital(f.pr.request_name)} open` : fixStatusWords[f.status];
}

export function capital(s: string): string {
  return s.charAt(0).toUpperCase() + s.slice(1);
}

/** Who asked for a fix, when that was not a person on this page. */
export const originWords: Record<FixOrigin, string> = {
  person: "Asked for by a person",
  advisory: "Started by a new advisory",
  package_watch: "Started by the package watch",
  schedule: "Started by a scheduled job",
  thread: "Started in a thread",
};

export const mergeKindWords: Record<MergeKind, { label: string; description: string }> = {
  patch_upgrades: { label: "Small package upgrades", description: "Only the last number of the version changes." },
  upgrades: { label: "All package upgrades", description: "Any version without a known breaking change. In a lab only." },
  settings: { label: "Settings files", description: "Cloud, container and pipeline settings. In a lab only." },
  code: { label: "Code", description: "Changes to your own code. In a lab only." },
};

export const ACTIVE_FIX: FixStatus[] = ["queued", "generating", "testing"];

/**
 * Splits a multi-file unified diff (git format) into one diff per file, because DiffViewer shows
 * one file at a time.
 */
export function splitDiff(diff: string): string[] {
  const text = diff.replace(/\r\n/g, "\n");
  if (!text.trim()) return [];
  const parts = text.split(/^(?=diff --git )/m).filter((p) => p.trim() !== "");
  if (parts.length > 1 || text.startsWith("diff --git ")) return parts;
  // No git headers: split on "--- " lines that start a new file.
  const byHeader = text.split(/^(?=--- .*\n\+\+\+ )/m).filter((p) => p.trim() !== "");
  return byHeader.length ? byHeader : [text];
}
