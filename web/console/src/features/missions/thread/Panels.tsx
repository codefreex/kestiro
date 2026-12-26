import * as React from "react";
import { useNavigate } from "react-router";
import { Badge, Button, ConfirmDialog, CopyButton, EmptyState, Kbd, cn, useToast } from "@kestiro/ui";
import { CircleAlert, FileDiff, GitFork, History, ListChecks, ShieldAlert } from "lucide-react";
import { describeError, useDecideApproval } from "../../../api";
import { absoluteTime } from "../../../lib/format";
import { plural, proofWords } from "../../../lib/words";
import { useForkThread } from "../api/hooks";
import type { MissionDetail, MissionTurn, ToolCall } from "../api/types";
import { duration } from "../components/ToolCallCard";
import type { FixSummary } from "../../../api";
import { splitFindings } from "./savedFindings";
import { findingTitle } from "../../../lib/findingTitle";


/* ------------------------------------------------------------------------------ review queue */

type QueueItem =
  | { kind: "approval"; key: string; call: ToolCall }
  | { kind: "finding"; key: string; id: string; title: string; label: MissionDetail["findings"][number]["label"] }
  | { kind: "change"; key: string; fix: FixSummary };

/**
 * Everything in this thread that waits for a person, in one queue. Single keys act on the focused
 * item: j and k move, y approves and n denies an approval, o or Enter opens. Approvals not decided
 * in time are denied by Guard.
 */
export function ReviewQueue({
  detail,
  calls,
  fixes,
  onOpenFinding,
  onOpenChanges,
  onNeedsReason,
}: {
  detail: MissionDetail;
  calls: ToolCall[];
  fixes: FixSummary[];
  onOpenFinding: (id: string) => void;
  onOpenChanges: () => void;
  /** Production approvals need a typed reason: take the person to the approval card. */
  onNeedsReason?: (approvalId: string) => void;
}) {
  const production = (detail.scope.environment ?? "production") === "production";
  const toast = useToast();
  const decide = useDecideApproval();
  const [at, setAt] = React.useState(0);
  const listRef = React.useRef<HTMLUListElement>(null);
  // Only findings this thread saved wait for review here; ones it only looked up are not new.
  const { saved } = splitFindings(detail.findings);
  const items: QueueItem[] = [
    ...calls.filter((c) => c.state === "waiting_for_approval" && c.approval_id).map((c) => ({ kind: "approval" as const, key: `a:${c.id}`, call: c })),
    ...fixes.filter((f) => f.status === "ready" && !f.pr).map((f) => ({ kind: "change" as const, key: `c:${f.id}`, fix: f })),
    ...saved
      .filter((f) => !f.status || f.status === "open")
      .map((f) => ({ kind: "finding" as const, key: `f:${f.id}`, id: f.id, title: findingTitle(f.title), label: f.label })),
  ];
  const cur = Math.min(at, Math.max(0, items.length - 1));

  const act = async (item: QueueItem | undefined, key: string) => {
    if (!item) return;
    if (item.kind === "approval" && key === "y" && production) {
      toast.show({ title: "Give a reason to approve", description: "Approvals in production need a reason. Type it in the approval card." });
      onNeedsReason?.(item.call.approval_id!);
      return;
    }
    if (item.kind === "approval" && (key === "y" || key === "n")) {
      try {
        await decide.mutateAsync({ id: item.call.approval_id!, decision: key === "y" ? "approve" : "deny" });
        toast.show({ tone: key === "y" ? "success" : undefined, title: key === "y" ? "Approved" : "Denied", description: item.call.summary });
      } catch (e) {
        const d = describeError(e);
        toast.show({ tone: "error", title: d.title, description: d.detail });
      }
      return;
    }
    if (key === "o" || key === "Enter") {
      if (item.kind === "finding") onOpenFinding(item.id);
      else if (item.kind === "change") onOpenChanges();
    }
  };
  const focus = (i: number) => {
    setAt(i);
    requestAnimationFrame(() => listRef.current?.querySelectorAll<HTMLElement>("[data-queue-item]")[i]?.focus());
  };

  if (!items.length)
    return <EmptyState icon={<ListChecks />} title="Nothing waits for you" description="Approvals this thread asks for, fixes ready to review and findings it saved show up here." />;
  return (
    <div className="flex flex-col gap-2">
      <p className="flex flex-wrap items-center gap-1 text-label text-text-3">
        <Kbd>j</Kbd>
        <Kbd>k</Kbd> move
        {items.some((i) => i.kind === "approval") ? (
          <>
            {" · "}
            <Kbd>y</Kbd> {production ? "approve (with a reason)" : "approve"} · <Kbd>n</Kbd> deny
          </>
        ) : null}{" "}
        · <Kbd>o</Kbd> open
      </p>
      <ul
        ref={listRef}
        aria-label="Waiting for you"
        className="flex flex-col gap-1"
        onKeyDown={(e) => {
          // A held key never acts twice.
          if (e.altKey || e.ctrlKey || e.metaKey || e.repeat) return;
          if (!(e.target as HTMLElement).hasAttribute("data-queue-item")) return;
          if (e.key === "j" || e.key === "ArrowDown") {
            e.preventDefault();
            focus(Math.min(items.length - 1, cur + 1));
          } else if (e.key === "k" || e.key === "ArrowUp") {
            e.preventDefault();
            focus(Math.max(0, cur - 1));
          } else if (["y", "n", "o", "Enter"].includes(e.key)) {
            e.preventDefault();
            void act(items[cur], e.key);
          }
        }}
      >
        {items.map((it, i) => (
          <li key={it.key}>
            <div
              role="group"
              tabIndex={i === cur ? 0 : -1}
              data-queue-item=""
              onFocus={() => setAt(i)}
              aria-label={
                it.kind === "approval"
                  ? `Approval: ${it.call.summary ?? it.call.tool}. Press y to approve or n to deny.`
                  : it.kind === "change"
                    ? `Fix ready to review: ${it.fix.finding_title ?? it.fix.finding_id}. Press o to open.`
                    : `Finding ${it.id}: ${it.title}, ${proofWords[it.label].label}. Press o to open.`
              }
              className={cn("flex items-start gap-2 rounded-control border border-border-1 bg-[var(--ws-surface-2)] p-2 outline-none focus-visible:border-border-3 focus-visible:bg-selected", i === cur && "border-border-2")}
            >
              {it.kind === "approval" ? <CircleAlert aria-hidden className="mt-0.5 size-4 shrink-0 text-medium" /> : it.kind === "change" ? <FileDiff aria-hidden className="mt-0.5 size-4 shrink-0 text-link" /> : <ShieldAlert aria-hidden className="mt-0.5 size-4 shrink-0 text-text-2" />}
              <div className="flex min-w-0 flex-1 flex-col gap-1">
                <span className="text-body-sm text-text">{it.kind === "approval" ? (it.call.summary ?? it.call.tool) : it.kind === "change" ? (it.fix.finding_title ?? `Fix for ${it.fix.finding_id}`) : it.title}</span>
                <span className="text-label text-text-3">
                  {it.kind === "approval"
                    ? `Approval${it.call.approval_expires_at ? `, denied at ${absoluteTime(it.call.approval_expires_at)} if nobody answers` : ""}`
                    : it.kind === "change"
                      ? "Fix ready to review"
                      : `${it.id} · ${proofWords[it.label].label}`}
                </span>
                <div className="flex gap-1.5">
                  {it.kind === "approval" ? (
                    <>
                      <Button size="sm" variant="secondary" aria-label={`${production ? "Approve with a reason" : "Approve"}: ${it.call.summary ?? it.call.tool}`} onClick={() => void act(it, "y")}>
                        {production ? "Approve with a reason" : "Approve"}
                      </Button>
                      <Button size="sm" variant="ghost" aria-label={`Deny: ${it.call.summary ?? it.call.tool}`} onClick={() => void act(it, "n")}>
                        Deny
                      </Button>
                    </>
                  ) : (
                    <Button size="sm" variant="ghost" aria-label={`Open ${it.kind === "finding" ? it.id : (it.fix.finding_title ?? it.fix.finding_id)}`} onClick={() => void act(it, "o")}>
                      Open
                    </Button>
                  )}
                </div>
              </div>
            </div>
          </li>
        ))}
      </ul>
    </div>
  );
}

/* -------------------------------------------------------------------------------- checkpoints */

/** Each answer is a checkpoint. Forking starts a new thread from that point with your earlier messages. */
export function Checkpoints({ detail, active }: { detail: MissionDetail; active: boolean }) {
  const navigate = useNavigate();
  const toast = useToast();
  const fork = useForkThread(detail.id);
  const [pick, setPick] = React.useState<MissionTurn | null>(null);
  const points = detail.turns.filter((t) => t.role === "kestiro" && t.state !== "streaming");
  if (!points.length) return <EmptyState icon={<History />} title="No checkpoints yet" description="Each finished answer becomes a point you can start again from." />;
  const go = async () => {
    if (!pick) return;
    try {
      const m = await fork.mutateAsync(pick.no);
      navigate(`/threads/${encodeURIComponent(m.id)}`);
    } catch (e) {
      const d = describeError(e);
      toast.show({ tone: "error", title: "Could not start from this point", description: d.detail ?? d.title });
    }
  };
  return (
    <div className="flex flex-col gap-2">
      <p className="text-label text-text-3">Pick a checkpoint. The new thread gets your messages up to it; this thread stays as it is.</p>
      <ol className="flex flex-col">
        {points.map((t, i) => {
          const asked = [...detail.turns].reverse().find((x) => x.role === "person" && x.no < t.no);
          return (
            <li key={t.no} className="relative flex gap-3 pb-3 pl-1">
              <span aria-hidden className="relative mt-1 flex flex-col items-center">
                <span className="size-2 rounded-pill bg-link" />
                {i < points.length - 1 ? <span className="absolute top-3 h-full w-px bg-border-2" /> : null}
              </span>
              <div className="flex min-w-0 flex-1 flex-col gap-0.5">
                <span className="truncate text-body-sm text-text">{asked?.text ?? `Answer ${t.no}`}</span>
                <span className="text-label text-text-3">{`${absoluteTime(t.finished_at ?? t.created_at)}${t.usd ? ` · $${t.usd.toFixed(2)}` : ""}`}</span>
                <div>
                  <Button size="sm" variant="ghost" icon={<GitFork />} disabled={active && i === points.length - 1} onClick={() => setPick(t)}>
                    Start a new thread from here
                  </Button>
                </div>
              </div>
            </li>
          );
        })}
      </ol>
      <ConfirmDialog
        open={!!pick}
        onOpenChange={(o) => !o && setPick(null)}
        title="Start a new thread from this checkpoint?"
        description="It keeps the project, where it runs, the model and the automation level. Kestiro's earlier answers are not carried over, only your messages and the IDs of findings saved so far. Changes made after this point stay on their branches."
        confirmLabel="Start a new thread from here"
        onConfirm={go}
      />
    </div>
  );
}

/* ------------------------------------------------------------------------------- change list */

const changingTools = new Set(["propose_fix", "scan", "verify"]);

function findingOf(c: ToolCall): string | undefined {
  const v = c.args?.id;
  return typeof v === "string" ? v : undefined;
}

/**
 * The change list: every call in this thread that changed something, in order, with what depends on
 * it. Undoing a change also affects the later ones that build on it, so they are named before you act.
 */
export function ChangeLedger({ calls }: { calls: ToolCall[] }) {
  const changes = calls.filter((c) => changingTools.has(c.tool) && c.state === "done");
  if (!changes.length) return <EmptyState icon={<History />} title="Nothing changed yet" description="Branches with fixes, scans that saved findings and reproductions are listed here in order." />;
  return (
    <ol className="flex flex-col gap-2" aria-label="Changes in order">
      {changes.map((c, i) => {
        const fid = findingOf(c);
        const later = changes.slice(i + 1).filter((x) => (fid && findingOf(x) === fid) || (c.tool === "scan" && x.tool !== "scan"));
        const branch = c.tool === "propose_fix" ? /kestiro\/[\w./-]*[\w-]/.exec(c.output ?? "")?.[0] : undefined;
        const undo =
          c.tool === "propose_fix"
            ? branch
              ? `git branch -D ${branch}`
              : "Delete the new local branch."
            : c.tool === "scan"
              ? "Findings it saved stay; review them in Findings."
              : "A reproduction changes no code. Its result stays in the finding's history.";
        return (
          <li key={c.id} className="rounded-control border border-border-1 bg-[var(--ws-surface-2)] p-2">
            <div className="flex items-center gap-2">
              <span className="font-mono text-[11px] text-text-3">{i + 1}</span>
              <span className="min-w-0 flex-1 truncate text-body-sm text-text">{c.summary ?? c.tool}</span>
              <span className="font-mono text-[11px] text-text-3">{duration(c.duration_ms)}</span>
            </div>
            {branch ? <p className="mt-1 font-mono text-[11px] text-text-2">{branch}</p> : null}
            <div className="mt-1.5 flex items-center gap-2 text-label text-text-2">
              <span className="min-w-0 flex-1">
                <span className="text-text-3">Undo: </span>
                {c.tool === "propose_fix" && branch ? <code className="font-mono text-[11px]">{undo}</code> : undo}
              </span>
              {c.tool === "propose_fix" && branch ? <CopyButton text={undo} label="Copy the undo command" /> : null}
            </div>
            {later.length ? (
              <p className="mt-1 flex flex-wrap items-center gap-1 text-label text-medium">
                <Badge tone="medium">{`Also affects ${plural(later.length, "later change")}`}</Badge>
                {later.map((x) => x.summary ?? x.tool).join(", ")}
              </p>
            ) : null}
          </li>
        );
      })}
    </ol>
  );
}
