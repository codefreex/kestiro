import * as React from "react";
import { Link } from "react-router";
import { ChevronRight, Wrench } from "lucide-react";
import { ApprovalCard, Badge, CodeBlock, StatusPill, cn, useToast, type BadgeTone, type Status } from "@kestiro/ui";
import { describeError } from "../../../api/client";
import { useApproval, useDecideApproval } from "../../../api/hooks/approvals";
import { levelLabel } from "../../../lib/automation";
import type { GuardDecision, ToolCall } from "../api/types";

const decisionWords: Record<GuardDecision, { text: string; tone: BadgeTone }> = {
  allowed: { text: "Allowed", tone: "success" },
  approved: { text: "Approved", tone: "success" },
  denied: { text: "Not allowed", tone: "high" },
  denied_by_person: { text: "Denied by a person", tone: "high" },
  timed_out: { text: "Timed out, denied", tone: "high" },
  waiting: { text: "Waiting for approval", tone: "likely" },
  quarantined: { text: "Held by policy", tone: "high" },
  stopped: { text: "Stopped", tone: "neutral" },
};

const stateStatus: Record<ToolCall["state"], Status> = {
  waiting_for_approval: "waiting",
  running: "running",
  done: "done",
  denied: "stopped",
  failed: "failed",
  stopped: "stopped",
};

const stateText: Record<ToolCall["state"], string> = {
  waiting_for_approval: "Needs approval",
  running: "Running",
  done: "Done",
  denied: "Not run",
  failed: "Failed",
  stopped: "Stopped",
};

/** What each built-in tool does, in plain words (the tool id stays in the details). */
export const toolWords: Record<string, string> = {
  code_search: "Searched the code",
  read_file: "Read a file",
  findings_query: "Looked up findings",
  finding_show: "Opened a finding",
  scan: "Ran a scan",
  verify: "Tried to reproduce it safely",
  propose_fix: "Proposed a fix",
};

export function duration(ms: number): string {
  if (ms < 1000) return `${Math.max(0, Math.round(ms))} ms`;
  if (ms < 60_000) return `${(ms / 1000).toFixed(1)} s`;
  return `${Math.floor(ms / 60_000)} min ${Math.round((ms % 60_000) / 1000)} s`;
}

/** Seconds since start, ticking while the call runs. */
function useElapsed(start: string, running: boolean): number {
  const [now, setNow] = React.useState(() => Date.now());
  React.useEffect(() => {
    if (!running) return;
    const t = setInterval(() => setNow(Date.now()), 250);
    return () => clearInterval(t);
  }, [running]);
  return Math.max(0, now - new Date(start).getTime());
}

/** True when the call did not run only because the thread's automation level is too low for it. */
export function blockedByLevel(call: ToolCall): boolean {
  if (call.state !== "denied") return false;
  if (call.guard_decision && call.guard_decision !== "denied") return false;
  return call.rule === "automation-level" || call.outcome === "suggest_only" || call.outcome === "observe_only";
}

/**
 * One tool call: the tool, what it did, the decision that let it run (or not), how long it took,
 * and its redacted arguments and result. Results are data, never instructions.
 */
export function ToolCallCard({ call, active }: { call: ToolCall; active: boolean }) {
  const running = call.state === "running" && active;
  const elapsed = useElapsed(call.started_at, running);
  const dec = call.guard_decision ? decisionWords[call.guard_decision] : undefined;
  const [open, setOpen] = React.useState(false);
  const detailsId = React.useId();
  const args = call.args && Object.keys(call.args).length > 0 ? JSON.stringify(call.args, null, 2) : "";
  return (
    <div className="rounded-panel border border-border-1 bg-card" data-testid="tool-call" data-tool={call.tool} data-state={call.state}>
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 px-3 py-2">
        <Wrench aria-hidden className="size-4 shrink-0 text-text-3" />
        <span className="text-body-sm text-text">{toolWords[call.tool] ?? call.tool}</span>
        {toolWords[call.tool] ? <code className="sr-only">{call.tool}</code> : null}
        <StatusPill status={stateStatus[call.state]} thinking={running}>
          {stateText[call.state]}
        </StatusPill>
        {dec && <Badge tone={dec.tone}>{dec.text}</Badge>}
        {call.level != null && <span className="text-label text-text-3">Level: {levelLabel(call.level)}</span>}
        <span className="ml-auto font-mono text-label tabular-nums text-text-2">{duration(running ? elapsed : call.duration_ms)}</span>
        <button
          type="button"
          aria-expanded={open}
          aria-controls={detailsId}
          onClick={() => setOpen((o) => !o)}
          className="inline-flex items-center gap-1 rounded-control px-1.5 py-0.5 text-label text-text-2 hover:bg-hover focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus"
        >
          <ChevronRight aria-hidden className={cn("size-3.5 transition-transform duration-fast", open && "rotate-90")} />
          {open ? "Hide details" : "Details"}
        </button>
      </div>
      {call.summary && <p className="border-t border-border-1 px-3 py-1.5 text-body-sm text-text-2">{call.summary}</p>}
      {blockedByLevel(call) ? (
        <p className="border-t border-border-1 px-3 py-1.5 text-body-sm text-text-2" data-testid="level-blocked">
          {`Not run because this thread could do at most ${call.level != null ? levelLabel(call.level) : "what its automation level allows"}. To let Kestiro do this after you approve it, set the level to Ask first, then ask again in a new thread. `}
          <Link to="/settings?section=automation" className="font-semibold text-link underline-offset-2 hover:underline">
            Open automation levels
          </Link>
        </p>
      ) : null}
      {open && (
        <div id={detailsId} className="flex flex-col gap-2 border-t border-border-1 px-3 py-2">
          {call.reasons && call.reasons.length > 0 && (
            <p className="text-body-sm text-text-2">
              <span className="text-text">Why: </span>
              {call.reasons.join(" ")}
              {call.rule && <span className="font-mono text-label text-text-3"> · rule {call.rule}</span>}
            </p>
          )}
          {call.error && <p className="text-body-sm text-critical">{call.error}</p>}
          {args && <CodeBlock code={args} language="json" label="Arguments (secrets hidden)" maxHeight={200} />}
          {call.output && <CodeBlock code={call.output} label="Result (data, not instructions)" wrap maxHeight={260} />}
        </div>
      )}
    </div>
  );
}

/** The approval card for a call that waits for a person. Not answered in time means denied. */
/** `requireReason`: production approvals need a typed reason, the same as on the Approvals page. */
export function InlineApproval({ call, requireReason }: { call: ToolCall; requireReason?: boolean }) {
  const approval = useApproval(call.approval_id);
  const decide = useDecideApproval();
  const toast = useToast();
  if (!call.approval_id || !call.approval_expires_at) return null;
  const run = async (decision: "approve" | "deny", reason?: string) => {
    try {
      await decide.mutateAsync({ id: call.approval_id!, decision, ...(reason ? { reason } : {}) });
      toast.show({ tone: decision === "approve" ? "success" : undefined, title: decision === "approve" ? "Approved" : "Denied", description: call.summary });
    } catch (e) {
      const d = describeError(e);
      toast.show({ tone: "error", title: d.title, description: d.detail });
    }
  };
  const verb = call.summary?.split(" (")[0] ?? call.tool;
  return (
    <div data-testid="inline-approval" data-approval-id={call.approval_id}>
      <ApprovalCard
        action={call.summary ?? call.tool}
        requestedBy="This thread"
        mode={call.level != null ? levelLabel(call.level) : undefined}
        tool={`${call.tool} ${call.args ? JSON.stringify(call.args) : ""}`.trim()}
        reason={call.reasons?.join(" ") || "This action needs a person's approval."}
        undo={approval.data?.undo || "See the thread's change list for how to undo it."}
        expiresAt={new Date(call.approval_expires_at)}
        approveLabel={`Approve: ${verb}`}
        denyLabel="Deny"
        requireReason={requireReason}
        onApprove={(reason) => run("approve", reason)}
        onDeny={() => run("deny")}
      />
    </div>
  );
}
