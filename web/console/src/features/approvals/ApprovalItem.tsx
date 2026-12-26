import * as React from "react";
import { Link, useNavigate } from "react-router";
import { ApprovalCard, Banner, useCountdown, useToast, type ApprovalState as CardState } from "@kestiro/ui";
import { useQueryClient } from "@tanstack/react-query";
import { describeError, isApiError, qk, useDecideApproval, type Approval } from "../../api";
import { environmentLabels, levelLabel } from "../../lib/automation";
import { sound } from "../../lib/sound";
import { ReasonDialog } from "../protect/parts";
import { actorName, approvalKindVerb, approvalStateWords, subjectHref } from "../protect/words";

/** The exact call, compact, for the card's mono line. Arguments arrive already redacted. */
export function toolLine(a: Approval): string | undefined {
  const t = a.tool_call;
  if (!t?.tool) return undefined;
  const args = t.args_redacted ? JSON.stringify(t.args_redacted) : "";
  const line = `${t.tool}(${args})`;
  return line.length > 320 ? `${line.slice(0, 317)}...` : line;
}

/** Everything the title leaves out, so nobody approves text they did not see. */
function WholeAction({ a }: { a: Approval }) {
  return (
    <details className="mt-1.5">
      <summary className="w-fit cursor-pointer rounded-control font-medium text-link focus-visible:outline-2 focus-visible:outline-focus">Show all of it</summary>
      {a.not_shown ? <span className="mt-1 block text-text-2">The title leaves out {a.not_shown}.</span> : null}
      <pre tabIndex={0} aria-label="The whole action" className="mt-1.5 max-h-72 overflow-auto rounded-control border border-border-1 bg-canvas p-2.5 font-mono text-[12px] whitespace-pre-wrap [overflow-wrap:anywhere] text-text">
        {a.whole_action}
      </pre>
    </details>
  );
}

/**
 * One approval as an ApprovalCard, wired to POST /approvals/{id}/decide. The card shows the
 * server's state; the countdown flips it to "Denied on timeout" when the time runs out (the server
 * denies on its own; this only updates the view and refetches).
 */
export function ApprovalItem({ approval: a }: { approval: Approval }) {
  const decide = useDecideApproval();
  const toast = useToast();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const [denyOpen, setDenyOpen] = React.useState(false);
  const left = useCountdown(a.state === "pending" ? new Date(a.expires_at) : undefined);
  const verb = approvalKindVerb[a.kind];

  if (a.state === "cancelled") {
    return (
      <Banner tone="info" title={a.title}>
        Withdrawn before anyone decided{a.reason ? `: ${a.reason}` : "."}
      </Banner>
    );
  }

  const state: CardState = a.state === "pending" && left === 0 ? "expired" : a.state;
  const production = a.environment === "production";
  const mode = [a.environment ? environmentLabels[a.environment] : null, a.level !== undefined ? levelLabel(a.level) : null].filter(Boolean).join(" · ");
  const sessionHref = a.subject?.type === "guard_session" ? subjectHref(a.subject) : undefined;

  /** 409 = someone else decided or it expired: say so, refetch, and do not show it as a network error. */
  const handleError = (e: unknown) => {
    if (isApiError(e) && e.kind !== "unreachable" && e.kind !== "timeout") {
      const d = describeError(e);
      toast.show({ tone: "error", title: e.kind === "conflict" ? "Already decided" : d.title, description: d.detail ?? "The approval shows its current state now." });
      return;
    }
    throw e;
  };

  return (
    <>
      <ApprovalCard
        action={a.title}
        requestedBy={
          <>
            {actorName(a.requested_by)}
            {a.subject && a.subject.type !== "guard_session" ? (
              <>
                {" · "}
                {subjectHref(a.subject) ? (
                  <Link to={subjectHref(a.subject)!} className="text-link underline-offset-2 hover:underline">
                    {a.subject.label}
                  </Link>
                ) : (
                  a.subject.label
                )}
              </>
            ) : null}
          </>
        }
        mode={mode || undefined}
        tool={toolLine(a)}
        reason={
          <>
            {a.policy_rule_id ? (
              <>
                Policy rule <span className="font-mono text-[12px]">{a.policy_rule_id}</span>
                {a.summary ? `. ${a.summary}` : ""}
              </>
            ) : (
              (a.summary ?? "It is above the automation level allowed here, so a person decides.")
            )}
            {a.whole_action && a.state === "pending" ? <WholeAction a={a} /> : null}
          </>
        }
        undo={a.undo}
        expiresAt={new Date(a.expires_at)}
        onTimeout={a.on_timeout}
        approveLabel={`Approve ${verb}`}
        denyLabel={`Deny ${verb}`}
        requireReason={production && a.state === "pending"}
        state={state}
        onExpire={() => {
          void qc.invalidateQueries({ queryKey: qk.approvals.all() });
          void qc.invalidateQueries({ queryKey: qk.status() });
        }}
        onViewSession={sessionHref ? () => navigate(sessionHref) : undefined}
        onApprove={async (reason) => {
          try {
            await decide.mutateAsync({ id: a.id, decision: "approve", reason });
            sound.play("approved", a.id);
            toast.show({ tone: "success", title: `Approved ${verb}`, description: a.title });
          } catch (e) {
            handleError(e);
          }
        }}
        onDeny={() => setDenyOpen(true)}
      />
      <ReasonDialog
        open={denyOpen}
        onOpenChange={setDenyOpen}
        title={`Deny ${verb}?`}
        description={`${a.title}. The agent is told a person said no.`}
        label="Reason"
        hint="Shown to whoever asked and written to the audit log."
        optional
        tone="danger"
        confirmLabel={`Deny ${verb}`}
        confirmingLabel="Denying…"
        onConfirm={async (reason) => {
          await decide.mutateAsync({ id: a.id, decision: "deny", reason: reason || undefined });
          sound.play("blocked", a.id);
          toast.show({ title: `Denied ${verb}`, description: a.title });
        }}
      />
    </>
  );
}

/** A decided approval as one row (history). */
export function DecidedRow({ approval: a }: { approval: Approval }) {
  const href = subjectHref({ type: "approval", id: a.id, label: a.title })!;
  return (
    <li className="flex flex-col gap-0.5 border-b border-border-1 py-2.5 last:border-b-0">
      <Link to={href} className="text-body-sm font-medium text-text underline-offset-2 hover:underline">
        {a.title}
      </Link>
      <p className="text-label font-normal text-text-2">
        {approvalStateWords[a.state]}
        {a.decided_by ? ` by ${actorName(a.decided_by)}` : ""}
        {a.decided_at ? ` · ${new Date(a.decided_at).toLocaleString("en-GB", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" })}` : ""}
        {a.reason ? ` · “${a.reason}”` : ""}
      </p>
    </li>
  );
}
