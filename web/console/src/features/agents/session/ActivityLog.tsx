import { Link } from "react-router";
import type { GuardCall } from "../../../api";
import { decisionWords } from "../../protect/words";

export function activityLine(c: GuardCall): string {
  const decision = decisionWords[c.decision]?.label ?? c.decision;
  return `${decision}: the agent called ${c.tool}`;
}

export function ActivityLog({ calls }: { calls: GuardCall[] }) {
  return (
    <ol aria-label="Activity" className="flex flex-col gap-3">
      {calls.map((c) => (
        <li key={c.seq} className="rounded-panel border border-border-1 p-3">
          <p className="text-body-sm text-text">{activityLine(c)}</p>
          {c.reason ? <p className="text-label text-text-2">{c.reason}</p> : null}
          {c.decision === "waiting" && c.approval_id ? (
            <p className="mt-1 text-body-sm">
              Waiting for a person.{" "}
              <Link to={`/approvals/${encodeURIComponent(c.approval_id)}`} className="text-link underline-offset-2 hover:underline">
                Open the approval
              </Link>
            </p>
          ) : null}
        </li>
      ))}
    </ol>
  );
}
