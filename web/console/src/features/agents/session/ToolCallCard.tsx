import { Link } from "react-router";
import { Badge } from "@kestiro/ui";
import type { GuardCall } from "../../../api";
import { DecisionBadge } from "../../protect/words";
import { JsonView } from "./JsonView";

export function ToolCallCard({ call: c, selected, onSelect }: { call: GuardCall; selected?: boolean; onSelect?: () => void }) {
  return (
    <article
      className={`flex flex-col gap-2 rounded-panel border p-3 ${selected ? "border-primary" : "border-border-1"}`}
      aria-current={selected ? "true" : undefined}
    >
      <div className="flex flex-wrap items-center gap-2">
        <button type="button" className="font-mono text-body-sm font-semibold text-text underline-offset-2 hover:underline" onClick={onSelect}>
          {c.tool}
        </button>
        <DecisionBadge decision={c.decision} />
        <span className="text-label text-text-2">{c.latency_ms} ms</span>
        {c.cost_usd !== undefined ? <span className="text-label text-text-2">${c.cost_usd.toFixed(4)}</span> : null}
        {c.rule_id ? <Badge tone="outline">Rule {c.rule_id}</Badge> : null}
      </div>
      {c.reason ? <p className="text-body-sm text-text-2">{c.reason}</p> : null}
      {c.approval_id ? (
        <Link to={`/approvals/${encodeURIComponent(c.approval_id)}`} className="text-body-sm text-link underline-offset-2 hover:underline">
          Open the approval
        </Link>
      ) : null}
      {c.args_redacted ? <JsonView value={c.args_redacted} label="What it sent" /> : null}
      {c.result_redacted ? <JsonView value={c.result_redacted} label="What came back" /> : null}
    </article>
  );
}
