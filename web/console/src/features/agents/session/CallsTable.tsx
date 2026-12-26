import * as React from "react";
import { DataTable, Field, Select, type DataTableColumn } from "@kestiro/ui";
import type { GuardCall, GuardDecision } from "../../../api";
import { DecisionBadge, decisionWords } from "../../protect/words";
import { ToolCallCard } from "./ToolCallCard";
import { Waterfall } from "./Waterfall";

export function CallsTable({ calls }: { calls: GuardCall[] }) {
  const [decision, setDecision] = React.useState<"all" | GuardDecision>("all");
  const [tool, setTool] = React.useState("");
  const [selected, setSelected] = React.useState<number | undefined>(calls[0]?.seq);
  const tools = [...new Set(calls.map((c) => c.tool))].sort();
  const shown = calls.filter((c) => (decision === "all" || c.decision === decision) && (!tool || c.tool === tool));
  const current = shown.find((c) => c.seq === selected) ?? shown[0];

  React.useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "j" && e.key !== "k" && e.key !== "Enter") return;
      const i = shown.findIndex((c) => c.seq === (current?.seq ?? -1));
      if (e.key === "j" && i < shown.length - 1) setSelected(shown[i + 1]!.seq);
      if (e.key === "k" && i > 0) setSelected(shown[i - 1]!.seq);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [shown, current]);

  const columns: DataTableColumn<GuardCall>[] = [
    { id: "tool", header: "Tool", cell: (c) => c.tool, mono: true },
    { id: "decision", header: "Decision", cell: (c) => <DecisionBadge decision={c.decision} /> },
    { id: "latency", header: "Time", align: "right", cell: (c) => `${c.latency_ms} ms` },
    { id: "cost", header: "Cost", align: "right", cell: (c) => (c.cost_usd !== undefined ? `$${c.cost_usd.toFixed(4)}` : "–") },
  ];

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap gap-3">
        <Field label="Decision">
          <Select
            value={decision}
            onValueChange={(v) => setDecision((v as "all" | GuardDecision) ?? "all")}
            options={[{ value: "all", label: "Every decision" }, ...(Object.keys(decisionWords) as GuardDecision[]).map((d) => ({ value: d, label: decisionWords[d].label }))]}
          />
        </Field>
        <Field label="Tool">
          <Select value={tool} onValueChange={(v) => setTool(v ?? "")} options={[{ value: "", label: "Every tool" }, ...tools.map((t) => ({ value: t, label: t }))]} />
        </Field>
      </div>
      <Waterfall calls={shown} selected={current?.seq} onSelect={setSelected} />
      <DataTable aria-label="Calls" rows={shown} columns={columns} getRowId={(c) => String(c.seq)} onRowOpen={(c) => setSelected(c.seq)} height="auto" />
      {current ? <ToolCallCard call={current} selected /> : null}
    </div>
  );
}
