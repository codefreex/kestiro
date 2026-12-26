import * as React from "react";
import { Button, LoadingState, cn } from "@kestiro/ui";
import { describeError } from "../../api";
import { relativeTime } from "../../lib/format";
import { useFindingFlow } from "./api";
import { CodeExcerpt } from "./CodeExcerpt";
import { NO_FLOW_TEXT, TaintFlow } from "./TaintFlow";
import type { CodeFlowStep, FindingFlow } from "./types";

export interface FindingFlowPanelProps {
  /** Finding uid or display id (KST-12). */
  findingId: string;
  /** Heading level of "How the input travels" (default 3). */
  headingLevel?: 2 | 3 | 4;
  className?: string;
}

const statusText: Record<Exclude<FindingFlow["status"], "traced">, string> = {
  single_place: NO_FLOW_TEXT,
  not_found: "The code in the project folder no longer has this problem where the finding says. Scan again to bring the finding up to date.",
  unsupported: "This kind of finding has no data flow to show.",
  unreadable: "The file could not be read from the project folder.",
};

/**
 * The finding's data flow as a diagram, with the selected step's lines beside it. Worked out now
 * from the code in the project folder. The Findings detail can embed this as it is.
 */
export function FindingFlowPanel({ findingId, headingLevel = 3, className }: FindingFlowPanelProps) {
  const q = useFindingFlow(findingId);
  const H = `h${headingLevel}` as "h2" | "h3" | "h4";
  const [sel, setSel] = React.useState<number | undefined>();
  const flow = q.data;
  React.useEffect(() => setSel(undefined), [findingId]);

  let body: React.ReactNode;
  if (q.isPending) body = <LoadingState loading variant="spinner" label="Tracing the input through the code" />;
  else if (q.isError) {
    const d = describeError(q.error);
    body = (
      <div className="flex flex-col items-start gap-2 text-body-sm">
        <p className="text-text">Could not trace this finding.</p>
        <p className="text-text-2">{d.detail ?? d.title}</p>
        <Button size="sm" variant="secondary" onClick={() => void q.refetch()}>
          Try again
        </Button>
      </div>
    );
  } else if (flow) {
    const steps = flow.steps;
    const current: CodeFlowStep | undefined = steps.find((s) => s.index === sel) ?? steps[steps.length - 1];
    body = (
      <div className="flex flex-col gap-3">
        {flow.status === "traced" ? (
          <TaintFlow steps={steps} selected={current?.index} onSelect={setSel} />
        ) : (
          <p className="text-body-sm text-text-2">{statusText[flow.status]}</p>
        )}
        {current?.excerpt ? (
          <CodeExcerpt file={current.location.file} startLine={current.excerpt.start_line} text={current.excerpt.text} highlight={current.location.start_line} />
        ) : null}
        <p className="text-label text-text-3">Worked out from the code in the project folder {relativeTime(flow.checked_at)}.</p>
      </div>
    );
  }
  return (
    <section aria-labelledby={`flow-${findingId}`} className={cn("flex flex-col gap-2", className)}>
      <H id={`flow-${findingId}`} className="text-subheading font-medium text-text">
        How the input travels
      </H>
      {body}
    </section>
  );
}
