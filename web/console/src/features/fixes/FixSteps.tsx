import * as React from "react";
import { Spinner } from "@kestiro/ui";
import { CircleAlert, CircleCheck, CircleMinus } from "lucide-react";
import type { FixStep } from "../../api";
import { elapsed } from "../../lib/format";
import { plural } from "../../lib/words";

const stateWords: Record<FixStep["state"], string> = { running: "Running", done: "Done", failed: "Failed", skipped: "Skipped" };

function StepIcon({ state }: { state: FixStep["state"] }) {
  if (state === "running") return <Spinner />;
  if (state === "done") return <CircleCheck aria-hidden className="size-4 text-success" />;
  if (state === "failed") return <CircleAlert aria-hidden className="size-4 text-critical" />;
  return <CircleMinus aria-hidden className="size-4 text-text-2" />;
}

function took(s: FixStep, now: number): string {
  const ms = (s.ended_at ? Date.parse(s.ended_at) : now) - Date.parse(s.started_at);
  return ms < 1000 ? "" : elapsed(ms);
}

/** Every step of a fix, as it happens. The server keeps them, so a page opened later shows them too. */
export function FixSteps({ steps, live }: { steps: FixStep[]; live?: boolean }) {
  const [now, setNow] = React.useState(() => Date.now());
  React.useEffect(() => {
    if (!live) return;
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, [live]);
  const last = steps[steps.length - 1];
  return (
    <div className="flex flex-col gap-2">
      {live ? (
        <p role="status" className="sr-only">
          {last ? `${last.title}: ${stateWords[last.state]}` : "Starting"}
        </p>
      ) : null}
      <ol aria-label="Steps of this fix" className="flex flex-col">
        {steps.map((s) => (
          <li key={s.n} className="flex gap-3 border-b border-border-1 py-2 last:border-b-0">
            <span className="mt-0.5 inline-flex size-4 shrink-0 items-center justify-center">
              <StepIcon state={s.state} />
            </span>
            <div className="min-w-0 flex-1">
              <p className="break-words text-body-sm text-text">
                {s.title}
                <span className="sr-only">{`: ${stateWords[s.state]}`}</span>
              </p>
              {s.detail ? <p className="break-words text-label text-text-2">{s.detail}</p> : null}
              {s.tests ? <p className="text-label text-text-2">{testCounts(s.tests)}</p> : null}
            </div>
            <span className="shrink-0 text-label tabular-nums text-text-2">{took(s, now)}</span>
          </li>
        ))}
      </ol>
    </div>
  );
}

export function testCounts(t: { passed: number; failed: number; skipped: number }): string {
  return `${plural(t.passed, "test")} passed, ${t.failed} failed${t.skipped ? `, ${t.skipped} skipped` : ""}`;
}
