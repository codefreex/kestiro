import * as React from "react";
import { Link } from "react-router";
import { Badge, Banner, Button, Card, DiffViewer, EmptyState } from "@kestiro/ui";
import { ChevronLeft, ChevronRight, History, RefreshCw } from "lucide-react";
import { describeError, type RepeatCall, type RepeatResult, type SessionStep, type SessionStepChange } from "../../api";
import { QueryState } from "../../components/States";
import { count, usd } from "../../lib/format";
import { textDiff } from "../../lib/textDiff";
import { plural } from "../../lib/words";
import { RedactedJson } from "../protect/parts";
import { DecisionBadge } from "../protect/words";
import { useRepeatSession, useSessionSteps } from "./sessionApi";
import { latency } from "./Sessions";

const actionWord = { created: "Created", changed: "Changed", deleted: "Deleted" } as const;

const changeName = (c: SessionStepChange) => [c.name, c.key].filter(Boolean).join(" ");

/** Everything changed up to a step, each thing once, with the steps that changed it. */
export function changedSoFar(steps: readonly SessionStep[], at: number): { change: SessionStepChange; steps: number[] }[] {
  const seen = new Map<string, { change: SessionStepChange; steps: number[] }>();
  steps.slice(0, at + 1).forEach((s, i) => {
    for (const c of s.changes) {
      const id = [c.kind, c.source ?? "", c.name, c.key ?? ""].join("\n");
      const old = seen.get(id);
      if (!old) seen.set(id, { change: c, steps: [i] });
      else {
        // Made here and changed later is still made here.
        old.change = { ...c, action: old.change.action === "created" && c.action === "changed" ? "created" : c.action };
        if (old.steps[old.steps.length - 1] !== i) old.steps.push(i);
      }
    }
  });
  return [...seen.values()];
}

function ChangeView({ c }: { c: SessionStepChange }) {
  const diff = textDiff(changeName(c), c.before ?? "", c.after ?? "", c.line || 1);
  return (
    <li className="flex min-w-0 flex-col gap-1.5">
      <p className="flex flex-wrap items-center gap-2 text-body-sm">
        <Badge tone={c.action === "deleted" ? "critical" : "outline"}>{actionWord[c.action]}</Badge>
        <span className="font-mono text-[12px] [overflow-wrap:anywhere] text-text">{changeName(c)}</span>
        {c.source ? <span className="text-label font-normal text-text-2">in {c.source}</span> : null}
      </p>
      {diff ? <DiffViewer diff={diff} path={changeName(c)} hideLayoutToggle /> : null}
      {c.note ? <p className="text-label font-normal text-text-2">{c.note}</p> : null}
    </li>
  );
}

function StepCard({ s, n }: { s: SessionStep; n: number }) {
  return (
    <div className="flex min-h-40 min-w-0 flex-col gap-2.5 rounded-control border border-border-1 p-3">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-mono text-[12.5px] break-all text-text">{s.kind === "answer" ? s.model || "AI model" : s.tool}</span>
        {s.server ? <span className="text-label font-normal text-text-2">on {s.server}</span> : null}
        {s.kind === "answer" ? <Badge tone="outline">AI answer</Badge> : s.decision ? <DecisionBadge decision={s.decision} /> : null}
        <span className="ml-auto text-label font-normal text-text-2">
          <time dateTime={s.ts}>{new Date(s.ts).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit", second: "2-digit" })}</time>
          {s.kind === "action" ? ` · ${latency(s.latency_ms)}` : ""}
          {s.cost_usd !== undefined ? ` · ${usd(s.cost_usd)}` : ""}
        </span>
      </div>
      {s.reason ? (
        <p className="text-body-sm text-text">
          {s.reason}
          {s.rule_id && !s.reason.includes(s.rule_id) ? <span className="text-text-2"> Rule {s.rule_id}.</span> : null}
        </p>
      ) : null}
      {s.approval_id ? (
        <Link to={`/approvals/${encodeURIComponent(s.approval_id)}`} className="w-fit text-label text-link underline-offset-2 hover:underline">
          See the approval
        </Link>
      ) : null}
      {s.answer ? <pre className="max-h-72 overflow-auto rounded-control bg-hover p-2 font-mono text-[12px] break-words whitespace-pre-wrap text-text" tabIndex={0} aria-label="What the AI answered">{s.answer}</pre> : null}
      {s.args_redacted ? <RedactedJson value={s.args_redacted} label="Arguments" /> : null}
      {s.result_redacted ? <RedactedJson value={s.result_redacted} label="Result" /> : null}
      {s.changes.length > 0 ? (
        <section aria-labelledby={`changed-${n}`} className="flex min-w-0 flex-col gap-2">
          <h3 id={`changed-${n}`} className="text-label font-semibold text-text">
            What this step changed
          </h3>
          <ul aria-label="What this step changed" className="flex min-w-0 flex-col gap-3">
            {s.changes.map((c, i) => (
              <ChangeView key={i} c={c} />
            ))}
          </ul>
        </section>
      ) : s.kind === "action" ? (
        <p className="text-label font-normal text-text-2">No change was recorded for this step.</p>
      ) : null}
    </div>
  );
}

const callText = (c?: RepeatCall) => (c ? `${c.tool} ${c.args ? JSON.stringify(c.args) : ""}`.trim() : "nothing");

function RepeatPanel({ result: r }: { result: RepeatResult }) {
  return (
    <div className="flex flex-col gap-2 rounded-control border border-border-1 p-3">
      <p role="status" className="text-body-sm text-text">
        {r.same
          ? `The run came out the same: ${plural(r.recorded_calls, "action")} from ${plural(r.ai_answers, "recorded AI answer")}. No AI model was asked and nothing ran.`
          : `The run came out differently in ${plural(r.differences.length, "place")}. No AI model was asked and nothing ran.`}
      </p>
      {r.differences.length > 0 ? (
        <ul aria-label="What came out differently" className="flex flex-col gap-1.5">
          {r.differences.map((d) => (
            <li key={d.no} className="text-label font-normal text-text-2">
              Action {d.no}: recorded <span className="font-mono break-all text-text">{callText(d.recorded)}</span>, now <span className="font-mono break-all text-text">{callText(d.replayed)}</span>
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}

function Player({ sessionID, steps, replayable, notes }: { sessionID: string; steps: SessionStep[]; replayable: boolean; notes: string[] }) {
  const [at, setAt] = React.useState(0);
  const repeat = useRepeatSession();
  const n = Math.min(at, steps.length - 1);
  const s = steps[n]!;
  const go = (d: number) => setAt((x) => Math.max(0, Math.min(steps.length - 1, Math.min(x, steps.length - 1) + d)));
  const soFar = changedSoFar(steps, n);
  return (
    <div
      className="flex min-w-0 flex-col gap-3"
      onKeyDown={(e) => {
        // The slider moves with the arrow keys by itself.
        if ((e.target as HTMLElement).tagName === "INPUT") return;
        if (e.key === "ArrowRight") go(1);
        if (e.key === "ArrowLeft") go(-1);
      }}
    >
      <div className="flex items-center gap-2">
        <Button size="sm" icon={<ChevronLeft aria-hidden />} disabled={n === 0} onClick={() => go(-1)}>
          Back
        </Button>
        <input
          type="range"
          aria-label="Step"
          aria-valuetext={`Step ${n + 1} of ${steps.length}, ${s.kind === "answer" ? "AI answer" : s.tool}`}
          min={1}
          max={steps.length}
          value={n + 1}
          onChange={(e) => setAt(Number(e.target.value) - 1)}
          className="min-w-0 flex-1 accent-[var(--k-text)]"
        />
        <Button size="sm" icon={<ChevronRight aria-hidden />} disabled={n === steps.length - 1} onClick={() => go(1)}>
          Next
        </Button>
      </div>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p aria-live="polite" className="text-label font-normal text-text-2">
          Step {n + 1} of {steps.length}
        </p>
        {replayable ? (
          <Button size="sm" icon={<RefreshCw aria-hidden />} loading={repeat.isPending} loadingLabel="Running from the recording…" onClick={() => repeat.mutate(sessionID)}>
            Run again from the recording
          </Button>
        ) : null}
      </div>
      {repeat.error ? (
        <Banner tone="danger" title="Could not run it again">
          {describeError(repeat.error).detail ?? describeError(repeat.error).title}
        </Banner>
      ) : null}
      {repeat.data ? <RepeatPanel result={repeat.data} /> : null}
      <div className="grid min-w-0 grid-cols-1 gap-3 lg:grid-cols-[minmax(0,1fr)_260px]">
        <StepCard key={n} s={s} n={n} />
        <section aria-labelledby="so-far-title" className="flex min-w-0 flex-col gap-2 rounded-control border border-border-1 p-3">
          <h3 id="so-far-title" className="text-label font-semibold text-text">
            Changed up to this step
          </h3>
          {soFar.length === 0 ? (
            <p className="text-label font-normal text-text-2">Nothing yet.</p>
          ) : (
            <ul aria-label="Changed up to this step" className="flex max-h-96 flex-col gap-1.5 overflow-auto">
              {soFar.map(({ change: c, steps: by }, i) => (
                <li key={i} className="text-label font-normal text-text-2">
                  <span className="font-mono text-[12px] [overflow-wrap:anywhere] text-text">{changeName(c)}</span> {actionWord[c.action].toLowerCase()} in{" "}
                  {by.map((x, j) => (
                    <React.Fragment key={x}>
                      {j > 0 ? ", " : ""}
                      <button type="button" className="rounded-control text-link underline-offset-2 hover:underline focus-visible:outline-2 focus-visible:outline-focus" onClick={() => setAt(x)}>
                        step {count(x + 1)}
                      </button>
                    </React.Fragment>
                  ))}
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>
      {notes.map((t) => (
        <p key={t} className="text-label font-normal text-text-2">
          {t}
        </p>
      ))}
    </div>
  );
}

/** A recorded session one step at a time: what the agent did, what came back and what it changed. */
export function SessionSteps({ id, live }: { id: string; live: boolean }) {
  const q = useSessionSteps(id, live);
  return (
    <Card as="section" aria-labelledby="steps-title" className="flex min-w-0 flex-col gap-3">
      <div>
        <h2 id="steps-title" className="text-subheading text-text">
          Step by step
        </h2>
        <p className="text-label font-normal text-text-2">From the recording. Nothing runs again when you move through the steps.</p>
      </div>
      <QueryState
        query={q}
        loadingLabel="Loading the steps"
        errorTitle="Could not load the steps"
        what="these steps"
        isEmpty={(d) => d.steps.length === 0}
        empty={<EmptyState framed={false} level={3} icon={<History />} title="No steps recorded" description="The agent started a session but has not done anything yet." />}
      >
        {(d) => <Player sessionID={id} steps={d.steps} replayable={d.replayable} notes={d.notes} />}
      </QueryState>
    </Card>
  );
}
