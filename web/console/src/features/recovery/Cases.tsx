import * as React from "react";
import { Badge, Banner, Button, Card, RadioGroup, SeverityBadge, StatusPill } from "@kestiro/ui";
import { Check, Hand, PencilLine, RotateCcw } from "lucide-react";
import { plural } from "../../lib/words";
import { When } from "../protect/parts";
import { useApplyRepair, usePlanRepair, useRepairs, useStepDone, useUndoRepair } from "./api";
import { FindingLink, OutsideLink, TextLink, useAct } from "./checkParts";
import type { RecoveryCase, RecoveryCheck, Repair, RepairStatus, RepairStep } from "./types";

const leave = "";

/** What does not match or stopped halfway, each with ways to put it right. */
export function Cases({ check, cases }: { check: RecoveryCheck; cases: RecoveryCase[] }) {
  const [choices, setChoices] = React.useState<Record<string, string>>({});
  const plan = usePlanRepair();
  const act = useAct();
  const picked = Object.fromEntries(Object.entries(choices).filter(([id, way]) => way && cases.some((c) => c.id === id)));
  const n = Object.keys(picked).length;
  return (
    <section aria-labelledby="cases-title" className="flex flex-col gap-3">
      <div>
        <h2 id="cases-title" className="text-heading text-text">
          What needs a decision
        </h2>
        <p className="max-w-[72ch] text-body-sm text-text-2">Choose how to put each one right. Kestiro then shows a plan. Nothing is written before you approve it, and money only moves when you move it yourself.</p>
      </div>
      <ul aria-label="What needs a decision" className="flex flex-col gap-3">
        {cases.map((c) => (
          <CaseItem key={c.id} c={c} way={choices[c.id] ?? leave} onWay={(way) => setChoices((was) => ({ ...was, [c.id]: way }))} />
        ))}
      </ul>
      <div className="flex flex-wrap items-center gap-3">
        <Button
          variant="primary"
          disabled={n === 0}
          loading={plan.isPending}
          loadingLabel="Making the plan…"
          onClick={async () => {
            if (await act("Could not make the plan", () => plan.mutateAsync({ id: check.id, choices: picked }))) {
              setChoices({});
              document.getElementById("repairs-title")?.scrollIntoView?.({ block: "start" });
            }
          }}
        >
          {n ? `Plan ${plural(n, "repair")}` : "Plan the repair"}
        </Button>
        {n === 0 ? <span className="text-body-sm text-text-2">Choose what to do for at least one.</span> : null}
      </div>
    </section>
  );
}

function CaseItem({ c, way, onWay }: { c: RecoveryCase; way: string; onWay: (w: string) => void }) {
  const steps = c.options?.find((o) => o.id === way)?.steps ?? [];
  return (
    <Card as="li" className="flex min-w-0 flex-col gap-3">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <SeverityBadge severity={c.severity} />
        <h3 className="min-w-0 flex-1 basis-60 text-body font-semibold text-text">{c.title}</h3>
        {c.amount ? <span className="text-body font-semibold tabular-nums text-text">{c.amount}</span> : null}
      </div>
      <p className="max-w-[72ch] text-body-sm text-text">{c.explain}</p>
      <dl className="flex flex-wrap gap-x-6 gap-y-1 text-body-sm">
        {c.refs?.map((r) => (
          <div key={`${r.where} ${r.id}`} className="flex min-w-0 gap-1.5">
            <dt className="text-text-2">{r.where}</dt>
            <dd className="min-w-0 break-all font-mono text-[12px] leading-5 text-text">{r.link ? <OutsideLink href={r.link}>{r.id}</OutsideLink> : r.id}</dd>
          </div>
        ))}
        {c.at ? (
          <div className="flex gap-1.5">
            <dt className="text-text-2">When</dt>
            <dd className="text-text">
              <When iso={c.at} />
            </dd>
          </div>
        ) : null}
        {c.finding_uid ? (
          <div className="flex gap-1.5">
            <dt className="sr-only">Finding</dt>
            <dd>
              <FindingLink uid={c.finding_uid} id={c.finding_id} />
            </dd>
          </div>
        ) : null}
      </dl>
      {c.options?.length ? (
        <RadioGroup aria-label={`What to do: ${c.title}`} value={way} onValueChange={onWay} options={[{ value: leave, label: "Leave it for now" }, ...c.options.map((o) => ({ value: o.id, label: o.label }))]} />
      ) : null}
      {steps.length ? <Steps steps={steps} label="What would happen" /> : null}
    </Card>
  );
}

const stateWords: Record<string, string> = { waiting: "Not done", done: "Done", failed: "Did not work" };

function Steps({ steps, label, repair }: { steps: RepairStep[]; label: string; repair?: Repair }) {
  const done = useStepDone();
  const act = useAct();
  const open = repair && repair.status !== "draft" && repair.status !== "waiting";
  return (
    <ol aria-label={label} className="flex flex-col gap-2 border-l-2 border-border-1 pl-3">
      {steps.map((s, i) => (
        <li key={i} className="flex min-w-0 flex-col gap-1 text-body-sm text-text">
          <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
            <Badge tone={s.kind === "task" ? "medium" : "outline"} icon={s.kind === "task" ? <Hand /> : <PencilLine />}>
              {s.kind === "task" ? "You do this" : "Kestiro writes this"}
            </Badge>
            {open ? <span className="text-text-2">{stateWords[s.state] ?? s.state}</span> : null}
          </span>
          <span className="break-words">{s.text}</span>
          {s.from && s.to ? (
            <span className="break-all font-mono text-[12px] text-text-2">
              {Object.keys(s.to).map((k) => (
                <span key={k} className="block">
                  {k}: {s.from?.[k] || "empty"} → <span className="text-text">{s.to?.[k] || "empty"}</span>
                </span>
              ))}
            </span>
          ) : null}
          {s.link ? <OutsideLink href={s.link}>Open the page where you do it</OutsideLink> : null}
          {s.detail ? <span className="text-text-2">{s.detail}</span> : null}
          {open && s.kind === "task" && s.state !== "done" ? (
            <Button size="sm" variant="secondary" className="self-start" icon={<Check />} loading={done.isPending && done.variables?.step === i} onClick={() => void act("Could not save that", () => done.mutateAsync({ id: repair.id, step: i }))}>
              I did this
            </Button>
          ) : null}
        </li>
      ))}
    </ol>
  );
}

const statusWords: Record<RepairStatus, { pill: "idle" | "waiting" | "running" | "done" | "failed"; label: string }> = {
  draft: { pill: "idle", label: "Plan, nothing written" },
  waiting: { pill: "waiting", label: "Waiting for approval" },
  applying: { pill: "running", label: "Being written" },
  applied: { pill: "done", label: "Written" },
  partly: { pill: "failed", label: "Written in part" },
  failed: { pill: "failed", label: "Not written" },
};

/** The plans and repairs of a check, newest first. */
export function Repairs({ check }: { check: RecoveryCheck }) {
  const q = useRepairs(check.id);
  const items = q.data?.items ?? [];
  if (q.isError) return <Banner tone="danger" title="Could not load the repairs">Reload the page to try again.</Banner>;
  if (!items.length) return null;
  return (
    <section aria-labelledby="repairs-title" className="flex flex-col gap-3">
      <h2 id="repairs-title" className="text-heading text-text">
        Repairs
      </h2>
      <ul aria-label="Repairs" className="flex flex-col gap-3">
        {items.map((r) => (
          <RepairItem key={r.id} r={r} />
        ))}
      </ul>
    </section>
  );
}

function RepairItem({ r }: { r: Repair }) {
  const apply = useApplyRepair();
  const undo = useUndoRepair();
  const act = useAct();
  const steps = r.steps ?? [];
  const writes = steps.filter((s) => s.kind === "write").length;
  const w = statusWords[r.status];
  return (
    <Card as="li" className="flex min-w-0 flex-col gap-3">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <h3 className="min-w-0 flex-1 basis-40 text-body font-semibold text-text">
          {plural(steps.length, "step")}, planned <When iso={r.created_at} />
        </h3>
        <StatusPill status={w.pill}>{w.label}</StatusPill>
      </div>
      {r.note ? <Banner tone="info" title="It was not done">{r.note}</Banner> : null}
      <Steps steps={steps} label="Steps of this repair" repair={r} />
      {r.approved_by ? <p className="text-label font-normal text-text-2">Approved by {r.approved_by}</p> : null}
      <div className="flex flex-wrap items-center gap-2">
        {r.status === "draft" ? (
          <Button variant="primary" loading={apply.isPending} loadingLabel="Asking…" onClick={() => void act("Could not ask for the approval", () => apply.mutateAsync(r.id))}>
            {writes ? `Approve and write ${plural(writes, "change")}` : "Approve and start"}
          </Button>
        ) : null}
        {r.status === "waiting" ? <TextLink to={`/approvals/${encodeURIComponent(r.approval_id)}`}>Open the approval</TextLink> : null}
        {(r.status === "applied" || r.status === "partly") && steps.some((s) => s.kind === "write" && s.state === "done") ? (
          <Button variant="secondary" size="sm" icon={<RotateCcw />} loading={undo.isPending} onClick={() => void act("Could not plan the undo", () => undo.mutateAsync(r.id), { title: "The plan to take it back is ready", description: "Look at it, then approve it." })}>
            Plan to take it back
          </Button>
        ) : null}
      </div>
    </Card>
  );
}
