import * as React from "react";
import { Badge, Button, CopyButton, ProofLabel, cn } from "@kestiro/ui";
import {
  BadgeCheck,
  Bug,
  CircleCheck,
  CircleDashed,
  CircleSlash,
  FileSignature,
  GitPullRequest,
  RefreshCw,
  Repeat,
  Search,
  ShieldAlert,
  ShieldCheck,
  Tag,
  TestTube2,
  Wrench,
} from "lucide-react";
import { QueryState } from "../../../components/States";
import { absoluteTime } from "../../../lib/format";
import { shownLabel, stages, useProofTimeline, type ProofStep, type ProofStepKind, type ProofTimelineData, type Stage } from "./api";

/** Customer words for each step. Enum values are never printed. */
export const stepWords: Record<ProofStepKind, { label: string; icon: React.ReactNode }> = {
  detected: { label: "Found", icon: <Search aria-hidden /> },
  triaged: { label: "Label changed", icon: <Tag aria-hidden /> },
  reproduced: { label: "Reproduced", icon: <Bug aria-hidden /> },
  replayed: { label: "Replayed", icon: <Repeat aria-hidden /> },
  signed: { label: "Proof signed", icon: <FileSignature aria-hidden /> },
  patch_applied: { label: "Patch applied", icon: <GitPullRequest aria-hidden /> },
  tests_passed: { label: "Tests pass", icon: <TestTube2 aria-hidden /> },
  validated: { label: "Validated", icon: <BadgeCheck aria-hidden /> },
  fixed: { label: "Marked fixed", icon: <Wrench aria-hidden /> },
  retested: { label: "Found again", icon: <RefreshCw aria-hidden /> },
  not_reproduced: { label: "Not reproduced", icon: <CircleSlash aria-hidden /> },
};

const stageWords: Record<Stage, string> = {
  reproduced: "Reproduced",
  patch_applied: "Patch applied",
  tests_passed: "Tests pass",
  validated: "Validated",
};

const stageOrder: Stage[] = ["reproduced", "patch_applied", "tests_passed", "validated"];

/**
 * The four stages as checkpoints: each shows done or not yet, as text plus an icon.
 * The columns follow the width of the section (a container query), not the window,
 * so the cards stay readable in the narrow finding pane: one column, then two, then four.
 */
function Stages({ t }: { t: ProofTimelineData }) {
  const s = stages(t);
  return (
    <ol className="grid grid-cols-1 gap-2 @[22rem]:grid-cols-2 @[42rem]:grid-cols-4" aria-label="Proof and fix stages">
      {stageOrder.map((k, i) => {
        const done = s[k];
        return (
          <li
            key={k}
            className={cn(
              "flex items-center gap-2 rounded-panel border px-3 py-2 text-label",
              done ? "border-verified/40 bg-verified-bg text-text" : "border-border-1 bg-card text-text-2",
            )}
          >
            <span className={cn("[&_svg]:size-4", done ? "text-verified" : "text-text-3")}>
              {done ? <CircleCheck aria-hidden /> : <CircleDashed aria-hidden />}
            </span>
            <span className="min-w-0">
              <span className="block font-medium">
                {i + 1}. {stageWords[k]}
              </span>
              <span className="block text-text-2">{done ? "Done" : "Not yet"}</span>
            </span>
          </li>
        );
      })}
    </ol>
  );
}

function StepRow({ s }: { s: ProofStep }) {
  const w = stepWords[s.kind];
  const broken = s.signature_valid === false;
  return (
    <li className="relative flex gap-3 pb-4 last:pb-0">
      <span
        aria-hidden
        className="absolute top-6 bottom-0 left-[11px] w-px bg-border-1 [li:last-child>&]:hidden"
      />
      <span
        className={cn(
          "relative z-[1] mt-0.5 grid size-6 shrink-0 place-items-center rounded-full border bg-card [&_svg]:size-3.5",
          broken ? "border-critical text-critical" : s.kind === "not_reproduced" ? "border-border-2 text-text-2" : "border-border-2 text-text",
        )}
      >
        {broken ? <ShieldAlert aria-hidden /> : w.icon}
      </span>
      <div className="min-w-0 flex-1">
        <p className="flex flex-wrap items-baseline gap-x-2 text-label text-text-2">
          <span className="font-semibold text-text">{w.label}</span>
          <time dateTime={s.at}>{absoluteTime(s.at)}</time>
          {s.actor ? <span>by {s.actor.name}</span> : null}
          {s.signature_valid === true ? (
            <Badge tone="success" icon={<ShieldCheck aria-hidden />}>
              Signature checks out
            </Badge>
          ) : null}
          {broken ? (
            <Badge tone="critical" icon={<ShieldAlert aria-hidden />}>
              Signature does not check out
            </Badge>
          ) : null}
        </p>
        {s.summary ? <p className="mt-0.5 text-body-sm break-words text-text">{s.summary}</p> : null}
        {s.evidence_bundle ? (
          <p className="mt-1 flex min-w-0 items-center gap-1 text-label text-text-2">
            <span className="shrink-0">Signed evidence:</span>
            <span className="truncate font-mono" title={s.evidence_bundle}>
              {s.evidence_bundle}
            </span>
            <CopyButton text={s.evidence_bundle} label="Copy the evidence folder path" />
          </p>
        ) : null}
      </div>
    </li>
  );
}

export interface ProofTimelineViewProps {
  timeline: ProofTimelineData;
  /** Hide the step list and show only the label and the four stages. */
  compact?: boolean;
  className?: string;
  /** Offered when nothing is proven yet. */
  onVerify?: () => void;
}

/** How far a finding's proof has got: the four prove-and-fix stages, then every step with its evidence. */
export function ProofTimelineView({ timeline, compact, className, onVerify }: ProofTimelineViewProps) {
  const label = shownLabel(timeline);
  const downgraded = timeline.current_label === "verified" && label !== "verified";
  const proven = stages(timeline).reproduced;
  const note = downgraded
    ? "The signed proof does not check out any more, so this finding is not shown as Confirmed. Verify it again to get a new proof."
    : proven
      ? null
      : "Nothing is proven yet: Kestiro has not reproduced this finding yet. When it does, each step and its signed evidence shows here.";
  return (
    <section className={cn("@container flex flex-col gap-3", className)} aria-labelledby="proof-timeline-title">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 id="proof-timeline-title" className="font-display text-heading-sm text-text">
          Proof so far
        </h3>
        <ProofLabel proof={label} />
      </div>
      {note ? (
        <div className="flex flex-col items-start gap-2">
          <p className="text-body-sm text-text">{note}</p>
          {onVerify ? (
            <Button size="sm" onClick={onVerify}>
              Verify
            </Button>
          ) : null}
        </div>
      ) : null}
      <Stages t={timeline} />
      {compact || timeline.steps.length === 0 ? null : (
        <ol className="flex flex-col" aria-label="Steps, oldest first">
          {timeline.steps.map((s, i) => (
            <StepRow key={`${s.kind}-${s.at}-${i}`} s={s} />
          ))}
        </ol>
      )}
    </section>
  );
}

export interface ProofTimelineProps {
  /** Finding id: KST-12 or the internal id. */
  findingId: string;
  compact?: boolean;
  className?: string;
  /** Offered when nothing has been reproduced yet. */
  onVerify?: () => void;
}

/** The proof timeline of one finding, loaded from GET /findings/{id}/proof-timeline. */
export function ProofTimeline({ findingId, compact, className, onVerify }: ProofTimelineProps) {
  const q = useProofTimeline(findingId);
  return (
    <QueryState query={q} loadingLabel="Loading the proof so far" errorTitle="Could not load the proof steps" loadingVariant="spinner">
      {(t) => <ProofTimelineView timeline={t} compact={compact} className={className} onVerify={onVerify} />}
    </QueryState>
  );
}
