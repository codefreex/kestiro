import * as React from "react";
import { Button } from "@kestiro/ui";
import { ChevronLeft, ChevronRight, Play } from "lucide-react";
import { QueryState } from "../../components/States";
import { ProofBadge } from "../findings/parts";
import { proofStatusWords, usePentestProof, type PentestProof, type PentestProofStep } from "./api";

/**
 * Plays a finding's recorded request and response one step at a time (UI-017). The steps come from
 * the signed evidence bundle, and the header says whether that bundle still verifies.
 */
export function ProofPlayer({ run, ruleId }: { run: string; ruleId: string }) {
  const query = usePentestProof(run, ruleId);
  return (
    <div className="mt-4 rounded-lg border border-border-1 bg-card p-4">
      <QueryState query={query} what="this proof" loadingLabel="Loading the proof…" errorTitle="Could not load this proof">
        {(proof: PentestProof) => <ProofPlayerView proof={proof} />}
      </QueryState>
    </div>
  );
}

export function ProofPlayerView({ proof }: { proof: PentestProof }) {
  const [i, setI] = React.useState(0);
  const steps = proof.steps;
  const step: PentestProofStep | undefined = steps[i];
  const last = steps.length - 1;

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 text-sm">
          <Play aria-hidden className="size-4 text-link" />
          <span className="font-medium text-text">Replayable proof</span>
          <ProofBadge label={proof.label} />
        </div>
        <span
          className={
            proof.proof === "valid" ? "text-sm text-success" : proof.proof === "invalid" ? "text-sm text-critical" : "text-sm text-text-2"
          }
        >
          {proofStatusWords[proof.proof]}
        </span>
      </div>

      {steps.length === 0 ? (
        <p className="text-sm text-text-2">This finding has no recorded steps.</p>
      ) : (
        <>
          <ol className="flex flex-wrap gap-1.5" aria-label="Proof steps">
            {steps.map((s, idx) => (
              <li key={s.n}>
                <button
                  type="button"
                  aria-current={idx === i}
                  aria-label={`Step ${idx + 1}: ${s.title}`}
                  onClick={() => setI(idx)}
                  className={
                    "size-7 rounded-full border text-xs tabular-nums " +
                    (idx === i ? "border-primary bg-primary/15 text-text" : "border-border-1 text-text-2 hover:border-primary/60")
                  }
                >
                  {idx + 1}
                </button>
              </li>
            ))}
          </ol>

          {step && (
            <div className="space-y-2" aria-live="polite">
              <p className="text-sm font-medium text-text">
                Step {i + 1} of {steps.length}: {step.title}
              </p>
              {(step.method || step.url) && (
                <p className="font-mono text-xs break-all text-text-2">
                  {step.method} {step.url}
                  {step.account ? ` (as ${step.account})` : ""}
                </p>
              )}
              {step.status !== undefined && (
                <p className="text-xs text-text-2">
                  Answered <span className="font-mono text-text">{step.status}</span>
                </p>
              )}
              {step.response_excerpt && (
                <pre className="max-h-48 overflow-auto rounded bg-hover p-2 font-mono text-xs text-text">{step.response_excerpt}</pre>
              )}
            </div>
          )}

          <div className="flex items-center gap-2">
            <Button size="sm" variant="ghost" icon={<ChevronLeft />} disabled={i === 0} onClick={() => setI((n) => Math.max(0, n - 1))}>
              Back
            </Button>
            <Button size="sm" variant="ghost" icon={<ChevronRight />} disabled={i >= last} onClick={() => setI((n) => Math.min(last, n + 1))}>
              Next
            </Button>
          </div>
        </>
      )}
    </div>
  );
}
