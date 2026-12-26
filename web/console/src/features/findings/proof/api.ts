import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../../../api/client";
import type { FindingSummary, Page } from "../../../api/types";

// Types and hooks of docs/api/fragments/engines.openapi.yaml (proof timeline and variants).
// Kept here, not in src/api/types.ts, which mirrors the main contract only.

export type ProofStepKind =
  | "detected"
  | "triaged"
  | "reproduced"
  | "replayed"
  | "signed"
  | "patch_applied"
  | "tests_passed"
  | "validated"
  | "fixed"
  | "retested"
  | "not_reproduced";

export type ProofLabelValue = "verified" | "likely" | "lead";

export interface ProofStep {
  kind: ProofStepKind;
  at: string;
  label: ProofLabelValue;
  summary?: string;
  actor?: { kind: string; id?: string; name: string };
  evidence_bundle?: string;
  signature_valid?: boolean;
}

export interface ProofTimelineData {
  finding_uid: string;
  current_label: ProofLabelValue;
  steps: ProofStep[];
}

export interface VariantHuntResult {
  finding_uid: string;
  status: "running" | "done" | "failed";
  found?: number;
  started_at: string;
}

export const proofKeys = {
  timeline: (id: string) => ["proof-timeline", id] as const,
  variants: (id: string) => ["finding-variants", id] as const,
};

export const proofEndpoints = {
  timeline: (id: string, o: { signal?: AbortSignal }) =>
    api.get<ProofTimelineData>(`findings/${encodeURIComponent(id)}/proof-timeline`, undefined, o),
  variants: (id: string, o: { signal?: AbortSignal }) =>
    api.get<Page<FindingSummary>>(`findings/${encodeURIComponent(id)}/variants`, { limit: 200 }, o),
  hunt: (id: string, maxResults?: number) =>
    api.post<VariantHuntResult>(`findings/${encodeURIComponent(id)}/variants/hunt`, maxResults ? { max_results: maxResults } : {}),
};

export function useProofTimeline(findingId: string | undefined) {
  return useQuery({
    queryKey: proofKeys.timeline(findingId ?? ""),
    queryFn: ({ signal }) => proofEndpoints.timeline(findingId!, { signal }),
    enabled: !!findingId,
  });
}

export function useVariants(findingId: string | undefined) {
  return useQuery({
    queryKey: proofKeys.variants(findingId ?? ""),
    queryFn: ({ signal }) => proofEndpoints.variants(findingId!, { signal }),
    enabled: !!findingId,
  });
}

export function useHuntVariants(findingId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (maxResults?: number) => proofEndpoints.hunt(findingId, maxResults),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: proofKeys.variants(findingId) });
      void qc.invalidateQueries({ queryKey: ["findings"] });
    },
  });
}

/**
 * The label to show. "Confirmed" needs a reproduced step and a signed step whose proof checks out
 * now, whatever else the data says; the server applies the same rule.
 */
export function shownLabel(t: ProofTimelineData): ProofLabelValue {
  if (t.current_label !== "verified") return t.current_label;
  const reproduced = t.steps.some((s) => s.kind === "reproduced");
  const signed = t.steps.some((s) => s.kind === "signed" && s.signature_valid === true);
  return reproduced && signed ? "verified" : "likely";
}

/** The four stages of the prove-and-fix loop and whether each has happened. */
export type Stage = "reproduced" | "patch_applied" | "tests_passed" | "validated";

export function stages(t: ProofTimelineData): Record<Stage, boolean> {
  const has = (k: ProofStepKind, valid?: boolean) =>
    t.steps.some((s) => s.kind === k && (valid === undefined || s.signature_valid === valid));
  return {
    reproduced: has("reproduced") && has("signed", true),
    patch_applied: has("patch_applied"),
    tests_passed: has("tests_passed"),
    validated: has("validated", true),
  };
}
