import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../../api/client";
import { useCursorList } from "../../api/hooks/paged";
import type { Environment, ListParams, Page, ProofLabel, Severity } from "../../api/types";

// Types and hooks of docs/api/fragments/pentest.openapi.yaml (Live tests). Kept here, not in
// src/api/types.ts, which mirrors the main contract only.

export type ProofStatus = "valid" | "invalid" | "inconclusive";
export type PentestMode = "black" | "grey" | "white";

export interface PentestRunSummary {
  run: string;
  target: string;
  environment: Environment;
  mode: PentestMode;
  started_at: string;
  issues: number;
  proof: ProofStatus;
}

export interface PentestCheck {
  check: string;
  title?: string;
  ran: boolean;
  note?: string;
}

export interface PentestResult {
  check: string;
  rule_id: string;
  title: string;
  severity: Severity;
  label: ProofLabel;
  url: string;
  locator?: string;
  detail?: string;
  cwe?: string;
  remediation?: string;
  exchange_count?: number;
}

export interface PentestAccount {
  name: string;
  role?: string;
  method: string;
  signed_in: boolean;
  note?: string;
}

export interface PentestRun {
  run: string;
  target: string;
  environment: Environment;
  mode: PentestMode;
  non_destructive_only?: boolean;
  started_at: string;
  finished_at?: string;
  requests: number;
  partial?: boolean;
  checks: PentestCheck[];
  results: PentestResult[];
  accounts?: PentestAccount[];
  proof: ProofStatus;
}

export interface AttackMapEndpoint {
  method: string;
  path: string;
  params?: string[];
  sources?: string[];
  auth?: string;
  tested: boolean;
  findings: number;
  top_severity?: Severity;
}

export interface AttackMap {
  target: string;
  hosts: string[];
  discovered: number;
  tested: number;
  findings: number;
  endpoints: AttackMapEndpoint[];
}

export interface PentestProofStep {
  n: number;
  title: string;
  method?: string;
  url?: string;
  status?: number;
  account?: string;
  response_excerpt?: string;
}

export interface PentestProof {
  rule_id: string;
  title: string;
  label: ProofLabel;
  proof: ProofStatus;
  steps: PentestProofStep[];
}

export interface DeployHookRequest {
  target: string;
  environment?: Environment;
  changed_endpoints?: string[];
  i_own_this_production_system?: boolean;
}

export interface RetestRequest {
  rule_id: string;
}

export interface PentestRunStarted {
  run: string;
  status: string;
}

const key = {
  runs: ["pentest", "runs"] as const,
  run: (id: string) => ["pentest", "run", id] as const,
  map: (id: string) => ["pentest", "map", id] as const,
  proof: (id: string, rule: string) => ["pentest", "proof", id, rule] as const,
};

export function usePentestRuns(params: ListParams = {}) {
  return useCursorList<PentestRunSummary, ListParams>(
    [...key.runs, params],
    (p, opts) => api.get<Page<PentestRunSummary>>("pentest/runs", { ...p }, opts),
    params,
    { refetchInterval: 5000 },
  );
}

export function usePentestRun(runId: string | undefined) {
  return useQuery({
    queryKey: key.run(runId ?? ""),
    queryFn: ({ signal }) => api.get<PentestRun>(`pentest/runs/${encodeURIComponent(runId!)}`, undefined, { signal }),
    enabled: !!runId,
  });
}

export function useAttackMap(runId: string | undefined) {
  return useQuery({
    queryKey: key.map(runId ?? ""),
    queryFn: ({ signal }) => api.get<AttackMap>(`pentest/runs/${encodeURIComponent(runId!)}/attack-map`, undefined, { signal }),
    enabled: !!runId,
  });
}

export function usePentestProof(runId: string | undefined, ruleId: string | undefined) {
  return useQuery({
    queryKey: key.proof(runId ?? "", ruleId ?? ""),
    queryFn: ({ signal }) =>
      api.get<PentestProof>(`pentest/runs/${encodeURIComponent(runId!)}/proof`, { rule_id: ruleId! }, { signal }),
    enabled: !!runId && !!ruleId,
  });
}

export function useRetestFinding(runId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: RetestRequest) => api.post<PentestRunStarted>(`pentest/runs/${encodeURIComponent(runId)}/retest`, body),
    onSuccess: () => void qc.invalidateQueries({ queryKey: key.runs }),
  });
}

export function useDeployHook() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: DeployHookRequest) => api.post<PentestRunStarted>("pentest/deploy-hook", body),
    onSuccess: () => void qc.invalidateQueries({ queryKey: key.runs }),
  });
}

export const modeWords: Record<PentestMode, { label: string; description: string }> = {
  black: { label: "Outside", description: "No accounts and no source: what an outsider can reach." },
  grey: { label: "With accounts", description: "Test accounts and the code graph guide the test." },
  white: { label: "With source", description: "The source is read to reach every route." },
};

export const proofStatusWords: Record<ProofStatus, string> = {
  valid: "Signed proof checks out",
  invalid: "Proof does not verify",
  inconclusive: "No signed proof",
};
